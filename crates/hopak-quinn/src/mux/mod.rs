//! `PeerMuxSocket`: custom `quinn::AsyncUdpSocket` providing WireGuard-equivalent symmetric P2P
//! roaming (`C1`), hitless `SetEndpoint` (`C2`), MAC-validated QUIC connection IDs, hardware
//! AES-256-GMAC port stealth (`DESIGN.md` section 5.8), zero-copy scatter-gather `sendmsg`/`sendmmsg`
//! and `recvmsg`, and single-lock batched `poll_recv`.

pub(crate) mod cid;
pub(crate) mod state;
pub(crate) mod stealth;
pub(crate) mod tcp;

use std::fmt;
use std::io::{self, IoSlice, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};

use hopak_core::defense::RejectReason;
use quinn::udp::{RecvMeta, Transmit, UdpSockRef, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use rustix::io::{FdFlags, fcntl_setfd, ioctl_fionbio};
#[cfg(target_os = "linux")]
use rustix::net::addr::SocketAddrArg as _;
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvFlags, ReturnFlags, SendAncillaryBuffer, SendFlags,
    SocketAddrAny, SocketAddrV4, SocketAddrV6 as RustixV6, SocketType, bind as rustix_bind, recvmsg,
    sendmsg_addr, socket as rustix_socket, sockopt,
};
#[cfg(target_os = "linux")]
use rustix::net::{MMsgHdr, sendmmsg};
use tokio::io::Interest;
use tokio::net::UdpSocket;

pub(crate) use cid::MacCidGenerator;
pub(crate) use state::{
    CommitPreVerifiedErr, OutboundPlan, PeerMuxState, RxPeerSnapshot, authenticated_rx_frames,
    verify_rx_lock_free,
};
pub use stealth::WIRE_HEADER_LEN;
pub(crate) use tcp::{
    TcpFallbackCounters, TcpFallbackRuntime, TcpRxFrame, TcpRxQueue, bind_tcp_listener,
    build_tcp_client_config, build_tcp_server_config, encode_tcp_frame, spawn_tcp_listener,
    spawn_tcp_supervisor,
};

use crate::defense::{DefenseTelemetry, FastDropCache, RejectBatchCoalescer};

/// Maximum outer UDP datagram buffered on the wire.
pub(crate) const MAX_UDP_DATAGRAM: usize = 2048;
/// Maximum QUIC segments batched into one `sendmmsg` syscall on Linux (matches Linux `UDP_MAX_SEGMENTS`).
#[cfg(target_os = "linux")]
const MAX_TX_SEGMENTS: usize = 64;
#[cfg(not(target_os = "linux"))]
const MAX_TX_SEGMENTS: usize = 1;
/// Maximum inbound datagrams drained in one `recvmmsg`/`recvmsg_x` syscall and authenticated under a
/// single `PeerMuxState` lock.
const MAX_RX_BATCH: usize = 32;
/// Maximum same-peer authenticated datagrams coalesced into one `RecvMeta` slot so `quinn`'s
/// `RecvState::poll_socket` performs one `BytesMut` allocation per run instead of one per datagram
/// (`512 KiB` endpoint receive buffer on Linux/servers; `128 KiB` on Apple mobile extensions).
/// Keeping `>= 2` also guarantees every receive buffer exceeds `MAX_UDP_DATAGRAM` (2048 B) so
/// oversized probes are detected as `RejectReason::SizeViolation` without truncation ambiguity.
#[cfg(not(any(target_os = "ios", target_os = "macos")))]
const RX_COALESCE_SEGMENTS: usize = 8;
#[cfg(any(target_os = "ios", target_os = "macos"))]
const RX_COALESCE_SEGMENTS: usize = 2;
/// Requested OS UDP socket send/receive buffer size (`4 MiB` on Linux/servers to prevent bursts
/// from dropping in kernel `sk_rmem_alloc`; `512 KiB` on Apple mobile extensions to respect the
/// `NEPacketTunnelProvider` 50 MiB footprint budget and Darwin `maxsockbuf`).
#[cfg(not(any(target_os = "ios", target_os = "macos")))]
const UDP_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;
#[cfg(any(target_os = "ios", target_os = "macos"))]
const UDP_SOCKET_BUF_BYTES: usize = 512 * 1024;

/// Binds a non-blocking, close-on-exec UDP socket on `bind_addr`. When `bind_addr` is `[::]`
/// (`Ipv6Addr::UNSPECIFIED`), explicitly disables `IPV6_V6ONLY` so both IPv4 and IPv6 peers work
/// over a single socket on Linux, macOS, and iOS.
pub(crate) fn bind_udp_socket(bind_addr: SocketAddr) -> io::Result<UdpSocket> {
    let family = match bind_addr {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let fd = rustix_socket(family, SocketType::DGRAM, None).map_err(io::Error::from)?;
    fcntl_setfd(&fd, FdFlags::CLOEXEC).map_err(io::Error::from)?;
    ioctl_fionbio(&fd, true).map_err(io::Error::from)?;
    if let SocketAddr::V6(v6) = bind_addr
        && v6.ip().is_unspecified()
        && let Err(err) = sockopt::set_ipv6_v6only(&fd, false)
    {
        tracing::warn!(%bind_addr, error = %err, "failed to disable IPV6_V6ONLY on dual-stack QUIC socket");
    }
    match bind_addr {
        SocketAddr::V4(v4) => {
            let addr = SocketAddrV4::new(*v4.ip(), v4.port());
            rustix_bind(&fd, &addr).map_err(io::Error::from)?;
        }
        SocketAddr::V6(v6) => {
            let addr = RustixV6::new(*v6.ip(), v6.port(), v6.flowinfo(), v6.scope_id());
            rustix_bind(&fd, &addr).map_err(io::Error::from)?;
        }
    }
    let std_udp = std::net::UdpSocket::from(fd);
    let udp = UdpSocket::from_std(std_udp)?;
    tune_udp_socket(&udp);
    Ok(udp)
}

/// Best-effort raises `SO_RCVBUF` and `SO_SNDBUF` on the tunnel UDP socket.
pub(crate) fn tune_udp_socket(udp: &UdpSocket) {
    let _best_effort = sockopt::set_socket_recv_buffer_size(udp, UDP_SOCKET_BUF_BYTES);
    let _best_effort = sockopt::set_socket_send_buffer_size(udp, UDP_SOCKET_BUF_BYTES);
}

pub(crate) fn normalize_addr(mut addr: SocketAddr) -> SocketAddr {
    // Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) back to plain IPv4 so snapshots and
    // `SetEndpointIf` compare cleanly (`DESIGN.md` section 5.3).
    if let SocketAddr::V6(v6) = addr
        && let Some(v4) = v6.ip().to_ipv4_mapped()
    {
        addr = SocketAddr::from((v4, v6.port()));
    }
    addr
}

fn to_std_addr(any: SocketAddrAny) -> Option<SocketAddr> {
    SocketAddr::try_from(any).ok().map(normalize_addr)
}

/// Process-wide stateless `quinn::udp::UdpSocketState` handle used strictly for batched
/// `recvmmsg` (Linux) / `recvmsg_x` (Apple) receives without mutating `PeerMuxSocket`'s own socket
/// options (`UDP_GRO` / `IP_PKTINFO`) and while preserving `#![forbid(unsafe_code)]`.
fn batch_recv_state() -> Option<&'static UdpSocketState> {
    static STATE: OnceLock<Option<UdpSocketState>> = OnceLock::new();
    STATE
        .get_or_init(|| {
            let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .or_else(|_| std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)))
                .ok()?;
            UdpSocketState::new(UdpSockRef::from(&probe)).ok()
        })
        .as_ref()
}

#[cfg(target_os = "linux")]
fn to_rustix_any(dest: SocketAddr) -> SocketAddrAny {
    match dest {
        SocketAddr::V4(v4) => SocketAddrV4::new(*v4.ip(), v4.port()).as_any(),
        SocketAddr::V6(v6) => RustixV6::new(*v6.ip(), v6.port(), v6.flowinfo(), v6.scope_id()).as_any(),
    }
}

/// Custom `quinn::AsyncUdpSocket` multiplexing all peers over a single OS UDP socket plus an
/// optional TLS 1.3 + HTTP/1.1 Upgrade TCP/443 fallback carrier (`designs/tcp-443-fallback.md`).
pub(crate) struct PeerMuxSocket {
    udp: Arc<UdpSocket>,
    is_v6: bool,
    local_port: u16,
    state: Arc<Mutex<PeerMuxState>>,
    tcp_rx: Arc<TcpRxQueue>,
    fast_drop: FastDropCache,
    telemetry: Option<DefenseTelemetry>,
}

impl fmt::Debug for PeerMuxSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerMuxSocket")
            .field("local_port", &self.local_port)
            .field("is_v6", &self.is_v6)
            .field("tcp_active", &self.tcp_rx.is_active())
            .field("has_defense_telemetry", &self.telemetry.is_some())
            .finish_non_exhaustive()
    }
}

impl PeerMuxSocket {
    pub(crate) fn new(
        udp: Arc<UdpSocket>,
        local_addr: SocketAddr,
        state: Arc<Mutex<PeerMuxState>>,
        tcp_rx: Arc<TcpRxQueue>,
        fast_drop: FastDropCache,
        telemetry: Option<DefenseTelemetry>,
    ) -> Self {
        Self {
            udp,
            is_v6: local_addr.is_ipv6(),
            local_port: local_addr.port(),
            state,
            tcp_rx,
            fast_drop,
            telemetry,
        }
    }

    fn map_dest(&self, dest: SocketAddr) -> SocketAddr {
        if self.is_v6
            && let SocketAddr::V4(v4) = dest
        {
            return SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0));
        }
        dest
    }

    fn send_single(
        &self,
        dest: SocketAddr,
        header: &[u8; WIRE_HEADER_LEN],
        payload: &[u8],
    ) -> io::Result<()> {
        let iov = [IoSlice::new(header), IoSlice::new(payload)];
        let send_result = self.udp.try_io(Interest::WRITABLE, || {
            let mut ancillary = SendAncillaryBuffer::default();
            let sent = match dest {
                SocketAddr::V4(v4) => {
                    let addr = SocketAddrV4::new(*v4.ip(), v4.port());
                    sendmsg_addr(&*self.udp, &addr, &iov, &mut ancillary, SendFlags::empty())
                }
                SocketAddr::V6(v6) => {
                    let addr = RustixV6::new(*v6.ip(), v6.port(), v6.flowinfo(), v6.scope_id());
                    sendmsg_addr(&*self.udp, &addr, &iov, &mut ancillary, SendFlags::empty())
                }
            };
            sent.map_err(io::Error::from)
        });

        match send_result {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Err(err),
            // Transient network-unreachable / host-unreachable errors on a dead candidate must not kill
            // Quinn's endpoint driver task; PathManager probes detect dead paths.
            Ok(_) | Err(_) => Ok(()),
        }
    }

    #[cfg(target_os = "linux")]
    fn send_segments(
        &self,
        dest: SocketAddr,
        cipher: &stealth::PeerStealthCipher,
        base_seq: u64,
        contents: &[u8],
        stride: usize,
    ) -> io::Result<()> {
        let mut headers = [[0_u8; WIRE_HEADER_LEN]; MAX_TX_SEGMENTS];
        let mut payloads: [&[u8]; MAX_TX_SEGMENTS] = [&[]; MAX_TX_SEGMENTS];
        let mut count = 0_usize;

        for chunk in contents.chunks(stride).take(MAX_TX_SEGMENTS) {
            if WIRE_HEADER_LEN.saturating_add(chunk.len()) > MAX_UDP_DATAGRAM {
                continue;
            }
            let seq = base_seq.saturating_add(u64::try_from(count).unwrap_or(0));
            if let (Some(hdr_slot), Some(pay_slot)) = (headers.get_mut(count), payloads.get_mut(count)) {
                *hdr_slot = cipher.seal_header(seq, chunk);
                *pay_slot = chunk;
                count += 1;
            }
        }
        if count == 0 {
            return Ok(());
        }
        if count == 1 {
            if let (Some(hdr), Some(pay)) = (headers.first(), payloads.first()) {
                return self.send_single(dest, hdr, pay);
            }
            return Ok(());
        }

        let addr_any = to_rustix_any(dest);
        // Build `iov` + `SendAncillaryBuffer` pairs and `MMsgHdr` descriptors entirely on the stack
        // (zero heap allocation, zero `unsafe`) for up to `MAX_TX_SEGMENTS` (64) segments per `sendmmsg`.
        let mut pairs: [([IoSlice<'_>; 2], SendAncillaryBuffer<'_, '_, '_>); MAX_TX_SEGMENTS] =
            std::array::from_fn(|i| {
                let hdr = headers
                    .get(i)
                    .map(<[u8; WIRE_HEADER_LEN]>::as_slice)
                    .unwrap_or(&[]);
                let pay = payloads.get(i).copied().unwrap_or(&[]);
                (
                    [IoSlice::new(hdr), IoSlice::new(pay)],
                    SendAncillaryBuffer::default(),
                )
            });
        let mut msgs: [MMsgHdr<'_>; MAX_TX_SEGMENTS] = pairs
            .each_mut()
            .map(|(iov, ctrl)| MMsgHdr::new_with_addr(&addr_any, iov, ctrl));
        let Some(active_msgs) = msgs.get_mut(..count) else {
            return Ok(());
        };

        let send_result = self.udp.try_io(Interest::WRITABLE, || {
            sendmmsg(&*self.udp, active_msgs, SendFlags::empty()).map_err(io::Error::from)
        });
        match send_result {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Err(err),
            Ok(_) | Err(_) => Ok(()),
        }
    }

    fn drain_rx_batch(
        &self,
        capacity: usize,
        bufs: &mut [IoSliceMut<'_>],
        raw_packets: &mut [RawRxPacket; MAX_RX_BATCH],
    ) -> usize {
        if let Some(udp_state) = batch_recv_state() {
            return self.drain_rx_batch_mmsg(udp_state, capacity, bufs, raw_packets);
        }
        self.drain_rx_batch_fallback(capacity, bufs, raw_packets)
    }

    /// Drains up to `capacity` (`<= 32`) inbound UDP datagrams in a single batched `recvmmsg` (Linux)
    /// or `recvmsg_x` (Apple) syscall via `quinn::udp::UdpSocketState::recv`.
    fn drain_rx_batch_mmsg(
        &self,
        udp_state: &UdpSocketState,
        capacity: usize,
        bufs: &mut [IoSliceMut<'_>],
        raw_packets: &mut [RawRxPacket; MAX_RX_BATCH],
    ) -> usize {
        let mut rx_metas = [RecvMeta::default(); MAX_RX_BATCH];
        let (Some(rx_bufs), Some(meta_slice)) = (bufs.get_mut(..capacity), rx_metas.get_mut(..capacity))
        else {
            return 0;
        };
        let received = match self.udp.try_io(Interest::READABLE, || {
            udp_state.recv(UdpSockRef::from(&*self.udp), rx_bufs, meta_slice)
        }) {
            Ok(n) => n.min(capacity),
            Err(_) => return 0,
        };

        let mut raw_count = 0_usize;
        for (rx_meta, buf) in meta_slice.iter().zip(rx_bufs.iter()).take(received) {
            let src_addr = normalize_addr(rx_meta.addr);
            let raw_len = rx_meta.len;
            let size_violation =
                raw_len <= WIRE_HEADER_LEN || raw_len > MAX_UDP_DATAGRAM || raw_len > buf.len();
            let mut header = [0_u8; WIRE_HEADER_LEN];
            let payload_len = if size_violation {
                0
            } else {
                if let Some(hdr_src) = buf.get(..WIRE_HEADER_LEN) {
                    header.copy_from_slice(hdr_src);
                }
                raw_len.saturating_sub(WIRE_HEADER_LEN)
            };
            if let Some(slot) = raw_packets.get_mut(raw_count) {
                *slot = RawRxPacket {
                    header,
                    src_addr,
                    payload_offset: WIRE_HEADER_LEN,
                    payload_len,
                    size_violation,
                    dropped: false,
                };
                raw_count += 1;
            }
        }
        raw_count
    }

    /// Safe `rustix::net::recvmsg` fallback used only if `UdpSocketState` initialization fails;
    /// wraps the entire batch drain in a single `try_io(Interest::READABLE, ...)` registration touch.
    fn drain_rx_batch_fallback(
        &self,
        capacity: usize,
        bufs: &mut [IoSliceMut<'_>],
        raw_packets: &mut [RawRxPacket; MAX_RX_BATCH],
    ) -> usize {
        let mut raw_count = 0_usize;
        let _would_block_clears_readiness = self.udp.try_io(Interest::READABLE, || {
            while raw_count < capacity {
                let Some(out_buf) = bufs.get_mut(raw_count) else {
                    break;
                };
                let mut header = [0_u8; WIRE_HEADER_LEN];
                let mut iov = [IoSliceMut::new(&mut header), IoSliceMut::new(out_buf)];
                let mut control = RecvAncillaryBuffer::default();
                let msg = match recvmsg(&*self.udp, &mut iov, &mut control, RecvFlags::empty())
                    .map_err(io::Error::from)
                {
                    Ok(msg) => msg,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Err(err),
                    Err(_) => {
                        if raw_count > 0 {
                            break;
                        }
                        continue;
                    }
                };
                let Some(src_addr) = msg.address.and_then(to_std_addr) else {
                    continue;
                };
                let truncated = msg.flags.contains(ReturnFlags::TRUNC);
                let size_violation = truncated
                    || msg.bytes <= WIRE_HEADER_LEN
                    || msg.bytes > MAX_UDP_DATAGRAM
                    || msg.bytes.saturating_sub(WIRE_HEADER_LEN) > out_buf.len();
                let payload_len = if size_violation {
                    0
                } else {
                    msg.bytes.saturating_sub(WIRE_HEADER_LEN)
                };
                if let Some(slot) = raw_packets.get_mut(raw_count) {
                    *slot = RawRxPacket {
                        header,
                        src_addr,
                        payload_offset: 0,
                        payload_len,
                        size_violation,
                        dropped: false,
                    };
                    raw_count += 1;
                }
            }
            Ok(())
        });
        raw_count
    }

    /// Acquires `FastDropCache` read-lock once per drained batch, drops banned sources before
    /// GMAC, and coalesces non-banned `SizeViolation` datagrams. Returns `true` iff at least one
    /// packet survives to peer authentication.
    fn prefilter_rx_batch(
        &self,
        raw_packets: &mut [RawRxPacket],
        coalescer: &mut RejectBatchCoalescer,
    ) -> bool {
        let mut batch_fast_drops = 0_u64;
        {
            let drop_table = self.fast_drop.read_table();
            if !drop_table.is_empty() {
                for raw in raw_packets.iter_mut() {
                    if drop_table.contains(raw.src_addr.ip()) {
                        raw.dropped = true;
                        batch_fast_drops = batch_fast_drops.saturating_add(1);
                    }
                }
            }
        }
        if batch_fast_drops > 0 {
            self.fast_drop.record_drops(batch_fast_drops);
        }

        let mut any_to_auth = false;
        for raw in raw_packets.iter_mut() {
            if raw.dropped {
                continue;
            }
            if raw.size_violation {
                coalescer.push(
                    raw.src_addr.ip(),
                    raw.src_addr.port(),
                    RejectReason::SizeViolation,
                );
                raw.dropped = true;
                continue;
            }
            any_to_auth = true;
        }
        any_to_auth
    }

    fn authenticate_rx_batch(
        &self,
        raw_packets: &[RawRxPacket],
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        coalescer: &mut RejectBatchCoalescer,
    ) -> usize {
        // Phase 1 (brief lock): snapshot unique `(key, slot, Arc<PeerStealthCipher>)` per `src_addr`.
        let mut hints: [Option<RxPeerSnapshot>; MAX_RX_BATCH] = std::array::from_fn(|_| None);
        let mut pkt_hint: [Option<usize>; MAX_RX_BATCH] = [None; MAX_RX_BATCH];
        self.snapshot_udp_rx_hints(raw_packets, &mut hints, &mut pkt_hint);

        // Phase 2 (lock-free): unmask sequence and verify full-payload `AES-256-GCM-SIV` tag + QUIC header.
        let mut pre_verified = [PreVerifiedRx::Dropped; MAX_RX_BATCH];
        for (idx, raw) in raw_packets.iter().enumerate() {
            if raw.dropped {
                continue;
            }
            let Some(payload_end) = raw.payload_offset.checked_add(raw.payload_len) else {
                continue;
            };
            let Some(quic_payload) = bufs.get(idx).and_then(|b| b.get(raw.payload_offset..payload_end))
            else {
                continue;
            };
            let Some(pv_slot) = pre_verified.get_mut(idx) else {
                continue;
            };
            let Some(hint_idx) = pkt_hint.get(idx).copied().flatten() else {
                *pv_slot = PreVerifiedRx::NoHint;
                continue;
            };
            let Some(hint) = hints.get(hint_idx).and_then(Option::as_ref) else {
                *pv_slot = PreVerifiedRx::NoHint;
                continue;
            };
            *pv_slot = match verify_rx_lock_free(&hint.cipher, &raw.header, quic_payload) {
                Some((seq, is_long_header, quic_header_ok)) => PreVerifiedRx::FastVerified {
                    hint_idx,
                    seq,
                    is_long_header,
                    quic_header_ok,
                },
                None => PreVerifiedRx::FastBadTag { hint_idx },
            };
        }

        // Phase 3 (brief lock): commit anti-replay bitsets, handle unknown/roaming fallback, and
        // collect accepted virtual peer addresses without touching payload buffers.
        let mut accepted_vaddrs: [Option<SocketAddr>; MAX_RX_BATCH] = [None; MAX_RX_BATCH];
        let to_sample = self.commit_udp_rx_batch(
            raw_packets,
            bufs,
            &hints,
            &pre_verified,
            &mut accepted_vaddrs,
            coalescer,
        );

        if !to_sample.is_empty() {
            let samples: Vec<(hopak_proto::WgPublicKey, u64)> = to_sample
                .into_iter()
                .map(|(key, conn)| (key, authenticated_rx_frames(&conn.stats())))
                .collect();
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .apply_rx_baselines(&samples);
        }

        // Phase 4 (lock-free): coalesce consecutive same-peer payloads and populate `RecvMeta`.
        coalesce_rx_batch(raw_packets, &accepted_vaddrs, bufs, meta)
    }

    fn snapshot_udp_rx_hints(
        &self,
        raw_packets: &[RawRxPacket],
        hints: &mut [Option<RxPeerSnapshot>; MAX_RX_BATCH],
        pkt_hint: &mut [Option<usize>; MAX_RX_BATCH],
    ) {
        let mut hint_addrs =
            [SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)); MAX_RX_BATCH];
        let mut hint_count = 0_usize;
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut last_lookup: Option<(SocketAddr, Option<usize>)> = None;
        for (idx, raw) in raw_packets.iter().enumerate() {
            if raw.dropped {
                continue;
            }
            let resolved = if let Some((cached_addr, cached_idx)) = last_lookup
                && cached_addr == raw.src_addr
            {
                cached_idx
            } else {
                let existing = hint_addrs
                    .get(..hint_count)
                    .and_then(|slice| slice.iter().position(|&a| a == raw.src_addr));
                let found = if existing.is_some() {
                    existing
                } else if let Some(snap) = guard.lookup_udp_rx_peer(raw.src_addr) {
                    let slot_idx = hint_count;
                    if let (Some(h_slot), Some(a_slot)) =
                        (hints.get_mut(slot_idx), hint_addrs.get_mut(slot_idx))
                    {
                        *h_slot = Some(snap);
                        *a_slot = raw.src_addr;
                        hint_count += 1;
                        Some(slot_idx)
                    } else {
                        None
                    }
                } else {
                    None
                };
                last_lookup = Some((raw.src_addr, found));
                found
            };
            if let Some(slot) = pkt_hint.get_mut(idx) {
                *slot = resolved;
            }
        }
    }

    fn commit_udp_rx_batch(
        &self,
        raw_packets: &[RawRxPacket],
        bufs: &[IoSliceMut<'_>],
        hints: &[Option<RxPeerSnapshot>; MAX_RX_BATCH],
        pre_verified: &[PreVerifiedRx; MAX_RX_BATCH],
        accepted_vaddrs: &mut [Option<SocketAddr>; MAX_RX_BATCH],
        coalescer: &mut RejectBatchCoalescer,
    ) -> Vec<(hopak_proto::WgPublicKey, quinn::Connection)> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (idx, raw) in raw_packets.iter().enumerate() {
            let outcome = pre_verified.get(idx).copied().unwrap_or(PreVerifiedRx::Dropped);
            let result = match outcome {
                PreVerifiedRx::Dropped => continue,
                PreVerifiedRx::FastVerified {
                    hint_idx,
                    seq,
                    is_long_header,
                    quic_header_ok,
                } => {
                    let Some(hint) = hints.get(hint_idx).and_then(Option::as_ref) else {
                        continue;
                    };
                    match guard.commit_verified_udp(hint, raw.src_addr, seq, is_long_header, quic_header_ok) {
                        Ok(vaddr) => Ok(vaddr),
                        Err(CommitPreVerifiedErr::Replay) => Err(RejectReason::Replay),
                        Err(CommitPreVerifiedErr::MalformedInitial) => Err(RejectReason::MalformedInitial),
                        Err(CommitPreVerifiedErr::StaleSnapshot) => {
                            let Some(payload_end) = raw.payload_offset.checked_add(raw.payload_len) else {
                                continue;
                            };
                            let Some(quic_payload) =
                                bufs.get(idx).and_then(|b| b.get(raw.payload_offset..payload_end))
                            else {
                                continue;
                            };
                            guard.authenticate_udp_fallback(raw.src_addr, &raw.header, quic_payload, None)
                        }
                    }
                }
                PreVerifiedRx::FastBadTag { hint_idx } => {
                    let skip_hint = hints.get(hint_idx).and_then(Option::as_ref);
                    let Some(payload_end) = raw.payload_offset.checked_add(raw.payload_len) else {
                        continue;
                    };
                    let Some(quic_payload) =
                        bufs.get(idx).and_then(|b| b.get(raw.payload_offset..payload_end))
                    else {
                        continue;
                    };
                    guard.authenticate_udp_fallback(raw.src_addr, &raw.header, quic_payload, skip_hint)
                }
                PreVerifiedRx::NoHint => {
                    let Some(payload_end) = raw.payload_offset.checked_add(raw.payload_len) else {
                        continue;
                    };
                    let Some(quic_payload) =
                        bufs.get(idx).and_then(|b| b.get(raw.payload_offset..payload_end))
                    else {
                        continue;
                    };
                    guard.authenticate_udp_fallback(raw.src_addr, &raw.header, quic_payload, None)
                }
            };
            match result {
                Ok(vaddr) => {
                    if let Some(slot) = accepted_vaddrs.get_mut(idx) {
                        *slot = Some(vaddr);
                    }
                }
                Err(reason) => {
                    coalescer.push(raw.src_addr.ip(), raw.src_addr.port(), reason);
                }
            }
        }
        if guard.has_unsampled_baselines() {
            guard.take_unsampled_baselines()
        } else {
            Vec::new()
        }
    }

    fn drain_tcp_rx_batch(
        &self,
        capacity: usize,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> usize {
        let mut frames: Vec<TcpRxFrame> = Vec::with_capacity(capacity.min(16));
        self.tcp_rx.drain_into(capacity, &mut frames);
        if frames.is_empty() {
            return 0;
        }
        // Phase 1 (brief lock): snapshot channel-bound `(slot, tcp_rx)` per frame's `peer_key`.
        let mut snapshots: Vec<Option<RxPeerSnapshot>> = Vec::with_capacity(frames.len());
        {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for frame in &frames {
                snapshots.push(guard.lookup_tcp_rx_peer(frame.peer_key));
            }
        }

        // Phase 2 (lock-free): unmask and verify full-payload `AES-256-GCM-SIV` tag + QUIC header.
        let mut verified: Vec<Result<(u64, bool, bool), RejectReason>> = Vec::with_capacity(frames.len());
        for (frame, snap) in frames.iter().zip(snapshots.iter()) {
            let res = match snap {
                None => Err(RejectReason::UnknownPeer),
                Some(hint) => verify_rx_lock_free(&hint.cipher, &frame.header, &frame.payload)
                    .ok_or(RejectReason::BadStealthTag),
            };
            verified.push(res);
        }

        // Phase 3 (brief lock): re-validate channel-bound snapshot and advance `tcp_replay`.
        let mut coalescer = RejectBatchCoalescer::new();
        let mut accepted_vaddrs: Vec<Option<SocketAddr>> = Vec::with_capacity(frames.len());
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for ((frame, snap), pre) in frames.iter().zip(snapshots.iter()).zip(verified.iter()) {
                let res = match (snap, *pre) {
                    (Some(hint), Ok((seq, is_lh, hdr_ok))) => {
                        guard.commit_verified_tcp(hint, seq, is_lh, hdr_ok)
                    }
                    (_, Err(reason)) => Err(reason),
                    (None, Ok(_)) => Err(RejectReason::UnknownPeer),
                };
                match res {
                    Ok(vaddr) => accepted_vaddrs.push(Some(vaddr)),
                    Err(reason) => {
                        coalescer.push(frame.src_addr.ip(), frame.src_addr.port(), reason);
                        accepted_vaddrs.push(None);
                    }
                }
            }
        }

        // Phase 4 (lock-free): copy accepted payloads into `bufs` and populate `RecvMeta`.
        let mut accepted = 0_usize;
        for (frame, vaddr_opt) in frames.iter().zip(accepted_vaddrs) {
            let Some(virtual_src) = vaddr_opt else {
                continue;
            };
            let Some(dst_buf) = bufs.get_mut(accepted) else {
                break;
            };
            let Some(dst_slice) = dst_buf.get_mut(..frame.payload.len()) else {
                continue;
            };
            dst_slice.copy_from_slice(&frame.payload);
            if let Some(out_meta) = meta.get_mut(accepted) {
                *out_meta = RecvMeta {
                    addr: virtual_src,
                    len: frame.payload.len(),
                    stride: frame.payload.len(),
                    ecn: None,
                    dst_ip: None,
                };
                accepted += 1;
            }
        }
        if let Some(telemetry) = &self.telemetry {
            coalescer.flush(telemetry, self.local_port);
        }
        accepted
    }
}

/// Coalesces consecutive authenticated datagrams from the same virtual peer outside `PeerMuxState`'s
/// lock when the previous `RecvMeta` run has full-stride segments and room remains in `bufs[prev_idx]`.
/// `quinn`'s `RecvState::poll_socket` slices `stride` chunks from one `BytesMut::from`, cutting
/// per-packet RX heap allocations by up to `RX_COALESCE_SEGMENTS`x.
fn coalesce_rx_batch(
    raw_packets: &[RawRxPacket],
    accepted_vaddrs: &[Option<SocketAddr>; MAX_RX_BATCH],
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> usize {
    let mut accepted = 0_usize;
    for (src_idx, raw) in raw_packets.iter().enumerate() {
        let Some(virtual_src) = accepted_vaddrs.get(src_idx).copied().flatten() else {
            continue;
        };
        let Some(payload_end) = raw.payload_offset.checked_add(raw.payload_len) else {
            continue;
        };

        if let Some(prev_idx) = accepted.checked_sub(1)
            && let Some(prev_meta) = meta.get_mut(prev_idx)
            && prev_meta.addr == virtual_src
            && prev_meta.stride > 0
            && prev_meta.len % prev_meta.stride == 0
            && raw.payload_len <= prev_meta.stride
            && let Some(new_len) = prev_meta.len.checked_add(raw.payload_len)
            && let Ok([dst_buf, src_buf]) = bufs.get_disjoint_mut([prev_idx, src_idx])
            && let (Some(dst), Some(src)) = (
                dst_buf.get_mut(prev_meta.len..new_len),
                src_buf.get(raw.payload_offset..payload_end),
            )
        {
            dst.copy_from_slice(src);
            prev_meta.len = new_len;
            continue;
        }

        if src_idx == accepted {
            if raw.payload_offset > 0
                && let Some(slot_buf) = bufs.get_mut(accepted)
                && payload_end <= slot_buf.len()
            {
                slot_buf.copy_within(raw.payload_offset..payload_end, 0);
            }
        } else if let Ok([dst_buf, src_buf]) = bufs.get_disjoint_mut([accepted, src_idx])
            && let (Some(dst), Some(src)) = (
                dst_buf.get_mut(..raw.payload_len),
                src_buf.get(raw.payload_offset..payload_end),
            )
        {
            dst.copy_from_slice(src);
        }
        if let Some(out_meta) = meta.get_mut(accepted) {
            *out_meta = RecvMeta {
                addr: virtual_src,
                len: raw.payload_len,
                stride: raw.payload_len,
                ecn: None,
                dst_ip: None,
            };
            accepted += 1;
        }
    }
    accepted
}

/// Lock-free outer stealth verification outcome for one packet in an RX batch.
#[derive(Clone, Copy)]
enum PreVerifiedRx {
    Dropped,
    NoHint,
    FastBadTag {
        hint_idx: usize,
    },
    FastVerified {
        hint_idx: usize,
        seq: u64,
        is_long_header: bool,
        quic_header_ok: bool,
    },
}

/// Reusable write-readiness poller for [`PeerMuxSocket`].
struct MuxUdpPoller {
    udp: Arc<UdpSocket>,
    fut: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl fmt::Debug for MuxUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxUdpPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for MuxUdpPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fut.is_none() {
            let udp = Arc::clone(&self.udp);
            self.fut = Some(Box::pin(async move { udp.writable().await }));
        }
        let Some(fut) = self.fut.as_mut() else {
            return Poll::Pending;
        };
        let result = fut.as_mut().poll(cx);
        if result.is_ready() {
            self.fut = None;
        }
        result
    }
}

/// Metadata collected for one raw UDP datagram prior to single-lock batch authentication.
#[derive(Clone, Copy)]
struct RawRxPacket {
    header: [u8; WIRE_HEADER_LEN],
    src_addr: SocketAddr,
    payload_offset: usize,
    payload_len: usize,
    size_violation: bool,
    dropped: bool,
}

impl RawRxPacket {
    const EMPTY: Self = Self {
        header: [0_u8; WIRE_HEADER_LEN],
        src_addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
        payload_offset: 0,
        payload_len: 0,
        size_violation: false,
        dropped: false,
    };
}

impl AsyncUdpSocket for PeerMuxSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(MuxUdpPoller {
            udp: Arc::clone(&self.udp),
            fut: None,
        })
    }

    fn max_transmit_segments(&self) -> usize {
        MAX_TX_SEGMENTS
    }

    fn max_receive_segments(&self) -> usize {
        RX_COALESCE_SEGMENTS
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let contents = transmit.contents;
        let stride_opt = transmit
            .segment_size
            .filter(|&stride| stride > 0 && contents.len() > stride);
        let seg_count = stride_opt
            .map(|stride| contents.len().div_ceil(stride).min(MAX_TX_SEGMENTS))
            .unwrap_or(1_usize);

        let is_long_header = contents.first().is_some_and(|b| (b & 0x80) != 0);
        let first_payload = if is_long_header {
            stride_opt.and_then(|s| contents.get(..s)).or(Some(contents))
        } else {
            None
        };
        let plan = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.prepare_outbound(
                transmit.destination,
                is_long_header,
                u64::try_from(seg_count).unwrap_or(1),
                first_payload,
            )
        };
        let Some(plan) = plan else {
            // Drop silently when the peer has no endpoint yet (matches WireGuard staged behavior).
            return Ok(());
        };

        match plan {
            OutboundPlan::Udp {
                dest: raw_dest,
                cipher,
                base_seq,
            } => {
                let dest = self.map_dest(raw_dest);

                #[cfg(target_os = "linux")]
                if let Some(stride) = stride_opt {
                    return self.send_segments(dest, &cipher, base_seq, contents, stride);
                }

                if WIRE_HEADER_LEN.saturating_add(contents.len()) > MAX_UDP_DATAGRAM {
                    return Ok(());
                }
                let header = cipher.seal_header(base_seq, contents);
                self.send_single(dest, &header, contents)
            }
            OutboundPlan::Tcp {
                tx,
                cipher,
                base_seq,
                udp_probe,
            } => {
                if let Some((raw_udp_dest, udp_cipher, udp_seq)) = udp_probe {
                    let probe_chunk = stride_opt.and_then(|s| contents.get(..s)).unwrap_or(contents);
                    if WIRE_HEADER_LEN.saturating_add(probe_chunk.len()) <= MAX_UDP_DATAGRAM {
                        let probe_hdr = udp_cipher.seal_header(udp_seq, probe_chunk);
                        let _best_effort =
                            self.send_single(self.map_dest(raw_udp_dest), &probe_hdr, probe_chunk);
                    }
                }

                let mut next_seq = base_seq;
                if let Some(stride) = stride_opt {
                    for chunk in contents.chunks(stride).take(MAX_TX_SEGMENTS) {
                        let hdr = cipher.seal_header(next_seq, chunk);
                        next_seq = next_seq.saturating_add(1);
                        if let Some(frame) = encode_tcp_frame(&hdr, chunk) {
                            let _drop_tail = tx.try_send(frame);
                        }
                    }
                } else {
                    let hdr = cipher.seal_header(next_seq, contents);
                    if let Some(frame) = encode_tcp_frame(&hdr, contents) {
                        let _drop_tail = tx.try_send(frame);
                    }
                }
                Ok(())
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let capacity = bufs.len().min(meta.len()).min(MAX_RX_BATCH);
        if capacity == 0 {
            return Poll::Ready(Ok(0));
        }

        loop {
            if self.tcp_rx.has_data() {
                let accepted = self.drain_tcp_rx_batch(capacity, bufs, meta);
                if accepted > 0 {
                    return Poll::Ready(Ok(accepted));
                }
            }

            match self.udp.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {
                    let mut raw_packets = [RawRxPacket::EMPTY; MAX_RX_BATCH];
                    let raw_count = self.drain_rx_batch(capacity, bufs, &mut raw_packets);
                    let Some(batch) = raw_packets.get_mut(..raw_count) else {
                        continue;
                    };
                    if batch.is_empty() {
                        continue;
                    }

                    let mut coalescer = RejectBatchCoalescer::new();
                    let accepted = if self.prefilter_rx_batch(batch, &mut coalescer) {
                        self.authenticate_rx_batch(batch, bufs, meta, &mut coalescer)
                    } else {
                        0
                    };

                    if let Some(telemetry) = &self.telemetry {
                        coalescer.flush(telemetry, self.local_port);
                    }

                    if accepted > 0 {
                        return Poll::Ready(Ok(accepted));
                    }
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    if self.tcp_rx.is_active() && self.tcp_rx.register_waker_if_empty(cx) {
                        continue;
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        // Always present an IPv6 virtual address to `quinn::Endpoint` so `[fd00:4850:4b00::slot]:1`
        // virtual peer addresses work identically whether the physical socket bound IPv4 or IPv6.
        Ok(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::UNSPECIFIED,
            self.local_port,
            0,
            0,
        )))
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Write-readiness poller for [`DetachedUdpSocket`]: always immediately ready so closing
/// connections never block waiting on a closed OS descriptor.
#[derive(Debug)]
struct DetachedUdpPoller;

impl UdpPoller for DetachedUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Descriptor-free `quinn::AsyncUdpSocket` swapped into a closing `quinn::Endpoint` via
/// `rebind_abstract` during reconfigure or shutdown so Quinn's `EndpointDriver` and draining
/// `ConnectionDriver` tasks release the real OS `UdpSocket` synchronously before the port is
/// rebound (`WgError::Busy` / `EADDRINUSE` prevention).
#[derive(Debug)]
pub(crate) struct DetachedUdpSocket {
    local_port: u16,
}

impl DetachedUdpSocket {
    /// Creates a detached placeholder socket reporting `local_port` on its virtual IPv6 address.
    pub(crate) const fn new(local_port: u16) -> Self {
        Self { local_port }
    }
}

impl AsyncUdpSocket for DetachedUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(DetachedUdpPoller)
    }

    fn try_send(&self, _transmit: &Transmit) -> io::Result<()> {
        Ok(())
    }

    fn poll_recv(
        &self,
        _cx: &mut Context<'_>,
        _bufs: &mut [IoSliceMut<'_>],
        _meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::UNSPECIFIED,
            self.local_port,
            0,
            0,
        )))
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}
