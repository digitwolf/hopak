//! Packet-forwarding data plane for [`super::QuinnBackend`]: accept loop, lock-minimal cached egress
//! loop, connection tie-breaker, lock-free steady-state ingress reader, and keepalive timer.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hopak_core::IpNet;
use hopak_core::defense::RejectReason;
use hopak_proto::{MeshId, WgPublicKey, chain};
use quinn::{Connection, ConnectionError, Endpoint, SendDatagramError, VarInt};
use rustls_pki_types::CertificateDer;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use webpki::EndEntityCert;

use crate::backend::config::MAX_CONCURRENT_SERVER_CONNECTIONS;
use crate::certs::{extract_peer_key, peer_server_name_for};
use crate::defense::DefenseTelemetry;
use crate::mux::{PeerMuxState, authenticated_rx_frames};
use crate::slab::BytesSlabPool;
use crate::tun::{
    EgressSource, Framing, GroCoalescer, PacketSink, READ_BUF_LEN, VIRTIO_READ_BUF_LEN,
    decode_virtio_frame_with_pool, parse_ip_endpoints,
};

/// Maximum queued packets per peer while a lazy QUIC handshake is in flight (`C4`).
const MAX_STAGED_PACKETS: usize = 64;
/// Maximum number of TUN reads drained per wake in [`spawn_egress_loop`] before yielding.
const EGRESS_BATCH_LIMIT: usize = 32;
/// Maximum queued QUIC datagrams drained per wake into [`GroCoalescer`] before flushing to TUN.
const INGRESS_GRO_BATCH_LIMIT: usize = 64;
/// Maximum entries in the per-loop destination IP route cache before clearing to stay bounded.
const MAX_ROUTE_CACHE_ENTRIES: usize = 256;
/// Maximum concurrent inbound QUIC mTLS handshakes tracked in [`spawn_accept_loop`]; excess
/// attempts are refused immediately so handshake floods cannot exhaust memory or task slots.
const MAX_CONCURRENT_HANDSHAKES: usize = 128;

/// Per-peer runtime state inside [`super::QuinnBackend`].
pub(crate) struct PeerRuntime {
    pub(crate) key: WgPublicKey,
    pub(crate) allowed_ips: Vec<IpNet>,
    /// Shared snapshot of `allowed_ips` read by the ingress reader task when `allowed_gen` changes.
    pub(crate) allowed_snapshot: Arc<RwLock<Arc<[IpNet]>>>,
    pub(crate) allowed_gen: Arc<AtomicU64>,
    pub(crate) keepalive_s: u16,
    pub(crate) connection: Option<Connection>,
    pub(crate) connection_initiated_by_me: bool,
    pub(crate) connecting: bool,
    pub(crate) handshake_at: Option<Instant>,
    pub(crate) staged: VecDeque<Bytes>,
    pub(crate) rx_bytes: Arc<AtomicU64>,
    pub(crate) tx_bytes: Arc<AtomicU64>,
    pub(crate) reader_task: Option<JoinHandle<()>>,
    pub(crate) keepalive_task: Option<JoinHandle<()>>,
    pub(crate) connect_task: Option<JoinHandle<()>>,
}

impl PeerRuntime {
    pub(crate) fn new(key: WgPublicKey, allowed_ips: Vec<IpNet>, keepalive_s: u16) -> Self {
        let snapshot: Arc<[IpNet]> = Arc::from(allowed_ips.as_slice());
        Self {
            key,
            allowed_ips,
            allowed_snapshot: Arc::new(RwLock::new(snapshot)),
            allowed_gen: Arc::new(AtomicU64::new(1)),
            keepalive_s,
            connection: None,
            connection_initiated_by_me: false,
            connecting: false,
            handshake_at: None,
            staged: VecDeque::with_capacity(16),
            rx_bytes: Arc::new(AtomicU64::new(0)),
            tx_bytes: Arc::new(AtomicU64::new(0)),
            reader_task: None,
            keepalive_task: None,
            connect_task: None,
        }
    }

    pub(crate) fn update_allowed_ips(&mut self, allowed_ips: &[IpNet]) {
        if self.allowed_ips.as_slice() == allowed_ips {
            return;
        }
        self.allowed_ips.clear();
        self.allowed_ips.extend_from_slice(allowed_ips);
        let snapshot: Arc<[IpNet]> = Arc::from(allowed_ips);
        *self
            .allowed_snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = snapshot;
        self.allowed_gen.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn take_and_abort_tasks(&mut self) -> Vec<JoinHandle<()>> {
        let mut handles = Vec::new();
        for handle in [
            self.reader_task.take(),
            self.keepalive_task.take(),
            self.connect_task.take(),
        ]
        .into_iter()
        .flatten()
        {
            handle.abort();
            handles.push(handle);
        }
        handles
    }

    pub(crate) fn abort_tasks(&mut self) {
        let _discarded = self.take_and_abort_tasks();
    }

    pub(crate) fn close_session_and_take_tasks(&mut self, reason: &'static [u8]) -> Vec<JoinHandle<()>> {
        let handles = self.take_and_abort_tasks();
        if let Some(conn) = self.connection.take() {
            conn.close(VarInt::from_u32(0), reason);
        }
        self.connecting = false;
        self.handshake_at = None;
        self.staged.clear();
        handles
    }

    pub(crate) fn close_session(&mut self, reason: &'static [u8]) {
        let _discarded = self.close_session_and_take_tasks(reason);
    }
}

impl Drop for PeerRuntime {
    fn drop(&mut self) {
        self.abort_tasks();
    }
}

/// Shared packet-forwarding context passed to background accept/egress/connect tasks.
#[derive(Clone)]
pub(crate) struct SharedPipeline {
    pub(crate) runtime: Handle,
    pub(crate) endpoint: Endpoint,
    pub(crate) local_key: WgPublicKey,
    pub(crate) mesh_id: Option<MeshId>,
    pub(crate) peers: Arc<Mutex<BTreeMap<WgPublicKey, PeerRuntime>>>,
    pub(crate) mux: Arc<Mutex<PeerMuxState>>,
    pub(crate) sink: PacketSink,
    /// Monotonic generation bumped whenever `peers` routes or live connections change, invalidating
    /// `spawn_egress_loop`'s lock-free destination cache.
    pub(crate) route_gen: Arc<AtomicU64>,
    /// Level-triggered signal set to `true` when an OS TUN egress reader exits unexpectedly
    /// (EOF or fatal fd error), avoiding missed edge wakeups in outer `select!` loops.
    pub(crate) egress_closed: watch::Sender<bool>,
    /// Current bound local UDP port (updated atomically on `rebind_udp`).
    pub(crate) local_port: Arc<AtomicU16>,
    /// Optional bounded UDP defense telemetry channel (non-blocking `try_send`).
    pub(crate) defense_tx: Option<DefenseTelemetry>,
}

impl SharedPipeline {
    pub(crate) fn bump_route_gen(&self) {
        self.route_gen.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn emit_peer_authenticated(&self, endpoint: SocketAddr) {
        if let Some(telemetry) = &self.defense_tx {
            let local_port = self.local_port.load(Ordering::Acquire);
            telemetry.emit_peer_authenticated(endpoint, local_port);
        }
    }

    pub(crate) fn emit_reject(&self, src_addr: SocketAddr, reason: RejectReason) {
        if let Some(telemetry) = &self.defense_tx {
            let local_port = self.local_port.load(Ordering::Acquire);
            telemetry.emit_reject(src_addr.ip(), src_addr.port(), local_port, reason, 1);
        }
    }
}

/// Returns `true` if `err` represents a QUIC `CRYPTO_ERROR` (RFC 9000 §20.1, error codes
/// `0x0100..=0x01FF`, which wrap TLS 1.3 alerts such as `bad_certificate`, `unknown_ca`,
/// `certificate_revoked`, and `certificate_unknown`).
fn is_tls_cert_rejection(err: &ConnectionError) -> bool {
    const QUIC_CRYPTO_ERR_MIN: u64 = 0x0100;
    const QUIC_CRYPTO_ERR_MAX: u64 = 0x01FF;
    match err {
        ConnectionError::TransportError(te) => {
            let code = u64::from(te.code);
            (QUIC_CRYPTO_ERR_MIN..=QUIC_CRYPTO_ERR_MAX).contains(&code)
        }
        ConnectionError::ConnectionClosed(frame) => {
            let code = u64::from(frame.error_code);
            (QUIC_CRYPTO_ERR_MIN..=QUIC_CRYPTO_ERR_MAX).contains(&code)
        }
        ConnectionError::LocallyClosed
        | ConnectionError::VersionMismatch
        | ConnectionError::ApplicationClosed(_)
        | ConnectionError::Reset
        | ConnectionError::TimedOut
        | ConnectionError::CidsExhausted => false,
    }
}

/// Cached egress route entry eliminating mutex locks and longest-prefix scans on steady-state packets.
struct CachedRoute {
    conn: Connection,
    tx_bytes: Arc<AtomicU64>,
}

pub(crate) fn spawn_accept_loop(pipe: SharedPipeline) -> JoinHandle<()> {
    let rt = pipe.runtime.clone();
    rt.spawn(async move {
        let mut handshakes = JoinSet::new();
        loop {
            // CANCELLATION SAFETY: `pipe.endpoint.accept()` and `handshakes.join_next()` are
            // cancel-safe; neither drops an accepted connection or completed task result when the
            // other branch wins.
            tokio::select! {
                maybe_inc = pipe.endpoint.accept() => {
                    let Some(incoming) = maybe_inc else {
                        break;
                    };
                    let virtual_addr = incoming.remote_address();
                    let (expected_slot_peer, phys_addr) = {
                        let mux_guard = pipe
                            .mux
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        (
                            mux_guard.peer_key_for_virtual(virtual_addr),
                            mux_guard.physical_addr_for_virtual(virtual_addr),
                        )
                    };
                    let Some(initial_expected_peer) = expected_slot_peer else {
                        incoming.ignore();
                        if let Some(addr) = phys_addr {
                            pipe.emit_reject(addr, RejectReason::UnknownPeer);
                        }
                        continue;
                    };
                    if handshakes.len() >= MAX_CONCURRENT_HANDSHAKES
                        || pipe.endpoint.open_connections() >= MAX_CONCURRENT_SERVER_CONNECTIONS
                    {
                        incoming.refuse();
                        continue;
                    }
                    let Ok(connecting) = incoming.accept() else {
                        continue;
                    };
                    let inner_pipe = pipe.clone();
                    let spawn_rt = pipe.runtime.clone();
                    handshakes.spawn_on(
                        complete_inbound_handshake(
                            inner_pipe,
                            connecting,
                            virtual_addr,
                            initial_expected_peer,
                            phys_addr,
                        ),
                        &spawn_rt,
                    );
                }
                Some(_) = handshakes.join_next(), if !handshakes.is_empty() => {}
            }
        }
    })
}

async fn complete_inbound_handshake(
    inner_pipe: SharedPipeline,
    connecting: quinn::Connecting,
    virtual_addr: SocketAddr,
    initial_expected_peer: WgPublicKey,
    phys_addr: Option<SocketAddr>,
) {
    let conn = match connecting.await {
        Ok(conn) => conn,
        Err(err) => {
            if is_tls_cert_rejection(&err) {
                tracing::warn!(
                    peer = %initial_expected_peer,
                    error = %chain(&err),
                    "inbound QUIC mTLS certificate rejected"
                );
                let src_addr = inner_pipe
                    .mux
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .physical_addr_for_virtual(virtual_addr)
                    .or(phys_addr);
                if let Some(addr) = src_addr {
                    inner_pipe.emit_reject(addr, RejectReason::UnknownPeer);
                }
            } else {
                tracing::debug!(error = %chain(&err), "inbound QUIC mTLS handshake failed");
            }
            return;
        }
    };
    let Some(peer_key) = verified_peer_key_of(&conn) else {
        tracing::warn!("inbound QUIC peer certificate lacked hopak peer identity");
        conn.close(VarInt::from_u32(1), b"missing peer identity");
        inner_pipe
            .mux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_pending_handshake(&initial_expected_peer);
        if let Some(addr) = phys_addr {
            inner_pipe.emit_reject(addr, RejectReason::UnknownPeer);
        }
        return;
    };
    // Enforce strict outer-mux-slot to inner-TLS peer channel binding (CRYPTO-02).
    let (current_expected_peer, current_phys) = {
        let mut mux_guard = inner_pipe
            .mux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expected = mux_guard.peer_key_for_virtual(virtual_addr);
        let phys = mux_guard.physical_addr_for_virtual(virtual_addr);
        if peer_key != initial_expected_peer || expected != Some(peer_key) {
            mux_guard.clear_pending_handshake(&initial_expected_peer);
        }
        (expected, phys)
    };
    if peer_key != initial_expected_peer || current_expected_peer != Some(peer_key) {
        tracing::warn!(
            cert_peer = %peer_key,
            slot_peer = %initial_expected_peer,
            "inbound QUIC peer identity mismatched outer mux slot"
        );
        conn.close(VarInt::from_u32(1), b"channel binding mismatch");
        if let Some(addr) = current_phys.or(phys_addr) {
            inner_pipe.emit_reject(addr, RejectReason::UnknownPeer);
        }
        return;
    }
    install_connection(&inner_pipe, peer_key, conn, false);
}

pub(crate) fn spawn_egress_loop(pipe: SharedPipeline, source: EgressSource) -> JoinHandle<()> {
    let rt = pipe.runtime.clone();
    rt.spawn(async move {
        let mut cached_gen = pipe.route_gen.load(Ordering::Acquire);
        let mut route_cache: HashMap<IpAddr, CachedRoute> = HashMap::with_capacity(16);

        match source {
            EgressSource::None => {}
            EgressSource::Memory(mut outbound_rx) => {
                while let Some(first_pkt) = outbound_rx.recv().await {
                    handle_egress_packet(&pipe, &mut cached_gen, &mut route_cache, first_pkt);
                    for _ in 1..EGRESS_BATCH_LIMIT {
                        match outbound_rx.try_recv() {
                            Ok(pkt) => handle_egress_packet(&pipe, &mut cached_gen, &mut route_cache, pkt),
                            Err(_) => break,
                        }
                    }
                }
            }
            EgressSource::Fd { reader, framing } => {
                let buf_len = match framing {
                    Framing::VirtioNetV1 => VIRTIO_READ_BUF_LEN,
                    Framing::Plain | Framing::Utun => READ_BUF_LEN,
                };
                let mut rx_buf = vec![0_u8; buf_len];
                let mut slab_pool = BytesSlabPool::for_tun();
                loop {
                    if reader.readable().await.is_err() {
                        pipe.egress_closed.send_replace(true);
                        break;
                    }
                    let mut burst = 0_usize;
                    while burst < EGRESS_BATCH_LIMIT {
                        match reader.try_read(&mut rx_buf) {
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                            Err(_) | Ok(0) => {
                                pipe.egress_closed.send_replace(true);
                                return;
                            }
                            Ok(n) => {
                                let Some(raw) = rx_buf.get(..n) else {
                                    continue;
                                };
                                match framing {
                                    Framing::Plain => {
                                        if raw.is_empty() {
                                            continue;
                                        }
                                        let pkt = slab_pool.copy_slice(raw);
                                        handle_egress_packet(&pipe, &mut cached_gen, &mut route_cache, pkt);
                                        burst += 1;
                                    }
                                    Framing::Utun => {
                                        let Some(ip) = raw.get(4..) else {
                                            continue;
                                        };
                                        if ip.is_empty() {
                                            continue;
                                        }
                                        let pkt = slab_pool.copy_slice(ip);
                                        handle_egress_packet(&pipe, &mut cached_gen, &mut route_cache, pkt);
                                        burst += 1;
                                    }
                                    Framing::VirtioNetV1 => {
                                        let mut emitted = 0_usize;
                                        decode_virtio_frame_with_pool(raw, &mut slab_pool, &mut |pkt| {
                                            handle_egress_packet(
                                                &pipe,
                                                &mut cached_gen,
                                                &mut route_cache,
                                                pkt,
                                            );
                                            emitted += 1;
                                        });
                                        // Count each segmented IP packet (minimum 1) so one 64 KiB GSO
                                        // super-packet yields promptly to Quinn's send loop rather than
                                        // overflowing `DATAGRAM_SEND_BUF_BYTES` with 32 super-packets.
                                        burst += emitted.max(1);
                                    }
                                }
                            }
                        }
                    }
                    if burst >= EGRESS_BATCH_LIMIT {
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
    })
}

enum EgressSlowAction {
    Send(Connection, Bytes, Arc<AtomicU64>, u64),
    Connect(WgPublicKey),
}

fn handle_egress_packet(
    pipe: &SharedPipeline,
    cached_gen: &mut u64,
    route_cache: &mut HashMap<IpAddr, CachedRoute>,
    packet: Bytes,
) {
    let Some((_src_ip, dst_ip)) = parse_ip_endpoints(&packet) else {
        return;
    };
    let current_gen = pipe.route_gen.load(Ordering::Acquire);
    if current_gen != *cached_gen {
        route_cache.clear();
        *cached_gen = current_gen;
    }

    if let Some(entry) = route_cache.get(&dst_ip) {
        let len = u64::try_from(packet.len()).unwrap_or(0);
        match entry.conn.send_datagram(packet) {
            Ok(()) => {
                entry.tx_bytes.fetch_add(len, Ordering::Relaxed);
                return;
            }
            Err(SendDatagramError::ConnectionLost(_)) => {
                route_cache.remove(&dst_ip);
                // Connection closed before `spawn_peer_reader` bumped `route_gen`; clear stale
                // handle and trigger lazy reconnect without taking `close_reason()` on the hot path.
                let mut guard = pipe
                    .peers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(peer_key) = longest_prefix_peer(&guard, dst_ip) {
                    if let Some(peer) = guard.get_mut(&peer_key)
                        && peer
                            .connection
                            .as_ref()
                            .is_some_and(|c| c.close_reason().is_some())
                    {
                        peer.connection = None;
                        pipe.bump_route_gen();
                    }
                    ensure_connecting(pipe, peer_key, &mut guard);
                }
                return;
            }
            Err(
                SendDatagramError::TooLarge
                | SendDatagramError::Disabled
                | SendDatagramError::UnsupportedByPeer,
            ) => return,
        }
    }

    let action = {
        let mut guard = pipe
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(peer_key) = longest_prefix_peer(&guard, dst_ip) else {
            return;
        };
        let Some(peer) = guard.get_mut(&peer_key) else {
            return;
        };
        if let Some(conn) = peer.connection.as_ref().filter(|c| c.close_reason().is_none()) {
            let len = u64::try_from(packet.len()).unwrap_or(0);
            if route_cache.len() >= MAX_ROUTE_CACHE_ENTRIES {
                route_cache.clear();
            }
            route_cache.insert(
                dst_ip,
                CachedRoute {
                    conn: conn.clone(),
                    tx_bytes: Arc::clone(&peer.tx_bytes),
                },
            );
            EgressSlowAction::Send(conn.clone(), packet, Arc::clone(&peer.tx_bytes), len)
        } else {
            if peer.staged.len() >= MAX_STAGED_PACKETS {
                let _ = peer.staged.pop_front();
            }
            peer.staged.push_back(packet);
            EgressSlowAction::Connect(peer_key)
        }
    };

    match action {
        EgressSlowAction::Send(conn, pkt, tx_counter, len) => {
            if conn.send_datagram(pkt).is_ok() {
                tx_counter.fetch_add(len, Ordering::Relaxed);
            }
        }
        EgressSlowAction::Connect(peer_key) => {
            let mut guard = pipe
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ensure_connecting(pipe, peer_key, &mut guard);
        }
    }
}

fn longest_prefix_peer(peers: &BTreeMap<WgPublicKey, PeerRuntime>, dst: IpAddr) -> Option<WgPublicKey> {
    let mut best: Option<(u8, WgPublicKey)> = None;
    for (key, peer) in peers {
        for net in &peer.allowed_ips {
            if net.contains(dst) {
                let prefix_len = net.prefix_len();
                if best.is_none_or(|(best_len, _)| prefix_len > best_len) {
                    best = Some((prefix_len, *key));
                }
            }
        }
    }
    best.map(|(_, key)| key)
}

pub(crate) fn ensure_connecting(
    pipe: &SharedPipeline,
    peer_key: WgPublicKey,
    guard: &mut BTreeMap<WgPublicKey, PeerRuntime>,
) {
    let (virtual_addr, has_real_endpoint) = {
        let mux_guard = pipe.mux.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            mux_guard.virtual_addr_of(&peer_key),
            mux_guard.endpoint_of(&peer_key).is_some(),
        )
    };
    let (Some(vaddr), true) = (virtual_addr, has_real_endpoint) else {
        return;
    };
    let Some(peer) = guard.get_mut(&peer_key) else {
        return;
    };
    if peer.connecting || peer.connection.is_some() {
        return;
    }
    // Clear any stale inbound handshake source before initiating an outbound dial so our own
    // `ClientHello` Long-Header packet always targets `peer.endpoint`.
    pipe.mux
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear_pending_handshake(&peer_key);
    let server_name = peer_server_name_for(peer_key, pipe.mesh_id);
    let Ok(connecting) = pipe.endpoint.connect(vaddr, &server_name) else {
        return;
    };
    tracing::debug!(peer = %peer_key, "initiating outbound QUIC PQC mTLS handshake");
    peer.connecting = true;
    let task_pipe = pipe.clone();
    peer.connect_task = Some(pipe.runtime.spawn(async move {
        match connecting.await {
            Ok(conn) => {
                if verified_peer_key_of(&conn) != Some(peer_key) {
                    tracing::warn!(peer = %peer_key, "outbound QUIC peer certificate key mismatch");
                    conn.close(VarInt::from_u32(2), b"peer key mismatch");
                    let mut g = task_pipe
                        .peers
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(p) = g.get_mut(&peer_key) {
                        p.connecting = false;
                        p.connect_task = None;
                    }
                    return;
                }
                install_connection(&task_pipe, peer_key, conn, true);
            }
            Err(err) => {
                if is_tls_cert_rejection(&err) {
                    tracing::warn!(
                        peer = %peer_key,
                        error = %chain(&err),
                        "outbound QUIC mTLS certificate rejected"
                    );
                } else {
                    tracing::debug!(
                        peer = %peer_key,
                        error = %chain(&err),
                        "outbound QUIC mTLS handshake did not complete"
                    );
                }
                let mut g = task_pipe
                    .peers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(p) = g.get_mut(&peer_key) {
                    p.connecting = false;
                    p.connect_task = None;
                }
            }
        }
    }));
}

fn install_connection(pipe: &SharedPipeline, peer_key: WgPublicKey, conn: Connection, initiated_by_me: bool) {
    let mut guard = pipe
        .peers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(peer) = guard.get_mut(&peer_key) else {
        conn.close(VarInt::from_u32(0), b"unknown peer");
        return;
    };
    peer.connecting = false;
    peer.connect_task = None;

    // Simultaneous-open tie-breaker: when both sides dialed concurrently (opposite directions),
    // keep the connection whose client has the smaller `WgPublicKey` so both sides converge onto
    // the exact same session. When a peer reconnects in the same direction (e.g. after sleep/wake
    // or reboot while the prior inbound session is still open), the newer mTLS session replaces it.
    if let Some(existing) = &peer.connection
        && existing.close_reason().is_none()
    {
        if peer.connection_initiated_by_me != initiated_by_me {
            let keep_new = if initiated_by_me {
                pipe.local_key < peer_key
            } else {
                peer_key < pipe.local_key
            };
            if !keep_new {
                conn.close(VarInt::from_u32(0), b"duplicate simultaneous open");
                return;
            }
        }
        if let Some(old) = peer.connection.take() {
            old.close(VarInt::from_u32(0), b"superseded by newer session");
        }
    }
    if let Some(handle) = peer.reader_task.take() {
        handle.abort();
    }
    if let Some(handle) = peer.keepalive_task.take() {
        handle.abort();
    }

    let rx_frames = authenticated_rx_frames(&conn.stats());
    let (pending_roam_flag, confirmed_ep) = {
        let mut mux_guard = pipe.mux.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let confirmed_ep =
            mux_guard.on_handshake_complete(peer_key, conn.clone(), !initiated_by_me, rx_frames);
        let flag = mux_guard
            .pending_roam_flag(&peer_key)
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        (flag, confirmed_ep)
    };
    if let Some(endpoint) = confirmed_ep {
        pipe.emit_peer_authenticated(endpoint);
    }

    tracing::info!(
        peer = %peer_key,
        direction = if initiated_by_me { "outbound" } else { "inbound" },
        "QUIC PQC mTLS peer session established"
    );

    peer.handshake_at = Some(Instant::now());
    while let Some(pkt) = peer.staged.pop_front() {
        let len = u64::try_from(pkt.len()).unwrap_or(0);
        if conn.send_datagram(pkt).is_ok() {
            peer.tx_bytes.fetch_add(len, Ordering::Relaxed);
        }
    }

    peer.reader_task = Some(spawn_peer_reader(
        pipe.clone(),
        peer_key,
        conn.clone(),
        pending_roam_flag,
        Arc::clone(&peer.rx_bytes),
        Arc::clone(&peer.allowed_snapshot),
        Arc::clone(&peer.allowed_gen),
    ));

    peer.connection = Some(conn);
    peer.connection_initiated_by_me = initiated_by_me;
    pipe.bump_route_gen();
    rearm_keepalive(&pipe.runtime, peer);
}

/// Non-blocking single-poll drain of an already-queued QUIC datagram for GRO batching.
fn try_read_datagram_now(conn: &Connection) -> Option<Result<Bytes, ConnectionError>> {
    let mut fut = std::pin::pin!(conn.read_datagram());
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(res) => Some(res),
        Poll::Pending => None,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal ingress validation helper avoids per-packet wrapper allocation"
)]
fn validate_ingress_datagram(
    reader_pipe: &SharedPipeline,
    peer_key: WgPublicKey,
    conn: &Connection,
    pending_roam_flag: &AtomicBool,
    rx_counter: &AtomicU64,
    allowed_snapshot: &RwLock<Arc<[IpNet]>>,
    allowed_gen: &AtomicU64,
    local_allowed_gen: &mut u64,
    local_allowed: &mut Arc<[IpNet]>,
    datagram: &[u8],
) -> bool {
    if pending_roam_flag.load(Ordering::Acquire) {
        let rx_frames = authenticated_rx_frames(&conn.stats());
        let outcome = reader_pipe
            .mux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .confirm_authenticated_rx(peer_key, rx_frames);
        if let Some(roamed) = outcome.promoted {
            reader_pipe.emit_peer_authenticated(roamed);
        }
    }

    let Some((src_ip, _dst_ip)) = parse_ip_endpoints(datagram) else {
        return false;
    };
    let current_allowed_gen = allowed_gen.load(Ordering::Acquire);
    if current_allowed_gen != *local_allowed_gen {
        *local_allowed = Arc::clone(
            &allowed_snapshot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        *local_allowed_gen = current_allowed_gen;
    }
    if !local_allowed.iter().any(|net| net.contains(src_ip)) {
        return false;
    }
    let len = u64::try_from(datagram.len()).unwrap_or(0);
    rx_counter.fetch_add(len, Ordering::Relaxed);
    true
}

fn spawn_peer_reader(
    reader_pipe: SharedPipeline,
    peer_key: WgPublicKey,
    conn_for_reader: Connection,
    pending_roam_flag: Arc<AtomicBool>,
    rx_counter: Arc<AtomicU64>,
    allowed_snapshot: Arc<RwLock<Arc<[IpNet]>>>,
    allowed_gen: Arc<AtomicU64>,
) -> JoinHandle<()> {
    let conn_id = conn_for_reader.stable_id();
    let rt = reader_pipe.runtime.clone();
    rt.spawn(async move {
        let mut local_allowed_gen = allowed_gen.load(Ordering::Acquire);
        let mut local_allowed = Arc::clone(
            &allowed_snapshot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );

        if reader_pipe.sink.is_virtio_net_v1() {
            let mut gro = GroCoalescer::new();
            let mut closed = false;
            while let Ok(first) = conn_for_reader.read_datagram().await {
                if validate_ingress_datagram(
                    &reader_pipe,
                    peer_key,
                    &conn_for_reader,
                    &pending_roam_flag,
                    &rx_counter,
                    &allowed_snapshot,
                    &allowed_gen,
                    &mut local_allowed_gen,
                    &mut local_allowed,
                    &first,
                ) {
                    gro.push(&first, &mut |frame| reader_pipe.sink.write_virtio_frame(frame));
                }
                for _ in 1..INGRESS_GRO_BATCH_LIMIT {
                    match try_read_datagram_now(&conn_for_reader) {
                        Some(Ok(datagram)) => {
                            if validate_ingress_datagram(
                                &reader_pipe,
                                peer_key,
                                &conn_for_reader,
                                &pending_roam_flag,
                                &rx_counter,
                                &allowed_snapshot,
                                &allowed_gen,
                                &mut local_allowed_gen,
                                &mut local_allowed,
                                &datagram,
                            ) {
                                gro.push(&datagram, &mut |frame| {
                                    reader_pipe.sink.write_virtio_frame(frame);
                                });
                            }
                        }
                        Some(Err(_)) => {
                            closed = true;
                            break;
                        }
                        None => break,
                    }
                }
                gro.flush_all(&mut |frame| reader_pipe.sink.write_virtio_frame(frame));
                if closed {
                    break;
                }
            }
        } else {
            while let Ok(datagram) = conn_for_reader.read_datagram().await {
                if validate_ingress_datagram(
                    &reader_pipe,
                    peer_key,
                    &conn_for_reader,
                    &pending_roam_flag,
                    &rx_counter,
                    &allowed_snapshot,
                    &allowed_gen,
                    &mut local_allowed_gen,
                    &mut local_allowed,
                    &datagram,
                ) {
                    reader_pipe.sink.write_ip(datagram);
                }
            }
        }
        let mut g = reader_pipe
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(p) = g.get_mut(&peer_key)
            && p.connection.as_ref().is_some_and(|c| c.stable_id() == conn_id)
        {
            p.connection = None;
            reader_pipe.bump_route_gen();
        }
    })
}

pub(crate) fn rearm_keepalive(runtime: &Handle, peer: &mut PeerRuntime) {
    if let Some(handle) = peer.keepalive_task.take() {
        handle.abort();
    }
    if peer.keepalive_s == 0 {
        return;
    }
    let Some(conn) = peer.connection.clone() else {
        return;
    };
    let period = Duration::from_secs(u64::from(peer.keepalive_s));
    peer.keepalive_task = Some(runtime.spawn(async move {
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let _ = ticker.tick().await;
        loop {
            ticker.tick().await;
            if conn.close_reason().is_some() {
                break;
            }
            let _unreliable = conn.send_datagram(Bytes::new());
        }
    }));
}

pub(crate) fn peer_cert_chain_of(conn: &Connection) -> Option<Vec<CertificateDer<'static>>> {
    let any = conn.peer_identity()?;
    let certs = any.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    Some(*certs)
}

fn verified_peer_key_of(conn: &Connection) -> Option<WgPublicKey> {
    let certs = peer_cert_chain_of(conn)?;
    let leaf = certs.first()?;
    let parsed = EndEntityCert::try_from(leaf).ok()?;
    extract_peer_key(&parsed)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{SystemTime, UNIX_EPOCH};

    use hopak_core::defense::DefenseEvent;
    use hopak_core::{DeviceId, DeviceSpec, PeerOp, WgBackend as _};
    use hopak_trust::WgSecretKey;

    use super::*;
    use crate::backend::QuinnBackend;
    use crate::backend::config::{build_endpoint_config, build_quic_configs};
    use crate::certs::{
        CERT_ROTATION_SECS, OwnerCaSigner, build_node_cert_with_seed, derive_participant_spki_from_seed,
        peer_server_name,
    };
    use crate::defense::{DEFAULT_DEFENSE_CHANNEL_CAPACITY, DefenseTelemetryReceiver, FastDropCache};
    use crate::mux::{PeerMuxSocket, TcpFallbackCounters, TcpRxQueue, bind_udp_socket};
    use crate::settings::{
        CaSecretSeed, CertMode, CongestionKind, OwnerCaMaterial, PqKem, PqSig, QuicIdentitySeed,
        QuinnSettings, TcpFallbackMode,
    };
    use crate::verify::AuthorizedPeers;

    fn make_owner_ca_settings(root: &[u8], leaf: Vec<u8>) -> QuinnSettings {
        QuinnSettings {
            cert_mode: CertMode::OwnerCa,
            pq_kem: PqKem::X25519MlKem768,
            pq_sig: PqSig::MlDsa65,
            congestion: CongestionKind::Unconstrained,
            owner_ca: Some(OwnerCaMaterial {
                root_ca_cert_der: root.to_vec(),
                participant_cert_der: leaf,
            }),
            require_three_tier: false,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            ..QuinnSettings::default()
        }
    }

    fn build_rogue_impersonator_endpoint(
        outer_dh_sk: &WgSecretKey,
        spoofed_tls_pk: WgPublicKey,
        spoofed_tls_seed: &QuicIdentitySeed,
        rogue_settings: &QuinnSettings,
        target_pk: WgPublicKey,
        target_udp: SocketAddr,
    ) -> (Endpoint, SocketAddr, SocketAddr) {
        let rogue_bundle =
            build_node_cert_with_seed(spoofed_tls_pk, spoofed_tls_seed, rogue_settings).expect("bundle");
        let rogue_auth = Arc::new(RwLock::new(AuthorizedPeers::new(false)));
        rogue_auth.write().expect("w").upsert(target_pk, None);
        let rogue_client_cfg = build_quic_configs(
            &rogue_bundle,
            rogue_settings,
            Arc::new(RwLock::new(Vec::new())),
            rogue_auth,
            Arc::new(RwLock::new(hopak_proto::PosturePolicy::permissive())),
            1360,
        )
        .expect("rogue quic cfg")
        .client;
        let udp = bind_udp_socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).expect("udp");
        let rogue_local = udp.local_addr().expect("local");
        let rogue_mux = Arc::new(Mutex::new(PeerMuxState::with_tcp_fallback(
            outer_dh_sk,
            TcpFallbackMode::Off,
            Arc::new(TcpFallbackCounters::default()),
        )));
        let vaddr_target = {
            let mut g = rogue_mux.lock().expect("mux");
            g.upsert(target_pk, Some(target_udp));
            g.virtual_addr_of(&target_pk).expect("vaddr target")
        };
        let mux_sock = Arc::new(PeerMuxSocket::new(
            Arc::new(udp),
            rogue_local,
            Arc::clone(&rogue_mux),
            Arc::new(TcpRxQueue::new()),
            FastDropCache::new(),
            None,
        ));
        let mut rogue_ep = Endpoint::new_with_abstract_socket(
            build_endpoint_config().expect("ep cfg"),
            None,
            mux_sock,
            quinn::default_runtime().expect("rt"),
        )
        .expect("rogue ep");
        rogue_ep.set_default_client_config(rogue_client_cfg);
        (rogue_ep, rogue_local, vaddr_target)
    }

    async fn setup_channel_binding_server(
        ca: &OwnerCaSigner,
        root: &[u8],
        now: u64,
        server_secret: &WgSecretKey,
        server_seed: QuicIdentitySeed,
        peers: &[(WgPublicKey, Ipv4Addr)],
    ) -> (QuinnBackend, DefenseTelemetryReceiver, SocketAddr) {
        let server_pub = server_secret.public_key();
        let spki = derive_participant_spki_from_seed(&server_seed, server_pub, PqSig::MlDsa65).expect("spki");
        let cert = ca
            .issue_participant_cert_at(server_pub, &spki, now, CERT_ROTATION_SECS)
            .expect("cert")
            .to_vec();
        let (telemetry, rx_def) = DefenseTelemetry::channel(DEFAULT_DEFENSE_CHANNEL_CAPACITY);
        let (mut srv, _tap) =
            QuinnBackend::open_in_memory(DeviceId::Mesh, make_owner_ca_settings(root, cert)).expect("open");
        srv = srv
            .with_identity_seed(server_seed)
            .with_defense_channel(telemetry);
        srv.configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: WgSecretKey::from_bytes(server_secret.expose_bytes()),
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("cfg");
        let addr = srv.local_udp_addr().expect("addr");
        let ops: Vec<PeerOp> = peers
            .iter()
            .map(|&(key, ip)| PeerOp::Upsert {
                key,
                psk: None,
                allowed_ips: vec![IpNet::host(IpAddr::V4(ip))],
                keepalive_s: 0,
                initial_endpoint: None,
            })
            .collect();
        srv.apply(&ops).await.expect("apply");
        (srv, rx_def, addr)
    }

    #[tokio::test]
    async fn inbound_outer_slot_to_inner_tls_peer_channel_binding_rejects_impersonation() {
        // CRYPTO-02 end-to-end attack test:
        // Rogue Peer C authenticates on outer static-DH slot C (using C's WgSecretKey),
        // but presents Peer B's valid OwnerCa TLS certificate inside the inner QUIC handshake.
        // `spawn_accept_loop` MUST close the connection, emit `RejectReason::UnknownPeer`,
        // and NEVER install a session for Peer B or Peer C.
        let ca = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x77; 32]), PqSig::MlDsa65);
        let root = ca.root_ca_cert_der().expect("root").to_vec();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs()
            .saturating_sub(60);

        let server_secret = WgSecretKey::from_bytes(&[0x11; 32]);
        let victim_secret = WgSecretKey::from_bytes(&[0x22; 32]);
        let rogue_secret = WgSecretKey::from_bytes(&[0x33; 32]);
        let server_pub = server_secret.public_key();
        let victim_pub = victim_secret.public_key();
        let rogue_pub = rogue_secret.public_key();
        let server_seed = QuicIdentitySeed::from_bytes(&[0xA1; 32]);
        let victim_seed = QuicIdentitySeed::from_bytes(&[0xB1; 32]);

        let (mut srv, mut rx_def, addr_srv) = setup_channel_binding_server(
            &ca,
            &root,
            now,
            &server_secret,
            server_seed,
            &[
                (victim_pub, Ipv4Addr::new(100, 64, 0, 2)),
                (rogue_pub, Ipv4Addr::new(100, 64, 0, 3)),
            ],
        )
        .await;

        let spki_vic =
            derive_participant_spki_from_seed(&victim_seed, victim_pub, PqSig::MlDsa65).expect("spki");
        let cert_vic = ca
            .issue_participant_cert_at(victim_pub, &spki_vic, now, CERT_ROTATION_SECS)
            .expect("cert vic")
            .to_vec();
        let rogue_settings = make_owner_ca_settings(&root, cert_vic);
        let (rogue_ep, rogue_local, vaddr_srv) = build_rogue_impersonator_endpoint(
            &rogue_secret,
            victim_pub,
            &victim_seed,
            &rogue_settings,
            server_pub,
            addr_srv,
        );
        srv.apply(&[PeerOp::SetEndpoint {
            key: rogue_pub,
            endpoint: rogue_local,
        }])
        .await
        .expect("set rogue endpoint");

        let connecting = rogue_ep
            .connect(vaddr_srv, &peer_server_name(server_pub))
            .expect("connect");
        if let Ok(conn) = tokio::time::timeout(Duration::from_secs(2), connecting)
            .await
            .expect("handshake finishes or closes")
        {
            let closed = tokio::time::timeout(Duration::from_secs(2), conn.closed())
                .await
                .expect("server MUST close mismatched channel binding connection");
            assert!(
                matches!(closed, ConnectionError::ApplicationClosed(_)),
                "expected ApplicationClosed(channel binding mismatch), got {closed:?}"
            );
        }

        let ev = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let item = rx_def.recv().await.expect("telemetry open");
                if matches!(
                    item,
                    DefenseEvent::Reject {
                        reason: RejectReason::UnknownPeer,
                        ..
                    }
                ) {
                    return item;
                }
            }
        })
        .await
        .expect("channel binding mismatch must emit RejectReason::UnknownPeer");
        assert!(matches!(
            ev,
            DefenseEvent::Reject {
                reason: RejectReason::UnknownPeer,
                ..
            }
        ));
        for peer_stat in srv.snapshot().await.expect("snap") {
            assert_eq!(peer_stat.handshake_age, None, "no session may be installed");
        }
        srv.close().await;
    }
}
