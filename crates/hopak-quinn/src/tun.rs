//! Safe packet I/O side of `hopak-quinn`: OS tunnel descriptors (`Plain` Linux TUN, `Utun` Darwin
//! framing, and `VirtioNetV1` Linux `IFF_VNET_HDR` GSO/GRO framing) via
//! `tokio::net::unix::pipe::Receiver` and in-memory packet taps for tests and Spike S7.

mod gro;
mod virtio;

use std::fs::File;
use std::io::{self, IoSlice, Write as _};
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use bytes::Bytes;
use tokio::net::unix::pipe::Receiver as PipeReceiver;
use tokio::sync::mpsc;

pub use gro::{DEFAULT_MAX_GRO_FLOWS, GRO_MAX_PACKET_LEN, GroCoalescer};
pub use virtio::{
    VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_ECN,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP,
    VIRTIO_NET_HDR_LEN, VirtioNetHdr, decode_virtio_frame, finalize_partial_checksum,
};
pub(crate) use virtio::{VIRTIO_READ_BUF_LEN, decode_virtio_frame_with_pool};

/// Darwin `AF_INET` value in `utun` 4-byte headers.
pub const DARWIN_AF_INET: u8 = 2;
/// Darwin `AF_INET6` value in `utun` 4-byte headers.
pub const DARWIN_AF_INET6: u8 = 30;
/// Maximum packet read slice size for `Plain` and `Utun` framing (accommodates 1420 MTU + 80
/// nesting + 4-byte `utun` header).
pub(crate) const READ_BUF_LEN: usize = 4096;
/// Bounded queue depth of an in-memory packet tap.
pub(crate) const TUN_QUEUE_CAPACITY: usize = 1024;

/// Packet framing on an OS tunnel descriptor (`DESIGN.md` section 11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Bare IPv4/IPv6 packets (`IFF_TUN | IFF_NO_PI` on Linux).
    Plain,
    /// 4-byte big-endian Darwin address family prefix (`utun` on iOS/macOS).
    Utun,
    /// Linux 10-byte `virtio_net_hdr` prefix (`IFF_TUN | IFF_NO_PI | IFF_VNET_HDR`) supporting
    /// pure-Rust TCP GSO segmentation on TUN reads and bounded TCP GRO coalescing on TUN writes.
    VirtioNetV1,
}

impl Framing {
    /// Returns the native framing for the target operating system.
    pub const fn native() -> Self {
        if cfg!(any(target_os = "ios", target_os = "macos")) {
            Self::Utun
        } else {
            Self::Plain
        }
    }
}

/// Computes the 4-byte Darwin `utun` header from the IP version nibble of `packet`.
pub fn utun_header(packet: &[u8]) -> Option<[u8; 4]> {
    match packet.first()? >> 4 {
        4 => Some([0, 0, 0, DARWIN_AF_INET]),
        6 => Some([0, 0, 0, DARWIN_AF_INET6]),
        _ => None,
    }
}

/// Parses both the source and destination IP addresses of a valid IPv4 or IPv6 packet.
pub fn parse_ip_endpoints(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let src: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
            let dst: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            Some((IpAddr::from(src), IpAddr::from(dst)))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let src: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
            let dst: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            Some((IpAddr::from(src), IpAddr::from(dst)))
        }
        _ => None,
    }
}

/// Callback opening a platform TUN interface `(ifname, mtu)` and returning its `OwnedFd`.
pub type TunOpener = Arc<dyn Fn(&'static str, u16) -> io::Result<(OwnedFd, Framing)> + Send + Sync>;

/// Caller-facing handle to inject outbound L3 IP packets and read decrypted inbound L3 IP packets when
/// [`crate::QuinnBackend`] runs in memory without an OS TUN interface.
#[derive(Debug)]
pub struct PacketTap {
    tx_outbound: mpsc::Sender<Bytes>,
    rx_inbound: mpsc::Receiver<Bytes>,
}

impl PacketTap {
    /// Injects an outbound IP packet into the tunnel (as if the kernel routed it to `hpk0`).
    ///
    /// # Errors
    ///
    /// Returns an error if the backend was dropped.
    pub async fn send_ip(&self, packet: Bytes) -> Result<(), mpsc::error::SendError<Bytes>> {
        self.tx_outbound.send(packet).await
    }

    /// Non-blocking try-send for high-rate benchmark loops.
    ///
    /// # Errors
    ///
    /// Returns [`mpsc::error::TrySendError`] if the bounded queue is full or closed.
    pub fn try_send_ip(&self, packet: Bytes) -> Result<(), mpsc::error::TrySendError<Bytes>> {
        self.tx_outbound.try_send(packet)
    }

    /// Awaits the next decrypted inbound IP packet emerging from the tunnel.
    pub async fn recv_ip(&mut self) -> Option<Bytes> {
        self.rx_inbound.recv().await
    }

    /// Non-blocking try-receive for batch-draining decrypted inbound packets.
    ///
    /// # Errors
    ///
    /// Returns [`mpsc::error::TryRecvError`] if no packet is immediately queued or the channel closed.
    pub fn try_recv_ip(&mut self) -> Result<Bytes, mpsc::error::TryRecvError> {
        self.rx_inbound.try_recv()
    }
}

pub(crate) fn memory_pair() -> (PacketTap, TunEndpoint) {
    let (tx_out, rx_out) = mpsc::channel(TUN_QUEUE_CAPACITY);
    let (tx_in, rx_in) = mpsc::channel(TUN_QUEUE_CAPACITY);
    (
        PacketTap {
            tx_outbound: tx_out,
            rx_inbound: rx_in,
        },
        TunEndpoint::Memory {
            rx_outbound: rx_out,
            tx_inbound: tx_in,
        },
    )
}

pub(crate) enum TunEndpoint {
    Memory {
        rx_outbound: mpsc::Receiver<Bytes>,
        tx_inbound: mpsc::Sender<Bytes>,
    },
    Fd {
        reader: PipeReceiver,
        writer: Arc<File>,
        framing: Framing,
    },
}

/// Splits an OS tunnel [`OwnedFd`] into a non-blocking async reader and writer handle.
pub(crate) fn open_fd_endpoint(fd: OwnedFd, framing: Framing) -> io::Result<TunEndpoint> {
    rustix::io::ioctl_fionbio(&fd, true).map_err(io::Error::from)?;
    let write_fd = fd.try_clone()?;
    let reader = PipeReceiver::from_owned_fd_unchecked(fd)?;
    Ok(TunEndpoint::Fd {
        reader,
        writer: Arc::new(File::from(write_fd)),
        framing,
    })
}

#[derive(Clone)]
pub(crate) enum PacketSink {
    None,
    Memory(mpsc::Sender<Bytes>),
    Fd { writer: Arc<File>, framing: Framing },
}

impl PacketSink {
    pub(crate) const fn is_virtio_net_v1(&self) -> bool {
        matches!(
            self,
            Self::Fd {
                framing: Framing::VirtioNetV1,
                ..
            }
        )
    }

    /// Writes a pre-framed `[virtio_net_hdr(10B) || IP packet]` buffer in a single `write()` call.
    pub(crate) fn write_virtio_frame(&self, frame: &[u8]) {
        if let Self::Fd { writer, .. } = self {
            let mut file: &File = writer.as_ref();
            let _best_effort = file.write(frame);
        }
    }

    /// Writes a decrypted IP packet without blocking (`DESIGN.md` section 5.5: drop on `WouldBlock`).
    pub(crate) fn write_ip(&self, packet: Bytes) {
        match self {
            Self::None => {}
            Self::Memory(tx) => {
                let _drop_on_full = tx.try_send(packet);
            }
            Self::Fd { writer, framing } => {
                let mut file: &File = writer.as_ref();
                match framing {
                    Framing::Plain => {
                        let _best_effort = file.write(&packet);
                    }
                    Framing::Utun => {
                        if let Some(hdr) = utun_header(&packet) {
                            let _best_effort =
                                file.write_vectored(&[IoSlice::new(&hdr), IoSlice::new(&packet)]);
                        }
                    }
                    Framing::VirtioNetV1 => {
                        let hdr = [0_u8; VIRTIO_NET_HDR_LEN];
                        let _best_effort = file.write_vectored(&[IoSlice::new(&hdr), IoSlice::new(&packet)]);
                    }
                }
            }
        }
    }
}

/// Outbound packet source feeding [`crate::backend`]'s egress loop directly without an extra task hop.
pub(crate) enum EgressSource {
    None,
    Memory(mpsc::Receiver<Bytes>),
    Fd { reader: PipeReceiver, framing: Framing },
}
