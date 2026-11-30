//! The UDP side of the engine: GotaTun's `UdpTransportFactory` over one dual-stack socket that the engine
//! owns and can replace (DESIGN.md sections 5.3 and 5.5).
//!
//! The socket sits in a slot (a `watch` channel). GotaTun binds through the factory when the device comes up
//! and at every resume; the engine can also swap in a fresh socket on a network change without GotaTun
//! noticing, which keeps the sessions (the hub's kernel roams to the new source on the next authenticated
//! packet). The receiver follows the slot, so a swap takes effect at once.
//!
//! The rules GotaTun imposes, read from its 0.10.3 source:
//! - Any error from `UdpRecv` ends the device's receive task for good, so receive errors are counted, paced
//!   by a short pause and swallowed. Only a dropped slot, which means the engine is going away, ends it.
//! - Sends must not wait: GotaTun's receive loop holds the device lock while it sends. A send that would
//!   block is dropped and counted. Sends bypass tokio's write readiness (see `UdpTx::send_now`).
//! - A re-bind asks for the port of the first bind. The previous socket can still be held by a task GotaTun
//!   aborted but has not dropped yet, so a busy port falls back to a fresh ephemeral one.
//! - IPv4 destinations go out v4-mapped on the dual-stack socket, and v4-mapped sources come back as plain
//!   IPv4, the one form used for comparison (section 5.3).
//!
//! Received datagrams are copied into packets of their own size instead of GotaTun's pooled 4 KiB buffers
//! (spike S5, RESULTS.md section 7.4). GotaTun queues up to 4000 received datagrams before it decrypts them,
//! whatever their size; with pooled buffers a flood towards the phone held 16 to 26 MiB of the extension's
//! 50 MiB, and the pool kept 16 MiB until the next resume. The price is one allocation and one copy per
//! datagram, which GotaTun pays on its own send path anyway. Datagrams that cannot be WireGuard (wrong type
//! byte, wrong length for a handshake message) are dropped before they enter that queue: anyone who can
//! reach the socket can send them, and GotaTun queues before it authenticates.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::sync::watch;

use crate::config::canonical_ip;

/// How long the receiver pauses after a receive error, so a lasting error cannot spin a worker.
const RECV_ERROR_PAUSE: Duration = Duration::from_millis(10);

/// The receive buffer, larger than any WireGuard datagram the gateway sends (its MTU is at most 1420, plus
/// 32 bytes of header and tag). A datagram that fills it was probably truncated and is dropped.
const RECV_BUFFER: usize = 4096;

/// Whether a datagram has the shape of a WireGuard message: a known type, three zero bytes, and the fixed
/// length of its handshake type or at least the 32 bytes of an empty data message (a keepalive).
pub(crate) fn is_wireguard(datagram: &[u8]) -> bool {
    match datagram {
        [kind, 0, 0, 0, ..] => match kind {
            1 => datagram.len() == 148,
            2 => datagram.len() == 92,
            3 => datagram.len() == 64,
            4 => datagram.len() >= 32,
            _ => false,
        },
        _ => false,
    }
}

/// Counters of the UDP side; only drops and errors are counted.
#[derive(Debug, Default)]
pub(crate) struct UdpCounters {
    /// Datagrams dropped because the send would have blocked or no socket was bound.
    pub(crate) send_dropped: AtomicU64,
    /// Send errors other than "would block" (no route while the network changes, and the like).
    pub(crate) send_errors: AtomicU64,
    /// Receive errors, swallowed.
    pub(crate) recv_errors: AtomicU64,
    /// Datagrams dropped on receipt because they cannot be WireGuard.
    pub(crate) recv_invalid: AtomicU64,
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// One bound socket.
#[derive(Debug)]
struct Bound {
    socket: tokio::net::UdpSocket,
    /// An IPv6 socket with `IPV6_V6ONLY` off; false for the IPv4-only fallback.
    dual_stack: bool,
    local: SocketAddr,
    /// When the socket was bound; the engine holds back a swap of a socket this fresh.
    since: Instant,
}

impl Bound {
    /// The destination as this socket can send to it, or `None` when it cannot (IPv6 on an IPv4 socket).
    fn destination(&self, dest: SocketAddr) -> Option<SocketAddr> {
        let ip = canonical_ip(dest.ip());
        match (ip, self.dual_stack) {
            (IpAddr::V4(v4), true) => Some(SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), dest.port())),
            (IpAddr::V4(_), false) | (IpAddr::V6(_), true) => Some(SocketAddr::new(ip, dest.port())),
            (IpAddr::V6(_), false) => None,
        }
    }
}

/// Binds a non-blocking UDP socket on all addresses: dual-stack `[::]` where IPv6 exists, else `0.0.0.0`.
/// A busy `port` falls back to an ephemeral one. Must run inside the runtime.
fn bind_socket(port: u16) -> io::Result<Bound> {
    let open = |domain: Domain, port: u16| -> io::Result<Socket> {
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if domain == Domain::IPV6 {
            socket.set_only_v6(false)?;
        }
        socket.set_nonblocking(true)?;
        let any: IpAddr = if domain == Domain::IPV6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        socket.bind(&SocketAddr::new(any, port).into())?;
        Ok(socket)
    };
    let with_fallback = |domain: Domain| match open(domain, port) {
        Err(err) if port != 0 && err.kind() == io::ErrorKind::AddrInUse => open(domain, 0),
        other => other,
    };
    let (socket, dual_stack) = match with_fallback(Domain::IPV6) {
        Ok(socket) => (socket, true),
        Err(err)
            if matches!(err.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL))
                || err.kind() == io::ErrorKind::AddrNotAvailable =>
        {
            (with_fallback(Domain::IPV4)?, false)
        }
        Err(err) => return Err(err),
    };
    let socket = tokio::net::UdpSocket::from_std(socket.into())?;
    let local = socket.local_addr()?;
    Ok(Bound {
        socket,
        dual_stack,
        local,
        since: Instant::now(),
    })
}

/// The slot that holds the current socket, shared by the engine, the factory and every handle.
#[derive(Debug)]
pub(crate) struct UdpSlot {
    current: watch::Sender<Option<Arc<Bound>>>,
    pub(crate) counters: Arc<UdpCounters>,
    /// Tests only: this many binds fail, so the engine's recovery from a failed resume can be exercised.
    #[cfg(test)]
    pub(crate) fail_binds: std::sync::atomic::AtomicU32,
}

impl UdpSlot {
    pub(crate) fn new(counters: Arc<UdpCounters>) -> Arc<UdpSlot> {
        Arc::new(UdpSlot {
            current: watch::Sender::new(None),
            counters,
            #[cfg(test)]
            fail_binds: std::sync::atomic::AtomicU32::new(0),
        })
    }

    /// Binds a fresh socket on `port` (or an ephemeral one) and puts it in the slot; the previous socket
    /// closes when the last handle lets go of it. Returns the new local address.
    pub(crate) fn rebind(&self, port: u16) -> io::Result<SocketAddr> {
        #[cfg(test)]
        {
            // Tests set the count while the engine is quiet; a plain load and store is enough.
            let left = self.fail_binds.load(Ordering::Relaxed);
            if left > 0 {
                self.fail_binds.store(left - 1, Ordering::Relaxed);
                return Err(io::Error::other("bind failure injected by a test"));
            }
        }
        let bound = bind_socket(port)?;
        let local = bound.local;
        self.current.send_replace(Some(Arc::new(bound)));
        Ok(local)
    }

    /// Empties the slot, so that no socket of ours stays open while the device is suspended.
    pub(crate) fn clear(&self) {
        self.current.send_replace(None);
    }

    /// The current socket's port.
    pub(crate) fn local_port(&self) -> Option<u16> {
        self.current.borrow().as_ref().map(|bound| bound.local.port())
    }

    /// How long ago the current socket was bound; `None` without one.
    pub(crate) fn bound_for(&self) -> Option<Duration> {
        self.current.borrow().as_ref().map(|bound| bound.since.elapsed())
    }
}

/// GotaTun's `UdpTransportFactory`: each bind puts a fresh socket in the slot.
#[derive(Debug)]
pub(crate) struct UdpFactory {
    slot: Arc<UdpSlot>,
}

impl UdpFactory {
    pub(crate) fn new(slot: Arc<UdpSlot>) -> UdpFactory {
        UdpFactory { slot }
    }
}

impl UdpTransportFactory for UdpFactory {
    type Send = UdpTx;
    type Recv = UdpRx;

    fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> impl Future<Output = io::Result<(UdpTx, UdpRx)>> + Send {
        // GotaTun's trait returns a future; binding never waits.
        std::future::ready(self.bind_now(params.port))
    }
}

impl UdpFactory {
    fn bind_now(&self, port: u16) -> io::Result<(UdpTx, UdpRx)> {
        // GotaTun always asks for all addresses (`addr: None`); the port is its remembered one.
        self.slot.rebind(port)?;
        let tx = UdpTx {
            current: self.slot.current.subscribe(),
            counters: Arc::clone(&self.slot.counters),
        };
        let rx = UdpRx {
            current: self.slot.current.subscribe(),
            counters: Arc::clone(&self.slot.counters),
            buffer: vec![0; RECV_BUFFER].into_boxed_slice(),
        };
        Ok((tx, rx))
    }
}

/// GotaTun's `UdpSend` over the slot's current socket.
#[derive(Debug, Clone)]
pub(crate) struct UdpTx {
    current: watch::Receiver<Option<Arc<Bound>>>,
    counters: Arc<UdpCounters>,
}

impl UdpSend for UdpTx {
    type SendManyBuf = ();

    fn send_to(
        &self,
        packet: Packet,
        destination: SocketAddr,
    ) -> impl Future<Output = io::Result<()>> + Send {
        // GotaTun's trait returns a future; a send never waits.
        self.send_now(&packet, destination);
        std::future::ready(Ok(()))
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(self.current.borrow().as_ref().map(|bound| bound.local))
    }
}

impl UdpTx {
    /// Sends one datagram or counts why not; errors stay here, as GotaTun would only trace them.
    fn send_now(&self, packet: &[u8], destination: SocketAddr) {
        // Clone the handle out so the watch's lock is not held across the system call.
        let bound = self.current.borrow().clone();
        let Some(bound) = bound else {
            bump(&self.counters.send_dropped);
            return;
        };
        let Some(destination) = bound.destination(destination) else {
            bump(&self.counters.send_errors);
            return;
        };
        // The send goes to the socket itself, not through tokio's `try_send_to`: tokio answers "would
        // block" without trying until its reactor has seen the socket's first writable event, which on a
        // freshly bound socket under load can take long enough to lose the handshake initiation of a
        // resume or the keepalive after a swap. The socket is non-blocking, so only a full send buffer
        // blocks, and the engine never waits for tokio's write readiness anyway.
        match SockRef::from(&bound.socket).send_to(packet, &destination.into()) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => bump(&self.counters.send_dropped),
            // Errors while the network changes (no route, network down) are the network's state, not the
            // device's: GotaTun only traces them, and a retry is the next timer tick.
            Err(_) => bump(&self.counters.send_errors),
        }
    }
}

/// GotaTun's `UdpRecv` over the slot's current socket.
#[derive(Debug)]
pub(crate) struct UdpRx {
    current: watch::Receiver<Option<Arc<Bound>>>,
    counters: Arc<UdpCounters>,
    /// Each datagram is received here and copied into a packet of its own size (see the module docs).
    buffer: Box<[u8]>,
}

impl UdpRecv for UdpRx {
    type RecvManyBuf = ();

    /// Ignores GotaTun's pool: a pooled buffer is 4 KiB whatever the datagram's size.
    async fn recv_from(&mut self, _pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        let closed = || io::Error::new(io::ErrorKind::BrokenPipe, "the engine dropped its UDP slot");
        loop {
            let bound = self.current.borrow_and_update().clone();
            let Some(bound) = bound else {
                // No socket while suspended; wait for the next one.
                self.current.changed().await.map_err(|_| closed())?;
                continue;
            };
            // Both branches are cancel-safe: tokio's `recv_from` and `changed`.
            tokio::select! {
                received = bound.socket.recv_from(&mut self.buffer) => {
                    let Ok((len, source)) = received else {
                        bump(&self.counters.recv_errors);
                        tokio::time::sleep(RECV_ERROR_PAUSE).await;
                        continue;
                    };
                    match self.buffer.get(..len) {
                        Some(datagram) if len < RECV_BUFFER && is_wireguard(datagram) => {
                            let source = SocketAddr::new(canonical_ip(source.ip()), source.port());
                            return Ok((Packet::copy_from(datagram), source));
                        }
                        _ => bump(&self.counters.recv_invalid),
                    }
                }
                changed = self.current.changed() => changed.map_err(|_| closed())?,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An empty data message (a keepalive) with a counter of `n`: the shortest WireGuard datagram.
    fn keepalive(n: u8) -> [u8; 32] {
        let mut d = [0_u8; 32];
        d[0] = 4;
        d[8] = n;
        d
    }

    #[tokio::test]
    async fn the_socket_is_dual_stack_and_addresses_are_canonical() {
        let slot = UdpSlot::new(Arc::new(UdpCounters::default()));
        let mut factory = UdpFactory::new(Arc::clone(&slot));
        let params = UdpTransportFactoryParams {
            addr: None,
            port: 0,
            fwmark: None,
        };
        let (tx, mut rx) = factory.bind(&params).await.unwrap();
        let port = tx.local_addr().unwrap().unwrap().port();
        assert_ne!(port, 0);
        assert_eq!(slot.local_port(), Some(port));

        // An IPv4 peer reaches the dual-stack socket and is reported as plain IPv4.
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.send_to(&keepalive(1), ("127.0.0.1", port)).unwrap();
        let mut pool = PacketBufPool::new(4);
        let (packet, source) = rx.recv_from(&mut pool).await.unwrap();
        assert_eq!(&*packet, keepalive(1));
        assert_eq!(source, peer.local_addr().unwrap());

        // And a plain IPv4 destination works for sending.
        tx.send_to(Packet::copy_from(b"back".as_slice()), source)
            .await
            .unwrap();
        let mut buf = [0_u8; 16];
        let (n, from) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"back");
        assert_eq!(from.port(), port);

        // A swap moves both handles to the new socket.
        let new = slot.rebind(0).unwrap();
        assert_ne!(new.port(), port);
        peer.send_to(&keepalive(2), ("127.0.0.1", new.port())).unwrap();
        let (packet, _) = tokio::time::timeout(Duration::from_secs(2), rx.recv_from(&mut pool))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&*packet, keepalive(2));
        assert_eq!(tx.local_addr().unwrap().unwrap().port(), new.port());

        // A rebind to the port still held by a handle falls back to a fresh port.
        let held = Arc::clone(slot.current.borrow().as_ref().unwrap());
        let next = slot.rebind(new.port()).unwrap();
        assert_ne!(next.port(), new.port());
        drop(held);

        // Without a socket, sends are dropped and counted, not errors.
        slot.clear();
        tx.send_to(Packet::copy_from(b"x".as_slice()), source)
            .await
            .unwrap();
        assert_eq!(slot.counters.send_dropped.load(Ordering::Relaxed), 1);
    }

    /// Regression (spike S5, memory under a flood, and review of the engine): a received datagram took one
    /// of GotaTun's pooled 4 KiB buffers whatever its size, and GotaTun queues 4000 of them. It now gets a
    /// buffer of its own size, and what cannot be WireGuard is dropped before GotaTun queues it.
    #[tokio::test]
    async fn received_datagrams_are_exact_size_and_wireguard_shaped() {
        assert!(is_wireguard(&keepalive(0)));
        let mut initiation = [0_u8; 148];
        initiation[0] = 1;
        assert!(is_wireguard(&initiation));
        assert!(
            !is_wireguard(&initiation[..147]),
            "a handshake message has a fixed length"
        );
        assert!(!is_wireguard(&keepalive(0)[..31]), "shorter than a keepalive");
        let mut reserved = keepalive(0);
        reserved[1] = 1;
        assert!(!is_wireguard(&reserved), "the reserved bytes are zero");
        assert!(!is_wireguard(&[5, 0, 0, 0, 0, 0, 0, 0]), "no type 5");

        let slot = UdpSlot::new(Arc::new(UdpCounters::default()));
        let mut factory = UdpFactory::new(Arc::clone(&slot));
        let params = UdpTransportFactoryParams {
            addr: None,
            port: 0,
            fwmark: None,
        };
        let (_tx, mut rx) = factory.bind(&params).await.unwrap();
        let port = slot.local_port().unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.send_to(b"hello", ("127.0.0.1", port)).unwrap();
        // Shaped like a data message but longer than the buffer: it would arrive truncated.
        let mut long = vec![0_u8; RECV_BUFFER + 10];
        long[0] = 4;
        peer.send_to(&long, ("127.0.0.1", port)).unwrap();
        let mut data = vec![0_u8; 1312];
        data[0] = 4;
        peer.send_to(&data, ("127.0.0.1", port)).unwrap();
        let mut pool = PacketBufPool::new(4);
        let (mut packet, _) = tokio::time::timeout(Duration::from_secs(2), rx.recv_from(&mut pool))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.len(), 1312);
        assert!(
            packet.buf_mut().capacity() < 2048,
            "an exact-size buffer, not a pooled one"
        );
        assert_eq!(slot.counters.recv_invalid.load(Ordering::Relaxed), 2);
    }

    /// Regression (spike S5, wake under a flood): the first datagram on a freshly bound socket, sent before
    /// the runtime's reactor has run, must leave. tokio's `try_send_to` reports "would block" until the
    /// reactor has seen the socket's first writable event, so the handshake initiation sent right after a
    /// resume was dropped whenever both workers were busy, and the handshake waited 5 s for its retry. The
    /// current-thread runtime of this test does not poll the reactor between the binds and the sends.
    #[tokio::test]
    async fn a_fresh_socket_sends_before_the_reactor_has_run() {
        let slot = UdpSlot::new(Arc::new(UdpCounters::default()));
        let mut factory = UdpFactory::new(Arc::clone(&slot));
        let params = UdpTransportFactoryParams {
            addr: None,
            port: 0,
            fwmark: None,
        };
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let to = peer.local_addr().unwrap();
        let (tx, _rx) = factory.bind(&params).await.unwrap();
        tx.send_to(Packet::copy_from(b"first".as_slice()), to)
            .await
            .unwrap();
        // The same after a swap, the network-change path.
        slot.rebind(0).unwrap();
        tx.send_to(Packet::copy_from(b"after swap".as_slice()), to)
            .await
            .unwrap();
        let mut buf = [0_u8; 16];
        let n = peer.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"first");
        let n = peer.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"after swap");
        assert_eq!(slot.counters.send_dropped.load(Ordering::Relaxed), 0);
    }
}
