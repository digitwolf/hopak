//! The agent's transports to its peers (DESIGN.md sections 4.3, 10.3 and 13.4, decision-log rows 119 and
//! 129): the in-band socket on UDP 8766 that carries `Head`, the listener of the sync port, and the
//! streams the agent opens to other agents' sync ports.
//!
//! All three live on the node's app IPv6 address. The in-band socket is bound to `[app]:8766`, so that a
//! datagram leaves from port 8766, as the filter of the receiving node wants it (section 8.3), and one
//! socket serves both directions. The listener is bound to `[app]:sync_port`, never to a wildcard address.
//! A sync stream leaves from the app address, so that the peer's filter admits it and the peer knows the
//! node by its source. In the daemon each is bound to `wgm0` (`SO_BINDTODEVICE`) once an apply left the
//! netmap there: what arrives through another interface never reaches them, and what they send leaves
//! through the tunnel or not at all.
//!
//! # The seam
//!
//! [`PeerNet`] opens the three: [`KernelPeers`] in the daemon, and in-process transports in the tests and
//! the simulator, given to [`Agent::with_peer_net`](crate::Agent::with_peer_net). It is a port of its own
//! beside [`Connector`](crate::Connector), so that every connector the tests and the simulator have keeps
//! compiling unchanged. An agent built with [`Agent::new`](crate::Agent::new) or
//! [`Agent::with_connector`](crate::Agent::with_connector) uses [`KernelPeers`] and binds only after an
//! apply of its devices; without devices it binds nothing, so no test of an agent without devices opens a
//! socket on this host's ports 8766 or 8767. An agent given a transport with `with_peer_net` binds as soon
//! as it holds a netmap, to no device.

use std::fmt;
use std::fs::File;
use std::future::Future;
use std::io::{self, Read};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::OwnedFd;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use wgmesh_proto::{NodeId, chain};

use crate::handover::Holder;

/// The backlog of the sync listener.
const BACKLOG: u32 = 128;
/// The kernel's table of the UDP sockets over IPv6 of the agent's network namespace.
const UDP6_TABLE: &str = "/proc/net/udp6";
/// The most of that table the agent reads: far more than a host with thousands of sockets writes.
const MAX_TABLE: u64 = 16 * 1024 * 1024;

/// Where a sync stream goes: from this node's app IPv6 address to a peer's app IPv6 address and the
/// roster's `sync_port` (DESIGN.md section 4.3), through `device` when one is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncTarget {
    peer: NodeId,
    source: Ipv6Addr,
    destination: SocketAddrV6,
    device: Option<&'static str>,
}

impl SyncTarget {
    /// The stream to `peer` at `destination`, from `source`, through `device`.
    pub(crate) const fn new(
        peer: NodeId,
        source: Ipv6Addr,
        destination: SocketAddrV6,
        device: Option<&'static str>,
    ) -> Self {
        Self {
            peer,
            source,
            destination,
            device,
        }
    }

    /// The peer.
    #[inline]
    pub const fn peer(&self) -> NodeId {
        self.peer
    }

    /// This node's app IPv6 address, which the stream leaves from: the peer's filter admits the sync port
    /// from member peers' app addresses alone, and knows the client by it (section 8.3).
    #[inline]
    pub const fn source(&self) -> Ipv6Addr {
        self.source
    }

    /// The peer's app IPv6 address and the sync port.
    #[inline]
    pub const fn destination(&self) -> SocketAddrV6 {
        self.destination
    }

    /// The device the stream is bound to: `wgm0` in the daemon, none for a transport a test gave.
    #[inline]
    pub const fn device(&self) -> Option<&'static str> {
        self.device
    }
}

/// The in-band socket: datagrams of at most 512 bytes between app addresses, port 8766 on both sides.
pub trait InBandSocket: Send + 'static {
    /// The next datagram, into `buf`, and where it came from. A datagram longer than `buf` comes cut to its
    /// length. Cancel-safe: a future dropped before it is ready has taken nothing.
    fn recv_from(&mut self, buf: &mut [u8])
    -> impl Future<Output = io::Result<(usize, SocketAddrV6)>> + Send;

    /// Sends one datagram without waiting. A datagram the socket cannot take now is an error, and lost, as
    /// a datagram on the wire may be.
    fn send_to(&self, datagram: &[u8], to: SocketAddrV6) -> io::Result<()>;
}

/// The listener of the sync port.
pub trait SyncListener: Send + 'static {
    /// The stream an accepted connection gives.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// The next connection, and the address it comes from. Cancel-safe: a future dropped before it is
    /// ready has accepted nothing.
    fn accept(&mut self) -> impl Future<Output = io::Result<(Self::Stream, SocketAddrV6)>> + Send;
}

/// Opens the agent's transports to its peers (see the [module documentation](self)).
///
/// It is a trait because it has two real implementations, [`KernelPeers`] and the in-process network of the
/// tests and the simulator; the agent uses it as a generic, never as a trait object.
pub trait PeerNet: Send + 'static {
    /// The in-band socket.
    type InBand: InBandSocket;
    /// A sync stream, either way.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    /// The sync listener.
    type Listener: SyncListener<Stream = Self::Stream>;

    /// Binds the in-band socket at `at`, bound to `device` when one is named. Called on the agent's
    /// runtime.
    ///
    /// # Errors
    ///
    /// The bind's: `AddrNotAvailable` while the address is not on the host yet, which the agent tries again
    /// after 2 s.
    fn bind_in_band(&self, at: SocketAddrV6, device: Option<&'static str>) -> io::Result<Self::InBand>;

    /// Binds and listens on `at`, bound to `device` when one is named. Called on the agent's runtime.
    ///
    /// # Errors
    ///
    /// The bind's: `AddrInUse` when another socket holds the port, which the agent reports with its holder
    /// and tries again at each rebuild; `AddrNotAvailable` as for [`Self::bind_in_band`].
    fn listen_sync(&self, at: SocketAddrV6, device: Option<&'static str>) -> io::Result<Self::Listener>;

    /// Opens a sync stream to `target`. The future owns what it needs; the agent gives it 10 s.
    fn connect_sync(
        &self,
        target: &SyncTarget,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send + 'static;
}

/// The daemon's transports: kernel sockets on the app address, bound to the device the agent names.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelPeers;

/// The daemon's in-band socket: a UDP socket on `[app]:8766`.
#[derive(Debug)]
pub struct KernelInBand(UdpSocket);

/// The daemon's sync listener: a TCP listener on `[app]:sync_port`.
#[derive(Debug)]
pub struct KernelSyncListener(TcpListener);

impl PeerNet for KernelPeers {
    type InBand = KernelInBand;
    type Stream = TcpStream;
    type Listener = KernelSyncListener;

    fn bind_in_band(&self, at: SocketAddrV6, device: Option<&'static str>) -> io::Result<KernelInBand> {
        // The device is set before the bind, so that no datagram through another interface is ever
        // queued: a socket of rustix, handed to std and then to Tokio, which sets the device.
        let fd = datagram_socket(Some(rustix::net::ipproto::UDP))?;
        let socket = std::net::UdpSocket::from(fd);
        socket.set_nonblocking(true)?;
        let socket = UdpSocket::from_std(socket)?;
        if let Some(device) = device {
            socket.bind_device(Some(device.as_bytes()))?;
        }
        rustix::net::bind(&socket, &SocketAddr::V6(at))?;
        Ok(KernelInBand(socket))
    }

    fn listen_sync(&self, at: SocketAddrV6, device: Option<&'static str>) -> io::Result<KernelSyncListener> {
        // As the control listener (`handover`): the device before the bind, and `SO_REUSEADDR`, so that
        // connections of an earlier listener in `TIME_WAIT` do not make the port look in use.
        let socket = TcpSocket::new_v6()?;
        socket.set_reuseaddr(true)?;
        if let Some(device) = device {
            socket.bind_device(Some(device.as_bytes()))?;
        }
        socket.bind(SocketAddr::V6(at))?;
        Ok(KernelSyncListener(socket.listen(BACKLOG)?))
    }

    fn connect_sync(
        &self,
        target: &SyncTarget,
    ) -> impl Future<Output = io::Result<TcpStream>> + Send + 'static {
        let target = *target;
        async move {
            let socket = TcpSocket::new_v6()?;
            if let Some(device) = target.device() {
                socket.bind_device(Some(device.as_bytes()))?;
            }
            socket.bind(SocketAddr::V6(SocketAddrV6::new(target.source(), 0, 0, 0)))?;
            let stream = socket.connect(SocketAddr::V6(target.destination())).await?;
            stream.set_nodelay(true)?;
            Ok(stream)
        }
    }
}

impl InBandSocket for KernelInBand {
    async fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddrV6)> {
        let (len, from) = self.0.recv_from(buf).await?;
        match from {
            SocketAddr::V6(from) => Ok((len, from)),
            SocketAddr::V4(_) => Err(io::Error::new(io::ErrorKind::InvalidData, NotIpv6)),
        }
    }

    fn send_to(&self, datagram: &[u8], to: SocketAddrV6) -> io::Result<()> {
        // Straight to the non-blocking socket: Tokio's `try_send_to` refuses a send as "would block" until
        // its reactor has polled the socket once, which would lose the head sent at once after the bind
        // (decision-log row 125 met the same in the spoke engine). A full send buffer is still an error.
        rustix::net::sendto(
            &self.0,
            datagram,
            rustix::net::SendFlags::empty(),
            &SocketAddr::V6(to),
        )?;
        Ok(())
    }
}

impl SyncListener for KernelSyncListener {
    type Stream = TcpStream;

    async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddrV6)> {
        let (stream, from) = self.0.accept().await?;
        match from {
            SocketAddr::V6(from) => {
                stream.set_nodelay(true)?;
                Ok((stream, from))
            }
            SocketAddr::V4(_) => Err(io::Error::new(io::ErrorKind::InvalidData, NotIpv6)),
        }
    }
}

/// The index of the interface `name` in the agent's own network namespace, or `None` when there is no such
/// interface. It asks the kernel through a socket of this namespace (`SIOCGIFINDEX`), not sysfs, which shows
/// the namespace of whoever mounted it: in a namespace made by `unshare -n` without a new sysfs, the host's.
pub(crate) fn interface_index(name: &str) -> Option<u32> {
    let socket = datagram_socket(None).ok()?;
    rustix::net::netdevice::name_to_index(&socket, name).ok()
}

/// A datagram socket over IPv6 of `protocol`, closed on exec (`SOCK_CLOEXEC`, set as the kernel makes it).
/// The agent spawns children (`nft`, among others), and std's `Command` closes nothing in them: a socket
/// without the flag would live on in every child, the in-band one holding UDP 8766 for as long as the child
/// runs. `rustix::net::socket` sets no flag; std, Tokio, socket2 and netlink-sys, which make the agent's
/// other sockets, set it.
fn datagram_socket(protocol: Option<rustix::net::Protocol>) -> io::Result<OwnedFd> {
    Ok(rustix::net::socket_with(
        rustix::net::AddressFamily::INET6,
        rustix::net::SocketType::DGRAM,
        rustix::net::SocketFlags::CLOEXEC,
        protocol,
    )?)
}

/// Who holds the UDP port of `addr`, from the kernel's table, read off the runtime's thread: the in-band
/// port, when a bind of it found it in use (ISSUES #65).
pub(crate) async fn udp_holder_of(addr: SocketAddrV6) -> Holder {
    let own = rustix::process::geteuid().as_raw();
    let read = tokio::task::spawn_blocking(|| {
        let mut table = Vec::new();
        File::open(UDP6_TABLE)?
            .take(MAX_TABLE)
            .read_to_end(&mut table)
            .map(|_| table)
    })
    .await;
    let error = match read {
        Ok(Ok(table)) => return udp_holder(&table, addr, own),
        Ok(Err(error)) => chain(&error).to_string(),
        Err(error) => chain(&error).to_string(),
    };
    tracing::warn!(
        error,
        table = UDP6_TABLE,
        "the holder of the in-band port is unknown"
    );
    Holder::Unseen
}

/// Who holds the UDP port of `addr` by `table`, the text of `/proc/net/udp6`, for an agent of uid `own`: the
/// sockets bound to that port whose address is `addr`'s or the unspecified one, which a bind of `addr`
/// conflicts with, whatever their state. Any of another uid makes it [`Holder::Other`]. A line that does not
/// parse is skipped.
pub(crate) fn udp_holder(table: &[u8], addr: SocketAddrV6, own: u32) -> Holder {
    let text = String::from_utf8_lossy(table);
    let mut found = Holder::Unseen;
    // The first line names the columns.
    for (local, uid) in text.lines().skip(1).filter_map(bound) {
        let conflicts = local.ip() == addr.ip() || local.ip().is_unspecified();
        if local.port() != addr.port() || !conflicts {
            continue;
        }
        if uid != own {
            return Holder::Other { uid };
        }
        found = Holder::Own;
    }
    found
}

/// The local address and the uid of the socket in one line of the table. The columns are
/// `sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid …`.
fn bound(line: &str) -> Option<(SocketAddrV6, u32)> {
    let mut fields = line.split_whitespace();
    let local = fields.nth(1)?;
    let uid = fields.nth(5)?.parse().ok()?;
    let (address, port) = local.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    Some((SocketAddrV6::new(address_of(address)?, port, 0, 0), uid))
}

/// An IPv6 address as the kernel writes it in its tables: four 32-bit words in hexadecimal, each in the
/// host's byte order.
fn address_of(hex: &str) -> Option<Ipv6Addr> {
    let hex = hex.as_bytes();
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0_u8; 16];
    for (word, text) in bytes
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(hex.as_chunks::<8>().0)
    {
        let value = u32::from_str_radix(std::str::from_utf8(text).ok()?, 16).ok()?;
        *word = value.to_ne_bytes();
    }
    Some(Ipv6Addr::from(bytes))
}

/// An IPv4 source on a socket of an IPv6 address, which the kernel does not give.
#[derive(Debug, Clone, Copy)]
struct NotIpv6;

impl fmt::Display for NotIpv6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an IPv4 source on a socket of an IPv6 address")
    }
}

impl std::error::Error for NotIpv6 {}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// An address as the kernel's tables write it.
    fn table_hex(addr: Ipv6Addr) -> String {
        let mut hex = String::new();
        for word in addr.octets().as_chunks::<4>().0 {
            write!(hex, "{:08X}", u32::from_ne_bytes(*word)).unwrap();
        }
        hex
    }

    /// One line of `/proc/net/udp6`: a socket on `addr` and `port` of uid `uid`, in state `st`.
    fn udp_line(addr: Ipv6Addr, port: u16, st: &str, uid: u32) -> String {
        let zero = table_hex(Ipv6Addr::UNSPECIFIED);
        format!(
            "  337: {}:{port:04X} {zero}:0000 {st} 00000000:00000000 00:00000000 00000000 {uid:>5}        0 \
             123456 2 0000000000000000 0",
            table_hex(addr)
        )
    }

    #[test]
    fn the_holder_of_the_in_band_port_is_read_from_the_kernels_table_of_udp_sockets() {
        let app: Ipv6Addr = "fd00:db8::3".parse().unwrap();
        let other: Ipv6Addr = "fd00:db8::9".parse().unwrap();
        let at = SocketAddrV6::new(app, 8766, 0, 0);
        let header = "  sl  local_address                         remote_address                        st \
                      tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops";
        let table = |lines: &[String]| {
            let mut text = vec![header.to_owned()];
            text.extend_from_slice(lines);
            text.join("\n").into_bytes()
        };
        // Another address, another port, a line that does not parse: nobody holds it.
        let unrelated = [
            udp_line(other, 8766, "07", 1000),
            udp_line(app, 8767, "07", 1000),
            "garbage".to_owned(),
        ];
        assert_eq!(udp_holder(&table(&unrelated), at, 0), Holder::Unseen);
        // The wildcard address on the port, of another uid; connected or not.
        for st in ["07", "01"] {
            let squatter = [udp_line(Ipv6Addr::UNSPECIFIED, 8766, st, 1000)];
            assert_eq!(udp_holder(&table(&squatter), at, 0), Holder::Other { uid: 1000 });
        }
        // The app address itself, of the agent's own uid, and then of another after it.
        let own = [udp_line(app, 8766, "07", 0)];
        assert_eq!(udp_holder(&table(&own), at, 0), Holder::Own);
        let both = [udp_line(app, 8766, "07", 0), udp_line(app, 8766, "07", 1001)];
        assert_eq!(udp_holder(&table(&both), at, 0), Holder::Other { uid: 1001 });
        // The first line names the columns and is never taken for a socket.
        let headless = udp_line(app, 8766, "07", 1000).into_bytes();
        assert_eq!(udp_holder(&headless, at, 0), Holder::Unseen);
    }

    proptest! {
        /// Whatever the table holds, the reader gives a holder.
        #[test]
        fn any_bytes_in_the_udp_table_give_a_holder(
            bytes in proptest::collection::vec(any::<u8>(), 0..4096),
            port in any::<u16>(),
        ) {
            let at = SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0);
            let _holder = udp_holder(&bytes, at, 0);
        }
    }

    #[test]
    fn an_interface_index_is_asked_of_the_kernel_and_a_missing_interface_has_none() {
        assert_eq!(interface_index("lo"), Some(1));
        assert_eq!(interface_index("wgmtest-none"), None);
        assert_eq!(interface_index(""), None);
    }

    /// `[::1]` with port 0: the kernel picks a port, so no test binds 8766, 8767 or a wildcard address.
    fn loopback() -> SocketAddrV6 {
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)
    }

    #[test]
    fn the_socket_that_asks_for_an_interface_index_is_closed_on_exec() {
        let socket = datagram_socket(None).unwrap();
        let flags = rustix::io::fcntl_getfd(&socket).unwrap();
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC), "{flags:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_in_band_socket_is_closed_on_exec() {
        let in_band = KernelPeers.bind_in_band(loopback(), None).unwrap();
        let flags = rustix::io::fcntl_getfd(&in_band.0).unwrap();
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC), "{flags:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn datagrams_pass_between_two_in_band_sockets_bound_to_their_device() {
        let net = KernelPeers;
        let mut a = net.bind_in_band(loopback(), Some("lo")).unwrap();
        let mut b = net.bind_in_band(loopback(), Some("lo")).unwrap();
        let SocketAddr::V6(at_b) = b.0.local_addr().unwrap() else {
            panic!("an IPv6 socket");
        };
        let SocketAddr::V6(at_a) = a.0.local_addr().unwrap() else {
            panic!("an IPv6 socket");
        };
        a.send_to(b"head", at_b).unwrap();
        let mut buf = [0_u8; 8];
        let (len, from) = b.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..len], from), (&b"head"[..], at_a));
        // Cut to the buffer, which tells the agent the datagram was too long.
        b.send_to(&[7; 16], at_a).unwrap();
        let (len, _) = a.recv_from(&mut buf).await.unwrap();
        assert_eq!(len, buf.len());
        // Through a device that does not exist nothing is bound.
        let error = net.bind_in_band(loopback(), Some("wgmtest-none")).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(19), "ENODEV: {error}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_stream_leaves_from_its_source_and_the_listener_sees_it() {
        let net = KernelPeers;
        let mut listener = net.listen_sync(loopback(), Some("lo")).unwrap();
        let SocketAddr::V6(at) = listener.0.local_addr().unwrap() else {
            panic!("an IPv6 listener");
        };
        let target = SyncTarget::new(NodeId::MIN, Ipv6Addr::LOCALHOST, at, Some("lo"));
        let (client, accepted) = tokio::join!(net.connect_sync(&target), listener.accept());
        let (mut client, (mut server, from)) = (client.unwrap(), accepted.unwrap());
        assert_eq!(*from.ip(), Ipv6Addr::LOCALHOST);
        assert_eq!(client.local_addr().unwrap(), SocketAddr::V6(from));
        client.write_all(b"hello").await.unwrap();
        let mut got = [0_u8; 5];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        // A stream through a device that does not exist fails before a packet leaves.
        let none = SyncTarget::new(NodeId::MIN, Ipv6Addr::LOCALHOST, at, Some("wgmtest-none"));
        let error = net.connect_sync(&none).await.unwrap_err();
        assert_eq!(error.raw_os_error(), Some(19), "ENODEV: {error}");
        // A second listener on the same address and port is refused as in use.
        let error = net.listen_sync(at, Some("lo")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{error}");
    }

    mod netns {
        //! The peer transports on real sockets between two network namespaces, each with the real
        //! `inet wgmesh` table of its node (DESIGN.md sections 4.3, 8.3 and 13.4): a `Head` passes from port
        //! 8766 to port 8766 and nothing from another port does; a sync stream carries a roster from a
        //! `SyncServer` to a `ControlClient`; the filter keeps a third address off the sync port; a
        //! listener bound to `wgm0` takes nothing that arrives through another interface; the index of
        //! `wgm0` the agent rebinds by is the namespace's own; and a socket that holds the in-band port is
        //! found in the kernel's table.
        //!
        //! The test runs in a fresh namespace made by `bin/wgmeshd/netns-test.sh` (`unshare -Urnmpf`), which
        //! is the box, node 3. It makes a second network namespace for the hub, node 1, joined to this one by
        //! a veth pair named `wgm0` on both sides (no WireGuard is needed for what the table and the sockets
        //! do) and by a second pair `lan0`, and runs itself again inside it through `nsenter`, with
        //! `WGMESH_NETNS_ROLE=hub`, to play the hub with the agent's own sockets. Every key is test data that
        //! configures nothing outside these namespaces. The output rule that keeps a socket of another user
        //! off ports 8766 and 8767 is not exercised: `unshare -Ur` maps one user, root.

        use std::io::{BufRead as _, BufReader, Write as _};
        use std::net::UdpSocket as StdUdp;
        use std::process::{Child, Command, Stdio};
        use std::sync::mpsc as std_mpsc;
        use std::time::Duration;

        use wgmesh_core::Mono;
        use wgmesh_core::control::{
            ClientConfig, ControlClient, ControlIn, ControlOut, Form, Published, ServerConfig, ServerOut,
            SyncServer,
        };
        use wgmesh_host::{FilterParams, HostState, LinuxHost, Nft};
        use wgmesh_proto::inband::{self, InBand};
        use wgmesh_proto::{Roles, Serial, Ula};
        use wgmesh_trust::{HelloNonce, TrustState};

        use super::*;
        use crate::upstream::tests::{apply_record, apply_roster, empty, mesh, netmap, node};

        /// The environment variable that makes the test play the hub.
        const ROLE: &str = "WGMESH_NETNS_ROLE";
        /// The prefix of the hub's lines on its standard output.
        const SAYS: &str = "hub: ";
        /// The sync port of the fixture rosters.
        const SYNC_PORT: u16 = 8767;
        /// The test's own name, for running it again inside the hub's namespace.
        const NAME: &str = "peers::tests::netns::real_sockets_carry_a_head_and_a_sync_through_the_tables";

        /// The hub with every role and the box with none, at roster `serial`, with both records.
        fn state(serial: u64) -> TrustState {
            let mut state = empty();
            for serial in 1..=serial {
                apply_roster(&mut state, serial, &[(1, Roles::ALL, &[]), (3, Roles::NONE, &[])]);
            }
            apply_record(&mut state, 1, &[]);
            apply_record(&mut state, 3, &[]);
            state
        }

        fn app(id: u16) -> Ipv6Addr {
            Ula::from_mesh_id(&mesh()).app(node(id))
        }

        /// Stops unless this process is in a network namespace of its own, made for the test.
        fn scratch_namespace() {
            assert_eq!(
                std::env::var("WGMESH_NETNS_TEST").as_deref(),
                Ok("1"),
                "run these tests through bin/wgmeshd/netns-test.sh, which gives each a namespace of its own"
            );
            let dev = std::fs::read_to_string("/proc/self/net/dev").unwrap();
            let links: Vec<&str> = dev
                .lines()
                .skip(2)
                .filter_map(|line| line.split(':').next())
                .map(str::trim)
                .collect();
            assert_eq!(
                links,
                ["lo"],
                "this is not a fresh network namespace: refusing to change it"
            );
        }

        /// Runs a command and returns its standard output.
        fn sh(args: &[&str]) -> String {
            let output = Command::new(args[0]).args(&args[1..]).output().unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        }

        /// Processes the test started, killed when it ends, also when it fails.
        #[derive(Default)]
        struct Children(Vec<Child>);

        impl Drop for Children {
            fn drop(&mut self) {
                for child in &mut self.0 {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }

        /// Brings this namespace's host to node `me`'s netmap: addresses, routes and the table.
        async fn apply_host(state: &TrustState, me: u16) {
            let (mut host, connection) = LinuxHost::connect(Nft::default()).unwrap();
            let task = tokio::spawn(connection);
            let netmap = netmap(state, me);
            host.apply(&HostState::from_netmap(&netmap, FilterParams::default()))
                .await
                .unwrap();
            drop(host);
            task.abort();
        }

        fn runtime() -> tokio::runtime::Runtime {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        }

        /// One line of the hub, to the box on the other end of the pipe.
        fn say(line: &str) {
            let mut out = std::io::stdout().lock();
            out.write_all(format!("{SAYS}{line}\n").as_bytes()).unwrap();
            out.flush().unwrap();
        }

        /// The hub's part, inside its namespace: its table, its two sockets on `wgm0`, then the first
        /// datagram that arrives and every sync stream for 20 s.
        fn play_the_hub() {
            // The same guard as the box's: only inside the namespace the box made, with the links it gave.
            assert_eq!(
                std::env::var("WGMESH_NETNS_TEST").as_deref(),
                Ok("1"),
                "run through netns-test.sh"
            );
            let dev = std::fs::read_to_string("/proc/self/net/dev").unwrap();
            let mut links: Vec<&str> = dev
                .lines()
                .skip(2)
                .filter_map(|line| line.split(':').next())
                .map(str::trim)
                .collect();
            links.sort_unstable();
            assert_eq!(
                links,
                ["hublan", "lo", "wgm-gw0", "wgm0"],
                "this is not the hub's namespace the test made: refusing to change it"
            );
            runtime().block_on(async {
                let hub = state(2);
                apply_host(&hub, 1).await;
                let net = KernelPeers;
                let device = Some("wgm0");
                let mut socket = net
                    .bind_in_band(SocketAddrV6::new(app(1), inband::PORT, 0, 0), device)
                    .unwrap();
                let mut listener = net
                    .listen_sync(SocketAddrV6::new(app(1), SYNC_PORT, 0, 0), device)
                    .unwrap();
                say("ready");
                let mut buf = [0_u8; 600];
                let (len, from) = socket.recv_from(&mut buf).await.unwrap();
                let serial = match inband::decode(&buf[..len]) {
                    Ok(InBand::Head { serial, .. }) => serial.get().to_string(),
                    other => format!("{other:?}"),
                };
                say(&format!("datagram {} {} {serial}", from.ip(), from.port()));
                let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
                while let Ok(Ok((stream, from))) = tokio::time::timeout_at(deadline, listener.accept()).await
                {
                    say(&format!("accepted {}", from.ip()));
                    serve(stream, &hub).await;
                    say("served");
                }
            });
        }

        /// Serves one sync stream from the box with a `SyncServer` until the box closes it.
        async fn serve(mut stream: tokio::net::TcpStream, hub: &TrustState) {
            let config = ServerConfig {
                mesh: mesh(),
                me: node(1),
                cap: 1,
                peer: node(3),
            };
            let mut server = SyncServer::new(config, Mono::ZERO);
            let mut buf = vec![0_u8; 64 * 1024];
            loop {
                let read = stream.read(&mut buf).await.unwrap_or(0);
                let input = if read == 0 {
                    ControlIn::Ended
                } else {
                    ControlIn::Received(&buf[..read])
                };
                for out in server.step(Mono::ZERO, input, hub) {
                    match out {
                        ServerOut::Send(bytes) => stream.write_all(&bytes).await.unwrap(),
                        ServerOut::Publish(_) => {
                            let answer = server.published(Published::Refused {
                                text: "not here".into(),
                            });
                            for out in answer {
                                if let ServerOut::Send(bytes) = out {
                                    stream.write_all(&bytes).await.unwrap();
                                }
                            }
                        }
                        ServerOut::Closed(_) => return,
                        ServerOut::Established | ServerOut::Received(_) => {}
                    }
                }
            }
        }

        /// The hub's next line, within 20 s.
        fn heard(lines: &std_mpsc::Receiver<String>) -> String {
            lines
                .recv_timeout(Duration::from_secs(20))
                .expect("the hub says something in time")
        }

        /// Makes the hub's namespace and the links, addresses, routes and neighbours of both: `wgm0` a veth
        /// pair with the app addresses, `lan0` a second pair with documentation addresses. Returns the
        /// hub's pid as text; the namespace lives as long as `children`.
        fn namespaces(children: &mut Children) -> String {
            let mut holder = Command::new("unshare")
                .args(["-n", "sh", "-c", "echo ready; exec sleep 120"])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut line = String::new();
            BufReader::new(holder.stdout.as_mut().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line, "ready\n");
            let pid = holder.id().to_string();
            children.0.push(holder);
            let hub = |args: &[&str]| {
                let mut all = vec!["nsenter", "-t", pid.as_str(), "-n"];
                all.extend(args);
                sh(&all)
            };
            let (box_app, hub_app) = (app(3).to_string(), app(1).to_string());
            sh(&["ip", "link", "set", "lo", "up"]);
            let veth = "02:00:00:00:00:03 type veth peer name hubwgm address 02:00:00:00:00:01 netns";
            let mut args = vec!["ip", "link", "add", "wgm0", "address"];
            args.extend(veth.split(' '));
            args.push(&pid);
            sh(&args);
            let lan = "02:00:00:00:01:03 type veth peer name hublan address 02:00:00:00:01:01 netns";
            let mut args = vec!["ip", "link", "add", "lan0", "address"];
            args.extend(lan.split(' '));
            args.push(&pid);
            sh(&args);
            hub(&["ip", "link", "set", "lo", "up"]);
            hub(&["ip", "link", "set", "hubwgm", "name", "wgm0"]);
            hub(&["ip", "link", "add", "wgm-gw0", "type", "dummy"]);
            for link in ["wgm0", "lan0"] {
                sh(&["ip", "link", "set", link, "up"]);
            }
            for link in ["wgm0", "hublan"] {
                hub(&["ip", "link", "set", link, "up"]);
            }
            // The table drops neighbour discovery on `wgm0`, as on WireGuard, which needs none.
            let neigh = ["lladdr", "dev", "wgm0", "nud", "permanent"];
            let [lladdr, dev, wgm0, nud, permanent] = neigh;
            let (hub_mac, box_mac) = ("02:00:00:00:00:01", "02:00:00:00:00:03");
            sh(&[
                "ip", "-6", "neigh", "add", &hub_app, lladdr, hub_mac, dev, wgm0, nud, permanent,
            ]);
            for peer in [box_app, app(9).to_string()] {
                hub(&[
                    "ip", "-6", "neigh", "add", &peer, lladdr, box_mac, dev, wgm0, nud, permanent,
                ]);
                hub(&["ip", "-6", "route", "add", &format!("{peer}/128"), "dev", "wgm0"]);
            }
            // The LAN, and a route to the hub's app address through it for the LAN source alone.
            sh(&["ip", "address", "add", "2001:db8::3/64", "dev", "lan0", "nodad"]);
            hub(&["ip", "address", "add", "2001:db8::1/64", "dev", "hublan", "nodad"]);
            sh(&[
                "ip",
                "-6",
                "route",
                "add",
                &format!("{hub_app}/128"),
                "dev",
                "lan0",
                "table",
                "100",
            ]);
            sh(&["ip", "-6", "rule", "add", "from", "2001:db8::3", "table", "100"]);
            // The hub answers neighbour discovery on `hublan` for its LAN address alone.
            let hub_lan_mac = "02:00:00:00:01:01";
            sh(&[
                "ip",
                "-6",
                "neigh",
                "add",
                &hub_app,
                lladdr,
                hub_lan_mac,
                dev,
                "lan0",
                nud,
                permanent,
            ]);
            pid
        }

        /// Runs this test again inside the hub's namespace, as the hub; its lines come back on the
        /// receiver.
        fn start_the_hub(children: &mut Children, pid: &str) -> std_mpsc::Receiver<String> {
            let exe = std::env::current_exe().unwrap();
            let mut child = Command::new("nsenter")
                .args(["-t", pid, "-n"])
                .arg(&exe)
                .args(["--ignored", "--exact", NAME, "--test-threads=1"])
                .env(ROLE, "hub")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let stdout = child.stdout.take().unwrap();
            children.0.push(child);
            let (tell, lines) = std_mpsc::channel();
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    // The harness may have begun the line with the test's name.
                    match line.split_once(SAYS).map(|(_, said)| said) {
                        Some(said) => {
                            if tell.send(said.to_owned()).is_err() {
                                return;
                            }
                        }
                        // The harness's lines of the hub's run, a failure's among them, go to the log.
                        None => {
                            let _ = writeln!(std::io::stderr(), "hub's run: {line}");
                        }
                    }
                }
            });
            lines
        }

        /// Sends a datagram from port 9999, then the box's `Head` from its in-band socket on `wgm0`. Called
        /// inside the runtime, which the socket registers with.
        fn send_heads(boxed: &TrustState) {
            let hub_in_band = SocketAddrV6::new(app(1), inband::PORT, 0, 0);
            let other = StdUdp::bind(SocketAddrV6::new(app(3), 9999, 0, 0)).unwrap();
            other.send_to(&[1, 5, 0, 0], hub_in_band).unwrap();
            let at = SocketAddrV6::new(app(3), inband::PORT, 0, 0);
            let socket = KernelPeers.bind_in_band(at, Some("wgm0")).unwrap();
            let head = wgmesh_core::gossip::head(boxed).unwrap();
            let mut datagram = Vec::new();
            inband::encode(&head, &mut datagram).unwrap();
            socket.send_to(&datagram, hub_in_band).unwrap();
        }

        /// One sync session from the box's app address to the hub's sync port, until `state` holds roster
        /// 2.
        async fn sync_from_the_hub(state: &mut TrustState) {
            let hub_sync = SocketAddrV6::new(app(1), SYNC_PORT, 0, 0);
            let target = SyncTarget::new(node(1), app(3), hub_sync, Some("wgm0"));
            let mut stream = KernelPeers.connect_sync(&target).await.unwrap();
            let config = ClientConfig {
                mesh: mesh(),
                node: node(3),
                cap: 1,
                form: Form::Unauthenticated,
            };
            let nonce = HelloNonce::from_bytes([0; 32]);
            let (mut client, mut pending) = ControlClient::new(config, nonce, Mono::ZERO, state);
            let mut buf = vec![0_u8; 64 * 1024];
            loop {
                for out in std::mem::take(&mut pending) {
                    match out {
                        ControlOut::Send(bytes) => stream.write_all(&bytes).await.unwrap(),
                        ControlOut::Received(batch) => {
                            let _ = state.apply_batch(batch);
                            pending.extend(client.step(Mono::ZERO, ControlIn::StateChanged, state));
                        }
                        ControlOut::Closed(reason) => panic!("the session closed: {reason}"),
                        _ => {}
                    }
                }
                if state.serial() == Some(Serial::from(2)) {
                    return;
                }
                let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(read > 0, "the hub closed the stream");
                pending = client.step(Mono::ZERO, ControlIn::Received(&buf[..read]), state);
            }
        }

        /// The two ways to the hub's sync port that must fail: from a third address on `wgm0`, which the
        /// hub's table drops, and through `lan0`, which reaches the hub but not its listener on `wgm0`.
        async fn refused_ways() {
            let hub_sync = SocketAddrV6::new(app(1), SYNC_PORT, 0, 0);
            let target = SyncTarget::new(node(1), app(9), hub_sync, Some("wgm0"));
            let attempt =
                tokio::time::timeout(Duration::from_secs(3), KernelPeers.connect_sync(&target)).await;
            assert!(attempt.is_err(), "no answer at all: {attempt:?}");
            // The box's own table would drop the hub's answer, whose mesh source arrives on `lan0`: it goes
            // for this last check, and the hub's stays.
            sh(&["nft", "delete", "table", "inet", "wgmesh"]);
            let lan = "2001:db8::3".parse().unwrap();
            let target = SyncTarget::new(node(1), lan, hub_sync, Some("lan0"));
            let attempt = tokio::time::timeout(Duration::from_secs(10), KernelPeers.connect_sync(&target));
            let error = attempt.await.unwrap().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");
        }

        /// The index of `wgm0` as `ip` shows it in this namespace.
        fn index_by_ip(name: &str) -> u32 {
            let line = sh(&["ip", "-o", "link", "show", "dev", name]);
            line.split(':').next().unwrap().trim().parse().unwrap()
        }

        /// `wgm0`'s index is this namespace's, not the one sysfs shows, which is the host's here: the
        /// namespace has no sysfs of its own. A `wgm0` made again has a new index, which the agent sees and
        /// binds its peer sockets again for.
        #[test]
        #[ignore = "changes a network namespace: run by bin/wgmeshd/netns-test.sh"]
        fn the_index_of_wgm0_is_this_namespaces_and_changes_when_wgm0_is_made_again() {
            scratch_namespace();
            assert_eq!(interface_index("wgm0"), None, "no wgm0 yet");
            // A few links first, so that the index differs from the host's.
            for name in ["wgmt0", "wgmt1", "wgmt2", "wgmt3"] {
                sh(&["ip", "link", "add", name, "type", "dummy"]);
            }
            sh(&["ip", "link", "add", "wgm0", "type", "dummy"]);
            let first = index_by_ip("wgm0");
            assert_eq!(interface_index("wgm0"), Some(first));
            sh(&["ip", "link", "del", "wgm0"]);
            assert_eq!(interface_index("wgm0"), None);
            sh(&["ip", "link", "add", "wgm0", "type", "dummy"]);
            let second = index_by_ip("wgm0");
            assert_ne!(first, second);
            assert_eq!(interface_index("wgm0"), Some(second));
        }

        /// A socket that holds the in-band port first keeps the agent's off it, and the kernel's table names
        /// its holder: here a socket of the namespace's one user, the agent's own uid (ISSUES #65).
        #[test]
        #[ignore = "binds port 8766 in a network namespace: run by bin/wgmeshd/netns-test.sh"]
        fn a_socket_that_holds_the_in_band_port_is_found_in_the_kernels_table() {
            scratch_namespace();
            sh(&["ip", "link", "set", "lo", "up"]);
            let at = SocketAddrV6::new(Ipv6Addr::LOCALHOST, inband::PORT, 0, 0);
            let rt = runtime();
            assert_eq!(rt.block_on(udp_holder_of(at)), Holder::Unseen);
            let squatter =
                StdUdp::bind(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, inband::PORT, 0, 0)).unwrap();
            let error = {
                let _inside = rt.enter();
                KernelPeers.bind_in_band(at, Some("lo")).unwrap_err()
            };
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{error}");
            assert_eq!(rt.block_on(udp_holder_of(at)), Holder::Own);
            let elsewhere = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 9999, 0, 0);
            assert_eq!(rt.block_on(udp_holder_of(elsewhere)), Holder::Unseen);
            drop(squatter);
            assert_eq!(rt.block_on(udp_holder_of(at)), Holder::Unseen);
        }

        /// Real packets, real sockets, real tables: see the [module documentation](self).
        #[test]
        #[ignore = "changes a network namespace: run by bin/wgmeshd/netns-test.sh"]
        fn real_sockets_carry_a_head_and_a_sync_through_the_tables() {
            if std::env::var(ROLE).as_deref() == Ok("hub") {
                return play_the_hub();
            }
            scratch_namespace();
            let mut children = Children::default();
            let pid = namespaces(&mut children);
            let rt = runtime();
            let mut boxed = state(1);
            rt.block_on(apply_host(&boxed, 3));
            let stranger = format!("{}/128", app(9));
            sh(&["ip", "address", "add", &stranger, "dev", "wgm0", "nodad"]);
            let lines = start_the_hub(&mut children, &pid);
            assert_eq!(heard(&lines), "ready");

            {
                let _inside = rt.enter();
                send_heads(&boxed);
            }
            assert_eq!(heard(&lines), format!("datagram {} 8766 1", app(3)));

            rt.block_on(sync_from_the_hub(&mut boxed));
            assert_eq!(heard(&lines), format!("accepted {}", app(3)));
            assert_eq!(heard(&lines), "served");
            assert_eq!(boxed.serial(), Some(Serial::from(2)));

            rt.block_on(refused_ways());
            let more = lines.recv_timeout(Duration::from_secs(1));
            assert!(more.is_err(), "nothing else reached the hub: {more:?}");
        }
    }
}
