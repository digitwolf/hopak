//! The hand-over of the TCP control listener to the coordinator on the same host (DESIGN.md section 4.2,
//! decision-log row 104, ISSUES #26).
//!
//! The coordinator may not create IP sockets (its unit sets `RestrictAddressFamilies=AF_UNIX`), so the agent
//! binds the listener on this node's app IPv6 address and the roster's `control_port` once `hpk0` carries
//! that address, and sends it over the coordinator's agent socket: the frame `ControlListener{}` with the
//! descriptor as `SCM_RIGHTS` in one `sendmsg`, after which it closes its own copy
//! ([`CoordLink::send_listener`](crate::coord::CoordLink::send_listener)). The listener is bound to `hpk0`
//! (`SO_BINDTODEVICE`), so that only what arrives through the tunnel reaches the coordinator's accept queue.
//! The agent tries again at each new stream to the coordinator, so a restarted coordinator gets a listener
//! when the agent reconnects.
//!
//! The coordinator keeps the first listener for its lifetime, so a bind that finds the port in use
//! (`EADDRINUSE`) usually means it still holds one. Usually, not always: `control_port` is not a privileged
//! port, and while nobody holds the listener (before the first bind, or between a coordinator's restart and
//! the agent's reconnect) any local user may bind it. So the agent asks the kernel's table of TCP sockets
//! who holds the port ([`holder`]). The kernel records the uid of the process that created a socket and
//! keeps it when the descriptor is passed on, so the coordinator's listener carries the agent's own uid. A
//! listening socket of that uid means the coordinator holds the listener, and the hand-over is skipped on
//! this stream; a socket of any other uid, or one the table does not show as listening, has taken the port,
//! which the agent logs as an error, shows in `status` and tries again at each rebuild. That the uid is the
//! creator's is read from the kernel's code, not measured here with two users.
//!
//! The host adapter adds the IPv6 addresses of `hpk0` with `IFA_F_NODAD`, and the kernel creates a WireGuard
//! device with `IFF_NOARP`, on which IPv6 skips duplicate address detection anyway, so by both the address
//! is not tentative and can be bound as soon as the adapter has set it. That is read from the code, not
//! measured here. A bind that finds the address missing all the same (`EADDRNOTAVAIL`) leaves the hand-over
//! due, and the agent applies again and retries after 2 s.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener};
use std::os::fd::AsFd;

use hopak_proto::chain;
use tokio::net::TcpSocket;

/// The backlog of the control listener.
const BACKLOG: i32 = 128;
/// The kernel's table of the TCP sockets over IPv6 of the agent's network namespace.
const TCP6_TABLE: &str = "/proc/net/tcp6";
/// The most of that table the agent reads: far more than a host with thousands of connections writes.
const MAX_TABLE: u64 = 16 * 1024 * 1024;
/// `TCP_LISTEN`, the state of a listening socket in that table.
const TCP_LISTEN: u8 = 0x0A;

/// What binding the control listener gave.
#[derive(Debug)]
pub(crate) enum Bound {
    /// A listening socket, to hand over.
    Listener(TcpListener),
    /// The port is in use on that address (`EADDRINUSE`); [`holder`] tells by whom.
    InUse,
    /// The address is not on the host yet (`EADDRNOTAVAIL`).
    NotYet,
    /// Anything else, which the next stream tries again.
    Failed(io::Error),
}

/// Binds and listens on `addr`, bound to `device` when one is named, in non-blocking mode, so that the
/// coordinator can serve the socket on its runtime as it receives it; the mode belongs to the open file,
/// which the descriptor shares.
///
/// The socket sets `SO_REUSEADDR`, so connections of an earlier listener that linger in `TIME_WAIT` do not
/// make the port look in use: on Linux only a socket that listens on it, or one bound without the option,
/// does.
pub(crate) fn bind(addr: SocketAddrV6, device: Option<&str>) -> Bound {
    match listen(addr, device) {
        Ok(listener) => Bound::Listener(listener),
        Err(error) => classify(error),
    }
}

/// The listener on `addr`. Tokio's `TcpSocket` sets the device before the bind, which std's
/// `TcpListener::bind` cannot; `listen` and the conversion go through the descriptor, so that nothing here
/// needs a runtime.
fn listen(addr: SocketAddrV6, device: Option<&str>) -> io::Result<TcpListener> {
    let socket = TcpSocket::new_v6()?;
    socket.set_reuseaddr(true)?;
    if let Some(device) = device {
        socket.bind_device(Some(device.as_bytes()))?;
    }
    socket.bind(SocketAddr::V6(addr))?;
    rustix::net::listen(&socket, BACKLOG)?;
    // A second descriptor of the same socket, as a std listener; the first closes with `socket`.
    let listener = TcpListener::from(socket.as_fd().try_clone_to_owned()?);
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// What a failed bind means for the hand-over.
pub(crate) fn classify(error: io::Error) -> Bound {
    match error.kind() {
        io::ErrorKind::AddrInUse => Bound::InUse,
        io::ErrorKind::AddrNotAvailable => Bound::NotYet,
        _ => Bound::Failed(error),
    }
}

/// Who holds the control port or the sync port, by the kernel's table of TCP sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holder {
    /// Only listening sockets of the agent's own uid: the listener an earlier stream handed over, which the
    /// coordinator holds.
    Own,
    /// A listening socket of another uid.
    Other {
        /// Its uid, as the table shows it.
        uid: u32,
    },
    /// No listening socket on the port in the table: the holder is one bound without listening, which the
    /// table does not list, or a connected one bound to the port, which it lists in another state; or the
    /// holder closed since the bind, or the table could not be read.
    Unseen,
}

/// Who holds the port of `addr` by `table`, the text of `/proc/net/tcp6`, for an agent of uid `own`: the
/// listening sockets on that port whose address is `addr`'s or the unspecified one, which are those a bind
/// of `addr` conflicts with. Any of another uid makes it [`Holder::Other`]. A line that is not a listening
/// socket, or that does not parse, is skipped.
pub(crate) fn holder(table: &[u8], addr: SocketAddrV6, own: u32) -> Holder {
    let text = String::from_utf8_lossy(table);
    let mut found = Holder::Unseen;
    // The first line names the columns.
    for (local, uid) in text.lines().skip(1).filter_map(listening) {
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

/// The local address and the uid of a listening socket in one line of the table, or `None` for any other
/// line. The columns are `sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid …`.
fn listening(line: &str) -> Option<(SocketAddrV6, u32)> {
    let mut fields = line.split_whitespace();
    let local = fields.nth(1)?;
    let state = fields.nth(1)?;
    if u8::from_str_radix(state, 16).ok()? != TCP_LISTEN {
        return None;
    }
    let uid = fields.nth(3)?.parse().ok()?;
    let (address, port) = local.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    Some((SocketAddrV6::new(address_of(address)?, port, 0, 0), uid))
}

/// An IPv6 address as the kernel writes it in the table: four 32-bit words in hexadecimal, each in the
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

/// Who holds the port of `addr`, from the kernel's table, read off the runtime's thread.
pub(crate) async fn holder_of(addr: SocketAddrV6) -> Holder {
    let own = rustix::process::geteuid().as_raw();
    let read = tokio::task::spawn_blocking(|| {
        let mut table = Vec::new();
        File::open(TCP6_TABLE)?
            .take(MAX_TABLE)
            .read_to_end(&mut table)
            .map(|_| table)
    })
    .await;
    let error = match read {
        Ok(Ok(table)) => return holder(&table, addr, own),
        Ok(Err(error)) => chain(&error).to_string(),
        Err(error) => chain(&error).to_string(),
    };
    tracing::warn!(error, table = TCP6_TABLE, "the holder of a TCP port is unknown");
    Holder::Unseen
}

/// Where the control listener was bound and handed over (ISSUES #78): if `hpk0` is deleted and recreated
/// with a new interface index, or the listener's address/port changes, the hand-over becomes due again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ListenerBinding {
    /// The bound IPv6 address and port.
    pub(crate) addr: SocketAddrV6,
    /// `hpk0`'s interface index when bound, if bound to a device.
    pub(crate) ifindex: Option<u32>,
}

/// Where the hand-over stands on the current stream to the coordinator, for the driver and for `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandOver {
    /// Not done on this stream: it is tried once `hpk0` carries the address.
    Pending,
    /// Sent; the coordinator's answer is awaited.
    Sent,
    /// The coordinator took it: it answered `Ack` without an object.
    Taken,
    /// The coordinator answered `Notice`: it holds one already, or the socket was not what it checks for.
    Refused,
    /// The port is held by a listening socket of the agent's own uid: the coordinator holds a listener from
    /// an earlier stream.
    Held,
    /// The port is taken by someone other than the coordinator ([`Holder::Other`] or [`Holder::Unseen`]);
    /// tried again at each rebuild.
    Occupied {
        /// The holder's uid, when the kernel's table shows a listening socket.
        uid: Option<u32>,
    },
    /// The bind failed otherwise; the next stream tries again.
    Failed,
}

impl HandOver {
    /// The state on a new stream to the coordinator, whatever happened on the last: due again, because a
    /// coordinator that restarted holds no listener, and one that holds one says so by `EADDRINUSE`.
    pub(crate) fn on_new_stream(&mut self) {
        *self = Self::Pending;
    }

    /// Checks whether `prev`, the binding under which the listener was last handed over or found held, still
    /// matches `current`. When `hpk0`'s interface index or listener address changed (ISSUES #78), clears
    /// `prev`, marks the hand-over [`Self::Pending`] so the agent re-binds and re-hands over the listener,
    /// and returns `true`.
    pub(crate) fn recheck_binding(
        &mut self,
        prev: &mut Option<ListenerBinding>,
        current: ListenerBinding,
    ) -> bool {
        if prev.is_some_and(|recorded| recorded != current) {
            *prev = None;
            *self = Self::Pending;
            true
        } else {
            false
        }
    }

    /// Whether the agent should try now: the hand-over is pending on this stream, or someone other than the
    /// coordinator has the port.
    pub(crate) fn is_due(self) -> bool {
        matches!(self, Self::Pending | Self::Occupied { .. })
    }

    /// The state after a bind on this stream that did not find the port in use: [`Self::Sent`] for a
    /// listener, which the driver sends at once.
    pub(crate) fn after_bind(bound: &Bound) -> Self {
        match bound {
            Bound::Listener(_) => Self::Sent,
            // The holder decides it; see `in_use`.
            Bound::InUse => Self::Occupied { uid: None },
            Bound::NotYet => Self::Pending,
            Bound::Failed(_) => Self::Failed,
        }
    }

    /// The state after a bind that found the port in use, by its holder.
    pub(crate) fn in_use(holder: Holder) -> Self {
        match holder {
            Holder::Own => Self::Held,
            Holder::Other { uid } => Self::Occupied { uid: Some(uid) },
            Holder::Unseen => Self::Occupied { uid: None },
        }
    }

    /// The state after the coordinator answered the hand-over: `Ack` without an object when `taken`, a
    /// `Notice` otherwise. The driver tells which answer is the hand-over's by the order of its requests
    /// ([`crate::coord::Unanswered`]).
    pub(crate) fn answered(&mut self, taken: bool) {
        *self = if taken { Self::Taken } else { Self::Refused };
    }
}

impl fmt::Display for HandOver {
    /// What `status` shows.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => f.write_str("pending"),
            Self::Sent => f.write_str("sent"),
            Self::Taken => f.write_str("taken"),
            Self::Refused => f.write_str("refused"),
            Self::Held => f.write_str("held by the coordinator"),
            Self::Occupied { uid: Some(uid) } => write!(f, "control port taken by uid {uid}"),
            Self::Occupied { uid: None } => f.write_str("control port in use, holder unknown"),
            Self::Failed => f.write_str("bind failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::*;

    fn loopback() -> SocketAddrV6 {
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)
    }

    /// One line of the kernel's table: a socket on `local` in state `state` of uid `uid`, with the address
    /// in the host's byte order, as the kernel writes it.
    fn line(slot: usize, local: SocketAddrV6, state: u8, uid: u32) -> String {
        let mut address = String::new();
        for word in local.ip().octets().as_chunks::<4>().0 {
            write!(address, "{:08X}", u32::from_ne_bytes(*word)).unwrap();
        }
        format!(
            "{slot:4}: {address}:{port:04X} {zero:032}:0000 {state:02X} 00000000:00000000 00:00000000 \
             00000000 {uid:5}        0 4711 1 0000000000000000 100 0 0 10 0",
            port = local.port(),
            zero = 0,
        )
    }

    fn table(lines: &[String]) -> Vec<u8> {
        let mut text = String::from(
            "  sl  local_address                         remote_address                        st \
             tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
        );
        for line in lines {
            text.push_str(line);
            text.push('\n');
        }
        text.into_bytes()
    }

    #[test]
    fn the_listener_is_non_blocking_as_the_coordinator_serves_it() {
        let Bound::Listener(listener) = bind(loopback(), None) else {
            panic!("a bind on loopback succeeds");
        };
        // Non-blocking: an accept with nobody waiting returns at once.
        let error = listener.accept().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn the_listener_is_bound_to_the_device_it_names() {
        // Bound to the loopback device the bind succeeds; bound to one that does not exist it fails, which a
        // bind that ignored the device would not. No test binds to the host's own `hpk0`.
        let Bound::Listener(_on_lo) = bind(loopback(), Some("lo")) else {
            panic!("a bind on loopback through lo succeeds");
        };
        let missing = bind(loopback(), Some("hpktest-none"));
        let Bound::Failed(error) = &missing else {
            panic!("no such device: {missing:?}");
        };
        assert_eq!(error.raw_os_error(), Some(19), "ENODEV: {error}");
        assert_eq!(HandOver::after_bind(&missing), HandOver::Failed);
    }

    #[test]
    fn a_port_in_use_is_in_use_and_a_missing_address_is_not_yet() {
        let Bound::Listener(first) = bind(loopback(), None) else {
            panic!("the first bind on loopback succeeds");
        };
        let SocketAddr::V6(addr) = first.local_addr().unwrap() else {
            panic!("an IPv6 listener");
        };
        let second = bind(addr, None);
        assert!(matches!(second, Bound::InUse), "{second:?}");

        // An address the host does not have, from the documentation range.
        let absent = SocketAddrV6::new("2001:db8::7".parse().unwrap(), 0, 0, 0);
        let missing = bind(absent, None);
        assert!(matches!(missing, Bound::NotYet), "{missing:?}");
        assert!(
            HandOver::after_bind(&missing).is_due(),
            "tried again after the next apply"
        );
        let other = classify(io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(HandOver::after_bind(&other), HandOver::Failed);
        drop(first);
    }

    #[test]
    fn the_holder_of_the_port_comes_from_the_kernels_table() {
        let app: Ipv6Addr = "fd12:3456:789a::1".parse().unwrap();
        let addr = SocketAddrV6::new(app, 8765, 0, 0);
        let any = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 8765, 0, 0);
        let other_port = SocketAddrV6::new(app, 8766, 0, 0);
        let other_address = SocketAddrV6::new("fd12:3456:789a::2".parse().unwrap(), 8765, 0, 0);
        let established = 0x01;

        // The coordinator's listener, created by the agent (uid 0).
        let own = table(&[line(0, addr, TCP_LISTEN, 0)]);
        assert_eq!(holder(&own, addr, 0), Holder::Own);
        assert_eq!(HandOver::in_use(Holder::Own), HandOver::Held);

        // A local user listening on every address has taken the port.
        let squatter = table(&[line(0, any, TCP_LISTEN, 1000)]);
        assert_eq!(holder(&squatter, addr, 0), Holder::Other { uid: 1000 });
        let state = HandOver::in_use(holder(&squatter, addr, 0));
        assert_eq!(state, HandOver::Occupied { uid: Some(1000) });
        assert!(state.is_due(), "tried again");
        assert_eq!(state.to_string(), "control port taken by uid 1000");

        // Beside the coordinator's own, another uid's socket still counts.
        let both = table(&[line(0, addr, TCP_LISTEN, 0), line(1, any, TCP_LISTEN, 1000)]);
        assert_eq!(holder(&both, addr, 0), Holder::Other { uid: 1000 });

        // Sockets that do not conflict: another port, another address, or not listening.
        let unrelated = table(&[
            line(0, other_port, TCP_LISTEN, 1000),
            line(1, other_address, TCP_LISTEN, 1000),
            line(2, addr, established, 1000),
        ]);
        assert_eq!(holder(&unrelated, addr, 0), Holder::Unseen);
        assert_eq!(HandOver::in_use(Holder::Unseen), HandOver::Occupied { uid: None });
        assert_eq!(holder(b"", addr, 0), Holder::Unseen);
    }

    #[test]
    fn the_table_reads_the_address_in_the_hosts_byte_order() {
        // `::1` as the kernel of a little-endian host writes it, and the port in hexadecimal.
        let little = "   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 \
                      0A 00000000:00000000 00:00000000 00000000     0        0 15324 1 0000000000000000 \
                      100 0 0 10 0";
        let expected = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 631, 0, 0);
        if cfg!(target_endian = "little") {
            assert_eq!(listening(little), Some((expected, 0)));
        }
        // Whatever the host, a line written from an address reads back as it.
        assert_eq!(
            listening(&line(0, expected, TCP_LISTEN, 42)),
            Some((expected, 42))
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_listener_of_this_process_is_its_own() {
        // The table of this host's namespace shows a listener the test holds as one of its own uid.
        let Bound::Listener(listener) = bind(loopback(), None) else {
            panic!("a bind on loopback succeeds");
        };
        let SocketAddr::V6(addr) = listener.local_addr().unwrap() else {
            panic!("an IPv6 listener");
        };
        assert_eq!(holder_of(addr).await, Holder::Own);
        drop(listener);
        assert_eq!(holder_of(addr).await, Holder::Unseen);
    }

    #[test]
    fn every_new_stream_tries_again_whatever_the_last_one_did() {
        for end in [
            HandOver::Taken,
            HandOver::Refused,
            HandOver::Held,
            HandOver::Failed,
            HandOver::Sent,
            HandOver::Occupied { uid: Some(1000) },
        ] {
            let mut state = end;
            state.on_new_stream();
            assert_eq!(state, HandOver::Pending, "after {end:?}");
        }
        assert!(!HandOver::Held.is_due(), "held: nothing more on this stream");
        let mut sent = HandOver::Sent;
        sent.answered(true);
        assert_eq!(sent, HandOver::Taken);
        let mut sent = HandOver::Sent;
        sent.answered(false);
        assert_eq!(sent, HandOver::Refused);
    }

    #[test]
    fn a_changed_hpk0_index_or_address_makes_the_hand_over_due_again() {
        // ISSUES #78: when hpk0 is deleted and recreated with a new interface index, a previously
        // Taken or Held hand-over becomes Pending again so the agent re-binds and re-hands over.
        let addr = SocketAddrV6::new("fd12:3456:789a::1".parse().unwrap(), 8765, 0, 0);
        let other_port = SocketAddrV6::new("fd12:3456:789a::1".parse().unwrap(), 8766, 0, 0);
        let first = ListenerBinding {
            addr,
            ifindex: Some(4),
        };
        let recreated = ListenerBinding {
            addr,
            ifindex: Some(5),
        };
        let moved_port = ListenerBinding {
            addr: other_port,
            ifindex: Some(4),
        };

        for initial in [HandOver::Taken, HandOver::Held] {
            let mut state = initial;
            let mut prev = Some(first);
            assert!(!state.recheck_binding(&mut prev, first), "unchanged binding");
            assert_eq!(state, initial);
            assert_eq!(prev, Some(first));

            assert!(state.recheck_binding(&mut prev, recreated), "ifindex changed");
            assert_eq!(state, HandOver::Pending);
            assert!(state.is_due());
            assert_eq!(prev, None);

            let mut state = initial;
            let mut prev = Some(first);
            assert!(state.recheck_binding(&mut prev, moved_port), "port changed");
            assert_eq!(state, HandOver::Pending);
            assert_eq!(prev, None);
        }
    }

    proptest! {
        #[test]
        fn any_table_is_read_without_a_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..2048),
            port: u16,
        ) {
            let addr = SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0);
            let _ = holder(&bytes, addr, 0);
        }

        #[test]
        fn any_line_of_hex_and_spaces_is_read_without_a_panic(line in "[0-9A-Fa-f: +-]{0,200}") {
            let _ = listening(&line);
        }
    }
}
