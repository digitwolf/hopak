//! The control listener that the agent on the coordinator host hands over on `agent.sock` (DESIGN.md section
//! 4.2, decision-log row 104, ISSUES #26).
//!
//! The coordinator may not create an IP socket: its unit sets `RestrictAddressFamilies=AF_UNIX`, which
//! filters `socket()` and leaves `accept()` on a passed descriptor alone. So the agent binds the TCP control
//! listener and sends it as `SCM_RIGHTS` with the bytes of a `ControlListener{}` frame, in one `sendmsg`.
//!
//! # Receiving descriptors
//!
//! A read without room for control data installs no descriptor: the kernel drops one that arrives where
//! nobody asked for it, which is how `admin.sock` closes any it is sent. The agent socket reads every chunk
//! with `recvmsg`, with room for one descriptor and `MSG_CMSG_CLOEXEC`. Linux ends such a read with the
//! data that carried the descriptors, so they belong to the frame whose bytes end the read: the last frame
//! the read completes, or, when the read ends inside a frame, the frame in progress, once it completes
//! (`distribute`). A descriptor that comes with any other frame, more than one descriptor, and every
//! descriptor of a read whose control data was truncated, is closed.
//!
//! Both sockets of the daemon read through tokio's readiness and `try_io` (`recv_unix`), never through
//! `AsyncRead`. On Linux tokio takes a read shorter than the buffer to mean that the socket is drained and
//! waits for the next readiness event; a read that ends where a descriptor came is short with more data
//! queued behind it, so the frames after a descriptor would wait for the client's next write. `try_io`
//! waits again only when the socket says `EAGAIN`.
//!
//! # Checking the listener
//!
//! [`inspect`] reads what the kernel says of the socket, and [`judge`] holds it to what the roster in force
//! expects ([`Expected`]): a listening TCP socket of family `AF_INET6`, bound to the control port and, once
//! the roster names a coordinator host, to that member's app IPv6 address. The first listener that passes is
//! kept for the lifetime of the process ([`ListenerSlot`]); it survives the agent's reconnects.
//!
//! No `unsafe` code: `rustix` wraps the system calls.

use std::io::{self, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::{Arc, Mutex};

use hopak_proto::Roles;
use rustix::net::{
    AddressFamily, Protocol, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SocketType,
    ipproto, sockopt,
};
use tokio::io::Interest;
use tokio::net::UnixStream;
use tokio::net::unix::OwnedReadHalf;
use tokio::sync::oneshot;

use crate::error::ListenerRefusal;
use crate::snapshot::Snapshot;

/// The control port before the coordinator holds a roster: the default of section 13.2.
pub const DEFAULT_CONTROL_PORT: u16 = 8765;

/// What one read of a stream gave: how many bytes, and the descriptors that came with them.
#[derive(Debug, Default)]
pub(crate) struct Received {
    /// The bytes read; 0 at the end of the stream.
    pub(crate) len: usize,
    /// The descriptors that came with them, if any.
    pub(crate) carried: Option<Carried<OwnedFd>>,
}

/// Descriptors that came with the bytes of a read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Carried<F> {
    /// The descriptors received.
    pub(crate) fds: Vec<F>,
    /// Whether the kernel truncated the control data, which loses descriptors.
    pub(crate) truncated: bool,
}

impl<F> Carried<F> {
    /// Adds the descriptors of another read for the same frame.
    fn merge(&mut self, other: Self) {
        self.fds.extend(other.fds);
        self.truncated |= other.truncated;
    }
}

/// Reads one chunk from a Unix socket of the daemon, waiting through tokio's readiness: with `recvmsg` and
/// the descriptors that came with the bytes when `descriptors` holds, and otherwise with `recv`, which
/// takes none.
pub(crate) async fn recv_unix(
    half: &OwnedReadHalf,
    buffer: &mut [u8],
    descriptors: bool,
) -> io::Result<Received> {
    loop {
        half.readable().await?;
        let stream: &UnixStream = half.as_ref();
        let read = || {
            if descriptors {
                recv_once(stream, &mut *buffer)
            } else {
                let (_, len) = rustix::net::recv(stream, &mut *buffer, RecvFlags::empty())?;
                Ok(Received { len, carried: None })
            }
        };
        match stream.try_io(Interest::READABLE, read) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            done => return done,
        }
    }
}

/// One `recvmsg` with room for one descriptor, as `cmsg_space!` sizes it. rustix adds room to align the
/// buffer, so two to four descriptors fit, by the buffer's address; more truncate the control data.
fn recv_once(socket: impl AsFd, buffer: &mut [u8]) -> io::Result<Received> {
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let capacity = buffer.len();
    let mut iov = [IoSliceMut::new(buffer)];
    let message = rustix::net::recvmsg(socket, &mut iov, &mut control, RecvFlags::CMSG_CLOEXEC)?;
    let mut fds = Vec::new();
    for ancillary in control.drain() {
        if let RecvAncillaryMessage::ScmRights(rights) = ancillary {
            fds.extend(rights);
        }
    }
    let truncated = message.flags.contains(ReturnFlags::CTRUNC);
    let carried = (truncated || !fds.is_empty()).then_some(Carried { fds, truncated });
    Ok(Received {
        len: message.bytes.min(capacity),
        carried,
    })
}

/// Gives the descriptors of one read to the frames it completed: `frames` is how many it completed and
/// `idle` whether it ended between two frames. Descriptors kept for a frame in progress (`pending`) go to
/// the first frame the read completes. Descriptors of this read go to its last completed frame if the read
/// ended between frames, and are kept in `pending` for the frame in progress if not.
///
/// Returns the index of each frame of this read that has descriptors, with them, in rising order. What a read
/// brings that no frame can take is dropped, which closes it.
pub(crate) fn distribute<F>(
    pending: &mut Option<Carried<F>>,
    arrived: Option<Carried<F>>,
    frames: usize,
    idle: bool,
) -> Vec<(usize, Carried<F>)> {
    let mut given: Vec<(usize, Carried<F>)> = Vec::new();
    if frames > 0
        && let Some(kept) = pending.take()
    {
        given.push((0, kept));
    }
    let Some(arrived) = arrived else {
        return given;
    };
    if !idle {
        match pending {
            Some(kept) => kept.merge(arrived),
            None => *pending = Some(arrived),
        }
        return given;
    }
    let Some(last) = frames.checked_sub(1) else {
        // A read that ends between frames and completed none brought no bytes: nothing takes them.
        return given;
    };
    match given.last_mut() {
        Some((index, kept)) if *index == last => kept.merge(arrived),
        _ => given.push((last, arrived)),
    }
    given
}

/// What the kernel says of a socket handed over as the control listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenerFacts {
    /// `SO_DOMAIN`.
    pub family: AddressFamily,
    /// `SO_TYPE`.
    pub kind: SocketType,
    /// `SO_PROTOCOL`, if the kernel names one.
    pub protocol: Option<Protocol>,
    /// `SO_ACCEPTCONN`: whether the socket listens.
    pub listening: bool,
    /// The address it is bound to, if it is an IPv6 one.
    pub local: Option<SocketAddrV6>,
}

/// Reads the facts of a socket.
///
/// # Errors
///
/// [`ListenerRefusal::Unreadable`] when the descriptor is no socket, or the kernel does not say.
pub fn inspect(socket: BorrowedFd<'_>) -> Result<ListenerFacts, ListenerRefusal> {
    let unreadable = |errno| ListenerRefusal::Unreadable { errno };
    let family = sockopt::socket_domain(socket).map_err(unreadable)?;
    let kind = sockopt::socket_type(socket).map_err(unreadable)?;
    let protocol = sockopt::socket_protocol(socket).map_err(unreadable)?;
    let listening = sockopt::socket_acceptconn(socket).map_err(unreadable)?;
    let local = rustix::net::getsockname(socket)
        .ok()
        .and_then(|address| SocketAddrV6::try_from(address).ok());
    Ok(ListenerFacts {
        family,
        kind,
        protocol,
        listening,
        local,
    })
}

/// What the roster in force expects of the control listener (DESIGN.md section 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected {
    /// The roster's control port, or [`DEFAULT_CONTROL_PORT`] before there is a roster.
    pub port: u16,
    /// The app IPv6 address of the coordinator host, once the roster names one.
    pub address: Option<Ipv6Addr>,
}

impl Expected {
    /// What the roster of `snapshot` expects.
    pub fn of(snapshot: &Snapshot) -> Self {
        let Some(roster) = snapshot.state().and_then(hopak_trust::TrustState::roster) else {
            return Self {
                port: DEFAULT_CONTROL_PORT,
                address: None,
            };
        };
        let roster = roster.object();
        let host = roster.members_with(Roles::COORDINATOR).next();
        Self {
            port: roster.params().control_port(),
            address: host.map(|host| roster.address_plan().ula().app(host.node_id())),
        }
    }
}

/// Holds the facts of a socket to what the roster expects. The checks run in a fixed order, so that the
/// first fault is the one reported.
///
/// # Errors
///
/// The [`ListenerRefusal`] of the first check that fails.
pub fn judge(facts: &ListenerFacts, expected: Expected) -> Result<(), ListenerRefusal> {
    if facts.family != AddressFamily::INET6 {
        return Err(ListenerRefusal::Family);
    }
    if facts.kind != SocketType::STREAM {
        return Err(ListenerRefusal::Type);
    }
    if facts.protocol != Some(ipproto::TCP) {
        return Err(ListenerRefusal::Protocol);
    }
    if !facts.listening {
        return Err(ListenerRefusal::NotListening);
    }
    let found = facts.local.map(|local| local.port()).unwrap_or(0);
    if found != expected.port {
        return Err(ListenerRefusal::Port {
            expected: expected.port,
            found,
        });
    }
    if let Some(local) = facts.local {
        let ip = *local.ip();
        if let Some(expected_ip) = expected.address {
            if ip != expected_ip {
                return Err(ListenerRefusal::Address {
                    expected: expected_ip,
                    found: ip,
                });
            }
        } else if ip.is_unspecified() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified()) {
            // Refuse pre-roster wildcard listeners (`[::]` or `[::ffff:0.0.0.0]`): the first
            // handed-over listener is kept for the process lifetime and must never stay bound to
            // all interfaces (CORE-13).
            return Err(ListenerRefusal::Unspecified);
        }
    }
    Ok(())
}

/// Where the first valid control listener goes: to the accept loop, which keeps it for the lifetime of the
/// process (DESIGN.md section 4.2). Every clone is the same slot, so the agent's later sessions find it
/// taken.
#[derive(Debug, Clone)]
pub struct ListenerSlot {
    accept: Arc<Mutex<Option<oneshot::Sender<std::net::TcpListener>>>>,
}

impl ListenerSlot {
    /// An empty slot, and the end the accept loop waits on for the listener.
    pub fn new() -> (Self, oneshot::Receiver<std::net::TcpListener>) {
        let (sender, receiver) = oneshot::channel();
        let slot = Self {
            accept: Arc::new(Mutex::new(Some(sender))),
        };
        (slot, receiver)
    }

    /// Whether the slot was given a listener, or can no longer take one.
    pub fn is_taken(&self) -> bool {
        self.accept.lock().map(|slot| slot.is_none()).unwrap_or(true)
    }

    /// Gives the slot its listener. The first call takes the slot; a later one is refused, and the listener
    /// it brought is closed when it is dropped.
    fn offer(&self, listener: std::net::TcpListener) -> Result<(), ListenerRefusal> {
        let sender = self.accept.lock().ok().and_then(|mut slot| slot.take());
        let Some(sender) = sender else {
            return Err(ListenerRefusal::Held);
        };
        sender
            .send(listener)
            .map_err(|_closed| ListenerRefusal::NotServing)
    }
}

/// Takes the listener that came with a `ControlListener` frame: exactly one descriptor, whole control data, a
/// socket [`judge`] passes against `expected`, and an empty slot. Returns the address it is bound to.
///
/// Every descriptor that is not kept is closed when this returns.
pub(crate) fn take(
    carried: Option<Carried<OwnedFd>>,
    expected: Expected,
    slot: &ListenerSlot,
) -> Result<Option<SocketAddrV6>, ListenerRefusal> {
    let Some(carried) = carried else {
        return Err(ListenerRefusal::NoDescriptor);
    };
    if carried.truncated {
        return Err(ListenerRefusal::Truncated);
    }
    let fd = match <[OwnedFd; 1]>::try_from(carried.fds) {
        Ok([fd]) => fd,
        Err(fds) if fds.is_empty() => return Err(ListenerRefusal::NoDescriptor),
        Err(fds) => return Err(ListenerRefusal::Descriptors { count: fds.len() }),
    };
    let facts = inspect(fd.as_fd())?;
    judge(&facts, expected)?;
    // The accept loop is driven by tokio's readiness, which needs the socket in non-blocking mode.
    rustix::io::ioctl_fionbio(&fd, true).map_err(|errno| ListenerRefusal::Unreadable { errno })?;
    slot.offer(std::net::TcpListener::from(fd))?;
    Ok(facts.local)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn carried(fds: &[u32]) -> Carried<u32> {
        Carried {
            fds: fds.to_vec(),
            truncated: false,
        }
    }

    #[test]
    fn descriptors_go_to_the_last_frame_a_read_completes() {
        let mut pending = None;
        let given = distribute(&mut pending, Some(carried(&[7])), 3, true);
        assert_eq!(
            given,
            [(
                2,
                Carried {
                    fds: vec![7],
                    truncated: false
                }
            )]
        );
        assert_eq!(pending, None);
    }

    #[test]
    fn descriptors_of_a_read_that_ends_inside_a_frame_wait_for_that_frame() {
        let mut pending = None;
        // The read completes one frame and ends inside the next: the descriptor waits.
        assert_eq!(distribute(&mut pending, Some(carried(&[7])), 1, false), []);
        assert_eq!(pending, Some(carried(&[7])));
        // A read that completes nothing keeps it waiting, and a second descriptor joins it.
        assert_eq!(distribute(&mut pending, Some(carried(&[8])), 0, false), []);
        // The read that completes the frame gives both to it, and its own to its last frame.
        let given = distribute(&mut pending, Some(carried(&[9])), 2, true);
        assert_eq!(
            given,
            [
                (
                    0,
                    Carried {
                        fds: vec![7, 8],
                        truncated: false
                    }
                ),
                (
                    1,
                    Carried {
                        fds: vec![9],
                        truncated: false
                    }
                )
            ]
        );
        assert_eq!(pending, None);
    }

    #[test]
    fn a_waiting_descriptor_and_a_new_one_for_the_same_frame_are_merged() {
        let mut pending = Some(carried(&[7]));
        let given = distribute(&mut pending, Some(carried(&[8])), 1, true);
        assert_eq!(
            given,
            [(
                0,
                Carried {
                    fds: vec![7, 8],
                    truncated: false
                }
            )]
        );
    }

    #[test]
    fn descriptors_of_a_read_without_a_frame_are_dropped() {
        let mut pending = None;
        assert_eq!(distribute(&mut pending, Some(carried(&[7])), 0, true), []);
        assert_eq!(pending, None);
    }

    fn facts() -> ListenerFacts {
        ListenerFacts {
            family: AddressFamily::INET6,
            kind: SocketType::STREAM,
            protocol: Some(ipproto::TCP),
            listening: true,
            local: Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8765, 0, 0)),
        }
    }

    #[test]
    fn the_judge_reports_the_first_fault_in_its_order() {
        let anywhere = Expected {
            port: 8765,
            address: None,
        };
        assert_eq!(judge(&facts(), anywhere), Ok(()));
        let udp = ListenerFacts {
            kind: SocketType::DGRAM,
            protocol: Some(ipproto::UDP),
            listening: false,
            ..facts()
        };
        assert_eq!(judge(&udp, anywhere), Err(ListenerRefusal::Type));
        let ipv4 = ListenerFacts {
            family: AddressFamily::INET,
            local: None,
            ..facts()
        };
        assert_eq!(judge(&ipv4, anywhere), Err(ListenerRefusal::Family));
        let idle = ListenerFacts {
            listening: false,
            ..facts()
        };
        assert_eq!(judge(&idle, anywhere), Err(ListenerRefusal::NotListening));
        let other_port = Expected {
            port: 9000,
            address: None,
        };
        assert_eq!(
            judge(&facts(), other_port),
            Err(ListenerRefusal::Port {
                expected: 9000,
                found: 8765
            })
        );
    }

    #[test]
    fn once_the_roster_names_a_coordinator_the_listener_must_be_bound_to_its_app_address() {
        let host: Ipv6Addr = "fd00:db8::1".parse().unwrap();
        let expected = Expected {
            port: 8765,
            address: Some(host),
        };
        assert_eq!(
            judge(&facts(), expected),
            Err(ListenerRefusal::Address {
                expected: host,
                found: Ipv6Addr::LOCALHOST
            })
        );
        let on_host = ListenerFacts {
            local: Some(SocketAddrV6::new(host, 8765, 0, 0)),
            ..facts()
        };
        assert_eq!(judge(&on_host, expected), Ok(()));
        // The wildcard address is not the host's address either.
        let wildcard = ListenerFacts {
            local: Some(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 8765, 0, 0)),
            ..facts()
        };
        assert!(matches!(
            judge(&wildcard, expected),
            Err(ListenerRefusal::Address { .. })
        ));
    }

    #[test]
    fn pre_roster_unspecified_wildcard_listeners_are_refused() {
        let anywhere = Expected {
            port: 8765,
            address: None,
        };
        let wildcard_v6 = ListenerFacts {
            local: Some(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 8765, 0, 0)),
            ..facts()
        };
        assert_eq!(judge(&wildcard_v6, anywhere), Err(ListenerRefusal::Unspecified));

        let wildcard_v4_mapped = ListenerFacts {
            local: Some(SocketAddrV6::new(
                std::net::Ipv4Addr::UNSPECIFIED.to_ipv6_mapped(),
                8765,
                0,
                0,
            )),
            ..facts()
        };
        assert_eq!(
            judge(&wildcard_v4_mapped, anywhere),
            Err(ListenerRefusal::Unspecified)
        );
    }
}
