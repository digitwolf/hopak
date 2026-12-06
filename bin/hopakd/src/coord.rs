//! The agent's stream to the coordinator on the same host, `/run/hopak-coord/agent.sock` (DESIGN.md
//! sections 4.3 and 4.6): framed `Envelope`s without `Challenge` and `Auth`.
//!
//! The agent opens it with `Hello{heads}`, which fetches what it lacks and subscribes it; the coordinator
//! then pushes an `Update` whenever its state changes. The agent sends what the coordinator lacks, its own
//! record with `PublishRecord` and rosters with an `Update`, and a `Ping` within the session's idle limit.
//! Reconnects back off from 1 to 60 s with jitter (section 4.2). On this stream the agent also hands the
//! coordinator the TCP control listener ([`CoordLink::send_listener`], decision-log row 104). The TCP
//! control stream to a coordinator on another host is in [`crate::control`].

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::net::TcpListener;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;
use std::time::Duration;

use hopak_proto::frame::{self, FrameDecoder};
use hopak_proto::wire::{self, Envelope, envelope::Msg};
use hopak_proto::{FrameError, NodeId, RecordSeq, Serial, chain};
use hopak_trust::{TrustState, Verified};
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::UnixStream;

/// How often the agent pings: 55 s, a third of the coordinator's idle limit of 165 s (section 4.2).
pub(crate) const PING_INTERVAL: Duration = Duration::from_secs(55);
/// How long connecting and each write may take.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// The first pause before a reconnect.
pub(crate) const MIN_BACKOFF: Duration = Duration::from_secs(1);
/// The longest pause before a reconnect.
pub(crate) const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Why the stream ended or could not be used.
#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    /// Connecting failed.
    #[error("connecting to the coordinator")]
    Connect {
        /// What the system reported.
        #[source]
        source: std::io::Error,
    },
    /// Reading or writing failed.
    #[error("the stream to the coordinator failed")]
    Stream {
        /// What the system reported.
        #[source]
        source: std::io::Error,
    },
    /// A wait took longer than 10 s.
    #[error("the coordinator took longer than {secs} s", secs = IO_TIMEOUT.as_secs())]
    TimedOut,
    /// The coordinator closed the stream.
    #[error("the coordinator closed the stream")]
    Closed,
    /// The framing broke, or a frame to send did not fit one.
    #[error("the framing of the stream broke")]
    Framing {
        /// What the frame codec found.
        #[source]
        source: FrameError,
    },
    /// The coordinator's socket took part of the frame that carries the control listener. The descriptor
    /// went with the first byte, so the frame is not sent again and the stream is given up.
    #[error("the coordinator's socket took {written} of the {len} bytes of the listener's frame")]
    ShortWrite {
        /// The bytes written.
        written: usize,
        /// The length of the frame.
        len: usize,
    },
    /// The coordinator left 1024 requests unanswered; the stream is given up.
    #[error("the coordinator left {MAX_UNANSWERED} requests unanswered")]
    Unanswered,
}

/// The most requests the agent keeps waiting for an answer on one stream; one more gives the stream up.
/// The coordinator answers each at once, so a stream that reaches it is broken.
pub(crate) const MAX_UNANSWERED: usize = 1024;

/// A request on the stream that the coordinator answers (DESIGN.md section 4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asked {
    /// `Hello`, answered with the coordinator's `Hello`, or a `Notice`.
    Hello,
    /// `PublishRecord`, answered with `Ack` that names the record, or a `Notice`.
    Record,
    /// `ControlListener`, answered with `Ack` without an object, or a `Notice`.
    Listener,
}

/// The requests of one stream that the coordinator has not answered yet, in the order they were sent.
///
/// The coordinator answers the requests of a session one by one, in order, each with one message, so the
/// oldest request is the one an answer is for. A `Hello` or an `Ack` says which kind it answers; a `Notice`
/// does not, and goes to the oldest request ([`Self::notice`]).
#[derive(Debug, Default)]
pub(crate) struct Unanswered {
    asked: VecDeque<Asked>,
}

impl Unanswered {
    /// Records a request just sent; `false` when [`MAX_UNANSWERED`] are waiting already, which gives the
    /// stream up.
    pub(crate) fn push(&mut self, asked: Asked) -> bool {
        if self.asked.len() >= MAX_UNANSWERED {
            return false;
        }
        self.asked.push_back(asked);
        true
    }

    /// An answer that says which kind of request it answers: the oldest of that kind is answered. `false`
    /// when none of that kind was waiting, as for an answer to a request of an earlier stream.
    pub(crate) fn answered(&mut self, kind: Asked) -> bool {
        let Some(at) = self.asked.iter().position(|asked| *asked == kind) else {
            return false;
        };
        self.asked.remove(at);
        true
    }

    /// A `Notice`: the request it answers, the oldest waiting, or `None` when none waits, as for the one a
    /// coordinator with too many sessions sends before it closes the stream.
    pub(crate) fn notice(&mut self) -> Option<Asked> {
        self.asked.pop_front()
    }

    /// How many `Hello`s wait for an answer.
    pub(crate) fn hellos(&self) -> usize {
        self.asked.iter().filter(|asked| **asked == Asked::Hello).count()
    }

    /// Forgets every request: the stream they were sent on has ended.
    pub(crate) fn clear(&mut self) {
        self.asked.clear();
    }
}

/// One open stream to the coordinator.
#[derive(Debug)]
pub(crate) struct CoordLink {
    stream: UnixStream,
    /// The read buffer, on the heap so that the future that reads stays small.
    buffer: Vec<u8>,
    decoder: FrameDecoder,
    pending: VecDeque<Msg>,
    /// Frames that were not a message this version knows, counted and skipped.
    pub(crate) skipped: u64,
}

impl CoordLink {
    /// Connects to the coordinator's agent socket.
    pub(crate) async fn connect(path: &Path) -> Result<Self, LinkError> {
        let stream = tokio::time::timeout(IO_TIMEOUT, UnixStream::connect(path))
            .await
            .map_err(|_elapsed| LinkError::TimedOut)?
            .map_err(|source| LinkError::Connect { source })?;
        Ok(Self::from_stream(stream))
    }

    /// The link over a stream that is connected already.
    fn from_stream(stream: UnixStream) -> Self {
        Self {
            stream,
            buffer: vec![0; 16 * 1024],
            decoder: FrameDecoder::new(),
            pending: VecDeque::new(),
            skipped: 0,
        }
    }

    /// Hands the coordinator the control listener (DESIGN.md section 4.2, decision-log row 104): the frame
    /// `ControlListener{}` and the descriptor as `SCM_RIGHTS` in one `sendmsg`, under [`IO_TIMEOUT`]. The
    /// agent's copy is closed whatever happened, so the coordinator holds the only one.
    ///
    /// # Errors
    ///
    /// [`LinkError::ShortWrite`] when the socket took part of the frame, and the errors of [`Self::send`].
    /// Each leaves the stream broken; the driver drops it.
    pub(crate) async fn send_listener(&mut self, listener: TcpListener) -> Result<(), LinkError> {
        let mut bytes = Vec::new();
        let msg = Msg::ControlListener(wire::ControlListener {});
        frame::encode(&Envelope::from(msg), &mut bytes).map_err(|source| LinkError::Framing { source })?;
        let sent =
            tokio::time::timeout(IO_TIMEOUT, send_with_fd(&self.stream, &bytes, listener.as_fd())).await;
        drop(listener);
        match sent {
            Err(_) => Err(LinkError::TimedOut),
            Ok(Err(source)) => Err(LinkError::Stream { source }),
            Ok(Ok(written)) if written == bytes.len() => Ok(()),
            Ok(Ok(written)) => Err(LinkError::ShortWrite {
                written,
                len: bytes.len(),
            }),
        }
    }

    /// Sends one message under [`IO_TIMEOUT`].
    pub(crate) async fn send(&mut self, msg: Msg) -> Result<(), LinkError> {
        let mut bytes = Vec::new();
        frame::encode(&Envelope::from(msg), &mut bytes).map_err(|source| LinkError::Framing { source })?;
        let write = async {
            self.stream.write_all(&bytes).await?;
            self.stream.flush().await
        };
        tokio::time::timeout(IO_TIMEOUT, write)
            .await
            .map_err(|_elapsed| LinkError::TimedOut)?
            .map_err(|source| LinkError::Stream { source })
    }

    /// The next message from the coordinator. Frames that hold no message this version knows are counted
    /// and skipped; a length over the limit ends the stream.
    ///
    /// It is cancel-safe: the one wait is a read, and what it read is framed before it returns.
    pub(crate) async fn next(&mut self) -> Result<Msg, LinkError> {
        loop {
            if let Some(msg) = self.pending.pop_front() {
                return Ok(msg);
            }
            let read = self
                .stream
                .read(&mut self.buffer)
                .await
                .map_err(|source| LinkError::Stream { source })?;
            let Some(mut input) = self.buffer.get(..read).filter(|input| !input.is_empty()) else {
                return Err(LinkError::Closed);
            };
            while let Some(body) = self
                .decoder
                .next_frame(&mut input)
                .map_err(|source| LinkError::Framing { source })?
            {
                match frame::decode_envelope(&body) {
                    Ok(msg) => self.pending.push_back(msg),
                    Err(error) => {
                        self.skipped = self.skipped.saturating_add(1);
                        tracing::debug!(error = %chain(&error), "frame from the coordinator skipped");
                    }
                }
            }
        }
    }
}

/// Writes `bytes` and the descriptor `fd` as `SCM_RIGHTS` in one `sendmsg` on the non-blocking `stream`,
/// waiting for it to be writable; the number of bytes the socket took comes back. Nothing is sent again:
/// the descriptor goes with the first byte that is written.
async fn send_with_fd(stream: &UnixStream, bytes: &[u8], fd: BorrowedFd<'_>) -> io::Result<usize> {
    loop {
        stream.writable().await?;
        let sent = stream.try_io(Interest::WRITABLE, || {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            let fds = [fd];
            if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
                return Err(io::Error::other(
                    "no room for the descriptor in the control message",
                ));
            }
            let iov = [IoSlice::new(bytes)];
            rustix::net::sendmsg(stream, &iov, &mut control, SendFlags::NOSIGNAL).map_err(io::Error::from)
        });
        match sent {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            other => return other,
        }
    }
}

/// What a node holds, as `Heads` (DESIGN.md section 13.3): the serial and hash of its roster and the `seq`
/// of each record.
pub(crate) fn heads(state: &TrustState) -> wire::Heads {
    wire::Heads {
        roster_serial: state.serial().map(Serial::get).unwrap_or(0),
        roster_hash: state.hash().map(Vec::from).unwrap_or_default(),
        record_seqs: state
            .records()
            .map(|record| wire::RecordHead {
                node_id: record.object().node_id().into(),
                seq: record.object().seq().get(),
            })
            .collect(),
        crl_number: state.crl_number().map(hopak_proto::CrlNumber::get).unwrap_or(0),
    }
}

/// The `seq` of node `node`'s record in `heads`, if they name one.
pub(crate) fn seq_in(heads: &wire::Heads, node: NodeId) -> Option<RecordSeq> {
    heads
        .record_seqs
        .iter()
        .find(|head| head.node_id == u32::from(node))
        .map(|head| RecordSeq::from(head.seq))
}

/// What the coordinator lacks of `state`, by its heads: the rosters above its serial, and the records of
/// other nodes it holds an older `seq` of or none. The node's own record goes separately, as
/// `PublishRecord`, so that the coordinator answers it.
pub(crate) fn missing(state: &TrustState, theirs: &wire::Heads, me: NodeId) -> wire::Update {
    let above = Serial::from(theirs.roster_serial.saturating_add(1));
    let roster_path = match state.serial() {
        Some(ours) if ours.get() > theirs.roster_serial => {
            state.rosters_since(above).map(Verified::to_wire).collect()
        }
        Some(_) | None => Vec::new(),
    };
    let records = state
        .records()
        .filter(|record| record.object().node_id() != me)
        .filter(|record| {
            let object = record.object();
            seq_in(theirs, object.node_id()).is_none_or(|seq| seq < object.seq())
        })
        .map(Verified::to_wire)
        .collect();
    let crls = state
        .crl()
        .filter(|crl| crl.object().crl_number().get() > theirs.crl_number)
        .map(Verified::to_wire)
        .into_iter()
        .collect();
    wire::Update {
        roster_path,
        records,
        freshness: Vec::new(),
        presence: None,
        server_time: 0,
        crls,
    }
}

#[cfg(test)]
mod tests {
    use std::io::IoSliceMut;
    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

    use hopak_proto::frame::decode_envelope;
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};

    use super::*;
    use crate::handover::{self, Bound};

    fn listener() -> TcpListener {
        let loopback = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0);
        let Bound::Listener(listener) = handover::bind(loopback, None) else {
            panic!("a bind on loopback succeeds");
        };
        listener
    }

    fn v6(addr: SocketAddr) -> SocketAddrV6 {
        let SocketAddr::V6(addr) = addr else {
            panic!("an IPv6 listener: {addr}");
        };
        addr
    }

    /// What the coordinator would read: the bytes of one `recvmsg` and the descriptors that came with them.
    fn receive(stream: &std::os::unix::net::UnixStream) -> (Vec<u8>, Vec<std::os::fd::OwnedFd>) {
        let mut bytes = [0_u8; 64];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let mut iov = [IoSliceMut::new(&mut bytes)];
        let got = rustix::net::recvmsg(stream, &mut iov, &mut control, RecvFlags::CMSG_CLOEXEC).unwrap();
        let mut fds = Vec::new();
        for message in control.drain() {
            if let RecvAncillaryMessage::ScmRights(rights) = message {
                fds.extend(rights);
            }
        }
        (bytes[..got.bytes].to_vec(), fds)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_listener_goes_in_one_message_with_its_frame_and_the_agent_keeps_no_copy() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut link = CoordLink::from_stream(ours);
        let listener = listener();
        let addr = listener.local_addr().unwrap();
        link.send_listener(listener).await.unwrap();

        let theirs = theirs.into_std().unwrap();
        theirs.set_nonblocking(false).unwrap();
        let (bytes, mut fds) = receive(&theirs);
        // One whole frame, and nothing but it, came in the message that carried the descriptor.
        let mut input = bytes.as_slice();
        let body = FrameDecoder::new().next_frame(&mut input).unwrap().unwrap();
        assert_eq!(input, [0_u8; 0], "one frame and nothing after it");
        let msg = decode_envelope(&body).unwrap();
        assert!(matches!(msg, Msg::ControlListener(_)), "{msg:?}");
        assert_eq!(fds.len(), 1, "one descriptor");

        // The descriptor is the listening socket: it takes a connection.
        let received = TcpListener::from(fds.pop().unwrap());
        assert_eq!(received.local_addr().unwrap(), addr);
        drop(std::net::TcpStream::connect(addr).unwrap());
        // Once the receiver closes it, nothing holds the port: the agent closed its copy.
        drop(received);
        let again = handover::bind(v6(addr), None);
        assert!(matches!(again, Bound::Listener(_)), "{again:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_coordinator_that_has_gone_breaks_the_hand_over_and_the_copy_is_closed_all_the_same() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        drop(theirs);
        let mut link = CoordLink::from_stream(ours);
        let listener = listener();
        let addr = listener.local_addr().unwrap();
        let error = link.send_listener(listener).await.unwrap_err();
        assert!(matches!(error, LinkError::Stream { .. }), "{error:?}");
        let again = handover::bind(v6(addr), None);
        assert!(matches!(again, Bound::Listener(_)), "{again:?}");
    }

    #[test]
    fn a_notice_answers_the_oldest_request_and_an_ack_its_own_kind() {
        // The listener was retried after the record went out: the record's Notice comes first.
        let mut waiting = Unanswered::default();
        assert!(waiting.push(Asked::Hello));
        assert!(waiting.push(Asked::Record));
        assert!(waiting.push(Asked::Listener));
        assert_eq!(waiting.hellos(), 1);
        assert!(waiting.answered(Asked::Hello));
        assert_eq!(waiting.hellos(), 0);
        assert_eq!(waiting.notice(), Some(Asked::Record), "not the listener's");
        assert!(
            waiting.answered(Asked::Listener),
            "the Ack without an object is the listener's"
        );
        assert_eq!(waiting.notice(), None, "nothing waits");
        assert!(!waiting.answered(Asked::Listener), "an answer to nothing asked");

        // A Hello the coordinator refuses is answered all the same.
        assert!(waiting.push(Asked::Hello));
        assert!(waiting.push(Asked::Listener));
        assert_eq!(waiting.notice(), Some(Asked::Hello));
        assert_eq!(waiting.hellos(), 0);
        waiting.clear();
        assert_eq!(waiting.notice(), None);
    }

    #[test]
    fn a_coordinator_that_answers_nothing_is_given_up_after_1024_requests() {
        let mut waiting = Unanswered::default();
        for _ in 0..MAX_UNANSWERED {
            assert!(waiting.push(Asked::Hello));
        }
        assert!(!waiting.push(Asked::Hello));
        assert_eq!(waiting.hellos(), MAX_UNANSWERED);
    }
}
