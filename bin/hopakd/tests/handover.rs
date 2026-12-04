//! The hand-over of the TCP control listener on the coordinator host (DESIGN.md section 4.2, decision-log
//! row 104): an agent without devices, given a loopback address for the listener, against a coordinator
//! played by hand on its agent socket. The listener with its frame, the coordinator's `Ack` and `Notice`, a
//! port the coordinator still holds, a new listener at the stream after the coordinator restarted, and a
//! `Notice` that answers an earlier request.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::collections::VecDeque;
use std::fs;
use std::io::{self, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener};
use std::os::fd::OwnedFd;
use std::time::Duration;

use common::{HUB, authority, batch, mesh, node};
use hopak_proto::frame::{self, FrameDecoder, decode_envelope};
use hopak_proto::wire::{self, Envelope, envelope::Msg, local_reply::Reply, local_request::Req};
use hopakd::record::Ports;
use hopakd::{Agent, AgentConfig, AgentFiles, LocalAnchor, LocalCall, StateDir, cache};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
use serde_json::Value;
use tokio::io::{AsyncWriteExt, Interest};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};

/// What the coordinator played by the test saw.
#[derive(Debug)]
enum Seen {
    /// The agent opened a stream.
    Opened,
    /// A request other than `Hello`, with the descriptors that came on the stream since the last one.
    Request(Msg, Vec<OwnedFd>),
    /// The agent closed the stream.
    Closed,
}

/// What the test tells its coordinator.
#[derive(Debug)]
enum Command {
    /// Sends a message on the stream.
    Send(Msg),
    /// Drops the stream, as a coordinator that stops.
    Drop,
}

/// Reads what one `recvmsg` gives, with the descriptors that came with it, on the runtime's one thread.
async fn recv(stream: &UnixStream) -> (Vec<u8>, Vec<OwnedFd>) {
    loop {
        stream.readable().await.unwrap();
        let got = stream.try_io(Interest::READABLE, || {
            let mut bytes = vec![0_u8; 64 * 1024];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let read = {
                let mut iov = [IoSliceMut::new(&mut bytes)];
                rustix::net::recvmsg(stream, &mut iov, &mut control, RecvFlags::CMSG_CLOEXEC)
                    .map_err(io::Error::from)?
                    .bytes
            };
            let mut fds = Vec::new();
            for message in control.drain() {
                if let RecvAncillaryMessage::ScmRights(rights) = message {
                    fds.extend(rights);
                }
            }
            bytes.truncate(read);
            Ok((bytes, fds))
        });
        match got {
            Ok(got) => return got,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("reading the agent's stream: {error}"),
        }
    }
}

/// The coordinator's end of one stream from the agent.
struct Stream {
    socket: UnixStream,
    decoder: FrameDecoder,
    pending: VecDeque<Msg>,
    fds: Vec<OwnedFd>,
}

impl Stream {
    /// The next message, or `None` when the agent closed the stream. It is cancel-safe: what a read gave is
    /// framed before it returns.
    async fn next(&mut self) -> Option<Msg> {
        loop {
            if let Some(msg) = self.pending.pop_front() {
                return Some(msg);
            }
            let (bytes, fds) = recv(&self.socket).await;
            if bytes.is_empty() {
                return None;
            }
            self.fds.extend(fds);
            let mut input = bytes.as_slice();
            while let Some(body) = self.decoder.next_frame(&mut input).unwrap() {
                self.pending.push_back(decode_envelope(&body).unwrap());
            }
        }
    }

    async fn send(&mut self, msg: Msg) {
        let mut bytes = Vec::new();
        frame::encode(&Envelope::from(msg), &mut bytes).unwrap();
        self.socket.write_all(&bytes).await.unwrap();
    }
}

/// The `Notice` a coordinator answers a `Hello` of another mesh with.
const OTHER_MESH: &str = "the hello names another mesh";

/// Serves the agent socket as a coordinator that holds what the agent holds: it answers every `Hello` with
/// the agent's own heads, so that nothing is missing either way and every `status` is answered at once, and
/// hands every other request to the test, which answers it. With `refuse_first_hello` it answers the first
/// `Hello` with a `Notice` instead.
async fn coordinator(
    listener: UnixListener,
    to_test: mpsc::Sender<Seen>,
    mut commands: mpsc::Receiver<Command>,
    mut refuse_first_hello: bool,
) {
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = Stream {
            socket: stream,
            decoder: FrameDecoder::new(),
            pending: VecDeque::new(),
            fds: Vec::new(),
        };
        to_test.send(Seen::Opened).await.unwrap();
        loop {
            tokio::select! {
                msg = stream.next() => match msg {
                    None => {
                        to_test.send(Seen::Closed).await.unwrap();
                        break;
                    }
                    Some(Msg::Hello(_)) if refuse_first_hello => {
                        refuse_first_hello = false;
                        let notice = wire::Notice {
                            code: 0,
                            retry_after_s: 0,
                            text: OTHER_MESH.into(),
                        };
                        stream.send(Msg::Notice(notice)).await;
                    }
                    Some(Msg::Hello(hello)) => {
                        let answer = wire::Hello {
                            cap: 1,
                            mesh_id: mesh().as_bytes().to_vec(),
                            node_id: 0,
                            heads: hello.heads,
                            nonce_c: Vec::new(),
                        };
                        stream.send(Msg::Hello(answer)).await;
                    }
                    // The hub holds the WITNESS role and publishes its signed freshness statement on
                    // connect; accept freshness-only Updates silently so the test observes listener
                    // hand-overs and any unexpected requests.
                    Some(Msg::Update(update))
                        if update.roster_path.is_empty()
                            && update.records.is_empty()
                            && !update.freshness.is_empty() => {}
                    Some(msg) => {
                        let fds = std::mem::take(&mut stream.fds);
                        to_test.send(Seen::Request(msg, fds)).await.unwrap();
                    }
                },
                command = commands.recv() => match command {
                    Some(Command::Send(msg)) => stream.send(msg).await,
                    Some(Command::Drop) | None => break,
                },
            }
        }
    }
}

/// A free port on the IPv6 loopback address.
fn free_loopback_port() -> SocketAddrV6 {
    let probe = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let SocketAddr::V6(addr) = probe.local_addr().unwrap() else {
        panic!("an IPv6 listener");
    };
    addr
}

/// The hub of the fixtures, the coordinator host of roster 1, its agent running, and its coordinator.
struct Hub {
    calls: mpsc::Sender<LocalCall>,
    stop: watch::Sender<bool>,
    driver: tokio::task::JoinHandle<Agent>,
    seen: mpsc::Receiver<Seen>,
    commands: mpsc::Sender<Command>,
    _dir: tempfile::TempDir,
}

impl Hub {
    fn start(listener_at: SocketAddrV6) -> Self {
        Self::start_with(listener_at, false)
    }

    /// The hub, whose coordinator answers its first `Hello` with a `Notice` if `refuse_first_hello`,
    /// with an optional controllable `hpk0` interface index for testing listener re-handover (ISSUES #78).
    fn start_with(listener_at: SocketAddrV6, refuse_first_hello: bool) -> Self {
        Self::start_full(listener_at, refuse_first_hello, None)
    }

    fn start_full(
        listener_at: SocketAddrV6,
        refuse_first_hello: bool,
        hpk0_index: Option<watch::Receiver<Option<u32>>>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::new(dir.path());
        state.ensure().unwrap();
        // The keys of the hub's record in the fixtures: test data from constant seeds.
        fs::write(state.identity_key(), [0xB1; 32]).unwrap();
        fs::write(state.mesh_key(), [0xC1; 32]).unwrap();
        fs::write(state.gateway_key(), [0xC2; 32]).unwrap();
        let anchor = LocalAnchor {
            mesh: mesh(),
            node: node(HUB),
            authority: authority().public_key(),
        };
        anchor.store(&state).unwrap();
        cache::write(&state, &cache::encode(&batch(1)).unwrap()).unwrap();
        let files = AgentFiles::load(state).unwrap();

        let socket = dir.path().join("coord-agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let (to_test, seen) = mpsc::channel(8);
        let (commands, from_test) = mpsc::channel(8);
        tokio::spawn(coordinator(listener, to_test, from_test, refuse_first_hello));

        let config = AgentConfig {
            state_dir: dir.path().to_owned(),
            coord_socket: socket,
            ports: Ports::default(),
        };
        let mut agent = Agent::new(files, &config, None).with_control_listener(listener_at);
        if let Some(index) = hpk0_index {
            agent = agent.with_hpk0_index(index);
        }
        let (calls, inbox) = mpsc::channel(8);
        let (stop, stopped) = watch::channel(false);
        let driver = tokio::spawn(agent.run(inbox, stopped, None, None));
        Self {
            calls,
            stop,
            driver,
            seen,
            commands,
            _dir: dir,
        }
    }

    async fn status(&self) -> Value {
        let (reply, answer) = oneshot::channel();
        let request = wire::LocalRequest::from(Req::Status(wire::LocalStatus {}));
        self.calls.send(LocalCall { request, reply }).await.unwrap();
        let Some(Reply::Status(status)) = answer.await.unwrap().reply else {
            panic!("a status");
        };
        serde_json::from_str(&status.json).unwrap()
    }

    /// The hand-over as `status` shows it, once it reads `wanted`, within 10 s.
    async fn listener_when(&self, wanted: &str) -> Value {
        let until = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let status = self.status().await;
            if status["coordinator"]["listener"] == wanted {
                return status;
            }
            assert!(
                tokio::time::Instant::now() < until,
                "the listener never got to {wanted}: {status}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn next(&mut self) -> Seen {
        tokio::time::timeout(Duration::from_secs(10), self.seen.recv())
            .await
            .expect("the coordinator sees something within 10 s")
            .unwrap()
    }

    /// The control listener the agent hands over next, with its descriptor.
    async fn handed_over(&mut self) -> TcpListener {
        match self.next().await {
            Seen::Request(Msg::ControlListener(_), mut fds) => {
                assert_eq!(fds.len(), 1, "one descriptor with the frame");
                TcpListener::from(fds.pop().unwrap())
            }
            other => panic!("the control listener: {other:?}"),
        }
    }

    async fn send(&self, msg: Msg) {
        self.commands.send(Command::Send(msg)).await.unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_hub_hands_over_its_listener_at_each_new_stream_unless_the_coordinator_still_holds_it() {
    let addr = free_loopback_port();
    let mut hub = Hub::start(addr);

    // First stream: the listener comes with its frame, and it listens on the address the agent was given.
    assert!(matches!(hub.next().await, Seen::Opened));
    let held = hub.handed_over().await;
    assert_eq!(held.local_addr().unwrap(), SocketAddr::V6(addr));
    let status = hub.status().await;
    assert_eq!(status["coordinator"]["transport"], "unix", "{status}");
    assert_eq!(status["coordinator"]["listener"], "sent", "{status}");
    // The `Ack` without an object answers the hand-over.
    hub.send(Msg::Ack(wire::Ack { stored: None })).await;
    hub.listener_when("taken").await;

    // The stream breaks and the coordinator keeps the listener: at the next stream the port is held by a
    // socket of the agent's own uid, so nothing is handed over.
    hub.commands.send(Command::Drop).await.unwrap();
    assert!(matches!(hub.next().await, Seen::Opened));
    hub.listener_when("held by the coordinator").await;
    let quiet = tokio::time::timeout(Duration::from_millis(300), hub.seen.recv()).await;
    assert!(quiet.is_err(), "no other request on this stream: {quiet:?}");

    // The coordinator restarts: its listener is gone, and the next stream is handed a new one, which the
    // agent did not keep a copy of.
    drop(held);
    hub.commands.send(Command::Drop).await.unwrap();
    assert!(matches!(hub.next().await, Seen::Opened));
    let again = hub.handed_over().await;
    assert_eq!(again.local_addr().unwrap(), SocketAddr::V6(addr));
    // A `Notice` answers it this time.
    let notice = wire::Notice {
        code: 0,
        retry_after_s: 0,
        text: "a control listener is held already".into(),
    };
    hub.send(Msg::Notice(notice)).await;
    let status = hub.listener_when("refused").await;
    assert_eq!(
        status["coordinator"]["last_notice"], "a control listener is held already",
        "{status}"
    );

    hub.stop.send_replace(true);
    hub.driver.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn a_notice_that_answers_the_hello_before_the_listener_is_not_the_listeners() {
    // The coordinator answers in order: the `Notice` is the answer to the `Hello` the agent sent first,
    // and the `Ack` after it the answer to the hand-over.
    let mut hub = Hub::start_with(free_loopback_port(), true);
    assert!(matches!(hub.next().await, Seen::Opened));
    let _held = hub.handed_over().await;
    hub.send(Msg::Ack(wire::Ack { stored: None })).await;
    let status = hub.listener_when("taken").await;
    assert_eq!(status["coordinator"]["last_notice"], OTHER_MESH, "{status}");
    hub.stop.send_replace(true);
    hub.driver.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn a_recreated_hpk0_index_rebinds_and_rehands_over_the_control_listener() {
    // ISSUES #78: when hpk0 is deleted and recreated with a new interface index, hopakd re-binds and
    // hands over a fresh control listener on the existing coordinator stream without waiting for a
    // coordinator restart.
    let addr = free_loopback_port();
    let (ifindex_tx, ifindex_rx) = watch::channel(Some(4_u32));
    let mut hub = Hub::start_full(addr, false, Some(ifindex_rx));

    assert!(matches!(hub.next().await, Seen::Opened));
    let first = hub.handed_over().await;
    assert_eq!(first.local_addr().unwrap(), SocketAddr::V6(addr));
    hub.send(Msg::Ack(wire::Ack { stored: None })).await;
    hub.listener_when("taken").await;

    // Simulate hpk0 deleted and recreated with a new interface index: drop the old listener bound to the
    // deleted interface and bump the index.
    drop(first);
    ifindex_tx.send_replace(Some(5));

    let replacement = hub.handed_over().await;
    assert_eq!(replacement.local_addr().unwrap(), SocketAddr::V6(addr));
    hub.send(Msg::Ack(wire::Ack { stored: None })).await;
    hub.listener_when("taken").await;

    drop(replacement);
    hub.stop.send_replace(true);
    hub.driver.await.unwrap();
}
