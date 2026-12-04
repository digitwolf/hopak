//! The hand-over of the TCP control listener on the agent socket, over a real Unix socket pair with real
//! sockets (DESIGN.md section 4.2, decision-log row 104): the first valid listener kept, acknowledged and
//! served, a later one refused and closed, sockets of the wrong kind refused and closed, a descriptor without
//! its frame, two descriptors and truncated control data, the admin socket, and no descriptor leaked.
//!
//! The descriptor counts are of the whole process, so the tests of this file take one lock and run one at a
//! time. The source check of a control stream is tested on the session function with made-up addresses
//! (`tests/control.rs`); here a stream from `[::1]` reaches the session and is refused for its source.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::net::{Ipv6Addr, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use common::{
    BOX, T0, TestResult, anchor, box_record, db, framed, listener, mesh, now, port_of, roster_on, send_with,
    signed_record,
};
use hopak_coord::control::{self, ControlContext, ControlLimits, Handshakes, Nonces, Presence};
use hopak_coord::handover::ListenerSlot;
use hopak_coord::session::{self, SessionEnd, SessionLimits, SessionStats, Socket};
use hopak_coord::{Origin, ServiceError, SessionError, Store, StoreService};
use hopak_proto::frame::{FrameDecoder, decode_envelope};
use hopak_proto::wire;
use hopak_proto::wire::envelope::Msg;
use hopak_trust::HelloNonce;
use rustix::net::{AddressFamily, SocketType, ipproto};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

const WAIT: Duration = Duration::from_secs(5);

/// One test at a time: the descriptor counts are the process's.
static SERIAL: Mutex<()> = Mutex::const_new(());

/// The two ends of the Unix socket pair of a rig, which close when it stops.
const PAIR: usize = 2;

fn clock() -> hopak_proto::WallTime {
    now()
}

/// The descriptors the process holds, by what they point at.
fn open_fds() -> Vec<String> {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .map(|target| target.display().to_string())
        .collect()
}

/// What `/proc` says a descriptor points at, such as `socket:[1234]`.
fn target(fd: BorrowedFd<'_>) -> String {
    let link = format!("/proc/self/fd/{}", fd.as_raw_fd());
    std::fs::read_link(link).unwrap().display().to_string()
}

fn listener_frame() -> Msg {
    Msg::ControlListener(wire::ControlListener {})
}

/// The coordinator's side: the store, one session on the agent or the admin socket, and the control accept
/// loop that the slot feeds.
struct Rig {
    _dir: tempfile::TempDir,
    service: StoreService,
    owner: JoinHandle<Result<Store, ServiceError>>,
    stop: watch::Sender<bool>,
    slot: ListenerSlot,
    accept: JoinHandle<()>,
    session: JoinHandle<Result<(SessionEnd, SessionStats), SessionError>>,
    client: Client,
}

impl Rig {
    fn new(port: u16, socket: Socket) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(db(dir.path()), now()).unwrap();
        store.init_mesh(mesh(), anchor(), now()).unwrap();
        store
            .submit_roster(roster_on(port), Origin::AdminSocket, now())
            .unwrap();
        for record in [signed_record(T0), box_record(T0)] {
            store.publish_record(record, Origin::AgentSocket, now()).unwrap();
        }
        let (service, owner) = StoreService::new(store, clock, WAIT);
        let owner = tokio::spawn(owner.run());
        let (stop, stopped) = watch::channel(false);
        let (slot, handed_over) = ListenerSlot::new();
        let ctx = ControlContext {
            store: service.clone(),
            nonces: Nonces::from_fn(|| HelloNonce::from_bytes([3; 32])),
            presence: Presence::new(),
            handshakes: Handshakes::new(),
            limits: ControlLimits::default(),
            stop: stopped.clone(),
        };
        let accept = tokio::spawn(control::serve_handed_over(handed_over, ctx));
        let (client, server) = UnixStream::pair().unwrap();
        let limits = SessionLimits {
            idle: Duration::from_secs(600),
            write: WAIT,
        };
        let session = tokio::spawn(session::serve_unix(
            server,
            socket,
            service.clone(),
            stopped,
            limits,
            Some(slot.clone()),
        ));
        Self {
            _dir: dir,
            service,
            owner,
            stop,
            slot,
            accept,
            session,
            client: Client::new(client),
        }
    }

    /// Stops the session and the accept loop and returns how many descriptors the process then holds, with
    /// the store still open and the socket pair closed, and the session's statistics.
    async fn stop(self) -> (usize, SessionStats) {
        let Self {
            service,
            owner,
            stop,
            accept,
            session,
            client,
            ..
        } = self;
        drop(client);
        let (_, stats) = session.await.unwrap().unwrap();
        stop.send_replace(true);
        accept.await.unwrap();
        let open = open_fds().len();
        drop(service);
        owner.await.unwrap().unwrap();
        (open, stats)
    }
}

/// The agent's end of the socket.
struct Client {
    stream: UnixStream,
    decoder: FrameDecoder,
    pending: Vec<Msg>,
}

impl Client {
    fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            decoder: FrameDecoder::new(),
            pending: Vec::new(),
        }
    }

    async fn expect(&mut self) -> Msg {
        loop {
            if !self.pending.is_empty() {
                return self.pending.remove(0);
            }
            let mut buffer = [0_u8; 4096];
            let read = tokio::time::timeout(WAIT, self.stream.read(&mut buffer))
                .await
                .expect("the coordinator answers in time")
                .unwrap();
            assert_ne!(read, 0, "the stream is still open");
            let mut input = &buffer[..read];
            while let Some(frame) = self.decoder.next_frame(&mut input).unwrap() {
                self.pending.push(decode_envelope(&frame).unwrap());
            }
        }
    }

    /// The text of the next message, which must be a `Notice` with code 0.
    async fn notice(&mut self) -> String {
        match self.expect().await {
            Msg::Notice(notice) if notice.code == 0 => notice.text,
            other => panic!("a notice, not {other:?}"),
        }
    }
}

const ACK: Msg = Msg::Ack(wire::Ack { stored: None });

#[tokio::test]
async fn the_first_valid_listener_is_kept_acknowledged_and_served_and_a_second_is_refused() -> TestResult {
    let _one = SERIAL.lock().await;
    let first = listener(0);
    let port = port_of(&first);
    let mut rig = Rig::new(port, Socket::Agent);
    let before = open_fds().len();

    send_with(&rig.client.stream, listener_frame(), &[first.as_fd()]);
    assert_eq!(rig.client.expect().await, ACK);
    assert!(rig.slot.is_taken());
    // The agent closes its copy; the coordinator's keeps the port.
    drop(first);

    // The accept loop serves a stream on it. From [::1] no node's hello passes the source check.
    let mut stream = TcpStream::connect((Ipv6Addr::LOCALHOST, port)).await?;
    let hello = Msg::Hello(wire::Hello {
        cap: 1,
        mesh_id: mesh().into(),
        node_id: u32::from(BOX),
        heads: None,
        nonce_c: vec![1; 32],
    });
    stream.write_all(&framed(hello)).await?;
    let mut answer = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut answer)).await??;
    let mut input = answer.as_slice();
    let frame = FrameDecoder::new().next_frame(&mut input)?.expect("one frame");
    let Msg::Notice(notice) = decode_envelope(&frame)? else {
        panic!("a notice");
    };
    assert!(notice.text.contains("app address of node 3"), "{notice:?}");
    drop(stream);

    // A second valid listener is refused, and the coordinator keeps no copy of it.
    let second = listener(port);
    let second_target = target(second.as_fd());
    send_with(&rig.client.stream, listener_frame(), &[second.as_fd()]);
    assert!(
        rig.client
            .notice()
            .await
            .contains("holds a control listener already")
    );
    drop(second);
    assert!(
        !open_fds().contains(&second_target),
        "the refused listener is closed"
    );

    let (after, _) = rig.stop().await;
    // The first listener was open when counting began, and is closed now that the accept loop stopped.
    assert_eq!(after, before - PAIR - 1);
    Ok(())
}

#[tokio::test]
async fn sockets_of_the_wrong_kind_are_refused_and_closed() -> TestResult {
    let _one = SERIAL.lock().await;
    let expected = listener(0);
    let port = port_of(&expected);
    let mut rig = Rig::new(port, Socket::Agent);
    let before = open_fds().len();

    let idle = rustix::net::socket(AddressFamily::INET6, SocketType::STREAM, Some(ipproto::TCP))?;
    rustix::net::bind(&idle, &SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))?;
    let udp: OwnedFd = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))?.into();
    let ipv4: OwnedFd = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?.into();
    let elsewhere = listener(0);
    let cases = [
        (idle, "does not listen"),
        (udp, "not a stream socket"),
        (ipv4, "not of family AF_INET6"),
        (elsewhere, "not to the control port"),
    ];
    for (fd, why) in cases {
        let fd_target = target(fd.as_fd());
        send_with(&rig.client.stream, listener_frame(), &[fd.as_fd()]);
        let text = rig.client.notice().await;
        assert!(text.contains(why), "{why}: {text}");
        drop(fd);
        assert!(!open_fds().contains(&fd_target), "{why}: closed");
    }
    assert!(!rig.slot.is_taken());
    drop(expected);
    let (after, _) = rig.stop().await;
    assert_eq!(after, before - PAIR - 1, "nothing leaked");
    Ok(())
}

#[tokio::test]
async fn a_descriptor_without_a_control_listener_frame_is_closed() -> TestResult {
    let _one = SERIAL.lock().await;
    let fd = listener(0);
    let mut rig = Rig::new(port_of(&fd), Socket::Agent);
    let before = open_fds().len();
    let fd_target = target(fd.as_fd());
    send_with(&rig.client.stream, Msg::Ping(wire::Ping {}), &[fd.as_fd()]);
    assert_eq!(rig.client.expect().await, Msg::Pong(wire::Pong {}));
    drop(fd);
    assert!(!open_fds().contains(&fd_target));
    assert!(!rig.slot.is_taken());
    let (after, _) = rig.stop().await;
    assert_eq!(after, before - PAIR - 1);
    Ok(())
}

#[tokio::test]
async fn two_descriptors_and_truncated_control_data_are_refused_and_every_descriptor_closed() -> TestResult {
    let _one = SERIAL.lock().await;
    let fds = [listener(0), listener(0), listener(0)];
    let mut rig = Rig::new(port_of(&fds[0]), Socket::Agent);
    let before = open_fds().len();
    let targets: Vec<String> = fds.iter().map(|fd| target(fd.as_fd())).collect();

    send_with(
        &rig.client.stream,
        listener_frame(),
        &[fds[0].as_fd(), fds[1].as_fd()],
    );
    assert!(rig.client.notice().await.contains("2 descriptors"));
    // Room is made for one descriptor, with slack for alignment that holds up to four; eight do not fit.
    let all: Vec<BorrowedFd<'_>> = fds.iter().cycle().take(8).map(AsFd::as_fd).collect();
    send_with(&rig.client.stream, listener_frame(), &all);
    let text = rig.client.notice().await;
    assert!(text.contains("truncated"), "{text}");
    drop(fds);
    let open = open_fds();
    assert!(
        targets.iter().all(|target| !open.contains(target)),
        "every descriptor is closed"
    );
    assert!(!rig.slot.is_taken());
    let (after, _) = rig.stop().await;
    assert_eq!(after, before - PAIR - 3);
    Ok(())
}

#[tokio::test]
async fn a_frame_written_just_before_the_hand_over_does_not_take_its_descriptor() -> TestResult {
    let _one = SERIAL.lock().await;
    let fd = listener(0);
    let mut rig = Rig::new(port_of(&fd), Socket::Agent);
    // Both frames may arrive in one read; the descriptor belongs to the frame that ends it.
    rig.client
        .stream
        .write_all(&framed(Msg::Ping(wire::Ping {})))
        .await?;
    send_with(&rig.client.stream, listener_frame(), &[fd.as_fd()]);
    assert_eq!(rig.client.expect().await, Msg::Pong(wire::Pong {}));
    assert_eq!(rig.client.expect().await, ACK);
    assert!(rig.slot.is_taken());
    drop(fd);
    rig.stop().await;
    Ok(())
}

#[tokio::test]
async fn the_admin_socket_closes_a_descriptor_and_skips_its_frame() -> TestResult {
    let _one = SERIAL.lock().await;
    let fd = listener(0);
    let mut rig = Rig::new(port_of(&fd), Socket::Admin);
    let before = open_fds().len();
    let fd_target = target(fd.as_fd());
    send_with(&rig.client.stream, listener_frame(), &[fd.as_fd()]);
    rig.client
        .stream
        .write_all(&framed(Msg::Ping(wire::Ping {})))
        .await?;
    assert_eq!(rig.client.expect().await, Msg::Pong(wire::Pong {}));
    drop(fd);
    assert!(
        !open_fds().contains(&fd_target),
        "the plain read installed no descriptor"
    );
    assert!(!rig.slot.is_taken());
    let (after, stats) = rig.stop().await;
    assert_eq!((stats.frames, stats.skipped), (2, 1));
    assert_eq!(after, before - PAIR - 1);
    Ok(())
}
