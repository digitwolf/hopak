//! The whole daemon on sockets in a temporary directory (DESIGN.md sections 4.2, 4.5, 11.1 and 15.1):
//! readiness, socket modes, the peer check of the agent socket, a roster submitted on the admin socket and
//! pushed to the agent, the control listener the agent hands over, and a clean stop.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::time::Duration;

use common::{
    TestResult, anchor, db, framed, listener, mesh, now, port_of, roster_on, send_with, signed_roster,
};
use hopak_coord::daemon::{self, Daemon};
use hopak_coord::listen::{ADMIN_MODE, AGENT_MODE, Peer, SocketSpec};
use hopak_coord::session::{SessionLimits, Socket};
use hopak_coord::{Notifier, Origin, Store};
use hopak_proto::frame::{FrameDecoder, decode_envelope, encode};
use hopak_proto::wire::envelope::Msg;
use hopak_proto::wire::{self, Envelope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::oneshot;

const WAIT: Duration = Duration::from_secs(5);

fn clock() -> hopak_proto::WallTime {
    now()
}

/// The daemon's settings for sockets in `dir`; the agent socket admits `agent_uid`.
fn settings(dir: &Path, agent_uid: u32) -> Daemon {
    Daemon {
        db: db(dir),
        admin: SocketSpec {
            path: dir.join("admin.sock"),
            mode: ADMIN_MODE,
            group: None,
            peer: Peer::ByMode,
            socket: Socket::Admin,
            max_sessions: 4,
        },
        agent: SocketSpec {
            path: dir.join("agent.sock"),
            mode: AGENT_MODE,
            group: None,
            peer: Peer::Uid(agent_uid),
            socket: Socket::Agent,
            max_sessions: 4,
        },
        limits: SessionLimits::default(),
        request_timeout: WAIT,
        notifier: Some(Notifier::Path(dir.join("notify"))),
        clock: clock.into(),
    }
}

/// The uid this test runs as: the owner of a directory it just created.
fn my_uid(dir: &Path) -> u32 {
    std::fs::metadata(dir).unwrap().uid()
}

/// Writes one message as a frame.
async fn send(stream: &mut UnixStream, msg: Msg) {
    let mut frame = Vec::new();
    encode(&Envelope::from(msg), &mut frame).unwrap();
    stream.write_all(&frame).await.unwrap();
}

/// Reads the next message, or `None` when the stream ends. A peer that closed while our data was unread
/// resets the stream, which is an end too.
async fn next(stream: &mut UnixStream, decoder: &mut FrameDecoder) -> Option<Msg> {
    loop {
        let mut byte = [0_u8; 1];
        let read = match tokio::time::timeout(WAIT, stream.read(&mut byte))
            .await
            .expect("an answer in time")
        {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => 0,
            Err(error) => panic!("{error}"),
        };
        if read == 0 {
            return None;
        }
        if let Some(frame) = decoder.next_frame(&mut &byte[..]).unwrap() {
            return Some(decode_envelope(&frame).unwrap());
        }
    }
}

/// Waits for one datagram on the notification socket.
fn notified(socket: &UnixDatagram) -> String {
    let mut buffer = [0_u8; 64];
    let len = socket.recv(&mut buffer).expect("a notification in time");
    String::from_utf8_lossy(&buffer[..len]).into_owned()
}

#[tokio::test]
async fn the_daemon_reports_ready_serves_both_sockets_and_stops_cleanly() -> TestResult {
    let dir = tempfile::tempdir()?;
    Store::open(db(dir.path()), now())?.init_mesh(mesh(), anchor(), now())?;
    let notify = UnixDatagram::bind(dir.path().join("notify"))?;
    notify.set_read_timeout(Some(WAIT))?;
    let daemon = settings(dir.path(), my_uid(dir.path()));
    let (admin_path, agent_path) = (daemon.admin.path.clone(), daemon.agent.path.clone());
    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(daemon::run(daemon, async {
        drop(stopped.await);
    }));
    let ready = tokio::task::spawn_blocking(move || {
        let line = notified(&notify);
        (notify, line)
    });
    let (notify, line) = ready.await?;
    assert_eq!(line, "READY=1");

    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&admin_path), mode(&agent_path)), (0o660, 0o660));

    let mut agent = UnixStream::connect(&agent_path).await?;
    let mut agent_frames = FrameDecoder::new();
    send(&mut agent, Msg::Hello(wire::Hello::default())).await;
    assert!(matches!(
        next(&mut agent, &mut agent_frames).await,
        Some(Msg::Hello(_))
    ));
    assert!(matches!(
        next(&mut agent, &mut agent_frames).await,
        Some(Msg::Update(update)) if update.roster_path.is_empty()
    ));

    let mut admin = UnixStream::connect(&admin_path).await?;
    let mut admin_frames = FrameDecoder::new();
    send(
        &mut admin,
        Msg::SubmitRoster(wire::SubmitRoster {
            roster: Some(signed_roster(1)),
        }),
    )
    .await;
    assert_eq!(
        next(&mut admin, &mut admin_frames).await,
        Some(Msg::Ack(wire::Ack {
            stored: Some(wire::ack::Stored::RosterSerial(1))
        }))
    );
    let Some(Msg::Update(pushed)) = next(&mut agent, &mut agent_frames).await else {
        panic!("the agent is sent the new roster");
    };
    assert_eq!(pushed.roster_path, [signed_roster(1)]);

    stop.send(()).unwrap();
    running.await??;
    let line = tokio::task::spawn_blocking(move || notified(&notify)).await?;
    assert_eq!(line, "STOPPING=1");
    assert_eq!(next(&mut agent, &mut agent_frames).await, None);
    assert!(
        !admin_path.exists() && !agent_path.exists(),
        "the socket files are removed"
    );
    // What was acknowledged is in the database.
    let store = Store::open(db(dir.path()), now())?;
    assert_eq!(
        store
            .state()
            .and_then(hopak_trust::TrustState::serial)
            .map(u64::from),
        Some(1)
    );
    Ok(())
}

#[tokio::test]
async fn the_agent_socket_closes_on_a_peer_with_another_uid_without_an_answer() -> TestResult {
    let dir = tempfile::tempdir()?;
    let other_uid = my_uid(dir.path()).wrapping_add(1);
    let mut daemon = settings(dir.path(), other_uid);
    daemon.notifier = None;
    let agent_path = daemon.agent.path.clone();
    let admin_path = daemon.admin.path.clone();
    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(daemon::run(daemon, async {
        drop(stopped.await);
    }));
    let mut agent = loop {
        if let Ok(stream) = UnixStream::connect(&agent_path).await {
            break stream;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    send(&mut agent, Msg::Ping(wire::Ping {})).await;
    let mut frames = FrameDecoder::new();
    assert_eq!(next(&mut agent, &mut frames).await, None);
    // The admin socket is not checked by uid: its mode is the check.
    let mut admin = UnixStream::connect(&admin_path).await?;
    send(&mut admin, Msg::Ping(wire::Ping {})).await;
    assert_eq!(
        next(&mut admin, &mut FrameDecoder::new()).await,
        Some(Msg::Pong(wire::Pong {}))
    );
    stop.send(()).unwrap();
    running.await??;
    Ok(())
}

#[tokio::test]
async fn a_daemon_without_a_mesh_serves_and_answers_a_submission_with_a_notice() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut daemon = settings(dir.path(), my_uid(dir.path()));
    daemon.notifier = None;
    let admin_path = daemon.admin.path.clone();
    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(daemon::run(daemon, async {
        drop(stopped.await);
    }));
    let mut admin = loop {
        if let Ok(stream) = UnixStream::connect(&admin_path).await {
            break stream;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    send(
        &mut admin,
        Msg::SubmitRoster(wire::SubmitRoster {
            roster: Some(signed_roster(1)),
        }),
    )
    .await;
    let mut frames = FrameDecoder::new();
    let Some(Msg::Notice(notice)) = next(&mut admin, &mut frames).await else {
        panic!("a coordinator without a mesh answers with a notice");
    };
    assert_eq!(notice.code, 0);
    assert!(notice.text.contains("no mesh"), "{notice:?}");
    stop.send(()).unwrap();
    running.await??;
    Ok(())
}

#[tokio::test]
async fn the_daemon_keeps_the_agents_control_listener_across_reconnects_and_serves_streams_on_it()
-> TestResult {
    let dir = tempfile::tempdir()?;
    let first = listener(0);
    let port = port_of(&first);
    let mut store = Store::open(db(dir.path()), now())?;
    store.init_mesh(mesh(), anchor(), now())?;
    store.submit_roster(roster_on(port), Origin::AdminSocket, now())?;
    drop(store);
    let mut daemon = settings(dir.path(), my_uid(dir.path()));
    daemon.notifier = None;
    let agent_path = daemon.agent.path.clone();
    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(daemon::run(daemon, async {
        drop(stopped.await);
    }));
    let mut agent = loop {
        if let Ok(stream) = UnixStream::connect(&agent_path).await {
            break stream;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let mut frames = FrameDecoder::new();
    send_with(
        &agent,
        Msg::ControlListener(wire::ControlListener {}),
        &[first.as_fd()],
    );
    assert_eq!(
        next(&mut agent, &mut frames).await,
        Some(Msg::Ack(wire::Ack { stored: None }))
    );
    drop(first);

    // The agent reconnects and hands over another: the coordinator holds the first still.
    drop(agent);
    let mut agent = UnixStream::connect(&agent_path).await?;
    let mut frames = FrameDecoder::new();
    let second = listener(port);
    send_with(
        &agent,
        Msg::ControlListener(wire::ControlListener {}),
        &[second.as_fd()],
    );
    let Some(Msg::Notice(notice)) = next(&mut agent, &mut frames).await else {
        panic!("a second listener is refused");
    };
    assert!(
        notice.text.contains("holds a control listener already"),
        "{notice:?}"
    );
    drop(second);

    // A stream on the control port reaches a control session, which refuses a hello from [::1].
    let mut stream = tokio::net::TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port)).await?;
    let hello = wire::Hello {
        cap: 1,
        mesh_id: mesh().into(),
        node_id: 3,
        heads: None,
        nonce_c: vec![1; 32],
    };
    stream.write_all(&framed(Msg::Hello(hello))).await?;
    let mut answer = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut answer)).await??;
    let frame = FrameDecoder::new()
        .next_frame(&mut answer.as_slice())?
        .expect("one frame");
    assert!(matches!(decode_envelope(&frame)?, Msg::Notice(notice) if notice.text.contains("app address")));

    stop.send(()).unwrap();
    running.await??;
    // The listener went with the daemon.
    let _err = tokio::net::TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port))
        .await
        .expect_err("listener closed");
    Ok(())
}

#[test]
fn something_other_than_a_socket_at_the_path_is_not_replaced() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("admin.sock");
    std::fs::write(&path, b"not a socket")?;
    let spec = SocketSpec {
        path: path.clone(),
        mode: ADMIN_MODE,
        group: None,
        peer: Peer::ByMode,
        socket: Socket::Admin,
        max_sessions: 1,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let error = runtime
        .block_on(async { hopak_coord::listen::bind(&spec).map(drop) })
        .unwrap_err();
    assert!(
        matches!(error, hopak_coord::ListenError::Occupied { .. }),
        "{error:?}"
    );
    assert_eq!(std::fs::read(&path)?, b"not a socket");
    Ok(())
}
