//! The framed protocol of the admin and agent sockets, end to end over a socket pair (DESIGN.md sections
//! 4.3, 4.6 and 13.3): fetch and subscription, submissions and their answers, and what a client cannot do
//! to its session.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::time::Duration;

use common::{
    TestResult, anchor, db, mesh, now, roster_message, roster_message_with_spoke, sign, signed_record,
    signed_roster, stranger, validated,
};
use hopak_coord::session::{self, SessionEnd, SessionLimits, SessionStats, Socket};
use hopak_coord::{SessionError, Store, StoreOwner, StoreService};
use hopak_proto::frame::{FrameDecoder, decode_envelope, encode};
use hopak_proto::wire::envelope::Msg;
use hopak_proto::wire::{self, Envelope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How long a test waits for a frame before it fails.
const WAIT: Duration = Duration::from_secs(5);

/// The store's clock in these tests.
fn clock() -> hopak_proto::WallTime {
    now()
}

/// The task of a session, and how it ended.
type Served = JoinHandle<Result<(SessionEnd, SessionStats), SessionError>>;

/// A store service on a new database for the fixture mesh, with its owner task.
struct Rig {
    _dir: tempfile::TempDir,
    service: StoreService,
    owner: JoinHandle<Result<Store, hopak_coord::ServiceError>>,
    stop: watch::Sender<bool>,
}

impl Rig {
    fn new() -> Self {
        Self::with_mesh(true)
    }

    /// A rig whose store holds the fixture mesh, or no mesh at all.
    fn with_mesh(init: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(db(dir.path()), now()).unwrap();
        if init {
            store.init_mesh(mesh(), anchor(), now()).unwrap();
        }
        let (service, owner): (StoreService, StoreOwner) = StoreService::new(store, clock, WAIT);
        let owner = tokio::spawn(owner.run());
        let (stop, _) = watch::channel(false);
        Self {
            _dir: dir,
            service,
            owner,
            stop,
        }
    }

    /// A client connected to a new session on `socket`.
    fn connect(&self, socket: Socket) -> (Client, Served) {
        let (client, server) = UnixStream::pair().unwrap();
        let limits = SessionLimits {
            idle: Duration::from_secs(30),
            write: WAIT,
        };
        let session = tokio::spawn(session::serve(
            server,
            socket,
            self.service.clone(),
            self.stop.subscribe(),
            limits,
        ));
        (Client::new(client), session)
    }

    /// Stops every session, then waits for the owner, which ends once the last handle is gone.
    async fn close(self) {
        let Self {
            service, owner, stop, ..
        } = self;
        stop.send_replace(true);
        drop(service);
        owner.await.unwrap().unwrap();
    }
}

/// The client end of a session.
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

    async fn send(&mut self, msg: Msg) {
        let mut frame = Vec::new();
        encode(&Envelope::from(msg), &mut frame).unwrap();
        self.stream.write_all(&frame).await.unwrap();
    }

    async fn send_raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.unwrap();
    }

    /// The next message from the server, or `None` when the stream ends.
    async fn next(&mut self) -> Option<Msg> {
        loop {
            if !self.pending.is_empty() {
                return Some(self.pending.remove(0));
            }
            let mut buffer = [0_u8; 4096];
            let read = tokio::time::timeout(WAIT, self.stream.read(&mut buffer))
                .await
                .expect("the server answers in time")
                .unwrap();
            if read == 0 {
                return None;
            }
            let mut input = &buffer[..read];
            while let Some(frame) = self.decoder.next_frame(&mut input).unwrap() {
                self.pending.push(decode_envelope(&frame).unwrap());
            }
        }
    }

    async fn expect(&mut self) -> Msg {
        self.next().await.expect("the stream is still open")
    }

    /// Sends a `Hello` with these heads and reads the server's `Hello` and its first `Update`.
    async fn hello(&mut self, heads: Option<wire::Heads>) -> (wire::Hello, wire::Update) {
        self.send(Msg::Hello(wire::Hello {
            cap: 1,
            mesh_id: mesh().into(),
            node_id: 1,
            heads,
            nonce_c: Vec::new(),
        }))
        .await;
        let Msg::Hello(hello) = self.expect().await else {
            panic!("a hello is answered with a hello");
        };
        let Msg::Update(update) = self.expect().await else {
            panic!("the hello is followed by an update");
        };
        (hello, update)
    }
}

fn submit(signed: wire::Signed) -> Msg {
    Msg::SubmitRoster(wire::SubmitRoster { roster: Some(signed) })
}

fn ack_serial(serial: u64) -> Msg {
    Msg::Ack(wire::Ack {
        stored: Some(wire::ack::Stored::RosterSerial(serial)),
    })
}

#[tokio::test]
async fn a_hello_with_empty_heads_fetches_everything_and_a_later_roster_is_pushed() -> TestResult {
    let rig = Rig::new();
    let (mut admin, _) = rig.connect(Socket::Admin);
    admin.send(submit(signed_roster(1))).await;
    assert_eq!(admin.expect().await, ack_serial(1));

    let (mut agent, _) = rig.connect(Socket::Agent);
    let (hello, update) = agent.hello(None).await;
    assert_eq!(hello.mesh_id, Vec::from(mesh()));
    assert_eq!(hello.heads.map(|heads| heads.roster_serial), Some(1));
    assert_eq!(update.roster_path, [signed_roster(1)]);
    assert_eq!(update.server_time, common::T0);

    admin.send(submit(signed_roster(2))).await;
    assert_eq!(admin.expect().await, ack_serial(2));
    // The subscriber is sent the difference only: roster 2, not roster 1 again.
    let Msg::Update(pushed) = agent.expect().await else {
        panic!("a subscriber is sent the new roster");
    };
    assert_eq!(pushed.roster_path, [signed_roster(2)]);
    assert_eq!(pushed.records, []);
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_hello_whose_heads_hold_the_roster_is_sent_an_empty_update() -> TestResult {
    let rig = Rig::new();
    let (mut admin, _) = rig.connect(Socket::Admin);
    admin.send(submit(signed_roster(1))).await;
    admin.expect().await;
    let heads = rig.service.snapshot().heads();
    let (mut agent, _) = rig.connect(Socket::Agent);
    let (_, update) = agent.hello(Some(heads)).await;
    assert_eq!((update.roster_path.len(), update.records.len()), (0, 0));
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_lost_compare_and_swap_is_answered_with_the_winner_and_a_forgery_with_a_notice() -> TestResult {
    let rig = Rig::new();
    let (mut admin, _) = rig.connect(Socket::Admin);
    admin.send(submit(signed_roster(1))).await;
    admin.expect().await;
    admin.send(submit(sign(&roster_message_with_spoke(1)))).await;
    assert_eq!(
        admin.expect().await,
        Msg::Conflict(wire::Conflict {
            roster: Some(signed_roster(1))
        })
    );
    admin
        .send(submit(
            stranger().sign(&validated(&roster_message(2))).into_wire(),
        ))
        .await;
    let Msg::Notice(notice) = admin.expect().await else {
        panic!("a refused roster is answered with a notice");
    };
    assert_eq!(notice.code, 0);
    assert!(
        notice.text.contains("no authority known to this node"),
        "{notice:?}"
    );
    admin
        .send(Msg::SubmitRoster(wire::SubmitRoster { roster: None }))
        .await;
    assert!(matches!(admin.expect().await, Msg::Notice(notice) if notice.code == 0));
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_published_record_is_acknowledged_by_its_node_and_sequence_number() -> TestResult {
    let rig = Rig::new();
    let (mut agent, _) = rig.connect(Socket::Agent);
    agent.send(submit(signed_roster(1))).await;
    agent.expect().await;
    agent
        .send(Msg::PublishRecord(wire::PublishRecord {
            record: Some(signed_record(common::T0)),
        }))
        .await;
    assert_eq!(
        agent.expect().await,
        Msg::Ack(wire::Ack {
            stored: Some(wire::ack::Stored::Record(wire::RecordHead {
                node_id: 1,
                seq: common::T0
            }))
        })
    );
    let (_, update) = agent.hello(None).await;
    assert_eq!(update.records, [signed_record(common::T0)]);
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn an_update_from_the_client_is_judged_and_stored_without_an_answer() -> TestResult {
    let rig = Rig::new();
    let (mut agent, _) = rig.connect(Socket::Agent);
    agent
        .send(Msg::Update(wire::Update {
            roster_path: vec![signed_roster(1), signed_roster(2)],
            records: vec![signed_record(common::T0)],
            ..wire::Update::default()
        }))
        .await;
    agent.send(Msg::Ping(wire::Ping {})).await;
    assert_eq!(agent.expect().await, Msg::Pong(wire::Pong {}));
    let snapshot = rig.service.snapshot();
    assert_eq!(snapshot.serial().map(hopak_proto::Serial::get), Some(2));
    assert_eq!(snapshot.heads().record_seqs.len(), 1);
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn frames_the_server_cannot_read_are_skipped_and_the_session_goes_on() -> TestResult {
    let rig = Rig::new();
    let (mut client, session) = rig.connect(Socket::Admin);
    // A frame that is no envelope, one that holds no known message, and a message this socket does not
    // take.
    client.send_raw(&[0, 0, 0, 2, 0xFF, 0xFF]).await;
    client.send_raw(&[0, 0, 0, 3, 0xF8, 0x07, 0x01]).await;
    client.send(Msg::Pong(wire::Pong {})).await;
    client.send(Msg::Ping(wire::Ping {})).await;
    assert_eq!(client.expect().await, Msg::Pong(wire::Pong {}));
    drop(client);
    let (end, stats) = session.await??;
    assert_eq!(end, SessionEnd::Closed);
    assert_eq!((stats.frames, stats.skipped), (4, 3));
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_control_listener_without_a_descriptor_is_refused_by_the_agent_socket_and_skipped_by_admin()
-> TestResult {
    let rig = Rig::new();
    // A plain read receives no descriptor: on the agent socket the frame is answered with a notice.
    let (mut agent, session) = rig.connect(Socket::Agent);
    agent.send(Msg::ControlListener(wire::ControlListener {})).await;
    assert!(notice_text(&agent.expect().await).contains("no descriptor"));
    drop(agent);
    assert_eq!(
        session.await??,
        (
            SessionEnd::Closed,
            SessionStats {
                frames: 1,
                ..SessionStats::default()
            }
        )
    );
    // The admin socket counts and skips it.
    let (mut admin, session) = rig.connect(Socket::Admin);
    admin.send(Msg::ControlListener(wire::ControlListener {})).await;
    admin.send(Msg::Ping(wire::Ping {})).await;
    assert_eq!(admin.expect().await, Msg::Pong(wire::Pong {}));
    drop(admin);
    let (end, stats) = session.await??;
    assert_eq!(end, SessionEnd::Closed);
    assert_eq!((stats.frames, stats.skipped), (2, 1));
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_length_over_the_limit_ends_the_session_and_nothing_else() -> TestResult {
    let rig = Rig::new();
    let (mut client, session) = rig.connect(Socket::Agent);
    client.send_raw(&[0x00, 0x04, 0x00, 0x01]).await;
    let ended = session.await?;
    assert!(matches!(ended, Err(SessionError::Framing { .. })), "{ended:?}");
    assert_eq!(client.next().await, None);
    // The service still serves another client.
    let (mut other, _) = rig.connect(Socket::Agent);
    other.send(Msg::Ping(wire::Ping {})).await;
    assert_eq!(other.expect().await, Msg::Pong(wire::Pong {}));
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_stream_that_ends_inside_a_frame_is_reported_as_such() -> TestResult {
    let rig = Rig::new();
    let (mut client, session) = rig.connect(Socket::Admin);
    client.send_raw(&[0, 0, 0, 9, 1, 2]).await;
    drop(client);
    assert_eq!(session.await??.0, SessionEnd::ClosedMidFrame);
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn the_stop_signal_ends_a_subscribed_session() -> TestResult {
    let rig = Rig::new();
    let (mut client, session) = rig.connect(Socket::Agent);
    client.hello(None).await;
    rig.stop.send_replace(true);
    assert_eq!(session.await??.0, SessionEnd::Stopped);
    assert_eq!(client.next().await, None);
    rig.close().await;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_client_that_sends_nothing_is_disconnected_after_the_idle_limit() -> TestResult {
    let rig = Rig::new();
    let (client, server) = UnixStream::pair()?;
    let limits = SessionLimits {
        idle: Duration::from_secs(165),
        write: WAIT,
    };
    let started = tokio::time::Instant::now();
    let session = tokio::spawn(session::serve(
        server,
        Socket::Agent,
        rig.service.clone(),
        rig.stop.subscribe(),
        limits,
    ));
    assert_eq!(session.await??.0, SessionEnd::Idle);
    assert_eq!(started.elapsed().as_secs(), 165);
    drop(client);
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_hello_for_another_mesh_is_refused_with_a_notice() -> TestResult {
    let rig = Rig::new();
    let (mut client, _) = rig.connect(Socket::Agent);
    client
        .send(Msg::Hello(wire::Hello {
            mesh_id: vec![0x11; 32],
            ..wire::Hello::default()
        }))
        .await;
    assert!(matches!(client.expect().await, Msg::Notice(notice) if notice.code == 0));
    // Not subscribed: a new roster is not pushed, and the next answer is the pong.
    let (mut admin, _) = rig.connect(Socket::Admin);
    admin.send(submit(signed_roster(1))).await;
    admin.expect().await;
    client.send(Msg::Ping(wire::Ping {})).await;
    assert_eq!(client.expect().await, Msg::Pong(wire::Pong {}));
    rig.close().await;
    Ok(())
}

fn init_message(mesh_id: hopak_proto::MeshId, key: &hopak_proto::SigPublicKey) -> Msg {
    Msg::Init(wire::Init {
        mesh_id: mesh_id.into(),
        authority_pub: key.to_wire(),
    })
}

fn notice_text(msg: &Msg) -> &str {
    let Msg::Notice(notice) = msg else {
        panic!("a notice, not {msg:?}");
    };
    assert_eq!(notice.code, 0);
    &notice.text
}

#[tokio::test]
async fn init_on_the_admin_socket_records_the_mesh_once_and_then_rosters_are_taken() -> TestResult {
    let rig = Rig::with_mesh(false);
    let (mut admin, _) = rig.connect(Socket::Admin);
    // Without a mesh every roster is refused.
    admin.send(submit(signed_roster(1))).await;
    assert!(notice_text(&admin.expect().await).contains("no mesh"));

    let key = common::authority().public_key();
    admin.send(init_message(mesh(), &key)).await;
    assert_eq!(admin.expect().await, Msg::Ack(wire::Ack { stored: None }));
    admin.send(submit(signed_roster(1))).await;
    assert_eq!(admin.expect().await, ack_serial(1));

    // The same mesh and key again is no change and no error: a client whose answer was lost asks again.
    admin.send(init_message(mesh(), &key)).await;
    assert_eq!(admin.expect().await, Msg::Ack(wire::Ack { stored: None }));
    // Another key, or another mesh, is refused, and the roster in force stays.
    admin.send(init_message(mesh(), &stranger().public_key())).await;
    assert!(notice_text(&admin.expect().await).contains("holds mesh"));
    let other = hopak_proto::MeshId::from_bytes([0x99; 32]);
    admin.send(init_message(other, &key)).await;
    assert!(notice_text(&admin.expect().await).contains("holds mesh"));
    assert_eq!(
        rig.service.snapshot().heads().roster_serial,
        1,
        "the roster in force stays"
    );
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn init_is_refused_on_the_agent_socket_and_a_malformed_one_with_a_notice() -> TestResult {
    let rig = Rig::with_mesh(false);
    let (mut agent, _) = rig.connect(Socket::Agent);
    agent
        .send(init_message(mesh(), &common::authority().public_key()))
        .await;
    // The agent socket skips it: the next answer is that of the ping, and the store still holds no mesh.
    agent.send(Msg::Ping(wire::Ping {})).await;
    assert_eq!(agent.expect().await, Msg::Pong(wire::Pong {}));
    assert_eq!(rig.service.snapshot().mesh_id(), None);

    let (mut admin, _) = rig.connect(Socket::Admin);
    admin
        .send(Msg::Init(wire::Init {
            mesh_id: vec![1; 31],
            authority_pub: common::authority().public_key().to_wire(),
        }))
        .await;
    assert!(notice_text(&admin.expect().await).contains("32 bytes"));
    admin
        .send(Msg::Init(wire::Init {
            mesh_id: mesh().into(),
            authority_pub: vec![1; 5],
        }))
        .await;
    let _refused = notice_text(&admin.expect().await);
    // The identity point, of small order, is no key a roster could be verified under.
    let mut small = vec![1_u8];
    small.extend([1_u8].iter().chain([0_u8; 31].iter()));
    admin
        .send(Msg::Init(wire::Init {
            mesh_id: mesh().into(),
            authority_pub: small,
        }))
        .await;
    let _refused = notice_text(&admin.expect().await);
    assert_eq!(rig.service.snapshot().mesh_id(), None);
    rig.close().await;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_request_the_store_does_not_answer_ends_a_local_session_with_a_notice() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = Store::open(db(dir.path()), now())?;
    store.init_mesh(mesh(), anchor(), now())?;
    // The owner never runs: every request waits for the service's second and is then told it timed out.
    let (service, _owner) = StoreService::new(store, clock, Duration::from_secs(1));
    let (stop, _) = watch::channel(false);
    let limits = SessionLimits {
        idle: Duration::from_secs(30),
        write: WAIT,
    };
    // A submission, a publication and an update: the session ends after the first object it could not
    // have judged, so the client reconciles again on its next session.
    for request in [
        submit(signed_roster(1)),
        Msg::PublishRecord(wire::PublishRecord {
            record: Some(signed_record(common::T0)),
        }),
        Msg::Update(wire::Update {
            records: vec![signed_record(common::T0)],
            ..wire::Update::default()
        }),
    ] {
        let (client, server) = UnixStream::pair()?;
        let session = tokio::spawn(session::serve(
            server,
            Socket::Agent,
            service.clone(),
            stop.subscribe(),
            limits,
        ));
        let mut client = Client::new(client);
        client.send(request).await;
        let Msg::Notice(notice) = client.expect().await else {
            panic!("the client is told the coordinator is busy");
        };
        assert_eq!((notice.code, notice.retry_after_s), (1, 1));
        assert_eq!(client.next().await, None, "and the session ends");
        assert_eq!(session.await??.0, SessionEnd::StoreUnavailable);
    }
    Ok(())
}

#[tokio::test]
async fn a_store_that_cannot_be_written_is_told_and_the_local_session_goes_on() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = Store::open(db(dir.path()), now())?;
    store.init_mesh(mesh(), anchor(), now())?;
    let verdict = store.submit_roster(signed_roster(1), hopak_coord::Origin::AdminSocket, now())?;
    assert!(
        matches!(verdict, hopak_coord::RosterVerdict::Stored { .. }),
        "{verdict:?}"
    );
    // The record table goes from under the coordinator, so no record can be written.
    rusqlite::Connection::open(db(dir.path()))?.execute_batch("DROP TABLE record")?;
    let (service, owner) = StoreService::new(store, clock, WAIT);
    let owner = tokio::spawn(owner.run());
    let (stop, _) = watch::channel(false);
    let (client, server) = UnixStream::pair()?;
    let limits = SessionLimits {
        idle: Duration::from_secs(30),
        write: WAIT,
    };
    let session = tokio::spawn(session::serve(
        server,
        Socket::Agent,
        service.clone(),
        stop.subscribe(),
        limits,
    ));
    let mut client = Client::new(client);
    for request in [
        Msg::PublishRecord(wire::PublishRecord {
            record: Some(signed_record(common::T0)),
        }),
        Msg::Update(wire::Update {
            records: vec![signed_record(common::T0)],
            ..wire::Update::default()
        }),
    ] {
        client.send(request).await;
        let Msg::Notice(notice) = client.expect().await else {
            panic!("the client is told the store cannot be written");
        };
        assert_eq!(notice.code, 2);
    }
    // A client sent away would be back at once: the session goes on.
    client.send(Msg::Ping(wire::Ping {})).await;
    assert_eq!(client.expect().await, Msg::Pong(wire::Pong {}));
    drop(client);
    assert_eq!(session.await??.0, SessionEnd::Closed);
    stop.send_replace(true);
    drop(service);
    owner.await??;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn admin_socket_disconnects_silent_client_after_first_message_timeout() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = Store::open(db(dir.path()), now())?;
    let (service, owner) = StoreService::new(store, clock, WAIT);
    let owner = tokio::spawn(owner.run());
    let (stop, _) = watch::channel(false);
    let (_client, server) = UnixStream::pair()?;
    let limits = SessionLimits {
        idle: Duration::from_secs(165),
        write: WAIT,
    };
    let mut session = tokio::spawn(session::serve(
        server,
        Socket::Admin,
        service.clone(),
        stop.subscribe(),
        limits,
    ));

    // Advance 9 s: still open (under FIRST_MESSAGE_TIMEOUT = 10 s).
    tokio::time::advance(Duration::from_secs(9)).await;
    tokio::task::yield_now().await;
    assert!(!session.is_finished(), "must not time out before 10 s");

    // Advance 2 more seconds (11 s total, well below idle=165 s): disconnected as Idle.
    tokio::time::advance(Duration::from_secs(2)).await;
    let (end, stats) = (&mut session).await??;
    assert_eq!(end, SessionEnd::Idle);
    assert_eq!(stats.frames, 0);

    stop.send_replace(true);
    drop(service);
    owner.await??;
    Ok(())
}
