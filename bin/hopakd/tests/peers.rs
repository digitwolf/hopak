//! Gossip and peer sync between agents (DESIGN.md sections 4.3, 4.6, 10.3 and 13.4; decision-log rows 129 to
//! 131): agents without devices on an in-process network of their in-band sockets and sync listeners
//! (`common::peernet`), on paused time, and with no coordinator at all. A roster signed on the hub reaches
//! the box by `Head` and sync with its origin; the box's record goes back as `PublishRecord`; a peer that
//! claims a head it cannot deliver meets the back-off, also when it takes the claim back while the sync runs;
//! a head whose syncs found the peer's sync port refusing is fetched within a minute of the port serving;
//! forged objects are refused, counted and cut off at 16; copies of held objects are cut off past 1024, a
//! peer's own record signed again and again at 16 repeats, and a session at its limit, 60 s inbound and 30 s
//! outbound, also in the middle of a write; a roster that arrives again changes neither its origin nor the
//! log; streams and datagrams from anything but a member are counted and dropped; the 60 s cadence; and an
//! agent given no transport binds nothing.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_in_result,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::fs;
use std::io;
use std::net::SocketAddrV6;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::peernet::{PeerWire, WireListener, WireSocket};
use common::{T0, authority, identity, mesh, node};
use hopak_proto::frame::{self, FrameDecoder, MAX_UPDATE_OBJECTS, decode_envelope};
use hopak_proto::inband::{self, InBand};
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, Envelope, envelope::Msg, local_reply::Reply, local_request::Req};
use hopak_proto::{FreshnessStmt, NodeRecord, Roles, Roster, RosterHash, Serial, Ula, WallTime};
use hopak_trust::{AuthoritySecretKey, Batch, IdentitySecretKey, Signed, WgSecretKey};
use hopakd::record::Ports;
use hopakd::{
    Agent, AgentConfig, AgentFiles, Connector, ControlTarget, InBandSocket, LocalAnchor, LocalCall, PeerNet,
    StateDir, SyncListener, WallClock, cache,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::instrument::WithSubscriber as _;

/// The hub's node id.
const HUB: u16 = 1;
/// The box's node id.
const BOX: u16 = 3;
/// A node id that is no member.
const STRANGER: u16 = 9;
/// The wall clock of the tests at the start: the records hold.
const WALL0: u64 = T0 + 100;

fn box_identity() -> IdentitySecretKey {
    IdentitySecretKey::from_bytes(&[0xB3; 32])
}

/// Roster `serial`: the hub with every role and the box with none, and from serial 2 a member without a
/// record, which only makes the rosters differ.
fn roster(serial: u64) -> Signed<Roster> {
    roster_by(serial, &authority())
}

/// Roster `serial`, signed by `key`.
fn roster_by(serial: u64, key: &AuthoritySecretKey) -> Signed<Roster> {
    roster_listing(serial, key, &[])
}

/// The identity key of node `id`, as its state directory holds it.
fn node_identity(id: u16) -> IdentitySecretKey {
    IdentitySecretKey::from_bytes(&[0xB0 + u8::try_from(id).unwrap(); 32])
}

/// Roster `serial`, signed by `key`, with the members `extra` beside the hub and the box: nodes without a
/// role whose records the tests sign with [`node_identity`].
fn roster_listing(serial: u64, key: &AuthoritySecretKey, extra: &[u16]) -> Signed<Roster> {
    let member = |id: u16, name: &str, key: &IdentitySecretKey, roles: Roles| wire::Member {
        node_id: id.into(),
        name: name.into(),
        identity_pub: key.public_key().to_wire(),
        roles: roles.bits(),
        ..wire::Member::default()
    };
    let mut members = vec![
        member(HUB, "hub", &identity(), Roles::ALL),
        member(BOX, "box", &box_identity(), Roles::NONE),
    ];
    if serial >= 2 {
        let late = IdentitySecretKey::from_bytes(&[0xB6; 32]);
        members.push(member(6, &format!("late{serial}"), &late, Roles::NONE));
    }
    for id in extra {
        members.push(member(
            *id,
            &format!("node{id}"),
            &node_identity(*id),
            Roles::NONE,
        ));
    }
    let message = wire::Roster {
        format: 1,
        mesh_id: mesh().into(),
        serial,
        issued_at: T0 + serial,
        authorities: vec![authority().public_key().to_wire()],
        params: Some(wire::Params {
            mesh4: "100.80.7.0/24".into(),
            mtu: 1280,
            dns_suffix: "mesh.internal".into(),
            min_cap: 1,
            freshness_mode: 1,
            freshness_ttl_s: 14 * 86_400,
            freshness_quorum: 1,
            pq_mode: 0,
            control_port: 8765,
            sync_port: 8767,
        }),
        members,
        policy_toml: hopak_policy::Policy::INIT.into(),
        writer: "agent test".into(),
        ..wire::Roster::default()
    };
    key.sign(&Roster::from_payload(encode_payload(&message).unwrap()).unwrap())
}

/// The record of node `id` (at most 31) with sequence number `seq`, signed by its identity key: the mesh and
/// gateway keys its state directory holds.
fn record(id: u16, seq: u64) -> Signed<NodeRecord> {
    let fill = u8::try_from(id).unwrap();
    let message = wire::NodeRecord {
        mesh_id: mesh().into(),
        node_id: id.into(),
        seq,
        wg_pub: WgSecretKey::from_bytes(&[0xC0 + 2 * fill - 1; 32])
            .public_key()
            .into(),
        gw_pub: WgSecretKey::from_bytes(&[0xC0 + 2 * fill; 32])
            .public_key()
            .into(),
        wg_port: 51_821,
        gw_port: 51_820,
        cap: 1,
        issued_at: T0,
        not_after: T0 + 90 * 86_400,
        ..wire::NodeRecord::default()
    };
    node_identity(id).sign(&NodeRecord::from_payload(encode_payload(&message).unwrap()).unwrap())
}

/// The app address of node `id` with `port`.
fn app(id: u16, port: u16) -> SocketAddrV6 {
    SocketAddrV6::new(Ula::from_mesh_id(&mesh()).app(node(id)), port, 0, 0)
}

/// A state directory of node `id` with its keys, its anchor and a cache of `batch`. Every key is test data
/// from a constant seed.
fn node_dir(dir: &Path, id: u16, batch: &Batch) -> AgentFiles {
    let fill = u8::try_from(id).unwrap();
    let state = StateDir::new(dir);
    state.ensure().unwrap();
    fs::write(state.identity_key(), [0xB0 + fill; 32]).unwrap();
    fs::write(state.mesh_key(), [0xC0 + 2 * fill - 1; 32]).unwrap();
    fs::write(state.gateway_key(), [0xC0 + 2 * fill; 32]).unwrap();
    let anchor = LocalAnchor {
        mesh: mesh(),
        node: node(id),
        authority: authority().public_key(),
    };
    anchor.store(&state).unwrap();
    cache::write(&state, &cache::encode(batch).unwrap()).unwrap();
    AgentFiles::load(state).unwrap()
}

/// Roster `serial` and the records of the hub and the box with these sequence numbers.
fn held(serial: u64, hub_seq: u64, box_seq: u64) -> Batch {
    Batch {
        rosters: (1..=serial).map(|serial| roster(serial).into_wire()).collect(),
        records: vec![record(HUB, hub_seq).into_wire(), record(BOX, box_seq).into_wire()],
        freshness: Vec::new(),
        crls: Vec::new(),
    }
}

/// A connector to the coordinator that is refused at once: there is no coordinator in these tests.
#[derive(Debug)]
struct NoCoordinator;

impl Connector for NoCoordinator {
    type Stream = DuplexStream;

    fn connect(
        &self,
        _target: &ControlTarget,
    ) -> impl Future<Output = io::Result<DuplexStream>> + Send + 'static {
        std::future::ready(Err(io::ErrorKind::ConnectionRefused.into()))
    }
}

/// A running agent.
struct Node<P: PeerNet> {
    calls: mpsc::Sender<LocalCall>,
    stop: watch::Sender<bool>,
    driver: JoinHandle<Agent<NoCoordinator, P>>,
    log: Log,
    _dir: tempfile::TempDir,
}

/// An agent's log: what its driver's task logged, at INFO and above, without times.
#[derive(Debug, Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + use<> {
        let log = self.clone();
        tracing_subscriber::fmt()
            .with_writer(move || log.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .finish()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Starts node `id` holding `batch`, on `wire`.
fn start(id: u16, batch: &Batch, wire: &PeerWire) -> Node<PeerWire> {
    let dir = tempfile::tempdir().unwrap();
    let files = node_dir(dir.path(), id, batch);
    let config = config(dir.path());
    let agent = Agent::with_peer_net(files, &config, None, NoCoordinator, wire.clone());
    run(agent, dir)
}

fn config(dir: &Path) -> AgentConfig {
    AgentConfig {
        state_dir: dir.to_owned(),
        // No coordinator on this host: nothing listens here.
        coord_socket: dir.join("no-coordinator.sock"),
        ports: Ports::default(),
    }
}

fn run<P: PeerNet>(agent: Agent<NoCoordinator, P>, dir: tempfile::TempDir) -> Node<P> {
    let start = Instant::now();
    let clock = WallClock::from_fn(move || WallTime::from(WALL0 + start.elapsed().as_secs()));
    let agent = agent.with_wall_clock(clock);
    let (calls, inbox) = mpsc::channel(8);
    let (stop, stopped) = watch::channel(false);
    let log = Log::default();
    let driver = tokio::spawn(
        agent
            .run(inbox, stopped, None, None)
            .with_subscriber(log.subscriber()),
    );
    Node {
        calls,
        stop,
        driver,
        log,
        _dir: dir,
    }
}

impl<P: PeerNet> Node<P> {
    async fn request(&self, req: Req) -> Reply {
        let (reply, answer) = oneshot::channel();
        let request = wire::LocalRequest::from(req);
        self.calls.send(LocalCall { request, reply }).await.unwrap();
        answer.await.unwrap().reply.unwrap()
    }

    async fn status(&self) -> Value {
        let Reply::Status(status) = self.request(Req::Status(wire::LocalStatus {})).await else {
            panic!("a status");
        };
        serde_json::from_str(&status.json).unwrap()
    }

    /// The status once `check` holds, looked at every 10 ms of paused time for at most `within`.
    async fn status_within(&self, within: Duration, check: impl Fn(&Value) -> bool) -> Value {
        let until = Instant::now() + within;
        loop {
            let status = self.status().await;
            if check(&status) {
                return status;
            }
            assert!(Instant::now() < until, "not within {within:?}: {status}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn submit(&self, roster: Signed<Roster>) -> Reply {
        let submit = wire::SubmitRoster {
            roster: Some(roster.into_wire()),
        };
        self.request(Req::SubmitRoster(submit)).await
    }

    async fn stop(self) {
        self.stop.send_replace(true);
        self.driver.await.unwrap();
    }
}

/// The gossip entry of peer `id` in a status.
fn peer(status: &Value, id: u16) -> &Value {
    status["gossip"]["peers"]
        .as_array()
        .and_then(|peers| peers.iter().find(|peer| peer["node_id"] == id))
        .unwrap_or(&Value::Null)
}

/// A peer played by the test at node `id`'s app address: its in-band socket and its sync listener.
struct FakePeer {
    socket: WireSocket,
    listener: WireListener,
}

impl FakePeer {
    fn bind(wire: &PeerWire, id: u16) -> Self {
        Self {
            socket: wire.bind_in_band(app(id, inband::PORT), None).unwrap(),
            listener: wire.listen_sync(app(id, 8767), None).unwrap(),
        }
    }

    /// Sends `msg` from this peer's in-band socket to `to`.
    fn send(&self, msg: &InBand, to: SocketAddrV6) {
        send(&self.socket, msg, to);
    }

    /// The next datagram, decoded.
    async fn next(&mut self) -> InBand {
        let mut buf = [0_u8; 600];
        let (len, _) = self.socket.recv_from(&mut buf).await.unwrap();
        inband::decode(&buf[..len]).unwrap()
    }
}

/// Sends `msg` from `socket` to `to`.
fn send(socket: &WireSocket, msg: &InBand, to: SocketAddrV6) {
    let mut datagram = Vec::new();
    inband::encode(msg, &mut datagram).unwrap();
    socket.send_to(&datagram, to).unwrap();
}

/// A `Head` naming serial `serial` and a hash no roster has.
fn claim(serial: u64) -> InBand {
    InBand::Head {
        serial: Serial::from(serial),
        roster_hash: RosterHash::from_bytes([0x11; 32]),
        fresh_time: WallTime::from(0),
        crl_number: hopak_proto::CrlNumber::from(0),
    }
}

/// Reads every frame that arrives until `count` messages are read.
async fn read_messages(stream: &mut DuplexStream, decoder: &mut FrameDecoder, count: usize) -> Vec<Msg> {
    let mut messages = Vec::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    while messages.len() < count {
        let read = stream.read(&mut buffer).await.unwrap();
        assert!(read > 0, "the stream closed after {messages:?}");
        let mut input = &buffer[..read];
        while let Some(body) = decoder.next_frame(&mut input).unwrap() {
            messages.push(decode_envelope(&body).unwrap());
        }
    }
    messages
}

/// Writes frames of `messages`.
async fn write_messages(stream: &mut DuplexStream, messages: Vec<Msg>) {
    let mut bytes = Vec::new();
    for msg in messages {
        frame::encode(&Envelope::from(msg), &mut bytes).unwrap();
    }
    stream.write_all(&bytes).await.unwrap();
}

/// A hub's `Hello` with heads at `serial`.
fn hub_hello(serial: u64) -> Msg {
    Msg::Hello(wire::Hello {
        cap: 1,
        mesh_id: mesh().into(),
        node_id: HUB.into(),
        heads: Some(wire::Heads {
            roster_serial: serial,
            roster_hash: vec![0x11; 32],
            record_seqs: Vec::new(),
            crl_number: 0,
        }),
        nonce_c: Vec::new(),
    })
}

#[tokio::test(start_paused = true)]
async fn a_roster_signed_on_the_hub_reaches_the_box_by_head_and_sync_with_its_origin() {
    let wire = PeerWire::default();
    // The box's record is newer than the one the hub holds of it.
    let hub = start(HUB, &held(1, T0, T0), &wire);
    let boxed = start(BOX, &held(1, T0, T0 + 5), &wire);
    let second = Duration::from_secs(1);
    let hub_bound = hub
        .status_within(second, |s| s["gossip"]["in_band"]["address"].is_string())
        .await;
    assert_eq!(
        hub_bound["gossip"]["in_band"]["address"],
        app(HUB, 8766).to_string()
    );
    assert_eq!(hub_bound["gossip"]["sync"]["address"], app(HUB, 8767).to_string());
    // Each has the other's head of this run, from its session start.
    boxed
        .status_within(second, |s| peer(s, HUB)["head_received_at"].is_number())
        .await;
    hub.status_within(second, |s| peer(s, BOX)["head_received_at"].is_number())
        .await;

    let signed_at = Instant::now();
    let Reply::Ack(_) = hub.submit(roster(2)).await else {
        panic!("the hub takes roster 2");
    };
    let status = boxed.status_within(second, |s| s["roster"]["serial"] == 2).await;
    assert!(signed_at.elapsed() < second, "{:?}", signed_at.elapsed());
    let from = &status["roster"]["from"];
    assert_eq!(
        (&from["source"], &from["node_id"], &from["via"]),
        (&json!("peer"), &json!(HUB), &json!("sync")),
        "{status}"
    );
    assert!(from["at"].is_number(), "{status}");
    assert_eq!(peer(&status, HUB)["serial"], 2, "the hub's head named roster 2");
    assert_eq!(status["refused"], 0, "{status}");

    // The box closes the session once it is quiet; both say how it went.
    let status = boxed
        .status_within(Duration::from_secs(5), |s| {
            peer(s, HUB)["last_sync_at"].is_number()
        })
        .await;
    let hub_entry = peer(&status, HUB);
    assert_eq!(hub_entry["syncs_out"], 1, "{status}");
    assert_eq!(hub_entry["last_sync_dir"], "out", "{status}");
    assert_eq!(hub_entry["last_sync_rosters"], 1, "{status}");
    assert_eq!(hub_entry["last_sync_error"], Value::Null, "{status}");
    let hub_status = hub
        .status_within(second, |s| peer(s, BOX)["last_sync_at"].is_number())
        .await;
    let box_entry = peer(&hub_status, BOX);
    assert_eq!(box_entry["syncs_in"], 1, "{hub_status}");
    assert_eq!(box_entry["last_sync_dir"], "in", "{hub_status}");
    // The box's newer record came as `PublishRecord`, and the hub took it.
    assert_eq!(box_entry["last_sync_records"], 1, "{hub_status}");
    assert_eq!(hub_status["refused_from"]["peers"], 0, "{hub_status}");
    // The box's head now names roster 2: the hub sees it, and syncs with nobody.
    let hub_status = hub.status_within(second, |s| peer(s, BOX)["serial"] == 2).await;
    assert_eq!(peer(&hub_status, BOX)["syncs_out"], 0, "{hub_status}");
    // Exactly one stream went, from the box's app address to the hub's sync port.
    let streams = wire.streams();
    assert_eq!(streams.len(), 1, "{streams:?}");
    assert_eq!(*streams[0].0.ip(), *app(BOX, 0).ip());
    assert_eq!(streams[0].1, app(HUB, 8767));
    hub.stop().await;
    boxed.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_box_sends_its_head_at_session_start_and_every_60_s() {
    let wire = PeerWire::default();
    let mut hub = FakePeer::bind(&wire, HUB);
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    let mut at = Vec::new();
    let start = Instant::now();
    for _ in 0..4 {
        let head = hub.next().await;
        assert!(
            matches!(head, InBand::Head { serial, .. } if serial == Serial::from(1)),
            "{head:?}"
        );
        at.push(start.elapsed().as_secs());
    }
    assert_eq!(at, [0, 60, 120, 180]);
    // A roster from the command line goes out at once, and the period stays.
    tokio::time::sleep(Duration::from_secs(30)).await;
    let Reply::Ack(_) = boxed.submit(roster(2)).await else {
        panic!("the box takes roster 2");
    };
    let head = hub.next().await;
    assert!(
        matches!(head, InBand::Head { serial, .. } if serial == Serial::from(2)),
        "{head:?}"
    );
    assert_eq!(start.elapsed().as_secs(), 210);
    let _ = hub.next().await;
    assert_eq!(start.elapsed().as_secs(), 240);
    let status = boxed.status().await;
    assert_eq!(peer(&status, HUB)["head_sent_serial"], 2, "{status}");
    assert_eq!(status["gossip"]["counters"]["heads_sent"], 6, "{status}");
    boxed.stop().await;
}

/// Serves every sync stream the box opens to the fake hub as a lying hub does: its `Hello` claims roster
/// `serial`, its `Update` holds nothing, and it waits for the box to close. Counts the streams.
/// The channel holds every stream of a test, far fewer than its bound.
async fn serve_lies(mut listener: WireListener, serial: u64, served: mpsc::Sender<Instant>) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        served.try_send(Instant::now()).unwrap();
        tokio::spawn(async move {
            let mut decoder = FrameDecoder::new();
            let hello = read_messages(&mut stream, &mut decoder, 1).await;
            assert!(matches!(hello[0], Msg::Hello(_)), "{hello:?}");
            let answer = vec![hub_hello(serial), Msg::Update(wire::Update::default())];
            write_messages(&mut stream, answer).await;
            let mut rest = Vec::new();
            let _ignored = stream.read_to_end(&mut rest).await;
        });
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_claims_new_heads_it_cannot_deliver_gets_six_syncs_in_ten_minutes() {
    let wire = PeerWire::default();
    let FakePeer { socket, listener } = FakePeer::bind(&wire, HUB);
    let (served, mut streams) = mpsc::channel(64);
    tokio::spawn(serve_lies(listener, 9, served));
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["in_band"]["address"].is_string()
        })
        .await;
    let start = Instant::now();
    // A new claim every second, for ten minutes.
    for second in 1..=600 {
        send(&socket, &claim(1 + second), app(BOX, inband::PORT));
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let mut at = Vec::new();
    while let Ok(when) = streams.try_recv() {
        at.push(when.duration_since(start).as_secs());
    }
    // 10, 20, 40, 80 and 160 s of pause, each after a session that stays quiet for 2 s.
    assert_eq!(at, [0, 12, 34, 76, 158, 320]);
    let status = boxed.status().await;
    let entry = peer(&status, HUB);
    assert_eq!(entry["syncs_out"], 6, "{status}");
    assert_eq!(entry["sync_failures"], 6, "{status}");
    assert_eq!(status["roster"]["serial"], 1, "{status}");
    boxed.stop().await;
}

#[tokio::test(start_paused = true)]
async fn one_claim_repeated_every_second_is_tried_at_the_doubling_pause_and_never_given_up() {
    let wire = PeerWire::default();
    let FakePeer { socket, listener } = FakePeer::bind(&wire, HUB);
    let (served, mut streams) = mpsc::channel(64);
    tokio::spawn(serve_lies(listener, 9, served));
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["in_band"]["address"].is_string()
        })
        .await;
    let start = Instant::now();
    for _ in 0..1200 {
        send(&socket, &claim(9), app(BOX, inband::PORT));
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let mut at = Vec::new();
    while let Ok(when) = streams.try_recv() {
        at.push(when.duration_since(start).as_secs());
    }
    // As for new claims: 10, 20, 40, 80, 160 and 320 s of pause, each after a session quiet for 2 s.
    assert_eq!(at, [0, 12, 34, 76, 158, 320, 642]);
    let status = boxed.status().await;
    let entry = peer(&status, HUB);
    assert_eq!(entry["claim"], 9, "still claimed: {status}");
    assert_eq!(entry["sync_failures"], 7, "{status}");
    boxed.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_takes_its_claim_back_while_the_sync_runs_does_not_reset_the_pause() {
    let wire = PeerWire::default();
    let FakePeer { mut socket, listener } = FakePeer::bind(&wire, HUB);
    let (served, mut streams) = mpsc::channel(64);
    tokio::spawn(serve_lies(listener, 9, served));
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    // The box's own head, from its session start: the liar sends it back as its own.
    let mut buf = [0_u8; 600];
    let (len, _) = socket.recv_from(&mut buf).await.unwrap();
    let honest = inband::decode(&buf[..len]).unwrap();
    assert!(
        matches!(honest, InBand::Head { serial, .. } if serial == Serial::from(1)),
        "{honest:?}"
    );
    let start = Instant::now();
    let mut at = Vec::new();
    let mut claims_from = 0;
    for second in 0..600 {
        if let Ok(when) = streams.try_recv() {
            at.push(when.duration_since(start).as_secs());
            // The sync runs: the claim is taken back, and made again once the session is over.
            send(&socket, &honest, app(BOX, inband::PORT));
            claims_from = second + 3;
        }
        if second >= claims_from {
            send(&socket, &claim(9), app(BOX, inband::PORT));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(at, [0, 12, 34, 76, 158, 320]);
    let status = boxed.status().await;
    assert_eq!(peer(&status, HUB)["sync_failures"], 6, "{status}");
    boxed.stop().await;
}

/// The hub announces roster 2, which it holds, every 60 s, while nothing listens on its sync port: each of
/// the box's connections is refused and reads nothing, so the pause stops growing at 60 s. Once the port
/// serves, 320 s in, the box has the roster within a minute; with the full doubled pause it would wait for
/// the sync 631 s in.
#[tokio::test(start_paused = true)]
async fn a_head_is_fetched_within_a_minute_of_the_peers_sync_port_serving_after_refused_connections() {
    let wire = PeerWire::default();
    let socket = wire.bind_in_band(app(HUB, inband::PORT), None).unwrap();
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["in_band"]["address"].is_string()
        })
        .await;
    let start = Instant::now();
    let genuine = InBand::Head {
        serial: Serial::from(2),
        roster_hash: hopak_trust::roster_hash(
            roster(2)
                .verify(mesh(), authority().public_key())
                .unwrap()
                .object(),
        ),
        fresh_time: WallTime::from(0),
        crl_number: hopak_proto::CrlNumber::from(0),
    };
    let announcer = tokio::spawn(async move {
        loop {
            send(&socket, &genuine, app(BOX, inband::PORT));
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
    tokio::time::sleep(Duration::from_secs(320)).await;
    let status = boxed.status().await;
    assert_eq!(status["roster"]["serial"], 1, "{status}");
    assert!(
        peer(&status, HUB)["sync_failures"].as_u64().unwrap() >= 5,
        "{status}"
    );
    let mut listener = wire.listen_sync(app(HUB, 8767), None).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut decoder = FrameDecoder::new();
        read_messages(&mut stream, &mut decoder, 1).await;
        let update = Msg::Update(wire::Update {
            roster_path: vec![roster(2).into_wire()],
            ..wire::Update::default()
        });
        write_messages(&mut stream, vec![hub_hello(2), update]).await;
        let mut rest = Vec::new();
        let _ignored = stream.read_to_end(&mut rest).await;
    });
    boxed
        .status_within(Duration::from_secs(61), |s| s["roster"]["serial"] == 2)
        .await;
    assert!(
        start.elapsed() <= Duration::from_secs(381),
        "{:?}",
        start.elapsed()
    );
    announcer.abort();
    server.abort();
    boxed.stop().await;
}

#[tokio::test(start_paused = true)]
async fn forged_rosters_from_a_peer_are_refused_counted_and_the_stream_is_cut_at_16() {
    let wire = PeerWire::default();
    let FakePeer { socket, mut listener } = FakePeer::bind(&wire, HUB);
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    boxed
        .status_within(Duration::from_secs(1), |s| peer(s, HUB)["live"] == true)
        .await;
    let outsider = AuthoritySecretKey::from_bytes(&[0xEE; 32]);
    let forged = roster_by(2, &outsider).into_wire();
    send(&socket, &claim(2), app(BOX, inband::PORT));
    let (mut stream, from) = listener.accept().await.unwrap();
    assert_eq!(from.ip(), app(BOX, 0).ip());
    let mut decoder = FrameDecoder::new();
    read_messages(&mut stream, &mut decoder, 1).await;
    let mut answer = vec![hub_hello(2)];
    for _ in 0..17 {
        answer.push(Msg::Update(wire::Update {
            roster_path: vec![forged.clone()],
            ..wire::Update::default()
        }));
    }
    write_messages(&mut stream, answer).await;
    let mut rest = Vec::new();
    let _ignored = stream.read_to_end(&mut rest).await;
    let status = boxed
        .status_within(Duration::from_secs(1), |s| {
            peer(s, HUB)["last_sync_at"].is_number()
        })
        .await;
    assert_eq!(status["refused_from"]["peers"], 16, "{status}");
    assert_eq!(status["refused"], 16, "{status}");
    assert_eq!(status["roster"]["serial"], 1, "{status}");
    let error = peer(&status, HUB)["last_sync_error"].as_str().unwrap().to_owned();
    assert!(error.contains("closed after 16 refused objects"), "{error}");
    boxed.stop().await;
}

#[tokio::test(start_paused = true)]
async fn datagrams_and_streams_from_anything_but_a_member_are_counted_and_dropped() {
    let wire = PeerWire::default();
    let hub = FakePeer::bind(&wire, HUB);
    let stranger = wire.bind_in_band(app(STRANGER, inband::PORT), None).unwrap();
    let other_port = wire.bind_in_band(app(HUB, 9999), None).unwrap();
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["in_band"]["address"].is_string()
        })
        .await;
    let to = app(BOX, inband::PORT);
    let mut head = Vec::new();
    inband::encode(&claim(5), &mut head).unwrap();
    // No member, then the hub from another port: ignored, not looked at.
    stranger.send_to(&head, to).unwrap();
    other_port.send_to(&head, to).unwrap();
    // The hub from its port: a datagram that does not decode, and a step-0 Probe handled by PathManager.
    hub.socket.send_to(&[1, 5, 0, 1, 0xFF], to).unwrap();
    hub.send(
        &InBand::Probe {
            txid: 7,
            round: 0,
            step: 0,
        },
        to,
    );
    hub.socket.send_to(&[0; 600], to).unwrap();
    // A sync stream from no member.
    let stream = wire.connect(app(STRANGER, 40_000), app(BOX, 8767)).unwrap();
    let status = boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["counters"]["datagrams_in"] == 5
        })
        .await;
    let counters = &status["gossip"]["counters"];
    assert_eq!(
        (
            &counters["ignored"],
            &counters["rejected"],
            &counters["unhandled"],
            &counters["path_in"],
        ),
        (&json!(2), &json!(2), &json!(0), &json!(1)),
        "{status}"
    );
    // The step-0 Probe was routed to PathManager and answered with a ProbeAck carrying txid 7.
    let mut hub = hub;
    let ack = loop {
        match hub.next().await {
            InBand::ProbeAck { txid, observed } => break (txid, observed),
            InBand::Head { .. } => {}
            other => panic!("unexpected datagram from box: {other:?}"),
        }
    };
    assert_eq!(ack, (7, None));
    let status = boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["counters"]["streams_refused"] == 1
        })
        .await;
    assert_eq!(
        peer(&status, HUB)["syncs_out"],
        0,
        "no claim taken from a stranger: {status}"
    );
    assert_eq!(peer(&status, HUB)["head_received_at"], Value::Null, "{status}");
    let mut stream = stream;
    let mut rest = Vec::new();
    assert_eq!(stream.read_to_end(&mut rest).await.unwrap(), 0, "closed at once");
    boxed.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_second_inbound_stream_of_a_peer_replaces_the_first() {
    let wire = PeerWire::default();
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["sync"]["address"].is_string()
        })
        .await;
    let mut first = wire.connect(app(HUB, 40_001), app(BOX, 8767)).unwrap();
    boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["sync"]["sessions_in"] == 1
        })
        .await;
    let mut second = wire.connect(app(HUB, 40_002), app(BOX, 8767)).unwrap();
    let mut rest = Vec::new();
    assert_eq!(
        first.read_to_end(&mut rest).await.unwrap(),
        0,
        "the first is closed"
    );
    let status = boxed.status().await;
    assert_eq!(status["gossip"]["sync"]["sessions_in"], 1, "{status}");
    assert_eq!(peer(&status, HUB)["syncs_in"], 2, "{status}");
    // The second is served: a hello from the hub is answered.
    let hello = Msg::Hello(wire::Hello {
        cap: 1,
        mesh_id: mesh().into(),
        node_id: HUB.into(),
        heads: None,
        nonce_c: Vec::new(),
    });
    write_messages(&mut second, vec![hello]).await;
    let mut decoder = FrameDecoder::new();
    let answer = read_messages(&mut second, &mut decoder, 2).await;
    assert!(
        matches!(&answer[0], Msg::Hello(hello) if hello.node_id == u32::from(BOX)),
        "{answer:?}"
    );
    assert!(matches!(&answer[1], Msg::Update(_)), "{answer:?}");
    boxed.stop().await;
}

/// `count` copies of the hub's record, which every node of these tests holds, in one `Update`.
fn copies(count: usize) -> Msg {
    Msg::Update(wire::Update {
        records: vec![record(HUB, T0).into_wire(); count],
        ..wire::Update::default()
    })
}

/// Opens a sync stream from the hub's app address to the box's sync port, says the hub's `Hello`, and reads
/// the box's answer: its `Hello` and an `Update`.
async fn inbound(wire: &PeerWire, port: u16) -> (DuplexStream, FrameDecoder) {
    let mut stream = wire.connect(app(HUB, port), app(BOX, 8767)).unwrap();
    write_messages(&mut stream, vec![hub_hello(1)]).await;
    let mut decoder = FrameDecoder::new();
    let answer = read_messages(&mut stream, &mut decoder, 2).await;
    assert!(matches!(answer[1], Msg::Update(_)), "{answer:?}");
    (stream, decoder)
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_sends_copies_of_what_the_agent_holds_is_cut_off_past_1024_either_way() {
    let wire = PeerWire::default();
    let FakePeer { socket, mut listener } = FakePeer::bind(&wire, HUB);
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["sync"]["address"].is_string()
        })
        .await;
    // Inbound: two full `Update`s of copies, each of which the box verifies and finds held.
    let (mut stream, _) = inbound(&wire, 40_003).await;
    let sent = Instant::now();
    write_messages(&mut stream, vec![copies(MAX_UPDATE_OBJECTS)]).await;
    write_messages(&mut stream, vec![copies(MAX_UPDATE_OBJECTS)]).await;
    let mut rest = Vec::new();
    let _ignored = stream.read_to_end(&mut rest).await;
    assert!(sent.elapsed() < Duration::from_secs(1), "{:?}", sent.elapsed());
    let status = boxed
        .status_within(Duration::from_secs(1), |s| peer(s, HUB)["last_sync_dir"] == "in")
        .await;
    let error = peer(&status, HUB)["last_sync_error"].as_str().unwrap().to_owned();
    assert!(
        error.contains("closed after 2048 objects that changed nothing"),
        "{error}"
    );
    assert_eq!(status["refused"], 0, "{status}");
    // Outbound: the box syncs for a claim, and the hub answers with copies.
    send(&socket, &claim(2), app(BOX, inband::PORT));
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut decoder = FrameDecoder::new();
    read_messages(&mut stream, &mut decoder, 1).await;
    let answer = vec![hub_hello(2), copies(MAX_UPDATE_OBJECTS), copies(1)];
    write_messages(&mut stream, answer).await;
    let mut rest = Vec::new();
    let _ignored = stream.read_to_end(&mut rest).await;
    let status = boxed
        .status_within(Duration::from_secs(1), |s| peer(s, HUB)["last_sync_dir"] == "out")
        .await;
    let error = peer(&status, HUB)["last_sync_error"].as_str().unwrap().to_owned();
    assert!(
        error.contains("closed after 1025 objects that changed nothing"),
        "{error}"
    );
    boxed.stop().await;
}

/// An `Update` with the records of node `id` with these sequence numbers.
fn records_of(id: u16, seqs: impl IntoIterator<Item = u64>) -> Msg {
    Msg::Update(wire::Update {
        records: seqs.into_iter().map(|seq| record(id, seq).into_wire()).collect(),
        ..wire::Update::default()
    })
}

/// The sync entry of the hub in the box's status once a session in direction `dir` ended: its error and the
/// records it took.
async fn hub_session(boxed: &Node<PeerWire>, dir: &str) -> (Value, Value) {
    let status = boxed
        .status_within(Duration::from_secs(5), |s| {
            peer(s, HUB)["last_sync_dir"] == dir && peer(s, HUB)["syncing"] == false
        })
        .await;
    let entry = peer(&status, HUB);
    (
        entry["last_sync_error"].clone(),
        entry["last_sync_records"].clone(),
    )
}

/// The hub's record signed again with a rising `seq`, one object at a time: every one is new to the box
/// and changes its state, each a full change, so a session takes the first and 16 repeats and is closed,
/// either way and by `Update` or `PublishRecord`; and so for the hub's freshness statement signed again with
/// a rising time, as a witness may. The first records of many nodes in one session are no repeats.
#[tokio::test(start_paused = true)]
async fn a_peer_that_signs_its_own_record_again_and_again_is_cut_off_at_16_repeats_either_way() {
    let wire = PeerWire::default();
    let FakePeer { socket, mut listener } = FakePeer::bind(&wire, HUB);
    let extra: Vec<u16> = (10..=29).collect();
    let held = Batch {
        rosters: vec![roster_listing(1, &authority(), &extra).into_wire()],
        records: vec![record(HUB, T0).into_wire(), record(BOX, T0).into_wire()],
        freshness: Vec::new(),
        crls: Vec::new(),
    };
    let boxed = start(BOX, &held, &wire);
    boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["sync"]["address"].is_string()
        })
        .await;
    let cut = json!("closed after 16 objects whose signer had already changed the state in this session");

    // Inbound, by `Update`: the records of 20 other nodes, which the box lacks, then the hub's, one by one.
    let (mut stream, _) = inbound(&wire, 40_006).await;
    let mut updates: Vec<Msg> = extra.iter().map(|id| records_of(*id, [T0])).collect();
    updates.extend((1..=40).map(|k| records_of(HUB, [T0 + k])));
    write_messages(&mut stream, updates).await;
    let mut rest = Vec::new();
    let _ignored = stream.read_to_end(&mut rest).await;
    assert_eq!(hub_session(&boxed, "in").await, (cut.clone(), json!(20 + 17)));

    // Inbound, by `PublishRecord`, in a session of its own.
    let (mut stream, _) = inbound(&wire, 40_007).await;
    let publishes = (101..=140).map(|k| {
        Msg::PublishRecord(wire::PublishRecord {
            record: Some(record(HUB, T0 + k).into_wire()),
        })
    });
    write_messages(&mut stream, publishes.collect()).await;
    let mut rest = Vec::new();
    let _ignored = stream.read_to_end(&mut rest).await;
    assert_eq!(hub_session(&boxed, "in").await, (cut.clone(), json!(17)));

    // Inbound, the hub's statements about the roster in force, one `Update` each: the hub is a witness.
    let in_force = roster_listing(1, &authority(), &extra)
        .verify(mesh(), authority().public_key())
        .unwrap();
    let hash = hopak_trust::roster_hash(in_force.object());
    let statement = |time: u64| {
        let message = wire::FreshnessStmt {
            mesh_id: mesh().into(),
            serial: 1,
            roster_hash: hash.into(),
            time,
            crl_number: 0,
        };
        let payload = encode_payload(&message).unwrap();
        identity().sign(&FreshnessStmt::from_payload(payload).unwrap())
    };
    let (mut stream, _) = inbound(&wire, 40_008).await;
    let statements = (1..=40).map(|k| {
        Msg::Update(wire::Update {
            freshness: vec![statement(T0 + k).into_wire()],
            ..wire::Update::default()
        })
    });
    write_messages(&mut stream, statements.collect()).await;
    let mut rest = Vec::new();
    let _ignored = stream.read_to_end(&mut rest).await;
    assert_eq!(hub_session(&boxed, "in").await, (cut.clone(), json!(0)));
    let status = boxed.status().await;
    assert_eq!(status["refused"], 0, "{status}");

    // Outbound: the box syncs for a claim, and the hub answers with its record, one `Update` at a time.
    send(&socket, &claim(2), app(BOX, inband::PORT));
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut decoder = FrameDecoder::new();
    read_messages(&mut stream, &mut decoder, 1).await;
    let mut answer = vec![hub_hello(2)];
    answer.extend((201..=240).map(|k| records_of(HUB, [T0 + k])));
    write_messages(&mut stream, answer).await;
    let mut rest = Vec::new();
    let _ignored = stream.read_to_end(&mut rest).await;
    assert_eq!(hub_session(&boxed, "out").await, (cut, json!(17)));
    let status = boxed.status().await;
    assert_eq!(status["refused"], 0, "{status}");
    boxed.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_inbound_session_ends_60_s_after_it_opened_however_the_peer_keeps_it_up() {
    let wire = PeerWire::default();
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["sync"]["address"].is_string()
        })
        .await;
    let opened = Instant::now();
    let (stream, _) = inbound(&wire, 40_004).await;
    let (mut reading, mut writing) = tokio::io::split(stream);
    // A ping every 20 s: the session is never silent for 165 s.
    let pinger = tokio::spawn(async move {
        loop {
            let mut bytes = Vec::new();
            frame::encode(&Envelope::from(Msg::Ping(wire::Ping {})), &mut bytes).unwrap();
            if writing.write_all(&bytes).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    });
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(200), reading.read_to_end(&mut rest)).await;
    assert!(read.is_ok(), "the session is still open after 200 s");
    assert_eq!(opened.elapsed().as_secs(), 60);
    pinger.abort();
    let status = boxed
        .status_within(Duration::from_secs(1), |s| {
            peer(s, HUB)["last_sync_at"].is_number()
        })
        .await;
    assert_eq!(
        peer(&status, HUB)["last_sync_error"],
        "cut after 60 s",
        "{status}"
    );
    boxed.stop().await;
}

/// One frame of `msg`.
fn frame_of(msg: Msg) -> Vec<u8> {
    let mut bytes = Vec::new();
    frame::encode(&Envelope::from(msg), &mut bytes).unwrap();
    bytes
}

/// `count` pings in a row.
fn pings(count: usize) -> Vec<u8> {
    let ping = frame_of(Msg::Ping(wire::Ping {}));
    ping.iter().copied().cycle().take(count * ping.len()).collect()
}

/// A peer that keeps the session busy and then reads slowly, against the box's sync server: it fills the
/// box's sending direction with pongs, then sends in one write `PublishRecord`s of a record the box holds,
/// each answered by its own `Ack` after a round trip to the box's driver, and takes one `Ack` every 9.5 s.
/// Each `Ack` the box writes then makes progress within its 10 s.
#[tokio::test(start_paused = true)]
async fn an_inbound_session_whose_peer_reads_slowly_is_cut_60_s_after_it_opened_mid_write() {
    let wire = PeerWire::default();
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["sync"]["address"].is_string()
        })
        .await;
    let opened = Instant::now();
    let (stream, _) = inbound(&wire, 40_005).await;
    let (mut reading, mut writing) = tokio::io::split(stream);
    let pong = frame_of(Msg::Pong(wire::Pong {}));
    writing.write_all(&pings(256 * 1024 / pong.len())).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let publish = frame_of(Msg::PublishRecord(wire::PublishRecord {
        record: Some(record(HUB, T0).into_wire()),
    }));
    let count = 15 * 1024 / publish.len();
    writing.write_all(&publish.repeat(count)).await.unwrap();
    let ack = frame_of(Msg::Ack(wire::Ack {
        stored: Some(wire::ack::Stored::Record(wire::RecordHead {
            node_id: HUB.into(),
            seq: T0,
        })),
    }));
    let reader = tokio::spawn(async move {
        let mut buffer = vec![0_u8; ack.len()];
        loop {
            tokio::time::sleep(Duration::from_millis(9500)).await;
            if !matches!(reading.read(&mut buffer).await, Ok(1..)) {
                return;
            }
        }
    });
    let status = boxed
        .status_within(Duration::from_secs(120), |s| {
            peer(s, HUB)["last_sync_dir"] == "in"
        })
        .await;
    assert!(
        opened.elapsed() <= Duration::from_secs(61),
        "{:?}",
        opened.elapsed()
    );
    assert_eq!(
        peer(&status, HUB)["last_sync_error"],
        "cut after 60 s",
        "{status}"
    );
    reader.abort();
    drop(writing);
    boxed.stop().await;
}

/// A server that keeps the box's sync session alive with a ping a second, and 25 s in sends more pings than
/// the box's sending direction holds and reads nothing: the box's write of the pongs starts 5 s before its
/// limit.
#[tokio::test(start_paused = true)]
async fn an_outbound_session_whose_write_runs_at_its_limit_is_cut_30_s_after_it_opened() {
    let wire = PeerWire::default();
    let FakePeer { socket, mut listener } = FakePeer::bind(&wire, HUB);
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["in_band"]["address"].is_string()
        })
        .await;
    send(&socket, &claim(2), app(BOX, inband::PORT));
    let (mut stream, _) = listener.accept().await.unwrap();
    let opened = Instant::now();
    let mut decoder = FrameDecoder::new();
    let hello = read_messages(&mut stream, &mut decoder, 1).await;
    assert!(matches!(hello[0], Msg::Hello(_)), "{hello:?}");
    write_messages(
        &mut stream,
        vec![hub_hello(2), Msg::Update(wire::Update::default())],
    )
    .await;
    let server = tokio::spawn(async move {
        for _ in 0..25 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if stream.write_all(&pings(1)).await.is_err() {
                return stream;
            }
        }
        let pong = frame_of(Msg::Pong(wire::Pong {}));
        let _ignored = stream.write_all(&pings(256 * 1024 / pong.len() + 1000)).await;
        stream
    });
    let status = boxed
        .status_within(Duration::from_secs(120), |s| {
            peer(s, HUB)["last_sync_dir"] == "out"
        })
        .await;
    assert!(
        opened.elapsed() <= Duration::from_secs(31),
        "{:?}",
        opened.elapsed()
    );
    assert_eq!(
        peer(&status, HUB)["last_sync_error"],
        "cut after 30 s",
        "{status}"
    );
    server.abort();
    boxed.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_roster_that_arrives_again_from_another_origin_changes_neither_its_origin_nor_the_log() {
    let wire = PeerWire::default();
    let boxed = start(BOX, &held(1, T0, T0), &wire);
    boxed
        .status_within(Duration::from_secs(1), |s| {
            s["gossip"]["sync"]["address"].is_string()
        })
        .await;
    let Reply::Ack(_) = boxed.submit(roster(2)).await else {
        panic!("the box takes roster 2");
    };
    let status = boxed.status().await;
    let from = status["roster"]["from"].clone();
    assert_eq!(
        (&from["source"], &from["via"]),
        (&json!("admin"), &Value::Null),
        "{status}"
    );
    assert!(from["at"].is_number(), "{status}");
    // Seconds later the hub sends roster 2 again, over a sync stream of its own.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (mut stream, _) = inbound(&wire, 40_005).await;
    let again = Msg::Update(wire::Update {
        roster_path: vec![roster(2).into_wire()],
        ..wire::Update::default()
    });
    write_messages(&mut stream, vec![again]).await;
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    let _ignored = stream.read_to_end(&mut rest).await;
    let status = boxed
        .status_within(Duration::from_secs(1), |s| {
            peer(s, HUB)["last_sync_at"].is_number()
        })
        .await;
    assert_eq!(peer(&status, HUB)["last_sync_error"], Value::Null, "{status}");
    assert_eq!(status["refused"], 0, "held, not refused: {status}");
    assert_eq!(status["roster"]["serial"], 2, "{status}");
    assert_eq!(status["roster"]["from"], from, "{status}");
    let log = boxed.log.text();
    let applied: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("roster applied"))
        .collect();
    assert_eq!(applied.len(), 1, "{applied:#?}");
    assert!(applied[0].contains("from=\"admin\""), "{applied:#?}");
    boxed.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_agent_given_no_transport_and_no_devices_binds_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let files = node_dir(dir.path(), HUB, &held(1, T0, T0));
    let agent = Agent::with_connector(files, &config(dir.path()), None, NoCoordinator);
    let hub = run(agent, dir);
    tokio::time::sleep(Duration::from_secs(120)).await;
    let status = hub.status().await;
    assert!(status["netmap"]["built"] == true, "{status}");
    let gossip = &status["gossip"];
    assert_eq!(
        (
            &gossip["in_band"]["address"],
            &gossip["in_band"]["error"],
            &gossip["sync"]["address"],
            &gossip["sync"]["error"],
        ),
        (&Value::Null, &Value::Null, &Value::Null, &Value::Null),
        "{status}"
    );
    assert_eq!(gossip["peers"], json!([]), "{status}");
    hub.stop().await;
}
