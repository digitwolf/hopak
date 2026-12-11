//! The TCP control stream of a member (DESIGN.md sections 4.2 and 4.3): an agent without devices on a
//! second host, against a coordinator played by hand over `tokio::io::duplex`, on paused time. The
//! handshake and its signature, a batch applied and cached, a local change sent, the ping, the back-off
//! after a close, what `status` shows of it all, when a relay signs its local endpoints again, an upgraded
//! agent's record, a server that never stops sending, and the forwarding flags the status names for a
//! gateway.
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
use std::io;
use std::net::{IpAddr, SocketAddrV6};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{T0, authority, identity, mesh, node};
use hopak_proto::frame::{self, FrameDecoder, decode_envelope};
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, Envelope, envelope::Msg, local_reply::Reply, local_request::Req};
use hopak_proto::{NodeRecord, Roles, Roster, Ula};
use hopak_trust::{
    Batch, ChannelBinding, HelloAuth, HelloNonce, IdentitySecretKey, Signature, Signed, WgSecretKey,
};
use hopakd::record::Ports;
use hopakd::{
    Agent, AgentConfig, AgentFiles, Connector, ControlTarget, LocalAnchor, LocalCall, StateDir, cache,
};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// The second host's node id.
const BOX: u16 = 3;

fn box_identity() -> IdentitySecretKey {
    IdentitySecretKey::from_bytes(&[0xB3; 32])
}

fn box_mesh_key() -> WgSecretKey {
    WgSecretKey::from_bytes(&[0xC3; 32])
}

fn hub_mesh_key() -> WgSecretKey {
    WgSecretKey::from_bytes(&[0xC1; 32])
}

/// Roster `serial`: the hub with every role and the box with none, and from serial 2 a member without a
/// record, which only makes the rosters differ.
fn roster(serial: u64) -> Signed<Roster> {
    roster_with(serial, Roles::ALL, Roles::NONE)
}

/// Roster `serial` with these roles for the hub and the box.
fn roster_with(serial: u64, hub: Roles, box_roles: Roles) -> Signed<Roster> {
    let roles = |id: u16| if id == BOX { box_roles } else { hub };
    let member = |id: u16, name: &str, key: &IdentitySecretKey, roles: Roles| wire::Member {
        node_id: id.into(),
        name: name.into(),
        identity_pub: key.public_key().to_wire(),
        roles: roles.bits(),
        ..wire::Member::default()
    };
    let mut members = vec![
        member(1, "hub", &identity(), roles(1)),
        member(BOX, "box", &box_identity(), roles(BOX)),
    ];
    if serial >= 2 {
        members.push(member(
            6,
            "late",
            &IdentitySecretKey::from_bytes(&[0xB6; 32]),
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
    authority().sign(&Roster::from_payload(encode_payload(&message).unwrap()).unwrap())
}

/// The hub's record, which publishes one local endpoint, as a gateway's does.
fn hub_record() -> Signed<NodeRecord> {
    let message = wire::NodeRecord {
        mesh_id: mesh().into(),
        node_id: 1,
        seq: T0,
        wg_pub: hub_mesh_key().public_key().into(),
        gw_pub: WgSecretKey::from_bytes(&[0xC2; 32]).public_key().into(),
        wg_port: u32::from(hopakd::record::Ports::default().mesh_port(hopakd::default_backend())),
        gw_port: 51_820,
        cap: 1,
        local_endpoints: vec!["192.0.2.1:51821".into()],
        issued_at: T0,
        not_after: T0 + 90 * 86_400,
        ..wire::NodeRecord::default()
    };
    identity().sign(&NodeRecord::from_payload(encode_payload(&message).unwrap()).unwrap())
}

/// The box's own record, which publishes `local`, issued an hour before the wall clock: old enough that
/// only the scans of its interfaces hold a change of it back.
fn box_record(local: &[&str]) -> Signed<NodeRecord> {
    box_record_aged(local, 3_600)
}

/// The box's own record, which publishes `local`, issued `age_s` before the wall clock, with this
/// version's capability.
fn box_record_aged(local: &[&str], age_s: u64) -> Signed<NodeRecord> {
    box_record_of(local, age_s, hopakd::record::CAP)
}

/// The box's own record, which publishes `local`, issued `age_s` before the wall clock, with capability
/// `cap`.
fn box_record_of(local: &[&str], age_s: u64, cap: u32) -> Signed<NodeRecord> {
    let issued = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() - age_s;
    let gw_pub = WgSecretKey::from_bytes(&[0xC4; 32]).public_key();
    #[cfg(feature = "backend-quinn")]
    let (quic_spki_commit, gw_quic_spki_commit) = if cap >= 4 {
        let seed = hopak_quinn::QuicIdentitySeed::from_bytes(&[0xD3; 32]);
        let mesh_spki = hopak_quinn::derive_participant_spki_from_seed(
            &seed,
            box_mesh_key().public_key(),
            hopak_core::PqSig::MlDsa87,
        )
        .unwrap();
        let gw_spki =
            hopak_quinn::derive_participant_spki_from_seed(&seed, gw_pub, hopak_core::PqSig::MlDsa87)
                .unwrap();
        (
            hopak_quinn::QuicSpkiCommit::compute(&mesh_spki)
                .as_bytes()
                .to_vec(),
            hopak_quinn::QuicSpkiCommit::compute(&gw_spki).as_bytes().to_vec(),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    #[cfg(not(feature = "backend-quinn"))]
    let (quic_spki_commit, gw_quic_spki_commit) = (Vec::new(), Vec::new());
    let message = wire::NodeRecord {
        mesh_id: mesh().into(),
        node_id: BOX.into(),
        seq: issued,
        wg_pub: box_mesh_key().public_key().into(),
        gw_pub: gw_pub.into(),
        wg_port: u32::from(hopakd::record::Ports::default().mesh_port(hopakd::default_backend())),
        gw_port: 51_820,
        cap,
        local_endpoints: local.iter().map(ToString::to_string).collect(),
        issued_at: issued,
        not_after: issued + 90 * 86_400,
        key_issued_at: if cap >= 4 { issued } else { 0 },
        quic_spki_commit,
        gw_quic_spki_commit,
        ..wire::NodeRecord::default()
    };
    box_identity().sign(&NodeRecord::from_payload(encode_payload(&message).unwrap()).unwrap())
}

/// A state directory of a box that has joined: its keys, its anchor and, with `cached`, a cache with roster
/// 1 and the hub's record. Every key is test data from a constant seed.
fn joined_box(dir: &Path, cached: bool) -> AgentFiles {
    let batch = Batch {
        rosters: vec![roster(1).into_wire()],
        records: vec![hub_record().into_wire()],
        freshness: Vec::new(),
        crls: Vec::new(),
    };
    joined_box_with(dir, cached.then_some(batch))
}

/// A state directory of a box that has joined, with `batch` in its cache if given.
fn joined_box_with(dir: &Path, batch: Option<Batch>) -> AgentFiles {
    let state = StateDir::new(dir);
    state.ensure().unwrap();
    fs::write(state.identity_key(), [0xB3; 32]).unwrap();
    fs::write(state.mesh_key(), [0xC3; 32]).unwrap();
    fs::write(state.gateway_key(), [0xC4; 32]).unwrap();
    fs::write(state.quic_key(), [0xD3; 32]).unwrap();
    let anchor = LocalAnchor {
        mesh: mesh(),
        node: node(BOX),
        authority: authority().public_key(),
    };
    anchor.store(&state).unwrap();
    if let Some(batch) = batch {
        cache::write(&state, &cache::encode(&batch).unwrap()).unwrap();
    }
    AgentFiles::load(state).unwrap()
}

/// Hands the server's half of each new stream to the test, which plays the coordinator. With `hang`, every
/// attempt is reported to the test the same way and never connects, as a host that drops the SYN.
#[derive(Debug)]
struct Duplex {
    to_test: mpsc::Sender<(ControlTarget, DuplexStream)>,
    hang: bool,
    flood: Arc<AtomicBool>,
}

impl Connector for Duplex {
    type Stream = Flood;

    fn connect(&self, target: &ControlTarget) -> impl Future<Output = io::Result<Flood>> + Send + 'static {
        let (target, to_test, hang) = (*target, self.to_test.clone(), self.hang);
        let flood = Arc::clone(&self.flood);
        async move {
            let (client, server) = tokio::io::duplex(64 * 1024);
            to_test
                .send((target, server))
                .await
                .map_err(|_closed| io::Error::from(io::ErrorKind::ConnectionRefused))?;
            if hang {
                std::future::pending::<()>().await;
            }
            Ok(Flood::new(client, flood))
        }
    }
}

/// The agent's half of a stream: the duplex while `flood` is off. While it is on, the stream reads an
/// endless run of `Ping`s and swallows what the agent writes, as a server that keeps bytes flowing. It
/// spends Tokio's budget as a socket does, so the agent's task still yields to the test.
struct Flood {
    inner: DuplexStream,
    on: Arc<AtomicBool>,
    ping: Vec<u8>,
    at: usize,
}

impl Flood {
    fn new(inner: DuplexStream, flood: Arc<AtomicBool>) -> Self {
        let mut ping = Vec::new();
        frame::encode(&Envelope::from(Msg::Ping(wire::Ping {})), &mut ping).unwrap();
        Self {
            inner,
            on: flood,
            ping,
            at: 0,
        }
    }
}

impl AsyncRead for Flood {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.on.load(Ordering::Relaxed) {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let coop = ready!(tokio::task::coop::poll_proceed(cx));
        // A few pings at a time, whole or not: the decoder takes them as they come.
        for _ in 0..64 {
            if buf.remaining() == 0 {
                break;
            }
            let byte = self.ping[self.at];
            buf.put_slice(&[byte]);
            self.at = (self.at + 1) % self.ping.len();
        }
        coop.made_progress();
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Flood {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.on.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.on.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The coordinator's end of one stream.
struct Server {
    stream: DuplexStream,
    decoder: FrameDecoder,
    pending: VecDeque<Msg>,
    buffer: Vec<u8>,
}

impl Server {
    fn new(stream: DuplexStream) -> Self {
        Self {
            stream,
            decoder: FrameDecoder::new(),
            pending: VecDeque::new(),
            buffer: vec![0; 64 * 1024],
        }
    }

    async fn next(&mut self) -> Msg {
        loop {
            if let Some(msg) = self.pending.pop_front() {
                return msg;
            }
            let read = self.stream.read(&mut self.buffer).await.unwrap();
            assert!(read > 0, "the agent closed the stream");
            let mut input = &self.buffer[..read];
            while let Some(body) = self.decoder.next_frame(&mut input).unwrap() {
                self.pending.push_back(decode_envelope(&body).unwrap());
            }
        }
    }

    async fn send(&mut self, msg: Msg) {
        let mut bytes = Vec::new();
        frame::encode(&Envelope::from(msg), &mut bytes).unwrap();
        self.stream.write_all(&bytes).await.unwrap();
    }
}

/// A running agent of the box.
struct BoxAgent {
    calls: mpsc::Sender<LocalCall>,
    stop: watch::Sender<bool>,
    driver: JoinHandle<Agent<Duplex>>,
    streams: mpsc::Receiver<(ControlTarget, DuplexStream)>,
    /// Turns every stream of the agent into a flood ([`Flood`]).
    flood: Arc<AtomicBool>,
    _dir: tempfile::TempDir,
}

impl BoxAgent {
    fn start() -> Self {
        Self::start_with(true, None, false)
    }

    /// An agent with a cache or without, the interface addresses `addresses` if given, and a connector that
    /// connects or, with `hang`, never does.
    fn start_with(cached: bool, addresses: Option<Vec<IpAddr>>, hang: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let files = joined_box(dir.path(), cached);
        Self::start_from(dir, files, addresses, hang)
    }

    /// An agent of the state directory `dir`, as `files` read it.
    fn start_from(
        dir: tempfile::TempDir,
        files: AgentFiles,
        addresses: Option<Vec<IpAddr>>,
        hang: bool,
    ) -> Self {
        let config = AgentConfig {
            state_dir: dir.path().to_owned(),
            // No coordinator on this host: nothing listens here, and the agent never connects to it.
            coord_socket: dir.path().join("no-coordinator.sock"),
            ports: Ports::default(),
        };
        let (to_test, streams) = mpsc::channel(4);
        let flood = Arc::new(AtomicBool::new(false));
        let connector = Duplex {
            to_test,
            hang,
            flood: Arc::clone(&flood),
        };
        let mut agent = Agent::with_connector(files, &config, None, connector);
        if let Some(addresses) = addresses {
            agent = agent.with_interface_addresses(addresses);
        }
        let (calls, inbox) = mpsc::channel(8);
        let (stop, stopped) = watch::channel(false);
        let driver = tokio::spawn(agent.run(inbox, stopped, None, None));
        Self {
            calls,
            stop,
            driver,
            streams,
            flood,
            _dir: dir,
        }
    }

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

    /// The status once `check` holds, polled every millisecond of paused time.
    async fn status_when(&self, check: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..1000 {
            let status = self.status().await;
            if check(&status) {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("the status never got there: {}", self.status().await);
    }

    async fn accept(&mut self) -> (ControlTarget, Server) {
        let (target, stream) = self.streams.recv().await.unwrap();
        (target, Server::new(stream))
    }

    async fn stop(self) {
        self.stop.send_replace(true);
        self.driver.await.unwrap();
    }
}

/// The heads of a coordinator that holds the box's roster and the hub's record, and not the box's record.
fn hub_heads(box_heads: &wire::Heads) -> wire::Heads {
    wire::Heads {
        roster_serial: box_heads.roster_serial,
        roster_hash: box_heads.roster_hash.clone(),
        record_seqs: vec![wire::RecordHead { node_id: 1, seq: T0 }],
        crl_number: 0,
    }
}

/// Plays the handshake as the coordinator: reads the `Hello`, challenges, checks the `Auth`'s signature
/// and the box's own record, which publishes no local endpoints, and sends `update`, which establishes the
/// session.
async fn handshake(server: &mut Server, update: wire::Update) {
    handshake_publishing(server, update, &[]).await;
}

/// The handshake of a box whose own record publishes `local`. The record it published comes back.
async fn handshake_publishing(server: &mut Server, update: wire::Update, local: &[&str]) -> NodeRecord {
    let Msg::Hello(hello) = server.next().await else {
        panic!("the session opens with a hello");
    };
    assert_eq!(hello.node_id, u32::from(BOX));
    assert_eq!(hello.mesh_id, mesh().as_bytes().to_vec());
    assert_eq!(hello.cap, hopakd::record::CAP);
    let heads = hello.heads.unwrap();
    assert!(heads.roster_serial >= 1, "{heads:?}");
    let nonce_c = HelloNonce::try_from(hello.nonce_c.as_slice()).unwrap();
    let nonce_s = HelloNonce::from_bytes([0x5E; 32]);
    server
        .send(Msg::Challenge(wire::Challenge {
            nonce_s: nonce_s.as_bytes().to_vec(),
            server_time: T0 + 500,
            heads: Some(hub_heads(&heads)),
        }))
        .await;

    let Msg::Auth(auth) = server.next().await else {
        panic!("the challenge is answered with an auth");
    };
    // What the coordinator checks (section 4.2): both node ids, both nonces, and the binding to the tunnel,
    // the coordinator host's key first, under the box's identity key.
    let signed = HelloAuth {
        coordinator: node(1),
        client: node(BOX),
        nonce_s,
        nonce_c,
        binding: ChannelBinding::from_wg_keys(&hub_mesh_key().public_key(), &box_mesh_key().public_key()),
    };
    let key = box_identity().public_key();
    let signature = Signature::from_wire(key.alg(), &auth.sig).unwrap();
    signed.verify(mesh(), &key, &signature).unwrap();

    // The coordinator's heads lack the box's record: it comes with the auth.
    let Msg::PublishRecord(publish) = server.next().await else {
        panic!("the box publishes its own record");
    };
    let record = Signed::<NodeRecord>::from_wire(publish.record.unwrap()).unwrap();
    let record = record.verify(mesh(), box_identity().public_key()).unwrap();
    assert_eq!(record.object().node_id(), node(BOX));
    assert_eq!(record.object().wg_key(), box_mesh_key().public_key());
    let published: Vec<String> = record
        .object()
        .local_endpoints()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(published, local, "the local endpoints of the box's record");

    server.send(Msg::Update(update)).await;
    record.object().clone()
}

/// The netmap in `status` shows the hub as a peer of `hpk0`, with its key and app addresses, created at the
/// first local endpoint of its record: what a simulation reads of an agent without devices.
fn assert_hub_is_a_peer(status: &Value) {
    let ula = Ula::from_mesh_id(&mesh());
    let peers = status["netmap"]["peers"].as_array().unwrap();
    let hub = peers.iter().find(|peer| peer["node_id"] == 1).unwrap();
    assert_eq!(hub["device"], "hpk0", "{status}");
    assert_eq!(hub["key"], hub_mesh_key().public_key().to_string(), "{status}");
    assert_eq!(hub["kind"], "member", "{status}");
    assert_eq!(hub["name"], "hub", "{status}");
    assert_eq!(hub["first_endpoint"], "192.0.2.1:51821", "{status}");
    let allowed = hub["allowed_ips"].as_array().unwrap();
    assert!(allowed.contains(&Value::from("100.80.7.1/32")), "{status}");
    assert!(
        allowed.contains(&Value::from(format!("{}/128", ula.app(node(1))))),
        "{status}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_member_authenticates_takes_a_batch_sends_a_change_and_backs_off_after_a_close() {
    let mut agent = BoxAgent::start();
    let (target, mut server) = agent.accept().await;
    let ula = Ula::from_mesh_id(&mesh());
    assert_eq!(target.coordinator(), node(1));
    assert_eq!(target.source(), ula.app(node(BOX)));
    assert_eq!(
        target.destination(),
        SocketAddrV6::new(ula.app(node(1)), 8765, 0, 0)
    );

    // Before the handshake the stream is open and the session is not established.
    let status = agent.status().await;
    let coordinator = &status["coordinator"];
    assert_eq!(coordinator["transport"], "tcp", "{status}");
    assert_eq!(coordinator["node_id"], 1, "{status}");
    assert_eq!(
        coordinator["address"],
        format!("[{}]:8765", ula.app(node(1))),
        "{status}"
    );
    assert_eq!(coordinator["connected"], false, "{status}");
    assert_eq!(coordinator["reason"], Value::Null, "{status}");

    // The coordinator gives the box roster 2, which it applies and caches.
    let update = wire::Update {
        roster_path: vec![roster(2).into_wire()],
        ..wire::Update::default()
    };
    handshake(&mut server, update).await;
    let status = agent
        .status_when(|status| status["roster"]["serial"] == 2 && status["cache"]["serial"] == 2)
        .await;
    let coordinator = &status["coordinator"];
    assert_eq!(coordinator["connected"], true, "{status}");
    assert_eq!(coordinator["roster_serial"], 2, "{status}");
    assert_eq!(coordinator["server_time"], T0 + 500, "{status}");
    assert_eq!(status["cache"]["state"], "written", "{status}");
    assert_eq!(status["node"]["node_id"], BOX, "{status}");
    assert_eq!(status["roster"]["members"], 3, "{status}");
    assert_hub_is_a_peer(&status);

    // A roster from the command line goes to the coordinator as it was signed.
    let third = roster(3).into_wire();
    let reply = agent
        .request(Req::SubmitRoster(wire::SubmitRoster {
            roster: Some(third.clone()),
        }))
        .await;
    assert!(matches!(reply, Reply::Ack(_)), "{reply:?}");
    let Msg::Update(sent) = server.next().await else {
        panic!("the change goes out as an update, not as a second hello");
    };
    assert_eq!(sent.roster_path, [third]);
    let status = agent
        .status_when(|status| status["coordinator"]["roster_serial"] == 3)
        .await;
    assert_eq!(status["roster"]["serial"], 3, "{status}");

    // With nothing to say the client pings within 55 s, at the deadline it named.
    let quiet = Instant::now();
    assert!(matches!(server.next().await, Msg::Ping(_)));
    assert!(
        quiet.elapsed() <= Duration::from_secs(55),
        "{:?}",
        quiet.elapsed()
    );
    server.send(Msg::Pong(wire::Pong {})).await;

    // The coordinator goes: the next attempt waits the first pause of the back-off, 1 to 2 s.
    let closed = Instant::now();
    drop(server);
    let (_, mut server) = agent.accept().await;
    let waited = closed.elapsed();
    assert!(
        waited >= Duration::from_secs(1) && waited < Duration::from_secs(2),
        "{waited:?}"
    );
    let status = agent.status().await;
    assert_eq!(status["coordinator"]["connected"], false, "{status}");
    assert_ne!(status["coordinator"]["last_error"], Value::Null, "{status}");

    // A session that ends before it is established counts as a second failure: 2 to 4 s.
    assert!(matches!(server.next().await, Msg::Hello(_)));
    let closed = Instant::now();
    drop(server);
    let (_, mut server) = agent.accept().await;
    let waited = closed.elapsed();
    assert!(
        waited >= Duration::from_secs(2) && waited < Duration::from_secs(4),
        "{waited:?}"
    );

    // A session that is established starts the back-off again: after it, 1 to 2 s once more.
    handshake(&mut server, wire::Update::default()).await;
    agent
        .status_when(|status| status["coordinator"]["connected"] == true)
        .await;
    let closed = Instant::now();
    drop(server);
    let (_, _server) = agent.accept().await;
    let waited = closed.elapsed();
    assert!(
        waited >= Duration::from_secs(1) && waited < Duration::from_secs(2),
        "{waited:?}"
    );
    agent.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_coordinator_that_never_answers_ends_the_handshake_after_10_s() {
    let mut agent = BoxAgent::start();
    let (_, mut server) = agent.accept().await;
    let opened = Instant::now();
    assert!(matches!(server.next().await, Msg::Hello(_)));
    // The server keeps the stream and says nothing; the client gives up and connects again.
    let (_, _next) = agent.accept().await;
    let waited = opened.elapsed();
    assert!(
        waited >= Duration::from_secs(11) && waited < Duration::from_secs(12),
        "the 10 s of the handshake and the first pause: {waited:?}"
    );
    drop(server);
    agent.stop().await;
}

#[tokio::test(start_paused = true)]
async fn before_a_roster_the_agent_talks_to_no_coordinator_and_says_why() {
    let mut agent = BoxAgent::start_with(false, None, false);
    let status = agent.status().await;
    assert_eq!(status["node"]["initialised"], true, "{status}");
    let coordinator = &status["coordinator"];
    assert_eq!(coordinator["transport"], Value::Null, "{status}");
    assert_eq!(coordinator["connected"], false, "{status}");
    assert_eq!(
        coordinator["reason"], "no roster yet: the coordinator host is not known",
        "{status}"
    );
    // Five minutes of paused time pass and nothing connects anywhere.
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(agent.streams.try_recv().is_err(), "no stream was opened");
    agent.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_roster_that_moves_the_coordinator_role_moves_the_stream() {
    let mut agent = BoxAgent::start();
    let (_, mut server) = agent.accept().await;
    handshake(&mut server, wire::Update::default()).await;
    agent
        .status_when(|status| status["coordinator"]["connected"] == true)
        .await;

    // Roster 2 makes the box the coordinator host: the TCP session ends, and the agent turns to the
    // coordinator's agent socket on its own host, where nothing listens in this test.
    let reply = agent
        .request(Req::SubmitRoster(wire::SubmitRoster {
            roster: Some(roster_with(2, Roles::NONE, Roles::ALL).into_wire()),
        }))
        .await;
    assert!(matches!(reply, Reply::Ack(_)), "{reply:?}");
    let mut rest = Vec::new();
    let read = server.stream.read_to_end(&mut rest).await.unwrap();
    assert_eq!(read, 0, "the agent closed the TCP stream without another frame");
    let status = agent
        .status_when(|status| status["coordinator"]["transport"] == "unix")
        .await;
    let coordinator = &status["coordinator"];
    assert_eq!(coordinator["node_id"], Value::Null, "{status}");
    assert_eq!(coordinator["connected"], false, "{status}");
    assert!(
        coordinator["address"]
            .as_str()
            .unwrap()
            .ends_with("no-coordinator.sock"),
        "{status}"
    );
    // Without devices the agent configures no address, so it hands over no listener.
    assert_eq!(coordinator["listener"], "pending", "{status}");

    // Roster 3 gives the role back to the hub: a new TCP stream opens at once.
    let reply = agent
        .request(Req::SubmitRoster(wire::SubmitRoster {
            roster: Some(roster_with(3, Roles::ALL, Roles::NONE).into_wire()),
        }))
        .await;
    assert!(matches!(reply, Reply::Ack(_)), "{reply:?}");
    let asked = Instant::now();
    let (target, _server) = agent.accept().await;
    assert_eq!(target.coordinator(), node(1));
    assert!(asked.elapsed() < Duration::from_secs(1), "{:?}", asked.elapsed());
    agent.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_never_opens_is_given_up_after_10_s() {
    let mut agent = BoxAgent::start_with(true, None, true);
    let (_, _first) = agent.accept().await;
    let tried = Instant::now();
    let (_, _second) = agent.accept().await;
    let waited = tried.elapsed();
    assert!(
        waited >= Duration::from_secs(11) && waited < Duration::from_secs(12),
        "the 10 s of the connect and the first pause: {waited:?}"
    );
    let status = agent.status().await;
    assert_eq!(status["coordinator"]["connected"], false, "{status}");
    let error = status["coordinator"]["last_error"].as_str().unwrap();
    assert!(error.starts_with("connecting"), "{status}");
    agent.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_roster_that_makes_the_member_a_relay_has_it_publish_its_addresses_at_once() {
    let addresses = ["192.0.2.3", "fe80::3", "100.80.7.3", "2001:db8::3"];
    let addresses = addresses.iter().map(|text| text.parse().unwrap()).collect();
    let mut agent = BoxAgent::start_with(true, Some(addresses), false);
    let (_, mut server) = agent.accept().await;
    // A member without roles publishes nothing (the handshake checks it), whatever its interfaces hold.
    handshake(&mut server, wire::Update::default()).await;
    agent
        .status_when(|status| status["coordinator"]["connected"] == true)
        .await;

    // Roster 2 makes the box a relay: its record, signed again with its addresses, goes to the coordinator
    // on the same session at once, beside the roster.
    let second = roster_with(2, Roles::ALL, Roles::RELAY).into_wire();
    let reply = agent
        .request(Req::SubmitRoster(wire::SubmitRoster {
            roster: Some(second.clone()),
        }))
        .await;
    assert!(matches!(reply, Reply::Ack(_)), "{reply:?}");
    let asked = Instant::now();
    let mut rosters = Vec::new();
    let publish = loop {
        match server.next().await {
            Msg::PublishRecord(publish) => break publish,
            Msg::Update(update) => rosters.extend(update.roster_path),
            other => panic!("{other:?}"),
        }
    };
    assert!(asked.elapsed() < Duration::from_secs(1), "{:?}", asked.elapsed());
    assert_eq!(rosters, [second]);
    let record = Signed::<NodeRecord>::from_wire(publish.record.unwrap()).unwrap();
    let record = record.verify(mesh(), box_identity().public_key()).unwrap();
    let published: Vec<String> = record
        .object()
        .local_endpoints()
        .iter()
        .map(ToString::to_string)
        .collect();
    // The link-local and the mesh address are no candidates.
    let port = hopakd::record::Ports::default().mesh_port(hopakd::default_backend());
    assert_eq!(
        published,
        [format!("192.0.2.3:{port}"), format!("[2001:db8::3]:{port}")]
    );
    agent.stop().await;
}

/// A relay box whose cached record publishes `192.0.2.3:<active mesh port>`, and whose interfaces, if given,
/// hold `addresses`.
fn relay_box(addresses: Option<Vec<IpAddr>>) -> BoxAgent {
    let port = hopakd::record::Ports::default().mesh_port(hopakd::default_backend());
    let ep = format!("192.0.2.3:{port}");
    relay_box_with(box_record(&[ep.as_str()]), addresses)
}

/// A relay box with `own` as its cached record.
fn relay_box_with(own: Signed<NodeRecord>, addresses: Option<Vec<IpAddr>>) -> BoxAgent {
    let dir = tempfile::tempdir().unwrap();
    let batch = Batch {
        rosters: vec![roster_with(1, Roles::ALL, Roles::RELAY).into_wire()],
        records: vec![hub_record().into_wire(), own.into_wire()],
        freshness: Vec::new(),
        crls: Vec::new(),
    };
    let files = joined_box_with(dir.path(), Some(batch));
    BoxAgent::start_from(dir, files, addresses, false)
}

/// The next `PublishRecord` from the box, answering its pings on the way, and the endpoints it publishes.
async fn next_record(server: &mut Server) -> Vec<String> {
    loop {
        match server.next().await {
            Msg::Ping(_) => server.send(Msg::Pong(wire::Pong {})).await,
            Msg::PublishRecord(publish) => {
                let record = Signed::<NodeRecord>::from_wire(publish.record.unwrap()).unwrap();
                let record = record.verify(mesh(), box_identity().public_key()).unwrap();
                return record
                    .object()
                    .local_endpoints()
                    .iter()
                    .map(ToString::to_string)
                    .collect();
            }
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_start_signs_no_change_of_the_local_endpoints_until_the_scans_have_shown_it_for_a_minute() {
    // The relay's interfaces now hold another address than its record publishes, as after a boot in which
    // the network is not up yet, or a new lease.
    let started = Instant::now();
    let addresses = vec!["198.51.100.3".parse().unwrap()];
    let mut agent = relay_box(Some(addresses));
    let (_, mut server) = agent.accept().await;
    // The record the box publishes at start is the one it held: a start is no change of roles.
    let port = hopakd::record::Ports::default().mesh_port(hopakd::default_backend());
    let initial_ep = format!("192.0.2.3:{port}");
    handshake_publishing(&mut server, wire::Update::default(), &[initial_ep.as_str()]).await;
    let status = agent
        .status_when(|status| status["coordinator"]["connected"] == true)
        .await;
    let seq = status["record"]["seq"].clone();

    // Once the scans have shown the new set for a minute, the box signs it.
    assert_eq!(next_record(&mut server).await, [format!("198.51.100.3:{port}")]);
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(60) && waited < Duration::from_secs(61),
        "{waited:?}"
    );
    let status = agent.status().await;
    assert_ne!(status["record"]["seq"], seq, "{status}");
    agent.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_record_signed_again_at_start_for_its_age_keeps_the_endpoints_the_scans_have_not_confirmed() {
    // The relay was off for 8 days, so its record is due at start; its first scan finds another set.
    let old = 8 * 86_400;
    let port = hopakd::record::Ports::default().mesh_port(hopakd::default_backend());
    let initial_ep = format!("192.0.2.3:{port}");
    let own = box_record_aged(&[initial_ep.as_str()], old).into_wire();
    let cached_seq = Signed::<NodeRecord>::from_wire(own.clone())
        .unwrap()
        .verify(mesh(), box_identity().public_key())
        .unwrap()
        .object()
        .seq()
        .get();
    let addresses = vec!["198.51.100.3".parse().unwrap()];
    let own = Signed::from_wire(own).unwrap();
    let mut agent = relay_box_with(own, Some(addresses));
    let (_, mut server) = agent.accept().await;
    // The record published at start is a new one, with the endpoints the old one published.
    handshake_publishing(&mut server, wire::Update::default(), &[initial_ep.as_str()]).await;
    let status = agent
        .status_when(|status| status["coordinator"]["connected"] == true)
        .await;
    assert_ne!(
        status["record"]["seq"], cached_seq,
        "signed again at start: {status}"
    );
    // The scanned set follows once the scans have shown it for a minute and this record is a minute old
    // by the wall clock, which paused time does not move: the test of a record an hour old shows it.
    agent.stop().await;
    drop(server);
}

/// An agent upgraded to the capability of the internet exit signs its record again at start, with that
/// capability and the endpoints its old record publishes, which the scans have not confirmed otherwise yet
/// (DESIGN.md section 13.2, decision-log row 138).
#[tokio::test(start_paused = true)]
async fn an_upgraded_agent_signs_its_record_again_at_start_with_its_capability_and_the_same_endpoints() {
    // The record a version of capability 1 signed an hour ago; the first scan finds another set.
    let port = hopakd::record::Ports::default().mesh_port(hopakd::default_backend());
    let initial_ep = format!("192.0.2.3:{port}");
    let own = box_record_of(&[initial_ep.as_str()], 3_600, 1).into_wire();
    let cached = Signed::<NodeRecord>::from_wire(own.clone())
        .unwrap()
        .verify(mesh(), box_identity().public_key())
        .unwrap()
        .object()
        .clone();
    assert_eq!(cached.cap(), 1);
    let addresses = vec!["198.51.100.3".parse().unwrap()];
    let mut agent = relay_box_with(Signed::from_wire(own).unwrap(), Some(addresses));
    let (_, mut server) = agent.accept().await;
    let published = handshake_publishing(&mut server, wire::Update::default(), &[initial_ep.as_str()]).await;
    assert_eq!(published.cap(), hopakd::record::CAP);
    assert!(published.seq() > cached.seq(), "{published:?}");
    let status = agent
        .status_when(|status| status["coordinator"]["connected"] == true)
        .await;
    assert_eq!(status["record"]["seq"], published.seq().get(), "{status}");
    agent.stop().await;
    drop(server);
}

#[tokio::test(start_paused = true)]
async fn a_node_that_cannot_read_its_interfaces_keeps_the_endpoints_its_record_publishes() {
    // Without devices and without given addresses no scan succeeds: the set is unknown, not empty.
    let mut agent = relay_box(None);
    let (_, mut server) = agent.accept().await;
    let port = hopakd::record::Ports::default().mesh_port(hopakd::default_backend());
    let initial_ep = format!("192.0.2.3:{port}");
    handshake_publishing(&mut server, wire::Update::default(), &[initial_ep.as_str()]).await;
    let status = agent
        .status_when(|status| status["coordinator"]["connected"] == true)
        .await;
    let seq = status["record"]["seq"].clone();
    // Three minutes of pings and rebuilds pass; the record is not signed again.
    for _ in 0..3 {
        assert!(matches!(server.next().await, Msg::Ping(_)));
        server.send(Msg::Pong(wire::Pong {})).await;
    }
    let status = agent.status().await;
    assert_eq!(status["record"]["seq"], seq, "{status}");
    agent.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_server_that_never_stops_sending_holds_off_no_rebuild() {
    let addresses = vec!["198.51.100.3".parse().unwrap()];
    let mut agent = relay_box(Some(addresses));
    let (_, mut server) = agent.accept().await;
    let port = hopakd::record::Ports::default().mesh_port(hopakd::default_backend());
    let initial_ep = format!("192.0.2.3:{port}");
    handshake_publishing(&mut server, wire::Update::default(), &[initial_ep.as_str()]).await;
    let status = agent
        .status_when(|status| status["coordinator"]["connected"] == true)
        .await;
    let seq = status["record"]["seq"].clone();

    // The server floods the stream with pings, so a read is ready at every turn of the driver, and the
    // rebuild of the netmap and the record falls due meanwhile. Time stands still while the agent is busy,
    // so the test moves it.
    agent.flood.store(true, Ordering::Relaxed);
    tokio::time::advance(Duration::from_secs(61)).await;
    let mut status = agent.status().await;
    for _ in 0..200 {
        if status["record"]["seq"] != seq {
            break;
        }
        tokio::task::yield_now().await;
        status = agent.status().await;
    }
    assert_ne!(
        status["record"]["seq"], seq,
        "the rebuild ran and signed the set the scans have shown for a minute: {status}"
    );
    assert_eq!(status["coordinator"]["connected"], true, "{status}");
    agent.stop().await;
    drop(server);
}

/// The forwarding part of the status, which `hopak doctor` reads (DESIGN.md sections 6.7 and 9.2): a member
/// without the gateway role wants no flag, and one that a roster makes a gateway wants the four flags of its
/// two interfaces. An agent without devices keeps none and knows of no fault, refusal or reset.
#[tokio::test(start_paused = true)]
async fn the_status_names_the_forwarding_flags_a_gateway_wants_and_a_member_wants_none() {
    let mut agent = BoxAgent::start_with(true, None, true);
    let (_, _hanging) = agent.accept().await;
    let status = agent
        .status_when(|status| status["netmap"]["built"] == true)
        .await;
    let forwarding = &status["forwarding"];
    assert_eq!(forwarding["wanted"], serde_json::json!([]), "{status}");
    assert_eq!(forwarding["kept"], Value::Null, "{status}");
    assert_eq!(forwarding["refused"], Value::Null, "{status}");
    assert_eq!(forwarding["faults"], serde_json::json!([]), "{status}");
    assert_eq!(forwarding["resets"], 0, "{status}");
    assert_eq!(forwarding["last_reset_at"], Value::Null, "{status}");

    let second = roster_with(2, Roles::ALL, Roles::GATEWAY).into_wire();
    let reply = agent
        .request(Req::SubmitRoster(wire::SubmitRoster { roster: Some(second) }))
        .await;
    assert!(matches!(reply, Reply::Ack(_)), "{reply:?}");
    let status = agent.status_when(|status| status["roster"]["serial"] == 2).await;
    assert_eq!(
        status["forwarding"]["wanted"],
        serde_json::json!([
            "net.ipv4.conf.hpk0.forwarding",
            "net.ipv4.conf.hpk-gw0.forwarding",
            "net.ipv6.conf.hpk0.force_forwarding",
            "net.ipv6.conf.hpk-gw0.force_forwarding",
        ]),
        "{status}"
    );
    agent.stop().await;
}
