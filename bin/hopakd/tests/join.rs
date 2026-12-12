//! The newcomer's half of the join (DESIGN.md sections 3.3, 3.4, 4.2 and 13.6; decision-log rows 103 and
//! 106): `LocalJoin` and its refusals, what is written and what is not, the enrolment stream and its `Enrol`,
//! the switch to the mesh key after 8 s of silence, the alternation while member attempts fail, a lost
//! `Ack`, restarts before and after the `Ack` and the token given again, a member roster on the enrolment
//! stream, a refused `Enrol`, a lapse, the join's deadline and its last call (restarted past it, crossed on
//! the agent's clock, a clock that jumps or is set back), the end of the token's part once the join is over,
//! a long notice, a join file that cannot be written, and the status the command line waits on. An agent
//! without devices against a coordinator played by hand over `tokio::io::duplex`, on paused time with a
//! wall clock that follows it, or that the test steps.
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
use std::net::SocketAddrV6;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::Duration;

use common::{T0, authority, identity, mesh, node};
use hopak_proto::frame::{self, FrameDecoder, MAX_FRAME_LEN, decode_envelope};
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, Envelope, envelope::Msg, local_reply::Reply, local_request::Req};
use hopak_proto::{NodeRecord, Redemption, Roles, Roster, SigPublicKey, Ula, WallTime, WgPublicKey};
use hopak_trust::{
    Anchor, ChannelBinding, CredentialSecretKey, EnrolFingerprint, HelloAuth, HelloNonce, InviteSeed,
    Signature, Signed, TrustState, WgSecretKey, roster_hash,
};
use hopakd::record::Ports;
use hopakd::{
    Agent, AgentConfig, AgentFiles, Connector, ControlTarget, JoinAnchor, JoinProgress, LocalAnchor,
    LocalCall, Random, StateDir, WallClock,
};
use proptest::prelude::*;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// The newcomer's node id: the invite's.
const NEW: u16 = 5;
/// The seed of the invite. Test data: no device ever held a key derived from it.
const SEED: [u8; 32] = [0x5E; 32];
/// When the invite lapses: 15 minutes after the mesh's day.
const NOT_AFTER: u64 = T0 + 900;

fn hub_key() -> WgPublicKey {
    WgSecretKey::from_bytes(&[0xC1; 32]).public_key()
}

fn credential() -> CredentialSecretKey {
    InviteSeed::from_bytes(&SEED)
        .credential_key(mesh(), node(NEW))
        .unwrap()
}

fn invite_wg() -> WgSecretKey {
    InviteSeed::from_bytes(&SEED).wg_key(mesh(), node(NEW)).unwrap()
}

fn params() -> wire::Params {
    wire::Params {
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
    }
}

/// Roster `serial`: the hub with every role, and node 5 as the invite (`newcomer` of `None`) or as a member
/// with that identity key.
fn roster(serial: u64, newcomer: Option<&SigPublicKey>) -> Signed<Roster> {
    roster_with_hub(serial, newcomer, &identity().public_key())
}

/// Roster `serial` as [`roster`] makes it, with `hub` as the hub's identity key.
fn roster_with_hub(serial: u64, newcomer: Option<&SigPublicKey>, hub: &SigPublicKey) -> Signed<Roster> {
    roster_of(serial, newcomer, hub, params())
}

/// Roster `serial` as [`roster_with_hub`] makes it, with the parameters `params`.
fn roster_of(
    serial: u64,
    newcomer: Option<&SigPublicKey>,
    hub: &SigPublicKey,
    params: wire::Params,
) -> Signed<Roster> {
    let hub = wire::Member {
        node_id: 1,
        name: "hub".into(),
        identity_pub: hub.to_wire(),
        roles: Roles::ALL.bits(),
        ..wire::Member::default()
    };
    let mut members = vec![hub];
    let mut invites = Vec::new();
    match newcomer {
        Some(key) => members.push(wire::Member {
            node_id: NEW.into(),
            name: "box5".into(),
            identity_pub: key.to_wire(),
            tags: vec!["server".into()],
            ..wire::Member::default()
        }),
        None => invites.push(wire::Invite {
            node_id: NEW.into(),
            name: "box5".into(),
            cred_pub: credential().public_key().to_wire(),
            invite_wg_pub: invite_wg().public_key().as_bytes().to_vec(),
            tags: vec!["server".into()],
            roles: 0,
            not_after: NOT_AFTER,
            dial_endpoint: String::new(),
            quic_spki_commit: Vec::new(),
        }),
    }
    let message = wire::Roster {
        format: 1,
        mesh_id: mesh().into(),
        serial,
        issued_at: T0 + serial,
        authorities: vec![authority().public_key().to_wire()],
        params: Some(params),
        members,
        invites,
        policy_toml: hopak_policy::Policy::INIT.into(),
        writer: "agent test".into(),
        ..wire::Roster::default()
    };
    authority().sign(&Roster::from_payload(encode_payload(&message).unwrap()).unwrap())
}

/// The roster the token pins: serial 2, with the invite.
fn pinned() -> Signed<Roster> {
    roster(2, None)
}

/// The hub's record, which publishes one local endpoint.
fn hub_record() -> Signed<NodeRecord> {
    let message = wire::NodeRecord {
        mesh_id: mesh().into(),
        node_id: 1,
        seq: T0,
        wg_pub: hub_key().into(),
        gw_pub: WgSecretKey::from_bytes(&[0xC2; 32]).public_key().into(),
        wg_port: 51_821,
        gw_port: 51_820,
        cap: 1,
        local_endpoints: vec!["192.0.2.1:51821".into()],
        issued_at: T0,
        not_after: T0 + 90 * 86_400,
        ..wire::NodeRecord::default()
    };
    identity().sign(&NodeRecord::from_payload(encode_payload(&message).unwrap()).unwrap())
}

/// The token message of the invite: the hub is introducer and coordinator, at a name and a LAN address.
fn token_message(seed: [u8; 32]) -> wire::Token {
    let pinned = Signed::<Roster>::from_wire(pinned().into_wire())
        .unwrap()
        .verify(mesh(), authority().public_key())
        .unwrap();
    wire::Token {
        mesh_id: mesh().into(),
        authority_pub: authority().public_key().to_wire(),
        roster_serial: 2,
        roster_hash: roster_hash(pinned.object()).as_bytes().to_vec(),
        introducer: Some(wire::token::Introducer {
            node_id: 1,
            wg_pub: hub_key().into(),
            endpoints: vec![
                wire::token::Endpoint {
                    class: 2,
                    endpoint: "hub.example.net:51821".into(),
                },
                wire::token::Endpoint {
                    class: 1,
                    endpoint: "192.0.2.1:51821".into(),
                },
            ],
            quic_spki_commit: Vec::new(),
        }),
        coordinator: Some(wire::token::Coordinator {
            node_id: 1,
            wg_pub: hub_key().into(),
        }),
        node_id: NEW.into(),
        invite_seed: seed.to_vec(),
        not_after: NOT_AFTER,
        dial_out: false,
        authority_pub_sha384: Vec::new(),
    }
}

/// The text of a token message.
fn token_text(message: &wire::Token) -> String {
    hopak_proto::token::encode(message)
        .unwrap()
        .expose_str()
        .to_owned()
}

/// The token of the invite.
fn token() -> String {
    token_text(&token_message(SEED))
}

/// Hands the server's half of each new stream to the test, which plays the coordinator, and counts the
/// attempts the agent starts: a call of `connect`, whether or not the agent waits for its stream.
#[derive(Debug)]
struct Duplex {
    to_test: mpsc::Sender<(ControlTarget, DuplexStream)>,
    connects: Arc<AtomicUsize>,
}

impl Connector for Duplex {
    type Stream = DuplexStream;

    fn connect(
        &self,
        target: &ControlTarget,
    ) -> impl Future<Output = io::Result<DuplexStream>> + Send + 'static {
        self.connects.fetch_add(1, Ordering::Relaxed);
        let (target, to_test) = (*target, self.to_test.clone());
        async move {
            let (client, server) = tokio::io::duplex(64 * 1024);
            to_test
                .send((target, server))
                .await
                .map_err(|_closed| io::Error::from(io::ErrorKind::ConnectionRefused))?;
            Ok(client)
        }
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

    /// The next message, or `None` once the agent closed the stream.
    async fn next_or_end(&mut self) -> Option<Msg> {
        loop {
            if let Some(msg) = self.pending.pop_front() {
                return Some(msg);
            }
            let read = self.stream.read(&mut self.buffer).await.unwrap();
            if read == 0 {
                return None;
            }
            let mut input = &self.buffer[..read];
            while let Some(body) = self.decoder.next_frame(&mut input).unwrap() {
                self.pending.push_back(decode_envelope(&body).unwrap());
            }
        }
    }

    /// The next message that is no `Ping`.
    async fn next(&mut self) -> Msg {
        loop {
            match self.next_or_end().await {
                Some(Msg::Ping(_)) => {}
                Some(msg) => return msg,
                None => panic!("the agent closed the stream"),
            }
        }
    }

    async fn send(&mut self, msg: Msg) {
        let mut bytes = Vec::new();
        frame::encode(&Envelope::from(msg), &mut bytes).unwrap();
        self.stream.write_all(&bytes).await.unwrap();
    }
}

/// A running agent of the newcomer, with a wall clock that reads `T0` when the test starts and follows
/// paused time.
struct Newcomer {
    calls: mpsc::Sender<LocalCall>,
    stop: watch::Sender<bool>,
    driver: JoinHandle<Agent<Duplex>>,
    streams: mpsc::Receiver<(ControlTarget, DuplexStream)>,
    /// The attempts the agent started.
    connects: Arc<AtomicUsize>,
}

/// A wall clock that reads `start` now and follows Tokio's time from here.
fn clock(start: u64) -> WallClock {
    stepped_clock(start).0
}

/// A wall clock as [`clock`] makes it, which the test steps on or back, as a suspend or the time service
/// would, by adding to the seconds the second half holds.
fn stepped_clock(start: u64) -> (WallClock, Arc<AtomicI64>) {
    let origin = Instant::now();
    let step = Arc::new(AtomicI64::new(0));
    let stepped = Arc::clone(&step);
    let clock = WallClock::from_fn(move || {
        let now = start + origin.elapsed().as_secs();
        WallTime::from(now.checked_add_signed(stepped.load(Ordering::Relaxed)).unwrap())
    });
    (clock, step)
}

impl Newcomer {
    /// An agent of the state directory `dir`, as it is on disk.
    fn start(dir: &Path) -> Self {
        Self::start_at(dir, T0)
    }

    fn start_at(dir: &Path, wall: u64) -> Self {
        Self::start_with(dir, clock(wall), Random::system())
    }

    /// An agent of `dir` on the wall clock `wall`, which draws its nonces and jitter from `random`.
    fn start_with(dir: &Path, wall: WallClock, random: Random) -> Self {
        let files = AgentFiles::load(StateDir::new(dir)).unwrap();
        let config = AgentConfig {
            state_dir: dir.to_owned(),
            // No coordinator on this host: nothing listens here.
            coord_socket: dir.join("no-coordinator.sock"),
            ports: Ports::default(),
        };
        let (to_test, streams) = mpsc::channel(4);
        let connects = Arc::new(AtomicUsize::new(0));
        let connector = Duplex {
            to_test,
            connects: Arc::clone(&connects),
        };
        let agent = Agent::with_connector(files, &config, None, connector)
            .with_wall_clock(wall)
            .with_random(random);
        let (calls, inbox) = mpsc::channel(8);
        let (stop, stopped) = watch::channel(false);
        let driver = tokio::spawn(agent.run(inbox, stopped, None, None));
        Self {
            calls,
            stop,
            driver,
            streams,
            connects,
        }
    }

    async fn request(&self, req: Req) -> Reply {
        let (reply, answer) = oneshot::channel();
        let request = wire::LocalRequest::from(req);
        self.calls.send(LocalCall { request, reply }).await.unwrap();
        answer.await.unwrap().reply.unwrap()
    }

    /// `LocalJoin` with `token`.
    async fn join(&self, token: &str) -> Reply {
        self.request(Req::Join(wire::LocalJoin { token: token.into() }))
            .await
    }

    /// `LocalJoin` with the invite's token, which must start the join: the new identity key.
    async fn join_started(&self) -> SigPublicKey {
        match self.join(&token()).await {
            Reply::JoinStarted(started) => SigPublicKey::try_from(started.identity_pub.as_slice()).unwrap(),
            other => panic!("the join starts: {other:?}"),
        }
    }

    async fn status(&self) -> Value {
        serde_json::from_str(&self.status_json().await).unwrap()
    }

    /// The status document as the agent wrote it.
    async fn status_json(&self) -> String {
        let Reply::Status(status) = self.request(Req::Status(wire::LocalStatus {})).await else {
            panic!("a status");
        };
        status.json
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

    async fn stop(self) -> Agent<Duplex> {
        self.stop.send_replace(true);
        self.driver.await.unwrap()
    }
}

/// The node's mesh key, as `status` shows it.
fn shown_mesh_key(status: &Value) -> String {
    status["node"]["mesh_key"].as_str().unwrap().to_owned()
}

/// What the coordinator received in an `Enrol`.
struct Enrolled {
    redemption: Redemption,
    record: NodeRecord,
}

/// Plays the enrolment stream's opening as the coordinator: checks the `Hello` and the `Auth`, which the
/// credential key signs over the binding of the hub's key and the invite's key, sends the pinned roster,
/// and reads and checks the `Enrol` at the coordinator's clock `now`: what the coordinator checks before it
/// stores one (section 3.4).
async fn play_enrolment(
    server: &mut Server,
    target: &ControlTarget,
    identity: &SigPublicKey,
    now: u64,
) -> Enrolled {
    let ula = Ula::from_mesh_id(&mesh());
    assert_eq!(target.coordinator(), node(1));
    assert_eq!(target.source(), ula.app(node(NEW)));
    assert_eq!(
        target.destination(),
        SocketAddrV6::new(ula.app(node(1)), 8765, 0, 0)
    );
    assert_eq!(
        target.device_key(),
        invite_wg().public_key(),
        "the invite's key on hpk0"
    );
    let Msg::Hello(hello) = server.next().await else {
        panic!("the session opens with a hello");
    };
    assert_eq!(hello.node_id, u32::from(NEW));
    assert_eq!(hello.mesh_id, mesh().as_bytes().to_vec());
    let heads = hello.heads.unwrap();
    assert!(
        heads.record_seqs.is_empty(),
        "an enrolment stream names the roster alone"
    );
    let nonce_c = HelloNonce::try_from(hello.nonce_c.as_slice()).unwrap();
    let nonce_s = HelloNonce::from_bytes([0x5A; 32]);
    let pinned_heads = wire::Heads {
        roster_serial: 2,
        roster_hash: token_message(SEED).roster_hash.clone(),
        record_seqs: Vec::new(),
        crl_number: 0,
    };
    server
        .send(Msg::Challenge(wire::Challenge {
            nonce_s: nonce_s.as_bytes().to_vec(),
            server_time: T0,
            heads: Some(pinned_heads),
        }))
        .await;
    let Msg::Auth(auth) = server.next().await else {
        panic!("an auth");
    };
    let signed = HelloAuth {
        coordinator: node(1),
        client: node(NEW),
        nonce_s,
        nonce_c,
        binding: ChannelBinding::from_wg_keys(&hub_key(), &invite_wg().public_key()),
    };
    let key = credential().public_key();
    let signature = Signature::from_wire(key.alg(), &auth.sig).unwrap();
    signed.verify(mesh(), &key, &signature).unwrap();

    // The newcomer holds no roster: it starts from the one its token pins.
    server
        .send(Msg::Update(wire::Update {
            roster_path: vec![pinned().into_wire()],
            ..wire::Update::default()
        }))
        .await;
    let Msg::Enrol(enrol) = server.next().await else {
        panic!("the enrolment goes out once the pinned roster is held");
    };
    // What the coordinator checks, through the same rules (section 3.4).
    let mut state = TrustState::new(
        mesh(),
        Anchor::AuthorityKey {
            key: authority().public_key(),
        },
    );
    state.apply_roster(pinned()).unwrap();
    state.apply_record(hub_record()).unwrap();
    let redemption = Signed::from_wire(enrol.redemption.unwrap()).unwrap();
    let record = Signed::from_wire(enrol.record.unwrap()).unwrap();
    let verified = state
        .verify_enrolment(redemption, record, WallTime::from(now))
        .unwrap();
    assert_eq!(verified.redemption().signer(), credential().public_key());
    assert_eq!(verified.redemption().object().identity_key(), *identity);
    assert_eq!(verified.record().signer(), *identity);
    Enrolled {
        redemption: verified.redemption().object().clone(),
        record: verified.record().object().clone(),
    }
}

/// Plays a member stream's opening: checks the `Auth` under the identity key over the binding of the hub's
/// key and the mesh key, and sends `update`, which establishes the session.
async fn play_member(
    server: &mut Server,
    target: &ControlTarget,
    identity: &SigPublicKey,
    update: wire::Update,
) {
    let Msg::Hello(hello) = server.next().await else {
        panic!("a hello");
    };
    assert_eq!(hello.node_id, u32::from(NEW));
    let nonce_c = HelloNonce::try_from(hello.nonce_c.as_slice()).unwrap();
    let nonce_s = HelloNonce::from_bytes([0x6B; 32]);
    server
        .send(Msg::Challenge(wire::Challenge {
            nonce_s: nonce_s.as_bytes().to_vec(),
            server_time: T0,
            heads: Some(wire::Heads::default()),
        }))
        .await;
    let Msg::Auth(auth) = server.next().await else {
        panic!("an auth");
    };
    let signed = HelloAuth {
        coordinator: node(1),
        client: node(NEW),
        nonce_s,
        nonce_c,
        binding: ChannelBinding::from_wg_keys(&hub_key(), &target.device_key()),
    };
    let signature = Signature::from_wire(identity.alg(), &auth.sig).unwrap();
    signed.verify(mesh(), identity, &signature).unwrap();
    server.send(Msg::Update(update)).await;
}

/// The member roster and the hub's record, as the coordinator sends them to the new member.
fn confirmation(identity: &SigPublicKey) -> wire::Update {
    wire::Update {
        roster_path: vec![pinned().into_wire(), roster(3, Some(identity)).into_wire()],
        records: vec![hub_record().into_wire()],
        ..wire::Update::default()
    }
}

/// What the status shows as soon as the join started: the node, the enrolment object as the command line
/// reads it, and the bootstrap tunnel with the invite's key and one peer for the hub's app address at its
/// first address.
fn check_started(status: &Value, identity: &SigPublicKey) {
    assert_eq!(status["node"]["initialised"], true, "{status}");
    assert_eq!(status["node"]["node_id"], NEW, "{status}");
    assert_eq!(
        status["node"]["mesh_id"],
        hopakd::text::hex(mesh().as_bytes()),
        "{status}"
    );
    assert_eq!(status["node"]["identity"], identity.to_string(), "{status}");
    let enrolment = &status["enrolment"];
    let fingerprint = EnrolFingerprint::of(mesh(), node(NEW), identity).to_string();
    assert_eq!(
        fingerprint.len(),
        26 + 6,
        "26 characters in groups of four: {fingerprint}"
    );
    let expected = serde_json::json!({
        "state": "enrolling",
        "node_id": NEW,
        "coordinator": 1,
        "not_after": NOT_AFTER,
        "fingerprint": fingerprint,
        "key_in_use": "invite",
        "seed_held": true,
        "last_error": null,
        "since": T0,
    });
    assert_eq!(*enrolment, expected, "{status}");
    // The bootstrap tunnel: the invite's key, one peer for the hub's app address at its first address.
    let bootstrap = &status["bootstrap"];
    let ula = Ula::from_mesh_id(&mesh());
    assert_eq!(bootstrap["key_in_use"], "invite", "{status}");
    assert_eq!(bootstrap["address"], ula.app(node(NEW)).to_string(), "{status}");
    assert_eq!(bootstrap["peer"]["key"], hub_key().to_string(), "{status}");
    assert_eq!(
        bootstrap["peer"]["allowed_ips"],
        serde_json::json!([format!("{}/128", ula.app(node(1)))]),
        "{status}"
    );
    assert_eq!(bootstrap["peer"]["endpoint"], "192.0.2.1:51821", "{status}");
    assert_eq!(bootstrap["peer"]["keepalive_s"], 25, "{status}");
    assert_eq!(status["coordinator"]["transport"], "tcp", "{status}");
    assert_eq!(status["coordinator"]["node_id"], 1, "{status}");
}

/// The redemption and the first record of an `Enrol` sent at `T0`, by an agent whose status is `status`
/// (row 105): the mesh key, the gateway key and port, no local endpoints, issued at the agent's wall clock.
fn check_enrolled(enrolled: &Enrolled, status: &Value) {
    assert_eq!(enrolled.redemption.node_id(), node(NEW));
    assert_eq!(enrolled.redemption.mesh_id(), mesh());
    assert_eq!(enrolled.redemption.time(), WallTime::from(T0));
    assert_eq!(enrolled.record.node_id(), node(NEW));
    assert_eq!(enrolled.record.wg_key().to_string(), shown_mesh_key(status));
    assert_eq!(
        enrolled.record.wg_port(),
        hopakd::record::Ports::default().mesh_port(hopakd::default_backend())
    );
    let gateway = enrolled
        .record
        .gateway()
        .expect("every record of version one has the gateway");
    assert_eq!(gateway.port(), 51_820);
    assert_eq!(
        gateway.key().to_string(),
        status["node"]["gateway_key"].as_str().unwrap()
    );
    assert_eq!(enrolled.record.local_endpoints(), []);
}

#[tokio::test(start_paused = true)]
async fn a_newcomer_enrols_waits_and_switches_to_its_mesh_key_8_s_after_the_stream_falls_silent() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let before = agent.status().await;
    assert_eq!(before["enrolment"], Value::Null, "{before}");
    assert_eq!(before["node"]["initialised"], false, "{before}");

    let identity = agent.join_started().await;
    // The status names the node and the join at once.
    let status = agent.status().await;
    check_started(&status, &identity);
    let (target, mut server) = agent.accept().await;
    let enrolled = play_enrolment(&mut server, &target, &identity, T0 + 1).await;
    check_enrolled(&enrolled, &status);
    // The pinned roster is applied and cached.
    let status = agent.status_when(|status| status["cache"]["serial"] == 2).await;
    assert_eq!(status["enrolment"]["state"], "enrolling", "{status}");
    assert_eq!(
        status["netmap"]["built"], false,
        "an invite has no netmap: {status}"
    );

    let state = StateDir::new(dir.path());
    let progress = || JoinAnchor::load(&state).unwrap().unwrap().progress;
    assert_eq!(
        progress(),
        JoinProgress::Enrolling {
            since: WallTime::from(T0)
        }
    );
    server.send(Msg::Ack(wire::Ack { stored: None })).await;
    let acked = Instant::now();
    let status = agent
        .status_when(|status| status["enrolment"]["state"] == "waiting_for_confirmation")
        .await;
    assert_eq!(status["enrolment"]["since"], T0, "{status}");
    assert_eq!(status["enrolment"]["seed_held"], true, "{status}");
    // The join file records the Ack, so that a restart waits instead of enrolling.
    assert_eq!(
        progress(),
        JoinProgress::Acknowledged {
            since: WallTime::from(T0)
        }
    );

    // The owner confirms: the hub's agent takes roster 3 and removes the invite peer, so the stream falls
    // silent. The newcomer's pings go unanswered; 8 s after the last byte it switches and connects at once.
    let (target, mut server) = agent.accept().await;
    let switched = acked.elapsed();
    assert!(
        switched >= Duration::from_secs(8) && switched < Duration::from_millis(8_500),
        "8 s of silence and no pause before the first member attempt: {switched:?}"
    );
    assert_eq!(
        target.device_key().to_string(),
        shown_mesh_key(&status),
        "the mesh key on hpk0"
    );
    play_member(&mut server, &target, &identity, confirmation(&identity)).await;
    let status = agent
        .status_when(|status| status["enrolment"]["state"] == "member")
        .await;
    let member_at = acked.elapsed();
    assert!(
        member_at <= Duration::from_secs(12),
        "at most 12 s from the confirmation to the member session: {member_at:?}"
    );
    let enrolment = &status["enrolment"];
    assert_eq!(enrolment["key_in_use"], "mesh", "{status}");
    assert_eq!(enrolment["seed_held"], false, "{status}");
    assert_eq!(enrolment["last_error"], Value::Null, "{status}");
    assert_eq!(enrolment["since"], T0 + 8, "{status}");
    assert_eq!(status["coordinator"]["connected"], true, "{status}");
    assert_eq!(status["roster"]["serial"], 3, "{status}");
    assert_eq!(status["netmap"]["built"], true, "{status}");
    // The hub's record is held: the netmap governs, and its peer is the hub's.
    assert_eq!(status["bootstrap"], Value::Null, "{status}");
    let peers = status["netmap"]["peers"].as_array().unwrap();
    assert!(
        peers
            .iter()
            .any(|peer| peer["node_id"] == 1 && peer["key"] == hub_key().to_string()),
        "{status}"
    );
    // The node's first record is its record now, and goes to the coordinator on the member stream.
    assert_eq!(status["record"]["seq"], T0, "{status}");
    // With the hub's record held the join is over: the file says so, and the token's key is done with.
    assert_eq!(
        progress(),
        JoinProgress::Joined {
            since: WallTime::from(T0 + 8)
        }
    );
    // What the coordinator's heads lacked goes first, the pinned roster among it.
    let publish = loop {
        match server.next().await {
            Msg::PublishRecord(publish) => break publish,
            Msg::Update(_) => {}
            other => panic!("{other:?}"),
        }
    };
    let published = Signed::<NodeRecord>::from_wire(publish.record.unwrap()).unwrap();
    assert_eq!(published.key_id(), identity.key_id());

    // A joined node shows no enrolment after a restart.
    drop(agent.stop().await);
    drop(server);
    let again = Newcomer::start(dir.path());
    let status = again.status().await;
    assert_eq!(status["enrolment"], Value::Null, "{status}");
    assert_eq!(status["node"]["node_id"], NEW, "{status}");
    assert_eq!(status["roster"]["serial"], 3, "{status}");
    drop(again.stop().await);
}

#[tokio::test(start_paused = true)]
async fn local_join_is_refused_when_lapsed_malformed_relayed_dialling_out_or_initialised() {
    let dir = tempfile::tempdir().unwrap();
    let agent = Newcomer::start(dir.path());
    let refused = |reply: Reply| match reply {
        Reply::Notice(notice) => {
            assert_eq!(notice.code, 0, "{notice:?}");
            notice.text
        }
        other => panic!("a notice: {other:?}"),
    };

    // A malformed text: the refusal quotes none of it.
    let text = refused(agent.join("hpk1.SECRETxSECRET!xyz").await);
    assert!(!text.contains("SECRET") && !text.contains("hpk1."), "{text}");
    // The base64url of "secret", which is no token message.
    let text = refused(agent.join("hpk1.c2VjcmV0").await);
    assert_eq!(
        text,
        "the join token cannot be used: join token does not hold a valid token message"
    );
    let text = refused(agent.join("not a token at all").await);
    assert!(!text.contains("token at all"), "{text}");
    // A token whose bytes are cut short.
    let cut = token();
    let text = refused(agent.join(cut.get(..cut.len() - 8).unwrap()).await);
    assert!(!text.contains(cut.get(5..20).unwrap()), "{text}");

    let mut lapsed = token_message(SEED);
    lapsed.not_after = T0;
    let text = refused(agent.join(&token_text(&lapsed)).await);
    assert!(text.contains("lapsed"), "{text}");

    let mut relayed = token_message(SEED);
    relayed.introducer = Some(wire::token::Introducer {
        node_id: 2,
        wg_pub: WgSecretKey::from_bytes(&[0xC7; 32]).public_key().into(),
        endpoints: vec![wire::token::Endpoint {
            class: 2,
            endpoint: "relay.example.net:51821".into(),
        }],
        quic_spki_commit: Vec::new(),
    });
    let text = refused(agent.join(&token_text(&relayed)).await);
    assert!(text.contains("introducer"), "{text}");

    let mut dial = token_message(SEED);
    dial.dial_out = true;
    let text = refused(agent.join(&token_text(&dial)).await);
    assert!(text.contains("dial-out invites are not built yet"), "{text}");

    // None of them wrote anything.
    assert!(!StateDir::new(dir.path()).join().exists());
    assert_eq!(agent.status().await["node"]["initialised"], false);

    // The invite's token starts the join; the same token again is answered alike, with the same key.
    let identity = agent.join_started().await;
    assert_eq!(agent.join_started().await, identity);
    // Another token is refused while the join runs, and so is init.
    let other = token_text(&token_message([0x6F; 32]));
    let text = refused(agent.join(&other).await);
    assert!(
        text.contains(&format!("already initialised as node {NEW} of mesh {}", mesh())),
        "{text}"
    );
    let init = wire::LocalInit {
        mesh_id: mesh().into(),
        node_id: NEW.into(),
        authority_pub: authority().public_key().to_wire(),
    };
    let text = refused(agent.request(Req::Init(init)).await);
    assert!(text.contains("already"), "{text}");
    drop(agent.stop().await);

    // An agent that `init` set up takes no token.
    let dir = tempfile::tempdir().unwrap();
    let state = StateDir::new(dir.path());
    state.ensure().unwrap();
    LocalAnchor {
        mesh: mesh(),
        node: node(1),
        authority: authority().public_key(),
    }
    .store(&state)
    .unwrap();
    let initialised = Newcomer::start(dir.path());
    let already = format!("this node is already initialised as node 1 of mesh {}", mesh());
    assert_eq!(refused(initialised.join(&token()).await), already);
    // It does not read the token at all: a malformed one gets the same answer.
    assert_eq!(refused(initialised.join("hpk1.c2VjcmV0").await), already);
    assert!(!state.join().exists());
    drop(initialised.stop().await);
}

/// The forms in which a secret of `bytes` could appear in a file, a status or a `Debug` text.
fn spellings(bytes: &[u8]) -> Vec<Vec<u8>> {
    let upper = hopakd::text::hex(bytes);
    let decimal = bytes
        .iter()
        .take(8)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    vec![
        bytes.to_vec(),
        upper.clone().into_bytes(),
        upper.to_lowercase().into_bytes(),
        decimal.into_bytes(),
    ]
}

/// Whether `haystack` holds `needle`.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

#[tokio::test(start_paused = true)]
async fn the_keys_and_the_join_file_are_written_and_nothing_of_the_invite_is_anywhere() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let state = StateDir::new(dir.path());
    let old_identity = fs::read(state.identity_key()).unwrap();
    let old_gateway = fs::read(state.gateway_key()).unwrap();
    let identity = agent.join_started().await;

    // New identity and mesh keys, written with mode 0600; the gateway key stays.
    let written = fs::read(state.identity_key()).unwrap();
    assert_ne!(written, old_identity);
    let key = hopak_trust::IdentitySecretKey::try_from(written.as_slice()).unwrap();
    assert_eq!(key.public_key(), identity);
    assert_eq!(fs::read(state.gateway_key()).unwrap(), old_gateway);
    let status = agent.status().await;
    let mesh_key = WgSecretKey::try_from(fs::read(state.mesh_key()).unwrap().as_slice()).unwrap();
    assert_eq!(mesh_key.public_key().to_string(), shown_mesh_key(&status));
    for path in [state.identity_key(), state.mesh_key(), state.join()] {
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{}", path.display());
    }
    // The join file: the anchor of the token and the coordinator host.
    let anchor = JoinAnchor::load(&state).unwrap().unwrap();
    assert_eq!(anchor.mesh, mesh());
    assert_eq!(anchor.node, node(NEW));
    assert_eq!(
        anchor.signer,
        hopak_proto::TokenAuthority::Key(authority().public_key())
    );
    assert_eq!(anchor.serial.get(), 2);
    assert_eq!(anchor.hash.as_bytes().to_vec(), token_message(SEED).roster_hash);
    assert_eq!(anchor.coordinator, node(1));
    assert_eq!(anchor.coordinator_key, hub_key());
    assert_eq!(anchor.endpoints.len(), 2);
    assert_eq!(anchor.not_after, WallTime::from(NOT_AFTER));
    assert_eq!(anchor.first_endpoint(), Some("192.0.2.1:51821".parse().unwrap()));
    // The public halves of the invite's keys, which the roster lists, tell this token from another.
    assert_eq!(anchor.credential, credential().public_key());
    assert_eq!(anchor.invite_key, invite_wg().public_key());
    assert_eq!(
        anchor.progress,
        JoinProgress::Enrolling {
            since: WallTime::from(T0)
        }
    );

    // The enrolment goes as far as the pinned roster in the cache.
    let (target, mut server) = agent.accept().await;
    play_enrolment(&mut server, &target, &identity, T0 + 1).await;
    agent.status_when(|status| status["cache"]["serial"] == 2).await;

    // The seed, the credential key and the invite's WireGuard key are nowhere: not in the state
    // directory, not in the status, not in the agent's `Debug`; and neither is the token.
    let secrets = [
        SEED.to_vec(),
        credential().expose_bytes().to_vec(),
        invite_wg().expose_bytes().to_vec(),
    ];
    let token = token();
    let mut needles: Vec<Vec<u8>> = secrets.iter().flat_map(|secret| spellings(secret)).collect();
    needles.push(token.as_bytes().to_vec());
    needles.push(token.as_bytes()[5..40].to_vec());
    needles.push(
        InviteSeed::from_bytes(&SEED)
            .fingerprint()
            .to_string()
            .into_bytes(),
    );
    let status = agent.status().await.to_string();
    for entry in fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = fs::read(&path).unwrap();
            for needle in &needles {
                assert!(
                    !holds(&bytes, needle),
                    "{} holds a secret of the invite",
                    path.display()
                );
            }
        }
    }
    let debug = format!("{:?}", agent.stop().await);
    for needle in &needles {
        assert!(
            !holds(status.as_bytes(), needle),
            "the status holds a secret: {status}"
        );
        assert!(!holds(debug.as_bytes(), needle), "Debug holds a secret: {debug}");
    }
    assert!(debug.contains("InviteKeys(<held>)"), "{debug}");
    drop(server);
}

/// Starts a join and plays the enrolment as far as the `Ack`; the stream is the test's.
async fn acknowledged(agent: &mut Newcomer) -> (SigPublicKey, Server) {
    let identity = agent.join_started().await;
    let (target, mut server) = agent.accept().await;
    play_enrolment(&mut server, &target, &identity, T0 + 1).await;
    server.send(Msg::Ack(wire::Ack { stored: None })).await;
    agent
        .status_when(|status| status["enrolment"]["state"] == "waiting_for_confirmation")
        .await;
    (identity, server)
}

#[tokio::test(start_paused = true)]
async fn member_attempts_that_fail_alternate_with_the_invite_key_while_the_invite_is_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let (identity, server) = acknowledged(&mut agent).await;
    let mesh_key = agent.status().await["node"]["mesh_key"]
        .as_str()
        .unwrap()
        .to_owned();
    // The stream falls silent; the first member attempt comes at once after the 8 s.
    let silent = Instant::now();
    let (first, attempt) = agent.accept().await;
    assert!(
        silent.elapsed() < Duration::from_millis(8_500),
        "{:?}",
        silent.elapsed()
    );
    assert_eq!(first.device_key().to_string(), mesh_key);
    drop((server, attempt));
    let status = agent
        .status_when(|status| status["enrolment"]["key_in_use"] == "invite")
        .await;
    assert_eq!(status["enrolment"]["seed_held"], true, "{status}");
    assert_ne!(status["enrolment"]["last_error"], Value::Null, "{status}");
    // The hub refuses each attempt: the forms alternate, with the back-off between any two.
    let ranges = [(1, 2), (2, 4), (4, 8), (8, 16)];
    let mut expected = invite_wg().public_key();
    for (low, high) in ranges {
        let ended = Instant::now();
        let (target, attempt) = agent.accept().await;
        let waited = ended.elapsed();
        assert!(
            waited >= Duration::from_secs(low) && waited < Duration::from_secs(high),
            "{waited:?} not in [{low}, {high}) s"
        );
        assert_eq!(target.device_key(), expected);
        let enrolment_form = target.device_key() == invite_wg().public_key();
        expected = if enrolment_form {
            mesh_key.parse().unwrap()
        } else {
            invite_wg().public_key()
        };
        drop(attempt);
    }
    // A member session that the hub takes ends the alternation.
    let (target, mut server) = agent.accept().await;
    if target.device_key() == invite_wg().public_key() {
        drop(server);
        let (target, mut server) = agent.accept().await;
        play_member(&mut server, &target, &identity, confirmation(&identity)).await;
        agent
            .status_when(|status| status["enrolment"]["state"] == "member")
            .await;
        drop(server);
    } else {
        play_member(&mut server, &target, &identity, confirmation(&identity)).await;
        agent
            .status_when(|status| status["enrolment"]["state"] == "member")
            .await;
        drop(server);
    }
    drop(agent.stop().await);
}

#[tokio::test(start_paused = true)]
async fn an_agent_restarted_after_its_ack_waits_with_its_mesh_key_alone_until_given_the_token_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let (identity, server) = acknowledged(&mut agent).await;
    drop(agent.stop().await);
    drop(server);

    // The invite's keys were in memory only: the restarted agent waits with its mesh key, as its join file
    // says, since the time of the Ack.
    let mut agent = Newcomer::start_at(dir.path(), T0 + 60);
    let status = agent.status().await;
    let enrolment = &status["enrolment"];
    assert_eq!(enrolment["state"], "waiting_for_confirmation", "{status}");
    assert_eq!(enrolment["seed_held"], false, "{status}");
    assert_eq!(enrolment["key_in_use"], "mesh", "{status}");
    assert_eq!(enrolment["since"], T0, "the time of the Ack: {status}");
    assert_eq!(
        enrolment["fingerprint"],
        EnrolFingerprint::of(mesh(), node(NEW), &identity).to_string()
    );
    assert_eq!(
        status["roster"]["serial"], 2,
        "the pinned roster from the cache: {status}"
    );
    let mesh_key = status["node"]["mesh_key"].as_str().unwrap().to_owned();

    let (first, attempt) = agent.accept().await;
    assert_eq!(first.device_key().to_string(), mesh_key);
    drop(attempt);
    for (low, high) in [(1, 2), (2, 4), (4, 8)] {
        let ended = Instant::now();
        let (target, attempt) = agent.accept().await;
        let waited = ended.elapsed();
        assert!(
            waited >= Duration::from_secs(low) && waited < Duration::from_secs(high),
            "{waited:?}"
        );
        assert_eq!(target.device_key().to_string(), mesh_key, "the mesh key alone");
        drop(attempt);
    }

    // Another token is still refused; the same token is known by the invite's public keys in the join
    // file: the same identity key, the invite's keys again, and an enrolment attempt at once.
    let other = token_text(&token_message([0x6F; 32]));
    assert!(matches!(agent.join(&other).await, Reply::Notice(_)));
    assert_eq!(agent.join_started().await, identity);
    let status = agent.status().await;
    assert_eq!(status["enrolment"]["seed_held"], true, "{status}");
    assert_eq!(status["enrolment"]["key_in_use"], "invite", "{status}");
    assert_eq!(
        status["enrolment"]["state"], "waiting_for_confirmation",
        "{status}"
    );
    let given = Instant::now();
    let (target, mut server) = agent.accept().await;
    assert!(
        given.elapsed() < Duration::from_millis(10),
        "{:?}",
        given.elapsed()
    );
    assert_eq!(target.device_key(), invite_wg().public_key());
    // The coordinator holds the redemption of this identity key and answers the Enrol again with an Ack.
    play_enrolment(&mut server, &target, &identity, T0 + 60).await;
    server.send(Msg::Ack(wire::Ack { stored: None })).await;
    // The owner confirms; the enrolment stream falls silent and the member stream follows at once.
    let (target, mut member) = agent.accept().await;
    assert_eq!(target.device_key().to_string(), mesh_key);
    play_member(&mut member, &target, &identity, confirmation(&identity)).await;
    agent
        .status_when(|status| status["enrolment"]["state"] == "member")
        .await;
    drop(agent.stop().await);
    drop((server, member));
}

#[tokio::test(start_paused = true)]
async fn an_agent_restarted_before_its_ack_enrols_again_once_given_the_same_token() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let identity = agent.join_started().await;
    let (target, mut server) = agent.accept().await;
    play_enrolment(&mut server, &target, &identity, T0 + 1).await;
    // No Ack reaches the agent before it stops.
    drop(agent.stop().await);
    drop(server);

    // Nothing recorded an Ack: the restarted agent enrols, without the invite's keys, and does not claim to
    // wait for a confirmation that nothing it knows of asked for.
    let mut agent = Newcomer::start_at(dir.path(), T0 + 60);
    let status = agent.status().await;
    let enrolment = &status["enrolment"];
    assert_eq!(enrolment["state"], "enrolling", "{status}");
    assert_eq!(enrolment["seed_held"], false, "{status}");
    assert_eq!(enrolment["key_in_use"], "mesh", "{status}");
    assert_eq!(enrolment["since"], T0, "the time the join started: {status}");
    let mesh_key = status["node"]["mesh_key"].as_str().unwrap().to_owned();
    // Its Enrol may be stored with the Ack lost: it tries its mesh key as a member meanwhile.
    let (first, attempt) = agent.accept().await;
    assert_eq!(first.device_key().to_string(), mesh_key);
    drop(attempt);

    // The same token: the same identity key, and the enrolment goes on at once with the invite's keys.
    assert_eq!(agent.join_started().await, identity);
    let given = Instant::now();
    let (target, mut server) = agent.accept().await;
    assert!(
        given.elapsed() < Duration::from_millis(10),
        "{:?}",
        given.elapsed()
    );
    assert_eq!(target.device_key(), invite_wg().public_key());
    let enrolled = play_enrolment(&mut server, &target, &identity, T0 + 60).await;
    // A first record signed again, with the same keys.
    assert_eq!(enrolled.record.wg_key().to_string(), mesh_key);
    assert_eq!(enrolled.redemption.time(), WallTime::from(T0 + 60));
    server.send(Msg::Ack(wire::Ack { stored: None })).await;
    let status = agent
        .status_when(|status| status["enrolment"]["state"] == "waiting_for_confirmation")
        .await;
    assert_eq!(status["enrolment"]["seed_held"], true, "{status}");
    let anchor = JoinAnchor::load(&StateDir::new(dir.path())).unwrap().unwrap();
    assert_eq!(
        anchor.progress,
        JoinProgress::Acknowledged {
            since: WallTime::from(T0 + 60)
        }
    );
    drop(agent.stop().await);
    drop(server);
}

#[tokio::test(start_paused = true)]
async fn a_join_resumed_before_any_roster_keeps_taking_turns_with_the_invite_key() {
    let dir = tempfile::tempdir().unwrap();
    let agent = Newcomer::start(dir.path());
    let identity = agent.join_started().await;
    // The hub is out of reach: the agent stops before any roster reached it, so nothing is cached.
    drop(agent.stop().await);

    let mut agent = Newcomer::start_at(dir.path(), T0 + 60);
    let status = agent.status().await;
    assert_eq!(status["roster"], Value::Null, "{status}");
    let mesh_key: WgPublicKey = status["node"]["mesh_key"].as_str().unwrap().parse().unwrap();
    let (first, attempt) = agent.accept().await;
    assert_eq!(first.device_key(), mesh_key);
    drop(attempt);
    assert_eq!(agent.join_started().await, identity);
    // Without a roster the invite is open by the clock and the token's `not_after` alone: the enrolment
    // form keeps its turn while the attempts fail.
    let mut expected = [
        invite_wg().public_key(),
        mesh_key,
        invite_wg().public_key(),
        mesh_key,
    ]
    .into_iter();
    for _ in 0..4 {
        let (target, attempt) = agent.accept().await;
        assert_eq!(target.device_key(), expected.next().unwrap());
        drop(attempt);
    }
    let (target, mut server) = agent.accept().await;
    assert_eq!(target.device_key(), invite_wg().public_key());
    play_enrolment(&mut server, &target, &identity, T0 + 60).await;
    drop(agent.stop().await);
    drop(server);
}

#[tokio::test(start_paused = true)]
async fn a_lost_ack_turns_to_member_attempts_and_the_lapse_after_it_fails_nothing() {
    let dir = tempfile::tempdir().unwrap();
    // The agent's clock is 5 s before the invite lapses.
    let mut agent = Newcomer::start_at(dir.path(), NOT_AFTER - 5);
    let identity = agent.join_started().await;
    let mesh_key: WgPublicKey = agent.status().await["node"]["mesh_key"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let (target, mut server) = agent.accept().await;
    play_enrolment(&mut server, &target, &identity, NOT_AFTER - 5).await;
    // The coordinator stores the redemption, the owner confirms at once, and the stream breaks before the
    // Ack: the hub now holds the member's peer and not the invite's.
    drop(server);
    // The Enrol may be held: a member attempt next, after the back-off, then the two in turn.
    let mut expected = [mesh_key, invite_wg().public_key(), mesh_key, mesh_key].into_iter();
    for (low, high) in [(1, 2), (2, 4), (4, 8), (8, 16)] {
        let ended = Instant::now();
        let (target, attempt) = agent.accept().await;
        let waited = ended.elapsed();
        assert!(
            waited >= Duration::from_secs(low) && waited < Duration::from_secs(high),
            "{waited:?} not in [{low}, {high}) s"
        );
        assert_eq!(target.device_key(), expected.next().unwrap(), "after {waited:?}");
        drop(attempt);
    }
    // The invite has lapsed meanwhile, and the join has not failed: the mesh key alone.
    let status = agent.status().await;
    assert!(status["now"].as_u64().unwrap() > NOT_AFTER, "{status}");
    assert_eq!(status["enrolment"]["state"], "enrolling", "{status}");
    assert_eq!(status["enrolment"]["key_in_use"], "mesh", "{status}");
    let (target, mut server) = agent.accept().await;
    assert_eq!(target.device_key(), mesh_key);
    play_member(&mut server, &target, &identity, confirmation(&identity)).await;
    agent
        .status_when(|status| status["enrolment"]["state"] == "member")
        .await;
    drop(agent.stop().await);
    drop(server);
}

#[tokio::test(start_paused = true)]
async fn a_member_roster_on_the_enrolment_stream_ends_the_enrolment_and_switches_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let (identity, mut server) = acknowledged(&mut agent).await;
    let mesh_key = agent.status().await["node"]["mesh_key"]
        .as_str()
        .unwrap()
        .to_owned();
    // The coordinator holds roster 3 before the hub's agent dropped the invite peer.
    tokio::time::sleep(Duration::from_secs(1)).await;
    server
        .send(Msg::Update(wire::Update {
            roster_path: vec![roster(3, Some(&identity)).into_wire()],
            ..wire::Update::default()
        }))
        .await;
    let sent = Instant::now();
    // The agent closes the enrolment stream and connects with its mesh key without a pause.
    while server.next_or_end().await.is_some() {}
    let (target, mut member_stream) = agent.accept().await;
    assert!(sent.elapsed() < Duration::from_millis(1), "{:?}", sent.elapsed());
    assert_eq!(target.device_key().to_string(), mesh_key);
    let status = agent.status().await;
    assert_eq!(
        status["enrolment"]["seed_held"], false,
        "the seed is dropped: {status}"
    );
    assert_eq!(status["enrolment"]["key_in_use"], "mesh", "{status}");
    assert_eq!(
        status["enrolment"]["state"], "waiting_for_confirmation",
        "a member only with its member session: {status}"
    );
    play_member(&mut member_stream, &target, &identity, confirmation(&identity)).await;
    agent
        .status_when(|status| status["enrolment"]["state"] == "member")
        .await;
    drop(agent.stop().await);
}

/// The agent gives its bootstrap tunnel the parameters of the roster in force (ISSUES #47): the device MTU
/// follows the roster's mesh MTU, as the host half's route MTU and control port do (the unit tests of
/// `join`).
#[tokio::test(start_paused = true)]
async fn the_bootstrap_tunnel_takes_the_mesh_mtu_of_the_roster_in_force() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let identity = agent.join_started().await;
    let status = agent.status().await;
    assert_eq!(
        status["bootstrap"]["mtu"], 1360,
        "before a roster, the least mesh MTU with the nesting: {status}"
    );
    let (target, mut server) = agent.accept().await;
    play_enrolment(&mut server, &target, &identity, T0).await;
    // Roster 3 still lists the invite, with a mesh MTU of 1400.
    let wider = wire::Params {
        mtu: 1400,
        ..params()
    };
    let hub = common::identity().public_key();
    server
        .send(Msg::Update(wire::Update {
            roster_path: vec![pinned().into_wire(), roster_of(3, None, &hub, wider).into_wire()],
            ..wire::Update::default()
        }))
        .await;
    let status = agent.status_when(|status| status["roster"]["serial"] == 3).await;
    assert_eq!(status["roster"]["mtu"], 1400, "{status}");
    assert_eq!(status["bootstrap"]["mtu"], 1480, "{status}");
    drop(agent.stop().await);
    drop(server);
}

#[tokio::test(start_paused = true)]
async fn a_refused_enrolment_fails_the_join_and_nothing_connects_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let identity = agent.join_started().await;
    let (target, mut server) = agent.accept().await;
    play_enrolment(&mut server, &target, &identity, T0 + 1).await;
    let why = "invite 5 was redeemed with another identity key";
    server
        .send(Msg::Notice(wire::Notice {
            code: 0,
            retry_after_s: 0,
            text: why.into(),
        }))
        .await;
    let status = agent
        .status_when(|status| status["enrolment"]["state"] == "failed")
        .await;
    let enrolment = &status["enrolment"];
    assert!(
        enrolment["last_error"].as_str().unwrap().contains(why),
        "{status}"
    );
    assert_eq!(enrolment["seed_held"], false, "{status}");
    // hpk0 goes back to the mesh key and loses the bootstrap peer: nothing of the invite stays on it.
    assert_eq!(enrolment["key_in_use"], "mesh", "{status}");
    assert_eq!(status["bootstrap"], Value::Null, "{status}");
    // The stream goes, and no other opens.
    assert!(
        server.next_or_end().await.is_none(),
        "the agent closed the stream"
    );
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(agent.streams.try_recv().is_err(), "no stream was opened");
    let status = agent.status().await;
    assert_eq!(status["coordinator"]["transport"], Value::Null, "{status}");
    drop(agent.stop().await);

    // The join file records the failure, and a restarted agent takes up no tunnel and calls nobody.
    let file = JoinAnchor::load(&StateDir::new(dir.path())).unwrap().unwrap();
    assert!(matches!(file.progress, JoinProgress::Failed { .. }), "{file:?}");
    let mut agent = Newcomer::start_at(dir.path(), T0 + 60);
    let status = agent.status().await;
    let enrolment = &status["enrolment"];
    assert_eq!(enrolment["state"], "failed", "{status}");
    assert_eq!(enrolment["key_in_use"], "mesh", "{status}");
    assert_eq!(status["bootstrap"], Value::Null, "{status}");
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(agent.streams.try_recv().is_err(), "no stream after the restart");
    // The same token resumes nothing.
    assert_eq!(agent.join_started().await, identity);
    let status = agent.status().await;
    assert_eq!(status["enrolment"]["state"], "failed", "{status}");
    assert_eq!(status["enrolment"]["seed_held"], false, "{status}");
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(agent.streams.try_recv().is_err(), "no stream after the token");
    drop(agent.stop().await);
}

#[tokio::test(start_paused = true)]
async fn an_invite_that_lapses_before_any_enrol_went_out_fails_the_join_on_the_agents_clock() {
    let dir = tempfile::tempdir().unwrap();
    // The agent's clock is 5 s before the invite lapses: the token holds.
    let mut agent = Newcomer::start_at(dir.path(), NOT_AFTER - 5);
    agent.join_started().await;
    // The coordinator takes the connection and says nothing: the handshake times out after 10 s, with no
    // Enrol sent, and the invite has lapsed by then.
    let (_, server) = agent.accept().await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let status = agent
        .status_when(|status| status["enrolment"]["state"] == "failed")
        .await;
    let enrolment = &status["enrolment"];
    assert!(
        enrolment["last_error"].as_str().unwrap().contains("lapsed"),
        "{status}"
    );
    assert_eq!(enrolment["seed_held"], false, "{status}");
    assert_eq!(enrolment["key_in_use"], "mesh", "{status}");
    assert_eq!(status["bootstrap"], Value::Null, "{status}");
    let since = enrolment["since"].as_u64().unwrap();
    assert!(since >= NOT_AFTER, "failed on the agent's clock: {status}");
    assert_eq!(
        status["now"], since,
        "the status reads the agent's clock: {status}"
    );
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(agent.streams.try_recv().is_err(), "no stream was opened");
    drop(agent.stop().await);
    drop(server);
    // The join file records the failure, at the time the agent saw it.
    let file = JoinAnchor::load(&StateDir::new(dir.path())).unwrap().unwrap();
    assert_eq!(
        file.progress,
        JoinProgress::Failed {
            since: WallTime::from(since)
        }
    );
}

/// The join's deadline: the invite's lapse, the coordinator's 24 hours and an hour for the clocks
/// (DESIGN.md section 3.4, row 120), written out rather than taken from the agent.
fn deadline() -> u64 {
    NOT_AFTER + 25 * 3600
}

/// The last call of a join that the owner may have confirmed: five minutes past the first reading of the
/// clock past the deadline (row 120), written out as well.
const LAST_CALL_S: u64 = 300;

/// What a join that failed at the end of its last call, at `since`, shows: failed, the mesh key, no seed,
/// no tunnel and no stream.
fn check_failed(status: &Value, since: u64) {
    let enrolment = &status["enrolment"];
    assert_eq!(enrolment["state"], "failed", "{status}");
    assert_eq!(enrolment["since"], since, "{status}");
    assert_eq!(enrolment["key_in_use"], "mesh", "{status}");
    assert_eq!(enrolment["seed_held"], false, "{status}");
    assert_eq!(status["bootstrap"], Value::Null, "{status}");
    assert_eq!(status["coordinator"]["transport"], Value::Null, "{status}");
    assert_eq!(status["coordinator"]["connected"], false, "{status}");
}

/// The reason of a join that failed at the end of its last call.
fn check_last_call_reason(status: &Value) {
    let error = status["enrolment"]["last_error"].as_str().unwrap();
    assert!(
        error.starts_with(&format!("no roster confirmed the join by {}", deadline())),
        "{status}"
    );
    assert!(
        error.ends_with("nor in the 5 min of member attempts that followed"),
        "{status}"
    );
}

/// What [`until_failed`] saw: the status that shows the failure, how long it took on the test's clock, the
/// targets of the streams the agent opened meanwhile, and those streams if they were kept.
struct Failed {
    status: Value,
    took: Duration,
    targets: Vec<ControlTarget>,
    kept: Vec<Server>,
}

/// Polls the status every 100 ms of paused time until the join failed, for at most `limit`, and takes every
/// stream the agent opens meanwhile: dropped at once, as by a coordinator host that refuses the attempt, or
/// kept open and silent with `keep`.
async fn until_failed(agent: &mut Newcomer, limit: Duration, keep: bool) -> Failed {
    let begun = Instant::now();
    let (mut targets, mut kept) = (Vec::new(), Vec::new());
    loop {
        while let Ok((target, stream)) = agent.streams.try_recv() {
            targets.push(target);
            if keep {
                kept.push(Server::new(stream));
            }
        }
        let status = agent.status().await;
        if status["enrolment"]["state"] == "failed" {
            let took = begun.elapsed();
            return Failed {
                status,
                took,
                targets,
                kept,
            };
        }
        assert!(begun.elapsed() < limit, "not failed within {limit:?}: {status}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The join file says the join failed at `since`.
fn check_file_failed(dir: &Path, since: u64) {
    let file = JoinAnchor::load(&StateDir::new(dir)).unwrap().unwrap();
    assert_eq!(
        file.progress,
        JoinProgress::Failed {
            since: WallTime::from(since)
        }
    );
}

#[tokio::test(start_paused = true)]
async fn a_join_restarted_past_its_deadline_finds_the_owners_confirmation_in_its_last_call() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let (identity, server) = acknowledged(&mut agent).await;
    drop(agent.stop().await);
    drop(server);

    // The owner confirmed while the node was off, and the node starts an hour past its deadline: its last
    // call starts, and its first member attempt goes out at once.
    let mut agent = Newcomer::start_at(dir.path(), deadline() + 3600);
    let status = agent.status().await;
    assert_eq!(
        status["enrolment"]["state"], "waiting_for_confirmation",
        "{status}"
    );
    assert_eq!(status["enrolment"]["key_in_use"], "mesh", "{status}");
    let (target, mut member) = tokio::time::timeout(Duration::from_millis(10), agent.accept())
        .await
        .expect("a member attempt at once");
    assert_eq!(target.device_key().to_string(), shown_mesh_key(&status));
    // The coordinator settled the confirmed redemption, and the hub holds the member's peer: the session
    // comes up and sends the roster that lists the node.
    play_member(&mut member, &target, &identity, confirmation(&identity)).await;
    agent
        .status_when(|status| status["enrolment"]["state"] == "member")
        .await;
    // The deadline no longer applies: past the last call's end the node is still a member.
    tokio::time::sleep(Duration::from_secs(2 * LAST_CALL_S)).await;
    let status = agent.status().await;
    assert_eq!(status["enrolment"]["state"], "member", "{status}");
    drop(agent.stop().await);
    drop(member);
    let file = JoinAnchor::load(&StateDir::new(dir.path())).unwrap().unwrap();
    assert!(
        matches!(file.progress, JoinProgress::Joined { .. }),
        "{:?}",
        file.progress
    );
}

#[tokio::test(start_paused = true)]
async fn a_join_restarted_past_its_deadline_tries_through_its_last_call_and_then_fails_for_good() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let (identity, server) = acknowledged(&mut agent).await;
    drop(agent.stop().await);
    drop(server);

    // Nobody confirmed it: the coordinator host refuses every attempt of the last call.
    let start = deadline() + 3600;
    let mut agent = Newcomer::start_at(dir.path(), start);
    let mesh_key = shown_mesh_key(&agent.status().await);
    let Failed {
        status,
        took,
        targets,
        ..
    } = until_failed(&mut agent, Duration::from_secs(400), false).await;
    // It fails at the end of the last call, as the test's own clock sees it.
    assert!(
        took >= Duration::from_secs(LAST_CALL_S) && took < Duration::from_secs(LAST_CALL_S + 1),
        "{took:?}"
    );
    check_failed(&status, start + LAST_CALL_S);
    check_last_call_reason(&status);
    assert!(
        targets.len() >= 5,
        "member attempts through the last call: {}",
        targets.len()
    );
    assert!(
        targets
            .iter()
            .all(|target| target.device_key().to_string() == mesh_key),
        "the mesh key alone"
    );
    let connects = agent.connects.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(agent.streams.try_recv().is_err(), "a stream after the failure");
    assert_eq!(agent.connects.load(Ordering::Relaxed), connects);
    drop(agent.stop().await);
    check_file_failed(dir.path(), start + LAST_CALL_S);

    // A second restart keeps it failed, from the file, and calls nobody; the token resumes nothing.
    let mut agent = Newcomer::start_at(dir.path(), start + 7200);
    let status = agent.status().await;
    check_failed(&status, start + LAST_CALL_S);
    assert_eq!(agent.join_started().await, identity);
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(agent.streams.try_recv().is_err(), "no stream after the restart");
    assert_eq!(agent.connects.load(Ordering::Relaxed), 0);
    check_failed(&agent.status().await, start + LAST_CALL_S);
    drop(agent.stop().await);
}

#[tokio::test(start_paused = true)]
async fn a_waiting_join_gets_its_last_call_at_its_deadline_and_fails_at_its_end_with_an_attempt_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let (_, server) = acknowledged(&mut agent).await;
    drop(agent.stop().await);
    drop(server);

    // Restarted 20 s before the deadline: still waiting, with the mesh key, and attempting.
    let mut agent = Newcomer::start_at(dir.path(), deadline() - 20);
    let status = agent.status().await;
    assert_eq!(
        status["enrolment"]["state"], "waiting_for_confirmation",
        "{status}"
    );
    assert_eq!(status["enrolment"]["key_in_use"], "mesh", "{status}");
    // The coordinator host never answers: each attempt's stream stays open and silent until the client's
    // handshake time-out of 10 s, and none ever succeeds. The last call starts at the deadline, 20 s on,
    // and the join fails at its end, by the agent's wake at that second, whether an attempt is open or not.
    let Failed {
        status,
        took,
        mut kept,
        ..
    } = until_failed(&mut agent, Duration::from_secs(400), true).await;
    assert!(
        took >= Duration::from_secs(20 + LAST_CALL_S) && took < Duration::from_secs(21 + LAST_CALL_S),
        "{took:?}"
    );
    check_failed(&status, deadline() + LAST_CALL_S);
    check_last_call_reason(&status);
    assert!(kept.len() >= 5, "the agent kept trying: {} streams", kept.len());
    // Every stream is closed, the last one by the failure: after its hello, the end.
    for server in &mut kept {
        let drained = async { while server.next_or_end().await.is_some() {} };
        tokio::time::timeout(Duration::from_secs(1), drained)
            .await
            .expect("every stream is closed");
    }
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(agent.streams.try_recv().is_err(), "a stream after the failure");
    drop(agent.stop().await);
    check_file_failed(dir.path(), deadline() + LAST_CALL_S);
}

#[tokio::test(start_paused = true)]
async fn a_clock_ahead_at_start_that_is_set_back_takes_the_last_call_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let (_, server) = acknowledged(&mut agent).await;
    drop(agent.stop().await);
    drop(server);

    // The node boots two hours before its deadline with a clock three hours ahead, before the time service
    // set it: it reads past the deadline, and the last call starts.
    let (wall, step) = stepped_clock(deadline() + 3600);
    let mut agent = Newcomer::start_with(dir.path(), wall, Random::system());
    tokio::time::sleep(Duration::from_secs(60)).await;
    while agent.streams.try_recv().is_ok() {}
    // A minute later the time service sets it right, within the last call.
    step.fetch_sub(3 * 3600, Ordering::Relaxed);
    let begun = Instant::now();
    while begun.elapsed() < Duration::from_secs(2 * LAST_CALL_S) {
        while agent.streams.try_recv().is_ok() {}
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    // The reading past the deadline ended nothing: the join waits, and its file says so.
    let status = agent.status().await;
    assert_eq!(
        status["enrolment"]["state"], "waiting_for_confirmation",
        "{status}"
    );
    let file = JoinAnchor::load(&StateDir::new(dir.path())).unwrap().unwrap();
    assert!(
        matches!(file.progress, JoinProgress::Acknowledged { .. }),
        "{:?}",
        file.progress
    );
    // The deadline itself starts a last call of its own, which ends five minutes after it.
    let now = deadline() - 2 * 3600 + 60 + 2 * LAST_CALL_S;
    step.fetch_add(i64::try_from(deadline() - 10 - now).unwrap(), Ordering::Relaxed);
    let Failed { status, took, .. } = until_failed(&mut agent, Duration::from_secs(400), false).await;
    assert!(
        took >= Duration::from_secs(10 + LAST_CALL_S) && took < Duration::from_secs(11 + LAST_CALL_S),
        "{took:?}"
    );
    check_failed(&status, deadline() + LAST_CALL_S);
    drop(agent.stop().await);
}

#[tokio::test(start_paused = true)]
async fn a_clock_that_jumps_past_the_deadline_starts_the_last_call_at_the_next_wake_and_ends_it_on_time() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let (_, server) = acknowledged(&mut agent).await;
    drop(agent.stop().await);
    drop(server);

    // Restarted an hour before the deadline, with a back-off at the low end of each range: the hub refuses
    // the attempts at 0, 1, 3, 7 and 15 s, and the agent rebuilds at 0 and 60 s.
    let (wall, step) = stepped_clock(deadline() - 3600);
    let mut agent = Newcomer::start_with(dir.path(), wall, Random::from_fn(|bytes| bytes.fill(0)));
    let begun = Instant::now();
    loop {
        let next = tokio::time::timeout(Duration::from_secs(31), agent.streams.recv());
        let (_, stream) = next.await.expect("the attempts go on").unwrap();
        drop(stream);
        if begun.elapsed() > Duration::from_secs(14) {
            break;
        }
    }
    // The attempt of 15 s ended, and the next is due at 31 s: the host is suspended past the deadline, and
    // wakes for that attempt, which is the first reading past the deadline. The last call starts there, at
    // the deadline plus 31 s, between two rebuilds, and ends at the agent's wake five minutes later.
    tokio::time::sleep(Duration::from_millis(10)).await;
    step.fetch_add(3600, Ordering::Relaxed);
    let Failed { status, targets, .. } = until_failed(&mut agent, Duration::from_secs(400), false).await;
    let took = begun.elapsed();
    assert!(
        took >= Duration::from_secs(31 + LAST_CALL_S) && took < Duration::from_secs(32 + LAST_CALL_S),
        "{took:?}"
    );
    check_failed(&status, deadline() + 31 + LAST_CALL_S);
    check_last_call_reason(&status);
    // Its attempts went on through the last call.
    assert!(targets.len() >= 5, "{}", targets.len());
    drop(agent.stop().await);
}

#[tokio::test(start_paused = true)]
async fn a_clock_that_jumps_past_the_last_call_fails_the_join_at_the_next_wake_before_any_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let (_, server) = acknowledged(&mut agent).await;
    drop(agent.stop().await);
    drop(server);

    // Restarted 20 s before the deadline, with a back-off at the low end of each range: the hub refuses the
    // attempts at 0, 1, 3, 7, 15 and 31 s, the last call starts at 20 s, and the agent rebuilds then and 60 s
    // later.
    let (wall, step) = stepped_clock(deadline() - 20);
    let mut agent = Newcomer::start_with(dir.path(), wall, Random::from_fn(|bytes| bytes.fill(0)));
    let begun = Instant::now();
    loop {
        let next = tokio::time::timeout(Duration::from_secs(31), agent.streams.recv());
        let (_, stream) = next.await.expect("the attempts go on").unwrap();
        drop(stream);
        if begun.elapsed() > Duration::from_secs(21) {
            break;
        }
    }
    // The attempt of 31 s ended, and the next is due 30 s later, before the next rebuild: the host is
    // suspended past the last call's end, and wakes for that attempt.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let connects = agent.connects.load(Ordering::Relaxed);
    step.fetch_add(3600, Ordering::Relaxed);
    let Failed {
        status,
        took,
        targets,
        ..
    } = until_failed(&mut agent, Duration::from_secs(61), false).await;
    // The join failed at that wake, and the agent started no attempt for it.
    assert!(took < Duration::from_secs(31), "{took:?}");
    assert_eq!(targets.len(), 0);
    assert_eq!(
        agent.connects.load(Ordering::Relaxed),
        connects,
        "an attempt past the last call"
    );
    check_last_call_reason(&status);
    assert_eq!(status["enrolment"]["state"], "failed", "{status}");
    drop(agent.stop().await);
}

#[tokio::test(start_paused = true)]
async fn a_joined_node_never_uses_the_tokens_coordinator_key_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let (identity, enrolment_stream) = acknowledged(&mut agent).await;
    let (target, mut server) = agent.accept().await;
    play_member(&mut server, &target, &identity, confirmation(&identity)).await;
    agent
        .status_when(|status| status["enrolment"]["state"] == "member")
        .await;
    drop(enrolment_stream);
    // The owner changes the hub's identity key: its record leaves force, the hub stays the coordinator host.
    let rotated = hopak_trust::IdentitySecretKey::from_bytes(&[0xB9; 32]).public_key();
    server
        .send(Msg::Update(wire::Update {
            roster_path: vec![roster_with_hub(4, Some(&identity), &rotated).into_wire()],
            ..wire::Update::default()
        }))
        .await;
    let status = agent.status_when(|status| status["roster"]["serial"] == 4).await;
    // Neither the bootstrap peer nor a member stream bound to the token's key of the hub comes back.
    let check = |status: &Value| {
        assert_eq!(status["bootstrap"], Value::Null, "{status}");
        assert_eq!(status["coordinator"]["transport"], Value::Null, "{status}");
        assert!(
            status["coordinator"]["reason"]
                .as_str()
                .unwrap()
                .contains("no node record"),
            "{status}"
        );
        let peers = status["netmap"]["peers"].as_array().unwrap();
        assert!(
            peers.iter().all(|peer| peer["key"] != hub_key().to_string()),
            "{status}"
        );
    };
    check(&status);
    while server.next_or_end().await.is_some() {}
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(agent.streams.try_recv().is_err(), "no stream was opened");

    // A restart reads the end of the join from the join file: the cache no longer holds the hub's record.
    drop(agent.stop().await);
    let anchor = JoinAnchor::load(&StateDir::new(dir.path())).unwrap().unwrap();
    assert!(
        matches!(anchor.progress, JoinProgress::Joined { .. }),
        "{anchor:?}"
    );
    let mut again = Newcomer::start(dir.path());
    let status = again.status().await;
    assert_eq!(status["enrolment"], Value::Null, "{status}");
    check(&status);
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(again.streams.try_recv().is_err(), "no stream was opened");
    drop(again.stop().await);
}

#[tokio::test(start_paused = true)]
async fn a_long_notice_from_the_coordinator_is_cut_short_so_that_the_status_fits_a_frame() {
    // 200 000 control characters fit one control frame; JSON writes each as six bytes.
    let long = format!("invite 5 was redeemed {}", "\u{7}".repeat(200_000));
    let short_enough = |status: &Value, json: &str| {
        assert!(json.len() < MAX_FRAME_LEN, "{} bytes", json.len());
        for text in [
            &status["enrolment"]["last_error"],
            &status["coordinator"]["last_notice"],
        ] {
            if let Some(text) = text.as_str() {
                assert!(text.len() <= 256, "{} bytes", text.len());
                assert!(!text.contains('\u{7}'), "{text:?}");
            }
        }
    };

    // A notice while the session runs is kept twice: in the join and in the coordinator's part.
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let (_, mut server) = acknowledged(&mut agent).await;
    server
        .send(Msg::Notice(wire::Notice {
            code: 0,
            retry_after_s: 0,
            text: long.clone(),
        }))
        .await;
    let status = agent
        .status_when(|status| {
            status["enrolment"]["last_error"]
                .as_str()
                .is_some_and(|text| text.starts_with("invite 5 was redeemed"))
        })
        .await;
    short_enough(&status, &agent.status_json().await);
    drop(agent.stop().await);
    drop(server);

    // A refusal's text stays in the join after the stream is gone.
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Newcomer::start(dir.path());
    let identity = agent.join_started().await;
    let (target, mut server) = agent.accept().await;
    play_enrolment(&mut server, &target, &identity, T0 + 1).await;
    server
        .send(Msg::Notice(wire::Notice {
            code: 0,
            retry_after_s: 0,
            text: long,
        }))
        .await;
    let status = agent
        .status_when(|status| status["enrolment"]["state"] == "failed")
        .await;
    assert!(
        status["enrolment"]["last_error"]
            .as_str()
            .unwrap()
            .starts_with("the coordinator refused the enrolment: invite 5 was redeemed"),
        "{status}"
    );
    short_enough(&status, &agent.status_json().await);
    drop(agent.stop().await);
    drop(server);
}

#[tokio::test(start_paused = true)]
async fn a_join_whose_files_cannot_be_written_leaves_the_agent_on_the_keys_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let agent = Newcomer::start(dir.path());
    let state = StateDir::new(dir.path());
    // The join file path is taken by a directory: the new keys are written, while atomic rename of
    // the CSPRNG-named temporary join file fails (`EISDIR`) and cleans up its temporary file.
    fs::create_dir(state.join()).unwrap();
    let Reply::Notice(notice) = agent.join(&token()).await else {
        panic!("the join cannot start");
    };
    assert!(notice.text.contains("could not be written"), "{notice:?}");
    assert!(!state.join().is_file());
    fs::remove_dir(state.join()).unwrap();
    assert!(!state.join().exists());
    let on_disk = |path: std::path::PathBuf| fs::read(path).unwrap();
    let identity = hopak_trust::IdentitySecretKey::try_from(on_disk(state.identity_key()).as_slice())
        .unwrap()
        .public_key();
    let mesh_key = WgSecretKey::try_from(on_disk(state.mesh_key()).as_slice())
        .unwrap()
        .public_key();
    // What the agent holds is what a restart reads.
    let status = agent.status().await;
    assert_eq!(status["node"]["identity"], identity.to_string(), "{status}");
    assert_eq!(status["node"]["mesh_key"], mesh_key.to_string(), "{status}");
    assert_eq!(status["node"]["initialised"], false, "{status}");
    // `init` that follows binds the mesh to the identity key on disk.
    let init = wire::LocalInit {
        mesh_id: mesh().into(),
        node_id: 1,
        authority_pub: authority().public_key().to_wire(),
    };
    let Reply::InitDone(done) = agent.request(Req::Init(init)).await else {
        panic!("init");
    };
    assert_eq!(done.identity_pub, identity.to_wire());
    drop(agent.stop().await);
    let again = Newcomer::start(dir.path());
    assert_eq!(again.status().await["node"]["identity"], identity.to_string());
    drop(again.stop().await);
}

/// Connector that fails connect attempts while `fail_budget > 0`, otherwise hands a `DuplexStream`.
#[derive(Debug)]
struct FailBudgetDuplex {
    to_test: mpsc::Sender<(ControlTarget, DuplexStream)>,
    fail_budget: Arc<AtomicUsize>,
}

impl Connector for FailBudgetDuplex {
    type Stream = DuplexStream;

    fn connect(
        &self,
        target: &ControlTarget,
    ) -> impl Future<Output = io::Result<DuplexStream>> + Send + 'static {
        let should_fail = self
            .fail_budget
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok();
        let (target, to_test) = (*target, self.to_test.clone());
        async move {
            if should_fail {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            let (client, server) = tokio::io::duplex(64 * 1024);
            to_test
                .send((target, server))
                .await
                .map_err(|_closed| io::Error::from(io::ErrorKind::ConnectionRefused))?;
            Ok(client)
        }
    }
}

#[tokio::test(start_paused = true)]
async fn bootstrap_rotates_endpoints_on_connect_failure_and_keeps_working_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let files = AgentFiles::load(StateDir::new(dir.path())).unwrap();
    let config = AgentConfig {
        state_dir: dir.path().to_owned(),
        coord_socket: dir.path().join("no-coordinator.sock"),
        ports: Ports::default(),
    };
    let (to_test, mut streams) = mpsc::channel(4);
    let fail_budget = Arc::new(AtomicUsize::new(1));
    let connector = FailBudgetDuplex {
        to_test,
        fail_budget: Arc::clone(&fail_budget),
    };
    let agent = Agent::with_connector(files, &config, None, connector).with_wall_clock(clock(T0));
    let (calls, inbox) = mpsc::channel(8);
    let (stop, stopped) = watch::channel(false);
    let driver = tokio::spawn(agent.run(inbox, stopped, None, None));

    let request = |req: Req| {
        let calls = calls.clone();
        async move {
            let (reply, answer) = oneshot::channel();
            let request = wire::LocalRequest::from(req);
            calls.send(LocalCall { request, reply }).await.unwrap();
            answer.await.unwrap().reply.unwrap()
        }
    };
    let status = || async {
        let Reply::Status(doc) = request(Req::Status(wire::LocalStatus {})).await else {
            panic!("status");
        };
        serde_json::from_str::<Value>(&doc.json).unwrap()
    };

    // Token carries a static WAN IP first and a local LAN IP second (mirroring non-hairpinning LAN).
    let mut msg = token_message(SEED);
    msg.introducer.as_mut().unwrap().endpoints = vec![
        wire::token::Endpoint {
            class: 2,
            endpoint: "198.51.100.1:51822".into(),
        },
        wire::token::Endpoint {
            class: 2,
            endpoint: "hub.example.net:51822".into(),
        },
        wire::token::Endpoint {
            class: 1,
            endpoint: "192.0.2.10:51822".into(),
        },
    ];
    let Reply::JoinStarted(started) = request(Req::Join(wire::LocalJoin {
        token: token_text(&msg),
    }))
    .await
    else {
        panic!("join started");
    };
    let identity = SigPublicKey::try_from(started.identity_pub.as_slice()).unwrap();

    // First attempt fails (WAN timed out): agent rotates to the LAN endpoint and connects on attempt 2.
    let (target, stream) = streams.recv().await.unwrap();
    let mut server = Server::new(stream);
    assert_eq!(
        status().await["bootstrap"]["peer"]["endpoint"],
        "192.0.2.10:51822"
    );

    // Enrol succeeds on the LAN endpoint; stream closes after Ack so the agent switches to its mesh key.
    play_enrolment(&mut server, &target, &identity, T0 + 2).await;
    server.send(Msg::Ack(wire::Ack { stored: None })).await;
    drop(server);

    // Because the enrolment session was established, the working LAN endpoint is kept for the mesh attempt.
    let (_mesh_target, mesh_stream) = streams.recv().await.unwrap();
    assert_eq!(
        status().await["bootstrap"]["peer"]["endpoint"],
        "192.0.2.10:51822"
    );
    // Now make the next unconnected attempt fail: agent rotates back to the WAN endpoint.
    fail_budget.store(1, Ordering::Release);
    drop(mesh_stream);
    let (_wrapped_target, _wrapped_stream) = streams.recv().await.unwrap();
    assert_eq!(
        status().await["bootstrap"]["peer"]["endpoint"],
        "198.51.100.1:51822"
    );

    stop.send_replace(true);
    drop(driver.await.unwrap());
}

proptest! {
    /// The join file's reader takes any text without panicking, and reads back what it writes.
    #[test]
    fn the_join_file_reader_takes_any_text_and_reads_back_what_it_writes(
        noise in ".{0,400}",
        lines in proptest::collection::vec("[a-z_]{0,10} [ -~]{0,70}", 0..14),
        since in any::<u64>(),
        stage in 0_u8..4,
    ) {
        drop(JoinAnchor::from_text(&noise));
        let mut text = String::from("hopak-join 1\n");
        for line in &lines {
            text.push_str(line);
            text.push('\n');
        }
        drop(JoinAnchor::from_text(&text));
        let token = token_message(SEED);
        let checked: hopak_proto::JoinToken = token_text(&token).parse().unwrap();
        let mut anchor = JoinAnchor::from_token(&checked, WallTime::from(since)).unwrap();
        anchor.progress = match stage {
            0 => JoinProgress::Enrolling { since: WallTime::from(since) },
            1 => JoinProgress::Acknowledged { since: WallTime::from(since) },
            2 => JoinProgress::Joined { since: WallTime::from(since) },
            _ => JoinProgress::Failed { since: WallTime::from(since) },
        };
        prop_assert_eq!(JoinAnchor::from_text(&anchor.to_text()), Ok(anchor.clone()));
        let mut changed = anchor.to_text();
        changed.push_str(&noise);
        if !noise.is_empty() {
            prop_assert!(JoinAnchor::from_text(&changed) != Ok(anchor));
        }
    }
}
