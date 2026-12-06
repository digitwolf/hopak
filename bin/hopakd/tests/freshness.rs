//! M5 Freshness & Witness support in `hopakd` (DESIGN.md section 10.3): a witness member signs and
//! publishes `FreshnessStmt`s at startup, hourly, and immediately on a new roster; `status` reports
//! `Fresh` / `Stale` and `warn` / `enforce` policy mode; under `enforce`, a stale node cuts down ordinary
//! peers while keeping relays and the coordinator host, and restores them once fresh statements arrive.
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
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::{T0, authority, identity, mesh, node};
use hopak_proto::frame::{self, FrameDecoder, decode_envelope};
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, Envelope, envelope::Msg, local_reply::Reply, local_request::Req};
use hopak_proto::{FreshnessStmt, NodeRecord, Roles, Roster, WallTime};
use hopak_trust::{Batch, IdentitySecretKey, Signed, WgSecretKey};
use hopakd::freshness::WITNESS_INTERVAL_S;
use hopakd::record::Ports;
use hopakd::{
    Agent, AgentConfig, AgentFiles, Connector, ControlTarget, LocalAnchor, LocalCall, StateDir, WallClock,
    cache,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot, watch};

const HUB: u16 = 1;
const WITNESS: u16 = 2;
const BOX: u16 = 3;
const PEER: u16 = 4;
const WALL0: u64 = T0 + 100;
const SHORT_TTL_S: u32 = 3_600;

fn node_identity(id: u16) -> IdentitySecretKey {
    if id == HUB {
        return identity();
    }
    IdentitySecretKey::from_bytes(&[0xB0 + u8::try_from(id).unwrap(); 32])
}

fn node_wg_secret(id: u16) -> WgSecretKey {
    let fill = u8::try_from(id).unwrap();
    WgSecretKey::from_bytes(&[0xC0 + 2 * fill - 1; 32])
}

fn node_gw_secret(id: u16) -> WgSecretKey {
    let fill = u8::try_from(id).unwrap();
    WgSecretKey::from_bytes(&[0xC0 + 2 * fill; 32])
}

fn make_roster(
    serial: u64,
    issued_at: u64,
    freshness_mode: u32,
    freshness_ttl_s: u32,
    quorum: u32,
) -> (Roster, Signed<Roster>) {
    let member = |id: u16, name: &str, roles: Roles| wire::Member {
        node_id: id.into(),
        name: name.into(),
        identity_pub: node_identity(id).public_key().to_wire(),
        roles: roles.bits(),
        ..wire::Member::default()
    };
    let message = wire::Roster {
        format: 1,
        mesh_id: mesh().into(),
        serial,
        issued_at,
        authorities: vec![authority().public_key().to_wire()],
        params: Some(wire::Params {
            mesh4: "100.80.7.0/24".into(),
            mtu: 1280,
            dns_suffix: "mesh.internal".into(),
            min_cap: 1,
            freshness_mode,
            freshness_ttl_s,
            freshness_quorum: quorum,
            pq_mode: 0,
            control_port: 8765,
            sync_port: 8767,
        }),
        members: vec![
            member(HUB, "hub", Roles::ALL),
            member(WITNESS, "witness", Roles::WITNESS),
            member(BOX, "box", Roles::NONE),
            member(PEER, "peer", Roles::NONE),
        ],
        policy_toml: hopak_policy::Policy::INIT.into(),
        writer: "freshness test".into(),
        ..wire::Roster::default()
    };
    let roster = Roster::from_payload(encode_payload(&message).unwrap()).unwrap();
    let signed = authority().sign(&roster);
    (roster, signed)
}

fn make_record(id: u16) -> Signed<NodeRecord> {
    let message = wire::NodeRecord {
        mesh_id: mesh().into(),
        node_id: id.into(),
        seq: T0,
        wg_pub: node_wg_secret(id).public_key().into(),
        gw_pub: node_gw_secret(id).public_key().into(),
        wg_port: 51_821,
        gw_port: 51_820,
        cap: 3,
        issued_at: T0,
        not_after: T0 + 90 * 86_400,
        ..wire::NodeRecord::default()
    };
    node_identity(id).sign(&NodeRecord::from_payload(encode_payload(&message).unwrap()).unwrap())
}

fn make_freshness(witness_id: u16, roster: &Roster, time: u64) -> Signed<FreshnessStmt> {
    let hash = hopak_trust::roster_hash(roster);
    let message = wire::FreshnessStmt {
        mesh_id: mesh().into(),
        serial: roster.serial().get(),
        roster_hash: hash.into(),
        time,
        crl_number: 0,
    };
    let stmt = FreshnessStmt::from_payload(encode_payload(&message).unwrap()).unwrap();
    node_identity(witness_id).sign(&stmt)
}

fn make_batch(roster: Signed<Roster>) -> Batch {
    Batch {
        rosters: vec![roster.into_wire()],
        records: vec![
            make_record(HUB).into_wire(),
            make_record(WITNESS).into_wire(),
            make_record(BOX).into_wire(),
            make_record(PEER).into_wire(),
        ],
        freshness: Vec::new(),
        crls: Vec::new(),
    }
}

fn node_dir(dir: &Path, id: u16, batch: &Batch) -> AgentFiles {
    let fill = u8::try_from(id).unwrap();
    let state = StateDir::new(dir);
    state.ensure().unwrap();
    if id == HUB {
        fs::write(state.identity_key(), [0xB1; 32]).unwrap();
    } else {
        fs::write(state.identity_key(), [0xB0 + fill; 32]).unwrap();
    }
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

async fn fetch_status(calls: &mpsc::Sender<LocalCall>) -> Value {
    let (reply, answer) = oneshot::channel();
    let request = wire::LocalRequest::from(Req::Status(wire::LocalStatus {}));
    calls.send(LocalCall { request, reply }).await.unwrap();
    let Some(Reply::Status(status)) = answer.await.unwrap().reply else {
        panic!("expected status reply");
    };
    serde_json::from_str(&status.json).unwrap()
}

fn has_peer(status: &Value, id: u16) -> bool {
    status["netmap"]["peers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["node_id"] == id)
}

/// Minimal local coordinator stub that echoes `Hello` heads and reports every received `FreshnessStmt`
/// back to the test.
async fn local_coord_stub(listener: UnixListener, published: mpsc::Sender<wire::Signed>) {
    let Ok((mut stream, _)) = listener.accept().await else {
        return;
    };
    let mut decoder = FrameDecoder::new();
    let mut buf = vec![0_u8; 64 * 1024];
    let mut pending = VecDeque::new();
    loop {
        while let Some(msg) = pending.pop_front() {
            match msg {
                Msg::Hello(hello) => {
                    let reply = wire::Hello {
                        cap: 3,
                        mesh_id: mesh().as_bytes().to_vec(),
                        node_id: 0,
                        heads: hello.heads,
                        nonce_c: Vec::new(),
                    };
                    let mut out = Vec::new();
                    frame::encode(&Envelope::from(Msg::Hello(reply)), &mut out).unwrap();
                    if stream.write_all(&out).await.is_err() {
                        return;
                    }
                }
                Msg::Update(update) => {
                    for stmt in update.freshness {
                        if published.send(stmt).await.is_err() {
                            return;
                        }
                    }
                }
                _ => {}
            }
        }
        let Ok(n) = stream.read(&mut buf).await else {
            return;
        };
        if n == 0 {
            return;
        }
        let mut input = &buf[..n];
        while let Ok(Some(body)) = decoder.next_frame(&mut input) {
            if let Ok(msg) = decode_envelope(&body) {
                pending.push_back(msg);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn witness_signs_immediately_publishes_to_coordinator_and_resigns_hourly() {
    let dir = tempfile::tempdir().unwrap();
    let (_, r1) = make_roster(1, T0 + 1, 1, SHORT_TTL_S, 1);
    let files = node_dir(dir.path(), HUB, &make_batch(r1));

    let sock_path = dir.path().join("coord-agent.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let (pub_tx, mut pub_rx) = mpsc::channel(8);
    tokio::spawn(local_coord_stub(listener, pub_tx));

    let wall_secs = Arc::new(AtomicU64::new(WALL0));
    let wall_read = Arc::clone(&wall_secs);
    let clock = WallClock::from_fn(move || WallTime::from(wall_read.load(Ordering::Relaxed)));

    let config = AgentConfig {
        state_dir: dir.path().to_owned(),
        coord_socket: sock_path,
        ports: Ports::default(),
    };
    let agent = Agent::new(files, &config, None).with_wall_clock(clock);
    let (calls, inbox) = mpsc::channel(16);
    let (stop, stopped) = watch::channel(false);
    let driver = tokio::spawn(agent.run(inbox, stopped, None, None));

    // At startup, the witness signs immediately and publishes to the coordinator.
    let first_wire = tokio::time::timeout(Duration::from_secs(5), pub_rx.recv())
        .await
        .expect("witness publishes initial FreshnessStmt")
        .unwrap();
    let first = Signed::<FreshnessStmt>::from_wire(first_wire)
        .unwrap()
        .verify(mesh(), node_identity(HUB).public_key())
        .unwrap();
    assert_eq!(first.object().serial().get(), 1);
    assert_eq!(first.object().time().as_secs(), WALL0);

    let status = fetch_status(&calls).await;
    assert_eq!(status["freshness"]["state"], "Fresh", "{status}");
    assert_eq!(status["freshness"]["is_witness"], true, "{status}");
    assert_eq!(status["freshness"]["own_statement_at"], WALL0, "{status}");
    assert_eq!(status["freshness"]["witnesses"], 1, "{status}");

    // Advance wall clock and Tokio time by 1 hour: witness re-signs and publishes a newer statement.
    wall_secs.store(WALL0 + WITNESS_INTERVAL_S, Ordering::Relaxed);
    tokio::time::advance(Duration::from_secs(WITNESS_INTERVAL_S + 1)).await;

    let second_wire = tokio::time::timeout(Duration::from_secs(5), pub_rx.recv())
        .await
        .expect("witness publishes hourly FreshnessStmt")
        .unwrap();
    let second = Signed::<FreshnessStmt>::from_wire(second_wire)
        .unwrap()
        .verify(mesh(), node_identity(HUB).public_key())
        .unwrap();
    assert_eq!(second.object().serial().get(), 1);
    assert_eq!(second.object().time().as_secs(), WALL0 + WITNESS_INTERVAL_S);

    // Submitting a new roster (serial 2) causes the witness to sign and publish immediately for serial 2.
    wall_secs.store(WALL0 + WITNESS_INTERVAL_S + 30, Ordering::Relaxed);
    let (_, r2) = make_roster(2, T0 + 2, 1, SHORT_TTL_S, 1);
    let (reply, answer) = oneshot::channel();
    let req = wire::LocalRequest::from(Req::SubmitRoster(wire::SubmitRoster {
        roster: Some(r2.into_wire()),
    }));
    calls.send(LocalCall { request: req, reply }).await.unwrap();
    assert!(matches!(answer.await.unwrap().reply, Some(Reply::Ack(_))));

    let third_wire = tokio::time::timeout(Duration::from_secs(5), pub_rx.recv())
        .await
        .expect("witness publishes FreshnessStmt on new roster")
        .unwrap();
    let third = Signed::<FreshnessStmt>::from_wire(third_wire)
        .unwrap()
        .verify(mesh(), node_identity(HUB).public_key())
        .unwrap();
    assert_eq!(third.object().serial().get(), 2);
    assert_eq!(third.object().time().as_secs(), WALL0 + WITNESS_INTERVAL_S + 30);

    stop.send_replace(true);
    driver.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn warn_mode_marks_status_stale_while_keeping_all_peers() {
    let dir = tempfile::tempdir().unwrap();
    // freshness_mode = 1 (Warn), TTL = 3600 s.
    let (_, r1) = make_roster(1, T0 + 1, 1, SHORT_TTL_S, 1);
    let files = node_dir(dir.path(), BOX, &make_batch(r1));

    let wall_secs = Arc::new(AtomicU64::new(WALL0));
    let wall_read = Arc::clone(&wall_secs);
    let clock = WallClock::from_fn(move || WallTime::from(wall_read.load(Ordering::Relaxed)));

    let config = AgentConfig {
        state_dir: dir.path().to_owned(),
        coord_socket: dir.path().join("no-coord.sock"),
        ports: Ports::default(),
    };
    let agent = Agent::with_connector(files, &config, None, NoCoordinator).with_wall_clock(clock);
    let (calls, inbox) = mpsc::channel(16);
    let (stop, stopped) = watch::channel(false);
    let driver = tokio::spawn(agent.run(inbox, stopped, None, None));

    // Within TTL: Fresh, and ordinary peer is present.
    let status = fetch_status(&calls).await;
    assert_eq!(status["freshness"]["state"], "Fresh", "{status}");
    assert_eq!(status["freshness"]["verdict"], "fresh", "{status}");
    assert_eq!(status["freshness"]["mode"], "warn", "{status}");
    assert_eq!(status["freshness"]["stale"], false, "{status}");
    assert_eq!(status["freshness"]["cut_down"], false, "{status}");
    assert_eq!(status["freshness"]["is_witness"], false, "{status}");
    assert!(has_peer(&status, HUB));
    assert!(has_peer(&status, PEER));

    // Past TTL: Stale in warn mode, NOT cut down, ordinary peer remains.
    wall_secs.store(T0 + 1 + u64::from(SHORT_TTL_S) + 60, Ordering::Relaxed);
    tokio::time::advance(Duration::from_secs(u64::from(SHORT_TTL_S) + 65)).await;
    tokio::task::yield_now().await;

    let status = fetch_status(&calls).await;
    assert_eq!(status["freshness"]["state"], "Stale", "{status}");
    assert_eq!(status["freshness"]["verdict"], "stale", "{status}");
    assert_eq!(status["freshness"]["mode"], "warn", "{status}");
    assert_eq!(status["freshness"]["stale"], true, "{status}");
    assert_eq!(status["freshness"]["cut_down"], false, "{status}");
    assert!(has_peer(&status, HUB));
    assert!(has_peer(&status, PEER), "warn mode keeps ordinary peers");

    stop.send_replace(true);
    driver.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn enforce_mode_cuts_down_ordinary_peers_when_stale_and_restores_on_fresh_statement() {
    let dir = tempfile::tempdir().unwrap();
    // freshness_mode = 2 (Enforce), TTL = 3600 s, quorum = 1 (excludes coordinator host HUB, so WITNESS
    // node 2's statement is what counts!).
    let (r1_obj, r1) = make_roster(1, T0 + 1, 2, SHORT_TTL_S, 1);
    let mut batch = make_batch(r1);
    // Start fresh with a statement from WITNESS at WALL0.
    batch
        .freshness
        .push(make_freshness(WITNESS, &r1_obj, WALL0).into_wire());
    let files = node_dir(dir.path(), BOX, &batch);

    let wall_secs = Arc::new(AtomicU64::new(WALL0));
    let wall_read = Arc::clone(&wall_secs);
    let clock = WallClock::from_fn(move || WallTime::from(wall_read.load(Ordering::Relaxed)));

    let config = AgentConfig {
        state_dir: dir.path().to_owned(),
        coord_socket: dir.path().join("no-coord.sock"),
        ports: Ports::default(),
    };
    let agent = Agent::with_connector(files, &config, None, NoCoordinator).with_wall_clock(clock);
    let (calls, inbox) = mpsc::channel(16);
    let (stop, stopped) = watch::channel(false);
    let driver = tokio::spawn(agent.run(inbox, stopped, None, None));

    // Initially fresh: both HUB (relay/coordinator) and PEER (ordinary member) are in netmap.
    let status = fetch_status(&calls).await;
    assert_eq!(status["freshness"]["state"], "Fresh", "{status}");
    assert_eq!(status["freshness"]["mode"], "enforce", "{status}");
    assert_eq!(status["freshness"]["cut_down"], false, "{status}");
    assert_eq!(status["freshness"]["witnesses"], 1, "{status}");
    assert!(has_peer(&status, HUB));
    assert!(has_peer(&status, PEER));

    // Move wall clock past WALL0 + SHORT_TTL_S -> enforce mode cuts down ordinary peers!
    let stale_time = WALL0 + u64::from(SHORT_TTL_S) + 10;
    wall_secs.store(stale_time, Ordering::Relaxed);
    tokio::time::advance(Duration::from_secs(u64::from(SHORT_TTL_S) + 20)).await;
    tokio::task::yield_now().await;

    let status = fetch_status(&calls).await;
    assert_eq!(status["freshness"]["state"], "Stale", "{status}");
    assert_eq!(status["freshness"]["verdict"], "cut_down", "{status}");
    assert_eq!(status["freshness"]["mode"], "enforce", "{status}");
    assert_eq!(status["freshness"]["stale"], true, "{status}");
    assert_eq!(status["freshness"]["cut_down"], true, "{status}");
    assert!(has_peer(&status, HUB), "relay/coordinator stays during cut-down");
    assert!(
        !has_peer(&status, PEER),
        "ordinary peer must be removed under enforce mode when stale: {status}"
    );

    // A fresh roster (serial 2) with issued_at = stale_time restores freshness and ordinary peers.
    let (_, r2) = make_roster(2, stale_time, 2, SHORT_TTL_S, 1);
    let (reply, answer) = oneshot::channel();
    let req = wire::LocalRequest::from(Req::SubmitRoster(wire::SubmitRoster {
        roster: Some(r2.into_wire()),
    }));
    calls.send(LocalCall { request: req, reply }).await.unwrap();
    assert!(matches!(answer.await.unwrap().reply, Some(Reply::Ack(_))));

    let status = fetch_status(&calls).await;
    assert_eq!(status["freshness"]["state"], "Fresh", "{status}");
    assert_eq!(status["freshness"]["cut_down"], false, "{status}");
    assert!(
        has_peer(&status, PEER),
        "ordinary peer restored once fresh again: {status}"
    );

    stop.send_replace(true);
    driver.await.unwrap();
}
