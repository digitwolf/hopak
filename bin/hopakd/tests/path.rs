//! M3 `PathManager` integration in `hopakd` (DESIGN.md section 6, ISSUES #97): handling all in-band
//! datagrams (`Probe`, `ProbeAck`, `PathOffer`, `PathAnswer`, `Commit`, `CommitAck`), driving [`PinDriver`]
//! (`@pinned` set) and `SetEndpoint` / `SetEndpointIf` actions, feeding `NetChanged`, and exposing per-peer
//! path states (`direct`, `relayed`, `probing`, `suspect`, `unreachable`) in `status` JSON.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::fs;
use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::peernet::{PeerWire, WireSocket};
use common::{T0, authority, identity, mesh, node};
use hopak_core::path::{LocalAddr, LocalNet};
use hopak_core::{PeerOp, PeerStats};
use hopak_proto::inband::{self, Candidate, InBand};
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};
use hopak_proto::{CandidateClass, NodeId, NodeRecord, Roles, Roster, Ula, WallTime};
use hopak_trust::{Batch, IdentitySecretKey, Signed, WgSecretKey};
use hopakd::record::Ports;
use hopakd::{
    Agent, AgentConfig, AgentFiles, Connector, ControlTarget, InBandSocket, LocalAnchor, LocalCall, PIN_TTL,
    PeerNet, PinDriver, StateDir, WallClock, cache,
};
use serde_json::Value;
use tokio::io::DuplexStream;
use tokio::sync::{mpsc, oneshot, watch};

/// Relay + coordinator host (static endpoint).
const HUB: u16 = 1;
/// Local dynamic member under test.
const BOX_A: u16 = 3;
/// Remote dynamic member.
const BOX_B: u16 = 4;
/// Wall clock start where records are valid.
const WALL0: u64 = T0 + 100;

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

fn roster_three_nodes() -> Signed<Roster> {
    let member = |id: u16, name: &str, roles: Roles, statics: &[&str]| wire::Member {
        node_id: id.into(),
        name: name.into(),
        identity_pub: node_identity(id).public_key().to_wire(),
        roles: roles.bits(),
        static_endpoints: statics.iter().map(|s| (*s).to_owned()).collect(),
        ..wire::Member::default()
    };
    let message = wire::Roster {
        format: 1,
        mesh_id: mesh().into(),
        serial: 1,
        issued_at: T0 + 1,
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
        members: vec![
            member(HUB, "hub", Roles::ALL, &["192.0.2.1:51821"]),
            member(BOX_A, "box-a", Roles::NONE, &[]),
            member(BOX_B, "box-b", Roles::NONE, &[]),
        ],
        policy_toml: hopak_policy::Policy::INIT.into(),
        writer: "path test".into(),
        ..wire::Roster::default()
    };
    authority().sign(&Roster::from_payload(encode_payload(&message).unwrap()).unwrap())
}

fn record(id: u16) -> Signed<NodeRecord> {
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

fn batch_three() -> Batch {
    Batch {
        rosters: vec![roster_three_nodes().into_wire()],
        records: vec![
            record(HUB).into_wire(),
            record(BOX_A).into_wire(),
            record(BOX_B).into_wire(),
        ],
        freshness: Vec::new(),
        crls: Vec::new(),
    }
}

fn app(id: u16) -> SocketAddrV6 {
    SocketAddrV6::new(Ula::from_mesh_id(&mesh()).app(node(id)), inband::PORT, 0, 0)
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

/// Recorded pin/unpin event from [`SpyPinDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum PinCall {
    Pin {
        peer: NodeId,
        addrs: Vec<Ipv6Addr>,
        ttl: Duration,
    },
    Unpin {
        peer: NodeId,
        addrs: Vec<Ipv6Addr>,
    },
}

/// Test [`PinDriver`] that records every pin/unpin invocation.
#[derive(Debug, Clone, Default)]
struct SpyPinDriver(Arc<Mutex<Vec<PinCall>>>);

impl SpyPinDriver {
    fn calls(&self) -> Vec<PinCall> {
        self.0.lock().unwrap().clone()
    }
}

impl PinDriver for SpyPinDriver {
    type Error = io::Error;

    fn pin(
        &mut self,
        peer: NodeId,
        addrs: &[Ipv6Addr],
        ttl: Duration,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.0.lock().unwrap().push(PinCall::Pin {
            peer,
            addrs: addrs.to_vec(),
            ttl,
        });
        std::future::ready(Ok(()))
    }

    fn unpin(
        &mut self,
        peer: NodeId,
        addrs: &[Ipv6Addr],
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.0.lock().unwrap().push(PinCall::Unpin {
            peer,
            addrs: addrs.to_vec(),
        });
        std::future::ready(Ok(()))
    }
}

async fn recv_path_msg(socket: &mut WireSocket) -> InBand {
    let mut buf = [0_u8; 600];
    loop {
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
            .await
            .expect("expected in-band datagram within 5 s")
            .unwrap();
        let msg = inband::decode(&buf[..len]).unwrap();
        if !matches!(msg, InBand::Head { .. }) {
            return msg;
        }
    }
}

fn send_msg(socket: &WireSocket, msg: &InBand, to: SocketAddrV6) {
    let mut bytes = Vec::new();
    inband::encode(msg, &mut bytes).unwrap();
    socket.send_to(&bytes, to).unwrap();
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

fn path_peer(status: &Value, id: u16) -> Value {
    status["paths"]["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["node_id"] == id)
        .cloned()
        .unwrap_or_else(|| panic!("no path peer {id} in {status}"))
}

#[tokio::test(start_paused = true)]
async fn probe_returns_probe_ack_with_observed_endpoint_and_status_exposes_paths() {
    let wire = PeerWire::default();
    let mut hub_sock = wire.bind_in_band(app(HUB), None).unwrap();
    let mut box_b_sock = wire.bind_in_band(app(BOX_B), None).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let files = node_dir(dir.path(), BOX_A, &batch_three());
    let config = AgentConfig {
        state_dir: dir.path().to_owned(),
        coord_socket: dir.path().join("no-coord.sock"),
        ports: Ports::default(),
    };
    let box_b_real: SocketAddr = "198.51.100.44:51821".parse().unwrap();
    let hub_real: SocketAddr = "192.0.2.1:51821".parse().unwrap();
    let (_stats_tx, stats_rx) = watch::channel(vec![
        PeerStats {
            key: node_wg_secret(HUB).public_key(),
            endpoint: Some(hub_real),
            handshake_age: Some(Duration::from_secs(5)),
            rx_bytes: 2048,
            tx_bytes: 2048,
        },
        PeerStats {
            key: node_wg_secret(BOX_B).public_key(),
            endpoint: Some(box_b_real),
            handshake_age: Some(Duration::from_secs(5)),
            rx_bytes: 1024,
            tx_bytes: 1024,
        },
    ]);

    let agent = Agent::with_peer_net(files, &config, None, NoCoordinator, wire.clone())
        .with_wall_clock(WallClock::from_fn(|| WallTime::from(WALL0)))
        .with_path_stats(stats_rx);
    let (calls, inbox) = mpsc::channel(16);
    let (stop, stopped) = watch::channel(false);
    let driver = tokio::spawn(agent.run(inbox, stopped, None, None));

    // Wait for in-band socket binding.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Hub sends a step-0 Probe -> box-a answers with ProbeAck carrying hub's observed real address.
    send_msg(
        &hub_sock,
        &InBand::Probe {
            txid: 42,
            round: 0,
            step: 0,
        },
        app(BOX_A),
    );
    let reply = loop {
        match recv_path_msg(&mut hub_sock).await {
            InBand::ProbeAck { txid: 42, observed } => break observed,
            InBand::Probe { .. } => {}
            other => panic!("unexpected msg to hub: {other:?}"),
        }
    };
    assert_eq!(reply, Some(hub_real));

    // Box-B sends a step-0 Probe -> box-a answers with ProbeAck carrying box-b's observed real address.
    send_msg(
        &box_b_sock,
        &InBand::Probe {
            txid: 99,
            round: 0,
            step: 0,
        },
        app(BOX_A),
    );
    let reply = loop {
        match recv_path_msg(&mut box_b_sock).await {
            InBand::ProbeAck { txid: 99, observed } => break observed,
            InBand::Probe { .. } => {}
            other => panic!("unexpected msg to box-b: {other:?}"),
        }
    };
    assert_eq!(reply, Some(box_b_real));

    // Status exposes per-peer path states in both `paths.peers` and `netmap.peers`.
    let status = fetch_status(&calls).await;
    let hub_path = path_peer(&status, HUB);
    assert_eq!(hub_path["state"], "direct", "{hub_path}");
    assert_eq!(hub_path["detail"], "static", "{hub_path}");
    let peer_entry = status["netmap"]["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["node_id"] == HUB)
        .unwrap();
    assert_eq!(peer_entry["path"], "direct", "{peer_entry}");
    assert!(
        status["gossip"]["counters"]["path_in"].as_u64().unwrap() >= 2,
        "{status}"
    );
    assert!(
        status["gossip"]["counters"]["path_sent"].as_u64().unwrap() >= 2,
        "{status}"
    );

    stop.send_replace(true);
    driver.await.unwrap();
}

fn two_peer_stats(
    hub_endpoint: SocketAddr,
    hub_bytes: u64,
    box_b_endpoint: SocketAddr,
    box_b_bytes: u64,
    age_s: u64,
) -> Vec<PeerStats> {
    vec![
        PeerStats {
            key: node_wg_secret(HUB).public_key(),
            endpoint: Some(hub_endpoint),
            handshake_age: Some(Duration::from_secs(age_s)),
            rx_bytes: hub_bytes,
            tx_bytes: hub_bytes,
        },
        PeerStats {
            key: node_wg_secret(BOX_B).public_key(),
            endpoint: Some(box_b_endpoint),
            handshake_age: Some(Duration::from_secs(age_s)),
            rx_bytes: box_b_bytes,
            tx_bytes: box_b_bytes,
        },
    ]
}

async fn recv_commit(sock: &mut WireSocket, expected_txid: u64) {
    loop {
        match recv_path_msg(sock).await {
            InBand::Commit { txid } if txid == expected_txid => return,
            InBand::Probe { .. } => {}
            other => panic!("expected Commit({expected_txid}), got {other:?}"),
        }
    }
}

fn saw_set_endpoint_if(
    ops_rx: &mut mpsc::Receiver<PeerOp>,
    expect: SocketAddr,
    endpoint: SocketAddr,
) -> bool {
    let target_key = node_wg_secret(BOX_B).public_key();
    let mut found = false;
    while let Ok(op) = ops_rx.try_recv() {
        if let PeerOp::SetEndpointIf {
            key,
            expect: got_expect,
            endpoint: got_endpoint,
        } = op
            && key == target_key
            && got_expect == expect
            && got_endpoint == endpoint
        {
            found = true;
        }
    }
    found
}

#[tokio::test(start_paused = true)]
async fn upgrade_exchange_pins_peer_writes_endpoint_and_reaches_direct_on_commit_ack() {
    let wire = PeerWire::default();
    let _hub_sock = wire.bind_in_band(app(HUB), None).unwrap();
    let mut box_b_sock = wire.bind_in_band(app(BOX_B), None).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let files = node_dir(dir.path(), BOX_A, &batch_three());
    let config = AgentConfig {
        state_dir: dir.path().to_owned(),
        coord_socket: dir.path().join("no-coord.sock"),
        ports: Ports::default(),
    };

    let ula = Ula::from_mesh_id(&mesh());
    let hub_ep: SocketAddr = "192.0.2.1:51821".parse().unwrap();
    let box_b_relay_handle = SocketAddr::new(ula.transport(node(HUB), node(BOX_B)).unwrap().into(), 51_821);
    let box_b_direct: SocketAddr = "192.168.10.20:51821".parse().unwrap();
    let box_a_local: SocketAddr = "192.168.10.10:51821".parse().unwrap();

    let (stats_tx, stats_rx) = watch::channel(two_peer_stats(hub_ep, 1000, box_b_relay_handle, 500, 2));
    let (net_tx, net_rx) = mpsc::channel(8);
    let (ops_tx, mut ops_rx) = mpsc::channel(64);
    let spy_pin = SpyPinDriver::default();

    let agent = Agent::with_peer_net(files, &config, None, NoCoordinator, wire)
        .with_wall_clock(WallClock::from_fn(|| WallTime::from(WALL0)))
        .with_pin_driver(spy_pin.clone())
        .with_net_changes(net_rx)
        .with_path_stats(stats_rx)
        .with_path_ops(ops_tx);
    let (calls, inbox) = mpsc::channel(16);
    let (stop, stopped) = watch::channel(false);
    let driver = tokio::spawn(agent.run(inbox, stopped, None, None));

    // Provide box-a's LocalNet (on the same /24 as box_b_direct) and mark HUB live.
    net_tx
        .send(LocalNet {
            addrs: vec![LocalAddr {
                addr: box_a_local.ip(),
                prefix_len: 24,
            }],
            ..LocalNet::default()
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    stats_tx.send_replace(two_peer_stats(hub_ep, 4000, box_b_relay_handle, 500, 1));
    tokio::time::sleep(Duration::from_secs(6)).await;

    let status = fetch_status(&calls).await;
    assert_eq!(path_peer(&status, BOX_B)["state"], "relayed", "{status}");
    assert_eq!(path_peer(&status, BOX_B)["relay"], HUB, "{status}");

    // Box-B sends a PathOffer with a matching Local candidate -> box-a replies with PathAnswer and
    // transitions BOX_B to `probing`.
    let offer_id = 0x5555_u64;
    send_msg(
        &box_b_sock,
        &InBand::PathOffer {
            offer_id,
            epoch: WALL0,
            candidates: vec![Candidate {
                class: CandidateClass::Local,
                addr: box_b_direct,
            }],
        },
        app(BOX_A),
    );
    let answer = recv_path_msg(&mut box_b_sock).await;
    assert!(
        matches!(answer, InBand::PathAnswer { offer_id: id, declined: false, .. } if id == offer_id),
        "expected non-declined PathAnswer, got {answer:?}"
    );
    assert_eq!(path_peer(&fetch_status(&calls).await, BOX_B)["state"], "probing");

    // Box-B sends Probe{txid: 777, round: offer_id, step: 1} -> box-a pins BOX_B, waits PIN_SETTLE,
    // issues SetEndpointIf{expect: relay_handle, endpoint: box_b_direct}, and sends Commit{txid: 777}.
    let probe_txid = 777_u64;
    send_msg(
        &box_b_sock,
        &InBand::Probe {
            txid: probe_txid,
            round: offer_id,
            step: 1,
        },
        app(BOX_A),
    );
    recv_commit(&mut box_b_sock, probe_txid).await;

    let expected_transport = ula.transport(node(HUB), node(BOX_B)).unwrap();
    let pin_calls = spy_pin.calls();
    assert!(
        pin_calls.iter().any(|call| matches!(
            call,
            PinCall::Pin { peer, addrs, ttl }
                if *peer == node(BOX_B) && addrs == &[expected_transport] && *ttl == PIN_TTL
        )),
        "expected PinDriver::pin for BOX_B, got {pin_calls:?}"
    );

    assert!(
        saw_set_endpoint_if(&mut ops_rx, box_b_relay_handle, box_b_direct),
        "expected SetEndpointIf to direct candidate"
    );

    // Box-B replies with CommitAck -> box-a transitions BOX_B to Direct!
    send_msg(&box_b_sock, &InBand::CommitAck { txid: probe_txid }, app(BOX_A));
    tokio::time::sleep(Duration::from_millis(10)).await;
    let peer_state = path_peer(&fetch_status(&calls).await, BOX_B);
    assert_eq!(peer_state["state"], "direct", "{peer_state}");
    assert_eq!(peer_state["detail"], "direct", "{peer_state}");

    stop.send_replace(true);
    driver.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn net_changed_updates_candidates_and_epoch_in_status() {
    let wire = PeerWire::default();
    let dir = tempfile::tempdir().unwrap();
    let files = node_dir(dir.path(), BOX_A, &batch_three());
    let config = AgentConfig {
        state_dir: dir.path().to_owned(),
        coord_socket: dir.path().join("no-coord.sock"),
        ports: Ports::default(),
    };
    let (net_tx, net_rx) = mpsc::channel(8);
    let agent = Agent::with_peer_net(files, &config, None, NoCoordinator, wire)
        .with_wall_clock(WallClock::from_fn(|| WallTime::from(WALL0)))
        .with_net_changes(net_rx);
    let (calls, inbox) = mpsc::channel(16);
    let (stop, stopped) = watch::channel(false);
    let driver = tokio::spawn(agent.run(inbox, stopped, None, None));

    let before = fetch_status(&calls).await;
    let initial_epoch = before["paths"]["epoch"].as_u64().unwrap();
    assert_eq!(before["paths"]["candidates"].as_array().unwrap().len(), 0);

    // First LocalNet is adopted immediately.
    net_tx
        .send(LocalNet {
            addrs: vec![LocalAddr {
                addr: "198.51.100.10".parse().unwrap(),
                prefix_len: 24,
            }],
            ..LocalNet::default()
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Second LocalNet triggers debounced NetChanged after NET_DEBOUNCE (1 s).
    net_tx
        .send(LocalNet {
            addrs: vec![LocalAddr {
                addr: "203.0.113.10".parse().unwrap(),
                prefix_len: 24,
            }],
            ..LocalNet::default()
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;

    let after = fetch_status(&calls).await;
    assert!(
        after["paths"]["epoch"].as_u64().unwrap() > initial_epoch,
        "epoch must advance on network change: {after}"
    );
    let cands = after["paths"]["candidates"].as_array().unwrap();
    let expected_cand = format!(
        "203.0.113.10:{}",
        hopakd::record::Ports::default().mesh_port(hopakd::default_backend())
    );
    assert!(
        cands.iter().any(|c| c["addr"] == expected_cand),
        "expected new local candidate in status: {cands:?}"
    );

    stop.send_replace(true);
    driver.await.unwrap();
}
