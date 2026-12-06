//! Mesh DNS in the agent (DESIGN.md section 7.4, decision-log rows 145 to 148): a hub without devices
//! whose responder a test binds on loopback, queried over real UDP sockets; the names follow the roster;
//! a stand-in for `resolvectl` records what systemd-resolved would be told, set once the responder is bound
//! and reverted when the agent stops; a host without systemd-resolved gets nothing, and `status` says so.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration test"
)]

mod common;

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{HUB, PHONE, T0, authority, identity, mesh, node, roster};
use hopak_host::Resolvectl;
use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};
use hopak_proto::{Roster, Ula, WallTime};
use hopak_trust::Batch;
use hopakd::record::Ports;
use hopakd::{Agent, AgentConfig, AgentFiles, LocalAnchor, LocalCall, StateDir, WallClock, cache};
use serde_json::Value;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// Where the responder is asked to bind: free ports on both loopback addresses.
fn loopback() -> Vec<SocketAddr> {
    vec!["127.0.0.1:0".parse().unwrap(), "[::1]:0".parse().unwrap()]
}

/// A stand-in for `resolvectl` in `dir` that appends its arguments to `dir/calls`, one call a line.
fn recorder(dir: &Path) -> PathBuf {
    let path = dir.join("resolvectl");
    let script = format!("#!/bin/sh\necho \"$*\" >>'{}'\n", dir.join("calls").display());
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// The calls the stand-in recorded.
fn calls(dir: &Path) -> Vec<String> {
    fs::read_to_string(dir.join("calls"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The hub, node 1, running without devices, with `roster` and its own record in its cache.
struct Hub {
    calls: mpsc::Sender<LocalCall>,
    stop: watch::Sender<bool>,
    driver: JoinHandle<Agent>,
    _dir: tempfile::TempDir,
}

impl Hub {
    fn start(roster: &Roster, dns_at: Option<Vec<SocketAddr>>, resolvectl: Option<Resolvectl>) -> Self {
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
        let batch = Batch {
            rosters: vec![authority().sign(roster).into_wire()],
            records: vec![identity().sign(&common::record()).into_wire()],
            freshness: Vec::new(),
            crls: Vec::new(),
        };
        cache::write(&state, &cache::encode(&batch).unwrap()).unwrap();
        let files = AgentFiles::load(state).unwrap();
        let config = AgentConfig {
            state_dir: dir.path().to_owned(),
            coord_socket: dir.path().join("no-coordinator.sock"),
            ports: Ports::default(),
        };
        let clock = WallClock::from_fn(|| WallTime::from(T0 + 100));
        let mut agent = Agent::new(files, &config, None).with_wall_clock(clock);
        if let Some(at) = dns_at {
            agent = agent.with_dns_at(at);
        }
        if let Some(resolvectl) = resolvectl {
            agent = agent.with_resolvectl(resolvectl);
        }
        let (calls, inbox) = mpsc::channel(8);
        let (stop, stopped) = watch::channel(false);
        let driver = tokio::spawn(agent.run(inbox, stopped, None, None));
        Self {
            calls,
            stop,
            driver,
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

    /// Submits `roster`, signed by the authority, and waits for its answer.
    async fn submit(&self, roster: &Roster) {
        let roster = Some(authority().sign(roster).into_wire());
        let reply = self
            .request(Req::SubmitRoster(wire::SubmitRoster { roster }))
            .await;
        assert!(matches!(reply, Reply::Ack(_)), "{reply:?}");
    }

    /// Where the responder is bound, from `status`.
    async fn listen(&self) -> Vec<SocketAddr> {
        let status = self.status().await;
        status["dns"]["listen"]
            .as_array()
            .unwrap_or_else(|| panic!("{status}"))
            .iter()
            .map(|at| at.as_str().unwrap().parse().unwrap())
            .collect()
    }

    async fn stop(self) {
        self.stop.send_replace(true);
        self.driver.await.unwrap();
    }
}

/// A query with id 0x4242 for `name` and `qtype`, class IN, with the OPT record systemd-resolved adds.
fn query(name: &str, qtype: u16) -> Vec<u8> {
    let mut out = vec![0x42, 0x42, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0]);
    out
}

/// Sends `query(name, qtype)` to `server` and gives the answer's rcode and, for one record, its data.
async fn ask(server: SocketAddr, name: &str, qtype: u16) -> (u8, Vec<u8>) {
    let local: SocketAddr = if server.is_ipv4() {
        "127.0.0.1:0".parse().unwrap()
    } else {
        "[::1]:0".parse().unwrap()
    };
    let socket = UdpSocket::bind(local).await.unwrap();
    let datagram = query(name, qtype);
    socket.send_to(&datagram, server).await.unwrap();
    let mut buffer = [0_u8; 600];
    let (len, from) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("an answer within 5 s")
        .unwrap();
    assert_eq!(from, server, "the answer comes from the address asked");
    let answer = &buffer[..len];
    assert_eq!(answer[..2], [0x42, 0x42]);
    let rcode = answer[3] & 0x0F;
    let records = u16::from_be_bytes([answer[6], answer[7]]);
    if records == 0 {
        return (rcode, Vec::new());
    }
    // The record after the echoed question; the OPT record of 11 bytes closes the answer.
    let record = &answer[datagram.len() - 11..len - 11];
    (rcode, record[12..].to_vec())
}

#[tokio::test]
async fn the_responder_answers_from_the_roster_and_resolvectl_is_set_then_reverted() {
    let dir = tempfile::tempdir().unwrap();
    let resolvectl = Resolvectl::new(recorder(dir.path())).with_runtime_dir(dir.path());
    let hub = Hub::start(&roster(1), Some(loopback()), Some(resolvectl));
    let listen = hub.listen().await;
    let [v4, v6] = listen[..] else {
        panic!("two listeners: {listen:?}");
    };
    let app6 = Ula::from_mesh_id(&mesh()).app(node(HUB));

    // The hub's own name, both families, on both listeners.
    for server in [v4, v6] {
        assert_eq!(
            ask(server, "hub.mesh.internal", 1).await,
            (0, vec![100, 80, 7, 1])
        );
        assert_eq!(
            ask(server, "hub.mesh.internal", 28).await,
            (0, app6.octets().to_vec())
        );
    }
    let ptr = b"\x03hub\x04mesh\x08internal\x00".to_vec();
    assert_eq!(ask(v4, "1.7.80.100.in-addr.arpa", 12).await, (0, ptr.clone()));
    // The spoke of roster 2 is not in roster 1.
    assert_eq!(ask(v4, "phone-stock.mesh.internal", 1).await, (3, Vec::new()));
    assert_eq!(ask(v4, "example.com", 1).await, (5, Vec::new()));

    let status = hub.status().await;
    let dns = &status["dns"];
    assert_eq!(dns["suffix"], "mesh.internal", "{status}");
    assert_eq!(dns["names"], 1, "{status}");
    assert_eq!(dns["counters"]["queries"], 7, "{status}");
    assert_eq!(dns["counters"]["records"], 5, "{status}");
    assert_eq!(dns["counters"]["nxdomain"], 1, "{status}");
    assert_eq!(dns["counters"]["refused"], 1, "{status}");
    assert_eq!(dns["resolver"]["state"], "set", "{status}");
    let servers = [v4.to_string(), v6.to_string()];
    assert_eq!(dns["resolver"]["servers"], serde_json::json!(servers), "{status}");

    // What systemd-resolved was told: the domains before the servers, which are what the responder bound.
    let nibbles: Vec<String> = app6.octets()[..6]
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0F])
        .rev()
        .map(|nibble| format!("{nibble:x}"))
        .collect();
    let reverse6 = format!("~{}.ip6.arpa", nibbles.join("."));
    let set = [
        "default-route hpk0 false".to_owned(),
        format!("domain hpk0 ~mesh.internal ~7.80.100.in-addr.arpa {reverse6}"),
        "dnssec hpk0 no".to_owned(),
        "dnsovertls hpk0 no".to_owned(),
        format!("dns hpk0 {v4} {v6}"),
    ];
    assert_eq!(calls(dir.path()), set);

    // A new roster adds a name, which resolves at once; the settings do not change, so nothing runs.
    hub.submit(&roster(2)).await;
    assert_eq!(
        ask(v6, "phone-stock.mesh.internal", 1).await,
        (0, vec![100, 80, 7, u8::try_from(PHONE).unwrap()])
    );
    assert_eq!(hub.status().await["dns"]["names"], 2);
    assert_eq!(calls(dir.path()), set);

    hub.stop().await;
    let mut reverted = set.to_vec();
    reverted.push("revert hpk0".to_owned());
    assert_eq!(calls(dir.path()), reverted);
}

#[tokio::test]
async fn a_host_without_systemd_resolved_gets_names_on_the_responder_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let resolvectl = Resolvectl::new(recorder(dir.path())).with_runtime_dir(dir.path().join("absent"));
    let hub = Hub::start(&roster(1), Some(loopback()), Some(resolvectl));
    let listen = hub.listen().await;
    assert_eq!(
        ask(listen[0], "hub.mesh.internal", 1).await,
        (0, vec![100, 80, 7, 1])
    );
    let status = hub.status().await;
    assert_eq!(status["dns"]["resolver"]["state"], "absent", "{status}");
    assert_eq!(status["dns"]["resolver"]["servers"], Value::Null, "{status}");
    hub.stop().await;
    assert_eq!(calls(dir.path()), Vec::<String>::new());
}

#[tokio::test]
async fn an_agent_without_a_resolvectl_runs_none_and_one_without_addresses_binds_nothing() {
    let hub = Hub::start(&roster(1), Some(loopback()), None);
    assert_eq!(hub.listen().await.len(), 2);
    let status = hub.status().await;
    assert_eq!(status["dns"]["resolver"]["state"], "unmanaged", "{status}");
    hub.stop().await;

    // Without devices and without given addresses: no responder, though the names are known.
    let dir = tempfile::tempdir().unwrap();
    let resolvectl = Resolvectl::new(recorder(dir.path())).with_runtime_dir(dir.path());
    let hub = Hub::start(&roster(1), None, Some(resolvectl));
    let status = hub.status().await;
    assert_eq!(status["dns"]["listen"], serde_json::json!([]), "{status}");
    assert_eq!(status["dns"]["names"], 1, "{status}");
    assert_eq!(status["dns"]["resolver"]["state"], "off", "{status}");
    hub.stop().await;
    assert_eq!(calls(dir.path()), Vec::<String>::new());
}
