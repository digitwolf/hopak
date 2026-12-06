//! The internet exit in the agent's status (DESIGN.md section 9.2, decision-log row 138): a hub without
//! devices, on paused time and a fixed wall clock, whose roster grants its spoke the exit, with the uplinks
//! a test gives. What `status` shows of the exit spokes and their uplinks, that a gateway without an exit
//! spoke reads none, that the uplinks are taken again at each build, and that the forwarding lists stay
//! those of a gateway without the exit.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::fs;
use std::time::Duration;

use common::{HUB, PHONE, T0, authority, identity, mesh, node, psk, roster_with_exit};
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};
use hopak_proto::{Roles, Roster, Ula, WallTime};
use hopak_trust::{Batch, IdentitySecretKey};
use hopakd::record::Ports;
use hopakd::{Agent, AgentConfig, AgentFiles, LocalAnchor, LocalCall, StateDir, WallClock, cache};
use prost::Message as _;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// Another gateway's node id.
const GW2: u16 = 6;

/// The flags a gateway wants, with or without an exit spoke: those of its own two interfaces.
const GATEWAY_FLAGS: [&str; 4] = [
    "net.ipv4.conf.hpk0.forwarding",
    "net.ipv4.conf.hpk-gw0.forwarding",
    "net.ipv6.conf.hpk0.force_forwarding",
    "net.ipv6.conf.hpk-gw0.force_forwarding",
];

/// The `exit` object of a node that has no exit spoke and drives no devices: nothing is read.
fn no_exit() -> Value {
    json!({
        "spokes": [],
        "uplinks": null,
        "uplinks_from": null,
        "uplinks_error": null,
        "flags": null,
    })
}

/// The `exit` object of the hub with the phone as its exit spoke and `uplinks` given, without devices.
fn phone_exit(uplinks: &[&str]) -> Value {
    json!({
        "spokes": [{
            "node_id": PHONE,
            "name": "phone-stock",
            "v4": "100.80.7.20",
            "v6": Ula::from_mesh_id(&mesh()).app(node(PHONE)).to_string(),
        }],
        "uplinks": uplinks,
        "uplinks_from": "given",
        "uplinks_error": null,
        "flags": null,
    })
}

/// Roster `serial` with the phone granted the exit, as a spoke of `GW2`, a second gateway, not of the hub.
fn roster_of_another_gateway(serial: u64) -> Roster {
    let mut message = wire::Roster::decode(roster_with_exit(serial, true).payload()).unwrap();
    message.members.push(wire::Member {
        node_id: GW2.into(),
        name: "gw2".into(),
        identity_pub: IdentitySecretKey::from_bytes(&[0xB6; 32]).public_key().to_wire(),
        roles: Roles::GATEWAY.bits(),
        ..wire::Member::default()
    });
    message.spokes[0].gateway = GW2.into();
    Roster::from_payload(encode_payload(&message).unwrap()).unwrap()
}

/// Roster `serial` that lists `GW2` alone: the hub is no member, and the phone, a spoke of the hub, is gone
/// with it.
fn roster_without_the_hub(serial: u64) -> Roster {
    let mut message = wire::Roster::decode(roster_of_another_gateway(serial).payload()).unwrap();
    message.members.retain(|member| member.node_id == u32::from(GW2));
    message.spokes.clear();
    Roster::from_payload(encode_payload(&message).unwrap()).unwrap()
}

/// The hub, node 1, running without devices.
struct Hub {
    calls: mpsc::Sender<LocalCall>,
    stop: watch::Sender<bool>,
    driver: JoinHandle<Agent>,
    _dir: tempfile::TempDir,
}

impl Hub {
    /// The hub with `roster` and its own record in its cache, given the uplinks `uplinks` holds if any. Its
    /// wall clock stands at `T0 + 100`; no coordinator listens on its socket.
    fn start(roster: &Roster, uplinks: Option<watch::Receiver<Vec<String>>>) -> Self {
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
        if let Some(uplinks) = uplinks {
            agent = agent.with_uplinks(uplinks);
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

    /// Hands the hub the phone's preshared key, as `hopak admin device add` does, and returns the answer.
    async fn hand_psk(&self) -> Reply {
        let spoke = wire::SpokePsk {
            node_id: PHONE.into(),
            psk: psk().expose_bytes().to_vec(),
        };
        self.request(Req::SpokePsk(spoke)).await
    }

    /// Submits `roster`, signed by the authority, and waits for its answer.
    async fn submit(&self, roster: &Roster) {
        let roster = Some(authority().sign(roster).into_wire());
        let reply = self
            .request(Req::SubmitRoster(wire::SubmitRoster { roster }))
            .await;
        assert!(matches!(reply, Reply::Ack(_)), "{reply:?}");
    }

    async fn stop(self) {
        self.stop.send_replace(true);
        self.driver.await.unwrap();
    }
}

/// The spoke entry of the phone in `status`.
fn phone(status: &Value) -> &Value {
    let spokes = status["spokes"].as_array().unwrap();
    spokes
        .iter()
        .find(|spoke| spoke["node_id"] == PHONE)
        .unwrap_or_else(|| panic!("the phone is listed: {status}"))
}

/// A hub whose roster grants its spoke the exit shows the spoke and the uplinks it was given once the spoke
/// is installed, and nothing before or after the grant; the forwarding lists stay the four flags of its own
/// interfaces throughout (DESIGN.md section 9.2).
#[tokio::test(start_paused = true)]
async fn a_hub_shows_its_exit_spoke_and_its_uplinks_while_the_grant_holds_and_keeps_its_forwarding_lists() {
    let (_uplinks, given) = watch::channel(vec!["eth0".to_owned()]);
    let hub = Hub::start(&roster_with_exit(2, true), Some(given));
    let status = hub.status().await;
    assert_eq!(status["netmap"]["built"], true, "{status}");
    // The grant alone is no exit spoke: the hub holds no key of the phone, which is not installed.
    assert_eq!(status["exit"], no_exit(), "{status}");
    let entry = phone(&status);
    assert_eq!(entry["exit"], true, "{status}");
    assert_eq!(entry["gateway"], HUB, "{status}");
    assert_eq!(entry["gateway_name"], "hub", "{status}");
    assert_eq!(entry["installed"], false, "{status}");
    assert_eq!(status["forwarding"]["wanted"], json!(GATEWAY_FLAGS), "{status}");
    let forwarding = status["forwarding"].clone();

    let reply = hub.hand_psk().await;
    assert!(matches!(reply, Reply::Ack(_)), "{reply:?}");
    let status = hub.status().await;
    assert_eq!(phone(&status)["installed"], true, "{status}");
    assert_eq!(status["exit"], phone_exit(&["eth0"]), "{status}");
    assert_eq!(
        status["forwarding"], forwarding,
        "the exit's flag is not here: {status}"
    );

    // The grant taken away: no exit spoke, so nothing is read, and the lists are as before.
    hub.submit(&roster_with_exit(3, false)).await;
    let status = hub.status().await;
    assert_eq!(status["roster"]["serial"], 3, "{status}");
    assert_eq!(phone(&status)["exit"], false, "{status}");
    assert_eq!(phone(&status)["installed"], true, "{status}");
    assert_eq!(status["exit"], no_exit(), "{status}");
    assert_eq!(status["forwarding"], forwarding, "{status}");

    // Granted again: the same exit as before.
    hub.submit(&roster_with_exit(4, true)).await;
    let status = hub.status().await;
    assert_eq!(status["roster"]["serial"], 4, "{status}");
    assert_eq!(status["exit"], phone_exit(&["eth0"]), "{status}");
    assert_eq!(status["forwarding"], forwarding, "{status}");
    hub.stop().await;
}

/// There is no route monitor (ISSUES #81): the uplinks are taken again at each build of a netmap with an
/// exit spoke, at least every 60 s, so a moved default route is followed within a minute. No default route
/// is no uplink, and a name the exit does not take is left out.
#[tokio::test(start_paused = true)]
async fn the_uplinks_are_taken_again_at_each_build_so_a_moved_route_is_followed_within_a_minute() {
    let (uplinks, given) = watch::channel(vec!["eth0".to_owned()]);
    let hub = Hub::start(&roster_with_exit(2, true), Some(given));
    let reply = hub.hand_psk().await;
    assert!(matches!(reply, Reply::Ack(_)), "{reply:?}");
    let status = hub.status().await;
    assert_eq!(status["exit"], phone_exit(&["eth0"]), "{status}");

    // The route moves to a second interface beside the first, named twice: until the next build the hub
    // holds the names it took, then the new ones, in rising order and once each.
    uplinks.send_replace(vec!["wlan0".to_owned(), "eth0".to_owned(), "wlan0".to_owned()]);
    tokio::time::sleep(Duration::from_secs(30)).await;
    let status = hub.status().await;
    assert_eq!(status["exit"], phone_exit(&["eth0"]), "{status}");
    tokio::time::sleep(Duration::from_secs(31)).await;
    let status = hub.status().await;
    assert_eq!(status["exit"], phone_exit(&["eth0", "wlan0"]), "{status}");

    // No default route: no uplink, which is no error.
    uplinks.send_replace(Vec::new());
    tokio::time::sleep(Duration::from_secs(61)).await;
    let status = hub.status().await;
    assert_eq!(status["exit"], phone_exit(&[]), "{status}");

    // A name that cannot be an uplink is left out; the others stand.
    uplinks.send_replace(vec!["eth0".to_owned(), "hpk0".to_owned(), "bad/name".to_owned()]);
    tokio::time::sleep(Duration::from_secs(61)).await;
    let status = hub.status().await;
    assert_eq!(status["exit"], phone_exit(&["eth0"]), "{status}");
    hub.stop().await;
}

/// The grant is acted on by the spoke's gateway alone (DESIGN.md section 9.2): a hub whose roster grants
/// the exit to a spoke of another gateway shows the grant in the roster's spoke and has no exit of its own,
/// so it reads nothing and its forwarding lists are those of a gateway.
#[tokio::test(start_paused = true)]
async fn a_grant_to_a_spoke_of_another_gateway_changes_nothing_on_this_one() {
    let (_uplinks, given) = watch::channel(vec!["eth0".to_owned()]);
    let hub = Hub::start(&roster_of_another_gateway(2), Some(given));
    let reply = hub.hand_psk().await;
    assert!(
        matches!(reply, Reply::Notice(_)),
        "another gateway's key: {reply:?}"
    );
    let status = hub.status().await;
    assert_eq!(status["netmap"]["built"], true, "{status}");
    let entry = phone(&status);
    assert_eq!(entry["exit"], true, "{status}");
    assert_eq!(entry["gateway"], GW2, "{status}");
    assert_eq!(entry["gateway_name"], "gw2", "{status}");
    assert_eq!(entry["installed"], false, "{status}");
    assert_eq!(status["exit"], no_exit(), "{status}");
    assert_eq!(status["forwarding"]["wanted"], json!(GATEWAY_FLAGS), "{status}");
    hub.stop().await;
}

/// An agent that drives no devices and was given no uplinks has no way to know them: its exit spoke is
/// shown, and the uplinks are null, not an empty list, which would say there is no default route.
#[tokio::test(start_paused = true)]
async fn an_agent_that_can_read_no_uplinks_shows_its_exit_spoke_with_the_uplinks_unknown() {
    let hub = Hub::start(&roster_with_exit(2, true), None);
    let reply = hub.hand_psk().await;
    assert!(matches!(reply, Reply::Ack(_)), "{reply:?}");
    let status = hub.status().await;
    let mut expected = phone_exit(&[]);
    expected["uplinks"] = Value::Null;
    expected["uplinks_from"] = Value::Null;
    assert_eq!(status["exit"], expected, "{status}");
    hub.stop().await;
}

/// A hub that a roster leaves out is no member (DESIGN.md section 12.2): it holds no netmap, so it has no
/// exit spoke, shows no uplinks and reads none.
#[tokio::test(start_paused = true)]
async fn a_hub_that_is_no_member_any_more_has_no_exit_and_shows_no_uplinks() {
    let (_uplinks, given) = watch::channel(vec!["eth0".to_owned()]);
    let hub = Hub::start(&roster_with_exit(2, true), Some(given));
    let reply = hub.hand_psk().await;
    assert!(matches!(reply, Reply::Ack(_)), "{reply:?}");
    let status = hub.status().await;
    assert_eq!(status["exit"], phone_exit(&["eth0"]), "{status}");

    hub.submit(&roster_without_the_hub(3)).await;
    let status = hub.status().await;
    assert_eq!(status["roster"]["serial"], 3, "{status}");
    assert_eq!(status["netmap"]["built"], false, "{status}");
    assert_eq!(status["exit"], no_exit(), "{status}");
    hub.stop().await;
}
