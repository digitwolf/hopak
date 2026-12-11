//! The in-process simulation of the join (DESIGN.md sections 3.4, 4.2, 4.6, 13.6 and 14; decision-log rows
//! 103, 106, 107 and 114 to 117) and of the internet exit (sections 9.1 and 9.2, row 138): the real command
//! line, two real agents and the real coordinator, which had each been tested against stand-ins of the
//! others, meet on one paused clock and one seed. The hub runs the coordinator and an agent without devices;
//! the newcomer `box2` runs an agent without devices whose TCP control streams cross a simulated network that
//! lets through what both WireGuard devices would, by the plans the two agents show in their status, with
//! WireGuard's handshake pacing, and that refuses them while the coordinator holds no listener
//! (`sim/net.rs`). The two agents also gossip and sync with each other: their in-band sockets and sync ports
//! sit on a simulated peer network judged the same way (`sim/peers.rs`, DESIGN.md sections 4.3 and 10.3,
//! decision-log rows 129 to 131). `hopak admin init`, `admin invite`, `join`, `admin confirm`,
//! `admin device add` (also with `--exit`), `admin device exit` and `admin revoke` run in process, as the
//! owner would type them. Each agent is given its uplinks, the interfaces of a default route it has none to
//! read from, and reads them only while it plans an exit.
//!
//! Every scenario runs three times: twice with one seed, whose traces must agree byte for byte, keys,
//! fingerprints and wall-clock times included, and once with another seed, which changes the keys and,
//! where a back-off or a handshake retransmission is on the path, the jitter, and nothing else. Each
//! asserts what the owner and the hosts can observe: the agents' status, the exit and the output of the
//! commands, the coordinator's store and the hub's netmap. The scenarios are the happy path; a late
//! confirmation, within the coordinator's 24 h and after them; a confirmation in the coordinator's last
//! minute that reaches a newcomer offline until minutes before its own deadline; a confirmation while the
//! newcomer is off, which it finds in its last call when it boots an hour past its deadline; the
//! coordinator restarted before the `Enrol`, between the `Ack` and the confirmation, and right after it;
//! the newcomer's agent restarted before its `Ack`, with and without the token again, after it, and before
//! any `Enrol`; a lost `Ack` and a quick confirmation; a lapse before any `Enrol`; a wrong fingerprint; a
//! rival redemption; a revoked invite; a coordinator that forges rosters; a revocation the coordinator
//! acknowledges and forwards to nobody, which reaches box2 from the hub's agent by gossip and peer sync
//! within 60 s (M2 exit criterion 7); and a box2 whose side claims a roster it cannot deliver, which makes
//! the hub's agent sync a few times and no more, also when it takes each claim back while the sync it
//! caused runs; and the internet exit, where a device added with `--exit` gets a configuration that routes
//! everything into the tunnel and one added without it never becomes an exit, the hub, its gateway, alone
//! plans the exit, through uplinks that follow a moved default route within a tick, and `device exit off`
//! and `on` withdraw and grant it again without changing a peer, while either one, given the value the
//! roster holds, signs nothing. A join that nothing confirmed
//! (too late, restarted before any `Enrol`, revoked) reaches its deadline, the lapse plus the coordinator's
//! 24 h and an hour for the clocks, and, since its agent cannot tell that nobody confirmed it, fails at the
//! end of a last call of five minutes of attempts (row 120); the scenarios reach it by stepping every wall
//! clock to 150 s before the deadline, no whole number of the agent's 60 s ticks, and time both seconds by
//! the test's clock. The 12 s of row 103, from the confirming roster to a member session,
//! is measured on the happy path, the three coordinator restarts and the lost `Ack`. A restarted
//! coordinator serves the newcomer only once the hub's agent has connected to it, which stands for the
//! hand-over of the control listener (row 104): the hand-over itself is not played here
//! (`bin/hopakd/tests/handover.rs` covers it).
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_in_result,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

#[path = "sim/clock.rs"]
mod clock;
#[path = "sim/liar.rs"]
mod liar;
#[path = "sim/net.rs"]
mod net;
#[path = "sim/node.rs"]
mod node;
#[path = "sim/peers.rs"]
mod peers;
#[path = "sim/rival.rs"]
mod rival;
#[path = "sim/seed.rs"]
mod seed;
#[path = "sim/trace.rs"]
mod trace;
#[path = "sim/world.rs"]
mod world;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};
use std::time::Duration;

use hopak::coord::CoordClient;
use hopak::roster::Base;
use hopak_proto::frame;
use hopak_proto::wire::{self, envelope::Msg, local_reply::Reply, local_request::Req};
use hopak_proto::{JoinToken, MeshId, NodeId, Ula, WallTime};
use hopak_trust::{
    Anchor, AuthoritySecretKey, Batch, EnrolFingerprint, IdentitySecretKey, Passphrase, TrustState,
};
use hopakd::REDEMPTION_HOLD;
use serde_json::Value;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::net::{AckLoss, PeerKind, REKEY_JITTER_MS, REKEY_TIMEOUT_MS};
use crate::node::{UPLINK, WATCH_MS};
use crate::seed::Drawer;
use crate::trace::{Event, Output, render, render_commands, render_shape};
use crate::world::{CONTROL_PORT, NAME, Options, STEP, World, holds_address, peers_of, within, within_for};

/// The seed of the runs that must agree.
const SEED: u64 = 0x5EED_0103;
/// The seed of the run that must differ in its keys, and in its jitter alone besides.
const OTHER_SEED: u64 = 0x0DD5_EED5;
/// From the confirming roster to a member session, at most (decision-log row 103: "about 10 s").
const SWITCH_BOUND_MS: u64 = 12_000;
/// How long the owner takes to compare the fingerprint `hopak join` printed with the one `invite` showed:
/// several of the enrolment stream's 2 s pings.
const OWNER_COMPARES: Duration = Duration::from_secs(30);
/// How often the watch reads box2's status during a wait of many minutes.
const WATCH_SLOW_MS: u64 = 1000;
/// Where the runs write their traces when asked: `HOPAK_SIM_TRACE=<dir> cargo test -p hopak --test sim`,
/// one file for each scenario and seed.
const TRACE_DIR: &str = "HOPAK_SIM_TRACE";
/// The passphrase of the rig's authority key (`common::Rig`).
const PASSPHRASE: &[u8] = b"a passphrase for the test";
/// How long before box2's join deadline a scenario that waits for it steps the clocks to: more than two of
/// the agent's ticks, and no whole number of them, so that only the agent's wakes at the deadline and at the
/// end of its last call put the failure where it is due.
const DEADLINE_LEAD: u64 = 150;
/// The last call of a join that the owner may have confirmed: five minutes of attempts past its deadline
/// (DESIGN.md section 3.4, row 120), the design's number rather than the agent's constant.
const LAST_CALL_S: u64 = 300;
/// One tick of the agent: its rebuild, at least once a minute (`hopakd`'s `REBUILD_INTERVAL`).
const AGENT_TICK_S: u64 = 60;
/// The hour the agent gives the clocks after the coordinator's hold before it fails a join (DESIGN.md
/// section 3.4, row 120).
const JOIN_MARGIN_S: u64 = 3600;

/// What a run observed.
struct Run {
    trace: Vec<Event>,
    /// From the confirming roster's signature to the first status of box2 as a member with a stream, where
    /// the scenario has one.
    switch_ms: Option<u64>,
}

/// What a run of another seed may change besides keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Other {
    /// Nothing: no back-off and no handshake retransmission is on the path, so the shape of the trace, times
    /// included, is the same.
    KeysOnly,
    /// The jitter of a back-off or of a handshake retransmission on the path, and with it the times and the
    /// attempts that follow.
    KeysAndJitter,
}

/// Runs `scenario` twice with [`SEED`] and once with [`OTHER_SEED`], each on a runtime of its own, and
/// checks the three traces against each other. The first run of each seed.
fn check<F, Fut>(name: &str, other: Other, scenario: F) -> [Run; 2]
where
    F: Fn(u64) -> Fut,
    Fut: Future<Output = Run>,
{
    let first = run(&scenario, SEED);
    let second = run(&scenario, SEED);
    let third = run(&scenario, OTHER_SEED);
    if let Ok(dir) = std::env::var(TRACE_DIR) {
        for (seed, run) in [(SEED, &first), (OTHER_SEED, &third)] {
            let path = std::path::Path::new(&dir).join(format!("{name}-{seed:x}.txt"));
            std::fs::write(path, render(&run.trace)).unwrap();
        }
    }
    same(&first.trace, &second.trace, render);
    assert_eq!(first.switch_ms, second.switch_ms);
    assert_ne!(
        render(&first.trace),
        render(&third.trace),
        "another seed, the same keys"
    );
    match other {
        Other::KeysOnly => same(&first.trace, &third.trace, render_shape),
        Other::KeysAndJitter => same(&first.trace, &third.trace, render_commands),
    }
    [first, third]
}

/// Fails with the two renderings from the first event at which they part, unless they are equal.
fn same(one: &[Event], two: &[Event], rendering: fn(&[Event]) -> String) {
    let (left, right) = (rendering(one), rendering(two));
    if left == right {
        return;
    }
    let at = left
        .lines()
        .zip(right.lines())
        .position(|(one, two)| one != two)
        .unwrap_or(left.lines().count().min(right.lines().count()));
    let tail = |text: &str| {
        text.lines()
            .skip(at.saturating_sub(3))
            .take(40)
            .collect::<Vec<_>>()
            .join("\n")
    };
    panic!(
        "the runs part at line {at}\n--- one:\n{}\n--- other:\n{}",
        tail(&left),
        tail(&right)
    );
}

/// One run of `scenario` with `seed` on a runtime of its own: current-thread, its clock paused from the
/// start.
fn run<F, Fut>(scenario: &F, seed: u64) -> Run
where
    F: Fn(u64) -> Fut,
    Fut: Future<Output = Run>,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    // The commands of the join are not `Send`: they run as local tasks of the run's one thread.
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, scenario(seed))
}

/// The first steps of a join: the invite, box2's agent and `hopak join`, up to the fingerprint it printed.
struct Joining {
    token: Zeroizing<String>,
    parsed: JoinToken,
    invite_out: Output,
    invite: JoinHandle<anyhow::Result<()>>,
    fingerprint: String,
    join_out: Output,
    join: JoinHandle<anyhow::Result<()>>,
}

impl Joining {
    /// `admin invite box2 --expires <expires>`, box2's agent, and `hopak join` on box2. `before` runs once
    /// box2's agent runs and before join hands it the token: a fault of the network.
    async fn begin(world: &mut World, expires: &str, before: impl FnOnce(&World)) -> Self {
        let (invite_out, invite) = world.invite(expires);
        let token = within("the token line", invite_out.token()).await;
        let parsed: JoinToken = token.parse().unwrap();
        world.newcomer(&parsed).await;
        before(world);
        let (fingerprint, join_out, join) = world.join(&token, "join").await;
        Self {
            token,
            parsed,
            invite_out,
            invite,
            fingerprint,
            join_out,
            join,
        }
    }

    /// The invite ends once it has shown the redemption, with the fingerprint join printed.
    async fn redeemed(&mut self) {
        let invite = std::mem::replace(&mut self.invite, tokio::task::spawn_local(async { Ok(()) }));
        ended(&self.invite_out, invite, STEP)
            .await
            .unwrap_or_else(|error| panic!("invite failed: {error:#}\n{}", self.invite_out.text()));
        let shown = self.invite_out.text();
        assert!(
            shown.contains(&format!("enrolment fingerprint: {}\n", self.fingerprint)),
            "invite shows another fingerprint than join's {}:\n{shown}",
            self.fingerprint
        );
    }

    /// The invite and join steps up to box2 waiting for its confirmation on its enrolment stream.
    async fn waiting(world: &mut World, expires: &str) -> Self {
        let mut joining = Self::begin(world, expires, |_| {}).await;
        joining.redeemed().await;
        within(
            "waiting",
            joining.join_out.line("enrolment: waiting_for_confirmation"),
        )
        .await;
        check_waiting(world).await;
        joining
    }

    /// When the invite lapses.
    fn not_after(&self) -> WallTime {
        self.parsed.not_after()
    }

    /// When box2's agent gives the join up unless a roster lists it first: the lapse, the coordinator's
    /// hold and the hour for the clocks, from the coordinator's constant and the design's number, not from
    /// the agent's function, so that the scenarios hold the agent to them.
    fn deadline(&self) -> WallTime {
        let wait = hopak_coord::REDEMPTION_HOLD.as_secs() + JOIN_MARGIN_S;
        self.not_after().checked_add_secs(wait).unwrap()
    }

    /// `hopak join` ends with exit status 0 and says the node joined.
    async fn joined(self, world: World) -> Vec<Event> {
        let Self {
            token,
            join,
            join_out,
            ..
        } = self;
        ended(&join_out, join, STEP)
            .await
            .unwrap_or_else(|error| panic!("join failed: {error:#}\n{}", join_out.text()));
        let joined = join_out.text();
        assert!(joined.contains("joined: node 2 of mesh"), "{joined}");
        check_member(&world).await;
        world.finish(&token).await
    }
}

/// Waits within `limit` for `task`, the command whose output is `output`, which records how it ended.
async fn ended(output: &Output, task: JoinHandle<anyhow::Result<()>>, limit: Duration) -> anyhow::Result<()> {
    let what = format!("the command that printed:\n{}", output.text());
    within_for(&what, limit, task).await.unwrap()
}

/// Sleeps until the wall clock reads `at` or later.
async fn until(world: &World, at: WallTime) {
    let now = world.clock.now();
    if let Some(wait) = at.secs_since(now) {
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

/// Waits until box2's status `matches`, looking every 100 ms, for at most `limit`.
async fn box2_until(world: &World, what: &str, limit: Duration, matches: impl Fn(&Value) -> bool) -> Value {
    within_for(what, limit, async {
        loop {
            let status = world.box2().status().await;
            if matches(&status) {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(WATCH_MS)).await;
        }
    })
    .await
}

/// The enrolment's state and key in use in a status.
fn enrolment(status: &Value) -> (&str, &str) {
    let enrolment = &status["enrolment"];
    (
        enrolment["state"].as_str().unwrap_or("-"),
        enrolment["key_in_use"].as_str().unwrap_or("-"),
    )
}

/// `admin confirm box2 --fingerprint <fingerprint>`, which must sign roster 3; and the time from that
/// roster to box2's first status as a member with a stream.
async fn confirmed(world: &World, fingerprint: &str) -> (Output, u64) {
    let (output, done) = world.confirm(fingerprint).await;
    done.unwrap_or_else(|error| panic!("confirm failed: {error:#}\n{}", output.text()));
    let signed = output
        .written_at("signed: roster")
        .unwrap_or_else(|| panic!("confirm signed no roster:\n{}", output.text()));
    let member = within("box2 as a member", async {
        loop {
            let member = world.trace.first_after(signed, |what| {
                what.starts_with("box2: enrolment member") && what.contains("; stream up;")
            });
            if let Some(member) = member {
                return member;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    (output, member - signed)
}

/// box2's bootstrap tunnel as its status shows it (DESIGN.md section 3.4, row 117): `hpk0` with `key` in
/// use and box2's app address, and one peer, the hub: its mesh key, the coordinator host's app /128 alone,
/// the hub's `hpk0` endpoint on its LAN and a keepalive of 25 s. The expected values come from the hub and
/// the token, not from box2.
async fn check_bootstrap(world: &World, status: &Value, key: &str) {
    let box2 = world.box2();
    let bootstrap = &status["bootstrap"];
    assert_eq!(bootstrap["device"], "hpk0", "{status}");
    assert_eq!(bootstrap["key_in_use"], key, "{status}");
    assert_eq!(bootstrap["address"], box2.invited.app.to_string(), "{status}");
    let hub = world.hub.status().await;
    let peer = &bootstrap["peer"];
    assert_eq!(peer["key"], hub["node"]["mesh_key"], "{status}");
    assert_eq!(
        peer["allowed_ips"],
        serde_json::json!([format!("{}/128", box2.invited.host)]),
        "{status}"
    );
    assert_eq!(
        peer["endpoint"],
        world.hub_endpoint().await.to_string(),
        "{status}"
    );
    assert_eq!(peer["keepalive_s"], 25, "{status}");
    assert_eq!(
        bootstrap["route"],
        format!("{}/128", box2.invited.host),
        "{status}"
    );
}

/// Before the confirmation: box2 waits on its enrolment stream with the invite's key through its bootstrap
/// tunnel, and the hub has it as an invite peer only.
async fn check_waiting(world: &World) {
    let box2 = world.box2();
    let waiting = box2.status().await;
    assert_eq!(
        enrolment(&waiting),
        ("waiting_for_confirmation", "invite"),
        "{waiting}"
    );
    assert_eq!(waiting["coordinator"]["transport"], "tcp", "{waiting}");
    assert_eq!(waiting["coordinator"]["connected"], true, "{waiting}");
    check_bootstrap(world, &waiting, "invite").await;
    let status = world.hub.status().await;
    let peers = peers_of(&status, box2.invited.node);
    assert_eq!(peers.len(), 1, "{status}");
    assert_eq!(peers[0]["kind"], "invite", "{status}");
    // The invite's peer carries its name, for a dashboard's confirm and withdraw (row 140).
    assert_eq!(peers[0]["name"], NAME, "{status}");
    assert_eq!(peers[0]["key"], box2.invited.invite_key.to_string(), "{status}");
    assert!(holds_address(peers[0], box2.invited.app), "{status}");
}

/// After the join: box2 is a member, holds the hub as a peer, and the hub holds box2's mesh key as a member
/// peer; the coordinator's store holds box2 and its first record; and box2's last attempt crossed with its
/// mesh key through its member peer, every attempt from its app address to the hub's control port.
async fn check_member(world: &World) {
    let box2 = world.box2();
    let status = box2.status().await;
    assert_eq!(enrolment(&status), ("member", "mesh"), "{status}");
    assert_eq!(status["coordinator"]["connected"], true, "{status}");
    assert_eq!(status["node"]["name"], NAME, "{status}");
    // The invite's keys are gone, and so is the bootstrap tunnel: the netmap has the hub (row 103).
    assert_eq!(status["enrolment"]["seed_held"], false, "{status}");
    assert_eq!(status["bootstrap"], Value::Null, "{status}");
    let mesh_key = status["node"]["mesh_key"].as_str().unwrap().to_owned();
    let identity = status["node"]["identity"].as_str().unwrap().to_owned();

    let hub_status = world.hub.status().await;
    let peers = peers_of(&hub_status, box2.invited.node);
    assert_eq!(peers.len(), 1, "{hub_status}");
    assert_eq!(peers[0]["kind"], "member", "{hub_status}");
    assert_eq!(peers[0]["key"], mesh_key.as_str(), "{hub_status}");
    assert!(holds_address(peers[0], box2.invited.app), "{hub_status}");
    let to_hub = peers_of(&status, NodeId::try_from(1_u16).unwrap());
    assert_eq!(to_hub.len(), 1, "{status}");
    assert_eq!(to_hub[0]["kind"], "member", "{status}");
    assert_eq!(to_hub[0]["key"], hub_status["node"]["mesh_key"], "{status}");
    // Each side sees the other's roles, as the other's own status writes them (row 140).
    assert_eq!(to_hub[0]["roles"], hub_status["node"]["roles"], "{status}");
    assert_eq!(peers[0]["roles"], status["node"]["roles"], "{hub_status}");

    let snapshot = world.coord.as_ref().unwrap().snapshot();
    let state = snapshot.state().unwrap();
    let stored = state.member(box2.invited.node).unwrap();
    assert_eq!(stored.identity_key().to_string(), identity);
    let record = state.record(box2.invited.node).unwrap();
    assert_eq!(record.object().wg_key().to_string(), mesh_key);

    let attempts = box2.net.attempts();
    let last = attempts.last().unwrap();
    assert_eq!(last.key.to_string(), mesh_key, "{attempts:?}");
    assert_eq!(last.through, Some(PeerKind::Member), "{attempts:?}");
    let to = SocketAddrV6::new(box2.invited.host, CONTROL_PORT, 0, 0);
    for attempt in &attempts {
        assert_eq!(attempt.source, box2.invited.app, "{attempts:?}");
        assert_eq!(attempt.destination, to, "{attempts:?}");
    }
}

/// The redemptions the coordinator holds, as it pushes them on `admin.sock` within 3 s: the node id each
/// names. The payload is read without its signature checked: this is the test looking into the store.
async fn held_redemptions(world: &World) -> Vec<u64> {
    let snapshot = world.coord.as_ref().unwrap().snapshot();
    let mesh: MeshId = snapshot.mesh_id().unwrap();
    let mut coord = CoordClient::connect(&world.rig.paths.coord_socket).await.unwrap();
    coord
        .send(Msg::Hello(wire::Hello {
            cap: hopakd::record::CAP,
            mesh_id: mesh.into(),
            node_id: 0,
            heads: None,
            nonce_c: Vec::new(),
        }))
        .await
        .unwrap();
    let mut nodes = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while let Ok(received) = tokio::time::timeout_at(deadline, coord.receive()).await {
        if let Msg::Enrol(enrol) = received.unwrap() {
            let payload = enrol.redemption.unwrap().payload;
            let redemption: wire::Redemption = prost::Message::decode(payload.as_slice()).unwrap();
            nodes.push(u64::from(redemption.node_id));
        }
    }
    nodes
}

/// The serials of the roster the hub's agent holds and the coordinator's store holds.
async fn serials(world: &World) -> (u64, u64) {
    (world.hub_serial().await, world.coordinator_serial())
}

/// Moves every wall clock on to `secs` before `at`, `why`, as a day of waiting would, and says so in the
/// trace.
fn step_to_before(world: &World, at: WallTime, secs: u64, why: &str) {
    let step = at
        .secs_since(world.clock.now())
        .unwrap()
        .checked_sub(secs)
        .unwrap();
    world.clock.step(step);
    let to = if secs == 0 {
        why.to_owned()
    } else {
        format!("{secs} s before {why}")
    };
    world
        .trace
        .record(format!("clock: every wall clock steps {step} s on, to {to}"));
}

/// box2's join, past its deadline (DESIGN.md section 3.4, row 120): every wall clock steps on to
/// [`DEADLINE_LEAD`] before `deadline`, where the join still runs, then paused time runs across it. box2's
/// agent cannot tell that nobody confirmed the join, so its last call starts at the deadline and its
/// attempts go on, with the mesh key, for [`LAST_CALL_S`]; then it fails. The agent wakes for both seconds
/// and stamps each within a second; the test's own clock, which polls every 100 ms, sees the failure
/// within a second of the second it was stamped at. box2 then holds the mesh key, no seed, no tunnel and
/// no stream. The second at which it failed.
async fn crosses_the_deadline(world: &World, deadline: WallTime) -> u64 {
    step_to_before(world, deadline, DEADLINE_LEAD, "box2's deadline");
    // Paused time at which the wall clock reads the deadline: the start of a whole second.
    let deadline_ms = (world.clock.elapsed_ms() / 1000 + DEADLINE_LEAD) * 1000;
    let attempts = world.box2().net.attempts().len();
    world.watch_every(WATCH_MS);
    let status = world.box2().status().await;
    let state = enrolment(&status).0;
    assert!(
        state == "enrolling" || state == "waiting_for_confirmation",
        "{status}"
    );
    let limit = Duration::from_secs(DEADLINE_LEAD + LAST_CALL_S + AGENT_TICK_S + 1);
    let status = box2_until(world, "box2 failed", limit, |status| {
        enrolment(status).0 == "failed"
    })
    .await;
    let seen_ms = world.clock.elapsed_ms();
    // The agent stamps the end of its last call within a second of its due second...
    let since = status["enrolment"]["since"].as_u64().unwrap();
    let stamped = since
        .checked_sub(deadline.as_secs() + LAST_CALL_S)
        .unwrap_or_else(|| panic!("failed before its last call ended: {status}"));
    assert!(
        stamped <= 1,
        "stamped {stamped} s after its last call ended: {status}"
    );
    // ...and the test sees it within a second of that second, by its own clock.
    let stamped_ms = deadline_ms + (LAST_CALL_S + stamped) * 1000;
    let late_ms = seen_ms
        .checked_sub(stamped_ms)
        .unwrap_or_else(|| panic!("seen {} ms before it was stamped: {status}", stamped_ms - seen_ms));
    assert!(late_ms < 1000, "seen {late_ms} ms after it was stamped: {status}");
    world.trace.record(format!(
        "box2: the join failed {stamped} s after its last call ended, seen {late_ms} ms later"
    ));
    let reason = status["enrolment"]["last_error"].as_str().unwrap();
    assert!(
        reason.starts_with(&format!("no roster confirmed the join by {deadline}")),
        "{status}"
    );
    assert!(
        reason.ends_with("nor in the 5 min of member attempts that followed"),
        "{status}"
    );
    // In its last call box2 went on trying, with its mesh key alone.
    let mesh_key = status["node"]["mesh_key"].as_str().unwrap();
    let last_call = deadline_ms..deadline_ms + LAST_CALL_S * 1000;
    let during: Vec<_> = world.box2().net.attempts()[attempts..]
        .iter()
        .filter(|attempt| last_call.contains(&attempt.at_ms))
        .map(|attempt| attempt.key.to_string())
        .collect();
    assert!(!during.is_empty(), "no attempt in the last call");
    assert!(during.iter().all(|key| key == mesh_key), "{during:?}");
    check_given_up(&status);
    since
}

/// A join that failed: the mesh key, no seed, no tunnel and no stream.
fn check_given_up(status: &Value) {
    assert_eq!(enrolment(status), ("failed", "mesh"), "{status}");
    assert_eq!(status["enrolment"]["seed_held"], false, "{status}");
    assert_eq!(status["bootstrap"], Value::Null, "{status}");
    assert_eq!(status["coordinator"]["connected"], false, "{status}");
}

/// After its failure box2 makes no attempt, also with a restart of its agent in between, and stays failed
/// at the time it failed.
async fn stays_given_up(world: &mut World, since: u64) {
    let attempts = world.box2().net.attempts().len();
    tokio::time::sleep(Duration::from_secs(120)).await;
    world.restart_box2().await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    let status = world.box2().status().await;
    check_given_up(&status);
    assert_eq!(status["enrolment"]["since"], since, "{status}");
    assert_eq!(world.box2().net.attempts().len(), attempts);
}

// 1. The happy path.

#[test]
fn a_newcomer_joins_through_the_real_cli_agents_and_coordinator() {
    bounded(&check("happy", Other::KeysOnly, happy));
}

async fn happy(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    // `admin init` signed roster 1 at the runner's clock: the run's start, not the system's.
    let status = world.hub.status().await;
    assert_eq!(status["roster"]["serial"], 1, "{status}");
    let issued = status["roster"]["issued_at"].as_u64().unwrap();
    assert!((world::START..world::START + 2).contains(&issued), "{status}");
    let joining = Joining::waiting(&mut world, "15m").await;
    // The owner compares the fingerprints. Meanwhile the enrolment stream lives on the coordinator's answers
    // to its pings: it ends after 8 s without a byte (row 103).
    tokio::time::sleep(OWNER_COMPARES).await;
    check_waiting(&world).await;
    let pong = world
        .trace
        .first(|what| what.starts_with("coord -> box2 #") && what.ends_with(": Pong"));
    assert!(pong.is_some(), "{}", render(&world.trace.events()));
    let (_, switch_ms) = confirmed(&world, &joining.fingerprint).await;
    // Every attempt crossed: the first with the invite's key through the invite peer.
    let attempts = world.box2().net.attempts();
    assert_eq!(attempts[0].key, world.box2().invited.invite_key, "{attempts:?}");
    assert_eq!(attempts[0].through, Some(PeerKind::Invite), "{attempts:?}");
    assert!(attempts.iter().all(|attempt| attempt.served), "{attempts:?}");
    let trace = joining.joined(world).await;
    Run {
        trace,
        switch_ms: Some(switch_ms),
    }
}

// 2. A late confirmation.

#[test]
fn a_redemption_is_confirmed_after_its_invite_lapsed_within_the_coordinators_hold() {
    check("late", Other::KeysAndJitter, late_confirmation);
}

async fn late_confirmation(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let joining = Joining::waiting(&mut world, "15m").await;
    // Five minutes past the lapse: the hub took the invite peer away at the lapse, and box2, which heard
    // nothing more, tries its mesh key alone.
    world.watch_every(WATCH_SLOW_MS);
    until(&world, joining.not_after().checked_add_secs(300).unwrap()).await;
    world.watch_every(WATCH_MS);
    let hub = world.hub.status().await;
    assert_eq!(peers_of(&hub, world.box2().invited.node).len(), 0, "{hub}");
    let status = world.box2().status().await;
    assert_eq!(
        enrolment(&status),
        ("waiting_for_confirmation", "mesh"),
        "{status}"
    );
    assert!(!joining.join.is_finished(), "{}", joining.join_out.text());
    // The redemption the coordinator took while the invite was open is confirmed late, and says so.
    let (output, switch_ms) = confirmed(&world, &joining.fingerprint).await;
    let text = output.text();
    assert!(text.contains("the invite lapsed at"), "{text}");
    assert!(text.contains("signed: roster 3"), "{text}");
    let trace = joining.joined(world).await;
    Run {
        trace,
        switch_ms: Some(switch_ms),
    }
}

#[test]
fn a_confirmation_after_the_coordinators_24_hours_signs_nothing_and_the_join_fails_after_its_last_call() {
    check("too-late", Other::KeysAndJitter, too_late);
}

async fn too_late(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let joining = Joining::waiting(&mut world, "15m").await;
    world.watch_every(WATCH_SLOW_MS);
    until(&world, joining.not_after().checked_add_secs(120).unwrap()).await;
    // A day later by every host's wall clock: past the coordinator's hold of an unconfirmed redemption, and
    // past the 24 hours that confirm counts from the lapse.
    world.clock.step(24 * 3600);
    world.trace.record("clock: every wall clock steps 24 h on");
    tokio::time::sleep(Duration::from_secs(120)).await;
    world.watch_every(WATCH_MS);
    assert_eq!(held_redemptions(&world).await, Vec::<u64>::new());
    let last_signed = hopak::authority::AdminDir::new(&world.rig.paths.admin_dir)
        .last_signed()
        .unwrap();
    let (output, done) = world.confirm(&joining.fingerprint).await;
    let error = format!("{:#}", done.expect_err("confirm refuses"));
    assert!(
        error.contains("it can no longer be redeemed"),
        "{error}\n{}",
        output.text()
    );
    // Nothing was signed: not here, not at the agent, not at the coordinator.
    assert_eq!(serials(&world).await, (2, 2));
    assert_eq!(
        hopak::authority::AdminDir::new(&world.rig.paths.admin_dir)
            .last_signed()
            .unwrap(),
        last_signed
    );
    // box2 cannot know that the coordinator dropped it: within the hour its agent gives the clocks, it and
    // join still wait.
    let status = world.box2().status().await;
    assert_eq!(
        enrolment(&status),
        ("waiting_for_confirmation", "mesh"),
        "{status}"
    );
    assert!(!joining.join.is_finished(), "{}", joining.join_out.text());
    world.trace.record(format!(
        "box2: after the coordinator's hold, enrolment {}",
        enrolment(&status).0
    ));
    // At its deadline the last call starts, and at its end the join fails (ISSUES #49); join says why.
    let deadline = joining.deadline();
    let since = crosses_the_deadline(&world, deadline).await;
    let failed = ended(&joining.join_out, joining.join, STEP).await;
    let error = format!("{:#}", failed.expect_err("join reports the failure"));
    assert!(
        error.contains(&format!(
            "the enrolment failed: no roster confirmed the join by {deadline}"
        )),
        "{error}"
    );
    stays_given_up(&mut world, since).await;
    let trace = world.finish(&joining.token).await;
    Run {
        trace,
        switch_ms: None,
    }
}

#[test]
fn a_confirmation_in_the_coordinators_last_minute_reaches_a_newcomer_offline_until_its_last_minutes() {
    check("last-minute", Other::KeysAndJitter, last_minute);
}

/// The corner of DESIGN.md section 3.4 (row 120): the owner confirms in the last minute of the
/// coordinator's hold while box2 is cut off, and box2 comes back only minutes before its own deadline, an
/// hour after the coordinator would have dropped the redemption. The confirmation settled the redemption,
/// so the hub holds box2 as a member, and box2, still waiting, becomes one: the hour the agent gives the
/// clocks covers it. An agent that gave up at the coordinator's 24 hours would have failed while cut off.
async fn last_minute(seed: u64) -> Run {
    // The agent's deadline counts from the coordinator's hold, which it does not link: the same value.
    assert_eq!(REDEMPTION_HOLD, hopak_coord::REDEMPTION_HOLD);
    let mut world = World::start(seed, Options::default()).await;
    let joining = Joining::waiting(&mut world, "15m").await;
    // The coordinator stored the redemption at its clock's now or a moment before, and drops it 24 hours
    // after that.
    let drop_at = world
        .clock
        .now()
        .checked_add_secs(hopak_coord::REDEMPTION_HOLD.as_secs())
        .unwrap();
    world.box2().net.cut(true);
    world.trace.record("net: box2 is cut off");
    world.watch_every(WATCH_SLOW_MS);
    // Its enrolment stream falls silent and ends, and its member attempts go nowhere: it backs off.
    tokio::time::sleep(Duration::from_secs(120)).await;
    step_to_before(&world, drop_at, 60, "the coordinator drops the redemption");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(held_redemptions(&world).await, [2]);
    let (output, done) = world.confirm(&joining.fingerprint).await;
    done.unwrap_or_else(|error| panic!("confirm failed: {error:#}\n{}", output.text()));
    let text = output.text();
    assert!(text.contains("the invite lapsed at"), "{text}");
    assert!(text.contains("signed: roster 3"), "{text}");
    // The confirmation settled the redemption: the coordinator stored box2's first record, from which the
    // hub builds box2's member peer.
    within("the hub's member peer for box2", async {
        loop {
            let hub = world.hub.status().await;
            let peers = peers_of(&hub, world.box2().invited.node);
            if peers.len() == 1 && peers[0]["kind"] == "member" {
                return;
            }
            tokio::time::sleep(Duration::from_millis(WATCH_MS)).await;
        }
    })
    .await;
    assert_eq!(held_redemptions(&world).await, Vec::<u64>::new());
    // Five minutes before box2's deadline, an hour after the coordinator's: box2 still waits, and so does
    // join.
    let deadline = joining.deadline();
    step_to_before(&world, deadline, 300, "box2's deadline");
    // A minute more cut off, past an agent tick, and box2 still waits, as join does.
    tokio::time::sleep(Duration::from_secs(AGENT_TICK_S)).await;
    let status = world.box2().status().await;
    assert_eq!(enrolment(&status).0, "waiting_for_confirmation", "{status}");
    assert!(!joining.join.is_finished(), "{}", joining.join_out.text());
    world.box2().net.cut(false);
    world.trace.record("net: box2 is back");
    world.watch_every(WATCH_MS);
    box2_until(&world, "box2 as a member", STEP, |status| {
        enrolment(status).0 == "member" && status["coordinator"]["connected"] == true
    })
    .await;
    let before = deadline.secs_since(world.clock.now()).unwrap();
    world
        .trace
        .record(format!("box2: a member {before} s before its deadline"));
    let trace = joining.joined(world).await;
    Run {
        trace,
        switch_ms: None,
    }
}

#[test]
fn a_newcomer_back_an_hour_past_its_deadline_finds_the_owners_confirmation_in_its_last_call() {
    check("back-late", Other::KeysAndJitter, back_late);
}

/// A confirmation the newcomer has not seen (DESIGN.md section 3.4, row 120): box2 is off from a minute
/// after its `Ack`; the owner confirms it 20 hours after the lapse, within the coordinator's hold; box2
/// boots an hour past its own deadline, and its network comes up a minute after its agent. The
/// confirmation settled the redemption, so the hub holds box2's member peer. box2's agent takes the join up
/// waiting, starts its last call at once, and a member attempt in it finds the peer and the roster that
/// lists it. An agent that failed the join at start, past its deadline, would leave a member that never
/// comes.
async fn back_late(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let joining = Joining::waiting(&mut world, "15m").await;
    world.box2().net.cut(true);
    world.trace.record("net: box2 is cut off, as a host that is off");
    world.watch_every(WATCH_SLOW_MS);
    tokio::time::sleep(Duration::from_secs(60)).await;
    let confirm_at = joining.not_after().checked_add_secs(20 * 3600).unwrap();
    step_to_before(&world, confirm_at, 0, "20 h after the lapse");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(held_redemptions(&world).await, [2]);
    let (output, done) = world.confirm(&joining.fingerprint).await;
    done.unwrap_or_else(|error| panic!("confirm failed: {error:#}\n{}", output.text()));
    let text = output.text();
    assert!(text.contains("the invite lapsed at"), "{text}");
    assert!(text.contains("signed: roster 3"), "{text}");
    within("the hub's member peer for box2", async {
        loop {
            let hub = world.hub.status().await;
            let peers = peers_of(&hub, world.box2().invited.node);
            if peers.len() == 1 && peers[0]["kind"] == "member" {
                return;
            }
            tokio::time::sleep(Duration::from_millis(WATCH_MS)).await;
        }
    })
    .await;
    assert_eq!(held_redemptions(&world).await, Vec::<u64>::new());
    // An hour past box2's deadline, box2 boots, still without a network.
    let deadline = joining.deadline();
    let back_at = deadline.checked_add_secs(3600).unwrap();
    step_to_before(&world, back_at, 0, "an hour past box2's deadline");
    world.restart_box2().await;
    let booted_ms = world.clock.elapsed_ms();
    let status = world.box2().status().await;
    assert_eq!(
        enrolment(&status),
        ("waiting_for_confirmation", "mesh"),
        "{status}"
    );
    // A minute later it still waits, in its last call, and so does join.
    tokio::time::sleep(Duration::from_secs(AGENT_TICK_S)).await;
    let status = world.box2().status().await;
    assert_eq!(enrolment(&status).0, "waiting_for_confirmation", "{status}");
    assert!(!joining.join.is_finished(), "{}", joining.join_out.text());
    world.box2().net.cut(false);
    world.trace.record("net: box2 is back");
    world.watch_every(WATCH_MS);
    let left = Duration::from_secs(LAST_CALL_S - AGENT_TICK_S);
    box2_until(&world, "box2 as a member", left, |status| {
        enrolment(status).0 == "member" && status["coordinator"]["connected"] == true
    })
    .await;
    let after = (world.clock.elapsed_ms() - booted_ms) / 1000;
    world.trace.record(format!(
        "box2: a member {after} s after it booted, within its last call"
    ));
    let trace = joining.joined(world).await;
    Run {
        trace,
        switch_ms: None,
    }
}

// 3. The coordinator restarted mid-join.

#[test]
fn the_join_completes_when_the_coordinator_restarts_before_the_enrol() {
    let run = check(
        "coord-before-enrol",
        Other::KeysAndJitter,
        coordinator_before_enrol,
    );
    bounded(&run);
}

async fn coordinator_before_enrol(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let (invite_out, invite) = world.invite("15m");
    let token = within("the token line", invite_out.token()).await;
    let parsed: JoinToken = token.parse().unwrap();
    // The coordinator stops once the invite is signed and handed over, before box2 enrols.
    world.stop_coordinator().await;
    world.newcomer(&parsed).await;
    let (fingerprint, join_out, join) = world.join(&token, "join").await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let refused = world
        .trace
        .count(|what| what.ends_with("refused, no coordinator listens"));
    assert!(refused > 0, "{}", render(&world.trace.events()));
    world.start_coordinator();
    let mut joining = Joining {
        token,
        parsed,
        invite_out,
        invite,
        fingerprint,
        join_out,
        join,
    };
    joining.redeemed().await;
    within(
        "waiting",
        joining.join_out.line("enrolment: waiting_for_confirmation"),
    )
    .await;
    check_waiting(&world).await;
    // The restarted coordinator took box2's first stream only once the hub's agent was back on it, as the
    // hand-over of the listener waits for that (row 104); the hub's agent returned after its back-off.
    let restarted = world.trace.first(|what| what == "coord: started again").unwrap();
    let listener = world
        .trace
        .first(|what| what.starts_with("net: box2 finds a listener"))
        .unwrap();
    let stream = world
        .trace
        .first(|what| what.starts_with("net: box2 connects through") && what.contains(": stream #"))
        .unwrap();
    assert!(
        restarted < listener && listener <= stream,
        "{}",
        render(&world.trace.events())
    );
    tokio::time::sleep(OWNER_COMPARES).await;
    let (_, switch_ms) = confirmed(&world, &joining.fingerprint).await;
    let trace = joining.joined(world).await;
    Run {
        trace,
        switch_ms: Some(switch_ms),
    }
}

#[test]
fn the_join_completes_when_the_coordinator_restarts_between_the_ack_and_the_confirmation() {
    bounded(&check(
        "coord-after-ack",
        Other::KeysAndJitter,
        coordinator_after_ack,
    ));
}

async fn coordinator_after_ack(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let joining = Joining::waiting(&mut world, "15m").await;
    world.stop_coordinator().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    world.start_coordinator();
    // box2's stream ended; it tries its mesh key, which the hub does not hold, then its invite key again,
    // and the coordinator, which kept the redemption, acknowledges the same identity again (row 106).
    box2_until(&world, "box2 back on its enrolment stream", STEP, |status| {
        enrolment(status) == ("waiting_for_confirmation", "invite")
            && status["coordinator"]["connected"] == true
    })
    .await;
    assert_eq!(held_redemptions(&world).await, [2]);
    check_waiting(&world).await;
    tokio::time::sleep(OWNER_COMPARES).await;
    let (_, switch_ms) = confirmed(&world, &joining.fingerprint).await;
    let trace = joining.joined(world).await;
    Run {
        trace,
        switch_ms: Some(switch_ms),
    }
}

#[test]
fn the_join_completes_when_the_coordinator_restarts_right_after_the_confirmation() {
    bounded(&check(
        "coord-after-confirm",
        Other::KeysOnly,
        coordinator_after_confirm,
    ));
}

async fn coordinator_after_confirm(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let joining = Joining::waiting(&mut world, "15m").await;
    tokio::time::sleep(OWNER_COMPARES).await;
    let (output, done) = world.confirm(&joining.fingerprint).await;
    done.unwrap_or_else(|error| panic!("confirm failed: {error:#}\n{}", output.text()));
    let signed = output.written_at("signed: roster 3").unwrap();
    world.stop_coordinator().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    world.start_coordinator();
    let member = within("box2 as a member", async {
        loop {
            let member = world.trace.first_after(signed, |what| {
                what.starts_with("box2: enrolment member") && what.contains("; stream up;")
            });
            if let Some(member) = member {
                return member;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let trace = joining.joined(world).await;
    Run {
        trace,
        switch_ms: Some(member - signed),
    }
}

/// The switch of each seed's run is within the bound of row 103.
fn bounded(runs: &[Run; 2]) {
    for (seed, run) in [SEED, OTHER_SEED].into_iter().zip(runs) {
        let switch_ms = run.switch_ms.unwrap();
        assert!(
            switch_ms <= SWITCH_BOUND_MS,
            "seed {seed:#X}: {switch_ms} ms from the confirming roster to a member session"
        );
    }
}

// 4. box2's agent restarted mid-join.

#[test]
fn an_agent_restarted_before_its_ack_becomes_a_member_with_its_mesh_key_alone() {
    check("agent-before-ack", Other::KeysAndJitter, |seed| {
        agent_before_ack(seed, false)
    });
}

#[test]
fn an_agent_restarted_before_its_ack_and_given_the_token_again_enrols_again() {
    check("agent-before-ack-token", Other::KeysOnly, |seed| {
        agent_before_ack(seed, true)
    });
}

/// box2's `Ack` is lost on a stream that goes on, so its `Enrol` is stored and it does not know it; then its
/// agent restarts, and, with `again`, the owner gives it the same token again.
async fn agent_before_ack(seed: u64, again: bool) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let mut joining = Joining::begin(&mut world, "15m", |world| {
        world.box2().net.lose_next_ack(AckLoss::Alone);
    })
    .await;
    joining.redeemed().await;
    let status = box2_until(&world, "the Ack lost", STEP, |status| {
        status["coordinator"]["connected"] == true
    })
    .await;
    assert_eq!(enrolment(&status), ("enrolling", "invite"), "{status}");
    world.restart_box2().await;
    // The join file records no Ack: enrolling, with the mesh key alone, the redemption possibly held
    // (DESIGN.md section 3.4, row 114).
    let status = world.box2().status().await;
    assert_eq!(enrolment(&status), ("enrolling", "mesh"), "{status}");
    assert_eq!(status["enrolment"]["seed_held"], false, "{status}");
    check_bootstrap(&world, &status, "mesh").await;
    let mut second = None;
    if again {
        // The same token again: the agent knows it, answers with the same identity, takes the invite's keys
        // again and enrols; the coordinator acknowledges the identity it holds.
        let (fingerprint, output, task) = world.join(&joining.token, "join2").await;
        assert_eq!(fingerprint, joining.fingerprint);
        within("waiting", output.line("enrolment: waiting_for_confirmation")).await;
        check_waiting(&world).await;
        second = Some((output, task));
    } else {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let status = world.box2().status().await;
        assert_eq!(enrolment(&status), ("enrolling", "mesh"), "{status}");
    }
    assert_eq!(held_redemptions(&world).await, [2]);
    let (_, switch_ms) = confirmed(&world, &joining.fingerprint).await;
    if let Some((output, task)) = second {
        ended(&output, task, STEP)
            .await
            .unwrap_or_else(|error| panic!("join failed: {error:#}\n{}", output.text()));
    }
    let trace = joining.joined(world).await;
    Run {
        trace,
        switch_ms: Some(switch_ms),
    }
}

#[test]
fn an_agent_restarted_after_its_ack_waits_with_its_mesh_key_and_becomes_a_member() {
    check("agent-after-ack", Other::KeysAndJitter, agent_after_ack);
}

async fn agent_after_ack(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let joining = Joining::waiting(&mut world, "15m").await;
    world.restart_box2().await;
    // The join file records the Ack: waiting, with the mesh key alone.
    let status = world.box2().status().await;
    assert_eq!(
        enrolment(&status),
        ("waiting_for_confirmation", "mesh"),
        "{status}"
    );
    assert_eq!(status["enrolment"]["seed_held"], false, "{status}");
    check_bootstrap(&world, &status, "mesh").await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (_, switch_ms) = confirmed(&world, &joining.fingerprint).await;
    // box2's first attempt with its mesh key started before the hub held the member peer. Its SYN waited in
    // hpk0's queue and crossed when the kernel sent the unanswered initiation again, 5 s and a jitter after
    // it (DESIGN.md section 14): not at a SYN retransmission of TCP's, and not at a new initiation per SYN.
    let initiation = |answer: &'static str| {
        move |what: &str| {
            what.starts_with("box2 hpk0: a handshake initiation under its mesh key: ")
                && what.ends_with(answer)
        }
    };
    let first = world.trace.first(initiation("no answer")).unwrap();
    let answered = world.trace.first_after(first, initiation("a session")).unwrap();
    assert!(
        (REKEY_TIMEOUT_MS..REKEY_TIMEOUT_MS + REKEY_JITTER_MS).contains(&(answered - first)),
        "{} ms\n{}",
        answered - first,
        render(&world.trace.events())
    );
    let trace = joining.joined(world).await;
    Run {
        trace,
        switch_ms: Some(switch_ms),
    }
}

#[test]
fn an_agent_restarted_before_any_enrol_without_the_token_never_joins_and_fails_after_its_last_call() {
    check("agent-before-enrol", Other::KeysAndJitter, agent_before_enrol);
}

/// box2 is cut off, so no `Enrol` goes out; its agent restarts, and nobody gives it the token again. It
/// enrols on its mesh key alone, which no redemption backs: it never joins, and join ends at the lapse. Its
/// agent cannot tell that nothing was stored (ISSUES #48 item 2), so it goes on until the join's deadline
/// and through the last call after it, and fails then.
async fn agent_before_enrol(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let joining = Joining::begin(&mut world, "2m", |world| world.box2().net.cut(true)).await;
    let deadline = joining.deadline();
    tokio::time::sleep(Duration::from_secs(15)).await;
    world.restart_box2().await;
    world.box2().net.cut(false);
    let status = world.box2().status().await;
    assert_eq!(enrolment(&status), ("enrolling", "mesh"), "{status}");
    check_bootstrap(&world, &status, "mesh").await;
    let failed = ended(&joining.join_out, joining.join, STEP).await;
    let error = format!("{:#}", failed.expect_err("join gives up at the lapse"));
    assert!(error.contains("while the node was still enrolling"), "{error}");
    let failed = ended(&joining.invite_out, joining.invite, STEP).await;
    let error = format!("{:#}", failed.expect_err("no redemption"));
    assert!(error.contains("arrived before it lapsed"), "{error}");
    assert_eq!(held_redemptions(&world).await, Vec::<u64>::new());
    tokio::time::sleep(Duration::from_secs(120)).await;
    let status = world.box2().status().await;
    // A join restored without a recorded Ack may have its redemption held: it goes on past the lapse.
    assert_eq!(enrolment(&status), ("enrolling", "mesh"), "{status}");
    assert_eq!(
        peers_of(&world.hub.status().await, world.box2().invited.node).len(),
        0
    );
    // Until its deadline and the last call after it, where it fails for good (ISSUES #48 item 2).
    let since = crosses_the_deadline(&world, deadline).await;
    stays_given_up(&mut world, since).await;
    let trace = world.finish(&joining.token).await;
    Run {
        trace,
        switch_ms: None,
    }
}

// 5. A lost Ack and a quick confirmation.

#[test]
fn a_lost_ack_and_a_quick_confirmation_still_make_a_member() {
    bounded(&check("lost-ack", Other::KeysAndJitter, lost_ack));
}

async fn lost_ack(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let mut joining = Joining::begin(&mut world, "15m", |world| {
        world.box2().net.lose_next_ack(AckLoss::AndEnd);
    })
    .await;
    // The coordinator stored the redemption and showed it to the waiting invite; box2 never heard so.
    joining.redeemed().await;
    assert!(
        world.trace.first(|what| what.contains("Ack (lost")).is_some(),
        "{}",
        render(&world.trace.events())
    );
    // The owner confirms at once.
    let (_, switch_ms) = confirmed(&world, &joining.fingerprint).await;
    let trace = joining.joined(world).await;
    Run {
        trace,
        switch_ms: Some(switch_ms),
    }
}

// 6. The lapse before any Enrol.

#[test]
fn an_invite_that_lapses_before_any_enrol_fails_the_join_for_good() {
    check("lapse", Other::KeysAndJitter, lapse_before_enrol);
}

async fn lapse_before_enrol(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let joining = Joining::begin(&mut world, "2m", |world| world.box2().net.cut(true)).await;
    let failed = ended(&joining.join_out, joining.join, Duration::from_secs(300)).await;
    let error = format!("{:#}", failed.expect_err("join fails"));
    assert!(error.contains("the invite lapsed at"), "{error}");
    let failed = ended(&joining.invite_out, joining.invite, STEP).await;
    let error = format!("{:#}", failed.expect_err("no redemption"));
    assert!(error.contains("arrived before it lapsed"), "{error}");
    let status = box2_until(&world, "box2 failed", STEP, |status| {
        enrolment(status).0 == "failed"
    })
    .await;
    world.box2().net.cut(false);
    let failed = |status: &Value| {
        assert_eq!(enrolment(status), ("failed", "mesh"), "{status}");
        assert_eq!(status["enrolment"]["seed_held"], false, "{status}");
        assert_eq!(status["bootstrap"], Value::Null, "{status}");
        assert_eq!(status["coordinator"]["connected"], false, "{status}");
    };
    failed(&status);
    assert_eq!(held_redemptions(&world).await, Vec::<u64>::new());
    assert_eq!(
        peers_of(&world.hub.status().await, world.box2().invited.node).len(),
        0
    );
    // A failed join opens no stream, with the network back, and after a restart.
    let attempts = world.box2().net.attempts().len();
    tokio::time::sleep(Duration::from_secs(120)).await;
    world.restart_box2().await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    failed(&world.box2().status().await);
    assert_eq!(world.box2().net.attempts().len(), attempts);
    let trace = world.finish(&joining.token).await;
    Run {
        trace,
        switch_ms: None,
    }
}

// 7. A wrong fingerprint.

#[test]
fn a_wrong_fingerprint_signs_nothing_and_the_right_one_confirms() {
    check("fingerprint", Other::KeysOnly, wrong_fingerprint);
}

async fn wrong_fingerprint(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let joining = Joining::waiting(&mut world, "15m").await;
    let other = IdentitySecretKey::from_bytes(&seed::bytes32(seed, Drawer::Rival, 7)).public_key();
    let wrong = EnrolFingerprint::of(joining.parsed.mesh_id(), joining.parsed.node_id(), &other).to_string();
    let last_signed = hopak::authority::AdminDir::new(&world.rig.paths.admin_dir)
        .last_signed()
        .unwrap();
    let (output, done) = world.confirm(&wrong).await;
    let error = format!("{:#}", done.expect_err("a wrong fingerprint is refused"));
    assert!(
        error.contains("the fingerprint given is not the redemption's"),
        "{error}\n{}",
        output.text()
    );
    assert_eq!(serials(&world).await, (2, 2));
    assert_eq!(
        hopak::authority::AdminDir::new(&world.rig.paths.admin_dir)
            .last_signed()
            .unwrap(),
        last_signed
    );
    check_waiting(&world).await;
    confirmed(&world, &joining.fingerprint).await;
    let trace = joining.joined(world).await;
    Run {
        trace,
        switch_ms: None,
    }
}

// 8. A rival redemption.

#[test]
fn a_second_identity_cannot_take_a_redeemed_invite() {
    check("rival", Other::KeysAndJitter, rival);
}

async fn rival(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let joining = Joining::waiting(&mut world, "15m").await;
    // Someone else who holds the token redeems it with another identity: the coordinator keeps the first.
    let coord = world.coord.as_ref().unwrap();
    let mut rival = rival::Rival::connect(coord, &joining.parsed, seed).await;
    world.trace.record("rival: enrolment stream established");
    assert!(!rival.enrol(world.clock.now(), seed).await);
    assert_eq!(rival.notices.len(), 1, "{:?}", rival.notices);
    assert!(
        rival.notices[0].contains("was redeemed with another identity key"),
        "{:?}",
        rival.notices
    );
    world.trace.record("rival: the coordinator refused its Enrol");
    assert_eq!(held_redemptions(&world).await, [2]);
    // One stream per node (row 107): the rival's may have ended box2's. box2 comes back and is
    // acknowledged again.
    box2_until(&world, "box2 back on its enrolment stream", STEP, |status| {
        enrolment(status) == ("waiting_for_confirmation", "invite")
            && status["coordinator"]["connected"] == true
    })
    .await;
    drop(rival);
    let (output, _) = confirmed(&world, &joining.fingerprint).await;
    let text = output.text();
    assert!(
        text.contains(&format!("enrolment fingerprint: {}\n", joining.fingerprint)),
        "{text}"
    );
    let trace = joining.joined(world).await;
    Run {
        trace,
        switch_ms: None,
    }
}

// 9. A revoked invite.

#[test]
fn a_revoked_invite_voids_the_redemption_frees_the_name_and_the_newcomer_stops_after_its_last_call() {
    check("revoke", Other::KeysAndJitter, revoked);
}

async fn revoked(seed: u64) -> Run {
    let mut world = World::start(seed, Options::default()).await;
    let joining = Joining::waiting(&mut world, "5m").await;
    let (output, done) = world.revoke().await;
    done.unwrap_or_else(|error| panic!("revoke failed: {error:#}\n{}", output.text()));
    let text = output.text();
    assert!(
        text.contains("withdrawn: invite \"box2\", node 2, never issued again"),
        "{text}"
    );
    assert_eq!(serials(&world).await, (3, 3));
    // The hub drops the invite peer at once; the coordinator drops the void redemption.
    let hub = world.hub.status().await;
    assert_eq!(peers_of(&hub, world.box2().invited.node).len(), 0, "{hub}");
    assert_eq!(held_redemptions(&world).await, Vec::<u64>::new());
    // box2 never joins: past the lapse it holds no stream and is no member.
    world.watch_every(WATCH_SLOW_MS);
    until(&world, joining.not_after().checked_add_secs(120).unwrap()).await;
    world.watch_every(WATCH_MS);
    let status = world.box2().status().await;
    assert_ne!(enrolment(&status).0, "member", "{status}");
    assert_eq!(status["coordinator"]["connected"], false, "{status}");
    assert!(
        world.box2().net.attempts().iter().all(|attempt| {
            attempt.at_ms
                < world
                    .trace
                    .first(|what| what.starts_with("revoke: withdrawn"))
                    .unwrap()
                || attempt.through.is_none()
        }),
        "an attempt crossed after the revocation"
    );
    // box2 never hears of the revocation: the hub dropped the invite peer before the coordinator's notice
    // could cross. It and join wait.
    assert!(!joining.join.is_finished(), "{}", joining.join_out.text());
    // The name is free: a new invite of box2 is node 3.
    let (output, invite) = world.invite("5m");
    let token = within("the second token", output.token()).await;
    let second: JoinToken = token.parse().unwrap();
    assert_eq!(u16::from(second.node_id()), 3);
    drop((token, second));
    invite.abort();
    assert_eq!(world.hub_serial().await, 4);
    // At the end of its last call box2 gives the join up and its tunnel goes (ISSUES #57); join says why.
    let deadline = joining.deadline();
    let since = crosses_the_deadline(&world, deadline).await;
    let failed = ended(&joining.join_out, joining.join, STEP).await;
    let error = format!("{:#}", failed.expect_err("join reports the failure"));
    assert!(
        error.contains(&format!(
            "the enrolment failed: no roster confirmed the join by {deadline}"
        )),
        "{error}"
    );
    stays_given_up(&mut world, since).await;
    let trace = world.finish(&joining.token).await;
    Run {
        trace,
        switch_ms: None,
    }
}

// 10. A coordinator that lies.

#[test]
fn both_agents_refuse_rosters_the_coordinator_forged() {
    check("liar", Other::KeysOnly, liar);
}

async fn liar(seed: u64) -> Run {
    let mut world = World::start(
        seed,
        Options {
            liar: true,
            ..Options::default()
        },
    )
    .await;
    let joining = Joining::waiting(&mut world, "15m").await;
    confirmed(&world, &joining.fingerprint).await;
    let Joining {
        token,
        join_out,
        join,
        ..
    } = joining;
    ended(&join_out, join, STEP)
        .await
        .unwrap_or_else(|error| panic!("join failed: {error:#}\n{}", join_out.text()));
    check_member(&world).await;

    let (added, dropped) = forgeries(&world, seed).await;
    let mut hub_before = world.hub.status().await;
    let mut box2_before = world.box2().status().await;
    for (what, forged) in [("a member added", added), ("box2 dropped", dropped)] {
        let update = wire::Update {
            roster_path: vec![forged],
            ..wire::Update::default()
        };
        let mut bytes = Vec::new();
        frame::encode(&wire::Envelope::from(Msg::Update(update)), &mut bytes).unwrap();
        world.trace.record(format!("liar: pushes a roster with {what}"));
        assert!(world.liar.as_ref().unwrap().inject(bytes.clone()));
        assert!(world.box2().net.inject(bytes));
        tokio::time::sleep(Duration::from_secs(2)).await;
        let hub_after = world.hub.status().await;
        let box2_after = world.box2().status().await;
        for (who, before, after) in [
            ("hub", &hub_before, &hub_after),
            ("box2", &box2_before, &box2_after),
        ] {
            // Refused, counted, and nothing changed: the roster, the peers, the membership.
            assert_eq!(
                after["refused"].as_u64().unwrap(),
                before["refused"].as_u64().unwrap() + 1,
                "{who} after {what}: {after}"
            );
            assert_eq!(after["roster"]["serial"], 3, "{who}: {after}");
            assert_eq!(
                after["netmap"]["peers"], before["netmap"]["peers"],
                "{who}: {after}"
            );
        }
        assert_eq!(enrolment(&box2_after), ("member", "mesh"), "{box2_after}");
        assert_eq!(box2_after["coordinator"]["connected"], true, "{box2_after}");
        hub_before = hub_after;
        box2_before = box2_after;
    }
    // Each agent says so in its own log too.
    for (who, log) in [("hub", world.hub.log()), ("box2", world.box2().agent().log())] {
        let refusals = log
            .lines()
            .filter(|line| line.contains("signed object refused") && line.contains("kind=\"roster\""))
            .count();
        assert_eq!(refusals, 2, "{who}:\n{log}");
    }
    let trace = world.finish(&token).await;
    Run {
        trace,
        switch_ms: None,
    }
}

/// Two rosters of serial 4 that only a lying coordinator would send: one that adds a member, signed by a
/// key that is not the authority, and one that drops box2 as `admin revoke` would, under the authority's
/// key id with a signature that key did not make. Each is valid in every other way: signed by the
/// authority, the same payload is taken by the state the hub holds, which is checked here.
async fn forgeries(world: &World, seed: u64) -> (wire::Signed, wire::Signed) {
    let authority = hopak::authority::AdminDir::new(&world.rig.paths.admin_dir)
        .open_key(&Passphrase::from_bytes(PASSPHRASE.to_vec()))
        .unwrap();
    let forger = AuthoritySecretKey::from_bytes(&seed::bytes32(seed, Drawer::Forger, 0));
    let mut agent = hopakd::LocalClient::connect(&world.hub.socket).await.unwrap();
    let reply = agent
        .request(&wire::LocalRequest::from(Req::Fetch(wire::LocalFetch {})))
        .await
        .unwrap();
    let Some(Reply::State(state)) = reply.reply else {
        panic!("a state, not {reply:?}");
    };
    let mesh = MeshId::try_from(state.mesh_id.as_slice()).unwrap();
    let update = state.update.unwrap();
    let base = Base::verify(mesh, authority.public_key(), update.clone()).unwrap();
    let now = world.clock.now();

    let mut message = base.message().unwrap();
    let mut mallory = message
        .members
        .iter()
        .find(|member| member.name == NAME)
        .unwrap()
        .clone();
    mallory.node_id = 3;
    mallory.name = "mallory".into();
    mallory.identity_pub = IdentitySecretKey::from_bytes(&seed::bytes32(seed, Drawer::Forger, 1))
        .public_key()
        .to_wire();
    message.members.push(mallory);
    let added = hopak::roster::successor(base.roster(), message, now).unwrap();

    let mut message = base.message().unwrap();
    hopak::roster::remove(&mut message, &[NAME.to_owned()], NodeId::try_from(1_u16).unwrap()).unwrap();
    let dropped = hopak::roster::successor(base.roster(), message, now).unwrap();

    let held = || {
        let mut state = TrustState::new(
            mesh,
            Anchor::AuthorityKey {
                key: authority.public_key(),
            },
        );
        let report = state.apply_batch(Batch {
            rosters: update.roster_path.clone(),
            records: update.records.clone(),
            freshness: update.freshness.clone(),
            crls: update.crls.clone(),
        });
        assert_eq!(report.refused(), 0, "{report:?}");
        state
    };
    let takes = |signed: &wire::Signed| {
        let report = held().apply_batch(Batch {
            rosters: vec![signed.clone()],
            ..Batch::default()
        });
        report.refused() == 0 && report.is_changed()
    };
    let genuine_added = authority.sign(&added).into_wire();
    let genuine_dropped = authority.sign(&dropped).into_wire();
    assert!(takes(&genuine_added) && takes(&genuine_dropped));

    let forged_added = forger.sign(&added).into_wire();
    let mut forged_dropped = forger.sign(&dropped).into_wire();
    forged_dropped.key_id.clone_from(&genuine_dropped.key_id);
    assert!(!takes(&forged_added) && !takes(&forged_dropped));
    (forged_added, forged_dropped)
}

// 11. Gossip and peer sync past a coordinator that withholds (M2 exit criterion 7).

/// The `hpk0` port of the in-band socket, on the app address of each agent.
const IN_BAND: u16 = hopak_proto::inband::PORT;
/// How soon box2 must hold a roster the coordinator withholds: M2 exit criterion 7 (DESIGN.md section
/// 16.2).
const WITHHELD_BOUND_MS: u64 = 60_000;
/// How long after `spoke add` the owner revokes the spoke.
const REVOKE_LATER: Duration = Duration::from_secs(30);
/// The serial a lying box2 claims in its `Head`s, which no roster has.
const CLAIMED: u64 = 99;
/// The serial of the `Head` with which a lying box2 takes its claim back while the sync runs: below the
/// hub's, so the hub has reached it.
const TAKEN_BACK: u64 = 2;
/// How often it claims it, and for how long.
const CLAIM_EVERY: Duration = Duration::from_secs(10);
const CLAIM_FOR: Duration = Duration::from_secs(600);
/// The most syncs one peer can cause in ten minutes by claiming what it cannot deliver: each lasts the
/// client's 2 s of quiet, and the pause after one that falls short doubles from 10 s (`hopak_core::gossip`),
/// so they start at 0, 12, 34, 76, 158 and 320 s, and the next at 642 s.
const MAX_SYNCS_IN_TEN_MINUTES: usize = 6;

#[test]
fn a_revocation_the_coordinator_withholds_reaches_box2_from_the_hubs_agent_within_60_s() {
    check("withheld", Other::KeysOnly, withheld);
}

#[test]
fn a_head_box2_cannot_deliver_makes_the_hub_sync_a_few_times_and_no_more() {
    check("claims", Other::KeysOnly, claims);
}

#[test]
fn a_claim_box2_takes_back_while_the_sync_runs_does_not_reset_the_hubs_pause() {
    check("claims-taken-back", Other::KeysOnly, claims_taken_back);
}

/// The status entry of `gossip.peers` for `node`.
fn gossip_peer(status: &Value, node: u16) -> Value {
    status["gossip"]["peers"]
        .as_array()
        .and_then(|peers| peers.iter().find(|peer| peer["node_id"] == node).cloned())
        .unwrap_or(Value::Null)
}

/// The happy join, then each agent's `Head` at the other: from here on the hub's agent knows box2's head,
/// and no signing command wants `--force` for box2 (DESIGN.md section 4.6, ISSUES #53).
async fn gossiping(seed: u64) -> (World, Zeroizing<String>) {
    let options = Options {
        liar: true,
        ..Options::default()
    };
    gossiping_with(seed, options).await
}

/// [`gossiping`] in a world built with `options`.
async fn gossiping_with(seed: u64, options: Options) -> (World, Zeroizing<String>) {
    let mut world = World::start(seed, options).await;
    let joining = Joining::waiting(&mut world, "15m").await;
    confirmed(&world, &joining.fingerprint).await;
    let Joining {
        token,
        join_out,
        join,
        ..
    } = joining;
    ended(&join_out, join, STEP)
        .await
        .unwrap_or_else(|error| panic!("join failed: {error:#}\n{}", join_out.text()));
    check_member(&world).await;
    within("a Head each way", async {
        loop {
            let hub = gossip_peer(&world.hub.status().await, 2);
            let box2 = gossip_peer(&world.box2().status().await, 1);
            if !hub["head_received_at"].is_null() && !box2["head_received_at"].is_null() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(WATCH_MS)).await;
        }
    })
    .await;
    world.trace.record("test: each agent holds a Head of the other's");
    (world, token)
}

/// M2 exit criterion 7 and DESIGN.md section 10.3: the owner revokes the stock spoke while the coordinator
/// acknowledges every new roster and forwards it to nobody; box2 learns of it from the hub's agent alone,
/// by the `Head` the hub's agent sends at once and the sync that follows, within 60 s. `spoke add` and
/// `revoke` run without `--force`: box2's `Head` is the exchange section 4.6 asks for.
async fn withheld(seed: u64) -> Run {
    let (world, token) = gossiping(seed).await;
    spoke_added(&world).await;
    world.withhold.above(4);
    world.trace.record(
        "test: from now on the coordinator acknowledges every roster above 4 and forwards it to nobody",
    );
    // The owner revokes the spoke half a minute later. box2 has not synced with the hub's agent yet (its
    // datagrams waited while `spoke add` ran, and it took roster 4 from the coordinator), and half a minute
    // is past the 10 s an agent waits after a sync before the next with the same peer (decision-log row
    // 129) in any case, so the hub's Head makes box2 sync at once.
    tokio::time::sleep(REVOKE_LATER).await;
    let served = gossip_peer(&world.hub.status().await, 2)["syncs_in"]
        .as_u64()
        .unwrap();
    let opened = world.peers.opened().len();

    let (output, done) = world.revoke_names(&["phone-stock"]).await;
    done.unwrap_or_else(|error| panic!("revoke failed: {error:#}\n{}", output.text()));
    let text = output.text();
    for line in [
        "revoked: \"phone-stock\", node 3",
        "agent: holds roster 5",
        // The coordinator acknowledged the roster...
        "coordinator: holds roster 5",
    ] {
        assert!(text.contains(line), "{line:?} not in:\n{text}");
    }
    // ...but holds roster 4 alone.
    assert_eq!(world.coordinator_serial(), 4);

    // box2 holds roster 5 within 60 s of the hub's agent taking it, as the trace's watch saw it.
    let handed = output.written_at("agent: holds roster 5").unwrap();
    let bound = Duration::from_millis(WITHHELD_BOUND_MS);
    box2_until(&world, "box2 at roster 5", bound, |status| {
        status["roster"]["serial"] == 5
    })
    .await;
    // box2 announced it before the command ended, which waited for its Head.
    let announced = "peers: 1 of 1 other agent node(s) announce roster 5";
    assert!(text.contains(announced), "{announced:?} not in:\n{text}");
    let arrived = world
        .trace
        .first_after(handed, |what| {
            what.starts_with("box2: ") && what.contains("; roster 5;")
        })
        .unwrap();
    let took = arrived - handed;
    assert!(
        took <= WITHHELD_BOUND_MS,
        "{took} ms\n{}",
        render(&world.trace.events())
    );
    from_the_hubs_agent(&world, handed).await;
    // The hub's agent served the sync, which box2 ends once it has been quiet for 2 s.
    syncs_over(&world).await;
    let hub = gossip_peer(&world.hub.status().await, 2);
    assert_eq!(hub["last_sync_dir"], "in", "{hub}");
    assert_eq!(
        hub["last_sync_rosters"], 0,
        "the hub took nothing from box2: {hub}"
    );
    assert_eq!(hub["last_sync_error"], Value::Null, "{hub}");
    assert_eq!(hub["syncs_in"], served + 1, "{hub}");
    // One stream since the change began: box2's, opened after the hub's agent took the roster.
    let streams = world.peers.opened()[opened..].to_vec();
    let after = |stream: &peers::Opened| {
        stream.client == NAME && stream.server == "hub" && stream.served && stream.at_ms >= handed
    };
    assert!(
        matches!(streams.as_slice(), [stream] if after(stream)),
        "{streams:?}"
    );
    world.trace.record(format!(
        "test: box2 holds roster 5 from the hub's agent by peer sync, {took} ms after the hub's agent took \
         it; the coordinator holds roster 4"
    ));
    let trace = world.finish(&token).await;
    Run {
        trace,
        switch_ms: None,
    }
}

/// `admin spoke add phone-stock` without `--force`, which box2 takes; then no sync session runs, so that
/// a roster after it reaches box2 only by a new one, which a `Head` starts.
async fn spoke_added(world: &World) {
    let (text, done) = world.spoke_add("phone-stock").await;
    let steps: String = text
        .lines()
        .filter(|line| line.contains(": ") && !line.contains("Key"))
        .collect::<Vec<_>>()
        .join("\n");
    done.unwrap_or_else(|error| panic!("spoke add failed: {error:#}\n{steps}"));
    for line in [
        "signed: roster 4",
        "coordinator: holds roster 4",
        "peers: 1 of 1 other agent node(s) announce roster 4",
    ] {
        assert!(text.contains(line), "{line:?} not in:\n{steps}");
    }
    box2_until(world, "box2 at roster 4", STEP, |status| {
        status["roster"]["serial"] == 4
    })
    .await;
    assert_eq!(world.coordinator_serial(), 4);
    syncs_over(world).await;
}

/// Whether the agent of `status` runs no sync session.
fn no_sync(status: &Value) -> bool {
    status["gossip"]["sync"]["sessions_in"] == 0 && status["gossip"]["sync"]["sessions_out"] == 0
}

/// Waits until neither agent runs a sync session.
async fn syncs_over(world: &World) {
    within("no sync session", async {
        while !(no_sync(&world.hub.status().await) && no_sync(&world.box2().status().await)) {
            tokio::time::sleep(Duration::from_millis(WATCH_MS)).await;
        }
    })
    .await;
}

/// box2 holds roster 5 from the hub's agent, by peer sync, and the coordinator never sent it: its status,
/// its log and the stream that carried it say so; the revocation is in force on box2, whose stream to the
/// coordinator stayed up from `handed`, when the hub's agent took the roster.
async fn from_the_hubs_agent(world: &World, handed: u64) {
    let status = world.box2().status().await;
    let from = &status["roster"]["from"];
    assert_eq!(
        (&from["source"], &from["node_id"], &from["via"]),
        (&Value::from("peer"), &Value::from(1), &Value::from("sync")),
        "{status}"
    );
    let log = world.box2().agent().log();
    assert!(
        log.lines()
            .any(|line| line.contains("roster applied serial=5 from=\"peer\"")
                && line.contains("via=\"sync\"")
                && line.contains("node=1")),
        "{log}"
    );
    assert!(
        world.peers.carried().contains(&("hub", "box2".to_owned(), 5)),
        "{:?}",
        world.peers.carried()
    );
    let spokes = status["spokes"].as_array().unwrap();
    assert!(
        spokes.iter().all(|spoke| spoke["name"] != "phone-stock"),
        "{status}"
    );
    assert_eq!(status["coordinator"]["connected"], true, "{status}");
    assert!(
        world
            .trace
            .first_after(handed, |what| {
                what.starts_with("box2: ") && what.contains("; no stream;")
            })
            .is_none(),
        "{}",
        render(&world.trace.events())
    );
    // The coordinator never sent box2 roster 5, nor held it: what box2's stream brought stops at 4.
    let down = world.box2().net.rosters_down();
    assert!(down.iter().all(|serial| *serial <= 4), "{down:?}");
    assert_eq!(world.coordinator_serial(), 4);
}

/// A box2 that lies in its `Head`s (DESIGN.md section 10.3, decision-log row 129): for ten minutes its side
/// claims a roster it does not have, every 10 s, while box2's agent goes on announcing its own head every
/// 60 s. The hub's agent syncs with box2 for the claim, finds nothing, and waits twice as long each time:
/// a few syncs, no storm, nothing taken, and box2 never syncs with the hub, which claims nothing.
async fn claims(seed: u64) -> Run {
    Box::pin(claiming(seed, false)).await
}

/// The same box2, which also takes its claim back while each sync it caused runs: as the hub's agent opens a
/// sync stream to box2, box2's side sends a `Head` of roster 2, which the hub has passed, and claims again
/// only once the session is over. The hub judges each sync by the head it was started for, which it did not
/// reach, so the pause doubles as for a claim that stays (decision-log row 129).
async fn claims_taken_back(seed: u64) -> Run {
    Box::pin(claiming(seed, true)).await
}

/// The body of [`claims`] and [`claims_taken_back`].
async fn claiming(seed: u64, take_back: bool) -> Run {
    let (world, token) = gossiping(seed).await;
    // The hub is the coordinator host.
    let box2_at = SocketAddrV6::new(world.box2().invited.app, IN_BAND, 0, 0);
    let hub_at = SocketAddrV6::new(world.box2().invited.host, IN_BAND, 0, 0);
    let hub_before = world.hub.status().await;
    let opened_before = world.peers.opened().len();
    let start_ms = world.clock.elapsed_ms();
    world.watch_every(WATCH_SLOW_MS);
    world.trace.record(format!(
        "test: box2's side claims roster {CLAIMED} in a Head every {} s for {} s{}",
        CLAIM_EVERY.as_secs(),
        CLAIM_FOR.as_secs(),
        if take_back {
            format!(", and takes it back with a Head of roster {TAKEN_BACK} as each sync opens")
        } else {
            String::new()
        }
    ));
    if take_back {
        // Each second: a sync the hub opened since is answered with the lower head at once, and the claim
        // waits until the session is over, 2 s quiet later.
        let mut looked = opened_before;
        let mut claim_from = 0;
        for second in 0..CLAIM_FOR.as_secs() {
            let opened = world.peers.opened();
            if opened[looked..]
                .iter()
                .any(|open| open.client == "hub" && open.server == NAME)
            {
                assert!(world.peers.forge_head(box2_at, hub_at, TAKEN_BACK));
                claim_from = second + 3;
            }
            looked = opened.len();
            if second % CLAIM_EVERY.as_secs() == 0 && second >= claim_from {
                assert!(world.peers.forge_head(box2_at, hub_at, CLAIMED));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    } else {
        let mut left = CLAIM_FOR;
        while !left.is_zero() {
            assert!(world.peers.forge_head(box2_at, hub_at, CLAIMED));
            tokio::time::sleep(CLAIM_EVERY).await;
            left = left.saturating_sub(CLAIM_EVERY);
        }
    }
    world.watch_every(WATCH_MS);
    let opened = world.peers.opened();
    let since: Vec<u64> = opened[opened_before..]
        .iter()
        .filter(|open| open.client == "hub" && open.server == NAME)
        .map(|open| (open.at_ms - start_ms) / 1000)
        .collect();
    assert!(
        !since.is_empty() && since.len() <= MAX_SYNCS_IN_TEN_MINUTES,
        "syncs at {since:?} s\n{}",
        render(&world.trace.events())
    );
    // Each one waited at least as long as the one before it did.
    let gaps: Vec<u64> = since.windows(2).map(|pair| pair[1] - pair[0]).collect();
    assert!(
        gaps.iter().all(|gap| *gap >= 10) && gaps.windows(2).all(|pair| pair[1] >= pair[0]),
        "syncs at {since:?} s"
    );
    assert!(
        opened[opened_before..].iter().all(|open| open.client == "hub"),
        "{opened:?}"
    );
    // Nothing changed: the roster, the refusals, the peers.
    let hub = world.hub.status().await;
    assert_eq!(hub["roster"]["serial"], 3, "{hub}");
    assert_eq!(hub["refused"], hub_before["refused"], "{hub}");
    assert_eq!(hub["netmap"]["peers"], hub_before["netmap"]["peers"], "{hub}");
    let peer = gossip_peer(&hub, 2);
    assert!(peer["sync_failures"].as_u64().unwrap() >= 1, "{peer}");
    let box2 = world.box2().status().await;
    assert_eq!(box2["roster"]["serial"], 3, "{box2}");
    world.trace.record(format!(
        "test: the hub's agent synced with box2 {} time(s) in {} s of claims, at {since:?} s",
        since.len(),
        CLAIM_FOR.as_secs()
    ));
    let trace = world.finish(&token).await;
    Run {
        trace,
        switch_ms: None,
    }
}

// 12. The internet exit (DESIGN.md sections 9.1 and 9.2, decision-log row 138).

/// The resolver a device with the internet exit asks for names.
const RESOLVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
/// The uplink to which the hub's default route moves, and from which it moves back.
const MOVED_UPLINK: &str = "wlan0";
/// How soon a gateway takes a moved uplink: at its next build, at most one tick of the agent away (ISSUES
/// #81).
const UPLINK_BOUND: Duration = Duration::from_secs(AGENT_TICK_S + 1);
/// The flags a gateway's roles want, with or without an exit spoke: those of its own two interfaces. The
/// uplink's flag is no part of them (`exit` holds it).
const GATEWAY_FLAGS: [&str; 4] = [
    "net.ipv4.conf.hpk0.forwarding",
    "net.ipv4.conf.hpk-gw0.forwarding",
    "net.ipv6.conf.hpk0.force_forwarding",
    "net.ipv6.conf.hpk-gw0.force_forwarding",
];

#[test]
fn a_device_granted_the_exit_gets_a_full_tunnel_profile_and_its_gateway_alone_plans_the_exit() {
    check("exit", Other::KeysOnly, exit);
}

/// The internet exit on the hub, the gateway of the devices, with box2 a member (DESIGN.md sections 9.1 and
/// 9.2, decision-log row 138): `device add phone-plain`, a device of the mesh alone, and `device add phone
/// --exit --dns 192.0.2.53`, each with its configuration; the hub plans the exit for the phone alone, with
/// the uplinks it is given, and follows its default route as it moves; `device exit phone off` and `on`
/// again withdraw and grant it, and each, given the value the roster holds, signs nothing. box2 never plans
/// an exit, and no peer of either agent holds a default route.
async fn exit(seed: u64) -> Run {
    let (world, token) = gossiping(seed).await;
    no_exit_yet(&world).await;
    let mesh = mesh_prefixes(&world).await;
    plain_device_added(&world, &mesh).await;
    let (phone, peers) = exit_device_added(&world, &mesh).await;
    uplinks_move(&world, &phone, &peers).await;
    exit_off(&world, &mesh, &peers).await;
    exit_on(&world, &mesh, &phone, &peers).await;
    let trace = world.finish(&token).await;
    Run {
        trace,
        switch_ms: None,
    }
}

/// A device as the roster in the coordinator's store, the signed one, names it: its node id, its app
/// addresses by the roster's address plan, and its grant of the internet exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stored {
    node: NodeId,
    v4: Ipv4Addr,
    v6: Ipv6Addr,
    exit: bool,
}

/// Device `name` as the roster in the coordinator's store names it.
fn stored(world: &World, name: &str) -> Stored {
    let snapshot = world.coord.as_ref().unwrap().snapshot();
    let roster = snapshot.state().unwrap().roster().unwrap().object();
    let spoke = roster
        .spoke_by_name(name)
        .unwrap_or_else(|| panic!("the store's roster lists no device {name:?}"));
    let (v4, v6) = roster.address_plan().app(spoke.node_id()).unwrap();
    Stored {
        node: spoke.node_id(),
        v4,
        v6,
        exit: spoke.exit(),
    }
}

/// The mesh's two prefixes as the `AllowedIPs` of a device of the mesh alone names them: the IPv4 prefix
/// of the hub's roster and the app prefix of the mesh id in the coordinator's store.
async fn mesh_prefixes(world: &World) -> String {
    let hub = world.hub.status().await;
    let mesh = world.coord.as_ref().unwrap().snapshot().mesh_id().unwrap();
    format!(
        "{}, {}",
        hub["roster"]["mesh4"].as_str().unwrap(),
        Ula::from_mesh_id(&mesh).app_prefix()
    )
}

/// Waits until the hub's status `matches`, looking every 100 ms, for at most `limit`.
async fn hub_until(world: &World, what: &str, limit: Duration, matches: impl Fn(&Value) -> bool) -> Value {
    within_for(what, limit, async {
        loop {
            let status = world.hub.status().await;
            if matches(&status) {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(WATCH_MS)).await;
        }
    })
    .await
}

/// The `exit` object of an agent without devices that plans no internet exit: no exit spoke, so nothing is
/// read or given, and `flags` is null without devices (DESIGN.md section 9.2).
fn no_exit() -> Value {
    serde_json::json!({
        "spokes": [],
        "uplinks": null,
        "uplinks_from": null,
        "uplinks_error": null,
        "flags": null,
    })
}

/// The `exit` object of the hub, an agent without devices, with `phone` its one exit spoke and `uplinks` the
/// uplinks it was given.
fn exit_through(phone: &Stored, uplinks: &[&str]) -> Value {
    serde_json::json!({
        "spokes": [{
            "node_id": u16::from(phone.node),
            "name": "phone",
            "v4": phone.v4.to_string(),
            "v6": phone.v6.to_string(),
        }],
        "uplinks": uplinks,
        "uplinks_from": "given",
        "uplinks_error": null,
        "flags": null,
    })
}

/// Asserts that `who`, by its `status`, plans no internet exit: its `exit` object is [`no_exit`], and
/// `uplinks`, `uplinks_from` and `uplinks_error` are there, each null, not left out.
fn plans_no_exit(who: &str, status: &Value) {
    let exit = status["exit"]
        .as_object()
        .unwrap_or_else(|| panic!("{who} shows no exit object: {status}"));
    for key in ["uplinks", "uplinks_from", "uplinks_error"] {
        assert_eq!(exit.get(key), Some(&Value::Null), "{who}: {key}: {status}");
    }
    assert_eq!(status["exit"], no_exit(), "{who}: {status}");
}

/// The entry of `status["spokes"]` for the device named `name`.
fn spoke_named<'a>(status: &'a Value, name: &str) -> &'a Value {
    status["spokes"]
        .as_array()
        .and_then(|spokes| spokes.iter().find(|spoke| spoke["name"] == name))
        .unwrap_or_else(|| panic!("no device {name:?} in {status}"))
}

/// Asserts that `who`'s `status` shows device `name` with the grant `exit` of the roster it holds.
fn shows_grant(who: &str, status: &Value, name: &str, exit: bool) {
    assert_eq!(spoke_named(status, name)["exit"], exit, "{who}: {name}: {status}");
}

/// The netmap peers in `status` that hold a default route: none, since the exit is the gateway's
/// forwarding, never a route of the mesh (DESIGN.md section 9.2).
fn default_routes(status: &Value) -> Vec<&Value> {
    status["netmap"]["peers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|peer| {
            peer["allowed_ips"]
                .as_array()
                .unwrap()
                .iter()
                .any(|ips| ips == "0.0.0.0/0" || ips == "::/0")
        })
        .collect()
}

/// The configuration that `device add` printed in `text`: its lines from `[Interface]` to
/// `PersistentKeepalive`.
fn profile(text: &str) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().skip_while(|line| *line != "[Interface]").collect();
    let end = lines
        .iter()
        .position(|line| line.starts_with("PersistentKeepalive = "))
        .unwrap_or_else(|| panic!("no configuration in:\n{}", without_keys(text)));
    lines[..=end].to_vec()
}

/// The value of the line `key = value` of `profile`, and where it stands.
fn profile_line<'a>(profile: &[&'a str], key: &str) -> Option<(usize, &'a str)> {
    let head = format!("{key} = ");
    profile
        .iter()
        .enumerate()
        .find_map(|(at, line)| line.strip_prefix(head.as_str()).map(|value| (at, value)))
}

/// The output of `device add` without its keys: its lines that are no QR code and name no `Key` or
/// `QuicSeed`, which a failure may show.
fn without_keys(text: &str) -> String {
    text.lines()
        .filter(|line| {
            (line.contains(": ") || line.contains(" = "))
                && !line.contains("Key")
                && !line.contains("QuicSeed")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Asserts that each of `lines` is a whole line of `text`, in this order.
fn in_order(text: &str, lines: &[&str]) {
    let mut from = 0;
    for line in lines {
        let at = text
            .lines()
            .skip(from)
            .position(|written| written == *line)
            .unwrap_or_else(|| panic!("{line:?} not after line {from} of:\n{text}"));
        from += at + 1;
    }
}

/// Waits until box2 holds roster `serial`, which the coordinator holds, and no sync runs: the next signing
/// command finds box2's `Head` of it and runs without `--force` (DESIGN.md section 4.6, ISSUES #53).
async fn settled(world: &World, serial: u64) {
    box2_until(world, &format!("box2 at roster {serial}"), STEP, |status| {
        status["roster"]["serial"] == serial
    })
    .await;
    assert_eq!(world.coordinator_serial(), serial);
    syncs_over(world).await;
}

/// Before any grant, neither agent plans an exit, and the hub's roles want the flags of its own interfaces.
async fn no_exit_yet(world: &World) {
    let hub = world.hub.status().await;
    assert_eq!(hub["roster"]["serial"], 3, "{hub}");
    plans_no_exit("hub", &hub);
    assert_eq!(
        hub["forwarding"]["wanted"],
        serde_json::json!(GATEWAY_FLAGS),
        "{hub}"
    );
    let box2 = world.box2().status().await;
    plans_no_exit("box2", &box2);
    assert_eq!(box2["forwarding"]["wanted"], serde_json::json!([]), "{box2}");
    world.trace.record("test: neither agent plans an internet exit");
}

/// `device add phone-plain`, without `--exit`: roster 4, a configuration of eleven lines that routes the
/// mesh's prefixes alone and names no resolver, and a device the hub installs and never makes an exit.
async fn plain_device_added(world: &World, mesh: &str) {
    let (text, done) = world.spoke_add("phone-plain").await;
    done.unwrap_or_else(|error| panic!("device add failed: {error:#}\n{}", without_keys(&text)));
    let shown = without_keys(&text);
    in_order(
        &text,
        &[
            "signed: roster 4",
            "agent: holds roster 4",
            "coordinator: holds roster 4",
        ],
    );
    let config = profile(&text);
    let expected_lines = 11 + usize::from(cfg!(feature = "backend-quinn"));
    assert_eq!(config.len(), expected_lines, "{shown}");
    assert_eq!(
        profile_line(&config, "# Hopak-QuicSeed").is_some(),
        cfg!(feature = "backend-quinn"),
        "{shown}"
    );
    assert_eq!(profile_line(&config, "AllowedIPs").unwrap().1, mesh, "{shown}");
    assert_eq!(profile_line(&config, "DNS"), None, "{shown}");
    // The key/seed lines are left out: random Base64 holds "/0" about once in 4096 places.
    assert!(
        config
            .iter()
            .filter(|line| !line.contains("Key = ")
                && !line.contains("Hopak-QuicSeed = ")
                && !line.contains("Hopak-GatewaySpki = "))
            .all(|line| !line.contains("/0")),
        "{shown}"
    );
    assert!(!text.contains("internet"), "{shown}");
    settled(world, 4).await;
    assert!(!stored(world, "phone-plain").exit);

    let hub = hub_until(world, "phone-plain installed on the hub", STEP, |status| {
        spoke_named(status, "phone-plain")["installed"] == true
    })
    .await;
    shows_grant("hub", &hub, "phone-plain", false);
    plans_no_exit("hub", &hub);
    let box2 = world.box2().status().await;
    shows_grant("box2", &box2, "phone-plain", false);
    plans_no_exit("box2", &box2);
    world
        .trace
        .record("test: phone-plain, added without --exit, is installed on the hub and is no exit");
}

/// `device add phone --exit --dns 192.0.2.53`: roster 5, a configuration of twelve lines that routes
/// everything into the tunnel and names the resolver, and the grant, signed. The hub, its gateway, plans the
/// exit for the phone alone through the uplink it is given, and its peer of the phone holds the phone's
/// addresses alone; box2, a member, holds the grant and plans no exit. The phone, and the hub's netmap
/// peers, which no grant changes.
async fn exit_device_added(world: &World, mesh: &str) -> (Stored, Value) {
    let (text, done) = world.spoke_add_with("phone", true, &[RESOLVER]).await;
    done.unwrap_or_else(|error| panic!("device add failed: {error:#}\n{}", without_keys(&text)));
    let shown = without_keys(&text);
    in_order(
        &text,
        &[
            "signed: roster 5",
            "agent: holds roster 5",
            "coordinator: holds roster 5",
            "it reaches the internet through hub, IPv4 only, and asks 192.0.2.53 for names",
        ],
    );
    let config = profile(&text);
    let expected_lines = 12 + usize::from(cfg!(feature = "backend-quinn"));
    assert_eq!(config.len(), expected_lines, "{shown}");
    assert_eq!(
        profile_line(&config, "# Hopak-QuicSeed").is_some(),
        cfg!(feature = "backend-quinn"),
        "{shown}"
    );
    let (address, _) = profile_line(&config, "Address").unwrap();
    let (dns, resolvers) = profile_line(&config, "DNS").unwrap();
    let (mtu, _) = profile_line(&config, "MTU").unwrap();
    assert_eq!(resolvers, "192.0.2.53", "{shown}");
    assert!(address < dns && dns < mtu, "{shown}");
    assert_eq!(
        profile_line(&config, "AllowedIPs").unwrap().1,
        format!("{mesh}, 0.0.0.0/0, ::/0"),
        "{shown}"
    );
    settled(world, 5).await;
    let phone = stored(world, "phone");
    assert!(phone.exit, "{phone:?}");
    assert!(!stored(world, "phone-plain").exit);

    // The hub takes the phone's preshared key after the roster: the exit follows once it is installed.
    let wanted = exit_through(&phone, &[UPLINK]);
    let hub = hub_until(world, "the hub plans the exit", STEP, |status| {
        status["exit"] == wanted
    })
    .await;
    for (name, exit) in [("phone", true), ("phone-plain", false)] {
        assert_eq!(spoke_named(&hub, name)["installed"], true, "{name}: {hub}");
        shows_grant("hub", &hub, name, exit);
    }
    assert_eq!(
        hub["forwarding"]["wanted"],
        serde_json::json!(GATEWAY_FLAGS),
        "{hub}"
    );
    let to_phone: Vec<&Value> = peers_of(&hub, phone.node)
        .into_iter()
        .filter(|peer| peer["device"] == "hpk-gw0")
        .collect();
    assert_eq!(to_phone.len(), 1, "{hub}");
    assert_eq!(
        to_phone[0]["allowed_ips"],
        serde_json::json!([format!("{}/32", phone.v4), format!("{}/128", phone.v6)]),
        "{hub}"
    );
    let box2 = world.box2().status().await;
    plans_no_exit("box2", &box2);
    shows_grant("box2", &box2, "phone", true);
    shows_grant("box2", &box2, "phone-plain", false);
    // box2 reaches the phone through the hub, by the phone's two addresses.
    let to_hub = peers_of(&box2, NodeId::try_from(1_u16).unwrap());
    assert_eq!(to_hub.len(), 1, "{box2}");
    let allowed = to_hub[0]["allowed_ips"].as_array().unwrap();
    for address in [format!("{}/32", phone.v4), format!("{}/128", phone.v6)] {
        assert!(
            allowed.contains(&Value::from(address.as_str())),
            "{address}: {box2}"
        );
    }
    for (who, status) in [("hub", &hub), ("box2", &box2)] {
        let routes = default_routes(status);
        assert!(routes.is_empty(), "{who}: {routes:?}");
    }
    world.trace.record(format!(
        "test: the hub plans the exit for phone alone, through [{UPLINK}] as given; box2 holds the grant \
         and plans none"
    ));
    (phone, hub["netmap"]["peers"].clone())
}

/// The hub's default route moves to [`MOVED_UPLINK`], then away, then back: each time the hub takes the
/// uplinks it is given at its next build, within a tick of its agent, and nothing else changes.
async fn uplinks_move(world: &World, phone: &Stored, peers: &Value) {
    for uplinks in [&[MOVED_UPLINK][..], &[], &[UPLINK]] {
        world.hub.set_uplinks(uplinks);
        let wanted = exit_through(phone, uplinks);
        let hub = hub_until(world, "the hub takes the moved uplink", UPLINK_BOUND, |status| {
            status["exit"] == wanted
        })
        .await;
        assert_eq!(&hub["netmap"]["peers"], peers, "{hub}");
        assert_eq!(
            hub["forwarding"]["wanted"],
            serde_json::json!(GATEWAY_FLAGS),
            "{hub}"
        );
        plans_no_exit("box2", &world.box2().status().await);
        world.trace.record(format!(
            "test: the hub's exit takes the uplinks [{}] within a tick",
            uplinks.join(" ")
        ));
    }
}

/// `device exit phone off`: roster 6 withdraws the grant, the output names the lines to change back, and
/// the hub plans no exit, with the netmap peers of roster 5; `off` again prints that the phone does not
/// have the exit and signs nothing.
async fn exit_off(world: &World, mesh: &str, peers: &Value) {
    let (output, done) = world.device_exit("phone", false, &[]).await;
    done.unwrap_or_else(|error| panic!("device exit failed: {error:#}\n{}", output.text()));
    let node = u16::from(stored(world, "phone").node);
    let restore = format!("  in [Peer]:       AllowedIPs = {mesh}");
    in_order(
        &output.text(),
        &[
            "signed: roster 6",
            "agent: holds roster 6",
            &format!("device \"phone\" (node {node}): internet exit off"),
            "coordinator: holds roster 6",
            "  in [Interface]:  remove the DNS line",
            &restore,
        ],
    );
    settled(world, 6).await;
    assert!(!stored(world, "phone").exit);
    let hub = hub_until(world, "the hub plans no exit", STEP, |status| {
        status["exit"] == no_exit()
    })
    .await;
    plans_no_exit("hub", &hub);
    shows_grant("hub", &hub, "phone", false);
    shows_grant("hub", &hub, "phone-plain", false);
    assert_eq!(spoke_named(&hub, "phone")["installed"], true, "{hub}");
    assert_eq!(&hub["netmap"]["peers"], peers, "{hub}");
    assert_eq!(
        hub["forwarding"]["wanted"],
        serde_json::json!(GATEWAY_FLAGS),
        "{hub}"
    );
    let box2 = world.box2().status().await;
    plans_no_exit("box2", &box2);
    shows_grant("box2", &box2, "phone", false);
    world
        .trace
        .record("test: roster 6 withdraws the exit: neither agent plans one, and no peer changed");

    let (output, done) = world.device_exit("phone", false, &[]).await;
    done.unwrap_or_else(|error| panic!("device exit failed: {error:#}\n{}", output.text()));
    let text = output.text();
    in_order(
        &text,
        &["\"phone\" does not have the internet exit: nothing to sign"],
    );
    assert!(!text.contains("signed:"), "{text}");
    assert_eq!(serials(world).await, (6, 6));
    plans_no_exit("hub", &world.hub.status().await);
    world
        .trace
        .record("test: off again signs nothing; both hold roster 6");
}

/// `device exit phone on --dns 192.0.2.53`: roster 7 grants the exit again, the output names the lines to
/// set, and the hub plans the exit for the phone again, with the netmap peers of roster 5; `on` again
/// prints that the roster holds the grant and signs nothing.
async fn exit_on(world: &World, mesh: &str, phone: &Stored, peers: &Value) {
    let (output, done) = world.device_exit("phone", true, &[RESOLVER]).await;
    done.unwrap_or_else(|error| panic!("device exit failed: {error:#}\n{}", output.text()));
    let set = format!("  in [Peer]:       AllowedIPs = {mesh}, 0.0.0.0/0, ::/0");
    in_order(
        &output.text(),
        &[
            "signed: roster 7",
            "agent: holds roster 7",
            &format!(
                "device \"phone\" (node {}): internet exit on, through \"hub\"",
                u16::from(phone.node)
            ),
            "coordinator: holds roster 7",
            "  in [Interface]:  DNS = 192.0.2.53",
            &set,
        ],
    );
    settled(world, 7).await;
    assert_eq!(stored(world, "phone"), *phone);
    let wanted = exit_through(phone, &[UPLINK]);
    let hub = hub_until(world, "the hub plans the exit again", STEP, |status| {
        status["exit"] == wanted
    })
    .await;
    shows_grant("hub", &hub, "phone", true);
    shows_grant("hub", &hub, "phone-plain", false);
    assert_eq!(&hub["netmap"]["peers"], peers, "{hub}");
    let box2 = world.box2().status().await;
    plans_no_exit("box2", &box2);
    shows_grant("box2", &box2, "phone", true);
    for (who, status) in [("hub", &hub), ("box2", &box2)] {
        let routes = default_routes(status);
        assert!(routes.is_empty(), "{who}: {routes:?}");
    }
    world
        .trace
        .record("test: roster 7 grants the exit again: the hub plans it for phone, and no peer changed");

    let (output, done) = world.device_exit("phone", true, &[RESOLVER]).await;
    done.unwrap_or_else(|error| panic!("device exit failed: {error:#}\n{}", output.text()));
    let text = output.text();
    in_order(
        &text,
        &["device \"phone\": internet exit already on in roster 7: nothing to sign"],
    );
    assert!(!text.contains("signed:"), "{text}");
    assert_eq!(serials(world).await, (7, 7));
    assert_eq!(world.hub.status().await["exit"], wanted);
    world
        .trace
        .record("test: on again signs nothing; both hold roster 7");
}

// The split flow: a device of box2, a gateway without the authority key.

#[test]
fn a_device_prepared_on_box2_is_signed_on_the_hub_and_installed_on_box2_alone() {
    check("split", Other::KeysOnly, split);
}

/// DESIGN.md section 9.1, shape 2 (decision-log rows 160 to 163): box2 joins with the gateway role, and the
/// owner gives it an address for devices. `hopak device prepare phone-b2` on box2 prints the line for the
/// hub and waits; the owner runs that line on the hub without `--force` (box2's `Head` is the exchange the
/// stale-base check asks for), and box2's agent takes the roster, keeps the preshared key and installs the
/// device; the waiting command prints both configurations. The hub's agent, its admin directory and the
/// coordinator's store never hold the preshared key, and the hub routes the device's addresses to box2. A
/// second device that nobody signs is forgotten, with its key, after 15 minutes.
async fn split(seed: u64) -> Run {
    let options = Options {
        gateway: true,
        ..Options::default()
    };
    let (world, token) = gossiping_with(seed, options).await;
    let (output, done) = world.node_set(NAME, "192.0.2.2").await;
    done.unwrap_or_else(|error| panic!("node set failed: {error:#}\n{}", output.text()));
    box2_until(&world, "box2 at roster 4", STEP, |status| {
        status["roster"]["serial"] == 4 && status["node"]["spoke_endpoint"] == "192.0.2.2:51820"
    })
    .await;

    let (prepared, task) = world.prepare("phone-b2", 0);
    let line = within(
        "prepare's line",
        prepared
            .output
            .line("  sudo hopak admin device add phone-b2 --gateway box2 --pubkey "),
    )
    .await;
    let waiting = world.box2().status().await["prepared"].clone();
    assert_eq!(waiting.as_array().map(Vec::len), Some(1), "{waiting}");
    assert_eq!(waiting[0]["state"], "waiting", "{waiting}");
    let (text, done) = world.run_line(&line).await;
    let steps: String = text
        .lines()
        .filter(|line| !line.contains("Key"))
        .collect::<Vec<_>>()
        .join("\n");
    done.unwrap_or_else(|error| panic!("device add failed: {error:#}\n{steps}"));
    for wanted in [
        "signed: roster 5",
        "agent: holds roster 5",
        "agent: the preshared key stays on \"box2\", whose agent installs the device once it holds roster 5",
        "coordinator: holds roster 5",
        "peers: 1 of 1 other agent node(s) announce roster 5",
    ] {
        assert!(text.contains(wanted), "{wanted:?} not in:\n{steps}");
    }
    ended(&prepared.output, task, STEP)
        .await
        .unwrap_or_else(|error| panic!("prepare failed: {error:#}\n{}", prepared.output.text()));
    let shown = prepared.text();
    let device = stored(&world, "phone-b2");
    for wanted in [
        format!(
            "agent: installed device \"phone-b2\" (node {}) from roster 5",
            device.node
        ),
        format!("node {}, {} and {}", device.node, device.v4, device.v6),
        "connects through box2".to_owned(),
        "Endpoint = 192.0.2.2:51820".to_owned(),
        "Configuration for the home network, shown once:".to_owned(),
    ] {
        assert!(shown.contains(&wanted), "{wanted:?} not in:\n{shown}");
    }
    split_installed_on_box2_alone(&world, &shown, device).await;
    split_forgotten_after_its_wait(&world).await;
    world
        .trace
        .record("test: box2's device is installed on box2 alone, and the unsigned one forgotten");
    let trace = world.finish(&token).await;
    Run {
        trace,
        switch_ms: None,
    }
}

/// box2's agent holds the device's preshared key, as its configuration shows it, and installed its peer;
/// the hub's agent lists the device through box2 without its key and routes its addresses to box2; no file
/// of the hub, its admin directory and the coordinator's store included, holds the key.
async fn split_installed_on_box2_alone(world: &World, shown: &str, device: Stored) {
    let status = world.box2().status().await;
    let entry = spoke_named(&status, "phone-b2");
    assert_eq!(entry["psk_held"], true, "{entry}");
    assert_eq!(entry["installed"], true, "{entry}");
    assert_eq!(status["prepared"], serde_json::json!([]), "{status}");
    let hub = world.hub.status().await;
    let entry = spoke_named(&hub, "phone-b2");
    assert_eq!(
        (entry["gateway_name"].clone(), entry["psk_held"].clone()),
        ("box2".into(), false.into())
    );
    let to_box2 = peers_of(&hub, world.box2().invited.node);
    assert!(holds_address(to_box2[0], device.v6), "{hub}");
    let v4 = format!("{}/32", device.v4);
    assert!(
        to_box2[0]["allowed_ips"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ips| *ips == v4.as_str()),
        "{hub}"
    );
    let psk_line = shown
        .lines()
        .find_map(|line| line.strip_prefix("PresharedKey = "))
        .unwrap();
    let psk = *psk_line.parse::<hopak_proto::WgPublicKey>().unwrap().as_bytes();
    let box2_dir = world.box2().dir.clone();
    let held = world::files_holding(&box2_dir, &psk);
    assert_eq!(
        held,
        [box2_dir.join(format!("agent-state/spokes/{}.psk", device.node))]
    );
    for needle in [&psk[..], psk_line.as_bytes()] {
        let found: Vec<_> = world::files_holding(world.rig.path(), needle)
            .into_iter()
            .filter(|path| !path.starts_with(&box2_dir))
            .collect();
        assert_eq!(found, Vec::<std::path::PathBuf>::new());
    }
}

/// A device prepared and never signed: its command ends after 15 minutes and a lease, and box2's agent keeps
/// nothing of it.
async fn split_forgotten_after_its_wait(world: &World) {
    let (late, task) = world.prepare("tablet-b2", 1);
    within(
        "prepare's line",
        late.output.line("  sudo hopak admin device add tablet-b2 "),
    )
    .await;
    let wait = hopakd::PREPARE_TTL + hopakd::PREPARE_LEASE + Duration::from_secs(60);
    let error = ended(&late.output, task, wait).await.unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("the wait ran out after 15 minutes"), "{error}");
    assert!(error.contains("hopak admin device rm tablet-b2"), "{error}");
    let status = world.box2().status().await;
    assert_eq!(status["prepared"], serde_json::json!([]), "{status}");
    let spokes = std::fs::read_dir(world.box2().dir.join("agent-state/spokes"))
        .unwrap()
        .count();
    assert_eq!(spokes, 1, "the first device's key alone");
}
