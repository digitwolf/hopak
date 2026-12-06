//! Property tests of the netmap builder, the differ and the record a driver keeps of a device (DESIGN.md
//! sections 5.2, 12.2 and 14): what holds for any mesh, any clock, any two netmaps and any failures.
//!
//! The meshes are drawn from a small space, so that most draws fall near a rule: up to six members with
//! any roles, static endpoints, records that expire at one of a few times or are missing, up to four
//! spokes bound to any gateway, up to two invites, five policies of which one cannot be used, both
//! freshness modes with statements, and sometimes a second roster of the same serial. Every expiry lies on
//! a grid of 100 s after [`T0`], and the clock on a grid of 50 s, so that a test can look at every moment
//! at which anything could change.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_in_result,
    reason = "workspace member integration test"
)]

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use common::model::{Fault, ModelDevice, now};
use common::{
    GW2, HUB, KIOSK, STOCK, Scene, T0, TABLET, at, gateway_key, invite, member, mesh, node, psk, psks,
    record, rekeyed, spoke,
};
use hopak_core::{
    Access, Device, DeviceId, DeviceSync, IpNet, KEEPALIVE_S, Keepalive, Netmap, NetmapBuilder, Peer,
    PeerKind, PeerOp, WgBackend, WgError, build_netmap, diff,
};
use hopak_policy::Policy;
use hopak_proto::{NodeId, Roles, WallTime, WgPublicKey};
use hopak_trust::{Psk, TrustState};
use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use proptest::sample::Index;

/// The members a draw may hold. The first two are in every draw, and one of them is the node under test.
const MEMBERS: [u8; 6] = [1, 2, 3, 4, 5, 6];
/// The spokes a draw may hold.
const SPOKES: [u8; 4] = [20, 21, 22, 23];
/// The invites a draw may hold.
const INVITES: [u8; 2] = [30, 31];
/// The last moment at which anything in a draw lapses, in grid steps of 100 s after [`T0`].
const LAST_SLOT: u64 = 9;

/// The policies a draw chooses from. Selectors only, since the members of a draw vary; the last one
/// cannot be used.
const POLICIES: [&str; 5] = [
    Policy::INIT,
    "version = 1\n",
    "version = 1\n[[allow]]\nsrc = [\"tag:a\"]\ndst = [\"tag:b\"]\nports = [\"tcp/22\"]\n",
    concat!(
        "version = 1\n",
        "[[allow]]\nsrc = [\"kind:spoke\"]\ndst = [\"tag:a\"]\nports = [\"udp/53\"]\n",
        "[[allow]]\nsrc = [\"tag:b\"]\ndst = [\"kind:spoke\", \"tag:infra\"]\nports = [\"icmp\"]\n",
    ),
    "version = 2\n",
];

/// The moment `slot` grid steps after [`T0`].
fn slot(slot: u64) -> u64 {
    T0 + 100 * slot
}

#[derive(Debug, Clone)]
struct RecordDraw {
    rekeyed: bool,
    lapses: u64,
    mobile: bool,
    gateway_half: bool,
}

#[derive(Debug, Clone)]
struct MemberDraw {
    present: bool,
    /// Any of relay, gateway and witness. Who is the coordinator is drawn once for the mesh.
    roles: Roles,
    /// 0: no static endpoint; 1: an address; 2: a name.
    endpoint: u8,
    /// 0: no tag; 1: `a`; 2: `b`; 3: `infra`.
    tag: u8,
    record: Option<RecordDraw>,
}

#[derive(Debug, Clone)]
struct SpokeDraw {
    present: bool,
    gateway: Index,
    /// `None` never lapses.
    lapses: Option<u64>,
    tag: u8,
    /// Whether the entry commits to the second preshared key of the spoke, as after `spoke rm` and
    /// `spoke add` with the same WireGuard key.
    reissued: bool,
    /// 0: the gateway holds no key for it; 1: the key its entry commits to; 2: another key.
    held: u8,
}

#[derive(Debug, Clone)]
struct InviteDraw {
    present: bool,
    lapses: u64,
    /// 0: dials in; 1: dial-out to an address; 2: dial-out to a name.
    dial: u8,
}

/// One mesh as one node holds it.
#[derive(Debug, Clone)]
struct Draw {
    members: Vec<MemberDraw>,
    coordinator: Option<Index>,
    spokes: Vec<SpokeDraw>,
    invites: Vec<InviteDraw>,
    policy: usize,
    enforce: bool,
    quorum: u32,
    /// The grid step at which the roster goes stale if no witness vouches for it.
    stale_at: u64,
    /// Statements: the member that signs and the grid step up to which it keeps the roster fresh.
    statements: Vec<(Index, u64)>,
    /// A second roster of the same serial that lacks one of the optional members, chosen by this index.
    rival: Option<Index>,
}

fn record_draw() -> impl Strategy<Value = RecordDraw> {
    (any::<bool>(), 1..=LAST_SLOT, any::<bool>(), any::<bool>()).prop_map(
        |(rekeyed, lapses, mobile, gateway_half)| RecordDraw {
            rekeyed,
            lapses,
            mobile,
            gateway_half,
        },
    )
}

fn member_draw() -> impl Strategy<Value = MemberDraw> {
    // The role bits above the coordinator's: relay 2, gateway 4, witness 8.
    let roles = (0..8_u32).prop_map(|bits| Roles::try_from(bits << 1).expect("three known role bits"));
    let record = option::weighted(0.9, record_draw());
    (prop::bool::weighted(0.8), roles, 0..3_u8, 0..4_u8, record).prop_map(
        |(present, roles, endpoint, tag, record)| MemberDraw {
            present,
            roles,
            endpoint,
            tag,
            record,
        },
    )
}

fn spoke_draw() -> impl Strategy<Value = SpokeDraw> {
    let lapses = option::weighted(0.8, 1..=LAST_SLOT);
    // Mostly the right key, so that spokes are installed and reissued keys reach the differ.
    let keys = (
        any::<bool>(),
        prop_oneof![1 => Just(0_u8), 4 => Just(1_u8), 1 => Just(2_u8)],
    );
    (prop::bool::weighted(0.7), any::<Index>(), lapses, 0..3_u8, keys).prop_map(
        |(present, gateway, lapses, tag, (reissued, held))| SpokeDraw {
            present,
            gateway,
            lapses,
            tag,
            reissued,
            held,
        },
    )
}

fn invite_draw() -> impl Strategy<Value = InviteDraw> {
    (any::<bool>(), 1..=LAST_SLOT, 0..3_u8).prop_map(|(present, lapses, dial)| InviteDraw {
        present,
        lapses,
        dial,
    })
}

fn draw() -> impl Strategy<Value = Draw> {
    let lists = (
        vec(member_draw(), MEMBERS.len()),
        vec(spoke_draw(), SPOKES.len()),
        vec(invite_draw(), INVITES.len()),
    );
    let freshness = (
        any::<bool>(),
        1..=2_u32,
        0..=LAST_SLOT,
        vec((any::<Index>(), 0..=LAST_SLOT), 0..3),
    );
    let rest = (
        option::of(any::<Index>()),
        0..POLICIES.len(),
        option::weighted(0.2, any::<Index>()),
    );
    (lists, freshness, rest).prop_map(
        |(
            (members, spokes, invites),
            (enforce, quorum, stale_at, statements),
            (coordinator, policy, rival),
        )| {
            Draw {
                members,
                coordinator,
                spokes,
                invites,
                policy,
                enforce,
                quorum,
                stale_at,
                statements,
                rival,
            }
        },
    )
}

fn tags(tag: u8) -> Vec<String> {
    match tag {
        1 => vec!["a".into()],
        2 => vec!["b".into()],
        3 => vec!["infra".into()],
        _ => Vec::new(),
    }
}

impl Draw {
    /// The members of the draw: the first two always, the others if drawn.
    fn present(&self) -> Vec<(u8, &MemberDraw)> {
        let members = MEMBERS.iter().zip(&self.members).enumerate();
        let present = members.filter(|(index, (_, member))| *index < 2 || member.present);
        present.map(|(_, (id, member))| (*id, member)).collect()
    }

    /// The scene of the draw, and the preshared keys the node under test holds.
    fn scene(&self) -> (Scene, BTreeMap<NodeId, Psk>) {
        let mut scene = Scene::home();
        let present = self.present();
        self.members_into(&mut scene, &present);
        let held = self.spokes_into(&mut scene, &present);
        for (id, drawn) in INVITES.iter().zip(&self.invites) {
            if drawn.present {
                let dial = match drawn.dial {
                    1 => format!("203.0.113.{id}:51821"),
                    2 => format!("i{id}.example.net:51821"),
                    _ => String::new(),
                };
                let entry = invite(*id, &format!("i{id}"), slot(drawn.lapses), &dial);
                scene.roster.invites.push(entry);
            }
        }
        scene.roster.policy_toml = POLICIES[self.policy].into();
        self.freshness_into(&mut scene, &present);
        scene.rival = self.rival.map(|index| {
            let mut rival = scene.roster.clone();
            let optional: Vec<u32> = present.iter().skip(2).map(|(id, _)| u32::from(*id)).collect();
            if optional.is_empty() {
                // The same entries in another payload: a rival that contradicts nothing.
                rival.writer = "another writer".into();
            } else {
                let gone = optional[index.index(optional.len())];
                rival.members.retain(|entry| entry.node_id != gone);
                rival.spokes.retain(|entry| entry.gateway != gone);
            }
            rival
        });
        (scene, held)
    }

    /// Replaces the members and the records of a scene by those of the draw.
    fn members_into(&self, scene: &mut Scene, present: &[(u8, &MemberDraw)]) {
        let coordinator = self
            .coordinator
            .map(|index| present[index.index(present.len())].0);
        scene.roster.members.clear();
        scene.records.clear();
        for (id, drawn) in present {
            let roles = if coordinator == Some(*id) {
                drawn.roles | Roles::COORDINATOR
            } else {
                drawn.roles
            };
            let (address, name) = (
                format!("198.51.100.{id}:51821"),
                format!("n{id}.example.net:51821"),
            );
            let endpoints: &[&str] = match drawn.endpoint {
                1 => &[address.as_str()],
                2 => &[name.as_str()],
                _ => &[],
            };
            let mut entry = member(*id, &format!("n{id}"), roles, endpoints);
            entry.tags = tags(drawn.tag);
            scene.roster.members.push(entry);
            if let Some(drawn) = &drawn.record {
                let mut entry = record(*id);
                entry.not_after = slot(drawn.lapses);
                entry.features = u32::from(drawn.mobile);
                if drawn.rekeyed {
                    entry.wg_pub = rekeyed(*id).into();
                }
                if drawn.gateway_half {
                    entry.gw_pub = gateway_key(*id).into();
                    entry.gw_port = 51_820;
                }
                scene.records.push(entry);
            }
        }
    }

    /// Replaces the spokes of a scene by those of the draw, each bound to one of the draw's gateways, and
    /// returns the preshared keys the node under test holds for them.
    fn spokes_into(&self, scene: &mut Scene, present: &[(u8, &MemberDraw)]) -> BTreeMap<NodeId, Psk> {
        let gateways = present
            .iter()
            .filter(|(_, drawn)| drawn.roles.contains(Roles::GATEWAY));
        let gateways: Vec<u8> = gateways.map(|(id, _)| *id).collect();
        let mut held = BTreeMap::new();
        scene.roster.spokes.clear();
        for (id, drawn) in SPOKES.iter().zip(&self.spokes) {
            if !drawn.present || gateways.is_empty() {
                continue;
            }
            let gateway = gateways[drawn.gateway.index(gateways.len())];
            let mut entry = spoke(
                *id,
                &format!("s{id}"),
                gateway,
                drawn.lapses.map(slot).unwrap_or(0),
            );
            entry.tags = tags(drawn.tag);
            // The fixture entry commits to the first key of the spoke.
            let committed = if drawn.reissued { psk(*id + 0x40) } else { psk(*id) };
            entry.psk_commit = committed.commit(mesh(), node(*id)).into();
            scene.roster.spokes.push(entry);
            match drawn.held {
                1 => held.insert(node(*id), committed),
                2 => held.insert(node(*id), psk(*id + 1)),
                _ => None,
            };
        }
        held
    }

    /// Sets the freshness parameters and the statements of a scene to those of the draw.
    fn freshness_into(&self, scene: &mut Scene, present: &[(u8, &MemberDraw)]) {
        let ttl = u64::from(scene.params_mut().freshness_ttl_s);
        // Vouched for at this time, the roster is fresh up to the second before the grid step, so that it
        // goes stale on the grid.
        let fresh_until = |step: u64| slot(step) - ttl - 1;
        scene.roster.issued_at = fresh_until(self.stale_at);
        scene.params_mut().freshness_mode = if self.enforce { 2 } else { 1 };
        scene.params_mut().freshness_quorum = self.quorum;
        let statements = self.statements.iter();
        let statements =
            statements.map(|(signer, step)| (present[signer.index(present.len())].0, fresh_until(*step)));
        scene.statements = statements.collect();
    }
}

/// A draw as a node holds it: the verified state, and the preshared keys of the node under test.
struct World {
    state: TrustState,
    held: BTreeMap<NodeId, Psk>,
}

impl World {
    fn new(draw: &Draw) -> Self {
        let (scene, held) = draw.scene();
        Self {
            state: scene.state(),
            held,
        }
    }

    /// The netmap of one of the first two members, which every draw holds, and its next change.
    fn build(&self, me: u8, now: u64) -> (Netmap, Option<WallTime>) {
        build_netmap(&self.state, node(me), &self.held, at(now)).expect("the first two members are in force")
    }
}

/// The fixture mesh, and the same mesh with two spokes swapped between the hub and the second gateway, as
/// node 1 (the hub, which holds the keys of its spokes) or node 2 (a relay) holds them: between the two the
/// addresses of a spoke move each way between two peers of one device. Made once.
fn swapping() -> &'static [World; 2] {
    static WORLDS: OnceLock<[World; 2]> = OnceLock::new();
    WORLDS.get_or_init(|| {
        let mut scene = Scene::home();
        let first = scene.state();
        scene.spoke_mut(STOCK).gateway = u32::from(GW2);
        scene.spoke_mut(TABLET).gateway = u32::from(HUB);
        scene.roster.serial = 2;
        let held = || psks(&[STOCK, KIOSK, TABLET]);
        [
            World {
                state: first,
                held: held(),
            },
            World {
                state: scene.state(),
                held: held(),
            },
        ]
    })
}

/// The state of the fixture mesh, made once: another roster for a builder to have seen.
fn home() -> &'static TrustState {
    static HOME: OnceLock<TrustState> = OnceLock::new();
    HOME.get_or_init(|| Scene::home().state())
}

/// The clock: any moment of the 50 s grid from [`T0`] to past the last expiry.
fn clock() -> impl Strategy<Value = u64> {
    (0..=2 * LAST_SLOT + 2).prop_map(|step| T0 + 50 * step)
}

/// What the differ relies on in every device of a netmap: keys in rising order, none twice, and no
/// address allowed to two peers.
fn check_device(netmap: &Netmap, device: DeviceId) -> Result<(), TestCaseError> {
    let Some(device) = netmap.device(device) else {
        return Ok(());
    };
    let peers = device.peers();
    let keys: Vec<_> = peers.iter().map(hopak_core::Peer::key).collect();
    prop_assert!(keys.array_windows().all(|[a, b]| a < b), "{:?}", keys);
    for (position, peer) in peers.iter().enumerate() {
        let allowed = peer.allowed_ips();
        prop_assert!(allowed.array_windows().all(|[a, b]| a < b), "{:?}", allowed);
        prop_assert!(!allowed.is_empty(), "{:?}", peer);
        for other in peers.iter().skip(position + 1) {
            let held = |net: &&IpNet| other.allowed_ips().iter().any(|held| held.overlaps(**net));
            prop_assert_eq!(allowed.iter().find(held), None, "{:?} and {:?}", peer, other);
        }
        prop_assert_eq!(device.peer(&peer.key()).map(Peer::node), Some(peer.node()));
        prop_assert_eq!(device.peer_of(peer.node()).map(Peer::key), Some(peer.key()));
    }
    Ok(())
}

/// Applies `diff(old, new)` for one device to a model in the old state whose peers have all roamed, and
/// checks every step and the result.
fn check_difference(
    device: DeviceId,
    old: &Netmap,
    new: &Netmap,
    ports: &[u16],
) -> Result<(), TestCaseError> {
    let ops = diff(device, Some(old), new);
    let existed = |key: &WgPublicKey| {
        old.device(device)
            .is_some_and(|device| device.peer(key).is_some())
    };
    let mut model = ModelDevice::holding(old.device(device));
    let keys: Vec<_> = model.peers.keys().copied().collect();
    for (key, port) in keys.iter().zip(ports.iter().cycle()) {
        model.roam(*key, SocketAddr::from(([203, 0, 113, 200], *port)));
    }
    let roamed = model.endpoints();
    for (step, op) in ops.iter().enumerate() {
        // The model refuses an operation that would put an address on two peers.
        prop_assert_eq!(model.apply_one(op), Ok(()), "step {} of {:?}", step, ops);
        match op {
            PeerOp::Upsert {
                key,
                initial_endpoint,
                ..
            } => prop_assert!(!existed(key) || initial_endpoint.is_none(), "{:?}", op),
            PeerOp::SetKeepalive { key, .. } | PeerOp::Remove { key } => {
                prop_assert!(existed(key), "{:?}", op);
            }
            PeerOp::SetEndpoint { .. } | PeerOp::SetEndpointIf { .. } => {
                prop_assert!(false, "the differ wrote an endpoint: {:?}", op);
            }
        }
    }
    let wanted = ModelDevice::holding(new.device(device));
    prop_assert_eq!(model.settings(), wanted.settings(), "{:?}", ops);
    // A peer that stayed is where it had roamed to; a new one is at its first static address.
    for (key, peer) in &model.peers {
        let created_at = || {
            new.device(device)
                .and_then(|device| device.peer(key)?.initial_endpoint())
        };
        let expected = roamed.get(key).copied().or_else(created_at);
        prop_assert_eq!(peer.endpoint, expected, "{:?}", ops);
    }
    // Operations are emitted when the two states differ, and one kind also when they do not: a
    // keepalive that stops following the path is written whatever its number, because the device may
    // hold what the path manager last set.
    let unchanged = wanted.settings() == ModelDevice::holding(old.device(device)).settings();
    let followed_path = |op: &PeerOp| {
        let before = old.device(device).and_then(|device| device.peer(&op.key()));
        let takes_over = matches!(op, PeerOp::SetKeepalive { .. });
        takes_over && before.map(Peer::keepalive) == Some(Keepalive::ByPath)
    };
    prop_assert!(unchanged || !ops.is_empty());
    prop_assert!(!unchanged || ops.iter().all(followed_path), "{:?}", ops);
    for op in ops.iter().filter(|op| matches!(op, PeerOp::SetKeepalive { .. })) {
        let plan = |netmap: &Netmap| netmap.device(device)?.peer(&op.key()).map(Peer::keepalive);
        prop_assert_ne!(plan(old), plan(new), "{:?}", op);
    }
    // Whatever the path manager had set for a peer whose keepalive followed its path, a keepalive that
    // the new netmap fixes stands on the device afterwards. The comparison of the settings above cannot
    // see this, because a device that holds a netmap is taken to hold 0 for such a peer.
    let mut driven = ModelDevice::holding(old.device(device));
    for peer in old.device(device).map(Device::peers).unwrap_or(&[]) {
        if peer.keepalive() == Keepalive::ByPath {
            let by_path = PeerOp::SetKeepalive {
                key: peer.key(),
                keepalive_s: KEEPALIVE_S,
            };
            prop_assert_eq!(driven.apply_one(&by_path), Ok(()));
        }
    }
    prop_assert_eq!(driven.apply_all(&ops), Ok(()), "{:?}", ops);
    for peer in new.device(device).map(Device::peers).unwrap_or(&[]) {
        if let Keepalive::Fixed { keepalive_s } = peer.keepalive() {
            let held = driven.peers.get(&peer.key()).map(|held| held.keepalive_s);
            prop_assert_eq!(held, Some(keepalive_s), "{:?} after {:?}", peer, ops);
        }
    }
    // From nothing, the same netmap is reached as well.
    let mut empty = ModelDevice::default();
    prop_assert_eq!(empty.apply_all(&diff(device, None, new)), Ok(()));
    prop_assert_eq!(empty.settings(), wanted.settings());
    Ok(())
}

/// How the `apply` of one step of a driver goes wrong, if it does.
#[derive(Debug, Clone)]
enum Trouble {
    /// It succeeds.
    None,
    /// It fails after part of the list, at this position of it.
    After(Index),
    /// It fails after the operations at the positions set here took effect, each one the model takes.
    Partly(Vec<bool>),
}

impl Trouble {
    /// The failure of a list of `len` operations.
    fn fault(&self, len: usize) -> Option<Fault> {
        match self {
            Self::None => None,
            Self::After(index) => Some(Fault::After {
                applied: index.index(len + 1),
            }),
            Self::Partly(taken) => {
                let applied = taken.iter().enumerate().filter(|(_, taken)| **taken);
                Some(Fault::Partly {
                    applied: applied.map(|(position, _)| position).collect(),
                })
            }
        }
    }
}

fn trouble() -> impl Strategy<Value = Trouble> {
    prop_oneof![
        2 => Just(Trouble::None),
        1 => any::<Index>().prop_map(Trouble::After),
        1 => vec(any::<bool>(), 0..48).prop_map(Trouble::Partly),
    ]
}

/// One step of a driver: the netmap of a draw at a time, how its `apply` goes, and whether the driver
/// takes a snapshot before it asks for the list.
type Step = (Index, u64, Trouble, bool);

/// Drives one device of node `me` through the steps with a [`DeviceSync`] and a model, and checks every
/// step: the model takes every operation it is meant to (so no address is on two peers and no setting is
/// written to a peer that is missing), no endpoint of a peer that exists is written, and after every
/// `apply` that succeeds the device holds the netmap.
fn drive(
    worlds: &[&World],
    me: u8,
    device: DeviceId,
    steps: &[Step],
    ports: &[u16],
) -> Result<(), TestCaseError> {
    let mut sync = DeviceSync::new(device);
    let mut model = ModelDevice::default();
    for (round, (world, now_at, trouble, snapshot)) in steps.iter().enumerate() {
        let netmap = Arc::new(worlds[world.index(worlds.len())].build(me, *now_at).0);
        // Every peer has roamed since the last step.
        let keys: Vec<_> = model.peers.keys().copied().collect();
        for (key, port) in keys.iter().zip(ports.iter().cycle().skip(round)) {
            model.roam(*key, SocketAddr::from(([203, 0, 113, 200], *port)));
        }
        let roamed = model.endpoints();
        let live = now(model.snapshot()).expect("the model reads");
        let asked = sync.ops(&netmap, snapshot.then_some(live.as_slice()));
        prop_assert!(asked.is_some() || !sync.is_known());
        let ops = asked.unwrap_or_else(|| sync.ops(&netmap, Some(&live)).expect("a snapshot was given"));
        for op in &ops {
            let writes = matches!(op, PeerOp::SetEndpoint { .. } | PeerOp::SetEndpointIf { .. });
            prop_assert!(!writes, "an endpoint was written: {:?}", op);
        }
        model.fault = trouble.fault(ops.len());
        let outcome = now(model.apply(&ops));
        let fails = !matches!(trouble, Trouble::None);
        // `Other` is a refusal of the model: the list put an address on two peers or named a peer that
        // is missing. `Busy` is the failure the step injected.
        let expected = if fails { Err(WgError::Busy) } else { Ok(()) };
        prop_assert_eq!(&outcome, &expected, "step {} of {:?}: {:?}", round, steps, ops);
        sync.applied(&outcome);
        for (key, endpoint) in &roamed {
            if let Some(peer) = model.peers.get(key) {
                prop_assert_eq!(peer.endpoint, Some(*endpoint), "step {}: {:?}", round, ops);
            }
        }
        if !fails {
            let wanted = ModelDevice::holding(netmap.device(device));
            prop_assert_eq!(model.settings(), wanted.settings(), "step {}: {:?}", round, ops);
            prop_assert!(sync.is_known());
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn the_same_inputs_give_the_same_netmap_with_no_address_on_two_peers(
        draw in draw(),
        times in vec(clock(), 3),
    ) {
        let world = World::new(&draw);
        for (me, now) in [1, 2].into_iter().flat_map(|me| times.iter().map(move |now| (me, *now))) {
            let (netmap, next) = world.build(me, now);
            let again = world.build(me, now);
            prop_assert_eq!(&again.0, &netmap);
            prop_assert_eq!(again.1, next);
            // A builder that has seen another roster and another time gives the same.
            let mut builder = NetmapBuilder::new(node(me));
            let _ignored = builder.build(home(), &world.held, at(T0));
            let _ignored = builder.build(&world.state, &world.held, at(now + 50));
            let kept = builder.build(&world.state, &world.held, at(now)).expect("as above");
            prop_assert_eq!(&kept.0, &netmap);
            prop_assert_eq!(kept.1, next);
            // What the differ relies on.
            check_device(&netmap, DeviceId::Mesh)?;
            check_device(&netmap, DeviceId::Gateway)?;
            prop_assert_eq!(netmap.gateway().is_some(), netmap.roles().contains(Roles::GATEWAY));
            prop_assert!(diff(DeviceId::Mesh, Some(&netmap), &again.0).is_empty());
            prop_assert!(diff(DeviceId::Gateway, Some(&netmap), &again.0).is_empty());
            // Every relay of the netmap is a peer whose entry owns the relay's prefix, and the mesh
            // interface carries this node's address in it.
            for relay in netmap.relays() {
                let peer = netmap.mesh().peer(&relay.key()).expect("a relay is a peer");
                prop_assert_eq!(peer.node(), relay.node());
                prop_assert!(peer.allowed_ips().contains(&relay.prefix().into()), "{:?}", peer);
                let carried = netmap.mesh().addresses().contains(&relay.local().into());
                prop_assert!(carried, "{:?}", netmap.mesh());
            }
        }
    }

    #[test]
    fn the_next_change_is_exactly_the_next_moment_the_netmap_changes(
        draw in draw(),
        times in vec(clock(), 2),
    ) {
        let world = World::new(&draw);
        for (me, now) in [1, 2].into_iter().flat_map(|me| times.iter().map(move |now| (me, *now))) {
            let (netmap, next) = world.build(me, now);
            // Every expiry of a draw lies on the grid or at a record's 90-day soft-rotation /
            // 360-day mandatory key-expiry boundary (CRYPTO-07), so the first later moment in this
            // sorted list with another netmap is the first such moment at all.
            let grid = (1..)
                .map(|step| now + 50 * step)
                .take_while(|time| *time <= slot(LAST_SLOT) + 100)
                .chain(
                    [
                        T0 + hopak_proto::KEY_ROTATION_SECS,
                        T0 + hopak_proto::KEY_MAX_LIFETIME_SECS,
                    ]
                    .into_iter()
                    .filter(|time| *time > now),
                );
            let mut grid = grid;
            let changes = grid.find(|time| world.build(me, *time).0 != netmap);
            prop_assert_eq!(next.map(u64::from), changes, "node {} at T0 + {}", me, now - T0);
            if let Some(time) = changes {
                // Up to the second before, nothing has changed, and the builder says the same.
                let (before, same) = world.build(me, time - 1);
                prop_assert_eq!(&before, &netmap);
                prop_assert_eq!(same, next);
                // At that second it names a later moment, or none.
                let (_, after) = world.build(me, time);
                prop_assert!(after.is_none_or(|after| u64::from(after) > time), "{:?}", after);
            } else {
                // Nothing changes on the grid, nor ever after.
                prop_assert_eq!(&world.build(me, slot(LAST_SLOT) + 1_000_000).0, &netmap);
                prop_assert_eq!(&world.build(me, u64::MAX).0, &netmap);
            }
        }
    }

    #[test]
    fn applying_a_difference_to_a_device_in_the_old_state_yields_the_new_one(
        old in draw(),
        new in draw(),
        times in vec((clock(), clock()), 3),
        ports in vec(1024..u16::MAX, 16),
    ) {
        let (old, new) = (World::new(&old), World::new(&new));
        let views = [1, 2].into_iter().flat_map(|me| times.iter().map(move |times| (me, *times)));
        for (me, (old_now, new_now)) in views {
            let ((first, _), (second, _)) = (old.build(me, old_now), new.build(me, new_now));
            // The same mesh at two times, as the clock alone changes a netmap.
            let (later, _) = old.build(me, new_now);
            for device in [DeviceId::Mesh, DeviceId::Gateway] {
                // Two meshes over the same nodes and keys, each way.
                check_difference(device, &first, &second, &ports)?;
                check_difference(device, &second, &first, &ports)?;
                check_difference(device, &first, &later, &ports)?;
                // Nothing is left to do once a device holds its netmap.
                prop_assert!(diff(device, Some(&second), &second).is_empty());
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn a_device_kept_by_its_record_holds_the_netmap_after_every_apply_that_succeeds(
        draws in vec(draw(), 1),
        me in 1..=2_u8,
        steps in vec((any::<Index>(), clock(), trouble(), any::<bool>()), 1..10),
        ports in vec(1024..u16::MAX, 8),
    ) {
        let drawn: Vec<World> = draws.iter().map(World::new).collect();
        let worlds: Vec<&World> = swapping().iter().chain(&drawn).collect();
        for device in [DeviceId::Mesh, DeviceId::Gateway] {
            drive(&worlds, me, device, &steps, &ports)?;
        }
    }
}

#[test]
fn the_draws_reach_the_cases_the_properties_are_about() {
    // A property over draws that never held a spoke, a relay or a lapse would prove little. This counts,
    // over the draws of a fixed seed, how often each case that matters came up.
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    let mut runner = TestRunner::deterministic();
    let (mut spokes, mut restricted, mut invites, mut faults, mut changes, mut moves) = (0, 0, 0, 0, 0, 0);
    let mut last: Option<Netmap> = None;
    for round in 0..64_u64 {
        let draw = draw().new_tree(&mut runner).expect("a draw").current();
        let world = World::new(&draw);
        for (me, step) in [(1, round % 12), (2, (round + 5) % 12), (1, 11 - round % 12)] {
            let (netmap, next) = world.build(me, T0 + 50 * step);
            spokes += usize::from(netmap.gateway().is_some_and(|device| !device.peers().is_empty()));
            let peers = netmap.mesh().peers();
            let is_restricted = |peer: &Peer| match peer.kind() {
                PeerKind::Member(member) => member.access() == Access::ControlOnly,
                PeerKind::Spoke(_) | PeerKind::Invite => false,
            };
            restricted += usize::from(peers.iter().any(is_restricted));
            invites += usize::from(peers.iter().any(|peer| *peer.kind() == PeerKind::Invite));
            faults += usize::from(netmap.policy().fault().is_some());
            changes += usize::from(next.is_some());
            if let Some(last) = &last {
                let ops = diff(DeviceId::Mesh, Some(last), &netmap);
                let upserts = |key: WgPublicKey| {
                    let of_key = ops.iter().filter(|op| op.key() == key);
                    of_key.filter(|op| matches!(op, PeerOp::Upsert { .. })).count()
                };
                // A peer that is upserted twice lost an address to one peer and gained one from another.
                moves += usize::from(ops.iter().any(|op| upserts(op.key()) > 1));
            }
            last = Some(netmap);
        }
    }
    let counts = [spokes, restricted, invites, faults, changes, moves];
    assert!(counts.iter().all(|count| *count >= 5), "{counts:?}");
}
