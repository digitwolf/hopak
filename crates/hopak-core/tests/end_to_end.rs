//! The whole chain in one piece and without I/O: the hub of milestone 1 with one stock spoke (DESIGN.md
//! section 16.2), from keys and signed rosters to the operations on its two WireGuard devices.
//!
//! Every crate of the workspace takes part. The admin side builds, validates and signs with `hopak-proto`
//! and `hopak-trust`; the objects cross a framed stream; the hub verifies them into a `TrustState`,
//! compiles the policy with `hopak-policy`, builds its netmap and feeds the differ's operations to a
//! device through the backend port of `hopak-core`. The assertions are the addresses, routes and peers
//! that sections 7.1 to 7.3 and 9 give for this mesh, written out, and the four things of the milestone's
//! exit criteria that need no kernel: a restart from the cache, `spoke rm`, a lapsed spoke and a roster
//! that no authority signed.
//!
//! Every key and preshared key here is test data made from a constant seed. None ever configured a device.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::panic_in_result_fn,
    reason = "workspace member integration test"
)]

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;

use hopak_core::{
    DeviceId, DeviceSpec, Keepalive, Netmap, PeerKind, PeerOp, Route, WgBackend, WgError, build_netmap, diff,
    prune,
};
use hopak_policy::{ForwardDirection, Policy, PortSpec, check, compile};
use hopak_proto::frame::{self, FrameDecoder};
use hopak_proto::signed::{self, encode_payload};
use hopak_proto::wire::{self, envelope::Msg};
use hopak_proto::{FreshnessStmt, MeshId, NodeId, NodeRecord, Roles, Roster, WallTime, WgPublicKey};
use hopak_trust::{
    Anchor, AuthoritySecretKey, Batch, FreshnessVerdict, IdentitySecretKey, Psk, RecordRejection,
    RosterRejection, Signed, SignedError, SpokeRefusal, TrustState, WgSecretKey, roster_hash,
};

use common::TestResult;
use common::model::{ModelDevice, now};

/// The day `init` ran.
const T0: u64 = 1_800_000_000;
/// A day in seconds.
const DAY: u64 = 86_400;
/// The first second at which the spoke's entry no longer holds: the default of 180 days.
const SPOKE_LAPSES: u64 = T0 + 180 * DAY;
/// The moment the hub looks at its state: an hour after `init`.
const NOW: u64 = T0 + 3600;

/// The hub's node id.
const HUB: u16 = 1;
/// The spoke's node id: node 20 of the example in DESIGN.md section 7.3.
const PHONE: u16 = 20;

/// The mesh prefix of the example in DESIGN.md section 7.1.
const MESH4: &str = "100.80.7.0/24";
/// The UDP port of `hpk0` and of `hpk-gw0`, the defaults of the node record.
const WG_PORT: u16 = 51_821;
const GW_PORT: u16 = 51_820;

/// The mesh id: 32 bytes 0x4D. Its ULA prefix is `fdf8:261a:56bb::/48`, the byte `fd` and the first five
/// bytes of SHA-256 over the id, computed with Python's hashlib and not with the code under test.
fn mesh() -> MeshId {
    MeshId::from_bytes([0x4D; 32])
}

fn node(id: u16) -> NodeId {
    NodeId::try_from(id).expect("a node id from 1")
}

fn at(secs: u64) -> WallTime {
    WallTime::from(secs)
}

/// Every key of the scenario, each from a seed of 32 equal bytes.
struct Keys {
    /// The authority key, which only the admin tool holds.
    authority: AuthoritySecretKey,
    /// The hub's identity key.
    identity: IdentitySecretKey,
    /// The hub's mesh key, on `hpk0`.
    mesh: WgSecretKey,
    /// The hub's gateway key, on `hpk-gw0`.
    gateway: WgSecretKey,
    /// The spoke's key, which the admin tool makes and shows once.
    phone: WgSecretKey,
    /// The spoke's preshared key, which never leaves the gateway.
    psk: Psk,
}

impl Keys {
    fn new() -> Self {
        Self {
            authority: AuthoritySecretKey::from_bytes(&[0xA0; 32]),
            identity: IdentitySecretKey::from_bytes(&[0xB1; 32]),
            mesh: WgSecretKey::from_bytes(&[0xC1; 32]),
            gateway: WgSecretKey::from_bytes(&[0xC2; 32]),
            phone: WgSecretKey::from_bytes(&[0xD0; 32]),
            psk: Psk::from_bytes(&[0xE0; 32]),
        }
    }

    /// The preshared keys the hub's agent holds, by spoke.
    fn psks(&self) -> BTreeMap<NodeId, Psk> {
        BTreeMap::from([(node(PHONE), Psk::from_bytes(self.psk.expose_bytes()))])
    }
}

/// The policy of a roster that lists the spoke: what `init` writes, and a test for what the first exit
/// criterion of the milestone asks for, a ping and an SSH session from the phone to the hub.
fn policy_with_test() -> String {
    let test = "\n[[test]]\nsrc   = \"phone-stock\"\nallow = [\"hub:icmp\", \"hub:tcp/22\"]\n";
    [Policy::INIT, test].concat()
}

/// The roster message the admin tool builds at `serial`: 1 is what `init` writes, 2 adds the spoke as
/// `spoke add` does, 3 removes it again as `spoke rm` does and leaves its id as a tombstone.
fn roster_message(keys: &Keys, serial: u64) -> wire::Roster {
    let with_spoke = serial == 2;
    let spoke = wire::Spoke {
        node_id: PHONE.into(),
        name: "phone-stock".into(),
        wg_pub: keys.phone.public_key().into(),
        gateway: HUB.into(),
        tags: vec!["spoke".into()],
        psk_commit: keys.psk.commit(mesh(), node(PHONE)).into(),
        not_after: SPOKE_LAPSES,
        renewals: 0,
        exit: false,
        quic_spki_commit: Vec::new(),
    };
    wire::Roster {
        format: 1,
        mesh_id: mesh().into(),
        serial,
        issued_at: T0 + serial,
        authorities: vec![keys.authority.public_key().to_wire()],
        params: Some(wire::Params {
            mesh4: MESH4.into(),
            mtu: 1280,
            dns_suffix: "mesh.internal".into(),
            min_cap: 1,
            freshness_mode: 1,
            freshness_ttl_s: 14 * 24 * 3600,
            freshness_quorum: 1,
            pq_mode: 0,
            control_port: 8765,
            sync_port: 8767,
        }),
        members: vec![wire::Member {
            node_id: HUB.into(),
            name: "hub".into(),
            identity_pub: keys.identity.public_key().to_wire(),
            tags: Vec::new(),
            roles: Roles::ALL.bits(),
            static_endpoints: vec!["home.example.net:51821".into()],
            min_record_seq: 0,
            spoke_endpoint: "home.example.net:51820".into(),
            allowed_exits: Vec::new(),
        }],
        spokes: if with_spoke { vec![spoke] } else { Vec::new() },
        invites: Vec::new(),
        tombstones: if serial > 2 {
            vec![PHONE.into()]
        } else {
            Vec::new()
        },
        policy_toml: if with_spoke {
            policy_with_test()
        } else {
            Policy::INIT.into()
        },
        writer: "end-to-end test".into(),
    }
}

/// The validated roster of a message: what a signer signs, and what a verifier gets back.
fn validated(message: &wire::Roster) -> Roster {
    let payload = encode_payload(message).expect("the roster is far below its size limit");
    Roster::from_payload(payload).expect("the roster keeps every structural rule")
}

/// The roster the admin tool signs at `serial`.
fn roster(keys: &Keys, serial: u64) -> Roster {
    validated(&roster_message(keys, serial))
}

/// The hub's node record, as its agent signs it on the day of `init`.
fn record(keys: &Keys) -> NodeRecord {
    let message = wire::NodeRecord {
        mesh_id: mesh().into(),
        node_id: HUB.into(),
        seq: T0,
        wg_pub: keys.mesh.public_key().into(),
        gw_pub: keys.gateway.public_key().into(),
        wg_port: WG_PORT.into(),
        gw_port: GW_PORT.into(),
        cap: 1,
        features: 0,
        local_endpoints: vec!["192.0.2.10:51821".into()],
        issued_at: T0,
        not_after: T0 + 90 * DAY,
        next_wg_pub: Vec::new(),
        key_issued_at: 0,
        quic_spki_commit: Vec::new(),
        gw_quic_spki_commit: Vec::new(),
    };
    let payload = encode_payload(&message).expect("the record is far below its size limit");
    NodeRecord::from_payload(payload).expect("the agent signs valid records only")
}

/// The hub's statement, as a witness, that it holds `roster`.
fn statement(roster: &Roster, time: u64) -> FreshnessStmt {
    let message = wire::FreshnessStmt {
        mesh_id: mesh().into(),
        serial: roster.serial().into(),
        roster_hash: roster_hash(roster).into(),
        time,
        crl_number: 0,
    };
    let payload = encode_payload(&message).expect("the statement is far below its size limit");
    FreshnessStmt::from_payload(payload).expect("the agent signs valid statements only")
}

/// Sends signed objects as a control or a sync stream does (DESIGN.md sections 4.2 and 13.3): one `Update`
/// in one frame. The receiver reads the stream in two pieces, the second of them the last byte alone,
/// counts and decodes the frame, and holds envelopes of which it has verified nothing.
fn deliver(update: wire::Update) -> Result<Batch, Box<dyn std::error::Error>> {
    let mut stream = Vec::new();
    frame::encode(&Msg::Update(update).into(), &mut stream)?;

    let mut decoder = FrameDecoder::new();
    let (mut first, mut last) = stream.split_at(stream.len() - 1);
    assert_eq!(
        decoder.next_frame(&mut first)?,
        None,
        "a frame that lacks a byte is no frame"
    );
    let body = decoder
        .next_frame(&mut last)?
        .ok_or("the last byte completes the frame")?;
    assert!(decoder.is_idle() && last.is_empty(), "the stream held one frame");
    let Msg::Update(update) = frame::decode_envelope(&body)? else {
        return Err("the frame holds an update".into());
    };
    Ok(Batch {
        rosters: update.roster_path,
        records: update.records,
        freshness: update.freshness,
        crls: update.crls,
    })
}

/// The hub's state once its agent has taken the rosters of `init` and of `spoke add`, its own record and
/// its own freshness statement, all from one `Update`.
fn hub_with_spoke(keys: &Keys) -> Result<TrustState, Box<dyn std::error::Error>> {
    let (first, second) = (roster(keys, 1), roster(keys, 2));
    let update = wire::Update {
        roster_path: vec![
            keys.authority.sign(&first).into_wire(),
            keys.authority.sign(&second).into_wire(),
        ],
        records: vec![keys.identity.sign(&record(keys)).into_wire()],
        freshness: vec![keys.identity.sign(&statement(&second, T0 + 60)).into_wire()],
        presence: None,
        server_time: 0,
        crls: Vec::new(),
    };
    // The machine that ran `init` is anchored on the authority's public key and holds nothing else.
    let anchor = Anchor::AuthorityKey {
        key: keys.authority.public_key(),
    };
    let mut state = TrustState::new(mesh(), anchor);
    let report = state.apply_batch(deliver(update)?);
    assert_eq!(report.refused(), 0, "{report:?}");
    assert!(report.is_changed());
    assert_eq!(report.alarms().count(), 0);
    Ok(state)
}

/// A route as `ip route` would show it, in the form of the listing in DESIGN.md section 7.3.
fn route_line(route: &Route) -> String {
    let mut line = format!("{} dev {}", route.dst(), route.device());
    if let Some(src) = route.src() {
        write!(line, " src {src}").expect("writing to a string");
    }
    if let Some(mtu) = route.mtu() {
        write!(line, " mtu {mtu}").expect("writing to a string");
    }
    if let Some(advmss) = route.advmss() {
        write!(line, " advmss {advmss}").expect("writing to a string");
    }
    line
}

fn routes(netmap: &Netmap) -> Vec<String> {
    netmap.routes().iter().map(route_line).collect()
}

fn strings<T: ToString>(items: &[T]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

/// The keys of the peers a device holds, read through the port.
fn peer_keys(device: &mut ModelDevice) -> Vec<WgPublicKey> {
    let stats = now(device.snapshot()).expect("the model answers");
    stats.iter().map(|peer| peer.key).collect()
}

/// What the trust state says once everything is verified: the roster of `spoke add` is in force, the
/// hub's own statement keeps it fresh, and the gateway admits the spoke with the preshared key it holds
/// and with no other.
fn check_state(keys: &Keys, state: &TrustState) -> TestResult {
    let second = roster(keys, 2);
    assert_eq!(state.serial(), Some(second.serial()));
    assert_eq!(state.hash(), Some(roster_hash(&second)));
    let verified = state.roster().ok_or("a roster is in force")?;
    assert_eq!(verified.signer(), keys.authority.public_key());
    assert_eq!(
        verified.object().payload(),
        second.payload(),
        "the payload is kept as it was signed"
    );
    assert_eq!(
        strings(
            &state
                .members()
                .map(|member| member.name().as_str())
                .collect::<Vec<_>>()
        ),
        ["hub"]
    );
    assert!(state.withheld().is_empty() && state.equivocation().is_none());

    let record = state.record(node(HUB)).ok_or("the hub's record is held")?;
    assert_eq!(record.signer(), keys.identity.public_key());
    let gateway = record
        .object()
        .gateway()
        .ok_or("the hub's record has a gateway key")?;
    assert_eq!(
        (gateway.key(), gateway.port()),
        (keys.gateway.public_key(), GW_PORT)
    );

    let freshness = state.freshness(at(NOW)).ok_or("a roster is in force")?;
    assert_eq!(
        (freshness.verdict, freshness.witnesses),
        (FreshnessVerdict::Fresh, 1)
    );
    assert_eq!(
        freshness.as_of,
        at(T0 + 60),
        "the hub's own statement is the newest word"
    );

    let (hub, phone) = (node(HUB), node(PHONE));
    let entry = state.admit_spoke(hub, phone, &keys.psk, at(NOW))?;
    assert_eq!(entry.wg_key(), keys.phone.public_key());
    let other = Psk::from_bytes(&[0xE1; 32]);
    let refused = state.admit_spoke(hub, phone, &other, at(NOW));
    assert!(
        matches!(refused, Err(SpokeRefusal::PskMismatch { .. })),
        "{refused:?}"
    );
    let lapsed = state.admit_spoke(hub, phone, &keys.psk, at(SPOKE_LAPSES));
    assert!(matches!(lapsed, Err(SpokeRefusal::Lapsed { .. })), "{lapsed:?}");
    Ok(())
}

/// What the policy compiler gives the hub (DESIGN.md sections 8.2 and 8.3): the spoke may reach the hub,
/// the hub may reach the spoke, and the policy's own test passes.
fn check_policy(state: &TrustState) -> TestResult {
    let roster = state.roster().ok_or("a roster is in force")?.object();
    assert_eq!(
        strings(&check(roster)?),
        [] as [&str; 0],
        "the policy's test holds"
    );

    let compiled = compile(roster, node(HUB))?;
    assert!(
        compiled.visible().is_empty(),
        "a spoke is no peer of the mesh device"
    );
    assert!(
        compiled.relay_pairs().is_empty(),
        "there is no pair of nodes to relay between"
    );

    let [from_phone] = compiled.ingress() else {
        return Err(format!("one source reaches the hub: {:?}", compiled.ingress()).into());
    };
    let src = from_phone.src();
    assert_eq!((src.node(), src.gateway()), (node(PHONE), Some(node(HUB))));
    assert_eq!(src.v4().to_string(), "100.80.7.20");
    assert_eq!(src.v6().to_string(), "fdf8:261a:56bb::14");
    assert!(from_phone.ports().covers(PortSpec::Any));

    let [to_phone] = compiled.forward() else {
        return Err(format!("one flow involves the spoke: {:?}", compiled.forward()).into());
    };
    assert_eq!(to_phone.direction(), ForwardDirection::GatewayToSpoke);
    assert_eq!(
        (to_phone.src().node(), to_phone.dst().node()),
        (node(HUB), node(PHONE))
    );
    assert_eq!(to_phone.src().v4().to_string(), "100.80.7.1");
    assert!(to_phone.ports().covers(PortSpec::Any));
    Ok(())
}

/// The hub's netmap, against the addresses, peers and routes that DESIGN.md sections 5.6, 7.1 to 7.3 and
/// 9.2 give for a hub with every role and one spoke.
fn check_netmap(keys: &Keys, state: &TrustState, netmap: &Netmap) -> TestResult {
    assert_eq!((netmap.me(), netmap.roles()), (node(HUB), Roles::ALL));

    // `hpk0`: the two app addresses and no transport address, since the hub is the only relay. No other
    // member exists, so the device has no peer.
    let mesh_device = netmap.mesh();
    assert_eq!(
        strings(mesh_device.addresses()),
        ["100.80.7.1/32", "fdf8:261a:56bb::1/128"]
    );
    assert_eq!(mesh_device.mtu(), 1360);
    assert_eq!(mesh_device.peers().len(), 0);
    assert_eq!(netmap.relays().len(), 0, "a relay is not in its own list");

    // `hpk-gw0`: no address, the mesh MTU, and the spoke with its two app addresses and its preshared key.
    let gateway_device = netmap.gateway().ok_or("a gateway has the spoke device")?;
    assert_eq!(gateway_device.addresses().len(), 0);
    assert_eq!(gateway_device.mtu(), 1280);
    let [phone] = gateway_device.peers() else {
        return Err(format!("one spoke is installed: {:?}", gateway_device.peers()).into());
    };
    assert_eq!(
        (phone.key(), phone.node()),
        (keys.phone.public_key(), node(PHONE))
    );
    assert_eq!(
        strings(phone.allowed_ips()),
        ["100.80.7.20/32", "fdf8:261a:56bb::14/128"]
    );
    assert_eq!(
        phone.keepalive(),
        Keepalive::Fixed { keepalive_s: 0 },
        "the stock app sends them"
    );
    assert_eq!(phone.initial_endpoint(), None, "the spoke dials in");
    let PeerKind::Spoke(spoke) = phone.kind() else {
        return Err(format!("the peer is a spoke: {:?}", phone.kind()).into());
    };
    assert_eq!(
        spoke.psk().expect("spoke psk").expose_bytes(),
        keys.psk.expose_bytes()
    );
    assert_eq!(spoke.psk_commit(), keys.psk.commit(mesh(), node(PHONE)));

    // The listing of section 7.3 for this mesh. The hub routes its own transport prefix, as a relay does.
    let expected = [
        "100.80.7.0/24 dev hpk0 mtu 1280 advmss 1160",
        "fdf8:261a:56bb::/64 dev hpk0 mtu 1280 advmss 1140",
        "fdf8:261a:56bb:1001::/64 dev hpk0",
        "100.80.7.20/32 dev hpk-gw0 src 100.80.7.1",
        "fdf8:261a:56bb::14/128 dev hpk-gw0 src fdf8:261a:56bb::1",
    ];
    assert_eq!(routes(netmap), expected);

    // The filter gets the compiled policy as the compiler gave it: nothing has lapsed.
    let roster = state.roster().ok_or("a roster is in force")?.object();
    assert_eq!(netmap.policy().fault(), None);
    assert_eq!(netmap.policy().compiled(), &compile(roster, node(HUB))?);
    Ok(())
}

/// The devices of a hub that starts with nothing: configured from the hub's own keys and the port of its
/// verified record, then brought to the netmap by the differ's operations, through the backend port.
fn bring_up(keys: &Keys, state: &TrustState, netmap: &Netmap) -> Result<[ModelDevice; 2], WgError> {
    let record = state
        .record(node(HUB))
        .expect("the hub's record is held")
        .object();
    let gw_port = record
        .gateway()
        .expect("the hub's record has a gateway key")
        .port();
    let mut mesh_device = ModelDevice::default();
    now(mesh_device.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: WgSecretKey::from_bytes(keys.mesh.expose_bytes()),
        listen_port: record.wg_port(),
        mtu: netmap.mesh().mtu(),
    }))?;
    let mut gateway_device = ModelDevice::default();
    now(gateway_device.configure(&DeviceSpec {
        device: DeviceId::Gateway,
        private_key: WgSecretKey::from_bytes(keys.gateway.expose_bytes()),
        listen_port: gw_port,
        mtu: netmap.gateway().expect("the hub is a gateway").mtu(),
    }))?;

    assert_eq!(
        diff(DeviceId::Mesh, None, netmap).len(),
        0,
        "the mesh device has no peer"
    );
    let ops = diff(DeviceId::Gateway, None, netmap);
    let [
        PeerOp::Upsert {
            key,
            psk: Some(psk),
            allowed_ips,
            keepalive_s: 0,
            initial_endpoint: None,
        },
    ] = ops.as_slice()
    else {
        panic!("the spoke is created with its preshared key and no endpoint: {ops:?}");
    };
    assert_eq!(*key, keys.phone.public_key());
    assert_eq!(psk.expose_bytes(), keys.psk.expose_bytes());
    assert_eq!(strings(allowed_ips), ["100.80.7.20/32", "fdf8:261a:56bb::14/128"]);
    now(gateway_device.apply(&ops))?;
    assert_eq!(gateway_device, {
        let mut held = ModelDevice::holding(netmap.gateway());
        held.listen_port = Some(GW_PORT);
        held
    });
    Ok([mesh_device, gateway_device])
}

/// The second exit criterion without a kernel: the agent is killed and starts again from its cache, beside
/// a device whose session outlived it. The state is rebuilt from the stored bytes by verifying them, the
/// netmap is the one from before, and nothing on the device changes, the spoke's roamed endpoint least of
/// all.
fn restart_from_the_cache(keys: &Keys, state: &TrustState, device: &mut ModelDevice) -> TestResult {
    let roamed: SocketAddr = "198.51.100.7:40000".parse()?;
    device.roam(keys.phone.public_key(), roamed);
    let before = device.clone();

    // The cache holds encoded envelopes and nothing derived from them (DESIGN.md section 4.4).
    let store = |list: Vec<wire::Signed>| list.iter().map(signed::encode).collect::<Result<Vec<_>, _>>();
    let saved = state.save();
    let stored = [
        store(saved.rosters)?,
        store(saved.records)?,
        store(saved.freshness)?,
    ];
    let load = |list: &[Vec<u8>]| {
        list.iter()
            .map(|bytes| signed::decode(bytes))
            .collect::<Result<_, _>>()
    };
    let [rosters, records, freshness] = &stored;
    let read = Batch {
        rosters: load(rosters)?,
        records: load(records)?,
        freshness: load(freshness)?,
        crls: Vec::new(),
    };
    let (restored, report) = TrustState::restore(state.mesh_id(), state.anchor(), read);
    assert_eq!(report.refused(), 0, "{report:?}");
    assert_eq!(&restored, state);

    let (netmap, _) = build_netmap(&restored, node(HUB), &keys.psks(), at(NOW))?;
    let live = now(device.snapshot())?;
    assert_eq!(
        prune(DeviceId::Gateway, &live, &netmap).len(),
        0,
        "the device holds no foreign peer"
    );
    now(device.apply(&diff(DeviceId::Gateway, None, &netmap)))?;
    assert_eq!(*device, before);
    assert_eq!(
        device.endpoints(),
        BTreeMap::from([(keys.phone.public_key(), roamed)])
    );
    Ok(())
}

/// The fourth exit criterion: a spoke entry that no authority signed is refused, whoever stores or sends
/// it, and so is a signed roster whose payload was changed afterwards. The state stays as it was.
fn refuse_what_no_authority_signed(keys: &Keys, state: &TrustState) -> TestResult {
    let mut probe = state.clone();
    // A successor that adds a second spoke, with a key and a preshared key of the forger's own.
    let mut message = roster_message(keys, 2);
    message.serial = 3;
    message.spokes.push(wire::Spoke {
        node_id: 21,
        name: "intruder".into(),
        wg_pub: WgSecretKey::from_bytes(&[0xD1; 32]).public_key().into(),
        gateway: HUB.into(),
        psk_commit: Psk::from_bytes(&[0xE1; 32]).commit(mesh(), node(21)).into(),
        ..Default::default()
    });
    let forgery = validated(&message);

    // Signed by the hub's identity key, which is a member's key and no authority. Its type signs no
    // roster, so the same private bytes as an authority key stand for it.
    let as_authority = AuthoritySecretKey::from_bytes(keys.identity.expose_bytes());
    let by_member = probe.apply_roster(as_authority.sign(&forgery));
    let Err(RosterRejection::UnknownSigner { key_id }) = by_member else {
        return Err(format!("a member's key signs no roster: {by_member:?}").into());
    };
    assert_eq!(key_id, keys.identity.public_key().key_id());

    // The same signature in an envelope that names the authority's key.
    let mut relabelled = as_authority.sign(&forgery).into_wire();
    relabelled.key_id = keys.authority.public_key().key_id().into();
    let by_label = probe.apply_roster(Signed::from_wire(relabelled)?);
    let Err(RosterRejection::NotVerified { source }) = by_label else {
        return Err(format!("a key id is a claim and no signature: {by_label:?}").into());
    };
    assert!(matches!(source, SignedError::Signature { .. }), "{source:?}");

    // What the authority did sign, the removal of the spoke, with the forgery put in its place.
    let mut swapped = keys.authority.sign(&roster(keys, 3)).into_wire();
    swapped.payload = forgery.payload().to_vec();
    let by_payload = probe.apply_roster(Signed::from_wire(swapped)?);
    let Err(RosterRejection::NotVerified { source }) = by_payload else {
        return Err(format!("a signature holds for one payload: {by_payload:?}").into());
    };
    assert!(matches!(source, SignedError::Signature { .. }), "{source:?}");

    // A record for the hub that a key outside the roster signed is nobody's record.
    let stranger = IdentitySecretKey::from_bytes(&[0xF0; 32]);
    let by_stranger = probe.apply_record(stranger.sign(&record(keys)));
    assert!(
        matches!(by_stranger, Err(RecordRejection::UnknownSigner { .. })),
        "{by_stranger:?}"
    );

    assert_eq!(&probe, state);
    assert!(probe.spoke(node(21)).is_none());
    Ok(())
}

/// The third exit criterion: `spoke rm` signs a successor without the spoke, and the differ's one
/// operation takes the peer off the spoke device. Routes and rules for the spoke go with it.
fn remove_the_spoke(
    keys: &Keys,
    state: &mut TrustState,
    before: &Netmap,
    device: &mut ModelDevice,
) -> TestResult {
    let third = roster(keys, 3);
    let update = wire::Update {
        roster_path: vec![keys.authority.sign(&third).into_wire()],
        ..Default::default()
    };
    let report = state.apply_batch(deliver(update)?);
    assert_eq!(report.refused(), 0, "{report:?}");
    assert_eq!(state.serial(), Some(third.serial()));
    assert!(state.spoke(node(PHONE)).is_none());
    assert_eq!(
        state
            .roster()
            .ok_or("a roster is in force")?
            .object()
            .tombstones(),
        [node(PHONE)]
    );
    // The hub's record stays, and its statement about the roster before goes with that roster.
    assert!(state.record(node(HUB)).is_some());
    assert_eq!(state.statements().count(), 0);
    let stale_key = state.admit_spoke(node(HUB), node(PHONE), &keys.psk, at(NOW));
    assert!(
        matches!(stale_key, Err(SpokeRefusal::NotASpoke { .. })),
        "{stale_key:?}"
    );

    // The preshared key is still in the agent's store; it fits no entry any more and installs nothing.
    let (after, next) = build_netmap(state, node(HUB), &keys.psks(), at(NOW))?;
    assert_eq!(next, None, "nothing in this netmap lapses by the clock");
    assert_eq!(
        after.gateway().ok_or("the hub is still a gateway")?.peers().len(),
        0
    );
    let expected = [
        "100.80.7.0/24 dev hpk0 mtu 1280 advmss 1160",
        "fdf8:261a:56bb::/64 dev hpk0 mtu 1280 advmss 1140",
        "fdf8:261a:56bb:1001::/64 dev hpk0",
    ];
    assert_eq!(routes(&after), expected);
    assert_eq!(after.policy().fault(), None);
    let policy = after.policy().compiled();
    assert!(
        policy.ingress().is_empty() && policy.forward().is_empty(),
        "{policy:?}"
    );

    assert_eq!(diff(DeviceId::Mesh, Some(before), &after).len(), 0);
    let ops = diff(DeviceId::Gateway, Some(before), &after);
    let [PeerOp::Remove { key }] = ops.as_slice() else {
        return Err(format!("the spoke is removed and nothing else happens: {ops:?}").into());
    };
    assert_eq!(*key, keys.phone.public_key());
    now(device.apply(&ops))?;
    assert_eq!(peer_keys(device), []);
    Ok(())
}

#[test]
fn the_hub_of_milestone_one_from_signed_rosters_to_device_operations() -> TestResult {
    let keys = Keys::new();
    let mut state = hub_with_spoke(&keys)?;
    check_state(&keys, &state)?;
    check_policy(&state)?;

    // The netmap changes next when the spoke lapses. The hub's own record is no peer entry of its own
    // netmap, and under the `warn` mode a stale roster removes nothing.
    let (netmap, next) = build_netmap(&state, node(HUB), &keys.psks(), at(NOW))?;
    assert_eq!(next, Some(at(SPOKE_LAPSES)));
    check_netmap(&keys, &state, &netmap)?;
    let [mut mesh_device, mut gateway_device] = bring_up(&keys, &state, &netmap)?;
    assert_eq!(peer_keys(&mut mesh_device), []);
    assert_eq!(peer_keys(&mut gateway_device), [keys.phone.public_key()]);

    restart_from_the_cache(&keys, &state, &mut gateway_device)?;
    refuse_what_no_authority_signed(&keys, &state)?;

    // A gateway that does not hold the spoke's preshared key installs nothing for it.
    let (keyless, _) = build_netmap(&state, node(HUB), &BTreeMap::new(), at(NOW))?;
    assert_eq!(keyless.gateway().ok_or("the hub is a gateway")?.peers().len(), 0);

    // The spoke lapses by the clock alone, at the second its entry names (DESIGN.md section 9.3): the
    // same state gives a netmap without it, and the differ removes the peer.
    let (still, _) = build_netmap(&state, node(HUB), &keys.psks(), at(SPOKE_LAPSES - 1))?;
    assert_eq!(diff(DeviceId::Gateway, Some(&netmap), &still).len(), 0);
    let (lapsed, _) = build_netmap(&state, node(HUB), &keys.psks(), at(SPOKE_LAPSES))?;
    let ops = diff(DeviceId::Gateway, Some(&netmap), &lapsed);
    assert!(
        matches!(ops.as_slice(), [PeerOp::Remove { key }] if *key == keys.phone.public_key()),
        "{ops:?}"
    );

    remove_the_spoke(&keys, &mut state, &netmap, &mut gateway_device)
}
