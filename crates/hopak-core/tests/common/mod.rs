//! Fixtures shared by the integration tests: a small mesh with its keys, the rosters and records its
//! states are built from, and a model of a WireGuard device to apply operations to.
//!
//! Every key and preshared key here is test data made up for these tests. None ever configured a device.
//! Addresses come from the documentation ranges, from the shared space 100.64.0.0/10 and from ULA space.
#![allow(dead_code, reason = "each test file uses its own subset of the fixtures")]

pub(crate) mod model;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::OnceLock;

use hopak_core::{DeviceId, IpNet, Netmap, Peer, PeerKind, build_netmap};
use hopak_policy::Policy;
use hopak_proto::signed::encode_payload;
use hopak_proto::{
    AddressPlan, FreshnessStmt, Mesh4, MeshId, NodeId, NodeRecord, Roles, Roster, WallTime, WgPublicKey, wire,
};
use hopak_trust::{
    Anchor, Applied, AuthoritySecretKey, CredentialSecretKey, IdentitySecretKey, Psk, TrustState, WgSecretKey,
};

/// What a test returns when it is a chain of fallible calls.
pub(crate) type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The clock of the fixtures starts here.
pub(crate) const T0: u64 = 1_800_000_000;
/// A day in seconds.
pub(crate) const DAY: u64 = 86_400;
/// The freshness limit of the fixture roster: 14 days.
pub(crate) const TTL: u64 = 14 * DAY;
/// The first second at which the fixture records no longer hold: 90 days after they were issued.
pub(crate) const RECORDS_LAPSE: u64 = T0 + 90 * DAY;
/// The first second at which the fixture spokes with an expiry no longer hold: 180 days after [`T0`].
pub(crate) const SPOKES_LAPSE: u64 = T0 + 180 * DAY;
/// The first second at which the fixture invite is closed: 15 minutes after [`T0`].
pub(crate) const INVITE_CLOSES: u64 = T0 + 900;

/// The hub: coordinator, relay, gateway and witness, at a name and at an address.
pub(crate) const HUB: u8 = 1;
/// A rented relay with a static address.
pub(crate) const VPS: u8 = 2;
/// An ordinary node: node 3 of the examples in DESIGN.md section 7.1.
pub(crate) const BOX: u8 = 3;
/// An ordinary node that is a witness.
pub(crate) const NAS: u8 = 4;
/// An ordinary node whose record says it is mobile.
pub(crate) const PHONE: u8 = 5;
/// A second gateway, with a static address and no other role.
pub(crate) const GW2: u8 = 6;
/// A stock spoke of the hub that lapses at [`SPOKES_LAPSE`]: node 20 of the example in section 7.3.
pub(crate) const STOCK: u8 = 20;
/// A stock spoke of the hub that never lapses.
pub(crate) const KIOSK: u8 = 21;
/// A stock spoke of the second gateway that lapses at [`SPOKES_LAPSE`].
pub(crate) const TABLET: u8 = 22;
/// The node id of the fixture invite.
pub(crate) const NEWBOX: u8 = 30;

/// The mesh of the fixtures: the bytes 0x00 to 0x1F, whose ULA prefix is `fd63:dcd:2966::/48`.
pub(crate) fn mesh() -> MeshId {
    let mut next = 0_u8;
    MeshId::from_bytes(std::array::from_fn(|_| {
        let byte = next;
        next = next.wrapping_add(1);
        byte
    }))
}

/// The address plan of the fixture rosters: `100.80.7.0/24` and the ULA of [`mesh`].
pub(crate) fn plan() -> AddressPlan {
    let mesh4: Mesh4 = "100.80.7.0/24".parse().expect("the example prefix is valid");
    AddressPlan::new(mesh4, &mesh())
}

/// The wall-clock time `secs` seconds after the epoch.
pub(crate) fn at(secs: u64) -> WallTime {
    WallTime::from(secs)
}

/// The node id with this number.
pub(crate) fn node(id: u8) -> NodeId {
    NodeId::try_from(u32::from(id)).expect("the fixtures use node ids from 1")
}

/// The address a text stands for.
pub(crate) fn ip(text: &str) -> IpAddr {
    text.parse().expect("a test address")
}

/// The prefix a text such as `100.80.7.3/32` stands for.
pub(crate) fn net(text: &str) -> IpNet {
    let (addr, len) = text.split_once('/').expect("a test prefix has a length");
    IpNet::new(ip(addr), len.parse().expect("a test length")).expect("a valid test prefix")
}

/// The two app addresses of a node as host prefixes, IPv4 first.
pub(crate) fn app(id: u8) -> [IpNet; 2] {
    let (v4, v6) = plan().app(node(id)).expect("a fixture id has both addresses");
    [v4.into(), v6.into()]
}

/// The transport address of `id` in the prefix of relay `relay`, as a host prefix.
pub(crate) fn transport(relay: u8, id: u8) -> IpNet {
    let addr = plan().ula().transport(node(relay), node(id));
    addr.expect("a fixture relay has a transport prefix").into()
}

/// The transport prefix of relay `relay`.
pub(crate) fn transport_prefix(relay: u8) -> IpNet {
    let prefix = plan().ula().transport_prefix(node(relay));
    prefix.expect("a fixture relay has a transport prefix").into()
}

/// The WireGuard public key whose 32 private bytes are all `fill`, computed once for each test binary.
fn wg_public(fill: u8) -> WgPublicKey {
    static KEYS: [OnceLock<WgPublicKey>; 256] = [const { OnceLock::new() }; 256];
    *KEYS[usize::from(fill)].get_or_init(|| WgSecretKey::from_bytes(&[fill; 32]).public_key())
}

/// The authority key of the fixture mesh.
pub(crate) fn authority() -> &'static AuthoritySecretKey {
    static KEY: OnceLock<AuthoritySecretKey> = OnceLock::new();
    KEY.get_or_init(|| AuthoritySecretKey::from_bytes(&[0xFF; 32]))
}

/// The identity key of the member with this id, below 64.
pub(crate) fn identity(id: u8) -> &'static IdentitySecretKey {
    static KEYS: [OnceLock<IdentitySecretKey>; 64] = [const { OnceLock::new() }; 64];
    KEYS[usize::from(id)].get_or_init(|| IdentitySecretKey::from_bytes(&[0x40 + id; 32]))
}

/// The credential key of the invite with this id, below 64.
pub(crate) fn credential(id: u8) -> &'static CredentialSecretKey {
    static KEYS: [OnceLock<CredentialSecretKey>; 64] = [const { OnceLock::new() }; 64];
    KEYS[usize::from(id)].get_or_init(|| CredentialSecretKey::from_bytes(&[0x80 + id; 32]))
}

/// The mesh key of the member with this id, and the WireGuard key of the spoke or the invite with it.
pub(crate) fn mesh_key(id: u8) -> WgPublicKey {
    wg_public(0x40 + id)
}

/// The mesh key the member with this id has after a rekey.
pub(crate) fn rekeyed(id: u8) -> WgPublicKey {
    wg_public(0x80 + id)
}

/// The gateway key of the member with this id.
pub(crate) fn gateway_key(id: u8) -> WgPublicKey {
    wg_public(0xC0 + id)
}

/// The preshared key of the spoke with this id, as its gateway holds it.
pub(crate) fn psk(id: u8) -> Psk {
    Psk::from_bytes(&[0x90 ^ id; 32])
}

/// The preshared keys of these spokes, as a gateway's store hands them to the netmap builder.
pub(crate) fn psks(ids: &[u8]) -> BTreeMap<NodeId, Psk> {
    ids.iter().map(|id| (node(*id), psk(*id))).collect()
}

/// A member entry with the fixture identity key of its id.
pub(crate) fn member(id: u8, name: &str, roles: Roles, endpoints: &[&str]) -> wire::Member {
    wire::Member {
        node_id: u32::from(id),
        name: name.into(),
        identity_pub: identity(id).public_key().to_wire(),
        roles: roles.bits(),
        static_endpoints: endpoints.iter().map(|endpoint| (*endpoint).into()).collect(),
        ..Default::default()
    }
}

/// A spoke entry that commits to the fixture preshared key of its id. `not_after` 0 never lapses.
pub(crate) fn spoke(id: u8, name: &str, gateway: u8, not_after: u64) -> wire::Spoke {
    wire::Spoke {
        node_id: u32::from(id),
        name: name.into(),
        wg_pub: mesh_key(id).into(),
        gateway: u32::from(gateway),
        tags: vec!["spoke".into()],
        psk_commit: psk(id).commit(mesh(), node(id)).into(),
        not_after,
        renewals: 0,
        exit: false,
        quic_spki_commit: Vec::new(),
    }
}

/// An invite entry with the fixture keys of its id. An empty `dial` is an invite that dials in.
pub(crate) fn invite(id: u8, name: &str, not_after: u64, dial: &str) -> wire::Invite {
    wire::Invite {
        node_id: u32::from(id),
        name: name.into(),
        cred_pub: credential(id).public_key().to_wire(),
        invite_wg_pub: mesh_key(id).into(),
        not_after,
        dial_endpoint: dial.into(),
        ..Default::default()
    }
}

/// The node record of the member with this id: its fixture mesh key on port 51821, issued at [`T0`] for
/// 90 days.
pub(crate) fn record(id: u8) -> wire::NodeRecord {
    wire::NodeRecord {
        mesh_id: mesh().into(),
        node_id: u32::from(id),
        seq: T0,
        wg_pub: mesh_key(id).into(),
        wg_port: 51_821,
        cap: 1,
        issued_at: T0,
        not_after: RECORDS_LAPSE,
        ..Default::default()
    }
}

/// What a state is built from: one roster, the records of its members, and the statements of witnesses.
#[derive(Debug, Clone)]
pub(crate) struct Scene {
    /// The roster, signed by the fixture authority.
    pub(crate) roster: wire::Roster,
    /// A roster with the same serial that the same authority signed as well, if the scene has one.
    pub(crate) rival: Option<wire::Roster>,
    /// The node records, each signed by the fixture identity key of its node.
    pub(crate) records: Vec<wire::NodeRecord>,
    /// Freshness statements about the roster: the witness and the time.
    pub(crate) statements: Vec<(u8, u64)>,
}

impl Scene {
    /// The mesh of the example-based tests: shape 2 of DESIGN.md section 1.5 with a few more devices,
    /// under the policy that `init` writes, with a live record for every member.
    ///
    /// | Kind | Id | Name | Roles | Static endpoints |
    /// |---|---|---|---|---|
    /// | member | 1 | `hub` | all four | `home.example.net:51821`, `192.0.2.1:51821` |
    /// | member | 2 | `vps` | relay | `198.51.100.2:51821` |
    /// | member | 3 | `box` | | |
    /// | member | 4 | `nas` | witness | |
    /// | member | 5 | `phone` | | |
    /// | member | 6 | `gw2` | gateway | `203.0.113.6:51821` |
    /// | spoke | 20 | `phone-stock` | of the hub, lapses | |
    /// | spoke | 21 | `kiosk` | of the hub, never lapses | |
    /// | spoke | 22 | `tablet` | of `gw2`, lapses | |
    pub(crate) fn home() -> Self {
        let mut hub = member(
            HUB,
            "hub",
            Roles::ALL,
            &["home.example.net:51821", "192.0.2.1:51821"],
        );
        hub.spoke_endpoint = "home.example.net:51820".into();
        let mut gw2 = member(GW2, "gw2", Roles::GATEWAY, &["203.0.113.6:51821"]);
        gw2.spoke_endpoint = "203.0.113.6:51820".into();
        let roster = wire::Roster {
            format: 1,
            mesh_id: mesh().into(),
            serial: 1,
            issued_at: T0,
            authorities: vec![authority().public_key().to_wire()],
            params: Some(wire::Params {
                mesh4: "100.80.7.0/24".into(),
                mtu: 1280,
                dns_suffix: "mesh.internal".into(),
                min_cap: 1,
                freshness_mode: 1,
                freshness_ttl_s: u32::try_from(TTL).expect("14 days of seconds fit"),
                freshness_quorum: 1,
                pq_mode: 0,
                control_port: 8765,
                sync_port: 8767,
            }),
            members: vec![
                hub,
                member(VPS, "vps", Roles::RELAY, &["198.51.100.2:51821"]),
                member(BOX, "box", Roles::NONE, &[]),
                member(NAS, "nas", Roles::WITNESS, &[]),
                member(PHONE, "phone", Roles::NONE, &[]),
                gw2,
            ],
            spokes: vec![
                spoke(STOCK, "phone-stock", HUB, SPOKES_LAPSE),
                spoke(KIOSK, "kiosk", HUB, 0),
                spoke(TABLET, "tablet", GW2, SPOKES_LAPSE),
            ],
            policy_toml: Policy::INIT.into(),
            writer: "hopak 0.1.0".into(),
            ..Default::default()
        };
        let mut records: Vec<wire::NodeRecord> = [HUB, VPS, BOX, NAS, PHONE, GW2].map(record).into();
        for gateway in [HUB, GW2] {
            let record = Self::record_in(&mut records, gateway);
            record.gw_pub = gateway_key(gateway).into();
            record.gw_port = 51_820;
        }
        Self::record_in(&mut records, PHONE).features = 1;
        Self {
            roster,
            rival: None,
            records,
            statements: Vec::new(),
        }
    }

    fn record_in(records: &mut [wire::NodeRecord], id: u8) -> &mut wire::NodeRecord {
        let record = records.iter_mut().find(|record| record.node_id == u32::from(id));
        record.expect("the scene holds a record of that node")
    }

    /// The member entry with this id, to change.
    pub(crate) fn member_mut(&mut self, id: u8) -> &mut wire::Member {
        let member = self
            .roster
            .members
            .iter_mut()
            .find(|member| member.node_id == u32::from(id));
        member.expect("the scene holds that member")
    }

    /// The spoke entry with this id, to change.
    pub(crate) fn spoke_mut(&mut self, id: u8) -> &mut wire::Spoke {
        let spoke = self
            .roster
            .spokes
            .iter_mut()
            .find(|spoke| spoke.node_id == u32::from(id));
        spoke.expect("the scene holds that spoke")
    }

    /// The node record of the member with this id, to change.
    pub(crate) fn record_mut(&mut self, id: u8) -> &mut wire::NodeRecord {
        Self::record_in(&mut self.records, id)
    }

    /// The roster parameters, to change.
    pub(crate) fn params_mut(&mut self) -> &mut wire::Params {
        self.roster
            .params
            .as_mut()
            .expect("the fixture roster has parameters")
    }

    /// The scene without the member with this id and without its record.
    pub(crate) fn without_member(mut self, id: u8) -> Self {
        self.roster
            .members
            .retain(|member| member.node_id != u32::from(id));
        self.records.retain(|record| record.node_id != u32::from(id));
        self
    }

    /// The scene without the record of the member with this id.
    pub(crate) fn without_record(mut self, id: u8) -> Self {
        self.records.retain(|record| record.node_id != u32::from(id));
        self
    }

    /// The scene with this policy text.
    pub(crate) fn with_policy(mut self, text: &str) -> Self {
        self.roster.policy_toml = text.into();
        self
    }

    /// The state a node holds once it has applied everything in the scene: the roster, its rival if there
    /// is one, the records and the statements. An object that the rules refuse is left out, as on a node.
    pub(crate) fn state(&self) -> TrustState {
        let key = authority().public_key();
        let mut state = TrustState::new(mesh(), Anchor::AuthorityKey { key });
        let applied = state.apply_roster(authority().sign(&validated(&self.roster)));
        assert!(matches!(applied, Ok(Applied::Changed(_))), "{applied:?}");
        if let Some(rival) = &self.rival {
            // Whether a rival is taken is the business of the trust rules.
            let _ignored = state.apply_roster(authority().sign(&validated(rival)));
        }
        for record in &self.records {
            let Ok(id) = u8::try_from(record.node_id) else {
                continue;
            };
            let payload = encode_payload(record).expect("a record is short");
            let record = NodeRecord::from_payload(payload).expect("the fixture record is valid");
            // A record of a node that is no member in force is refused, as it would be on a node.
            let _ignored = state.apply_record(identity(id).sign(&record));
        }
        let (serial, hash) = (
            self.roster.serial,
            hopak_trust::roster_hash(&validated(&self.roster)),
        );
        for (witness, time) in &self.statements {
            let message = wire::FreshnessStmt {
                mesh_id: mesh().into(),
                serial,
                roster_hash: hash.into(),
                time: *time,
                crl_number: 0,
            };
            let payload = encode_payload(&message).expect("a statement is short");
            let statement = FreshnessStmt::from_payload(payload).expect("the fixture statement is valid");
            let _ignored = state.apply_freshness(identity(*witness).sign(&statement));
        }
        state
    }

    /// The netmap of the member with this id at `now`, holding the preshared keys of these spokes.
    pub(crate) fn netmap(&self, me: u8, held: &[u8], now: u64) -> Netmap {
        netmap(&self.state(), me, held, now)
    }
}

/// The validated roster of a message.
pub(crate) fn validated(message: &wire::Roster) -> Roster {
    let payload = encode_payload(message).expect("the fixture rosters are small");
    Roster::from_payload(payload).expect("the fixture roster is valid")
}

/// The netmap of the member with this id at `now`, holding the preshared keys of these spokes.
pub(crate) fn netmap(state: &TrustState, me: u8, held: &[u8], now: u64) -> Netmap {
    let (netmap, _) = build_netmap(state, node(me), &psks(held), at(now)).expect("the node has a netmap");
    netmap
}

/// The time at which the netmap of the member with this id next changes, as the builder says at `now`.
pub(crate) fn next_change(state: &TrustState, me: u8, held: &[u8], now: u64) -> Option<u64> {
    let (_, next) = build_netmap(state, node(me), &psks(held), at(now)).expect("the node has a netmap");
    next.map(u64::from)
}

/// The peer entry of the member, spoke or invite with this id on a device of the netmap.
pub(crate) fn peer(netmap: &Netmap, device: DeviceId, id: u8) -> &Peer {
    let device = netmap.device(device).expect("the netmap has that device");
    device
        .peer_of(node(id))
        .expect("the device holds a peer for that node")
}

/// The peer entry of the member or invite with this id on the mesh device.
pub(crate) fn mesh_peer(netmap: &Netmap, id: u8) -> &Peer {
    peer(netmap, DeviceId::Mesh, id)
}

/// The node ids that have a peer entry on a device, in rising order; empty for a device the netmap lacks.
pub(crate) fn peer_ids(netmap: &Netmap, device: DeviceId) -> Vec<u16> {
    let peers = netmap
        .device(device)
        .map(hopak_core::Device::peers)
        .unwrap_or(&[]);
    let mut ids: Vec<u16> = peers.iter().map(|peer| peer.node().get()).collect();
    ids.sort_unstable();
    ids
}

/// The allowed addresses of a peer as texts, in the order of the netmap.
pub(crate) fn allowed(peer: &Peer) -> Vec<String> {
    peer.allowed_ips().iter().map(ToString::to_string).collect()
}

/// The compiled policy of a netmap whose roster's text can be used.
pub(crate) fn usable_policy(netmap: &Netmap) -> &hopak_policy::Compiled {
    let policy = netmap.policy();
    assert_eq!(policy.fault(), None, "the fixture policy can be used");
    policy.compiled()
}

/// What the signed state says about a peer that is a member.
pub(crate) fn as_member(peer: &Peer) -> &hopak_core::MemberPeer {
    match peer.kind() {
        PeerKind::Member(member) => member,
        other => panic!("the peer is no member: {other:?}"),
    }
}
