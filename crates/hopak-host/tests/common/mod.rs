//! Fixtures shared by the integration tests: a small mesh with its keys, the rosters and records its states
//! are built from, and the netmaps of its members.
//!
//! Every key and preshared key here is test data made up for these tests. None ever configured a device.
//! Addresses come from the documentation ranges, from the shared space 100.64.0.0/10 and from ULA space.
//! The mesh is the one of `crates/hopak-core/tests/common`, cut down to what the host adapter reads.
#![allow(dead_code, reason = "each test file uses its own subset of the fixtures")]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use hopak_core::{Netmap, build_netmap};
use hopak_host::BootstrapHost;
use hopak_policy::Policy;
use hopak_proto::signed::encode_payload;
use hopak_proto::{MeshId, NodeId, NodeRecord, Roles, Roster, Ula, WallTime, WgPublicKey, wire};
use hopak_trust::{
    Anchor, AuthoritySecretKey, CredentialSecretKey, IdentitySecretKey, Psk, TrustState, WgSecretKey,
};

/// The clock of the fixtures starts here.
pub(crate) const T0: u64 = 1_800_000_000;
/// The first second at which the fixture records no longer hold: 90 days after they were issued.
pub(crate) const RECORDS_LAPSE: u64 = T0 + 90 * 86_400;
/// The first second at which the fixture spokes with an expiry no longer hold: 180 days after [`T0`].
pub(crate) const SPOKES_LAPSE: u64 = T0 + 180 * 86_400;

/// The hub: coordinator, relay, gateway and witness.
pub(crate) const HUB: u8 = 1;
/// A rented relay with a static address.
pub(crate) const VPS: u8 = 2;
/// An ordinary node.
pub(crate) const BOX: u8 = 3;
/// An ordinary node that is a witness.
pub(crate) const NAS: u8 = 4;
/// A second gateway, with a static address and no other role.
pub(crate) const GW2: u8 = 6;
/// A stock spoke of the hub that lapses at [`SPOKES_LAPSE`]: node 20 of the example in section 7.3.
pub(crate) const STOCK: u8 = 20;
/// A stock spoke of the hub that never lapses.
pub(crate) const KIOSK: u8 = 21;
/// A stock spoke of the second gateway.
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

/// The node id with this number.
pub(crate) fn node(id: u8) -> NodeId {
    NodeId::try_from(u32::from(id)).expect("the fixtures use node ids from 1")
}

/// The bootstrap tunnel of the node with this id to the hub, the coordinator host, before a roster gives
/// the parameters (DESIGN.md section 3.4).
pub(crate) fn tunnel(me: u8) -> BootstrapHost {
    BootstrapHost::new(Ula::from_mesh_id(&mesh()), node(me), node(HUB), None)
}

/// The WireGuard public key whose 32 private bytes are all `fill`, computed once for each test binary.
fn wg_public(fill: u8) -> WgPublicKey {
    static KEYS: [OnceLock<WgPublicKey>; 256] = [const { OnceLock::new() }; 256];
    *KEYS[usize::from(fill)].get_or_init(|| WgSecretKey::from_bytes(&[fill; 32]).public_key())
}

fn authority() -> &'static AuthoritySecretKey {
    static KEY: OnceLock<AuthoritySecretKey> = OnceLock::new();
    KEY.get_or_init(|| AuthoritySecretKey::from_bytes(&[0xFF; 32]))
}

fn identity(id: u8) -> &'static IdentitySecretKey {
    static KEYS: [OnceLock<IdentitySecretKey>; 64] = [const { OnceLock::new() }; 64];
    KEYS[usize::from(id)].get_or_init(|| IdentitySecretKey::from_bytes(&[0x40 + id; 32]))
}

fn credential(id: u8) -> &'static CredentialSecretKey {
    static KEYS: [OnceLock<CredentialSecretKey>; 64] = [const { OnceLock::new() }; 64];
    KEYS[usize::from(id)].get_or_init(|| CredentialSecretKey::from_bytes(&[0x80 + id; 32]))
}

fn mesh_key(id: u8) -> WgPublicKey {
    wg_public(0x40 + id)
}

fn gateway_key(id: u8) -> WgPublicKey {
    wg_public(0xC0 + id)
}

fn psk(id: u8) -> Psk {
    Psk::from_bytes(&[0x90 ^ id; 32])
}

fn member(id: u8, name: &str, roles: Roles, endpoints: &[&str]) -> wire::Member {
    wire::Member {
        node_id: u32::from(id),
        name: name.into(),
        identity_pub: identity(id).public_key().to_wire(),
        roles: roles.bits(),
        static_endpoints: endpoints.iter().map(|endpoint| (*endpoint).into()).collect(),
        ..Default::default()
    }
}

fn spoke(id: u8, name: &str, gateway: u8, not_after: u64) -> wire::Spoke {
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

fn record(id: u8) -> wire::NodeRecord {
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

/// What a state is built from: one roster and the records of its members.
#[derive(Debug, Clone)]
pub(crate) struct Scene {
    /// The roster, signed by the fixture authority.
    pub(crate) roster: wire::Roster,
    /// The node records, each signed by the fixture identity key of its node.
    pub(crate) records: Vec<wire::NodeRecord>,
}

impl Scene {
    /// Shape 2 of DESIGN.md section 1.5 with a few more devices, under the policy that `init` writes.
    ///
    /// | Kind | Id | Name | Roles |
    /// |---|---|---|---|
    /// | member | 1 | `hub` | all four |
    /// | member | 2 | `vps` | relay |
    /// | member | 3 | `box` | |
    /// | member | 4 | `nas` | witness |
    /// | member | 6 | `gw2` | gateway |
    /// | spoke | 20 | `phone-stock` | of the hub, lapses |
    /// | spoke | 21 | `kiosk` | of the hub, never lapses |
    /// | spoke | 22 | `tablet` | of `gw2`, lapses |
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
                freshness_ttl_s: 14 * 86_400,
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
        let mut records: Vec<wire::NodeRecord> = [HUB, VPS, BOX, NAS, GW2].map(record).into();
        for record in &mut records {
            if record.node_id == u32::from(HUB) || record.node_id == u32::from(GW2) {
                record.gw_pub = gateway_key(u8::try_from(record.node_id).expect("a fixture id")).into();
                record.gw_port = 51_820;
            }
        }
        Self { roster, records }
    }

    /// The scene with this policy text.
    pub(crate) fn with_policy(mut self, text: &str) -> Self {
        self.roster.policy_toml = text.into();
        self
    }

    /// The scene with the internet exit of the spoke with this id granted or not (DESIGN.md row 138).
    pub(crate) fn with_exit(mut self, id: u8, exit: bool) -> Self {
        let spoke = self
            .roster
            .spokes
            .iter_mut()
            .find(|spoke| spoke.node_id == u32::from(id));
        spoke.expect("the scene lists this spoke").exit = exit;
        self
    }

    /// The scene with an open invite that dials in, closing 15 minutes after [`T0`].
    pub(crate) fn with_invite(mut self) -> Self {
        self.roster.invites.push(wire::Invite {
            node_id: u32::from(NEWBOX),
            name: "newbox".into(),
            cred_pub: credential(NEWBOX).public_key().to_wire(),
            invite_wg_pub: mesh_key(NEWBOX).into(),
            not_after: T0 + 900,
            ..Default::default()
        });
        self
    }

    /// The scene without the record of the member with this id.
    pub(crate) fn without_record(mut self, id: u8) -> Self {
        self.records.retain(|record| record.node_id != u32::from(id));
        self
    }

    /// The state a node holds once it has applied the roster and the records.
    pub(crate) fn state(&self) -> TrustState {
        let key = authority().public_key();
        let mut state = TrustState::new(mesh(), Anchor::AuthorityKey { key });
        let payload = encode_payload(&self.roster).expect("the fixture rosters are small");
        let roster = Roster::from_payload(payload).expect("the fixture roster is valid");
        state
            .apply_roster(authority().sign(&roster))
            .expect("the fixture roster is accepted");
        for record in &self.records {
            let id = u8::try_from(record.node_id).expect("a fixture id");
            let payload = encode_payload(record).expect("a record is short");
            let record = NodeRecord::from_payload(payload).expect("the fixture record is valid");
            // A record of a node that is no member in force is refused, as it would be on a node.
            let _ignored = state.apply_record(identity(id).sign(&record));
        }
        state
    }

    /// The netmap of the member with this id at `now`, holding the preshared keys of these spokes.
    pub(crate) fn netmap(&self, me: u8, held: &[u8], now: u64) -> Netmap {
        let psks: BTreeMap<NodeId, Psk> = held.iter().map(|id| (node(*id), psk(*id))).collect();
        let (netmap, _) =
            build_netmap(&self.state(), node(me), &psks, WallTime::from(now)).expect("the node has a netmap");
        netmap
    }
}
