//! Fixtures of the agent's tests: a mesh with a hub and its signed rosters and record. Every key here is
//! test data made from a constant seed; none ever configured a device.
#![allow(dead_code, reason = "each test file uses its own subset of the fixtures")]

pub(crate) mod peernet;

use hopak_proto::signed::encode_payload;
use hopak_proto::{MeshId, NodeId, NodeRecord, Roles, Roster, wire};
use hopak_trust::{AuthoritySecretKey, IdentitySecretKey, Psk, WgSecretKey};

/// The day the mesh was made.
pub(crate) const T0: u64 = 1_800_000_000;
/// The hub's node id.
pub(crate) const HUB: u16 = 1;
/// The spoke's node id.
pub(crate) const PHONE: u16 = 20;

pub(crate) fn mesh() -> MeshId {
    MeshId::from_bytes([0x4D; 32])
}

pub(crate) fn node(id: u16) -> NodeId {
    NodeId::new(id).expect("a node id from 1")
}

pub(crate) fn authority() -> AuthoritySecretKey {
    AuthoritySecretKey::from_bytes(&[0xA0; 32])
}

pub(crate) fn identity() -> IdentitySecretKey {
    IdentitySecretKey::from_bytes(&[0xB1; 32])
}

pub(crate) fn psk() -> Psk {
    Psk::from_bytes(&[0xE0; 32])
}

/// Roster `serial`: the hub alone, and from serial 2 a spoke of the hub.
pub(crate) fn roster(serial: u64) -> Roster {
    roster_with_exit(serial, false)
}

/// Roster `serial` as [`roster`] gives it, with the phone's internet exit granted or not (DESIGN.md row 138).
/// The grant is the spoke's: roster 1 lists no spoke, so it is the same either way.
pub(crate) fn roster_with_exit(serial: u64, exit: bool) -> Roster {
    let spoke = wire::Spoke {
        node_id: PHONE.into(),
        name: "phone-stock".into(),
        wg_pub: WgSecretKey::from_bytes(&[0xD0; 32]).public_key().into(),
        gateway: HUB.into(),
        tags: vec!["spoke".into()],
        psk_commit: psk().commit(mesh(), node(PHONE)).into(),
        not_after: 0,
        renewals: 0,
        exit,
        quic_spki_commit: Vec::new(),
    };
    let message = wire::Roster {
        format: 1,
        mesh_id: mesh().into(),
        serial,
        issued_at: T0 + serial,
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
        members: vec![wire::Member {
            node_id: HUB.into(),
            name: "hub".into(),
            identity_pub: identity().public_key().to_wire(),
            tags: Vec::new(),
            roles: Roles::ALL.bits(),
            static_endpoints: Vec::new(),
            min_record_seq: 0,
            spoke_endpoint: "home.example.net:51820".into(),
            allowed_exits: Vec::new(),
        }],
        spokes: if serial >= 2 { vec![spoke] } else { Vec::new() },
        invites: Vec::new(),
        tombstones: Vec::new(),
        policy_toml: hopak_policy::Policy::INIT.into(),
        writer: "agent test".into(),
    };
    Roster::from_payload(encode_payload(&message).expect("a small roster")).expect("a valid roster")
}

/// The hub's record.
pub(crate) fn record() -> NodeRecord {
    let message = wire::NodeRecord {
        mesh_id: mesh().into(),
        node_id: HUB.into(),
        seq: T0,
        wg_pub: WgSecretKey::from_bytes(&[0xC1; 32]).public_key().into(),
        gw_pub: WgSecretKey::from_bytes(&[0xC2; 32]).public_key().into(),
        wg_port: 51_821,
        gw_port: 51_820,
        cap: 1,
        features: 0,
        local_endpoints: Vec::new(),
        issued_at: T0,
        not_after: T0 + 90 * 86_400,
        next_wg_pub: Vec::new(),
        key_issued_at: T0,
        quic_spki_commit: Vec::new(),
        gw_quic_spki_commit: Vec::new(),
    };
    NodeRecord::from_payload(encode_payload(&message).expect("a small record")).expect("a valid record")
}

/// The signed objects of a hub at roster `serial`, as the cache holds them.
pub(crate) fn batch(serial: u64) -> hopak_trust::Batch {
    hopak_trust::Batch {
        rosters: vec![authority().sign(&roster(serial)).into_wire()],
        records: vec![identity().sign(&record()).into_wire()],
        freshness: Vec::new(),
        crls: Vec::new(),
    }
}
