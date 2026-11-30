//! Keys, signed objects and helpers shared by the integration tests.
//!
//! Every key here is test data made up for these tests; none ever configured a device. Addresses and names
//! come from the documentation ranges and `example.net`.
#![allow(dead_code, reason = "each test file uses its own subset of the fixtures")]

use std::path::Path;
use std::sync::OnceLock;

use wgmesh_proto::signed::encode_payload;
use wgmesh_proto::{MeshId, NodeRecord, Roles, Roster, WallTime, wire};
use wgmesh_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, Psk, WgSecretKey};

/// What a test returns when it is a chain of fallible calls.
pub(crate) type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The clock of the tests.
pub(crate) const T0: u64 = 1_800_000_000;

/// The wall-clock time of the tests.
pub(crate) fn now() -> WallTime {
    WallTime::from(T0)
}

/// The mesh of the fixtures.
pub(crate) fn mesh() -> MeshId {
    MeshId::from_bytes([0x5A; 32])
}

/// The authority, made once for each test binary.
pub(crate) fn authority() -> &'static AuthoritySecretKey {
    static KEY: OnceLock<AuthoritySecretKey> = OnceLock::new();
    KEY.get_or_init(|| AuthoritySecretKey::from_bytes(&[0xA1; 32]))
}

/// A key that is no authority of the mesh.
pub(crate) fn stranger() -> &'static AuthoritySecretKey {
    static KEY: OnceLock<AuthoritySecretKey> = OnceLock::new();
    KEY.get_or_init(|| AuthoritySecretKey::from_bytes(&[0xC1; 32]))
}

/// The hub's identity key.
pub(crate) fn hub_identity() -> &'static IdentitySecretKey {
    static KEY: OnceLock<IdentitySecretKey> = OnceLock::new();
    KEY.get_or_init(|| IdentitySecretKey::from_bytes(&[0xB1; 32]))
}

/// The anchor the coordinator of the tests is started with.
pub(crate) fn anchor() -> Anchor {
    Anchor::AuthorityKey {
        key: authority().public_key(),
    }
}

/// The roster message with this serial: one authority and the hub with every role.
pub(crate) fn roster_message(serial: u64) -> wire::Roster {
    wire::Roster {
        format: 1,
        mesh_id: mesh().into(),
        serial,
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
        members: vec![wire::Member {
            node_id: 1,
            name: "hub".into(),
            identity_pub: hub_identity().public_key().to_wire(),
            roles: Roles::ALL.bits(),
            static_endpoints: vec!["home.example.net:51821".into()],
            spoke_endpoint: "home.example.net:51820".into(),
            ..Default::default()
        }],
        policy_toml: "version = 1\n".into(),
        writer: "wgmesh 0.1.0".into(),
        ..Default::default()
    }
}

/// The same roster with a stock phone as a spoke of the hub.
pub(crate) fn roster_message_with_spoke(serial: u64) -> wire::Roster {
    let mut message = roster_message(serial);
    let psk = Psk::from_bytes(&[0x91; 32]);
    message.spokes = vec![wire::Spoke {
        node_id: 20,
        name: "phone-stock".into(),
        wg_pub: WgSecretKey::from_bytes(&[0x64; 32]).public_key().into(),
        gateway: 1,
        tags: vec!["spoke".into()],
        psk_commit: psk.commit(mesh(), node(20)).into(),
        not_after: T0 + 180 * 86_400,
        renewals: 0,
    }];
    message
}

/// The node id with this number.
pub(crate) fn node(id: u16) -> wgmesh_proto::NodeId {
    wgmesh_proto::NodeId::try_from(id).expect("a node id from 1")
}

/// A validated roster from its message.
pub(crate) fn validated(message: &wire::Roster) -> Roster {
    Roster::from_payload(encode_payload(message).expect("the roster is small")).expect("the fixture is valid")
}

/// The roster with this serial, signed by the authority, as it travels.
pub(crate) fn signed_roster(serial: u64) -> wire::Signed {
    authority().sign(&validated(&roster_message(serial))).into_wire()
}

/// A roster message signed by the authority, as it travels.
pub(crate) fn sign(message: &wire::Roster) -> wire::Signed {
    authority().sign(&validated(message)).into_wire()
}

/// The hub's node record with this sequence number, signed by its identity key, as it travels.
pub(crate) fn signed_record(seq: u64) -> wire::Signed {
    let message = wire::NodeRecord {
        mesh_id: mesh().into(),
        node_id: 1,
        seq,
        wg_pub: WgSecretKey::from_bytes(&[0x51; 32]).public_key().into(),
        wg_port: 51_821,
        cap: 1,
        local_endpoints: vec!["192.0.2.10:51821".into()],
        issued_at: T0,
        not_after: T0 + 89 * 86_400,
        ..Default::default()
    };
    let record = NodeRecord::from_payload(encode_payload(&message).expect("a record is short"))
        .expect("the fixture is valid");
    hub_identity().sign(&record).into_wire()
}

/// The database file inside a test's temporary directory.
pub(crate) fn db(dir: &Path) -> std::path::PathBuf {
    dir.join("coord.db")
}
