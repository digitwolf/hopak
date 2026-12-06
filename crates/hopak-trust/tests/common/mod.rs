//! Keys, objects and helpers shared by the integration tests.
//!
//! Every key, seed and passphrase here is test data made up for these tests. None ever configured a device.
#![allow(dead_code, reason = "each test file uses its own subset of the fixtures")]

use std::sync::OnceLock;

use hopak_proto::signed::encode_payload;
use hopak_proto::{
    FreshnessStmt, MeshId, NodeId, NodeRecord, Redemption, Roles, Roster, RosterHash, SigPublicKey,
    SignedKind, WallTime, wire,
};
use hopak_trust::{
    Anchor, Applied, AuthoritySecretKey, CredentialSecretKey, IdentitySecretKey, RosterChange,
    RosterRejection, Signed, TrustState, WgSecretKey,
};
use proptest::prelude::*;

/// What a test returns when it is a chain of fallible calls.
pub(crate) type TestResult = Result<(), Box<dyn std::error::Error>>;

/// `N` bytes that rise by one from `first`, wrapping after 0xFF. A swapped or reversed field shows in such
/// bytes, which it would not in a run of equal ones.
pub(crate) fn run<const N: usize>(first: u8) -> [u8; N] {
    let mut next = first;
    std::array::from_fn(|_| {
        let byte = next;
        next = next.wrapping_add(1);
        byte
    })
}

/// The bytes a hex text stands for. White space is skipped, so a long vector can span lines.
pub(crate) fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| u8::try_from(c.to_digit(16).expect("a hex digit")).expect("a digit is below 16"))
        .collect();
    assert_eq!(digits.len() % 2, 0, "a hex text has two digits for each byte");
    digits.chunks(2).map(|pair| (pair[0] << 4) | pair[1]).collect()
}

/// A hex text of exactly `N` bytes.
pub(crate) fn hex_array<const N: usize>(text: &str) -> [u8; N] {
    hex(text)
        .try_into()
        .expect("the vector has the length the test names")
}

/// The mesh of the fixtures: the bytes 0x00 to 0x1F.
pub(crate) fn mesh() -> MeshId {
    MeshId::from_bytes(run(0x00))
}

/// Another mesh.
pub(crate) fn other_mesh() -> MeshId {
    MeshId::from_bytes([0xEE; 32])
}

/// The authority key whose 32 private bytes are all `fill`.
pub(crate) fn authority_key(fill: u8) -> AuthoritySecretKey {
    AuthoritySecretKey::from_bytes(&[fill; 32])
}

/// The identity key whose 32 private bytes are all `fill`.
pub(crate) fn identity_key(fill: u8) -> IdentitySecretKey {
    IdentitySecretKey::from_bytes(&[fill; 32])
}

/// The invite credential key whose 32 private bytes are all `fill`.
pub(crate) fn credential_key(fill: u8) -> CredentialSecretKey {
    CredentialSecretKey::from_bytes(&[fill; 32])
}

/// The WireGuard key whose 32 private bytes are all `fill`.
pub(crate) fn wg_key(fill: u8) -> WgSecretKey {
    WgSecretKey::from_bytes(&[fill; 32])
}

/// The signing input of DESIGN.md section 13.1, written out a second time for the tests: the label, the
/// kind, the algorithm number of Ed25519, the key id, the mesh id and the payload.
pub(crate) fn signing_input(kind: u8, key: &SigPublicKey, mesh: MeshId, payload: &[u8]) -> Vec<u8> {
    [
        b"hopak/v1/sig".as_slice(),
        &[kind, 1],
        key.key_id().as_bytes(),
        mesh.as_bytes(),
        payload,
    ]
    .concat()
}

/// An envelope made without the crate under test: the signing input is [`signing_input`] and the signature
/// comes straight from the Ed25519 library. It signs any bytes as any kind, which the key types of the
/// crate refuse to, so the tests can sign what no honest signer would.
pub(crate) fn raw_signed(seed: &[u8; 32], kind: SignedKind, mesh: MeshId, payload: &[u8]) -> wire::Signed {
    use ed25519_dalek::Signer as _;

    let key = ed25519_dalek::SigningKey::from_bytes(seed);
    let public = SigPublicKey::ed25519(key.verifying_key().to_bytes());
    let signature = key.sign(&signing_input(kind.number(), &public, mesh, payload));
    wire::Signed {
        kind: u32::from(kind),
        payload: payload.to_vec(),
        key_id: public.key_id().into(),
        alg: 1,
        sig: signature.to_bytes().to_vec(),
    }
}

/// A freshness statement message for `mesh`.
pub(crate) fn freshness_message(mesh: MeshId) -> wire::FreshnessStmt {
    wire::FreshnessStmt {
        mesh_id: mesh.into(),
        serial: 12,
        roster_hash: vec![0x33; 32],
        time: 1_800_003_600,
        crl_number: 0,
    }
}

/// A valid freshness statement for `mesh`.
pub(crate) fn freshness(mesh: MeshId) -> FreshnessStmt {
    let payload = encode_payload(&freshness_message(mesh)).expect("a statement is short");
    FreshnessStmt::from_payload(payload).expect("the fixture is valid")
}

/// A valid redemption for `mesh`: node 4 presents `identity` as its new identity key.
pub(crate) fn redemption(mesh: MeshId, identity: &IdentitySecretKey) -> Redemption {
    let message = wire::Redemption {
        mesh_id: mesh.into(),
        node_id: 4,
        identity_pub: identity.public_key().to_wire(),
        time: 1_800_000_300,
    };
    let payload = encode_payload(&message).expect("a redemption is short");
    Redemption::from_payload(payload).expect("the fixture is valid")
}

/// A valid node record for `mesh`: node 1 with the mesh key `wg`, two local endpoints from the
/// documentation ranges and no gateway interface.
pub(crate) fn record(mesh: MeshId, wg: &WgSecretKey) -> NodeRecord {
    let message = wire::NodeRecord {
        mesh_id: mesh.into(),
        node_id: 1,
        seq: 1_800_000_000,
        wg_pub: wg.public_key().into(),
        wg_port: 51_821,
        cap: 1,
        local_endpoints: vec!["192.0.2.10:51821".into(), "[2001:db8::10]:51821".into()],
        issued_at: 1_800_000_000,
        not_after: 1_807_776_000,
        ..Default::default()
    };
    let payload = encode_payload(&message).expect("a record is short");
    NodeRecord::from_payload(payload).expect("the fixture is valid")
}

/// A roster message for `mesh` with the given authorities and one member, the hub, whose identity key is
/// `identity`.
pub(crate) fn roster_message(
    mesh: MeshId,
    authorities: &[SigPublicKey],
    identity: &SigPublicKey,
) -> wire::Roster {
    wire::Roster {
        format: 1,
        mesh_id: mesh.into(),
        serial: 12,
        issued_at: 1_800_000_000,
        authorities: authorities.iter().map(SigPublicKey::to_wire).collect(),
        params: Some(wire::Params {
            mesh4: "100.80.7.0/24".into(),
            mtu: 1280,
            dns_suffix: "mesh.internal".into(),
            min_cap: 1,
            freshness_mode: 1,
            freshness_ttl_s: 1_209_600,
            freshness_quorum: 1,
            pq_mode: 0,
            control_port: 8765,
            sync_port: 8767,
        }),
        members: vec![wire::Member {
            node_id: 1,
            name: "hub".into(),
            identity_pub: identity.to_wire(),
            roles: 15,
            static_endpoints: vec!["home.example.net:51821".into()],
            spoke_endpoint: "home.example.net:51820".into(),
            allowed_exits: Vec::new(),
            ..Default::default()
        }],
        policy_toml: "version = 1\n".into(),
        writer: "hopak 0.1.0".into(),
        ..Default::default()
    }
}

/// A valid roster for `mesh`, with `authority` as its one authority and `identity` as the hub's key.
pub(crate) fn roster(mesh: MeshId, authority: &AuthoritySecretKey, identity: &IdentitySecretKey) -> Roster {
    let message = roster_message(mesh, &[authority.public_key()], &identity.public_key());
    let payload = encode_payload(&message).expect("the roster is small");
    Roster::from_payload(payload).expect("the fixture is valid")
}

/// Arbitrary bytes, up to `max` of them.
pub(crate) fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..=max)
}

/// A valid freshness statement with arbitrary content, and the mesh it is for.
pub(crate) fn any_freshness() -> impl Strategy<Value = (MeshId, FreshnessStmt)> {
    (any::<[u8; 32]>(), 1_u64.., any::<[u8; 32]>(), any::<u64>()).prop_map(|(mesh, serial, hash, time)| {
        let message = wire::FreshnessStmt {
            mesh_id: mesh.to_vec(),
            serial,
            roster_hash: hash.to_vec(),
            time,
            crl_number: 0,
        };
        let payload = encode_payload(&message).expect("a statement is short");
        let statement = FreshnessStmt::from_payload(payload).expect("every such statement is valid");
        (MeshId::from_bytes(mesh), statement)
    })
}

// The mesh of the rule tests: three authority keys, four members, and what they sign.

/// The clock of the rule tests starts here.
pub(crate) const T0: u64 = 1_800_000_000;
/// A day in seconds.
pub(crate) const DAY: u64 = 86_400;
/// The freshness limit of the fixture roster: 14 days.
pub(crate) const TTL: u64 = 14 * DAY;

/// The hub: coordinator, relay, gateway and witness.
pub(crate) const HUB: u8 = 1;
/// An ordinary node.
pub(crate) const BOX: u8 = 2;
/// A relay.
pub(crate) const VPS: u8 = 3;
/// A witness.
pub(crate) const NAS: u8 = 4;

/// The wall-clock time `secs` seconds after the epoch.
pub(crate) fn at(secs: u64) -> WallTime {
    WallTime::from(secs)
}

/// The node id with this number.
pub(crate) fn node(id: u8) -> NodeId {
    NodeId::try_from(u32::from(id)).expect("the fixtures use node ids from 1")
}

/// The authority key number `n`, made once for each test binary. Deriving the public half is most of what
/// an unoptimised build spends on a fixture roster, which names five keys. The fixture roster lists number
/// 0 alone.
pub(crate) fn authority(n: u8) -> &'static AuthoritySecretKey {
    static KEYS: [OnceLock<AuthoritySecretKey>; 256] = [const { OnceLock::new() }; 256];
    KEYS[usize::from(n)].get_or_init(|| authority_key(0xA0 + n))
}

/// The identity key of the node with this id, made once for each test binary.
pub(crate) fn identity(id: u8) -> &'static IdentitySecretKey {
    static KEYS: [OnceLock<IdentitySecretKey>; 256] = [const { OnceLock::new() }; 256];
    KEYS[usize::from(id)].get_or_init(|| identity_key(0xB0 + id))
}

/// The mesh key of the node with this id.
pub(crate) fn mesh_key(id: u8) -> WgSecretKey {
    wg_key(0x50 + id)
}

/// A member entry with the fixture identity key of its node id.
pub(crate) fn member(id: u8, name: &str, roles: Roles) -> wire::Member {
    wire::Member {
        node_id: u32::from(id),
        name: name.into(),
        identity_pub: identity(id).public_key().to_wire(),
        roles: roles.bits(),
        ..Default::default()
    }
}

/// The roster message of the rule tests with this serial: authority 0, the hub with every role, an
/// ordinary node, a relay and a witness. Tests change the fields their rule is about.
pub(crate) fn mesh_roster(serial: u64) -> wire::Roster {
    wire::Roster {
        format: 1,
        mesh_id: mesh().into(),
        serial,
        issued_at: T0,
        authorities: vec![authority(0).public_key().to_wire()],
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
            member(HUB, "hub", Roles::ALL),
            member(BOX, "box", Roles::NONE),
            member(VPS, "vps", Roles::RELAY),
            member(NAS, "nas", Roles::WITNESS),
        ],
        policy_toml: "version = 1\n".into(),
        writer: "hopak 0.1.0".into(),
        ..Default::default()
    }
}

/// The wire form of these authority keys, in this order of rank.
pub(crate) fn authorities(ranks: &[u8]) -> Vec<Vec<u8>> {
    ranks
        .iter()
        .map(|n| authority(*n).public_key().to_wire())
        .collect()
}

/// The validated roster of a message.
pub(crate) fn validated(message: &wire::Roster) -> Roster {
    let payload = encode_payload(message).expect("the fixture rosters are small");
    Roster::from_payload(payload).expect("the fixture roster is valid")
}

/// The hash of the roster a message encodes to.
pub(crate) fn hash_of(message: &wire::Roster) -> RosterHash {
    hopak_trust::roster_hash(&validated(message))
}

/// A roster message, signed by `key`, as it arrives.
pub(crate) fn signed_roster(key: &AuthoritySecretKey, message: &wire::Roster) -> Signed<Roster> {
    key.sign(&validated(message))
}

/// A node record message of the node with this id: its fixture mesh key, issued at [`T0`] for 90 days.
pub(crate) fn record_message(id: u8, seq: u64) -> wire::NodeRecord {
    wire::NodeRecord {
        mesh_id: mesh().into(),
        node_id: u32::from(id),
        seq,
        wg_pub: mesh_key(id).public_key().into(),
        wg_port: 51_821,
        cap: 1,
        issued_at: T0,
        not_after: T0 + 90 * DAY,
        ..Default::default()
    }
}

/// A node record message, signed by `key`, as it arrives.
pub(crate) fn signed_record(key: &IdentitySecretKey, message: &wire::NodeRecord) -> Signed<NodeRecord> {
    let payload = encode_payload(message).expect("a record is short");
    key.sign(&NodeRecord::from_payload(payload).expect("the fixture record is valid"))
}

/// The fixture record of the node with this id, signed by its own identity key.
pub(crate) fn own_record(id: u8, seq: u64) -> Signed<NodeRecord> {
    signed_record(identity(id), &record_message(id, seq))
}

/// A freshness statement about the roster with this serial and hash, signed by `key` at `time`.
pub(crate) fn signed_statement(
    key: &IdentitySecretKey,
    serial: u64,
    hash: RosterHash,
    time: u64,
) -> Signed<FreshnessStmt> {
    let message = wire::FreshnessStmt {
        mesh_id: mesh().into(),
        serial,
        roster_hash: hash.into(),
        time,
        crl_number: 0,
    };
    let payload = encode_payload(&message).expect("a statement is short");
    key.sign(&FreshnessStmt::from_payload(payload).expect("the fixture statement is valid"))
}

/// A state that holds nothing and trusts authority 0.
pub(crate) fn anchored() -> TrustState {
    let key = authority(0).public_key();
    TrustState::new(mesh(), Anchor::AuthorityKey { key })
}

/// A state whose first roster is `message`, signed by authority 0.
pub(crate) fn started(message: &wire::Roster) -> TrustState {
    let mut state = anchored();
    let applied = state.apply_roster(signed_roster(authority(0), message));
    assert!(matches!(applied, Ok(Applied::Changed(_))), "{applied:?}");
    state
}

/// Applies a roster that the rules must take, and returns the change.
pub(crate) fn take(state: &mut TrustState, key: &AuthoritySecretKey, message: &wire::Roster) -> RosterChange {
    match state.apply_roster(signed_roster(key, message)) {
        Ok(Applied::Changed(change)) => change,
        other => panic!("the roster was not taken: {other:?}"),
    }
}

/// Applies a roster that the rules must refuse, checks that the state is as it was, and returns the reason.
pub(crate) fn refuse(
    state: &mut TrustState,
    key: &AuthoritySecretKey,
    message: &wire::Roster,
) -> RosterRejection {
    let before = state.clone();
    let outcome = state.apply_roster(signed_roster(key, message));
    assert_eq!(*state, before, "a refused roster changed the state");
    match outcome {
        Err(rejection) => rejection,
        Ok(applied) => panic!("the roster was not refused: {applied:?}"),
    }
}
