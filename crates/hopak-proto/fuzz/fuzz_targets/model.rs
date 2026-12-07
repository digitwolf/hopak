//! Fuzzes the validators of the four signed objects (DESIGN.md section 13.2): the roster, the node record,
//! the redemption and the freshness statement.
//!
//! The same bytes are given to every validator as a payload. What is accepted keeps the bytes it was given,
//! and every entry of an accepted roster is found by its node id, its name and its key id, in its own list
//! only. A payload that carries a newer roster format is an unknown format, whatever else it holds.
#![no_main]

use hopak_proto::signed::{self, Validated};
use hopak_proto::{FreshnessStmt, NodeRecord, Redemption, Roles, Roster, ValidationError, wire};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(roster) = accepted::<Roster>(data) {
        check_roster(&roster);
    }
    check_format_first(data);
    if let Some(record) = accepted::<NodeRecord>(data) {
        assert!(record.not_after() > record.issued_at());
        let validity = record.not_after().secs_since(record.issued_at());
        assert!(validity <= Some(NodeRecord::MAX_VALIDITY_SECS));
        assert!(record.wg_port() != 0 && record.cap() != 0);
    }
    if let Some(statement) = accepted::<FreshnessStmt>(data) {
        assert!(statement.serial().get() != 0);
    }
    accepted::<Redemption>(data);
});

/// Validates the bytes as one kind of object. An accepted object keeps exactly what it was given.
fn accepted<T: Validated>(data: &[u8]) -> Option<T> {
    let object = T::from_payload(data.to_vec()).ok()?;
    assert_eq!(object.payload(), data);
    Some(object)
}

/// Checks that a roster's format is judged before anything else in it (DESIGN.md section 3.2): bytes that
/// decode as a roster message with a newer format number are an unknown format and never anything else.
fn check_format_first(data: &[u8]) {
    let Ok(decoded) = signed::decode_payload::<wire::Roster>(data) else {
        return;
    };
    if decoded.format > Roster::FORMAT {
        let result = Roster::from_payload(data.to_vec());
        assert!(matches!(result, Err(ValidationError::UnknownFormat { got }) if got == decoded.format));
    }
}

/// Checks the rules that span the entries of an accepted roster through its lookups.
fn check_roster(roster: &Roster) {
    let plan = roster.address_plan();
    assert!(roster.serial().get() != 0 && !roster.authorities().is_empty());
    for (rank, key) in roster.authorities().iter().enumerate() {
        let got = roster.authority(key.key_id());
        assert_eq!(got.as_ref().map(|(r, k)| (*r, k)), Some((rank, key)));
    }
    for member in roster.members() {
        let id = member.node_id();
        assert!(plan.app(id).is_ok());
        assert_eq!(roster.member(id), Some(member));
        assert_eq!(roster.member_by_name(member.name().as_str()), Some(member));
        assert_eq!(
            roster.member_by_key_id(member.identity_key().key_id()),
            Some(member)
        );
        assert!(roster.spoke(id).is_none() && roster.invite(id).is_none() && !roster.is_tombstoned(id));
        if member.roles().contains(Roles::RELAY) {
            assert!(plan.ula().transport_prefix(id).is_ok());
        }
    }
    assert!(roster.members_with(Roles::COORDINATOR).count() <= 1);
    for spoke in roster.spokes() {
        let id = spoke.node_id();
        assert!(plan.app(id).is_ok());
        assert_eq!(roster.spoke(id), Some(spoke));
        assert_eq!(roster.spoke_by_name(spoke.name().as_str()), Some(spoke));
        assert!(roster.member(id).is_none() && roster.invite(id).is_none() && !roster.is_tombstoned(id));
        let gateway = roster
            .member(spoke.gateway())
            .expect("a spoke's gateway is a member");
        assert!(gateway.roles().contains(Roles::GATEWAY));
        assert!(roster.spokes_of(spoke.gateway()).any(|bound| bound == spoke));
    }
    for invite in roster.invites() {
        let id = invite.node_id();
        assert!(plan.app(id).is_ok());
        assert_eq!(roster.invite(id), Some(invite));
        assert_eq!(roster.invite_by_name(invite.name().as_str()), Some(invite));
        assert_eq!(roster.invite_by_key_id(invite.cred_key().key_id()), Some(invite));
        assert!(roster.member(id).is_none() && roster.spoke(id).is_none() && !roster.is_tombstoned(id));
    }
    for &id in roster.tombstones() {
        assert!(roster.is_tombstoned(id));
        assert!(roster.member(id).is_none() && roster.spoke(id).is_none() && roster.invite(id).is_none());
    }
}
