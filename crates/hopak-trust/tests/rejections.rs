//! What the refusals of the state say: the message of every variant, which is what reaches the log and the
//! audit table, and the cause each one keeps.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use std::error::Error;

use common::{at, authority, mesh_roster, node, signed_roster, started};
use hopak_proto::{KeyId, RecordSeq, RosterHash, Serial, WgPublicKey};
use hopak_trust::{
    Alarm, EnrolRejection, FreshnessRejection, KeyError, KeyHolder, RecordRejection, RosterRejection, Signed,
    SignedError, SpokeRefusal,
};

/// A key id whose text is `4B4B4B4B4B4B4B4B`.
fn key_id() -> KeyId {
    KeyId::from_bytes([0x4B; 8])
}

/// A roster hash whose text is 64 times `3`.
fn hash() -> RosterHash {
    RosterHash::from_bytes([0x33; 32])
}

/// A WireGuard public key of 32 zero bytes, which `wg` prints as 43 times `A` and `=`.
fn wg_key() -> WgPublicKey {
    WgPublicKey::from_bytes([0; 32])
}

/// A cause that verification gives.
fn cause() -> SignedError {
    SignedError::Signature {
        kind: hopak_proto::SignedKind::Roster,
        key_id: key_id(),
    }
}

#[test]
fn every_roster_rejection_says_what_was_wrong() {
    let (serial, held) = (Serial::from(7), Serial::from(9));
    let cases = [
        (
            RosterRejection::NotVerified { source: cause() },
            "roster could not be verified".to_owned(),
        ),
        (
            RosterRejection::UpgradeRequired {
                key_id: key_id(),
                format: 2,
            },
            "upgrade required: key 4B4B4B4B4B4B4B4B signed a roster of format 2, \
             which this version cannot read"
                .to_owned(),
        ),
        (
            RosterRejection::UnknownSigner { key_id: key_id() },
            "roster names key 4B4B4B4B4B4B4B4B as its signer, which is no authority known to this node"
                .to_owned(),
        ),
        (
            RosterRejection::NotPinned { serial, hash: hash() },
            format!(
                "roster 7 with hash {} is not the roster the join token pins",
                hash()
            ),
        ),
        (
            RosterRejection::Rollback { held, got: serial },
            "roster 7 is older than roster 9, which this node holds".to_owned(),
        ),
        (
            RosterRejection::SerialJump {
                held: serial,
                got: held,
            },
            "roster 9 is more than 4294967296 serials ahead of roster 7".to_owned(),
        ),
        (
            RosterRejection::NotAnAuthority {
                key_id: key_id(),
                serial,
            },
            "key 4B4B4B4B4B4B4B4B is no authority for a roster with serial 7".to_owned(),
        ),
        (
            RosterRejection::AuthorityChange {
                key_id: key_id(),
                rank: 1,
                serial,
            },
            "roster 7 changes the authorities and its signer 4B4B4B4B4B4B4B4B has rank 1, not 0".to_owned(),
        ),
        (
            RosterRejection::Outranked {
                serial,
                rank: 2,
                held_rank: 0,
            },
            "roster 7 is signed at rank 2 and this node holds one signed at rank 0".to_owned(),
        ),
        (
            RosterRejection::TooManyRivals { serial },
            "this node already holds 4 different rosters with serial 7".to_owned(),
        ),
    ];
    for (rejection, message) in cases {
        assert_eq!(rejection.to_string(), message);
        // A message never repeats its cause: the chain prints it.
        let has_cause = matches!(rejection, RosterRejection::NotVerified { .. });
        assert_eq!(rejection.source().is_some(), has_cause, "{rejection:?}");
    }
}

#[test]
fn every_record_rejection_says_what_was_wrong() {
    let (seq, min) = (RecordSeq::from(5), RecordSeq::from(8));
    let holder = KeyHolder::Spoke(node(20));
    let cases = [
        (
            RecordRejection::NoRoster,
            "no roster is held to judge a node record by".to_owned(),
        ),
        (
            RecordRejection::NotVerified { source: cause() },
            "node record could not be verified".to_owned(),
        ),
        (
            RecordRejection::UnknownSigner { key_id: key_id() },
            "node record names key 4B4B4B4B4B4B4B4B as its signer, which is the identity key of no member"
                .to_owned(),
        ),
        (
            RecordRejection::WrongSigner {
                node: node(2),
                signer: node(1),
            },
            "a record of node 2 is signed by the identity key of node 1".to_owned(),
        ),
        (
            RecordRejection::BelowMinSeq {
                node: node(2),
                seq,
                min,
            },
            "record 5 of node 2 is below the minimum 8 that the roster sets".to_owned(),
        ),
        (
            RecordRejection::LowerSeq {
                node: node(2),
                held: min,
                got: seq,
            },
            "record 5 of node 2 is older than record 8, which this node holds".to_owned(),
        ),
        (
            RecordRejection::SeqConflict { node: node(2), seq },
            "node 2 signed a second, different record with sequence number 5".to_owned(),
        ),
        (
            RecordRejection::KeyHeld {
                node: node(2),
                key: wg_key(),
                holder,
            },
            format!(
                "the record of node 2 claims WireGuard key {}, which spoke 20 holds",
                wg_key()
            ),
        ),
    ];
    for (rejection, message) in cases {
        assert_eq!(rejection.to_string(), message);
        let has_cause = matches!(rejection, RecordRejection::NotVerified { .. });
        assert_eq!(rejection.source().is_some(), has_cause, "{rejection:?}");
        // The two refusals that DESIGN.md section 3.2 wants the owner to hear of raise an alarm, no other.
        let alarming = matches!(
            rejection,
            RecordRejection::SeqConflict { .. } | RecordRejection::KeyHeld { .. }
        );
        assert_eq!(rejection.alarm().is_some(), alarming, "{rejection:?}");
    }
    assert_eq!(KeyHolder::Record(node(3)).to_string(), "the record of node 3");
    assert_eq!(KeyHolder::Invite(node(9)).to_string(), "invite 9");
    let claim = Alarm::KeyClaim {
        key: wg_key(),
        holder: KeyHolder::Invite(node(9)),
        claimant: node(2),
    };
    assert_eq!(
        claim.to_string(),
        format!(
            "a record of node 2 claims WireGuard key {}, which invite 9 holds",
            wg_key()
        )
    );
}

#[test]
fn every_freshness_rejection_says_what_was_wrong() {
    let (serial, held) = (Serial::from(7), Serial::from(9));
    let cases = [
        (
            FreshnessRejection::NoRoster,
            "no roster is held to judge a freshness statement by".to_owned(),
        ),
        (
            FreshnessRejection::NotVerified { source: cause() },
            "freshness statement could not be verified".to_owned(),
        ),
        (
            FreshnessRejection::UnknownSigner { key_id: key_id() },
            "freshness statement names key 4B4B4B4B4B4B4B4B as its signer, \
             which is the identity key of no member"
                .to_owned(),
        ),
        (
            FreshnessRejection::NotAWitness { node: node(2) },
            "node 2 signed a freshness statement and is no witness".to_owned(),
        ),
        (
            FreshnessRejection::OlderRoster { held, got: serial },
            "freshness statement is for roster 7 and this node holds roster 9".to_owned(),
        ),
        (
            FreshnessRejection::NewerRoster {
                held: serial,
                got: held,
            },
            "freshness statement is for roster 9, which is newer than roster 7 held here".to_owned(),
        ),
        (
            FreshnessRejection::OtherRoster { serial, hash: hash() },
            format!(
                "freshness statement is for a roster 7 with hash {}, which this node does not hold",
                hash()
            ),
        ),
        (
            FreshnessRejection::NotNewer {
                witness: node(4),
                held: at(200),
                got: at(100),
            },
            "the statement of witness 4 from 100 is not newer than the one held, from 200".to_owned(),
        ),
    ];
    for (rejection, message) in cases {
        assert_eq!(rejection.to_string(), message);
        let has_cause = matches!(rejection, FreshnessRejection::NotVerified { .. });
        assert_eq!(rejection.source().is_some(), has_cause, "{rejection:?}");
    }
}

#[test]
fn every_enrolment_rejection_says_what_was_wrong() {
    let key_error = KeyError::SmallOrder { key_id: key_id() };
    let cases = [
        (
            EnrolRejection::NoRoster,
            "no roster is held to judge a redemption by".to_owned(),
        ),
        (
            EnrolRejection::UnknownInvite { key_id: key_id() },
            "redemption names key 4B4B4B4B4B4B4B4B as its signer, which is the credential key of no invite"
                .to_owned(),
        ),
        (
            EnrolRejection::NotVerified { source: cause() },
            "redemption could not be verified".to_owned(),
        ),
        (
            EnrolRejection::WrongNode {
                invite: node(9),
                got: node(10),
            },
            "the credential key of invite 9 signed a redemption for node 10".to_owned(),
        ),
        (
            EnrolRejection::InviteLapsed {
                node: node(9),
                not_after: at(900),
            },
            "invite 9 lapsed at 900".to_owned(),
        ),
        (
            EnrolRejection::IdentityKey {
                node: node(9),
                source: key_error,
            },
            "the identity key that the redeemer of invite 9 offers cannot be used".to_owned(),
        ),
        (
            EnrolRejection::IdentityKeyHeld {
                node: node(9),
                member: node(2),
            },
            "the redeemer of invite 9 offers the identity key of member 2".to_owned(),
        ),
        (
            EnrolRejection::Record {
                node: node(9),
                source: cause(),
            },
            "the node record sent with the redemption of invite 9 could not be verified".to_owned(),
        ),
        (
            EnrolRejection::RecordNode {
                node: node(9),
                got: node(2),
            },
            "the node record sent with the redemption of invite 9 is about node 2".to_owned(),
        ),
        (
            EnrolRejection::KeyHeld {
                node: node(9),
                key: wg_key(),
                holder: KeyHolder::Invite(node(9)),
            },
            format!(
                "the first record of node 9 claims WireGuard key {}, which invite 9 holds",
                wg_key()
            ),
        ),
    ];
    for (rejection, message) in cases {
        assert_eq!(rejection.to_string(), message);
        let has_cause = matches!(
            rejection,
            EnrolRejection::NotVerified { .. }
                | EnrolRejection::IdentityKey { .. }
                | EnrolRejection::Record { .. }
        );
        assert_eq!(rejection.source().is_some(), has_cause, "{rejection:?}");
    }
}

#[test]
fn every_spoke_refusal_says_what_was_wrong() {
    let cases = [
        (SpokeRefusal::NoRoster, "no roster is held to take a spoke from"),
        (
            SpokeRefusal::NotASpoke { node: node(2) },
            "node 2 is no spoke in the roster",
        ),
        (
            SpokeRefusal::OtherGateway {
                spoke: node(20),
                gateway: node(3),
            },
            "spoke 20 belongs to gateway 3",
        ),
        (
            SpokeRefusal::Lapsed {
                spoke: node(20),
                not_after: at(900),
            },
            "spoke 20 lapsed at 900",
        ),
        (
            SpokeRefusal::PskMismatch { spoke: node(20) },
            "the preshared key does not match the commitment in the roster entry of spoke 20",
        ),
    ];
    for (refusal, message) in cases {
        assert_eq!(refusal.to_string(), message);
        assert!(refusal.source().is_none(), "{refusal:?}");
    }
}

#[test]
fn a_refusal_keeps_the_whole_chain_down_to_the_rule_that_was_broken() {
    // A roster that an authority signed and whose payload breaks a rule of its kind: no serial.
    let mut state = started(&mesh_roster(1));
    let mut broken = mesh_roster(2);
    broken.serial = 0;
    let payload = hopak_proto::signed::encode_payload(&broken).expect("small");
    let envelope = common::raw_signed(
        &[0xA0; 32],
        hopak_proto::SignedKind::Roster,
        common::mesh(),
        &payload,
    );
    let outcome = state.apply_roster(Signed::from_wire(envelope).expect("an envelope"));
    let Err(rejection) = outcome else {
        panic!("{outcome:?}")
    };

    let first: &(dyn Error + 'static) = &rejection;
    let chain: Vec<String> = std::iter::successors(Some(first), |&error| error.source())
        .map(ToString::to_string)
        .collect();
    let signer = authority(0).public_key().key_id();
    assert_eq!(
        chain,
        [
            "roster could not be verified".to_owned(),
            format!("roster signed by key {signer} is not a valid object"),
            "invalid roster: serial is absent or zero".to_owned(),
        ]
    );
    // The roster that would have been next is still taken.
    let _ok = state
        .apply_roster(signed_roster(authority(0), &mesh_roster(2)))
        .expect("serial 2 accepted");
}
