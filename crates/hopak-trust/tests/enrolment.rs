//! Enrolment through the public interface (DESIGN.md sections 3.3 and 3.4): a redemption against its
//! invite, the invite window against the wall clock, the first node record, and confirmation as the gate.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use common::{
    BOX, HUB, T0, anchored, at, authority, identity, member, mesh, mesh_key, mesh_roster, node, own_record,
    record_message, signed_record, started, take,
};
use hopak_proto::signed::encode_payload;
use hopak_proto::{NodeRecord, Redemption, Roles, wire};
use hopak_trust::{
    Applied, Confirmation, CredentialSecretKey, EnrolRejection, IdentitySecretKey, InviteSeed, KeyError,
    KeyHolder, PeerDrop, PeerStanding, RecordRejection, Signed, SignedError, TrustState, WgSecretKey,
};

/// The node id of the invitation.
const NEW: u8 = 9;
/// The first second at which the invitation no longer holds: 15 minutes after it was issued.
const CLOSES: u64 = T0 + 900;

/// The seed in the newcomer's token.
fn seed() -> InviteSeed {
    InviteSeed::from_bytes(&[0x79; 32])
}

/// The credential key both sides derive from the seed.
fn credential() -> CredentialSecretKey {
    seed()
        .credential_key(mesh(), node(NEW))
        .expect("HKDF gives 32 bytes")
}

/// The WireGuard key both sides derive from the seed.
fn invite_wg() -> WgSecretKey {
    seed().wg_key(mesh(), node(NEW)).expect("HKDF gives 32 bytes")
}

/// The invite entry of the newcomer, with the credential key of `seed`.
fn invite_of(seed: &InviteSeed) -> wire::Invite {
    wire::Invite {
        node_id: u32::from(NEW),
        name: "newbox".into(),
        cred_pub: seed
            .credential_key(mesh(), node(NEW))
            .expect("32 bytes")
            .public_key()
            .to_wire(),
        invite_wg_pub: seed
            .wg_key(mesh(), node(NEW))
            .expect("32 bytes")
            .public_key()
            .into(),
        tags: vec!["server".into()],
        roles: Roles::RELAY.bits(),
        not_after: CLOSES,
        ..Default::default()
    }
}

/// The fixture roster with this serial and the open invitation.
fn inviting(serial: u64) -> wire::Roster {
    let mut message = mesh_roster(serial);
    message.invites = vec![invite_of(&seed())];
    message
}

/// A state whose roster holds the invitation.
fn invited() -> TrustState {
    started(&inviting(1))
}

/// A redemption message of the newcomer, which presents its fixture identity key.
fn redemption_message() -> wire::Redemption {
    wire::Redemption {
        mesh_id: mesh().into(),
        node_id: u32::from(NEW),
        identity_pub: identity(NEW).public_key().to_wire(),
        time: T0 + 60,
    }
}

/// A redemption message signed by `key`, as it arrives.
fn signed_redemption(key: &CredentialSecretKey, message: &wire::Redemption) -> Signed<Redemption> {
    let payload = encode_payload(message).expect("a redemption is short");
    key.sign(&Redemption::from_payload(payload).expect("the fixture redemption is valid"))
}

/// The newcomer's redemption, signed by the invite's credential key.
fn redemption() -> Signed<Redemption> {
    signed_redemption(&credential(), &redemption_message())
}

/// The newcomer's first node record, signed by its new identity key.
fn first_record() -> Signed<NodeRecord> {
    own_record(NEW, T0 + 60)
}

// The redemption.

#[test]
fn a_redemption_signed_by_the_credential_key_of_an_open_invite_is_verified() {
    let state = invited();
    let before = state.clone();
    let verified = state
        .verify_redemption(redemption(), at(T0 + 60))
        .expect("the invite is open");
    assert_eq!(verified.signer(), credential().public_key());
    assert_eq!(verified.object().node_id(), node(NEW));
    assert_eq!(verified.object().identity_key(), identity(NEW).public_key());
    // Verifying changes nothing: a redemption is no part of a node's state.
    assert_eq!(state, before);
}

#[test]
fn a_redemption_is_refused_while_no_roster_is_held() {
    let outcome = anchored().verify_redemption(redemption(), at(T0));
    assert!(matches!(outcome, Err(EnrolRejection::NoRoster)), "{outcome:?}");
    let outcome = anchored().verify_enrolment(redemption(), first_record(), at(T0));
    assert!(matches!(outcome, Err(EnrolRejection::NoRoster)), "{outcome:?}");
}

#[test]
fn a_redemption_signed_by_a_key_that_is_no_invites_credential_key_is_refused() {
    let state = invited();
    // The newcomer's own identity key, a member's identity key, an authority key, and the credential key
    // of another seed.
    // The key types cannot sign a redemption in another role, so the same private bytes as a credential
    // key stand for each.
    let other = InviteSeed::from_bytes(&[0x7A; 32])
        .credential_key(mesh(), node(NEW))
        .expect("32 bytes");
    let as_credential = |bytes: &[u8; 32]| CredentialSecretKey::from_bytes(bytes);
    let keys = [
        as_credential(identity(NEW).expose_bytes()),
        as_credential(identity(HUB).expose_bytes()),
        as_credential(authority(0).expose_bytes()),
        other,
    ];
    for key in &keys {
        let named = key.public_key().key_id();
        let outcome = state.verify_redemption(signed_redemption(key, &redemption_message()), at(T0));
        assert!(
            matches!(outcome, Err(EnrolRejection::UnknownInvite { key_id }) if key_id == named),
            "{outcome:?}"
        );
    }
}

#[test]
fn a_redemption_whose_signature_does_not_hold_is_refused() {
    let state = invited();
    let mut envelope = redemption().into_wire();
    envelope.payload[40] ^= 0x01;
    let outcome = state.verify_redemption(Signed::from_wire(envelope).expect("an envelope"), at(T0));
    let Err(EnrolRejection::NotVerified { source }) = outcome else {
        panic!("{outcome:?}")
    };
    assert!(matches!(source, SignedError::Signature { .. }), "{source:?}");
}

#[test]
fn a_redemption_for_another_node_id_than_its_invite_is_refused() {
    let state = invited();
    let mut message = redemption_message();
    message.node_id = 10;
    let outcome = state.verify_redemption(signed_redemption(&credential(), &message), at(T0));
    let Err(rejection) = outcome else {
        panic!("{outcome:?}")
    };
    assert!(
        matches!(
            rejection,
            EnrolRejection::WrongNode { invite, got } if (invite, got) == (node(NEW), node(10))
        ),
        "{rejection:?}"
    );
    assert_eq!(
        rejection.to_string(),
        "the credential key of invite 9 signed a redemption for node 10"
    );
}

#[test]
fn the_invite_window_closes_at_the_not_after_of_the_invite() {
    let state = invited();
    let open: Vec<u16> = state
        .open_invites(at(CLOSES - 1))
        .map(|invite| invite.node_id().get())
        .collect();
    assert_eq!(open, [9]);
    let _ok = state
        .verify_redemption(redemption(), at(CLOSES - 1))
        .expect("valid");
    let _ok = state
        .verify_enrolment(redemption(), first_record(), at(CLOSES - 1))
        .expect("valid");

    for now in [CLOSES, CLOSES + 1] {
        assert_eq!(state.open_invites(at(now)).count(), 0);
        let outcome = state.verify_redemption(redemption(), at(now));
        assert!(
            matches!(
                outcome,
                Err(EnrolRejection::InviteLapsed { node: invite, not_after })
                    if (invite, not_after) == (node(NEW), at(CLOSES))
            ),
            "{outcome:?}"
        );
        let outcome = state.verify_enrolment(redemption(), first_record(), at(now));
        assert!(
            matches!(outcome, Err(EnrolRejection::InviteLapsed { .. })),
            "{outcome:?}"
        );
    }
    // The time the newcomer wrote into the redemption decides nothing: its clock is its own.
    let mut late = redemption_message();
    late.time = CLOSES + 3600;
    let _ok = state
        .verify_redemption(signed_redemption(&credential(), &late), at(T0))
        .expect("valid");
    assert_eq!(state.next_expiry(at(T0)), Some(at(CLOSES)));
}

#[test]
fn a_redemption_that_presents_an_unusable_identity_key_is_refused() {
    let state = invited();
    // The neutral element, which has small order, and a y coordinate on no point of the curve.
    let mut small_order = [0_u8; 32];
    small_order[0] = 1;
    let mut no_point = [0_u8; 32];
    no_point[0] = 2;
    for (bytes, small) in [(small_order, true), (no_point, false)] {
        let mut message = redemption_message();
        message.identity_pub = [&[1_u8][..], &bytes].concat();
        let outcome = state.verify_redemption(signed_redemption(&credential(), &message), at(T0));
        let Err(EnrolRejection::IdentityKey { node: invite, source }) = outcome else {
            panic!("{outcome:?}")
        };
        assert_eq!(invite, node(NEW));
        assert_eq!(matches!(source, KeyError::SmallOrder { .. }), small, "{source:?}");
        assert_eq!(matches!(source, KeyError::NotAPoint { .. }), !small, "{source:?}");
    }
}

#[test]
fn a_redemption_that_presents_the_identity_key_of_a_member_is_refused() {
    let state = invited();
    let mut message = redemption_message();
    message.identity_pub = identity(BOX).public_key().to_wire();
    let outcome = state.verify_redemption(signed_redemption(&credential(), &message), at(T0));
    assert!(
        matches!(
            outcome,
            Err(EnrolRejection::IdentityKeyHeld { node: invite, member })
                if (invite, member) == (node(NEW), node(BOX))
        ),
        "{outcome:?}"
    );
}

// The first node record.

#[test]
fn the_first_record_is_verified_against_the_identity_key_the_redemption_presents() {
    let state = invited();
    let enrolment = state
        .verify_enrolment(redemption(), first_record(), at(T0 + 60))
        .expect("both objects are sound");
    assert_eq!(enrolment.redemption().signer(), credential().public_key());
    assert_eq!(enrolment.record().signer(), identity(NEW).public_key());
    assert_eq!(enrolment.record().object().node_id(), node(NEW));
    assert_eq!(enrolment.record().object().wg_key(), mesh_key(NEW).public_key());
}

#[test]
fn a_first_record_signed_by_another_key_than_the_one_presented_is_refused() {
    let state = invited();
    // A member signs a record for the newcomer's node id, and so does the invite's credential key.
    let as_identity = IdentitySecretKey::from_bytes(credential().expose_bytes());
    for key in [identity(BOX), &as_identity] {
        let record = signed_record(key, &record_message(NEW, T0 + 60));
        let outcome = state.verify_enrolment(redemption(), record, at(T0));
        let Err(EnrolRejection::Record { node: invite, source }) = outcome else {
            panic!("{outcome:?}")
        };
        assert_eq!(invite, node(NEW));
        assert!(matches!(source, SignedError::KeyId { .. }), "{source:?}");
    }
}

#[test]
fn a_first_record_about_another_node_is_refused() {
    let state = invited();
    let record = signed_record(identity(NEW), &record_message(BOX, T0 + 60));
    let outcome = state.verify_enrolment(redemption(), record, at(T0));
    assert!(
        matches!(
            outcome,
            Err(EnrolRejection::RecordNode { node: invite, got }) if (invite, got) == (node(NEW), node(BOX))
        ),
        "{outcome:?}"
    );
}

#[test]
fn a_first_record_that_claims_a_key_already_held_is_refused() {
    let mut state = invited();
    let applied = state.apply_record(own_record(BOX, T0));
    assert!(matches!(applied, Ok(Applied::Changed(_))), "{applied:?}");
    // The newcomer keeps the invite key as its mesh key, which the admin tool knows too; or takes the
    // key of a member.
    let cases = [
        (invite_wg().public_key(), KeyHolder::Invite(node(NEW))),
        (mesh_key(BOX).public_key(), KeyHolder::Record(node(BOX))),
    ];
    for (claimed, held_by) in cases {
        let mut message = record_message(NEW, T0 + 60);
        message.wg_pub = claimed.into();
        let record = signed_record(identity(NEW), &message);
        let outcome = state.verify_enrolment(redemption(), record, at(T0));
        assert!(
            matches!(
                outcome,
                Err(EnrolRejection::KeyHeld { key, holder, .. }) if (key, holder) == (claimed, held_by)
            ),
            "{outcome:?}"
        );
    }
}

// Confirmation is the gate.

#[test]
fn until_a_roster_lists_the_newcomer_as_a_member_it_is_none() {
    let mut state = invited();
    let enrolment = state
        .verify_enrolment(redemption(), first_record(), at(T0 + 60))
        .expect("both objects are sound");
    assert_eq!(state.confirmation(enrolment.redemption()), Confirmation::Pending);

    // A verified redemption and a verified first record change nothing for any node. The record is
    // refused, the node is no member, and the roles and tags of the invite are those of nobody.
    let outcome = state.apply_record(first_record());
    assert!(
        matches!(outcome, Err(RecordRejection::UnknownSigner { .. })),
        "{outcome:?}"
    );
    assert!(state.member(node(NEW)).is_none());
    assert_eq!(state.members().count(), 4);
    assert_eq!(
        state.invite(node(NEW)).expect("the invite stands").roles(),
        Roles::RELAY
    );
    assert_eq!(
        state.peer_standing(node(HUB), node(NEW), at(T0 + 60)),
        PeerStanding::Dropped(PeerDrop::NotAMember)
    );
    // The window closing does not undo a redemption that was verified in time: the owner may confirm
    // later, and the pending redemption says nothing about the clock.
    assert_eq!(state.open_invites(at(CLOSES)).count(), 0);
    assert_eq!(state.confirmation(enrolment.redemption()), Confirmation::Pending);

    // The owner confirms: a roster with a member entry in place of the invite.
    let mut confirmed = mesh_roster(2);
    confirmed.members.push(member(NEW, "newbox", Roles::RELAY));
    take(&mut state, authority(0), &confirmed);
    assert_eq!(
        state.confirmation(enrolment.redemption()),
        Confirmation::Confirmed
    );
    let applied = state.apply_record(Signed::from_wire(enrolment.record().to_wire()).expect("an envelope"));
    assert!(matches!(applied, Ok(Applied::Changed(_))), "{applied:?}");
    assert_eq!(
        state.peer_standing(node(HUB), node(NEW), at(T0 + 60)),
        PeerStanding::Full
    );
}

#[test]
fn a_redemption_is_void_when_the_roster_holds_neither_its_invite_nor_its_member() {
    let verified = invited()
        .verify_redemption(redemption(), at(T0 + 60))
        .expect("the invite is open");

    // The invite was withdrawn.
    let mut withdrawn = invited();
    take(&mut withdrawn, authority(0), &mesh_roster(2));
    assert_eq!(withdrawn.confirmation(&verified), Confirmation::Void);

    // The node id was invited again, with another seed.
    let mut reissued = invited();
    let mut again = mesh_roster(2);
    again.invites = vec![invite_of(&InviteSeed::from_bytes(&[0x7A; 32]))];
    take(&mut reissued, authority(0), &again);
    assert_eq!(reissued.confirmation(&verified), Confirmation::Void);

    // The node id went to a member with another identity key.
    let mut other_key = invited();
    let mut taken = mesh_roster(2);
    let mut entry = member(NEW, "newbox", Roles::NONE);
    entry.identity_pub = identity(10).public_key().to_wire();
    taken.members.push(entry);
    take(&mut other_key, authority(0), &taken);
    assert_eq!(other_key.confirmation(&verified), Confirmation::Void);

    // A state without a roster confirms nothing.
    assert_eq!(anchored().confirmation(&verified), Confirmation::Void);
}

#[test]
fn a_redemption_stays_pending_while_rosters_of_one_serial_disagree_about_it() {
    // The invite was redeemed under roster 2. Then a second roster 2 arrives from the same authority: a
    // racing signer, or a backup that was restored. Whatever it says about the newcomer, nothing is in
    // force for the newcomer's node id and nothing is decided, so the redemption is kept.
    let start = || {
        let mut state = started(&mesh_roster(1));
        take(&mut state, authority(0), &inviting(2));
        state
    };
    let verified = start()
        .verify_redemption(redemption(), at(T0 + 60))
        .expect("the invite is open");
    let with_member = |serial: u64, writer: String| {
        let mut message = mesh_roster(serial);
        message.members.push(member(NEW, "newbox", Roles::RELAY));
        message.writer = writer;
        message
    };
    let invited_hash = common::hash_of(&inviting(2));

    // The second roster confirms the newcomer or withdraws the invite. Either may have the lower hash,
    // and so be the roster the node acts on: a member entry that the other roster does not bear out
    // confirms nothing.
    let mut confirming_lower = [false; 2];
    let confirming = (0..8).map(|n| with_member(2, format!("hopak 0.1.{n}")));
    for rival in confirming.chain([mesh_roster(2)]) {
        if rival.members.iter().any(|entry| entry.node_id == u32::from(NEW)) {
            confirming_lower[usize::from(common::hash_of(&rival) < invited_hash)] = true;
        }
        let mut state = start();
        take(&mut state, authority(0), &rival);
        assert!(state.equivocation().is_some());
        assert!(state.invite(node(NEW)).is_none() && state.member(node(NEW)).is_none());
        assert_eq!(state.confirmation(&verified), Confirmation::Pending);

        // The next serial settles it, one way or the other.
        let mut confirmed = state.clone();
        take(
            &mut confirmed,
            authority(0),
            &with_member(3, "hopak 0.1.0".into()),
        );
        assert_eq!(confirmed.confirmation(&verified), Confirmation::Confirmed);
        let mut withdrawn = state.clone();
        take(&mut withdrawn, authority(0), &mesh_roster(3));
        assert_eq!(withdrawn.confirmation(&verified), Confirmation::Void);
        let mut still_open = state;
        take(&mut still_open, authority(0), &inviting(3));
        assert_eq!(still_open.confirmation(&verified), Confirmation::Pending);
    }
    assert_eq!(
        confirming_lower, [true; 2],
        "the variants cover both orders of the two hashes"
    );
}

#[test]
fn a_redemption_verified_for_another_mesh_confirms_nothing_here() {
    // The other mesh lists the same credential key for the same node id, and its newcomer redeems there.
    let other = common::other_mesh();
    let mut foreign_roster = inviting(1);
    foreign_roster.mesh_id = other.into();
    let key = authority(0).public_key();
    let mut foreign = TrustState::new(other, hopak_trust::Anchor::AuthorityKey { key });
    let applied = foreign.apply_roster(common::signed_roster(authority(0), &foreign_roster));
    assert!(matches!(applied, Ok(Applied::Changed(_))), "{applied:?}");
    let mut message = redemption_message();
    message.mesh_id = other.into();
    let verified = foreign
        .verify_redemption(signed_redemption(&credential(), &message), at(T0))
        .expect("the redemption is sound in its own mesh");
    assert_eq!(foreign.confirmation(&verified), Confirmation::Pending);

    assert_eq!(invited().confirmation(&verified), Confirmation::Void);
}

#[test]
fn an_invite_that_two_rosters_of_one_serial_disagree_about_can_not_be_redeemed() {
    let mut state = started(&mesh_roster(1));
    take(&mut state, authority(0), &inviting(2));
    let mut other = inviting(2);
    other.invites[0].tags = vec![];
    take(&mut state, authority(0), &other);
    assert_eq!(state.open_invites(at(T0)).count(), 0);
    let outcome = state.verify_redemption(redemption(), at(T0));
    assert!(
        matches!(outcome, Err(EnrolRejection::UnknownInvite { .. })),
        "{outcome:?}"
    );
}

#[test]
fn a_redemption_that_presents_an_identity_key_a_rival_roster_gives_a_member_is_refused() {
    // Two rosters of serial 2 hold the invite alike. The one with the higher hash also lists a member 7
    // with the identity key the newcomer presents; the node acts on the other one. The key is not free
    // for that: the roster that confirms the newcomer may follow either, and no roster lists a key twice.
    let plain = inviting(2);
    let with_member = (0..64)
        .map(|n| {
            let mut message = inviting(2);
            message.writer = format!("hopak 0.2.{n}");
            let mut lab = member(7, "lab", Roles::NONE);
            lab.identity_pub = identity(NEW).public_key().to_wire();
            message.members.push(lab);
            message
        })
        .find(|message| common::hash_of(message) > common::hash_of(&plain))
        .expect("one of 64 hashes is above a given one");
    let mut state = invited();
    take(&mut state, authority(0), &plain);
    take(&mut state, authority(0), &with_member);
    assert_eq!(state.hash(), Some(common::hash_of(&plain)));
    assert!(state.invite(node(NEW)).is_some(), "the invite is in force");

    let outcome = state.verify_redemption(redemption(), at(T0 + 60));
    assert!(
        matches!(
            outcome,
            Err(EnrolRejection::IdentityKeyHeld { node: invite, member })
                if (invite, member) == (node(NEW), node(7))
        ),
        "{outcome:?}"
    );
}

#[test]
fn a_first_record_valid_for_longer_than_a_record_may_be_is_refused() {
    // DESIGN.md section 3.2: 90 days from `issued_at`, and not a second more.
    let state = invited();
    let mut message = record_message(NEW, T0 + 60);
    message.not_after = message.issued_at + 90 * 86_400;
    let record = signed_record(identity(NEW), &message);
    let _ok = state
        .verify_enrolment(redemption(), record, at(T0))
        .expect("valid");

    message.not_after += 1;
    let payload = encode_payload(&message).expect("a record is short");
    let seed = identity(NEW).expose_bytes();
    let envelope = common::raw_signed(seed, hopak_proto::SignedKind::NodeRecord, mesh(), &payload);
    let record = Signed::<NodeRecord>::from_wire(envelope).expect("a well-formed envelope");
    let outcome = state.verify_enrolment(redemption(), record, at(T0));
    // The rule is structural (section 13.2): the record fails validation once its signature holds.
    assert!(
        matches!(
            outcome,
            Err(EnrolRejection::Record {
                source: SignedError::Invalid { .. },
                ..
            })
        ),
        "{outcome:?}"
    );
}
