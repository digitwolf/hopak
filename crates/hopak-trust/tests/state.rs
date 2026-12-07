//! The state as a whole (DESIGN.md sections 3.2 and 4.4): batches, saving and rebuilding, and what the
//! stored objects are.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use common::{
    BOX, DAY, HUB, NAS, T0, VPS, anchored, at, authorities, authority, hash_of, identity, mesh, mesh_roster,
    node, own_record, raw_signed, record_message, signed_record, signed_roster, signed_statement, started,
    take,
};
use hopak_proto::signed::encode_payload;
use hopak_proto::{Serial, SignedKind, wire};
use hopak_trust::{
    Alarm, Anchor, Applied, Batch, FreshnessRejection, PeerDrop, PeerStanding, RecordRejection,
    RosterRejection, RosterStep, SignedError, TrustState, Verified,
};

/// The fixture roster with this serial, changed by `change`.
fn roster(serial: u64, change: impl FnOnce(&mut wire::Roster)) -> wire::Roster {
    let mut message = mesh_roster(serial);
    change(&mut message);
    message
}

/// A state with everything in it: a path of two rosters that changed the authority set, two rosters at
/// the current serial, records of three members and statements of both witnesses.
fn busy() -> TrustState {
    let both = |message: &mut wire::Roster| message.authorities = authorities(&[1, 0]);
    let mut state = started(&mesh_roster(1));
    take(&mut state, authority(0), &roster(2, both));
    take(
        &mut state,
        authority(1),
        &roster(3, |m| m.authorities = authorities(&[1])),
    );
    let current = roster(4, |message| message.authorities = authorities(&[1]));
    let rival = roster(4, |message| {
        message.authorities = authorities(&[1]);
        message.members[1].tags = vec!["lab".into()];
    });
    take(&mut state, authority(1), &current);
    take(&mut state, authority(1), &rival);
    for id in [HUB, VPS, NAS] {
        assert!(matches!(
            state.apply_record(own_record(id, T0)),
            Ok(Applied::Changed(_))
        ));
    }
    for (witness, about) in [(HUB, &current), (NAS, &rival)] {
        let statement = signed_statement(identity(witness), 4, hash_of(about), T0 + DAY);
        assert!(matches!(
            state.apply_freshness(statement),
            Ok(Applied::Changed(_))
        ));
    }
    state
}

// Saving and rebuilding.

#[test]
fn a_state_is_rebuilt_from_the_signed_objects_it_saved() {
    let state = busy();
    assert!(state.equivocation().is_some());
    let saved = state.save();
    assert_eq!(
        (saved.rosters.len(), saved.records.len(), saved.freshness.len()),
        (4, 3, 2),
        "two rosters of the path, two of the current serial, three records, two statements"
    );

    let (rebuilt, report) = TrustState::restore(mesh(), state.anchor(), saved.clone());
    assert_eq!(report.refused(), 0, "{report:?}");
    assert_eq!(rebuilt, state);
    // Rebuilding raises the alarm that stood when the state was saved.
    let alarms: Vec<Alarm> = report.alarms().collect();
    assert_eq!(alarms, [state.equivocation().expect("it stands")]);
    assert_eq!(rebuilt.save(), saved);
}

#[test]
fn an_empty_state_saves_nothing_and_is_rebuilt_from_nothing() {
    let saved = anchored().save();
    assert_eq!(saved, Batch::default());
    let (rebuilt, report) = TrustState::restore(mesh(), anchored().anchor(), saved);
    assert_eq!(rebuilt, anchored());
    assert!(!report.is_changed());
}

#[test]
fn what_is_saved_are_the_bytes_that_were_signed() {
    // A roster from a newer writer: field 15, which this version does not know, follows the known ones.
    let mut payload = encode_payload(&mesh_roster(1)).expect("small");
    payload.extend([0x78, 0x2A]);
    let envelope = raw_signed(&[0xA0; 32], SignedKind::Roster, mesh(), &payload);
    let mut state = anchored();
    let applied = state.apply_roster(hopak_trust::Signed::from_wire(envelope.clone()).expect("an envelope"));
    assert!(matches!(applied, Ok(Applied::Changed(_))), "{applied:?}");
    // The cache gets the envelope that arrived, unknown field and all; so does a peer that asks.
    assert_eq!(state.save().rosters, std::slice::from_ref(&envelope));
    let served: Vec<_> = state
        .rosters_since(Serial::from(0))
        .map(Verified::to_wire)
        .collect();
    assert_eq!(served, [envelope]);
}

#[test]
fn nothing_is_believed_because_it_was_stored() {
    let state = busy();
    let mut saved = state.save();
    // Whoever wrote to the cache changed a stored record, named the relay as the signer of a statement,
    // and added a roster of their own.
    saved.records[1].payload[36] ^= 0x01;
    saved.freshness[0].key_id = identity(VPS).public_key().key_id().into();
    let forged = roster(5, |message| message.authorities = authorities(&[2]));
    saved
        .rosters
        .push(signed_roster(authority(2), &forged).into_wire());

    let (rebuilt, report) = TrustState::restore(mesh(), state.anchor(), saved);
    assert_eq!(report.refused(), 3, "{report:?}");
    assert!(
        matches!(report.rosters[4], Err(RosterRejection::UnknownSigner { .. })),
        "{:?}",
        report.rosters[4]
    );
    assert!(
        matches!(report.records[1], Err(RecordRejection::NotVerified { .. })),
        "{:?}",
        report.records[1]
    );
    // The relay is no witness, and the refusal does not say that it signed anything: it did not.
    assert!(
        matches!(report.freshness[0], Err(FreshnessRejection::NotVerified { .. })),
        "{:?}",
        report.freshness[0]
    );
    // What could be verified is there, and nothing else.
    assert_eq!(rebuilt.serial(), state.serial());
    assert_eq!((rebuilt.records().count(), rebuilt.statements().count()), (2, 1));
    assert!(rebuilt.record(node(VPS)).is_none());
}

#[test]
fn stored_objects_rebuild_nothing_under_another_anchor() {
    let saved = busy().save();
    let other = Anchor::AuthorityKey {
        key: authority(2).public_key(),
    };
    let (rebuilt, report) = TrustState::restore(mesh(), other.clone(), saved.clone());
    assert_eq!(rebuilt, TrustState::new(mesh(), other));
    assert_eq!(report.refused(), 9);
    assert!(!report.is_changed());

    // Nor under the right anchor for another mesh: every signature binds the mesh.
    let (rebuilt, report) = TrustState::restore(common::other_mesh(), busy().anchor(), saved);
    assert_eq!(rebuilt.serial(), None);
    assert_eq!(report.refused(), 9);
}

#[test]
fn an_applied_object_either_changed_the_state_or_was_already_held() {
    let mut state = anchored();
    let first = state
        .apply_roster(signed_roster(authority(0), &mesh_roster(1)))
        .expect("taken");
    assert!(first.is_changed());
    let change = first.changed().expect("the first roster changes the state");
    assert_eq!((change.step, change.serial), (RosterStep::First, Serial::from(1)));

    let again = state
        .apply_roster(signed_roster(authority(0), &mesh_roster(1)))
        .expect("held");
    assert_eq!(again, Applied::Unchanged);
    assert!(!again.is_changed());
    assert_eq!(again.changed(), None);
}

// Batches.

#[test]
fn a_batch_applies_its_rosters_before_its_records_and_statements() {
    // The record and the statement make sense only under the roster that comes with them: the box's
    // identity key is new, and the statement is about roster 2.
    let next = roster(2, |message| {
        message.members[1].identity_pub = identity(9).public_key().to_wire();
    });
    let batch = Batch {
        rosters: vec![signed_roster(authority(0), &next).into_wire()],
        records: vec![signed_record(identity(9), &record_message(BOX, T0)).into_wire()],
        freshness: vec![signed_statement(identity(NAS), 2, hash_of(&next), T0 + DAY).into_wire()],
        crls: vec![],
    };
    let mut state = started(&mesh_roster(1));
    let report = state.apply_batch(batch.clone());
    assert_eq!(report.refused(), 0, "{report:?}");
    assert!(report.is_changed());
    assert_eq!(state.serial(), Some(Serial::from(2)));
    assert!(state.record(node(BOX)).is_some());
    assert_eq!(state.statements().count(), 1);

    // The same batch again changes nothing and refuses nothing.
    let before = state.clone();
    let report = state.apply_batch(batch);
    assert!(!report.is_changed());
    assert_eq!(report.refused(), 0, "{report:?}");
    assert_eq!(state, before);
}

#[test]
fn an_object_that_is_refused_does_not_stop_the_rest_of_its_batch() {
    let mut state = started(&mesh_roster(1));
    let batch = Batch {
        rosters: vec![
            signed_roster(authority(2), &mesh_roster(2)).into_wire(),
            signed_roster(authority(0), &mesh_roster(2)).into_wire(),
        ],
        records: vec![
            signed_record(identity(HUB), &record_message(BOX, T0)).into_wire(),
            own_record(BOX, T0).into_wire(),
        ],
        freshness: vec![],
        crls: vec![],
    };
    let report = state.apply_batch(batch);
    assert_eq!(report.refused(), 2);
    assert!(matches!(
        report.rosters[0],
        Err(RosterRejection::UnknownSigner { .. })
    ));
    assert!(matches!(report.rosters[1], Ok(Applied::Changed(_))));
    assert!(matches!(
        report.records[0],
        Err(RecordRejection::WrongSigner { .. })
    ));
    assert!(matches!(report.records[1], Ok(Applied::Changed(_))));
    assert_eq!(state.serial(), Some(Serial::from(2)));
}

#[test]
fn an_envelope_in_the_wrong_list_of_a_batch_is_refused_for_its_kind() {
    let mut state = started(&mesh_roster(1));
    let before = state.clone();
    let record = own_record(BOX, T0).into_wire();
    let next = signed_roster(authority(0), &mesh_roster(2)).into_wire();
    let report = state.apply_batch(Batch {
        rosters: vec![record.clone()],
        records: vec![next.clone()],
        freshness: vec![record, next],
        crls: vec![],
    });
    assert_eq!(report.refused(), 4);
    let Some(Err(RosterRejection::NotVerified { source })) = report.rosters.first() else {
        panic!("{report:?}")
    };
    assert!(
        matches!(source, SignedError::Kind { got: 2, .. }),
        "a node record where a roster belongs: {source:?}"
    );
    assert!(matches!(
        report.records[0],
        Err(RecordRejection::NotVerified {
            source: SignedError::Kind { got: 1, .. }
        })
    ));
    assert_eq!(state, before);
}

#[test]
fn a_batch_reports_the_alarms_its_objects_raised() {
    let mut state = started(&mesh_roster(1));
    let _ok = state.apply_record(own_record(BOX, T0)).expect("initial record");
    let mut conflicting = record_message(BOX, T0);
    conflicting.wg_port = 51_999;
    let report = state.apply_batch(Batch {
        rosters: vec![
            signed_roster(authority(0), &mesh_roster(2)).into_wire(),
            signed_roster(authority(0), &roster(2, |m| m.writer = "hopak 9.9.9".into())).into_wire(),
        ],
        records: vec![signed_record(identity(BOX), &conflicting).into_wire()],
        freshness: vec![],
        crls: vec![],
    });
    let alarms: Vec<Alarm> = report.alarms().collect();
    assert!(
        matches!(
            alarms[..],
            [
                Alarm::Equivocation { rosters: 2, .. },
                Alarm::RecordConflict { .. }
            ]
        ),
        "{alarms:?}"
    );
}

// What the order of two rosters of one serial can and cannot change.

#[test]
fn a_roster_that_was_outranked_may_have_cost_records_that_a_sync_brings_back() {
    // Authority 1 signs a roster 2 without the box, authority 0 one with it. Both orders end with the
    // same roster. The node that saw the lower-ranked roster first dropped the box's record while that
    // roster was in force, and holds none until the box's record arrives again: while the roster without
    // the box was all there was at serial 2, nothing could have verified the record when the state was
    // rebuilt, so it was not held out of force (DESIGN.md section 3.2).
    let start = || {
        let mut state = started(&roster(1, |message| message.authorities = authorities(&[0, 1])));
        let _ok = state.apply_record(own_record(BOX, T0)).expect("initial record");
        state
    };
    let without = roster(2, |message| {
        message.authorities = authorities(&[0, 1]);
        message.members.retain(|member| member.name != "box");
    });
    let with = roster(2, |message| message.authorities = authorities(&[0, 1]));

    let mut lower_first = start();
    take(&mut lower_first, authority(1), &without);
    let change = take(&mut lower_first, authority(0), &with);
    assert_eq!(
        change.step,
        RosterStep::Outranked {
            rank: 0,
            held_rank: 1
        }
    );
    let mut higher_first = start();
    take(&mut higher_first, authority(0), &with);
    let _err = higher_first
        .apply_roster(signed_roster(authority(1), &without))
        .expect_err("outranked");

    let rosters = |state: &TrustState| -> Vec<wire::Signed> {
        state
            .rosters_since(Serial::from(0))
            .map(Verified::to_wire)
            .collect()
    };
    assert_eq!(rosters(&lower_first), rosters(&higher_first));
    assert_eq!(
        higher_first.peer_standing(node(NAS), node(BOX), at(T0)),
        PeerStanding::Full
    );
    assert_eq!(
        lower_first.peer_standing(node(NAS), node(BOX), at(T0)),
        PeerStanding::Dropped(PeerDrop::NoRecord)
    );
    let _ok = lower_first.apply_record(own_record(BOX, T0)).expect("re-applied");
    assert_eq!(lower_first, higher_first);
}

// The seeds of the fuzz target `state`.

/// Splits a seed as the fuzz target does: envelopes, each behind its length as two bytes in big-endian
/// order.
fn envelopes(mut seed: &[u8]) -> Vec<wire::Signed> {
    let mut envelopes = Vec::new();
    while let Some((length, rest)) = seed.split_first_chunk::<2>() {
        let (envelope, rest) = rest.split_at(usize::from(u16::from_be_bytes(*length)));
        envelopes.push(hopak_proto::signed::decode(envelope).expect("a seed holds envelopes"));
        seed = rest;
    }
    envelopes
}

#[test]
fn the_seeds_of_the_state_fuzz_corpus_are_objects_the_state_takes() {
    // The fuzz target trusts the signing key of the test vectors, whose private bytes are 0x20 to 0x3F,
    // in the mesh of the vectors. It is test data and signs nothing else.
    let key = hopak_trust::AuthoritySecretKey::from_bytes(&common::run(0x20)).public_key();
    let offer = |seed: &[u8]| {
        let mut state = TrustState::new(mesh(), Anchor::AuthorityKey { key: key.clone() });
        let mut taken = 0;
        for envelope in envelopes(seed) {
            let report = state.apply_batch(Batch {
                rosters: vec![envelope.clone()],
                records: vec![envelope.clone()],
                freshness: vec![envelope],
                crls: vec![],
            });
            assert_eq!(report.refused(), 2, "an envelope is of one kind: {report:?}");
            taken += usize::from(report.is_changed());
        }
        (state, taken)
    };

    // The roster of the vectors: serial 12, no members.
    let (state, taken) = offer(include_bytes!("../fuzz/corpus/state/roster"));
    assert_eq!((taken, state.serial()), (1, Some(Serial::from(12))));

    // Two rosters of a mesh whose hub has the vector key as its identity key, the hub's record, and its
    // statement about the second roster.
    let (state, taken) = offer(include_bytes!("../fuzz/corpus/state/mesh"));
    assert_eq!((taken, state.serial()), (4, Some(Serial::from(2))));
    assert_eq!((state.records().count(), state.statements().count()), (1, 1));
    assert_eq!(
        state.peer_standing(node(BOX), node(HUB), at(T0)),
        PeerStanding::Full
    );
}
