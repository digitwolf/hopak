//! Node record acceptance through the public interface (DESIGN.md section 3.2, "Node record rules"): the
//! signer, the sequence number, claims to WireGuard keys, `min_record_seq`, and what expiry does.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use common::{
    BOX, DAY, HUB, NAS, T0, TTL, VPS, anchored, at, authorities, authority, hash_of, identity, member, mesh,
    mesh_key, mesh_roster, node, own_record, record_message, signed_record, signed_roster, signed_statement,
    started, take,
};
use hopak_proto::{NodeRecord, RecordSeq, Roles, WgPublicKey, wire};
use hopak_trust::{
    Alarm, Applied, Batch, DroppedRecord, IdentitySecretKey, InviteSeed, KeyHolder, PeerDrop, PeerStanding,
    RecordChange, RecordDrop, RecordRejection, RosterStep, Signed, SignedError, TrustState,
};

/// The second at which the fixture records expire.
const EXPIRY: u64 = T0 + 90 * DAY;

/// A state at roster 1 of the fixture mesh.
fn mesh_state() -> TrustState {
    started(&mesh_roster(1))
}

/// Applies a record that the rules must take, and returns the change.
fn take_record(state: &mut TrustState, record: Signed<NodeRecord>) -> RecordChange {
    match state.apply_record(record) {
        Ok(Applied::Changed(change)) => change,
        other => panic!("the record was not taken: {other:?}"),
    }
}

/// Applies a record that the rules must refuse, checks that the state is as it was, and returns the reason.
fn refuse_record(state: &mut TrustState, record: Signed<NodeRecord>) -> RecordRejection {
    let before = state.clone();
    let outcome = state.apply_record(record);
    assert_eq!(*state, before, "a refused record changed the state");
    match outcome {
        Err(rejection) => rejection,
        Ok(applied) => panic!("the record was not refused: {applied:?}"),
    }
}

/// The fixture record of a node, changed by `change` and signed by the node's identity key.
fn record_with(id: u8, seq: u64, change: impl FnOnce(&mut wire::NodeRecord)) -> Signed<NodeRecord> {
    let mut message = record_message(id, seq);
    change(&mut message);
    signed_record(identity(id), &message)
}

/// The sequence number of the record held for a node.
fn held_seq(state: &TrustState, id: u8) -> Option<u64> {
    state.record(node(id)).map(|record| record.object().seq().get())
}

/// The fixture roster with this serial, changed by `change`.
fn roster(serial: u64, change: impl FnOnce(&mut wire::Roster)) -> wire::Roster {
    let mut message = mesh_roster(serial);
    change(&mut message);
    message
}

// The signer.

#[test]
fn a_record_signed_by_the_identity_key_of_its_member_is_taken() {
    let mut state = mesh_state();
    let change = take_record(&mut state, own_record(BOX, T0));
    assert_eq!(
        change,
        RecordChange {
            node: node(BOX),
            seq: RecordSeq::from(T0),
            replaced: None,
            in_force: true,
        }
    );
    let held = state.record(node(BOX)).expect("the record is held");
    assert_eq!(held.signer(), identity(BOX).public_key());
    assert_eq!(held.object().wg_key(), mesh_key(BOX).public_key());
    let nodes: Vec<u16> = state
        .records()
        .map(|record| record.object().node_id().get())
        .collect();
    assert_eq!(nodes, [2]);
}

#[test]
fn a_record_is_refused_while_no_roster_is_held() {
    let mut state = anchored();
    let rejection = refuse_record(&mut state, own_record(BOX, T0));
    assert!(matches!(rejection, RecordRejection::NoRoster), "{rejection:?}");
}

#[test]
fn a_record_signed_by_a_key_that_is_no_members_identity_key_is_refused() {
    let mut state = mesh_state();
    // An authority key signs rosters, not records, and its type cannot sign one: the same private bytes
    // as an identity key stand for an authority that tries. And a key nobody knows.
    let as_identity = IdentitySecretKey::from_bytes(authority(0).expose_bytes());
    for key in [&as_identity, &common::identity_key(0xEE)] {
        let named = key.public_key().key_id();
        let rejection = refuse_record(&mut state, signed_record(key, &record_message(BOX, T0)));
        assert!(
            matches!(rejection, RecordRejection::UnknownSigner { key_id } if key_id == named),
            "{rejection:?}"
        );
    }
}

#[test]
fn a_record_about_one_node_signed_by_the_identity_key_of_another_is_refused() {
    let mut state = mesh_state();
    let rejection = refuse_record(&mut state, signed_record(identity(HUB), &record_message(BOX, T0)));
    assert!(
        matches!(
            rejection,
            RecordRejection::WrongSigner { node: about, signer } if (about, signer) == (node(BOX), node(HUB))
        ),
        "{rejection:?}"
    );
    assert_eq!(
        rejection.to_string(),
        "a record of node 2 is signed by the identity key of node 1"
    );
    assert_eq!(rejection.alarm(), None);
}

#[test]
fn a_record_whose_signature_does_not_hold_is_refused() {
    let mut state = mesh_state();
    let mut envelope = own_record(BOX, T0).into_wire();
    envelope.payload[36] ^= 0x01;
    let rejection = refuse_record(&mut state, Signed::from_wire(envelope).expect("an envelope"));
    let RecordRejection::NotVerified { source } = rejection else {
        panic!("{rejection:?}")
    };
    assert!(matches!(source, SignedError::Signature { .. }), "{source:?}");
}

#[test]
fn a_record_of_an_invited_node_is_refused_until_a_roster_lists_the_node_as_a_member() {
    // Confirmation is the gate (DESIGN.md section 3.4): the newcomer's own key signs its first record, and
    // that key means nothing to a node until the owner has signed it into the roster.
    let seed = InviteSeed::from_bytes(&[0x79; 32]);
    let invited = roster(1, |message| {
        message.invites = vec![wire::Invite {
            node_id: 9,
            name: "newbox".into(),
            cred_pub: seed
                .credential_key(mesh(), node(9))
                .expect("32 bytes")
                .public_key()
                .to_wire(),
            invite_wg_pub: seed
                .wg_key(mesh(), node(9))
                .expect("32 bytes")
                .public_key()
                .into(),
            not_after: T0 + 900,
            ..Default::default()
        }];
    });
    let mut state = started(&invited);
    let rejection = refuse_record(&mut state, own_record(9, T0));
    assert!(
        matches!(rejection, RecordRejection::UnknownSigner { .. }),
        "{rejection:?}"
    );
    // Not even the invite's credential key makes a record.
    // Its type cannot sign one, so the same private bytes as an identity key stand for it.
    let credential = seed.credential_key(mesh(), node(9)).expect("32 bytes");
    let credential = IdentitySecretKey::from_bytes(credential.expose_bytes());
    let rejection = refuse_record(&mut state, signed_record(&credential, &record_message(9, T0)));
    assert!(
        matches!(rejection, RecordRejection::UnknownSigner { .. }),
        "{rejection:?}"
    );

    let confirmed = roster(2, |message| {
        message.members.push(member(9, "newbox", Roles::NONE));
    });
    take(&mut state, authority(0), &confirmed);
    take_record(&mut state, own_record(9, T0));
}

// The sequence number.

#[test]
fn a_higher_sequence_number_replaces_the_record() {
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 10));
    let change = take_record(&mut state, own_record(BOX, 11));
    assert_eq!(change.replaced, Some(RecordSeq::from(10)));
    assert_eq!(held_seq(&state, BOX), Some(11));
}

#[test]
fn a_lower_sequence_number_is_refused() {
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 10));
    let rejection = refuse_record(&mut state, own_record(BOX, 9));
    assert!(
        matches!(
            rejection,
            RecordRejection::LowerSeq { held, got, .. } if (held.get(), got.get()) == (10, 9)
        ),
        "{rejection:?}"
    );
    assert_eq!(rejection.alarm(), None);
    assert_eq!(held_seq(&state, BOX), Some(10));
}

#[test]
fn the_same_record_twice_changes_nothing() {
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 10));
    let before = state.clone();
    let again = state.apply_record(own_record(BOX, 10));
    assert!(matches!(again, Ok(Applied::Unchanged)), "{again:?}");
    assert_eq!(state, before);
}

#[test]
fn an_equal_sequence_number_with_other_content_keeps_the_record_and_raises_an_alarm() {
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 10));
    let other = record_with(BOX, 10, |message| message.wg_port = 51_999);
    let rejection = refuse_record(&mut state, other);
    assert!(
        matches!(
            rejection,
            RecordRejection::SeqConflict { node: about, seq } if about == node(BOX) && seq.get() == 10
        ),
        "{rejection:?}"
    );
    let alarm = Alarm::RecordConflict {
        node: node(BOX),
        seq: RecordSeq::from(10),
    };
    assert_eq!(rejection.alarm(), Some(alarm));
    assert_eq!(
        alarm.to_string(),
        "node 2 signed two different records with sequence number 10"
    );
    assert_eq!(state.record(node(BOX)).expect("held").object().wg_port(), 51_821);
}

// Claims to WireGuard keys.

/// The public key that no fixture node has.
fn spare_key() -> WgPublicKey {
    common::wg_key(0x6F).public_key()
}

#[test]
fn a_second_record_claiming_a_wireguard_key_already_held_is_refused_with_an_alarm() {
    let box_key = mesh_key(BOX).public_key();
    // The hub claims the box's mesh key as its own mesh key, as its gateway key, and as its next key.
    let claims: [fn(&mut wire::NodeRecord, Vec<u8>); 3] = [
        |message, key| message.wg_pub = key,
        |message, key| (message.gw_pub, message.gw_port) = (key, 51_820),
        |message, key| message.next_wg_pub = key,
    ];
    for claim in claims {
        let mut state = mesh_state();
        take_record(&mut state, own_record(BOX, 10));
        let rejection = refuse_record(&mut state, record_with(HUB, 10, |m| claim(m, box_key.into())));
        let holder = KeyHolder::Record(node(BOX));
        assert!(
            matches!(
                rejection,
                RecordRejection::KeyHeld { node: claimant, key, holder: held_by }
                    if (claimant, key, held_by) == (node(HUB), box_key, holder)
            ),
            "{rejection:?}"
        );
        let alarm = Alarm::KeyClaim {
            key: box_key,
            holder,
            claimant: node(HUB),
        };
        assert_eq!(rejection.alarm(), Some(alarm));
        assert_eq!(
            alarm.to_string(),
            format!("a record of node 1 claims WireGuard key {box_key}, which the record of node 2 holds")
        );
        assert_eq!(held_seq(&state, HUB), None);
        assert_eq!(held_seq(&state, BOX), Some(10), "the node keeps what it has");
    }
}

#[test]
fn the_gateway_key_and_the_announced_key_of_a_record_are_held_too() {
    let mut state = mesh_state();
    let gateway_key = common::wg_key(0x61).public_key();
    let hub = record_with(HUB, 10, |message| {
        (message.gw_pub, message.gw_port) = (gateway_key.into(), 51_820);
        message.next_wg_pub = spare_key().into();
    });
    take_record(&mut state, hub);
    for held in [gateway_key, spare_key()] {
        let rejection = refuse_record(&mut state, record_with(BOX, 10, |m| m.wg_pub = held.into()));
        assert!(
            matches!(rejection, RecordRejection::KeyHeld { key, .. } if key == held),
            "{rejection:?}"
        );
    }
}

#[test]
fn a_node_moves_to_the_key_it_announced_and_keeps_its_gateway_key() {
    // DESIGN.md section 3.6: announce, then commit. A node's earlier record does not hold keys against
    // its own next one.
    let mut state = mesh_state();
    let gateway = |message: &mut wire::NodeRecord| {
        (message.gw_pub, message.gw_port) = (common::wg_key(0x61).public_key().into(), 51_820);
    };
    take_record(&mut state, record_with(HUB, 10, gateway));
    let announce = record_with(HUB, 11, |message| {
        gateway(message);
        message.next_wg_pub = spare_key().into();
    });
    take_record(&mut state, announce);
    let commit = record_with(HUB, 12, |message| {
        gateway(message);
        message.wg_pub = spare_key().into();
    });
    take_record(&mut state, commit);
    assert_eq!(
        state.record(node(HUB)).expect("held").object().wg_key(),
        spare_key()
    );
}

#[test]
fn a_record_claiming_the_key_of_a_spoke_or_of_an_invite_is_refused_with_an_alarm() {
    let seed = InviteSeed::from_bytes(&[0x79; 32]);
    let invite_key = seed.wg_key(mesh(), node(9)).expect("32 bytes").public_key();
    let with_entries = roster(1, |message| {
        message.spokes = vec![wire::Spoke {
            node_id: 20,
            name: "phone-stock".into(),
            wg_pub: spare_key().into(),
            gateway: u32::from(HUB),
            psk_commit: vec![0x33; 32],
            ..Default::default()
        }];
        message.invites = vec![wire::Invite {
            node_id: 9,
            name: "newbox".into(),
            cred_pub: seed
                .credential_key(mesh(), node(9))
                .expect("32 bytes")
                .public_key()
                .to_wire(),
            invite_wg_pub: invite_key.into(),
            not_after: T0 + 900,
            ..Default::default()
        }];
    });
    let mut state = started(&with_entries);
    for (key, holder) in [
        (spare_key(), KeyHolder::Spoke(node(20))),
        (invite_key, KeyHolder::Invite(node(9))),
    ] {
        let rejection = refuse_record(&mut state, record_with(BOX, 10, |m| m.wg_pub = key.into()));
        assert!(
            matches!(rejection, RecordRejection::KeyHeld { holder: held_by, .. } if held_by == holder),
            "{rejection:?}"
        );
        assert!(
            matches!(rejection.alarm(), Some(Alarm::KeyClaim { .. })),
            "{rejection:?}"
        );
    }
}

// The minimum sequence number, and what a new roster does to the records held.

/// The fixture roster with this serial in which the box's `min_record_seq` is `min`.
fn with_min_seq(serial: u64, min: u64) -> wire::Roster {
    roster(serial, |message| message.members[1].min_record_seq = min)
}

#[test]
fn a_record_below_the_min_record_seq_of_its_member_is_refused() {
    let mut state = started(&with_min_seq(1, 100));
    let rejection = refuse_record(&mut state, own_record(BOX, 99));
    assert!(
        matches!(
            rejection,
            RecordRejection::BelowMinSeq { seq, min, .. } if (seq.get(), min.get()) == (99, 100)
        ),
        "{rejection:?}"
    );
    assert_eq!(
        rejection.to_string(),
        "record 99 of node 2 is below the minimum 100 that the roster sets"
    );
    take_record(&mut state, own_record(BOX, 100));
    // The minimum is the box's alone.
    take_record(&mut state, own_record(NAS, 1));
}

#[test]
fn a_roster_that_raises_min_record_seq_kills_the_record_held_at_once() {
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 50));
    take_record(&mut state, own_record(NAS, 50));

    // A minimum equal to the record's sequence number leaves the record alone.
    let change = take(&mut state, authority(0), &with_min_seq(2, 50));
    assert_eq!(change.dropped_records, []);
    let change = take(&mut state, authority(0), &with_min_seq(3, 51));
    assert_eq!(
        change.dropped_records,
        [DroppedRecord {
            node: node(BOX),
            reason: RecordDrop::BelowMinSeq {
                min: RecordSeq::from(51)
            },
            // The roster is the floor now: nothing below 51 is taken.
            held: false,
        }]
    );
    assert_eq!(held_seq(&state, BOX), None);
    assert_eq!(held_seq(&state, NAS), Some(50));
    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(T0)),
        PeerStanding::Dropped(PeerDrop::NoRecord)
    );
    // The copied key cannot come back with the old record.
    let rejection = refuse_record(&mut state, own_record(BOX, 50));
    assert!(
        matches!(rejection, RecordRejection::BelowMinSeq { .. }),
        "{rejection:?}"
    );
}

#[test]
fn a_roster_that_raises_min_record_seq_is_applied_together_with_the_new_record() {
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 50));

    // Both arrive in one `Update`. After the batch the node holds the new record: it was never seen
    // without one.
    let batch = Batch {
        rosters: vec![signed_roster(authority(0), &with_min_seq(2, 60)).into_wire()],
        records: vec![own_record(BOX, 60).into_wire()],
        freshness: vec![],
        crls: vec![],
    };
    let report = state.apply_batch(batch);
    assert!(report.is_changed());
    assert_eq!(report.refused(), 0, "{report:?}");
    assert_eq!(report.alarms().count(), 0);
    let Some(Ok(Applied::Changed(roster_change))) = report.rosters.first() else {
        panic!("{report:?}")
    };
    assert_eq!(roster_change.step, RosterStep::Successor { from: 1.into() });
    assert_eq!(roster_change.dropped_records.len(), 1);
    assert_eq!(held_seq(&state, BOX), Some(60));
    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(T0)),
        PeerStanding::Full
    );
}

#[test]
fn a_record_is_dropped_when_its_node_is_no_longer_a_member() {
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 50));
    take_record(&mut state, own_record(NAS, 50));
    let revoked = roster(2, |message| {
        message.members.retain(|member| member.name != "box");
        message.tombstones = vec![u32::from(BOX)];
    });
    let change = take(&mut state, authority(0), &revoked);
    assert_eq!(
        change.dropped_records,
        [DroppedRecord {
            node: node(BOX),
            reason: RecordDrop::NotAMember,
            // No roster the state holds lists the box any more, so nothing could verify its record.
            held: false,
        }]
    );
    assert_eq!(RecordDrop::NotAMember.to_string(), "its node is no member");
    assert_eq!(held_seq(&state, BOX), None);
    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(T0)),
        PeerStanding::Dropped(PeerDrop::NotAMember)
    );
    // The revoked node's key signs nothing any more.
    let rejection = refuse_record(&mut state, own_record(BOX, 51));
    assert!(
        matches!(rejection, RecordRejection::UnknownSigner { .. }),
        "{rejection:?}"
    );
}

#[test]
fn a_record_is_dropped_when_its_member_has_another_identity_key() {
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 50));
    let rekeyed = roster(2, |message| {
        message.members[1].identity_pub = identity(9).public_key().to_wire();
    });
    let change = take(&mut state, authority(0), &rekeyed);
    assert_eq!(
        change.dropped_records,
        [DroppedRecord {
            node: node(BOX),
            reason: RecordDrop::IdentityKey,
            held: false,
        }]
    );
    // The signer is the identity key of the roster member with that node id, no other.
    let rejection = refuse_record(&mut state, own_record(BOX, 51));
    assert!(
        matches!(rejection, RecordRejection::UnknownSigner { .. }),
        "{rejection:?}"
    );
    take_record(&mut state, signed_record(identity(9), &record_message(BOX, 51)));
}

#[test]
fn a_record_is_dropped_when_the_roster_gives_its_key_to_a_spoke() {
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 50));
    let box_key = mesh_key(BOX).public_key();
    let taken = roster(2, |message| {
        message.spokes = vec![wire::Spoke {
            node_id: 20,
            name: "phone-stock".into(),
            wg_pub: box_key.into(),
            gateway: u32::from(HUB),
            psk_commit: vec![0x33; 32],
            ..Default::default()
        }];
    });
    let change = take(&mut state, authority(0), &taken);
    let reason = RecordDrop::KeyHeld {
        key: box_key,
        holder: KeyHolder::Spoke(node(20)),
    };
    assert_eq!(
        change.dropped_records,
        [DroppedRecord {
            node: node(BOX),
            reason,
            held: true,
        }]
    );
    assert_eq!(
        reason.to_string(),
        format!("its WireGuard key {box_key} is held by spoke 20")
    );
}

#[test]
fn a_roster_that_outranks_the_one_held_takes_records_and_statements_with_it() {
    // Authority 1 signed a roster 2 with the box and authority 0 one without it. The second replaces the
    // first at the same serial, and what the first admitted goes with it at once, as for a successor.
    let both = |message: &mut wire::Roster| message.authorities = authorities(&[0, 1]);
    let with = roster(2, both);
    let without = roster(2, |message| {
        both(message);
        message.members.retain(|member| member.name != "box");
    });
    let mut state = started(&roster(1, both));
    take(&mut state, authority(1), &with);
    take_record(&mut state, own_record(BOX, 50));
    take_record(&mut state, own_record(NAS, 50));
    let vouched = signed_statement(identity(NAS), 2, hash_of(&with), T0 + 60);
    let applied = state.apply_freshness(vouched);
    assert!(matches!(applied, Ok(Applied::Changed(_))), "{applied:?}");

    let change = take(&mut state, authority(0), &without);
    let outranked = RosterStep::Outranked {
        rank: 0,
        held_rank: 1,
    };
    assert_eq!(change.step, outranked);
    assert_eq!(
        change.dropped_records,
        [DroppedRecord {
            node: node(BOX),
            reason: RecordDrop::NotAMember,
            // The one roster of serial 2 lacks the box, so nothing could verify its record on a rebuild.
            held: false,
        }]
    );
    assert_eq!(change.dropped_statements, [node(NAS)]);
    assert_eq!((held_seq(&state, BOX), held_seq(&state, NAS)), (None, Some(50)));
    assert_eq!(state.statements().count(), 0);
}

#[test]
fn a_record_of_a_member_that_two_rosters_of_one_serial_disagree_about_is_not_held() {
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 50));
    take_record(&mut state, own_record(NAS, 50));
    take(&mut state, authority(0), &mesh_roster(2));
    let change = take(
        &mut state,
        authority(0),
        &roster(2, |m| m.members[1].tags = vec!["lab".into()]),
    );
    assert_eq!(change.step, RosterStep::Contested { rosters: 2 });
    assert_eq!(
        change.dropped_records,
        [DroppedRecord {
            node: node(BOX),
            reason: RecordDrop::NotAMember,
            held: true,
        }]
    );
    let rejection = refuse_record(&mut state, own_record(BOX, 51));
    assert!(
        matches!(rejection, RecordRejection::UnknownSigner { .. }),
        "{rejection:?}"
    );
    assert_eq!(held_seq(&state, NAS), Some(50));
}

#[test]
fn a_record_dropped_with_a_contested_serial_stays_the_floor_for_its_sequence_number() {
    // ISSUES #17. The record a roster change takes out of force is held, hidden, and its sequence number
    // stays the floor: once the next serial brings the member back, the record is in force again, and an
    // older record of the node is refused as a replay.
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 50));
    take_record(&mut state, own_record(BOX, 90));
    take(&mut state, authority(0), &mesh_roster(2));
    take(
        &mut state,
        authority(0),
        &roster(2, |m| m.members[1].tags = vec!["lab".into()]),
    );
    assert_eq!(held_seq(&state, BOX), None);
    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(T0)),
        PeerStanding::Dropped(PeerDrop::Contested)
    );
    // While the record is held, an older one is refused against it.
    let rejection = refuse_record(&mut state, own_record(BOX, 50));
    assert!(
        matches!(rejection, RecordRejection::UnknownSigner { .. }),
        "{rejection:?}"
    );
    // It is saved with the rest, and a rebuilt state holds it too.
    let (rebuilt, report) = TrustState::restore(mesh(), state.anchor(), state.save());
    assert_eq!(report.refused(), 0, "{report:?}");
    assert_eq!(rebuilt, state);

    let change = take(&mut state, authority(0), &mesh_roster(3));
    assert_eq!(change.reinstated_records, [node(BOX)]);
    assert_eq!(held_seq(&state, BOX), Some(90));
    let rejection = refuse_record(&mut state, own_record(BOX, 50));
    assert!(
        matches!(
            rejection,
            RecordRejection::LowerSeq { held, got, .. } if (held.get(), got.get()) == (90, 50)
        ),
        "{rejection:?}"
    );
}

#[test]
fn a_record_held_out_of_force_is_the_floor_when_its_member_returns_by_a_successor() {
    // Without a roster that reinstates it: a record held while the box was contested, and a successor
    // that changes the box's entry once more. The box is in force, the record is admitted, and is back.
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 90));
    take(&mut state, authority(0), &mesh_roster(2));
    take(
        &mut state,
        authority(0),
        &roster(2, |m| m.members[1].tags = vec!["lab".into()]),
    );
    // A roster that gives the box's key to a spoke keeps it out of force, held, at the next serial.
    let box_key = mesh_key(BOX).public_key();
    let spoke = |message: &mut wire::Roster| {
        message.spokes = vec![wire::Spoke {
            node_id: 20,
            name: "phone-stock".into(),
            wg_pub: box_key.into(),
            gateway: u32::from(HUB),
            psk_commit: vec![0x33; 32],
            ..Default::default()
        }];
    };
    let change = take(&mut state, authority(0), &roster(3, spoke));
    assert_eq!(change.reinstated_records, []);
    assert_eq!(held_seq(&state, BOX), None);
    let rejection = refuse_record(&mut state, own_record(BOX, 60));
    assert!(
        matches!(rejection, RecordRejection::LowerSeq { held, .. } if held.get() == 90),
        "{rejection:?}"
    );
    // The same record again is the one held: nothing changes.
    assert_eq!(
        state.apply_record(own_record(BOX, 90)).ok(),
        Some(Applied::Unchanged)
    );
    let change = take(&mut state, authority(0), &mesh_roster(4));
    assert_eq!(change.reinstated_records, [node(BOX)]);
    assert_eq!(held_seq(&state, BOX), Some(90));
}

#[test]
fn a_record_held_out_of_force_keeps_its_keys_from_other_nodes() {
    // While the box is contested its record is held, and its mesh key is not free: a record of the nas
    // that announces it as its next key is refused, so the box's record can return to force alone.
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 50));
    take(&mut state, authority(0), &mesh_roster(2));
    take(
        &mut state,
        authority(0),
        &roster(2, |m| m.members[1].tags = vec!["lab".into()]),
    );
    let box_key = mesh_key(BOX).public_key();
    let rejection = refuse_record(
        &mut state,
        record_with(NAS, 10, |m| m.next_wg_pub = box_key.into()),
    );
    assert!(
        matches!(
            rejection,
            RecordRejection::KeyHeld { key, holder: KeyHolder::Record(of), .. }
                if (key, of) == (box_key, node(BOX))
        ),
        "{rejection:?}"
    );
}

#[test]
fn a_key_that_any_roster_of_a_contested_serial_gives_to_a_spoke_is_held() {
    // Two rosters with serial 2. The one with the higher hash has a spoke with the spare key, so the node
    // acts on the other one, in which nobody has that key. The key is not free for that: one of the two
    // rosters is the owner's, and it gave the key away.
    let plain = mesh_roster(2);
    let with_spoke = (0..64)
        .map(|n| {
            roster(2, |message| {
                message.writer = format!("hopak 0.2.{n}");
                message.spokes = vec![wire::Spoke {
                    node_id: 20,
                    name: "phone-stock".into(),
                    wg_pub: spare_key().into(),
                    gateway: u32::from(HUB),
                    psk_commit: vec![0x33; 32],
                    ..Default::default()
                }];
            })
        })
        .find(|message| common::hash_of(message) > common::hash_of(&plain))
        .expect("one of 64 hashes is above a given one");

    let mut state = mesh_state();
    take(&mut state, authority(0), &plain);
    take_record(
        &mut state,
        record_with(NAS, 10, |m| m.next_wg_pub = spare_key().into()),
    );
    let change = take(&mut state, authority(0), &with_spoke);
    assert_eq!(change.step, RosterStep::Contested { rosters: 2 });
    assert_eq!(state.hash(), Some(common::hash_of(&plain)));
    assert!(
        state.spoke(node(20)).is_none(),
        "the spoke itself is not in force"
    );
    let reason = RecordDrop::KeyHeld {
        key: spare_key(),
        holder: KeyHolder::Spoke(node(20)),
    };
    assert_eq!(
        change.dropped_records,
        [DroppedRecord {
            node: node(NAS),
            reason,
            held: true,
        }]
    );
    let rejection = refuse_record(
        &mut state,
        record_with(BOX, 10, |m| m.wg_pub = spare_key().into()),
    );
    assert!(
        matches!(
            rejection,
            RecordRejection::KeyHeld {
                holder: KeyHolder::Spoke(_),
                ..
            }
        ),
        "{rejection:?}"
    );
}

// Expiry.

/// A state in which every member has its fixture record, which expires at [`EXPIRY`].
fn with_records() -> TrustState {
    let mut state = mesh_state();
    for id in [HUB, BOX, VPS, NAS] {
        take_record(&mut state, own_record(id, T0));
    }
    state
}

#[test]
fn a_peer_is_dropped_at_the_not_after_of_its_record() {
    let state = with_records();
    let standing = |now| state.peer_standing(node(NAS), node(BOX), at(now));
    assert_eq!(standing(T0), PeerStanding::Full);
    assert_eq!(standing(EXPIRY - 1), PeerStanding::Full);
    assert_eq!(standing(EXPIRY), PeerStanding::Dropped(PeerDrop::RecordExpired));
    assert_eq!(
        standing(EXPIRY + 1),
        PeerStanding::Dropped(PeerDrop::RecordExpired)
    );
    // The witness role and the gateway role are no exception.
    assert_eq!(
        state.peer_standing(node(BOX), node(NAS), at(EXPIRY)),
        PeerStanding::Dropped(PeerDrop::RecordExpired)
    );
    // What lapses next: first the freshness of the roster, one second past its limit, then the 90-day
    // records, then the 360-day mandatory key lifetime.
    let key_expiry = T0 + hopak_proto::KEY_MAX_LIFETIME_SECS;
    assert_eq!(state.next_expiry(at(T0)), Some(at(T0 + TTL + 1)));
    assert_eq!(state.next_expiry(at(T0 + TTL + 1)), Some(at(EXPIRY)));
    assert_eq!(state.next_expiry(at(EXPIRY)), Some(at(key_expiry)));
    assert_eq!(state.next_expiry(at(key_expiry)), None);
}

#[test]
fn an_expired_record_leaves_relays_and_the_coordinator_host_on_the_control_and_sync_ports() {
    let state = with_records();
    for static_host in [VPS, HUB] {
        for me in [BOX, NAS] {
            let standing = |now| state.peer_standing(node(me), node(static_host), at(now));
            assert_eq!(standing(EXPIRY - 1), PeerStanding::Full);
            assert_eq!(standing(EXPIRY), PeerStanding::ControlOnly);
            assert_eq!(standing(EXPIRY + 365 * DAY), PeerStanding::ControlOnly);
        }
    }
}

#[test]
fn the_exception_for_relays_and_the_coordinator_host_holds_in_both_directions() {
    // A node that returns after months must still be let in by its relay and by the coordinator host.
    let state = with_records();
    for static_host in [VPS, HUB] {
        for returning in [BOX, NAS] {
            let standing = |now| state.peer_standing(node(static_host), node(returning), at(now));
            assert_eq!(standing(EXPIRY - 1), PeerStanding::Full);
            assert_eq!(standing(EXPIRY), PeerStanding::ControlOnly);
        }
    }
    // Relay and coordinator host keep each other the same way.
    assert_eq!(
        state.peer_standing(node(VPS), node(HUB), at(EXPIRY)),
        PeerStanding::ControlOnly
    );
}

#[test]
fn each_of_the_relay_role_and_the_coordinator_role_alone_gives_the_exception() {
    // In the fixture the hub has every role, so the two roles are told apart here: each alone is enough,
    // and the witness and the gateway role are not.
    let mut state = started(&roster(1, |message| {
        message.members = vec![
            member(HUB, "hub", Roles::COORDINATOR),
            member(BOX, "box", Roles::NONE),
            member(VPS, "vps", Roles::RELAY),
            member(NAS, "nas", Roles::WITNESS | Roles::GATEWAY),
        ];
    }));
    for id in [HUB, BOX, VPS, NAS] {
        take_record(&mut state, own_record(id, T0));
    }
    let standing = |me, peer| state.peer_standing(node(me), node(peer), at(EXPIRY));
    for static_host in [HUB, VPS] {
        assert_eq!(standing(BOX, static_host), PeerStanding::ControlOnly);
        assert_eq!(standing(static_host, BOX), PeerStanding::ControlOnly);
    }
    assert_eq!(standing(BOX, NAS), PeerStanding::Dropped(PeerDrop::RecordExpired));
    assert_eq!(standing(NAS, BOX), PeerStanding::Dropped(PeerDrop::RecordExpired));
}

#[test]
fn an_expired_record_is_taken_as_the_last_known_key_and_replaced_by_a_newer_one() {
    // Nothing about taking a record depends on the clock: a cache read after months holds such records.
    let mut state = mesh_state();
    let old = record_with(VPS, 5, |message| {
        (message.issued_at, message.not_after) = (1_000, 2_000);
    });
    take_record(&mut state, old);
    assert_eq!(
        state.peer_standing(node(BOX), node(VPS), at(T0)),
        PeerStanding::ControlOnly
    );
    assert_eq!(
        state.record(node(VPS)).expect("held").object().wg_key(),
        mesh_key(VPS).public_key()
    );
    let fresh = record_with(VPS, T0, |message| {
        message.wg_pub = spare_key().into();
    });
    take_record(&mut state, fresh);
    assert_eq!(
        state.peer_standing(node(BOX), node(VPS), at(T0)),
        PeerStanding::Full
    );
}

#[test]
fn a_member_without_a_record_and_a_node_that_is_no_member_have_no_peer_entry() {
    let state = started(&roster(1, |message| {
        message.spokes = vec![wire::Spoke {
            node_id: 20,
            name: "phone-stock".into(),
            wg_pub: spare_key().into(),
            gateway: u32::from(HUB),
            psk_commit: vec![0x33; 32],
            ..Default::default()
        }];
    }));
    assert_eq!(
        state.peer_standing(node(BOX), node(HUB), at(T0)),
        PeerStanding::Dropped(PeerDrop::NoRecord)
    );
    // A spoke is no peer of the mesh interface, and node 77 is nothing at all.
    for stranger in [20, 77] {
        assert_eq!(
            state.peer_standing(node(BOX), node(stranger), at(T0)),
            PeerStanding::Dropped(PeerDrop::NotAMember)
        );
    }
    assert_eq!(
        anchored().peer_standing(node(BOX), node(HUB), at(T0)),
        PeerStanding::Dropped(PeerDrop::NotAMember)
    );
}

// How long a record may be valid.

#[test]
fn a_record_valid_for_longer_than_ninety_days_is_refused() {
    // ISSUES #10. Two fields of the record decide it, and no clock: 90 days from `issued_at` is taken,
    // one second more is not. The rule is structural (DESIGN.md section 13.2), so the payload fails
    // validation once its signature holds, and the state is as it was.
    let mut state = mesh_state();
    take_record(
        &mut state,
        record_with(BOX, 10, |m| m.not_after = m.issued_at + 90 * DAY),
    );
    let mut message = record_message(BOX, 11);
    message.not_after = message.issued_at + 90 * DAY + 1;
    // Signed without the validated model, which refuses to build such a record.
    let payload = hopak_proto::signed::encode_payload(&message).expect("a record is short");
    let seed = identity(BOX).expose_bytes();
    let envelope = common::raw_signed(seed, hopak_proto::SignedKind::NodeRecord, mesh(), &payload);
    let record = Signed::<NodeRecord>::from_wire(envelope).expect("a well-formed envelope");
    let rejection = refuse_record(&mut state, record);
    let RecordRejection::NotVerified {
        source: SignedError::Invalid { source, .. },
    } = &rejection
    else {
        panic!("{rejection:?}")
    };
    assert!(source.to_string().contains("not_after"), "{source}");
    assert_eq!(held_seq(&state, BOX), Some(10));
}

// A record below the capability the roster asks for.

#[test]
fn a_record_below_the_min_cap_of_the_roster_is_taken_and_reported_as_upgrade_required() {
    // ISSUES #16. The peer is kept, and the state says which members need an upgrade.
    let mut state = mesh_state();
    take_record(&mut state, own_record(BOX, 10));
    take_record(&mut state, record_with(NAS, 10, |m| m.cap = 2));
    assert_eq!(state.upgrade_required().count(), 0);

    let change = take(
        &mut state,
        authority(0),
        &roster(2, |m| m.params.as_mut().expect("params").min_cap = 2),
    );
    assert_eq!(change.dropped_records, []);
    let alarms: Vec<Alarm> = state.upgrade_required().collect();
    assert_eq!(
        alarms,
        [Alarm::UpgradeRequired {
            node: node(BOX),
            cap: 1,
            min_cap: 2
        }]
    );
    assert_eq!(
        alarms[0].to_string(),
        "upgrade required: node 2 states capability 1 and the roster asks for 2"
    );
    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(T0)),
        PeerStanding::Full
    );
    // A record that arrives below the minimum is taken too, and the upgrade clears the alarm.
    take_record(&mut state, own_record(VPS, 10));
    assert_eq!(state.upgrade_required().count(), 2);
    take_record(&mut state, record_with(BOX, 11, |m| m.cap = 2));
    let nodes: Vec<Alarm> = state.upgrade_required().collect();
    assert_eq!(
        nodes,
        [Alarm::UpgradeRequired {
            node: node(VPS),
            cap: 1,
            min_cap: 2
        }]
    );
}

// A host that two rosters of one serial disagree about.

/// A state at serial 2 whose two rosters differ in the static endpoint of the hub and in the tags of the
/// box, after every member's record arrived at serial 1.
fn contested_hub() -> TrustState {
    let mut state = mesh_state();
    for id in [HUB, BOX, VPS, NAS] {
        take_record(&mut state, own_record(id, T0));
    }
    take(&mut state, authority(0), &mesh_roster(2));
    take(
        &mut state,
        authority(0),
        &roster(2, |m| {
            m.members[0].static_endpoints = vec!["home.example.net:51999".into()];
            m.members[1].tags = vec!["lab".into()];
        }),
    );
    state
}

#[test]
fn a_hub_whose_entry_is_contested_stays_a_restricted_peer_in_both_directions() {
    // ISSUES #22. Both rosters list the hub with the coordinator and relay roles and one identity key, so
    // it stays a peer on the control and sync ports, on its last known key, as for an expired record.
    let state = contested_hub();
    assert!(state.member(node(HUB)).is_none(), "the hub is not in force");
    let entry = state
        .contested_host(node(HUB))
        .expect("the hub is a contested host");
    assert_eq!(entry.identity_key(), identity(HUB).public_key());
    assert_eq!(held_seq(&state, HUB), Some(T0));
    for other in [BOX, VPS, NAS] {
        assert_eq!(
            state.peer_standing(node(other), node(HUB), at(T0)),
            PeerStanding::ControlOnly,
            "{other}"
        );
    }
    // From the hub's side too, and whether or not the other record has expired.
    for at_time in [at(T0), at(T0 + 100 * DAY)] {
        assert_eq!(
            state.peer_standing(node(HUB), node(NAS), at_time),
            PeerStanding::ControlOnly
        );
    }
    // A member whose entry is contested and that is no such host is no peer, and says why.
    assert!(state.contested_host(node(BOX)).is_none());
    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(T0)),
        PeerStanding::Dropped(PeerDrop::Contested)
    );
    assert_eq!(
        state.peer_standing(node(NAS), node(9), at(T0)),
        PeerStanding::Dropped(PeerDrop::NotAMember)
    );
    // Members in force are unaffected among themselves.
    assert_eq!(
        state.peer_standing(node(NAS), node(VPS), at(T0)),
        PeerStanding::Full
    );
}

#[test]
fn a_contested_host_publishes_records_while_the_serial_is_contested() {
    // Its record is in force under the key every roster gives it, so a new one is taken; one that is
    // older is not.
    let mut state = contested_hub();
    let change = take_record(&mut state, own_record(HUB, T0 + 1));
    assert!(change.in_force, "{change:?}");
    assert_eq!(held_seq(&state, HUB), Some(T0 + 1));
    let rejection = refuse_record(&mut state, own_record(HUB, T0));
    assert!(
        matches!(rejection, RecordRejection::LowerSeq { .. }),
        "{rejection:?}"
    );
    // The box, contested and no host, is held out of force and signs nothing meanwhile.
    let rejection = refuse_record(&mut state, own_record(BOX, T0 + 1));
    assert!(
        matches!(rejection, RecordRejection::UnknownSigner { .. }),
        "{rejection:?}"
    );
}

#[test]
fn a_host_that_the_rosters_give_two_identity_keys_is_no_peer() {
    // The exception needs one identity key: with two, nobody knows which key speaks for the hub.
    let mut state = mesh_state();
    take_record(&mut state, own_record(HUB, T0));
    take(&mut state, authority(0), &mesh_roster(2));
    take(
        &mut state,
        authority(0),
        &roster(2, |m| {
            m.members[0].identity_pub = identity(9).public_key().to_wire();
        }),
    );
    assert!(state.contested_host(node(HUB)).is_none());
    assert_eq!(
        state.peer_standing(node(BOX), node(HUB), at(T0)),
        PeerStanding::Dropped(PeerDrop::Contested)
    );
    assert_eq!(held_seq(&state, HUB), None);
}

#[test]
fn a_host_that_one_roster_of_the_serial_lists_without_its_role_is_no_peer() {
    // The relay keeps its role in one roster only: it is contested like any other member.
    let mut state = mesh_state();
    take_record(&mut state, own_record(VPS, T0));
    take(&mut state, authority(0), &mesh_roster(2));
    take(
        &mut state,
        authority(0),
        &roster(2, |m| m.members[2].roles = Roles::NONE.bits()),
    );
    assert!(state.contested_host(node(VPS)).is_none());
    assert_eq!(
        state.peer_standing(node(BOX), node(VPS), at(T0)),
        PeerStanding::Dropped(PeerDrop::Contested)
    );
}
