//! Freshness through the public interface (DESIGN.md section 10.3): which statements count, the age rule,
//! the quorum, and the verdict in each mode.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use common::{
    BOX, DAY, HUB, NAS, T0, TTL, VPS, anchored, at, authority, hash_of, identity, member, mesh, mesh_key,
    mesh_roster, node, own_record, signed_statement, started, take,
};
use hopak_proto::{FreshnessMode, FreshnessStmt, Roles, RosterHash, Serial, wire};
use hopak_trust::{
    Applied, Freshness, FreshnessChange, FreshnessRejection, FreshnessVerdict, IdentitySecretKey, PeerDrop,
    PeerStanding, Psk, RosterStep, Signed, SignedError, TrustState, Verified,
};

/// The fixture roster with this serial, freshness mode (1 `warn`, 2 `enforce`) and quorum.
fn roster(serial: u64, mode: u32, quorum: u32) -> wire::Roster {
    let mut message = mesh_roster(serial);
    if let Some(params) = message.params.as_mut() {
        (params.freshness_mode, params.freshness_quorum) = (mode, quorum);
    }
    message
}

/// A statement of the witness with this node id about the roster the state acts on, made at `time`.
fn statement(state: &TrustState, witness: u8, time: u64) -> Signed<FreshnessStmt> {
    let serial = state.serial().expect("a roster is held").get();
    let hash = state.hash().expect("a roster is held");
    signed_statement(identity(witness), serial, hash, time)
}

/// Applies a statement that the rules must take, and returns the change.
fn take_statement(state: &mut TrustState, witness: u8, time: u64) -> FreshnessChange {
    let statement = statement(state, witness, time);
    match state.apply_freshness(statement) {
        Ok(Applied::Changed(change)) => change,
        other => panic!("the statement was not taken: {other:?}"),
    }
}

/// Applies a statement that the rules must refuse, checks that the state is as it was, and returns the
/// reason.
fn refuse_statement(state: &mut TrustState, statement: Signed<FreshnessStmt>) -> FreshnessRejection {
    let before = state.clone();
    let outcome = state.apply_freshness(statement);
    assert_eq!(*state, before, "a refused statement changed the state");
    match outcome {
        Err(rejection) => rejection,
        Ok(applied) => panic!("the statement was not refused: {applied:?}"),
    }
}

/// The verdict at `now`.
fn verdict(state: &TrustState, now: u64) -> FreshnessVerdict {
    state.freshness(at(now)).expect("a roster is held").verdict
}

// Which statements count.

#[test]
fn a_statement_of_a_witness_about_the_roster_held_is_taken() {
    let mut state = started(&mesh_roster(1));
    let change = take_statement(&mut state, NAS, T0 + 3600);
    assert_eq!(
        change,
        FreshnessChange {
            witness: node(NAS),
            time: at(T0 + 3600),
            replaced: None,
        }
    );
    let held: Vec<_> = state.statements().map(Verified::signer).collect();
    assert_eq!(held, [identity(NAS).public_key()]);
}

#[test]
fn a_statement_is_refused_while_no_roster_is_held() {
    let mut state = anchored();
    let statement = signed_statement(identity(NAS), 1, hash_of(&mesh_roster(1)), T0);
    let rejection = refuse_statement(&mut state, statement);
    assert!(matches!(rejection, FreshnessRejection::NoRoster), "{rejection:?}");
    assert_eq!(state.freshness(at(T0)), None);
}

#[test]
fn a_statement_of_a_member_without_the_witness_role_is_refused() {
    let mut state = started(&mesh_roster(1));
    for member in [BOX, VPS] {
        let statement = statement(&state, member, T0 + 3600);
        let rejection = refuse_statement(&mut state, statement);
        assert!(
            matches!(rejection, FreshnessRejection::NotAWitness { node: signer } if signer == node(member)),
            "{rejection:?}"
        );
    }
}

#[test]
fn a_statement_that_only_names_a_member_without_the_witness_role_is_not_laid_at_its_door() {
    // The key id of an envelope is a claim anyone can write. A refusal that says "node 2 signed a
    // statement" goes to the log and the audit table, so it is raised only once the signature held.
    let mut state = started(&mesh_roster(1));
    let mut envelope = statement(&state, BOX, T0 + 3600).into_wire();
    envelope.sig[5] ^= 0x01;
    let rejection = refuse_statement(&mut state, Signed::from_wire(envelope).expect("an envelope"));
    let FreshnessRejection::NotVerified { source } = rejection else {
        panic!("{rejection:?}")
    };
    assert!(matches!(source, SignedError::Signature { .. }), "{source:?}");
}

#[test]
fn a_statement_signed_by_a_key_that_is_no_members_identity_key_is_refused() {
    let mut state = started(&mesh_roster(1));
    // An authority key: its type signs no statement, so the same private bytes as an identity key.
    let as_identity = IdentitySecretKey::from_bytes(authority(0).expose_bytes());
    let statement = signed_statement(&as_identity, 1, hash_of(&mesh_roster(1)), T0 + 3600);
    let rejection = refuse_statement(&mut state, statement);
    let named = authority(0).public_key().key_id();
    assert!(
        matches!(rejection, FreshnessRejection::UnknownSigner { key_id } if key_id == named),
        "{rejection:?}"
    );
}

#[test]
fn a_statement_whose_signature_does_not_hold_is_refused() {
    let mut state = started(&mesh_roster(1));
    let mut envelope = statement(&state, NAS, T0 + 3600).into_wire();
    envelope.sig[5] ^= 0x01;
    let rejection = refuse_statement(&mut state, Signed::from_wire(envelope).expect("an envelope"));
    let FreshnessRejection::NotVerified { source } = rejection else {
        panic!("{rejection:?}")
    };
    assert!(matches!(source, SignedError::Signature { .. }), "{source:?}");
}

#[test]
fn a_statement_about_another_roster_than_the_one_held_is_refused_and_says_which_way() {
    let mut state = started(&mesh_roster(1));
    take(&mut state, authority(0), &mesh_roster(2));
    let nas = identity(NAS);

    // An earlier roster: the witness is behind, or the statement is old.
    let rejection = refuse_statement(&mut state, signed_statement(nas, 1, hash_of(&mesh_roster(1)), T0));
    assert!(
        matches!(
            rejection,
            FreshnessRejection::OlderRoster { held, got } if (held.get(), got.get()) == (2, 1)
        ),
        "{rejection:?}"
    );
    // A later roster: this node is behind and should sync.
    let rejection = refuse_statement(&mut state, signed_statement(nas, 3, hash_of(&mesh_roster(3)), T0));
    assert!(
        matches!(
            rejection,
            FreshnessRejection::NewerRoster { held, got } if (held.get(), got.get()) == (2, 3)
        ),
        "{rejection:?}"
    );
    assert_eq!(
        rejection.to_string(),
        "freshness statement is for roster 3, which is newer than roster 2 held here"
    );
    // The serial held, another hash: the witness has a roster 2 this node has not seen.
    let unseen = RosterHash::from_bytes([0x33; 32]);
    let rejection = refuse_statement(&mut state, signed_statement(nas, 2, unseen, T0));
    assert!(
        matches!(
            rejection,
            FreshnessRejection::OtherRoster { serial, hash } if (serial.get(), hash) == (2, unseen)
        ),
        "{rejection:?}"
    );
}

#[test]
fn the_newest_statement_of_a_witness_replaces_the_one_before_it() {
    let mut state = started(&mesh_roster(1));
    take_statement(&mut state, NAS, T0 + 3600);
    let change = take_statement(&mut state, NAS, T0 + 7200);
    assert_eq!(change.replaced, Some(at(T0 + 3600)));
    assert_eq!(state.statements().count(), 1);

    let before = state.clone();
    let again = state.apply_freshness(statement(&state, NAS, T0 + 7200));
    assert!(matches!(again, Ok(Applied::Unchanged)), "{again:?}");
    assert_eq!(state, before);

    let older = statement(&state, NAS, T0 + 3600);
    let rejection = refuse_statement(&mut state, older);
    assert!(
        matches!(
            rejection,
            FreshnessRejection::NotNewer { witness, held, got }
                if (witness, held, got) == (node(NAS), at(T0 + 7200), at(T0 + 3600))
        ),
        "{rejection:?}"
    );
}

// The age rule and the limit.

#[test]
fn a_roster_is_fresh_for_the_limit_after_it_was_issued_and_stale_one_second_later() {
    let state = started(&mesh_roster(1));
    assert_eq!(
        state.freshness(at(T0 + TTL)),
        Some(Freshness {
            verdict: FreshnessVerdict::Fresh,
            mode: FreshnessMode::Warn,
            as_of: at(T0),
            fresh_until: Some(at(T0 + TTL)),
            witnesses: 0,
            quorum: 1,
        })
    );
    assert_eq!(verdict(&state, T0), FreshnessVerdict::Fresh);
    assert_eq!(verdict(&state, T0 + TTL), FreshnessVerdict::Fresh);
    assert_eq!(verdict(&state, T0 + TTL + 1), FreshnessVerdict::Stale);
    let stale_from = state
        .freshness(at(T0))
        .and_then(|freshness| freshness.stale_from());
    assert_eq!(stale_from, Some(at(T0 + TTL + 1)));
    assert_eq!(state.next_expiry(at(T0)), Some(at(T0 + TTL + 1)));
}

#[test]
fn the_age_of_a_roster_counts_from_the_later_of_its_issue_and_its_newest_statement() {
    let mut state = started(&mesh_roster(1));
    // A statement dated before the roster does not make the roster older than it is.
    take_statement(&mut state, NAS, T0 - 5);
    assert_eq!(state.freshness(at(T0)).expect("held").as_of, at(T0));

    let vouched = T0 + 10 * DAY;
    take_statement(&mut state, NAS, vouched);
    let freshness = state.freshness(at(vouched)).expect("held");
    assert_eq!((freshness.as_of, freshness.witnesses), (at(vouched), 1));
    assert_eq!(verdict(&state, T0 + TTL + 1), FreshnessVerdict::Fresh);
    assert_eq!(verdict(&state, vouched + TTL), FreshnessVerdict::Fresh);
    assert_eq!(verdict(&state, vouched + TTL + 1), FreshnessVerdict::Stale);
}

#[test]
fn a_clock_behind_the_roster_or_within_skew_of_a_statement_makes_the_roster_fresh() {
    let mut state = started(&mesh_roster(1));
    assert_eq!(verdict(&state, 0), FreshnessVerdict::Fresh);
    let now = T0 + TTL + 1;
    // A statement slightly ahead within `MAX_FRESHNESS_FUTURE_SKEW_SECS` counts.
    take_statement(&mut state, NAS, now + hopak_trust::MAX_FRESHNESS_FUTURE_SKEW_SECS);
    assert_eq!(verdict(&state, now), FreshnessVerdict::Fresh);
    // A future-dated statement past `MAX_FRESHNESS_FUTURE_SKEW_SECS` is ignored (CRYPTO-12).
    take_statement(&mut state, NAS, T0 + 365 * DAY);
    assert_eq!(verdict(&state, now), FreshnessVerdict::Stale);
}

#[test]
fn a_quorum_of_two_needs_statements_of_two_distinct_witnesses() {
    let mut state = started(&roster(1, 1, 2));
    let (first, second) = (T0 + 5 * DAY, T0 + 9 * DAY);

    // One witness, however often it signs, is one witness.
    take_statement(&mut state, NAS, first);
    take_statement(&mut state, NAS, second);
    let freshness = state.freshness(at(second)).expect("held");
    assert_eq!(
        (freshness.witnesses, freshness.quorum, freshness.as_of),
        (1, 2, at(T0))
    );
    assert_eq!(verdict(&state, T0 + TTL + 1), FreshnessVerdict::Stale);

    // With a second witness the roster is vouched for as of the older of the two statements.
    take_statement(&mut state, HUB, first);
    let freshness = state.freshness(at(second)).expect("held");
    assert_eq!((freshness.witnesses, freshness.as_of), (2, at(first)));
    assert_eq!(verdict(&state, first + TTL), FreshnessVerdict::Fresh);
    assert_eq!(verdict(&state, first + TTL + 1), FreshnessVerdict::Stale);
}

// The verdict in each mode.

#[test]
fn in_the_warn_mode_a_stale_node_keeps_its_peers() {
    let mut state = started(&mesh_roster(1));
    for id in [HUB, BOX, VPS, NAS] {
        let _ok = state.apply_record(own_record(id, T0)).expect("valid");
    }
    let now = T0 + TTL + 1;
    assert_eq!(verdict(&state, now), FreshnessVerdict::Stale);
    for peer in [HUB, VPS, NAS] {
        assert_eq!(
            state.peer_standing(node(BOX), node(peer), at(now)),
            PeerStanding::Full
        );
    }
}

/// A state in the `enforce` mode with a quorum of 2, in which every member has a live record.
fn enforcing() -> TrustState {
    let mut state = started(&roster(1, 2, 2));
    for id in [HUB, BOX, VPS, NAS] {
        let _ok = state.apply_record(own_record(id, T0)).expect("valid");
    }
    state
}

#[test]
fn in_the_enforce_mode_a_stale_node_is_cut_down_to_its_relays_and_the_coordinator_host() {
    let state = enforcing();
    assert_eq!(
        state.freshness(at(T0)).expect("held").mode,
        FreshnessMode::Enforce
    );
    let standing = |now, me, peer| state.peer_standing(node(me), node(peer), at(now));

    // Up to the limit nothing is cut.
    assert_eq!(verdict(&state, T0 + TTL), FreshnessVerdict::Fresh);
    assert_eq!(standing(T0 + TTL, BOX, NAS), PeerStanding::Full);

    let now = T0 + TTL + 1;
    assert_eq!(verdict(&state, now), FreshnessVerdict::CutDown);
    assert_eq!(standing(now, BOX, VPS), PeerStanding::Full, "a relay stays");
    assert_eq!(
        standing(now, BOX, HUB),
        PeerStanding::Full,
        "the coordinator host stays"
    );
    assert_eq!(standing(now, BOX, NAS), PeerStanding::Dropped(PeerDrop::CutDown));
    assert_eq!(standing(now, NAS, BOX), PeerStanding::Dropped(PeerDrop::CutDown));
}

#[test]
fn a_cut_down_relay_or_coordinator_host_still_lets_nodes_bring_it_what_ends_the_cut() {
    let state = enforcing();
    let now = T0 + TTL + 1;
    for static_host in [VPS, HUB] {
        for other in [BOX, NAS] {
            assert_eq!(
                state.peer_standing(node(static_host), node(other), at(now)),
                PeerStanding::ControlOnly
            );
        }
    }
    assert_eq!(
        state.peer_standing(node(VPS), node(HUB), at(now)),
        PeerStanding::Full
    );
    assert_eq!(
        state.peer_standing(node(HUB), node(VPS), at(now)),
        PeerStanding::Full
    );
}

#[test]
fn a_coordinator_host_that_is_no_relay_stays_when_a_node_is_cut_down() {
    // In the fixture the hub has every role. Here it is the coordinator host and nothing else, and it still
    // stays as it is for a cut-down node and keeps the others on the control and sync ports.
    let mut message = roster(1, 2, 2);
    message.members = vec![
        member(HUB, "hub", Roles::COORDINATOR),
        member(BOX, "box", Roles::NONE),
        member(VPS, "vps", Roles::RELAY),
        member(NAS, "nas", Roles::WITNESS),
    ];
    let mut state = started(&message);
    for id in [HUB, BOX, VPS, NAS] {
        let _ok = state.apply_record(own_record(id, T0)).expect("valid");
    }
    let now = T0 + TTL + 1;
    assert_eq!(verdict(&state, now), FreshnessVerdict::CutDown);
    let standing = |me, peer| state.peer_standing(node(me), node(peer), at(now));
    assert_eq!(standing(BOX, HUB), PeerStanding::Full);
    assert_eq!(standing(BOX, VPS), PeerStanding::Full);
    assert_eq!(standing(HUB, BOX), PeerStanding::ControlOnly);
    assert_eq!(standing(BOX, NAS), PeerStanding::Dropped(PeerDrop::CutDown));
}

#[test]
fn a_cut_down_node_whose_records_have_expired_keeps_the_control_and_sync_ports() {
    let state = enforcing();
    let now = T0 + 90 * DAY;
    assert_eq!(verdict(&state, now), FreshnessVerdict::CutDown);
    assert_eq!(
        state.peer_standing(node(BOX), node(VPS), at(now)),
        PeerStanding::ControlOnly
    );
    assert_eq!(
        state.peer_standing(node(BOX), node(HUB), at(now)),
        PeerStanding::ControlOnly
    );
    assert_eq!(
        state.peer_standing(node(BOX), node(NAS), at(now)),
        PeerStanding::Dropped(PeerDrop::CutDown)
    );
}

#[test]
fn statements_of_a_quorum_end_the_cut() {
    let mut state = enforcing();
    let now = T0 + TTL + 1;
    assert_eq!(verdict(&state, now), FreshnessVerdict::CutDown);
    take_statement(&mut state, NAS, now);
    assert_eq!(
        verdict(&state, now),
        FreshnessVerdict::CutDown,
        "one witness is no quorum of two"
    );
    take_statement(&mut state, HUB, now);
    assert_eq!(verdict(&state, now), FreshnessVerdict::Fresh);
    assert_eq!(
        state.peer_standing(node(BOX), node(NAS), at(now)),
        PeerStanding::Full
    );
}

#[test]
fn a_cut_down_gateway_keeps_its_spokes_until_their_not_after() {
    let psk = Psk::from_bytes(&[0x94; 32]);
    let lapses = T0 + 180 * DAY;
    let mut message = roster(1, 2, 2);
    message.spokes = vec![wire::Spoke {
        node_id: 20,
        name: "phone-stock".into(),
        wg_pub: mesh_key(20).public_key().into(),
        gateway: u32::from(HUB),
        psk_commit: psk.commit(mesh(), node(20)).into(),
        not_after: lapses,
        ..Default::default()
    }];
    let state = started(&message);
    assert_eq!(verdict(&state, lapses - 1), FreshnessVerdict::CutDown);
    let _ok = state
        .admit_spoke(node(HUB), node(20), &psk, at(lapses - 1))
        .expect("before lapse");
    let _err = state
        .admit_spoke(node(HUB), node(20), &psk, at(lapses))
        .expect_err("at lapse");
}

#[test]
fn under_enforce_with_a_quorum_of_one_the_statement_of_the_coordinator_host_does_not_count() {
    let vouched = T0 + 10 * DAY;

    // The hub is the coordinator host and a witness. Alone it proves nothing against itself.
    let mut state = started(&roster(1, 2, 1));
    take_statement(&mut state, HUB, vouched);
    let freshness = state.freshness(at(vouched)).expect("held");
    assert_eq!((freshness.witnesses, freshness.as_of), (0, at(T0)));
    assert_eq!(verdict(&state, T0 + TTL + 1), FreshnessVerdict::CutDown);
    // The other witness counts.
    take_statement(&mut state, NAS, vouched);
    assert_eq!(state.freshness(at(vouched)).expect("held").as_of, at(vouched));
    assert_eq!(verdict(&state, vouched + TTL), FreshnessVerdict::Fresh);
    assert_eq!(verdict(&state, vouched + TTL + 1), FreshnessVerdict::CutDown);

    // In the warn mode, and with a quorum of two, the hub's statement counts like any other.
    for (mode, quorum, others) in [(1, 1, 0), (2, 2, 1)] {
        let mut state = started(&roster(1, mode, quorum));
        if others == 1 {
            take_statement(&mut state, NAS, vouched);
        }
        take_statement(&mut state, HUB, vouched);
        assert_eq!(state.freshness(at(vouched)).expect("held").as_of, at(vouched));
    }
}

// What a new roster does to the statements held.

#[test]
fn statements_about_a_roster_that_was_replaced_are_dropped() {
    let mut state = started(&mesh_roster(1));
    take_statement(&mut state, HUB, T0 + 10 * DAY);
    take_statement(&mut state, NAS, T0 + 10 * DAY);
    let change = take(&mut state, authority(0), &mesh_roster(2));
    assert_eq!(change.dropped_statements, [node(HUB), node(NAS)]);
    assert_eq!(state.statements().count(), 0);
    // The new roster is as old as its own date says, until a witness vouches for it.
    assert_eq!(state.freshness(at(T0)).expect("held").as_of, at(T0));
}

#[test]
fn while_two_rosters_of_one_serial_stand_statements_about_either_count() {
    let mut state = started(&roster(1, 1, 2));
    let (one, mut other) = (roster(2, 1, 2), roster(2, 1, 2));
    other.writer = "hopak 9.9.9".into();
    take(&mut state, authority(0), &one);
    let vouched = T0 + 10 * DAY;
    take_statement(&mut state, NAS, vouched);
    let change = take(&mut state, authority(0), &other);
    assert_eq!(change.step, RosterStep::Contested { rosters: 2 });
    assert_eq!(change.dropped_statements, []);

    // The nas vouched for the first of the two. The hub vouches for the other, and both count.
    let about_other = signed_statement(identity(HUB), 2, hash_of(&other), vouched);
    let applied = state.apply_freshness(about_other);
    assert!(matches!(applied, Ok(Applied::Changed(_))), "{applied:?}");
    let freshness = state.freshness(at(vouched)).expect("held");
    assert_eq!((freshness.witnesses, freshness.as_of), (2, at(vouched)));
    assert_eq!(state.serial(), Some(Serial::from(2)));
}

#[test]
fn a_statement_of_a_witness_that_the_rosters_disagree_about_is_dropped() {
    let mut state = started(&mesh_roster(1));
    take(&mut state, authority(0), &mesh_roster(2));
    take_statement(&mut state, NAS, T0 + DAY);
    take_statement(&mut state, HUB, T0 + DAY);
    let mut other = mesh_roster(2);
    other.members[3].tags = vec!["lab".into()];
    let change = take(&mut state, authority(0), &other);
    assert_eq!(change.dropped_statements, [node(NAS)]);
    let rejection = refuse_statement(
        &mut state,
        signed_statement(identity(NAS), 2, hash_of(&other), T0),
    );
    assert!(
        matches!(rejection, FreshnessRejection::UnknownSigner { .. }),
        "{rejection:?}"
    );
}

#[test]
fn apply_freshness_at_rejects_future_skew_and_recovers_from_clockless_poisoning() {
    let mut state = started(&mesh_roster(1));
    let now = T0 + TTL + 1;
    let max_ok = now + hopak_trust::MAX_FRESHNESS_FUTURE_SKEW_SECS;

    // 1 second past MAX_FRESHNESS_FUTURE_SKEW_SECS is rejected by apply_freshness_at.
    let err = state
        .apply_freshness_at(statement(&state, NAS, max_ok + 1), at(now))
        .unwrap_err();
    assert!(
        matches!(
            err,
            FreshnessRejection::FutureTime { witness, got, now: seen }
                if witness == node(NAS) && got == at(max_ok + 1) && seen == at(now)
        ),
        "{err:?}"
    );

    // u64::MAX is rejected by apply_freshness_at.
    let err_max = state
        .apply_freshness_at(statement(&state, NAS, u64::MAX), at(now))
        .unwrap_err();
    assert!(
        matches!(err_max, FreshnessRejection::FutureTime { .. }),
        "{err_max:?}"
    );

    // Boundary (now + MAX_FRESHNESS_FUTURE_SKEW_SECS) is accepted and satisfies freshness.
    let ok = state
        .apply_freshness_at(statement(&state, NAS, max_ok), at(now))
        .expect("within skew");
    assert!(matches!(ok, Applied::Changed(_)));
    assert_eq!(verdict(&state, now), FreshnessVerdict::Fresh);

    // Even if a future-dated u64::MAX statement arrived via clockless apply_freshness, freshness(now)
    // ignores it and an in-bounds apply_freshness_at replaces the poisoned entry without NotNewer.
    let poisoned = state
        .apply_freshness(statement(&state, NAS, u64::MAX))
        .expect("clockless path stores raw");
    assert!(matches!(poisoned, Applied::Changed(_)));
    assert_eq!(verdict(&state, now), FreshnessVerdict::Stale);

    let recovered = state
        .apply_freshness_at(statement(&state, NAS, now), at(now))
        .expect("valid statement replaces future-poisoned entry");
    assert!(matches!(recovered, Applied::Changed(_)));
    assert_eq!(verdict(&state, now), FreshnessVerdict::Fresh);

    // apply_batch_at enforces the same future-skew rejection on incoming Update batches.
    let report = state.apply_batch_at(
        hopak_trust::Batch {
            freshness: vec![statement(&state, NAS, max_ok + 60).into_wire()],
            ..hopak_trust::Batch::default()
        },
        at(now),
    );
    assert_eq!(report.refused(), 1);
    assert!(
        matches!(
            report.freshness.first(),
            Some(Err(FreshnessRejection::FutureTime { .. }))
        ),
        "{:?}",
        report.freshness
    );
}
