//! Roster acceptance through the public interface (DESIGN.md section 3.2, "Roster rules"): the first
//! roster, succession, rank, the path, two rosters with one serial, rollback and an unknown format.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use common::{
    BOX, HUB, NAS, T0, VPS, anchored, at, authorities, authority, hash_of, identity, member, mesh, mesh_key,
    mesh_roster, node, other_mesh, raw_signed, refuse, signed_roster, started, take, validated,
};
use hopak_proto::signed::encode_payload;
use hopak_proto::{JoinToken, Roles, Roster, Serial, SignedKind, wire};
use hopak_trust::{
    Alarm, Anchor, Applied, AuthoritySecretKey, Batch, InviteSeed, MAX_BRIDGES, MAX_CONTENDERS, Psk,
    RosterChange, RosterRejection, RosterStep, Signed, SignedError, SpokeRefusal, TrustState, Verified,
};

/// The fixture roster with this serial, changed by `change`.
fn roster(serial: u64, change: impl FnOnce(&mut wire::Roster)) -> wire::Roster {
    let mut message = mesh_roster(serial);
    change(&mut message);
    message
}

/// The fixture roster with this serial and a writer of its own, so that its hash differs from every other.
fn variant(serial: u64, writer: &str) -> wire::Roster {
    roster(serial, |message| message.writer = writer.into())
}

/// A spoke entry bound to the hub.
fn spoke(id: u8, name: &str) -> wire::Spoke {
    let psk = Psk::from_bytes(&[0x90 + id; 32]);
    wire::Spoke {
        node_id: u32::from(id),
        name: name.into(),
        wg_pub: mesh_key(id).public_key().into(),
        gateway: u32::from(HUB),
        psk_commit: psk.commit(mesh(), node(id)).into(),
        not_after: T0 + 180 * 86_400,
        ..Default::default()
    }
}

/// An invite entry.
fn invite(id: u8, name: &str) -> wire::Invite {
    let seed = InviteSeed::from_bytes(&[0x70 + id; 32]);
    let credential = seed
        .credential_key(mesh(), node(id))
        .expect("HKDF gives 32 bytes");
    let wg = seed.wg_key(mesh(), node(id)).expect("HKDF gives 32 bytes");
    wire::Invite {
        node_id: u32::from(id),
        name: name.into(),
        cred_pub: credential.public_key().to_wire(),
        invite_wg_pub: wg.public_key().into(),
        not_after: T0 + 900,
        ..Default::default()
    }
}

/// The join token that pins `pinned` as signed by authority `signer`, with the serial the token states.
fn token(pinned: &wire::Roster, signer: u8, stated_serial: u64) -> JoinToken {
    let hub_key: Vec<u8> = mesh_key(HUB).public_key().into();
    let token = wire::Token {
        mesh_id: mesh().into(),
        authority_pub: authority(signer).public_key().to_wire(),
        roster_serial: stated_serial,
        roster_hash: hash_of(pinned).into(),
        introducer: Some(wire::token::Introducer {
            node_id: u32::from(HUB),
            wg_pub: hub_key.clone(),
            endpoints: vec![wire::token::Endpoint {
                class: 2,
                endpoint: "home.example.net:51821".into(),
            }],
            quic_spki_commit: Vec::new(),
        }),
        coordinator: Some(wire::token::Coordinator {
            node_id: u32::from(HUB),
            wg_pub: hub_key,
        }),
        node_id: 9,
        invite_seed: vec![0x79; 32],
        not_after: T0 + 900,
        dial_out: false,
        authority_pub_sha384: Vec::new(),
    };
    JoinToken::try_from(&token).expect("the fixture token is valid")
}

/// An envelope as it arrives.
fn arrived(envelope: wire::Signed) -> Signed<Roster> {
    Signed::from_wire(envelope).expect("an envelope")
}

/// The node ids of the members in force.
fn members_in_force(state: &TrustState) -> Vec<u16> {
    state.members().map(|member| member.node_id().get()).collect()
}

/// The serials of every roster the state holds, kept ones first.
fn held_serials(state: &TrustState) -> Vec<u64> {
    let rosters = state.rosters_since(Serial::from(0));
    rosters.map(|roster| roster.object().serial().get()).collect()
}

// The first roster.

#[test]
fn the_first_roster_is_taken_when_the_anchored_authority_key_signed_it() {
    let mut state = anchored();
    assert_eq!(state.serial(), None);
    assert!(state.roster().is_none(), "{state:?}");
    assert_eq!(state.authorities(), []);

    let message = mesh_roster(5);
    let change = take(&mut state, authority(0), &message);
    assert_eq!(
        change,
        RosterChange {
            step: RosterStep::First,
            serial: Serial::from(5),
            hash: hash_of(&message),
            dropped_records: vec![],
            reinstated_records: vec![],
            dropped_statements: vec![],
            alarm: None,
        }
    );
    assert_eq!(state.serial(), Some(Serial::from(5)));
    assert_eq!(state.hash(), Some(hash_of(&message)));
    assert_eq!(state.authorities(), [authority(0).public_key()]);
    assert_eq!(
        state.roster().expect("a roster is held").object(),
        &validated(&message)
    );
    assert_eq!(
        state.roster().expect("a roster is held").signer(),
        authority(0).public_key()
    );
    assert_eq!(members_in_force(&state), [1, 2, 3, 4]);
}

#[test]
fn the_first_roster_is_refused_when_another_key_than_the_anchor_signed_it() {
    // Authority 1 is listed first in the roster it signed. Nothing but the anchor vouches for a first
    // roster, so what the roster says of its own signer counts for nothing.
    let mut state = anchored();
    let message = roster(1, |message| message.authorities = authorities(&[1, 0]));
    let rejection = refuse(&mut state, authority(1), &message);
    let named = authority(1).public_key().key_id();
    assert!(
        matches!(rejection, RosterRejection::UnknownSigner { key_id } if key_id == named),
        "{rejection:?}"
    );
    assert_eq!(
        rejection.to_string(),
        format!("roster names key {named} as its signer, which is no authority known to this node")
    );
    assert_eq!(state.serial(), None);
}

#[test]
fn the_anchored_key_sets_the_authorities_and_the_first_roster_judges_the_next() {
    // The anchor's key hands the mesh to authorities 1 and 2 in the first roster it signs.
    let first = roster(1, |message| message.authorities = authorities(&[1, 2]));
    let mut state = started(&first);
    assert_eq!(
        state.authorities(),
        [authority(1).public_key(), authority(2).public_key()]
    );
    let rejection = refuse(
        &mut state,
        authority(0),
        &roster(2, |m| m.authorities = authorities(&[1, 2])),
    );
    assert!(
        matches!(rejection, RosterRejection::NotAnAuthority { .. }),
        "{rejection:?}"
    );
    take(
        &mut state,
        authority(2),
        &roster(2, |m| m.authorities = authorities(&[1, 2])),
    );
    assert_eq!(state.serial(), Some(Serial::from(2)));
}

#[test]
fn the_first_roster_of_a_join_token_is_the_one_with_the_pinned_hash() {
    let pinned = roster(12, |message| message.invites = vec![invite(9, "newbox")]);
    let anchor = Anchor::from_token(&token(&pinned, 0, 12));
    assert_eq!(
        anchor,
        Anchor::PinnedRoster {
            signer: authority(0).public_key(),
            serial: Serial::from(12),
            hash: hash_of(&pinned),
        }
    );
    let mut state = TrustState::new(mesh(), anchor);
    let change = take(&mut state, authority(0), &pinned);
    assert_eq!(change.step, RosterStep::First);
    assert_eq!(state.hash(), Some(hash_of(&pinned)));

    // From the pinned roster the successor rules apply forward.
    let confirmed = roster(13, |message| {
        message.members.push(member(9, "newbox", Roles::NONE));
    });
    assert_eq!(
        take(&mut state, authority(0), &confirmed).step,
        RosterStep::Successor {
            from: Serial::from(12)
        }
    );
}

#[test]
fn a_join_token_refuses_a_first_roster_with_another_hash() {
    let pinned = mesh_roster(12);
    let mut state = TrustState::new(mesh(), Anchor::from_token(&token(&pinned, 0, 12)));
    // The same serial and signer, other content; and a later roster, which would be a fine successor.
    for other in [variant(12, "hopak 9.9.9"), mesh_roster(13)] {
        let rejection = refuse(&mut state, authority(0), &other);
        let offered = (Serial::from(other.serial), hash_of(&other));
        assert!(
            matches!(rejection, RosterRejection::NotPinned { serial, hash } if (serial, hash) == offered),
            "{rejection:?}"
        );
    }
    assert_eq!(state.serial(), None);
}

#[test]
fn a_join_token_refuses_a_roster_that_its_authority_key_did_not_sign() {
    // The pinned payload, signed by authority 1, which the roster itself lists.
    let pinned = roster(12, |message| message.authorities = authorities(&[0, 1]));
    let mut state = TrustState::new(mesh(), Anchor::from_token(&token(&pinned, 0, 12)));
    let rejection = refuse(&mut state, authority(1), &pinned);
    assert!(
        matches!(rejection, RosterRejection::UnknownSigner { .. }),
        "{rejection:?}"
    );
    take(&mut state, authority(0), &pinned);
}

#[test]
fn a_join_token_that_states_another_serial_than_its_roster_has_pins_nothing() {
    let pinned = mesh_roster(12);
    let mut state = TrustState::new(mesh(), Anchor::from_token(&token(&pinned, 0, 13)));
    let rejection = refuse(&mut state, authority(0), &pinned);
    assert!(
        matches!(rejection, RosterRejection::NotPinned { .. }),
        "{rejection:?}"
    );
}

#[test]
fn a_join_token_refuses_a_rival_of_the_pinned_roster_and_a_lower_serial() {
    let pinned = mesh_roster(12);
    let mut state = TrustState::new(mesh(), Anchor::from_token(&token(&pinned, 0, 12)));
    take(&mut state, authority(0), &pinned);

    let rejection = refuse(&mut state, authority(0), &variant(12, "hopak 9.9.9"));
    assert!(
        matches!(rejection, RosterRejection::NotPinned { .. }),
        "{rejection:?}"
    );
    let rejection = refuse(&mut state, authority(0), &mesh_roster(11));
    assert!(
        matches!(rejection, RosterRejection::Rollback { .. }),
        "{rejection:?}"
    );
    assert_eq!(state.equivocation(), None);
}

// Succession.

#[test]
fn a_successor_signed_by_an_authority_of_the_current_roster_replaces_it() {
    let mut state = started(&mesh_roster(1));
    let next = roster(2, |message| message.members.retain(|member| member.name != "box"));
    let change = take(&mut state, authority(0), &next);
    assert_eq!(
        change.step,
        RosterStep::Successor {
            from: Serial::from(1)
        }
    );
    assert_eq!((change.serial, change.hash), (Serial::from(2), hash_of(&next)));
    assert_eq!(change.alarm, None);
    assert_eq!(state.serial(), Some(Serial::from(2)));
    assert_eq!(members_in_force(&state), [1, 3, 4]);
    // The roster is state, not a log: what was replaced is gone.
    assert_eq!(held_serials(&state), [2]);
}

#[test]
fn a_successor_signed_by_a_key_outside_the_authorities_is_refused() {
    let mut state = started(&mesh_roster(1));
    // A member's identity key, whose type signs no roster, so the same private bytes as an authority key
    // stand for it; and an authority key the roster does not list.
    let as_authority = AuthoritySecretKey::from_bytes(identity(HUB).expose_bytes());
    for key in [&as_authority, authority(2)] {
        let rejection = refuse(&mut state, key, &mesh_roster(2));
        assert!(
            matches!(rejection, RosterRejection::UnknownSigner { .. }),
            "{rejection:?}"
        );
    }
    assert_eq!(state.serial(), Some(Serial::from(1)));
}

#[test]
fn a_lower_serial_is_refused() {
    let mut state = started(&mesh_roster(7));
    for serial in [6, 1] {
        let rejection = refuse(&mut state, authority(0), &mesh_roster(serial));
        assert!(
            matches!(
                rejection,
                RosterRejection::Rollback { held, got } if (held.get(), got.get()) == (7, serial)
            ),
            "{rejection:?}"
        );
    }
    assert_eq!(
        refuse(&mut state, authority(0), &mesh_roster(6)).to_string(),
        "roster 6 is older than roster 7, which this node holds"
    );
}

#[test]
fn a_successor_may_be_two_to_the_thirty_second_serials_ahead_and_no_further() {
    const STEP: u64 = 1 << 32;
    assert_eq!(Serial::MAX_STEP, STEP);

    let mut at_the_bound = started(&mesh_roster(5));
    take(&mut at_the_bound, authority(0), &mesh_roster(5 + STEP));
    assert_eq!(at_the_bound.serial(), Some(Serial::from(5 + STEP)));

    let mut past_the_bound = started(&mesh_roster(5));
    let rejection = refuse(&mut past_the_bound, authority(0), &mesh_roster(5 + STEP + 1));
    assert!(
        matches!(
            rejection,
            RosterRejection::SerialJump { held, got } if (held.get(), got.get()) == (5, 5 + STEP + 1)
        ),
        "{rejection:?}"
    );
    // The bound keeps a roster with the highest serial from freezing the mesh.
    let rejection = refuse(&mut past_the_bound, authority(0), &mesh_roster(u64::MAX));
    assert!(
        matches!(rejection, RosterRejection::SerialJump { .. }),
        "{rejection:?}"
    );
    take(&mut past_the_bound, authority(0), &mesh_roster(6));
}

#[test]
fn a_roster_whose_signature_does_not_hold_changes_nothing() {
    let mut state = started(&mesh_roster(1));
    let before = state.clone();

    let mut envelope = signed_roster(authority(0), &mesh_roster(2)).into_wire();
    envelope.payload[40] ^= 0x01;
    let outcome = state.apply_roster(arrived(envelope));
    let Err(RosterRejection::NotVerified { source }) = outcome else {
        panic!("{outcome:?}")
    };
    assert!(matches!(source, SignedError::Signature { .. }), "{source:?}");
    assert_eq!(state, before);
}

#[test]
fn a_roster_signed_for_another_mesh_is_refused() {
    let mut state = started(&mesh_roster(1));
    let foreign = roster(2, |message| message.mesh_id = other_mesh().into());
    let rejection = refuse(&mut state, authority(0), &foreign);
    assert!(
        matches!(rejection, RosterRejection::NotVerified { .. }),
        "{rejection:?}"
    );
    assert_eq!(rejection.to_string(), "roster could not be verified");

    // The other mesh's payload under a signature made for this mesh: the signature holds, the payload
    // names the wrong mesh.
    let payload = encode_payload(&foreign).expect("small");
    let envelope = raw_signed(&[0xA0; 32], SignedKind::Roster, mesh(), &payload);
    let outcome = state.apply_roster(arrived(envelope));
    let Err(RosterRejection::NotVerified { source }) = outcome else {
        panic!("{outcome:?}")
    };
    assert!(matches!(source, SignedError::Mesh { .. }), "{source:?}");
}

#[test]
fn the_same_roster_twice_changes_nothing() {
    let mut state = started(&mesh_roster(1));
    take(&mut state, authority(0), &mesh_roster(2));
    let before = state.clone();
    for _ in 0..2 {
        let again = state.apply_roster(signed_roster(authority(0), &mesh_roster(2)));
        assert!(matches!(again, Ok(Applied::Unchanged)), "{again:?}");
        assert_eq!(state, before);
    }
}

// Rank, and who may change the authority set.

/// A state at serial 1 whose roster lists authorities 0 and 1, in that order of rank.
fn two_authorities() -> TrustState {
    started(&roster(1, |message| message.authorities = authorities(&[0, 1])))
}

#[test]
fn a_lower_ranked_authority_may_sign_a_roster_that_keeps_the_authority_set() {
    let mut state = two_authorities();
    let next = roster(2, |message| {
        message.authorities = authorities(&[0, 1]);
        message.members.retain(|member| member.name != "box");
    });
    take(&mut state, authority(1), &next);
    assert_eq!(state.roster().expect("held").signer(), authority(1).public_key());
    assert_eq!(members_in_force(&state), [1, 3, 4]);
}

#[test]
fn only_the_first_authority_may_change_the_authority_set() {
    // Adding a key, removing one and swapping the ranks are all changes.
    for changed in [&[0, 1, 2][..], &[1], &[1, 0]] {
        let next = roster(2, |message| message.authorities = authorities(changed));

        let mut state = two_authorities();
        let rejection = refuse(&mut state, authority(1), &next);
        let signer = authority(1).public_key().key_id();
        assert!(
            matches!(
                rejection,
                RosterRejection::AuthorityChange { key_id, rank: 1, serial }
                    if key_id == signer && serial.get() == 2
            ),
            "{rejection:?}"
        );

        let mut state = two_authorities();
        take(&mut state, authority(0), &next);
        let now: Vec<_> = changed.iter().map(|n| authority(*n).public_key()).collect();
        assert_eq!(state.authorities(), now);
    }
}

#[test]
fn rank_is_the_order_of_the_authorities_in_the_roster_that_is_replaced() {
    // Authority 0 swaps the ranks. From then on authority 1 is first and may change the set, and
    // authority 0 may not.
    let mut state = two_authorities();
    take(
        &mut state,
        authority(0),
        &roster(2, |m| m.authorities = authorities(&[1, 0])),
    );
    let grown = roster(3, |message| message.authorities = authorities(&[1, 0, 2]));
    let rejection = refuse(&mut state, authority(0), &grown);
    assert!(
        matches!(rejection, RosterRejection::AuthorityChange { rank: 1, .. }),
        "{rejection:?}"
    );
    take(&mut state, authority(1), &grown);
}

#[test]
fn a_key_that_a_roster_removed_from_the_authorities_can_sign_no_successor() {
    let mut state = two_authorities();
    take(&mut state, authority(0), &mesh_roster(2));
    assert_eq!(state.authorities(), [authority(0).public_key()]);
    let rejection = refuse(&mut state, authority(1), &mesh_roster(3));
    let signer = authority(1).public_key().key_id();
    assert!(
        matches!(
            rejection,
            RosterRejection::NotAnAuthority { key_id, serial } if key_id == signer && serial.get() == 3
        ),
        "{rejection:?}"
    );
}

#[test]
fn a_key_that_a_roster_made_an_authority_cannot_sign_a_rival_of_that_roster() {
    let mut state = started(&mesh_roster(1));
    take(
        &mut state,
        authority(0),
        &roster(2, |m| m.authorities = authorities(&[0, 1])),
    );
    // Authority 1 owes its place to roster 2. Another roster 2 is judged by the authorities of roster 1.
    let rival = roster(2, |message| {
        message.authorities = authorities(&[0, 1]);
        message.writer = "hopak 9.9.9".into();
    });
    let rejection = refuse(&mut state, authority(1), &rival);
    assert!(
        matches!(rejection, RosterRejection::NotAnAuthority { serial, .. } if serial.get() == 2),
        "{rejection:?}"
    );
    // The same key signs roster 3 without trouble.
    take(
        &mut state,
        authority(1),
        &roster(3, |m| m.authorities = authorities(&[0, 1])),
    );
}

// The path of rosters that changed the authority set.

/// Applies, in order: roster 1 under authority 0; roster 2, which makes authority 1 the first of two;
/// roster 3; roster 4, which leaves authority 1 alone; roster 5.
fn history() -> Vec<(u8, wire::Roster)> {
    let both = |message: &mut wire::Roster| message.authorities = authorities(&[1, 0]);
    let one = |message: &mut wire::Roster| message.authorities = authorities(&[1]);
    vec![
        (0, mesh_roster(1)),
        (0, roster(2, both)),
        (1, roster(3, both)),
        (1, roster(4, one)),
        (1, roster(5, one)),
    ]
}

/// A state that applied the first `steps` rosters of [`history`].
fn after(steps: usize) -> TrustState {
    let mut state = anchored();
    for (signer, message) in history().into_iter().take(steps) {
        take(&mut state, authority(signer), &message);
    }
    state
}

#[test]
fn a_node_keeps_the_rosters_that_changed_the_authority_set_and_no_others() {
    assert_eq!(held_serials(&after(1)), [1]);
    assert_eq!(held_serials(&after(2)), [2]);
    // Roster 2 changed the set, so it stays when roster 3 replaces it. Roster 3 did not.
    assert_eq!(held_serials(&after(3)), [2, 3]);
    assert_eq!(held_serials(&after(4)), [2, 4]);
    assert_eq!(held_serials(&after(5)), [2, 4, 5]);

    let state = after(5);
    let since = |serial: u64| -> Vec<u64> {
        let rosters = state.rosters_since(Serial::from(serial));
        rosters.map(|roster| roster.object().serial().get()).collect()
    };
    assert_eq!(since(2), [2, 4, 5]);
    assert_eq!(since(3), [4, 5]);
    assert_eq!(since(5), [5]);
    assert_eq!(since(6), [0_u64; 0]);
}

#[test]
fn a_node_that_fell_behind_across_an_authority_change_is_refused_and_catches_up_by_the_path() {
    let ahead = after(5);
    let (signer, current) = history().pop().expect("five rosters");

    // The node holds roster 1. The current roster is signed by a key it does not know as an authority.
    let mut behind = after(1);
    let rejection = refuse(&mut behind, authority(signer), &current);
    assert!(
        matches!(rejection, RosterRejection::UnknownSigner { .. }),
        "{rejection:?}"
    );

    // It asks for the path, and so does a node that is less far behind. Each ends where the node ahead is.
    for steps in 1..=4 {
        let mut behind = after(steps);
        let serial = behind.serial().expect("a roster is held");
        let path: Vec<_> = ahead.rosters_since(serial).map(Verified::to_wire).collect();
        for envelope in path {
            let outcome = behind.apply_roster(arrived(envelope));
            assert!(outcome.is_ok(), "{outcome:?}");
        }
        assert_eq!(behind, ahead, "from {steps} roster(s)");
    }
}

#[test]
fn the_roster_a_join_token_pins_stays_on_the_path() {
    let pinned = mesh_roster(12);
    let mut state = TrustState::new(mesh(), Anchor::from_token(&token(&pinned, 0, 12)));
    take(&mut state, authority(0), &pinned);
    take(&mut state, authority(0), &mesh_roster(13));
    take(&mut state, authority(0), &mesh_roster(14));
    // Without it, a state rebuilt from what is stored could not start: the anchor takes that roster only.
    assert_eq!(held_serials(&state), [12, 14]);
}

#[test]
fn a_roster_stays_on_the_path_when_the_step_from_the_last_one_kept_would_be_too_long() {
    const STEP: u64 = 1 << 32;
    let pinned = mesh_roster(1);
    let anchor = Anchor::from_token(&token(&pinned, 0, 1));
    let mut state = TrustState::new(mesh(), anchor.clone());
    take(&mut state, authority(0), &pinned);
    take(&mut state, authority(0), &mesh_roster(2));
    take(&mut state, authority(0), &mesh_roster(2 + STEP));
    // From roster 1, the last one kept, no node may step to 2 + 2^32. Roster 2 bridges the gap.
    assert_eq!(held_serials(&state), [1, 2, 2 + STEP]);

    // So a node that holds only the pinned roster can follow, and the state can be rebuilt.
    let mut behind = TrustState::new(mesh(), anchor);
    for envelope in state.save().rosters {
        let outcome = behind.apply_roster(arrived(envelope));
        assert!(matches!(outcome, Ok(Applied::Changed(_))), "{outcome:?}");
    }
    assert_eq!(behind, state);
}

#[test]
fn the_step_that_needs_a_bridge_is_measured_from_the_last_roster_kept() {
    const STEP: u64 = 1 << 32;
    let pinned = mesh_roster(1);
    let mut state = TrustState::new(mesh(), Anchor::from_token(&token(&pinned, 0, 1)));
    for serial in [1, 2, 2 + STEP] {
        take(&mut state, authority(0), &mesh_roster(serial));
    }
    assert_eq!(held_serials(&state), [1, 2, 2 + STEP]);
    // Roster 2 is the last one kept, and 3 + 2^32 lies one serial too far above it: a second bridge.
    take(&mut state, authority(0), &mesh_roster(3 + STEP));
    assert_eq!(held_serials(&state), [1, 2, 2 + STEP, 3 + STEP]);
    // From that bridge every later roster is within a step, however far the first roster kept lies
    // below: nothing more is kept, because the roster is state and not a log.
    take(&mut state, authority(0), &mesh_roster(4 + STEP));
    assert_eq!(held_serials(&state), [1, 2, 2 + STEP, 4 + STEP]);
    take(&mut state, authority(0), &mesh_roster(5 + STEP));
    assert_eq!(held_serials(&state), [1, 2, 2 + STEP, 5 + STEP]);

    let (rebuilt, report) = TrustState::restore(mesh(), state.anchor(), state.save());
    assert_eq!(report.refused(), 0, "{report:?}");
    assert_eq!(rebuilt, state);
}

#[test]
fn every_successor_that_steps_by_the_whole_bound_leaves_a_bridge_behind() {
    // Roster 1 lists two authorities, so it stays on the path. From then on a roster signed by a working
    // authority (rank > 0) that steps by `Serial::WORKING_MAX_STEP` is always too far above the last roster
    // kept, and the one before it is kept as a bridge, up to the limit.
    const STEP: u64 = Serial::WORKING_MAX_STEP;
    let both = |serial| roster(serial, |message| message.authorities = authorities(&[0, 1]));
    let mut state = started(&both(1));
    let serials: Vec<u64> = (0..=6).map(|n| 1 + n * STEP).collect();
    for serial in &serials[1..] {
        take(&mut state, authority(1), &both(*serial));
    }
    assert_eq!(held_serials(&state), serials);
}

#[test]
fn no_more_than_the_limit_of_bridges_is_kept_and_the_oldest_go_first() {
    // ISSUES #18. A second-rank authority that steps by the whole bound each time leaves a bridge behind
    // every roster it signs. The node keeps the roster that changed the authority list, the newest
    // `MAX_BRIDGES` bridges and the head, and nothing more, however long this goes on.
    const STEP: u64 = Serial::WORKING_MAX_STEP;
    let both = |serial| roster(serial, |message| message.authorities = authorities(&[0, 1]));
    let mut state = started(&both(1));
    let steps = u64::try_from(MAX_BRIDGES).expect("a small number") + 4;
    for n in 1..=steps {
        take(&mut state, authority(1), &both(1 + n * STEP));
    }
    let bridges = (steps - 8)..steps;
    let expected: Vec<u64> = std::iter::once(1)
        .chain(bridges.map(|n| 1 + n * STEP))
        .chain([1 + steps * STEP])
        .collect();
    assert_eq!(MAX_BRIDGES, 8);
    assert_eq!(held_serials(&state), expected);

    // The state still rebuilds from what it saved: the gap where bridges were dropped is crossed when
    // the state is rebuilt, and only then.
    let (rebuilt, report) = TrustState::restore(mesh(), state.anchor(), state.save());
    assert_eq!(report.refused(), 0, "{report:?}");
    assert_eq!(rebuilt, state);

    // A node that is behind the dropped bridges cannot follow the path that is left: it re-joins, or
    // syncs from a peer that kept them.
    let mut behind = started(&both(1));
    take(&mut behind, authority(1), &both(1 + STEP));
    let report = behind.apply_batch(Batch {
        rosters: state
            .rosters_since(Serial::from(1 + STEP))
            .map(Verified::to_wire)
            .collect(),
        ..Batch::default()
    });
    assert_ne!(report.refused(), 0);
    assert_eq!(behind.serial(), Some(Serial::from(1 + STEP)));
    let jump = report.rosters.iter().find_map(|outcome| outcome.as_ref().err());
    assert!(
        matches!(jump, Some(RosterRejection::SerialJump { .. })),
        "{jump:?}"
    );
}

// Two different rosters with one serial.

#[test]
fn at_one_serial_the_roster_of_the_higher_ranked_authority_wins() {
    let by_second = roster(2, |message| {
        message.authorities = authorities(&[0, 1]);
        message.members.retain(|member| member.name != "box");
    });
    let by_first = roster(2, |message| message.authorities = authorities(&[0, 1]));

    // The lower-ranked roster arrives first and is replaced.
    let mut state = two_authorities();
    take(&mut state, authority(1), &by_second);
    assert_eq!(members_in_force(&state), [1, 3, 4]);
    let change = take(&mut state, authority(0), &by_first);
    assert_eq!(
        change.step,
        RosterStep::Outranked {
            rank: 0,
            held_rank: 1
        }
    );
    assert_eq!(change.alarm, None);
    assert_eq!(members_in_force(&state), [1, 2, 3, 4]);
    assert_eq!(state.equivocation(), None);

    // The higher-ranked roster arrives first and stays.
    let mut other_order = two_authorities();
    take(&mut other_order, authority(0), &by_first);
    let rejection = refuse(&mut other_order, authority(1), &by_second);
    assert!(
        matches!(
            rejection,
            RosterRejection::Outranked {
                rank: 1,
                held_rank: 0,
                ..
            }
        ),
        "{rejection:?}"
    );
    assert_eq!(state, other_order);
}

#[test]
fn one_roster_signed_by_two_authorities_is_one_roster_at_the_higher_rank() {
    let message = roster(2, |message| message.authorities = authorities(&[0, 1]));

    let mut state = two_authorities();
    take(&mut state, authority(0), &message);
    let before = state.clone();
    let again = state.apply_roster(signed_roster(authority(1), &message));
    assert!(matches!(again, Ok(Applied::Unchanged)), "{again:?}");
    assert_eq!(state, before);

    // The other order: the second signature ranks higher, so the roster now stands at that rank, and a
    // rival of the lower rank no longer contests it.
    let mut other_order = two_authorities();
    take(&mut other_order, authority(1), &message);
    let change = take(&mut other_order, authority(0), &message);
    assert_eq!(
        change.step,
        RosterStep::Outranked {
            rank: 0,
            held_rank: 1
        }
    );
    assert_eq!(other_order, state);
    assert_eq!(other_order.equivocation(), None);
}

#[test]
fn a_higher_ranked_roster_replaces_every_roster_held_at_its_serial() {
    let one = roster(2, |message| {
        message.authorities = authorities(&[0, 1]);
        message.writer = "hopak 0.1.1".into();
    });
    let other = roster(2, |message| {
        message.authorities = authorities(&[0, 1]);
        message.members.retain(|member| member.name != "box");
    });
    let by_first = roster(2, |message| {
        message.authorities = authorities(&[0, 1]);
        message.writer = "hopak 0.1.2".into();
    });
    // Authority 1 signed two rosters with serial 2, and the node holds both.
    let contested = || {
        let mut state = two_authorities();
        take(&mut state, authority(1), &one);
        take(&mut state, authority(1), &other);
        assert!(state.equivocation().is_some());
        assert_eq!(members_in_force(&state), [1, 3, 4]);
        state
    };

    // A third roster, signed by the first authority, wins over both: nothing of them is left.
    let mut state = contested();
    let change = take(&mut state, authority(0), &by_first);
    let outranked = RosterStep::Outranked {
        rank: 0,
        held_rank: 1,
    };
    assert_eq!((change.step, change.alarm), (outranked, None));
    assert_eq!(state.equivocation(), None);
    assert!(state.withheld().is_empty(), "{:?}", state.withheld());
    assert_eq!(members_in_force(&state), [1, 2, 3, 4]);
    assert_eq!(state.hash(), Some(hash_of(&by_first)));
    assert_eq!(held_serials(&state), [1, 2]);
    // A node that saw only the higher-ranked roster holds the same.
    let mut direct = two_authorities();
    take(&mut direct, authority(0), &by_first);
    assert_eq!(state, direct);

    // The same when the first authority signs one of the two rosters held: one payload is one roster,
    // it now stands at the higher rank, and the other no longer contests it.
    let mut resigned = contested();
    let change = take(&mut resigned, authority(0), &other);
    assert_eq!((change.step, change.alarm), (outranked, None));
    assert_eq!(resigned.equivocation(), None);
    assert!(resigned.withheld().is_empty(), "{:?}", resigned.withheld());
    assert_eq!(resigned.hash(), Some(hash_of(&other)));
    assert_eq!(held_serials(&resigned), [1, 2]);
    let rejection = refuse(&mut resigned, authority(1), &one);
    assert!(
        matches!(rejection, RosterRejection::Outranked { .. }),
        "{rejection:?}"
    );
}

/// Two rosters with serial 2 that authority 0 signed, and that differ in everything a roster holds.
fn contradiction() -> (wire::Roster, wire::Roster) {
    let one = roster(2, |message| {
        message.authorities = authorities(&[0, 1, 2]);
        message.spokes = vec![spoke(20, "phone-stock")];
        message.invites = vec![invite(9, "newbox")];
        message.policy_toml = "version = 1\n# one\n".into();
    });
    let other = roster(2, |message| {
        message.authorities = authorities(&[2, 0]);
        // No box, another relay entry, and a member the first roster does not have.
        message.members = vec![
            member(HUB, "hub", Roles::ALL),
            member(VPS, "vps", Roles::RELAY | Roles::WITNESS),
            member(NAS, "nas", Roles::WITNESS),
            member(5, "extra", Roles::NONE),
        ];
        message.spokes = vec![spoke(20, "phone-stock"), spoke(21, "tablet")];
        message.policy_toml = "version = 1\n# other\n".into();
        if let Some(params) = message.params.as_mut() {
            params.mtu = 1400;
        }
    });
    (one, other)
}

#[test]
fn at_one_serial_and_one_rank_the_node_acts_on_what_both_rosters_hold() {
    let (one, other) = contradiction();
    let one_is_lower = hash_of(&one) < hash_of(&other);
    let (low, high) = if one_is_lower {
        (&one, &other)
    } else {
        (&other, &one)
    };

    let mut state = two_authorities();
    take(&mut state, authority(0), &one);
    let change = take(&mut state, authority(0), &other);
    assert_eq!(change.step, RosterStep::Contested { rosters: 2 });
    assert_eq!((change.serial, change.hash), (Serial::from(2), hash_of(&other)));
    let alarm = Alarm::Equivocation {
        serial: Serial::from(2),
        signer: authority(0).public_key().key_id(),
        rosters: 2,
        lowest: hash_of(low),
    };
    assert_eq!(change.alarm, Some(alarm));
    assert_eq!(state.equivocation(), Some(alarm));
    assert_eq!(
        alarm.to_string(),
        format!(
            "equivocation: key {} signed 2 different rosters with serial 2, the lowest hash is {}",
            authority(0).public_key().key_id(),
            hash_of(low)
        )
    );

    // Members, spokes, invites and authorities are intersected: an entry counts when both rosters hold
    // it with every field equal.
    assert_eq!(members_in_force(&state), [1, 4]);
    assert!(state.member(node(BOX)).is_none(), "only one roster lists the box");
    assert!(
        state.member(node(VPS)).is_none(),
        "the rosters give the relay different roles"
    );
    assert!(
        state.member(node(5)).is_none(),
        "only one roster lists the extra member"
    );
    let spokes: Vec<u16> = state.spokes().map(|spoke| spoke.node_id().get()).collect();
    assert_eq!(spokes, [20]);
    assert_eq!(state.invites().count(), 0);
    assert!(state.invite(node(9)).is_none());

    // Policy and parameters come from the roster with the lower hash, and so does the order of the
    // authorities both list.
    let acted_on = state.roster().expect("held").object();
    assert_eq!(acted_on, &validated(low));
    assert_eq!(state.hash(), Some(hash_of(low)));
    let common = if one_is_lower { [0, 2] } else { [2, 0] };
    assert_eq!(state.authorities(), common.map(|n| authority(n).public_key()));
    // What is withheld is named, so that the roster acted on can be read without it.
    let withheld: Vec<u16> = state.withheld().iter().map(|node| node.get()).collect();
    let expected: &[u16] = if one_is_lower { &[2, 3, 9] } else { &[3, 5, 21] };
    assert_eq!(withheld, expected);
    // Both rosters are held, the lower hash first, and both are served and stored.
    let held: Vec<_> = state
        .rosters_since(Serial::from(2))
        .map(|r| r.object().clone())
        .collect();
    assert_eq!(held, [validated(low), validated(high)]);

    // The order of arrival does not matter.
    let mut other_order = two_authorities();
    take(&mut other_order, authority(0), &other);
    take(&mut other_order, authority(0), &one);
    assert_eq!(other_order, state);
}

#[test]
fn a_spoke_goes_with_its_gateway_when_the_rosters_disagree_about_the_gateway() {
    let one = roster(2, |message| message.spokes = vec![spoke(20, "phone-stock")]);
    let other = roster(2, |message| {
        message.spokes = vec![spoke(20, "phone-stock")];
        message.members[0].tags = vec!["infra".into()];
    });
    let mut state = started(&mesh_roster(1));
    take(&mut state, authority(0), &one);
    assert!(state.spoke(node(20)).is_some());
    take(&mut state, authority(0), &other);
    assert!(state.member(node(HUB)).is_none());
    assert!(
        state.spoke(node(20)).is_none(),
        "the spoke's entry is equal in both rosters"
    );
    assert_eq!(state.spokes().count(), 0);
    let withheld: Vec<u16> = state.withheld().iter().map(|node| node.get()).collect();
    assert_eq!(withheld, [1, 20]);
}

/// Roster 2 with two spokes of the hub, the internet exit of the first set to `exit` (DESIGN.md row 138),
/// and this writer.
fn with_exit(exit: bool, writer: &str) -> wire::Roster {
    roster(2, |message| {
        message.spokes = vec![spoke(20, "phone-stock"), spoke(21, "tablet")];
        message.spokes[0].exit = exit;
        message.writer = writer.into();
    })
}

#[test]
fn rosters_of_one_serial_that_disagree_about_a_spoke_s_exit_withhold_that_spoke() {
    let (granted, plain) = (with_exit(true, "one"), with_exit(false, "one"));
    assert_ne!(hash_of(&granted), hash_of(&plain));
    for (first, second) in [(&granted, &plain), (&plain, &granted)] {
        let mut state = started(&mesh_roster(1));
        take(&mut state, authority(0), first);
        let change = take(&mut state, authority(0), second);
        assert_eq!(change.step, RosterStep::Contested { rosters: 2 });
        // The grant is part of the entry: the node cannot know which of the two the owner meant, so the
        // phone is withheld, with or without the exit, and the tablet both rosters agree about stays.
        let withheld: Vec<u16> = state.withheld().iter().map(|node| node.get()).collect();
        assert_eq!(withheld, [20]);
        assert!(state.spoke(node(20)).is_none());
        let spokes: Vec<u16> = state.spokes().map(|spoke| spoke.node_id().get()).collect();
        assert_eq!(spokes, [21]);
        let psk = Psk::from_bytes(&[0x90 + 20; 32]);
        let refusal = state.admit_spoke(node(HUB), node(20), &psk, at(T0));
        assert_eq!(refusal.err(), Some(SpokeRefusal::NotASpoke { node: node(20) }));
    }
}

#[test]
fn rosters_of_one_serial_that_agree_about_a_spoke_s_exit_keep_it_and_its_grant() {
    // Two rosters that differ elsewhere, in their writer, and both grant the phone its exit.
    let (one, other) = (with_exit(true, "one"), with_exit(true, "other"));
    assert_ne!(hash_of(&one), hash_of(&other));
    let mut state = started(&mesh_roster(1));
    take(&mut state, authority(0), &one);
    let change = take(&mut state, authority(0), &other);
    assert_eq!(change.step, RosterStep::Contested { rosters: 2 });
    assert!(state.withheld().is_empty(), "{:?}", state.withheld());
    let spokes: Vec<(u16, bool)> = state
        .spokes()
        .map(|spoke| (spoke.node_id().get(), spoke.exit()))
        .collect();
    assert_eq!(spokes, [(20, true), (21, false)]);
    let psk = Psk::from_bytes(&[0x90 + 20; 32]);
    let entry = state
        .admit_spoke(node(HUB), node(20), &psk, at(T0))
        .expect("both rosters hold the entry as it is");
    assert!(entry.exit());
}

#[test]
fn the_next_serial_settles_an_equivocation() {
    let (one, other) = contradiction();
    let mut state = two_authorities();
    take(&mut state, authority(0), &one);
    take(&mut state, authority(0), &other);

    // Authority 1 is listed by one of the two rosters only, so it is no authority while they stand.
    let settled = roster(3, |message| message.authorities = authorities(&[0, 2]));
    let rejection = refuse(&mut state, authority(1), &settled);
    assert!(
        matches!(rejection, RosterRejection::NotAnAuthority { .. }),
        "{rejection:?}"
    );

    let change = take(&mut state, authority(2), &settled);
    assert_eq!(
        change.step,
        RosterStep::Successor {
            from: Serial::from(2)
        }
    );
    assert_eq!(change.alarm, None);
    assert_eq!(state.equivocation(), None);
    assert!(state.withheld().is_empty(), "{:?}", state.withheld());
    assert_eq!(members_in_force(&state), [1, 2, 3, 4]);
    // Serial 2 changed the authority set, so both of its rosters stay on the path: a node that held
    // roster 1 needs both to know that authority 2 may sign roster 3. Roster 1 stays because it set the
    // authorities that the anchor's key alone would not have given.
    assert_eq!(held_serials(&state), [1, 2, 2, 3]);
}

#[test]
fn rosters_of_one_serial_stay_on_the_path_when_what_they_share_is_another_authority_list() {
    // One roster of serial 2 keeps both authorities, the other leaves authority 1 alone. What judges
    // serial 3 is the list both share, authority 1 alone, whichever of the two has the lower hash and
    // even when that one repeats the list that judged serial 2. So both stay on the path.
    let alone = roster(2, |message| message.authorities = authorities(&[1]));
    let next = roster(3, |message| message.authorities = authorities(&[1, 2]));
    let mut lower_seen = [false; 2];
    for n in 0..8 {
        let both = roster(2, |message| {
            message.authorities = authorities(&[0, 1]);
            message.writer = format!("hopak 0.1.{n}");
        });
        lower_seen[usize::from(hash_of(&both) < hash_of(&alone))] = true;

        let mut state = two_authorities();
        take(&mut state, authority(0), &both);
        take(&mut state, authority(0), &alone);
        assert_eq!(state.authorities(), [authority(1).public_key()]);
        // Authority 1 is the first of what both rosters list, so it may change the set.
        take(&mut state, authority(1), &next);
        assert_eq!(held_serials(&state), [1, 2, 2, 3], "variant {n}");

        // The state is rebuilt from what it stores.
        let (rebuilt, report) = TrustState::restore(mesh(), state.anchor(), state.save());
        assert_eq!(report.refused(), 0, "variant {n}: {report:?}");
        assert_eq!(rebuilt, state, "variant {n}");

        // A node that saw only the roster with both authorities takes authority 1 for the second in
        // rank and refuses roster 3. The path tells it otherwise.
        let mut behind = two_authorities();
        take(&mut behind, authority(0), &both);
        let rejection = refuse(&mut behind, authority(1), &next);
        assert!(
            matches!(rejection, RosterRejection::AuthorityChange { rank: 1, .. }),
            "{rejection:?}"
        );
        let path: Vec<_> = state
            .rosters_since(Serial::from(2))
            .map(Verified::to_wire)
            .collect();
        for envelope in path {
            let outcome = behind.apply_roster(arrived(envelope));
            assert!(outcome.is_ok(), "variant {n}: {outcome:?}");
        }
        assert_eq!(behind, state, "variant {n}");
    }
    assert_eq!(
        lower_seen, [true; 2],
        "the variants cover both orders of the two hashes"
    );
}

#[test]
fn an_equivocation_never_stops_the_node_from_taking_the_next_roster() {
    // Two rosters of one signer that agree on the authorities: the common case of a restored backup.
    let mut state = started(&mesh_roster(1));
    take(&mut state, authority(0), &variant(2, "hopak 0.1.0"));
    take(&mut state, authority(0), &variant(2, "hopak 0.1.1"));
    assert!(state.equivocation().is_some());
    assert_eq!(members_in_force(&state), [1, 2, 3, 4]);
    take(&mut state, authority(0), &mesh_roster(3));
    assert_eq!(held_serials(&state), [3]);
}

#[test]
fn rosters_that_share_no_authority_leave_nobody_to_sign_the_next_one() {
    let mut state = two_authorities();
    take(
        &mut state,
        authority(0),
        &roster(2, |m| m.authorities = authorities(&[0])),
    );
    take(
        &mut state,
        authority(0),
        &roster(2, |m| m.authorities = authorities(&[1])),
    );
    assert_eq!(state.authorities(), []);
    for signer in [0, 1] {
        let rejection = refuse(&mut state, authority(signer), &mesh_roster(3));
        assert!(
            matches!(rejection, RosterRejection::NotAnAuthority { .. }),
            "{rejection:?}"
        );
    }
    // The node goes on with what both rosters hold.
    assert_eq!(members_in_force(&state), [1, 2, 3, 4]);
}

#[test]
fn a_rival_that_changes_the_authority_set_needs_the_first_authority_too() {
    let mut state = two_authorities();
    take(
        &mut state,
        authority(1),
        &roster(2, |m| m.authorities = authorities(&[0, 1])),
    );
    let rival = roster(2, |message| message.authorities = authorities(&[1, 0]));
    let rejection = refuse(&mut state, authority(1), &rival);
    assert!(
        matches!(rejection, RosterRejection::AuthorityChange { rank: 1, .. }),
        "{rejection:?}"
    );
    assert_eq!(state.equivocation(), None);
}

#[test]
fn a_node_keeps_four_rosters_of_one_serial_and_refuses_a_fifth() {
    assert_eq!(MAX_CONTENDERS, 4);
    let mut state = started(&mesh_roster(1));
    for n in 0..4 {
        take(&mut state, authority(0), &variant(2, &format!("hopak 0.1.{n}")));
    }
    let Some(Alarm::Equivocation { rosters: 4, .. }) = state.equivocation() else {
        panic!("{:?}", state.equivocation())
    };
    let rejection = refuse(&mut state, authority(0), &variant(2, "hopak 0.1.4"));
    assert!(
        matches!(rejection, RosterRejection::TooManyRivals { serial } if serial.get() == 2),
        "{rejection:?}"
    );
    assert_eq!(
        rejection.to_string(),
        "this node already holds 4 different rosters with serial 2"
    );
    // One it holds is still nothing new, and the next serial is still taken.
    let again = state.apply_roster(signed_roster(authority(0), &variant(2, "hopak 0.1.3")));
    assert!(matches!(again, Ok(Applied::Unchanged)), "{again:?}");
    take(&mut state, authority(0), &mesh_roster(3));
}

#[test]
fn three_rosters_of_one_serial_give_one_state_in_every_order() {
    let rosters = [
        roster(2, |message| message.members.retain(|member| member.name != "box")),
        roster(2, |message| message.members.retain(|member| member.name != "nas")),
        variant(2, "hopak 9.9.9"),
    ];
    let orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    let states: Vec<TrustState> = orders
        .iter()
        .map(|order| {
            let mut state = started(&mesh_roster(1));
            for index in order {
                take(&mut state, authority(0), &rosters[*index]);
            }
            state
        })
        .collect();
    assert_eq!(members_in_force(&states[0]), [1, 3]);
    for state in &states {
        assert_eq!(state, &states[0]);
    }
}

// An unknown format.

/// A roster payload of format 2, signed for the fixture mesh with the key whose private bytes are `seed`.
fn of_format_two(seed: u8, payload: &[u8]) -> Signed<Roster> {
    arrived(raw_signed(&[seed; 32], SignedKind::Roster, mesh(), payload))
}

#[test]
fn a_roster_of_an_unknown_format_keeps_the_current_roster_and_reports_upgrade_required() {
    let newer = encode_payload(&roster(2, |message| message.format = 2)).expect("small");
    // A format that gives field 2 another type: this version cannot even decode it as a roster.
    let reshaped = [0x08, 0x02, 0x10, 0x07];
    for payload in [newer.as_slice(), &reshaped] {
        let mut state = started(&mesh_roster(1));
        let before = state.clone();
        let outcome = state.apply_roster(of_format_two(0xA0, payload));
        let signer = authority(0).public_key().key_id();
        let Err(rejection) = outcome else {
            panic!("{outcome:?}")
        };
        assert!(
            matches!(
                rejection,
                RosterRejection::UpgradeRequired { key_id, format: 2 } if key_id == signer
            ),
            "{rejection:?}"
        );
        assert_eq!(
            rejection.to_string(),
            format!(
                "upgrade required: key {signer} signed a roster of format 2, which this version cannot read"
            )
        );
        assert_eq!(state, before, "the node keeps its last roster");
        // The node goes on taking rosters it can read.
        take(&mut state, authority(0), &mesh_roster(2));
    }
}

#[test]
fn only_an_authority_can_make_a_node_report_upgrade_required() {
    let newer = encode_payload(&roster(2, |message| message.format = 2)).expect("small");
    let mut state = started(&mesh_roster(1));

    // A key that is no authority: refused like any other roster of that key.
    let outcome = state.apply_roster(of_format_two(0xB1, &newer));
    assert!(
        matches!(outcome, Err(RosterRejection::UnknownSigner { .. })),
        "{outcome:?}"
    );

    // An authority's key id over a signature that does not hold.
    let mut envelope = raw_signed(&[0xA0; 32], SignedKind::Roster, mesh(), &newer);
    envelope.sig[0] ^= 0x01;
    let outcome = state.apply_roster(arrived(envelope));
    assert!(
        matches!(outcome, Err(RosterRejection::NotVerified { .. })),
        "{outcome:?}"
    );
}

#[test]
fn a_first_roster_of_an_unknown_format_leaves_the_state_empty() {
    let newer = encode_payload(&roster(1, |message| message.format = 7)).expect("small");
    let mut state = anchored();
    let outcome = state.apply_roster(of_format_two(0xA0, &newer));
    assert!(
        matches!(outcome, Err(RosterRejection::UpgradeRequired { format: 7, .. })),
        "{outcome:?}"
    );
    assert_eq!(state, anchored());
}

#[test]
fn working_authority_serial_step_is_capped_while_root_keeps_full_step() {
    // CRYPTO-13: rank > 0 authorities are limited to `Serial::WORKING_MAX_STEP`, while rank 0 retains
    // `Serial::MAX_STEP` for offline recovery.
    let both = |serial| roster(serial, |message| message.authorities = authorities(&[0, 1]));
    let mut state = started(&both(1));

    let too_far = 1 + Serial::WORKING_MAX_STEP + 1;
    let rejection = refuse(&mut state, authority(1), &both(too_far));
    assert!(
        matches!(
            rejection,
            RosterRejection::SerialJump { held, got }
                if held == Serial::from(1) && got == Serial::from(too_far)
        ),
        "{rejection:?}"
    );

    // Exact WORKING_MAX_STEP succeeds for rank 1.
    let exact = 1 + Serial::WORKING_MAX_STEP;
    take(&mut state, authority(1), &both(exact));
    assert_eq!(state.serial(), Some(Serial::from(exact)));

    // Rank 0 can still step past WORKING_MAX_STEP up to MAX_STEP.
    let recovery = exact + Serial::MAX_STEP;
    take(&mut state, authority(0), &both(recovery));
    assert_eq!(state.serial(), Some(Serial::from(recovery)));
}

#[test]
fn contested_rosters_expose_strictest_mode_and_policy_disagreement() {
    use hopak_proto::FreshnessMode;
    use hopak_trust::FreshnessVerdict;

    let mut state = started(&mesh_roster(1));
    assert!(!state.is_contested());
    assert!(!state.has_contested_policy());
    assert!(!state.has_contested_params());

    // Build two rival rosters at serial 2:
    // - `lenient`: Warn mode, 14-day TTL, quorum 1, allow rule
    // - `strict`: Enforce mode, 7-day TTL, quorum 2, empty policy
    let mut lenient = mesh_roster(2);
    lenient.writer = "a-lenient".into();
    if let Some(params) = lenient.params.as_mut() {
        params.freshness_ttl_s = 14 * 86_400;
        params.freshness_quorum = 1;
        params.freshness_mode = 1; // Warn
    }
    lenient.policy_toml =
        "[[allow]]\nfrom = [\"tag:server\"]\nto = [\"tag:server\"]\nports = [\"tcp/443\"]\n".into();

    let mut strict = mesh_roster(2);
    strict.writer = "z-strict".into();
    if let Some(params) = strict.params.as_mut() {
        params.freshness_ttl_s = 7 * 86_400;
        params.freshness_quorum = 2;
        params.freshness_mode = 2; // Enforce
    }
    strict.policy_toml.clear();

    // Check both arrival orders so the test does not depend on which hash happens to be lower.
    for order in [[&lenient, &strict], [&strict, &lenient]] {
        let mut s = started(&mesh_roster(1));
        for r in order {
            take(&mut s, authority(0), r);
        }
        assert!(s.is_contested());
        assert!(s.has_contested_policy());
        assert!(s.has_contested_params());
        assert_eq!(s.strictest_freshness_mode(), Some(FreshnessMode::Enforce));
        let (mode, ttl, quorum) = s.strictest_freshness_params().expect("held");
        assert_eq!((mode, ttl, quorum), (FreshnessMode::Enforce, 7 * 86_400, 2));

        // Freshness enforces the strictest tuple (Enforce, 7d TTL, quorum 2).
        let after_7d = T0 + 7 * 86_400 + 1;
        let f = s.freshness(at(after_7d)).expect("held");
        assert_eq!(f.mode, FreshnessMode::Enforce);
        assert_eq!(f.quorum, 2);
        assert_eq!(f.verdict, FreshnessVerdict::CutDown);
    }

    // Resolving the equivocation at serial 3 clears contested flags.
    take(&mut state, authority(0), &lenient);
    take(&mut state, authority(0), &strict);
    assert!(state.is_contested());
    take(&mut state, authority(0), &mesh_roster(3));
    assert!(!state.is_contested());
    assert!(!state.has_contested_policy());
    assert!(!state.has_contested_params());
}
