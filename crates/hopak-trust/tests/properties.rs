//! Property tests of the state machine (DESIGN.md sections 3.2 and 14): the invariants that hold for any
//! sequence of objects, sound, damaged or made up.
//!
//! The objects are drawn from a small mesh: three authority keys, four members, one spare WireGuard key
//! that several nodes may claim. Rosters are made relative to the state they will meet (the serial before
//! it, the same one, the next one, one 2^32 ahead, one further), so that most of them fall near a rule.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use common::{
    HUB, NAS, T0, anchored, authorities, bytes, identity, member, mesh, mesh_roster, record_message,
    signed_record, signed_roster, signed_statement, wg_key,
};
use hopak_proto::{FreshnessStmt, NodeRecord, Roles, Roster, RosterHash, Serial, wire};
use hopak_trust::{Applied, Batch, Signed, TrustState, Verified, roster_hash};
use proptest::collection::vec;
use proptest::prelude::*;

/// The largest step a successor may take.
const STEP: u64 = 1 << 32;

/// Where a generated roster stands against the serial of the state it meets.
#[derive(Debug, Clone, Copy)]
enum Step {
    Back,
    Same,
    Next,
    Far,
    TooFar,
}

/// A roster to make: its serial, its signer, and how it differs from the fixture roster.
#[derive(Debug, Clone)]
struct RosterOp {
    step: Step,
    signer: u8,
    authorities: Vec<u8>,
    members: u8,
    tweak: u8,
    spoke: bool,
    mode: u32,
    quorum: u32,
}

/// A node record to make.
#[derive(Debug, Clone)]
struct RecordOp {
    node: u8,
    signer: u8,
    seq: u64,
    key: u8,
}

/// A freshness statement to make.
#[derive(Debug, Clone)]
struct StatementOp {
    witness: u8,
    about: u8,
    time: u64,
}

/// One step of a test: a sound object, or one with a single bit of it flipped.
#[derive(Debug, Clone)]
enum Op {
    Roster(RosterOp),
    Record(RecordOp),
    Statement(StatementOp),
    Damaged {
        op: Box<Op>,
        part: u8,
        index: usize,
        bit: u8,
    },
}

/// A signed object as it arrives, with the list of an `Update` it arrives in.
#[derive(Debug, Clone)]
enum Object {
    Roster(wire::Signed),
    Record(wire::Signed),
    Statement(wire::Signed),
}

/// What became of an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Changed,
    Unchanged,
    Refused,
}

fn roster_op() -> impl Strategy<Value = RosterOp> {
    let step = prop_oneof![
        1 => Just(Step::Back),
        2 => Just(Step::Same),
        6 => Just(Step::Next),
        1 => Just(Step::Far),
        1 => Just(Step::TooFar),
    ];
    let signer = prop_oneof![3 => Just(0_u8), 2 => Just(1_u8), 1 => Just(2_u8)];
    let authorities = prop_oneof![
        3 => Just(vec![0_u8]),
        2 => Just(vec![0, 1]),
        1 => Just(vec![1, 0]),
        1 => Just(vec![1]),
        1 => Just(vec![0, 1, 2]),
        1 => Just(vec![2, 0]),
    ];
    let members = prop_oneof![3 => Just(0b1111_u8), 1 => 0_u8..16];
    let parts = (
        step,
        signer,
        authorities,
        members,
        0_u8..4,
        any::<bool>(),
        1_u32..=2,
        1_u32..=2,
    );
    parts.prop_map(
        |(step, signer, authorities, members, tweak, spoke, mode, quorum)| RosterOp {
            step,
            signer,
            authorities,
            members,
            tweak,
            spoke,
            mode,
            quorum,
        },
    )
}

fn record_op() -> impl Strategy<Value = RecordOp> {
    let node = 1_u8..=4;
    // Most records are signed by their own node.
    let signer = prop_oneof![4 => Just(0_u8), 1 => 1_u8..=4];
    (node, signer, 0_u64..6, 0_u8..3).prop_map(|(node, signer, seq, key)| RecordOp {
        node,
        signer: if signer == 0 { node } else { signer },
        seq,
        key,
    })
}

fn statement_op() -> impl Strategy<Value = StatementOp> {
    // The hub and the nas are the witnesses of the fixture roster.
    let witness = prop_oneof![2 => Just(HUB), 2 => Just(NAS), 1 => 1_u8..=4];
    (witness, 0_u8..4, 0_u64..(30 * 86_400)).prop_map(|(witness, about, time)| StatementOp {
        witness,
        about,
        time,
    })
}

fn sound_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => roster_op().prop_map(Op::Roster),
        3 => record_op().prop_map(Op::Record),
        2 => statement_op().prop_map(Op::Statement),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    let damaged =
        (sound_op(), 0_u8..3, any::<usize>(), 0_u8..8).prop_map(|(op, part, index, bit)| Op::Damaged {
            op: Box::new(op),
            part,
            index,
            bit,
        });
    prop_oneof![6 => sound_op(), 1 => damaged]
}

/// The WireGuard key that generated records and spokes fight over.
fn spare_key() -> Vec<u8> {
    wg_key(0x6F).public_key().into()
}

/// The roster message a [`RosterOp`] stands for when it meets `state`.
fn roster_message(state: &TrustState, op: &RosterOp) -> wire::Roster {
    let held = state.serial().map(Serial::get).unwrap_or(0);
    let serial = match op.step {
        Step::Back => held.saturating_sub(1).max(1),
        Step::Same => held.max(1),
        Step::Next => held + 1,
        Step::Far => held + STEP,
        Step::TooFar => held + STEP + 1,
    };
    let mut message = mesh_roster(serial);
    message.authorities = authorities(&op.authorities);
    message.writer = format!("hopak 0.1.{}", op.tweak);
    if op.tweak & 1 == 1 {
        message.members[1].min_record_seq = 3;
    }
    if op.tweak & 2 == 2 {
        message.members[3] = member(NAS, "nas", Roles::WITNESS | Roles::RELAY);
    }
    if let Some(params) = message.params.as_mut() {
        (params.freshness_mode, params.freshness_quorum) = (op.mode, op.quorum);
    }
    if op.spoke {
        message.spokes = vec![wire::Spoke {
            node_id: 20,
            name: "phone-stock".into(),
            wg_pub: spare_key(),
            gateway: u32::from(HUB),
            psk_commit: vec![0x33; 32],
            ..Default::default()
        }];
    }
    // A spoke needs its gateway, the hub, which is the first member.
    let keep = op.members | u8::from(op.spoke);
    let mut position = 0;
    message.members.retain(|_| {
        position += 1;
        (keep >> (position - 1)) & 1 == 1
    });
    message
}

/// The signed object an operation stands for when it meets `state`.
fn build(state: &TrustState, op: &Op) -> Object {
    match op {
        Op::Roster(op) => {
            let message = roster_message(state, op);
            Object::Roster(signed_roster(common::authority(op.signer), &message).into_wire())
        }
        Op::Record(op) => {
            let mut message = record_message(op.node, op.seq);
            match op.key {
                0 => {}
                1 => message.next_wg_pub = spare_key(),
                _ => message.wg_pub = spare_key(),
            }
            Object::Record(signed_record(identity(op.signer), &message).into_wire())
        }
        Op::Statement(op) => {
            let serial = state.serial().map(Serial::get).unwrap_or(1);
            let held: Vec<RosterHash> = state
                .rosters_since(Serial::from(serial))
                .map(|roster| roster_hash(roster.object()))
                .collect();
            let unseen = RosterHash::from_bytes([0x33; 32]);
            let (serial, hash) = match op.about {
                0 => (serial, held.first().copied().unwrap_or(unseen)),
                1 => (serial, held.last().copied().unwrap_or(unseen)),
                2 => (serial + 1, unseen),
                _ => (serial, unseen),
            };
            let statement = signed_statement(identity(op.witness), serial, hash, T0 + op.time);
            Object::Statement(statement.into_wire())
        }
        Op::Damaged { op, part, index, bit } => {
            let mut object = build(state, op);
            let (Object::Roster(envelope) | Object::Record(envelope) | Object::Statement(envelope)) =
                &mut object;
            let part = match part {
                0 => &mut envelope.payload,
                1 => &mut envelope.sig,
                _ => &mut envelope.key_id,
            };
            let at = index % part.len();
            part[at] ^= 1 << bit;
            object
        }
    }
}

/// Applies an object as it arrived.
fn apply(state: &mut TrustState, object: &Object) -> Outcome {
    fn outcome<C, E>(result: &Result<Applied<C>, E>) -> Outcome {
        match result {
            Ok(Applied::Changed(_)) => Outcome::Changed,
            Ok(Applied::Unchanged) => Outcome::Unchanged,
            Err(_) => Outcome::Refused,
        }
    }
    match object {
        Object::Roster(envelope) => match Signed::<Roster>::from_wire(envelope.clone()) {
            Ok(signed) => outcome(&state.apply_roster(signed)),
            Err(_) => Outcome::Refused,
        },
        Object::Record(envelope) => match Signed::<NodeRecord>::from_wire(envelope.clone()) {
            Ok(signed) => outcome(&state.apply_record(signed)),
            Err(_) => Outcome::Refused,
        },
        Object::Statement(envelope) => match Signed::<FreshnessStmt>::from_wire(envelope.clone()) {
            Ok(signed) => outcome(&state.apply_freshness(signed)),
            Err(_) => Outcome::Refused,
        },
    }
}

/// A state that met these operations in order.
fn after(ops: &[Op]) -> TrustState {
    let mut state = anchored();
    for op in ops {
        let object = build(&state, op);
        apply(&mut state, &object);
    }
    state
}

/// Every roster a state holds, as stored.
fn rosters(state: &TrustState) -> Vec<wire::Signed> {
    let held = state.rosters_since(Serial::from(0));
    held.map(Verified::to_wire).collect()
}

proptest! {
    // Every object costs a signature and two or three verifications, which an unoptimised build makes
    // slow: the case counts keep the file within some seconds.
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    #[test]
    fn the_serial_never_goes_down_and_only_an_object_that_is_taken_changes_the_state(
        ops in vec(op(), 1..16),
    ) {
        let mut state = anchored();
        for op in &ops {
            let before = state.clone();
            let object = build(&state, op);
            let outcome = apply(&mut state, &object);

            // Rollback protection: no object of any kind lowers the serial.
            let (was, is) = (before.serial(), state.serial());
            prop_assert!(is >= was, "{:?} then {:?}", was, is);
            // An object that was refused, or that the state already held, leaves no trace.
            if outcome == Outcome::Changed {
                prop_assert_ne!(&state, &before);
            } else {
                prop_assert_eq!(&state, &before);
            }
            // An object with one bit flipped fails verification, whatever it was.
            if matches!(op, Op::Damaged { .. }) {
                prop_assert_eq!(outcome, Outcome::Refused);
            }

            // Applying the same object twice changes nothing.
            let once = state.clone();
            let again = apply(&mut state, &object);
            prop_assert_eq!(&state, &once);
            let expected = if outcome == Outcome::Refused { Outcome::Refused } else { Outcome::Unchanged };
            prop_assert_eq!(again, expected);
        }
    }

    #[test]
    fn rosters_with_one_serial_give_one_state_in_either_order(
        prefix in vec(op(), 0..12),
        first in roster_op(),
        second in roster_op(),
        third in proptest::option::of(roster_op()),
    ) {
        let start = after(&prefix);
        // Two or three rosters for the serial after the one the state holds.
        let rivals: Vec<RosterOp> = [Some(first), Some(second), third].into_iter().flatten().collect();
        let objects: Vec<Object> = rivals
            .iter()
            .map(|rival| {
                let next = RosterOp { step: Step::Next, ..rival.clone() };
                build(&start, &Op::Roster(next))
            })
            .collect();

        let (mut forward, mut backward) = (start.clone(), start.clone());
        for object in &objects {
            apply(&mut forward, object);
        }
        for object in objects.iter().rev() {
            apply(&mut backward, object);
        }

        // Which rosters the node holds, and what it makes of them, never depends on the order.
        prop_assert_eq!(rosters(&forward), rosters(&backward));
        prop_assert_eq!(forward.hash(), backward.hash());
        prop_assert_eq!(forward.authorities(), backward.authorities());
        prop_assert_eq!(forward.withheld(), backward.withheld());
        prop_assert_eq!(forward.equivocation(), backward.equivocation());
        // Records and statements follow the rosters, so the whole state is equal too, with one exception:
        // a roster that a higher-ranked one replaced may have cost records while it was in force.
        let one_rank = rivals.iter().all(|rival| rival.signer == rivals[0].signer);
        // What the state saves counts the records it holds out of force too.
        let nothing_to_lose = start.save().records.is_empty() && start.statements().count() == 0;
        if one_rank || nothing_to_lose {
            prop_assert_eq!(&forward, &backward);
        }
    }

    #[test]
    fn a_state_that_is_saved_and_rebuilt_is_the_same_state(ops in vec(op(), 1..24)) {
        let state = after(&ops);
        let saved = state.save();
        let (rebuilt, report) = TrustState::restore(mesh(), state.anchor(), saved.clone());
        prop_assert_eq!(report.refused(), 0, "{:?}", report);
        prop_assert_eq!(&rebuilt, &state);
        prop_assert_eq!(rebuilt.save(), saved);
    }

    #[test]
    fn a_node_that_holds_an_earlier_state_catches_up_from_one_that_is_ahead(
        ops in vec(roster_op().prop_map(Op::Roster), 2..14),
        cut in any::<prop::sample::Index>(),
    ) {
        // The node behind saw a prefix of what the node ahead saw. From the rosters the node ahead keeps,
        // it reaches the same serial, unless what it holds is a roster the node ahead never kept a
        // successor path for; then it is refused and stays where it is, with its serial no lower.
        let ahead = after(&ops);
        let mut behind = after(&ops[..cut.index(ops.len())]);
        let held = behind.serial();
        let since = held.unwrap_or(Serial::from(0));
        let path: Vec<wire::Signed> = ahead.rosters_since(since).map(Verified::to_wire).collect();
        let report = behind.apply_batch(Batch { rosters: path, ..Batch::default() });
        prop_assert!(behind.serial() >= held);
        if report.refused() == 0 {
            prop_assert_eq!(behind.serial(), ahead.serial());
            prop_assert_eq!(behind.hash(), ahead.hash());
            prop_assert_eq!(behind.authorities(), ahead.authorities());
        }
    }

    #[test]
    fn made_up_envelopes_never_change_the_state(
        ops in vec(sound_op(), 0..8),
        kind in 0_u32..7,
        payload in bytes(300),
        signer in 0_usize..6,
        alg in prop_oneof![4 => Just(1_u32), 1 => 0_u32..4],
        sig in vec(any::<u8>(), 64),
    ) {
        let mut state = after(&ops);
        let before = state.clone();
        // The envelope names a key the state may well trust, and carries bytes nobody signed.
        let key_id = match signer {
            0 => common::authority(0).public_key().key_id().into(),
            1 => common::authority(1).public_key().key_id().into(),
            2 => identity(HUB).public_key().key_id().into(),
            3 => identity(NAS).public_key().key_id().into(),
            4 => vec![0x4B; 8],
            _ => Vec::new(),
        };
        let envelope = wire::Signed { kind, payload, key_id, alg, sig };
        let report = state.apply_batch(Batch {
            rosters: vec![envelope.clone()],
            records: vec![envelope.clone()],
            freshness: vec![envelope],
            crls: vec![],
        });
        prop_assert_eq!(report.refused(), 3, "{:?}", report);
        prop_assert!(!report.is_changed());
        prop_assert_eq!(&state, &before);
    }

    #[test]
    fn arbitrary_bytes_decode_to_nothing_the_state_takes(data in bytes(400)) {
        let mut state = after(&[]);
        let first = signed_roster(common::authority(0), &mesh_roster(1));
        prop_assert!(state.apply_roster(first).is_ok());
        let before = state.clone();
        if let Ok(signed) = Signed::<Roster>::decode(&data) {
            prop_assert!(state.apply_roster(signed).is_err());
        }
        if let Ok(signed) = Signed::<NodeRecord>::decode(&data) {
            prop_assert!(state.apply_record(signed).is_err());
        }
        if let Ok(signed) = Signed::<FreshnessStmt>::decode(&data) {
            prop_assert!(state.apply_freshness(signed).is_err());
        }
        prop_assert_eq!(&state, &before);
    }
}
