//! The codec of `Signed` and its four payloads: round trips, hostile bytes, both sides of every size limit,
//! and what happens to fields and numbers this version does not know (DESIGN.md sections 13.1 and 13.2).
#![expect(
    clippy::expect_used,
    clippy::panic_in_result_fn,
    clippy::unwrap_in_result,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::error::Error;

use hopak_proto::signed::{
    self, MAX_FRESHNESS_LEN, MAX_NODE_RECORD_LEN, MAX_REDEMPTION_LEN, MAX_ROSTER_LEN, MAX_SIGNED_LEN, Payload,
};
use hopak_proto::{ObjectError, SignedKind, wire};
use proptest::prelude::*;
use prost::Message;

type TestResult = Result<(), Box<dyn Error>>;

/// A node record as an agent would publish it.
fn record() -> wire::NodeRecord {
    wire::NodeRecord {
        mesh_id: vec![7; 32],
        node_id: 3,
        seq: 1_800_000_000,
        wg_pub: vec![1; 32],
        wg_port: 51_821,
        cap: 1,
        local_endpoints: vec!["192.0.2.10:51821".into(), "[2001:db8::10]:51821".into()],
        issued_at: 1_800_000_000,
        not_after: 1_807_776_000,
        ..Default::default()
    }
}

/// A `Signed` whose encoding is exactly `len` bytes long, by the size of its payload.
fn signed_of_len(len: usize) -> wire::Signed {
    let mut signed = wire::Signed {
        kind: 1,
        payload: Vec::new(),
        key_id: vec![2; 8],
        alg: 1,
        sig: vec![3; 64],
    };
    // Start a little short: the payload's key and length prefix take up to four bytes.
    signed.payload = vec![0xA5; len - signed.encoded_len() - 8];
    while signed.encoded_len() < len {
        signed.payload.push(0xA5);
    }
    assert_eq!(
        signed.encoded_len(),
        len,
        "the payload length prefix did not land on the target"
    );
    signed
}

/// A roster whose encoding is exactly `len` bytes long, by the size of its policy text.
fn roster_of_len(len: usize) -> wire::Roster {
    let mut roster = wire::Roster {
        format: 1,
        mesh_id: vec![7; 32],
        serial: 9,
        ..Default::default()
    };
    // Start a little short: the text's key and length prefix take up to four bytes.
    roster.policy_toml = "#".repeat(len - roster.encoded_len() - 8);
    while roster.encoded_len() < len {
        roster.policy_toml.push('#');
    }
    assert_eq!(roster.encoded_len(), len);
    roster
}

/// A node record whose encoding is exactly `len` bytes long, by the size of one endpoint text.
fn record_of_len(len: usize) -> wire::NodeRecord {
    let mut record = wire::NodeRecord {
        node_id: 3,
        ..Default::default()
    };
    record.local_endpoints = vec!["x".repeat(len - record.encoded_len() - 3)];
    assert_eq!(record.encoded_len(), len);
    record
}

/// A redemption whose encoding is exactly `len` bytes long. The codec does not judge field lengths.
fn redemption_of_len(len: usize) -> wire::Redemption {
    let mut redemption = wire::Redemption {
        node_id: 3,
        ..Default::default()
    };
    redemption.identity_pub = vec![1; len - redemption.encoded_len() - 3];
    assert_eq!(redemption.encoded_len(), len);
    redemption
}

/// A freshness statement whose encoding is exactly `len` bytes long.
fn freshness_of_len(len: usize) -> wire::FreshnessStmt {
    let mut statement = wire::FreshnessStmt {
        serial: 9,
        ..Default::default()
    };
    statement.roster_hash = vec![1; len - statement.encoded_len() - 3];
    assert_eq!(statement.encoded_len(), len);
    statement
}

/// Encodes at the limit, decodes at the limit, and is refused one byte past it in both directions.
fn check_payload_limit<T: Payload + PartialEq + std::fmt::Debug>(at_limit: &T, past_limit: &T) {
    assert_eq!(at_limit.encoded_len(), T::MAX_LEN);
    assert_eq!(past_limit.encoded_len(), T::MAX_LEN + 1);

    let bytes = signed::encode_payload(at_limit).expect("a payload at the limit encodes");
    assert_eq!(bytes.len(), T::MAX_LEN);
    assert_eq!(
        &signed::decode_payload::<T>(&bytes).expect("a payload at the limit decodes"),
        at_limit
    );

    let error = signed::encode_payload(past_limit).unwrap_err();
    let expected = (T::KIND, T::MAX_LEN + 1, T::MAX_LEN);
    assert!(
        matches!(error, ObjectError::PayloadTooLong { kind, len, max } if (kind, len, max) == expected),
        "{error:?}"
    );
    // The bytes are a valid message, so only the length check can refuse them.
    let error = signed::decode_payload::<T>(&past_limit.encode_to_vec()).unwrap_err();
    assert!(
        matches!(error, ObjectError::PayloadTooLong { kind, len, max } if (kind, len, max) == expected),
        "{error:?}"
    );
}

#[test]
fn each_payload_has_the_kind_and_the_limit_of_the_design() {
    assert_eq!(
        (wire::Roster::KIND, wire::Roster::MAX_LEN),
        (SignedKind::Roster, 131_072)
    );
    assert_eq!(
        (wire::NodeRecord::KIND, wire::NodeRecord::MAX_LEN),
        (SignedKind::NodeRecord, 4096)
    );
    assert_eq!(
        (wire::Redemption::KIND, wire::Redemption::MAX_LEN),
        (SignedKind::Redemption, 256)
    );
    assert_eq!(
        (wire::FreshnessStmt::KIND, wire::FreshnessStmt::MAX_LEN),
        (SignedKind::Freshness, 256)
    );
    assert_eq!(
        (
            MAX_ROSTER_LEN,
            MAX_NODE_RECORD_LEN,
            MAX_REDEMPTION_LEN,
            MAX_FRESHNESS_LEN,
            MAX_SIGNED_LEN
        ),
        (131_072, 4096, 256, 256, 136_192)
    );
}

#[test]
fn a_signed_object_encodes_to_the_fields_of_section_13_1() -> TestResult {
    // The bytes are those `protoc --encode` (libprotoc 36.1) writes for the same message.
    let signed = wire::Signed {
        kind: 2,
        payload: vec![0xAA, 0xBB],
        key_id: vec![1, 2],
        alg: 1,
        sig: vec![9],
    };
    // Field 1 varint, field 2 bytes, field 3 bytes, field 4 varint, field 5 bytes.
    let expected = [0x08, 2, 0x12, 2, 0xAA, 0xBB, 0x1A, 2, 1, 2, 0x20, 1, 0x2A, 1, 9];
    assert_eq!(signed::encode(&signed)?, expected);
    assert_eq!(signed::decode(&expected)?, signed);
    Ok(())
}

#[test]
fn a_signed_object_is_accepted_at_its_limit_and_refused_one_byte_past_it() -> TestResult {
    let at_limit = signed_of_len(MAX_SIGNED_LEN);
    let bytes = signed::encode(&at_limit)?;
    assert_eq!(bytes.len(), MAX_SIGNED_LEN);
    assert_eq!(signed::decode(&bytes)?, at_limit);

    let past_limit = signed_of_len(MAX_SIGNED_LEN + 1);
    let error = signed::encode(&past_limit).unwrap_err();
    assert!(
        matches!(error, ObjectError::SignedTooLong { len } if len == MAX_SIGNED_LEN + 1),
        "{error:?}"
    );
    let error = signed::decode(&past_limit.encode_to_vec()).unwrap_err();
    assert!(
        matches!(error, ObjectError::SignedTooLong { len } if len == MAX_SIGNED_LEN + 1),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "signed object is 136193 bytes long, the limit is 136192"
    );
    Ok(())
}

#[test]
fn the_largest_roster_fits_a_signed_object() -> TestResult {
    let payload = signed::encode_payload(&roster_of_len(MAX_ROSTER_LEN))?;
    let signed = wire::Signed {
        kind: 1,
        payload,
        key_id: vec![2; 8],
        alg: 1,
        sig: vec![3; 64],
    };
    let bytes = signed::encode(&signed)?;
    assert!(bytes.len() <= MAX_SIGNED_LEN, "{}", bytes.len());
    assert_eq!(signed::decode(&bytes)?.payload.len(), MAX_ROSTER_LEN);

    // Also fits when signed with a 4691-byte hybrid post-quantum signature (`HybridP256MlDsa87`).
    let pq_signed = wire::Signed {
        kind: 1,
        payload: signed::encode_payload(&roster_of_len(MAX_ROSTER_LEN))?,
        key_id: vec![2; 8],
        alg: 5,
        sig: vec![4; 4691],
    };
    let pq_bytes = signed::encode(&pq_signed)?;
    assert!(pq_bytes.len() <= MAX_SIGNED_LEN, "{}", pq_bytes.len());
    assert_eq!(signed::decode(&pq_bytes)?.sig.len(), 4691);

    // Pre-decode commitment scanner resolves a hybrid authority key from `Roster.authorities` without full
    // message decoding.
    let hyb_auth = hopak_proto::SigPublicKey::hybrid_p256_mldsa87([0x02; 33], &[0x7A; 2592]);
    let scan_roster = wire::Roster {
        format: 1,
        mesh_id: vec![7; 32],
        serial: 1,
        authorities: vec![vec![1; 33], hyb_auth.to_wire()],
        ..Default::default()
    };
    let scan_payload = signed::encode_payload(&scan_roster)?;
    assert_eq!(
        signed::scan_roster_authority_by_commit(&scan_payload, &hyb_auth.commit())?,
        Some(hyb_auth)
    );
    assert_eq!(
        signed::scan_roster_authority_by_commit(
            &scan_payload,
            &hopak_proto::AuthorityKeyCommit::from_bytes([0xEE; 48]),
        )?,
        None
    );
    Ok(())
}

#[test]
fn a_roster_is_accepted_at_128_kib_and_refused_one_byte_past_it() {
    check_payload_limit(&roster_of_len(MAX_ROSTER_LEN), &roster_of_len(MAX_ROSTER_LEN + 1));
}

#[test]
fn a_node_record_is_accepted_at_its_limit_and_refused_one_byte_past_it() {
    check_payload_limit(
        &record_of_len(MAX_NODE_RECORD_LEN),
        &record_of_len(MAX_NODE_RECORD_LEN + 1),
    );
}

#[test]
fn a_redemption_is_accepted_at_its_limit_and_refused_one_byte_past_it() {
    check_payload_limit(
        &redemption_of_len(MAX_REDEMPTION_LEN),
        &redemption_of_len(MAX_REDEMPTION_LEN + 1),
    );
}

#[test]
fn a_freshness_statement_is_accepted_at_its_limit_and_refused_one_byte_past_it() {
    check_payload_limit(
        &freshness_of_len(MAX_FRESHNESS_LEN),
        &freshness_of_len(MAX_FRESHNESS_LEN + 1),
    );
}

#[test]
fn the_length_is_judged_before_the_content() {
    // Bytes that are no message at all: past the limit they are too long, at the limit they are malformed.
    let garbage = vec![0xFF; MAX_SIGNED_LEN + 1];
    let error = signed::decode(&garbage).unwrap_err();
    assert!(matches!(error, ObjectError::SignedTooLong { .. }), "{error:?}");
    let error = signed::decode(&garbage[..MAX_SIGNED_LEN]).unwrap_err();
    assert!(matches!(error, ObjectError::SignedMalformed { .. }), "{error:?}");

    let error = signed::decode_payload::<wire::Redemption>(&garbage[..=MAX_REDEMPTION_LEN]).unwrap_err();
    assert!(
        matches!(
            error,
            ObjectError::PayloadTooLong {
                kind: SignedKind::Redemption,
                ..
            }
        ),
        "{error:?}"
    );
    let error = signed::decode_payload::<wire::Redemption>(&garbage[..MAX_REDEMPTION_LEN]).unwrap_err();
    assert!(
        matches!(
            error,
            ObjectError::PayloadMalformed {
                kind: SignedKind::Redemption,
                ..
            }
        ),
        "{error:?}"
    );
}

#[test]
fn a_malformed_object_reports_what_it_was_and_keeps_the_decoders_cause() {
    // Field 1 as a length-delimited field that runs past the end.
    let error = signed::decode(&[0x0A, 0x05, 1]).unwrap_err();
    assert_eq!(error.to_string(), "signed object is not a valid message");
    let cause = error
        .source()
        .and_then(|source| source.downcast_ref::<prost::DecodeError>());
    assert!(cause.is_some(), "{error:?}");

    let error = signed::decode_payload::<wire::NodeRecord>(&[0x0A, 0x05, 1]).unwrap_err();
    assert_eq!(error.to_string(), "node record payload is not a valid message");
    assert!(error.source().is_some(), "{error:?}");

    let error = signed::decode_payload::<wire::Roster>(&vec![0; MAX_ROSTER_LEN + 1]).unwrap_err();
    assert_eq!(
        error.to_string(),
        "roster payload is 131073 bytes long, the limit is 131072"
    );
    assert!(error.source().is_none(), "{error:?}");
}

#[test]
fn an_empty_input_is_the_message_with_every_field_unset() -> TestResult {
    assert_eq!(signed::decode(&[])?, wire::Signed::default());
    assert_eq!(
        signed::decode_payload::<wire::Roster>(&[])?,
        wire::Roster::default()
    );
    assert_eq!(
        signed::encode_payload(&wire::FreshnessStmt::default())?,
        [0_u8; 0]
    );
    Ok(())
}

#[test]
fn an_unknown_field_is_skipped_and_survives_only_in_the_bytes_as_received() -> TestResult {
    let known = record();
    let mut received = signed::encode_payload(&known)?;
    // A newer writer added field 100, a varint, and field 101, a string.
    received.extend_from_slice(&[0xA0, 0x06, 0x2A, 0xAA, 0x06, 0x03, b'n', b'e', b'w']);
    let as_received = received.clone();

    let decoded: wire::NodeRecord = signed::decode_payload(&received)?;
    assert_eq!(decoded, known, "the fields this version knows are read as before");
    assert_eq!(
        received, as_received,
        "decoding leaves the signed bytes untouched"
    );

    // prost drops what it does not know, so a re-encoding is not what was signed. Storage and forwarding
    // therefore use `received`, and the admin tool refuses to edit a roster for which this differs.
    let reencoded = signed::encode_payload(&decoded)?;
    assert_ne!(reencoded, received);
    assert_eq!(reencoded.len() + 9, received.len());
    Ok(())
}

#[test]
fn an_unknown_field_inside_a_nested_message_is_skipped_too() -> TestResult {
    let member = wire::Member {
        node_id: 3,
        name: "box2".into(),
        roles: 2,
        ..Default::default()
    };
    let mut member_bytes = member.encode_to_vec();
    member_bytes.extend_from_slice(&[0xA0, 0x06, 0x01]);
    // Field 7 of the roster, length-delimited.
    let mut payload = vec![0x3A, u8::try_from(member_bytes.len())?];
    payload.extend_from_slice(&member_bytes);
    let roster: wire::Roster = signed::decode_payload(&payload)?;
    assert_eq!(roster.members, [member]);
    Ok(())
}

#[test]
fn an_unknown_number_is_kept_as_it_arrived_and_fails_only_when_it_is_given_a_meaning() -> TestResult {
    // Kind 9 and algorithm 7 belong to no version: the codec carries them, and the conversion refuses them.
    let signed = wire::Signed {
        kind: 9,
        alg: 7,
        ..Default::default()
    };
    let decoded = signed::decode(&signed::encode(&signed)?)?;
    assert_eq!((decoded.kind, decoded.alg), (9, 7));
    let _err = SignedKind::try_from(decoded.kind).unwrap_err();
    let _err = hopak_proto::SigAlg::try_from(decoded.alg).unwrap_err();

    // The same for a roster's freshness mode and a member's role bits.
    let params = wire::Params {
        freshness_mode: 3,
        ..Default::default()
    };
    let member = wire::Member {
        roles: 64,
        ..Default::default()
    };
    let roster = wire::Roster {
        params: Some(params),
        members: vec![member],
        ..Default::default()
    };
    let decoded: wire::Roster = signed::decode_payload(&signed::encode_payload(&roster)?)?;
    let mode = decoded.params.as_ref().map(|params| params.freshness_mode);
    assert_eq!(mode, Some(3));
    let _err = hopak_proto::FreshnessMode::try_from(3).unwrap_err();
    let _err = hopak_proto::Roles::try_from(decoded.members[0].roles).unwrap_err();
    Ok(())
}

#[test]
fn large_hostile_inputs_decode_or_fail_without_a_panic() {
    for seed in 1..=8_u64 {
        let noise = common::noise(seed, MAX_SIGNED_LEN);
        let _ignored = signed::decode(&noise);
        let _ignored = signed::decode_payload::<wire::Roster>(&noise[..MAX_ROSTER_LEN]);
        let _ignored = signed::decode_payload::<wire::NodeRecord>(&noise[..MAX_NODE_RECORD_LEN]);
    }
    // The cheapest way to make a decoder build much from little: a roster of empty members, two bytes each.
    // It is a valid roster payload at the limit, and decoding it must simply work.
    let empty_members = [0x3A, 0x00].repeat(MAX_ROSTER_LEN / 2);
    let roster: wire::Roster = signed::decode_payload(&empty_members).expect("a valid payload");
    assert_eq!(roster.members.len(), MAX_ROSTER_LEN / 2);
}

#[test]
fn a_number_list_sent_unpacked_comes_back_packed_and_can_be_one_byte_longer() -> TestResult {
    // Field 10, `tombstones`, as a writer that does not pack sends one entry: the key 0x50, then the number.
    let unpacked = [0x50, 0x07];
    let roster: wire::Roster = signed::decode_payload(&unpacked)?;
    assert_eq!(roster.tombstones, [7]);
    // prost writes the list packed: the key 0x52, a length, then the numbers. One entry takes a byte more.
    assert_eq!(signed::encode_payload(&roster)?, [0x52, 0x01, 0x07]);
    // From two entries on, the packed form is no longer.
    let roster: wire::Roster = signed::decode_payload(&[0x50, 0x07, 0x50, 0x08])?;
    assert_eq!(signed::encode_payload(&roster)?, [0x52, 0x02, 0x07, 0x08]);

    // So a payload at the limit can decode and still be refused when it is encoded again. That is an error
    // like any other payload that is too long, which is all the admin tool's re-encoding guard needs.
    let mut at_limit = roster_of_len(MAX_ROSTER_LEN - unpacked.len()).encode_to_vec();
    at_limit.extend_from_slice(&unpacked);
    assert_eq!(at_limit.len(), MAX_ROSTER_LEN);
    let roster: wire::Roster = signed::decode_payload(&at_limit)?;
    assert_eq!(roster.tombstones, [7]);
    let error = signed::encode_payload(&roster).unwrap_err();
    let expected = (SignedKind::Roster, MAX_ROSTER_LEN + 1, MAX_ROSTER_LEN);
    assert!(
        matches!(error, ObjectError::PayloadTooLong { kind, len, max } if (kind, len, max) == expected),
        "{error:?}"
    );
    Ok(())
}

#[test]
fn the_fuzz_seeds_are_valid_objects() -> TestResult {
    let signed = signed::decode(include_bytes!("../fuzz/corpus/signed/signed"))?;
    assert_eq!((signed.kind, signed.payload), (2, vec![0xAA, 0xBB]));
    let roster: wire::Roster = signed::decode_payload(include_bytes!("../fuzz/corpus/signed/roster"))?;
    assert_eq!((roster.serial, roster.members[0].name.as_str()), (9, "box2"));
    Ok(())
}

/// Checks that whatever a decoder accepts is stable: its encoding decodes to the same value, and is within
/// the limit or refused by it.
///
/// A re-encoding drops unknown fields, repeated occurrences and padded numbers, so it is no longer than
/// what arrived. The one exception is a roster's `tombstones` sent unpacked with a single entry: they come
/// back packed and one byte longer. Only an input at the limit can therefore re-encode past it.
fn check_stable<T: Payload + PartialEq + std::fmt::Debug>(bytes: &[u8]) -> Result<(), TestCaseError> {
    match signed::decode_payload::<T>(bytes) {
        Ok(value) => match signed::encode_payload(&value) {
            Ok(again) => {
                prop_assert!(
                    again.len() <= bytes.len() + 1,
                    "{} > {} + 1",
                    again.len(),
                    bytes.len()
                );
                prop_assert_eq!(
                    signed::decode_payload::<T>(&again).expect("an encoding decodes"),
                    value
                );
            }
            Err(ObjectError::PayloadTooLong { kind, len, max }) => {
                prop_assert_eq!((kind, len, max), (T::KIND, T::MAX_LEN + 1, T::MAX_LEN));
                prop_assert_eq!(bytes.len(), T::MAX_LEN);
            }
            Err(other) => prop_assert!(false, "{other:?}"),
        },
        Err(ObjectError::PayloadMalformed { kind, .. }) => {
            prop_assert_eq!(kind, T::KIND);
            prop_assert!(bytes.len() <= T::MAX_LEN);
        }
        Err(ObjectError::PayloadTooLong { kind, len, max }) => {
            prop_assert_eq!((kind, len, max), (T::KIND, bytes.len(), T::MAX_LEN));
            prop_assert!(bytes.len() > T::MAX_LEN);
        }
        Err(other) => prop_assert!(false, "{other:?}"),
    }
    Ok(())
}

proptest! {
    #[test]
    fn a_signed_object_survives_the_codec(signed in common::signed(300)) {
        let bytes = signed::encode(&signed).expect("small enough");
        prop_assert_eq!(bytes.len(), signed.encoded_len());
        prop_assert_eq!(signed::decode(&bytes).expect("an encoding decodes"), signed);
    }

    #[test]
    fn a_roster_survives_the_codec(roster in common::roster()) {
        let bytes = signed::encode_payload(&roster).expect("small enough");
        let decoded = signed::decode_payload::<wire::Roster>(&bytes).expect("an encoding decodes");
        prop_assert_eq!(decoded, roster);
    }

    #[test]
    fn a_node_record_survives_the_codec(record in common::node_record()) {
        let bytes = signed::encode_payload(&record).expect("small enough");
        let decoded = signed::decode_payload::<wire::NodeRecord>(&bytes).expect("an encoding decodes");
        prop_assert_eq!(decoded, record);
    }

    #[test]
    fn a_redemption_survives_the_codec(redemption in common::redemption()) {
        let bytes = signed::encode_payload(&redemption).expect("small enough");
        let decoded = signed::decode_payload::<wire::Redemption>(&bytes).expect("an encoding decodes");
        prop_assert_eq!(decoded, redemption);
    }

    #[test]
    fn a_freshness_statement_survives_the_codec(statement in common::freshness()) {
        let bytes = signed::encode_payload(&statement).expect("small enough");
        let decoded = signed::decode_payload::<wire::FreshnessStmt>(&bytes).expect("an encoding decodes");
        prop_assert_eq!(decoded, statement);
    }

    #[test]
    fn any_bytes_are_a_signed_object_or_an_error(bytes in common::bytes(400)) {
        match signed::decode(&bytes) {
            Ok(signed) => {
                let again = signed::encode(&signed).expect("what decoded within the limit encodes within it");
                prop_assert_eq!(signed::decode(&again).expect("an encoding decodes"), signed);
            }
            Err(ObjectError::SignedMalformed { .. }) => {}
            Err(other) => prop_assert!(false, "{other:?}"),
        }
    }

    #[test]
    fn any_bytes_are_a_payload_or_an_error(bytes in common::bytes(600)) {
        check_stable::<wire::Roster>(&bytes)?;
        check_stable::<wire::NodeRecord>(&bytes)?;
        check_stable::<wire::Redemption>(&bytes)?;
        check_stable::<wire::FreshnessStmt>(&bytes)?;
    }

    #[test]
    fn a_re_encoded_number_list_is_at_most_one_byte_longer(
        fields in proptest::collection::vec(
            (any::<bool>(), proptest::collection::vec(any::<u32>(), 1..4)),
            0..5,
        ),
    ) {
        // `tombstones` in any mix of the two forms a reader must accept: one field per number, key 0x50,
        // and packed runs, key 0x52.
        let mut bytes = Vec::new();
        let mut numbers = Vec::new();
        for (unpacked, run) in fields {
            if unpacked {
                for number in &run {
                    bytes.push(0x50);
                    prost::encoding::encode_varint(u64::from(*number), &mut bytes);
                }
            } else {
                let mut body = Vec::new();
                for number in &run {
                    prost::encoding::encode_varint(u64::from(*number), &mut body);
                }
                bytes.push(0x52);
                prost::encoding::encode_varint(u64::try_from(body.len()).expect("a short run"), &mut bytes);
                bytes.extend_from_slice(&body);
            }
            numbers.extend(run);
        }
        let roster: wire::Roster = signed::decode_payload(&bytes).expect("a valid payload");
        prop_assert_eq!(&roster.tombstones, &numbers);
        let again = signed::encode_payload(&roster).expect("far below the limit");
        prop_assert!(again.len() <= bytes.len() + 1, "{} > {} + 1", again.len(), bytes.len());
        // Only the single unpacked entry grows.
        prop_assert!(again.len() <= bytes.len() || numbers.len() == 1, "{numbers:?}");
        check_stable::<wire::Roster>(&bytes)?;
    }

    #[test]
    fn a_damaged_roster_is_a_roster_or_an_error(
        roster in common::roster(),
        damage in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 1..4),
        cut in any::<proptest::sample::Index>(),
    ) {
        let mut bytes = signed::encode_payload(&roster).expect("small enough");
        if !bytes.is_empty() {
            for (at, value) in damage {
                let at = at.index(bytes.len());
                bytes[at] = value;
            }
            bytes.truncate(cut.index(bytes.len()) + 1);
        }
        check_stable::<wire::Roster>(&bytes)?;
    }

    #[test]
    fn a_damaged_signed_object_is_a_signed_object_or_an_error(
        signed in common::signed(120),
        at in any::<proptest::sample::Index>(),
        value in any::<u8>(),
    ) {
        let mut bytes = signed::encode(&signed).expect("small enough");
        if !bytes.is_empty() {
            let at = at.index(bytes.len());
            bytes[at] = value;
        }
        if let Ok(decoded) = signed::decode(&bytes) {
            prop_assert!(decoded.encoded_len() <= bytes.len());
        }
    }
}
