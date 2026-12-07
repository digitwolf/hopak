//! Signed objects through the public interface: what verifies, every way an envelope is refused, and the
//! order of the checks.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::unwrap_in_result,
    reason = "workspace member integration test"
)]

mod common;

use common::{TestResult, authority_key, credential_key, identity_key, mesh, other_mesh, raw_signed, wg_key};
use hopak_proto::signed::{self, MAX_SIGNED_LEN, Validated, encode_payload};
use hopak_proto::{
    FreshnessStmt, KeyId, NodeRecord, ObjectError, Redemption, Roster, SigAlg, SigPublicKey, SignedKind,
    ValidationError, ValueError, wire,
};
use hopak_trust::{KeyError, Signed, SignedError, Verified, roster_hash};
use proptest::prelude::*;

/// The private bytes of the key that signs in these tests, and the key.
const SEED: [u8; 32] = [0xA1; 32];

fn signer_public() -> SigPublicKey {
    identity_key(0xA1).public_key()
}

/// A freshness statement for the fixture mesh, signed by the fixture key.
fn signed_freshness() -> wire::Signed {
    identity_key(0xA1).sign(&common::freshness(mesh())).into_wire()
}

/// Verifies an envelope as a freshness statement of the fixture mesh under the fixture key.
fn verify_freshness(envelope: wire::Signed) -> Result<Verified<FreshnessStmt>, SignedError> {
    Signed::<FreshnessStmt>::from_wire(envelope)?.verify(mesh(), signer_public())
}

// What verifies.

/// Sends, receives and verifies one object that `key` signed as `sent`, and checks what the result says.
/// The fixture key signs in each of its three roles; the bytes are the same.
fn round_trip<T: Validated + Clone + PartialEq + std::fmt::Debug>(
    object: &T,
    sent: Signed<T>,
    key: &SigPublicKey,
) -> TestResult {
    let sent = sent.into_wire();
    assert_eq!(sent.kind, u32::from(T::KIND));
    assert_eq!(sent.payload, object.payload());
    assert_eq!(sent.key_id, key.key_id().as_bytes());
    assert_eq!(sent.alg, 1);
    assert_eq!(sent.sig.len(), 64);

    let arrived = Signed::<T>::from_wire(sent.clone())?;
    assert_eq!(arrived.key_id(), key.key_id());
    assert_eq!(arrived.alg(), SigAlg::Ed25519);
    let verified = arrived.verify(mesh(), key.clone())?;
    assert_eq!(verified.object(), object);
    assert_eq!(verified.signer(), *key);
    // What is stored and forwarded is what arrived, and it verifies again after a trip through the store.
    assert_eq!(verified.to_wire(), sent);
    let stored = verified.encode()?;
    assert_eq!(stored, signed::encode(&sent)?);
    let reloaded = Signed::<T>::decode(&stored)?.verify(mesh(), key.clone())?;
    assert_eq!(reloaded, verified);
    Ok(())
}

#[test]
fn each_kind_of_object_verifies_against_its_signer() -> TestResult {
    let key = signer_public();
    let roster = common::roster(mesh(), &authority_key(0xA1), &identity_key(0xB1));
    round_trip(&roster, authority_key(0xA1).sign(&roster), &key)?;
    let record = common::record(mesh(), &wg_key(0x51));
    round_trip(&record, identity_key(0xA1).sign(&record), &key)?;
    let redemption = common::redemption(mesh(), &identity_key(0xB4));
    round_trip(&redemption, credential_key(0xA1).sign(&redemption), &key)?;
    let statement = common::freshness(mesh());
    round_trip(&statement, identity_key(0xA1).sign(&statement), &key)
}

#[test]
fn signing_is_deterministic_and_leaves_the_object_as_it_was() {
    let statement = common::freshness(mesh());
    let first = identity_key(0xA1).sign(&statement).into_wire();
    let second = identity_key(0xA1).sign(&statement).into_wire();
    assert_eq!(first, second);
    assert_ne!(first.sig, identity_key(0xA2).sign(&statement).into_wire().sig);
}

#[test]
fn fields_this_version_does_not_know_stay_in_the_bytes_that_are_forwarded() -> TestResult {
    // A statement from a newer writer: field 15, which this version skips, follows the known fields.
    let mut payload = encode_payload(&common::freshness_message(mesh()))?;
    payload.extend([0x78, 0x2A]);
    let sent = raw_signed(&SEED, SignedKind::Freshness, mesh(), &payload);

    let verified = verify_freshness(sent.clone())?;
    assert_eq!(verified.object().payload(), payload);
    assert_eq!(verified.to_wire(), sent);
    assert_eq!(verified.to_wire().payload.last(), Some(&0x2A));
    Ok(())
}

#[test]
fn one_roster_signed_by_two_authorities_has_one_hash() -> TestResult {
    let (first, second) = (authority_key(0xA1), authority_key(0xA2));
    let message = common::roster_message(
        mesh(),
        &[first.public_key(), second.public_key()],
        &identity_key(0xB1).public_key(),
    );
    let roster = Roster::from_payload(encode_payload(&message)?)?;
    let by_first = first.sign(&roster).verify(mesh(), first.public_key())?;
    let by_second = second.sign(&roster).verify(mesh(), second.public_key())?;
    assert_ne!(by_first, by_second);
    assert_ne!(by_first.signer(), by_second.signer());
    assert_eq!(roster_hash(by_first.object()), roster_hash(by_second.object()));
    // The signer the envelope names is found in the roster by its key id, with its rank.
    let named = Signed::<Roster>::from_wire(by_second.to_wire())?.key_id();
    assert_eq!(roster.authority(named), Some((1, second.public_key())));
    Ok(())
}

#[test]
fn debug_of_an_envelope_shows_its_size_and_not_its_payload() -> TestResult {
    let arrived = Signed::<FreshnessStmt>::from_wire(signed_freshness())?;
    let key_id = signer_public().key_id();
    assert_eq!(
        format!("{arrived:?}"),
        format!(
            "Signed {{ kind: Freshness, key_id: KeyId({key_id}), alg: Ed25519, payload: <76 bytes>, .. }}"
        )
    );
    Ok(())
}

// How an envelope is refused before anything is verified.

#[test]
fn an_envelope_of_another_kind_is_refused() {
    // A node record where a roster is expected, the hello's kind, and a kind no version knows.
    for got in [2, 5, 0, 9, u32::MAX] {
        let envelope = wire::Signed {
            kind: got,
            ..signed_freshness()
        };
        let error = Signed::<Roster>::from_wire(envelope).expect_err("not a roster");
        let SignedError::Kind { expected, got: found } = error else {
            panic!("{error:?}")
        };
        assert_eq!((expected, found), (SignedKind::Roster, got));
    }
    let record = identity_key(0xA1)
        .sign(&common::record(mesh(), &wg_key(0x51)))
        .into_wire();
    let error = Signed::<Roster>::from_wire(record).expect_err("a record is no roster");
    assert_eq!(error.to_string(), "signed object has kind 2, expected 1 (roster)");
}

#[test]
fn a_payload_over_the_limit_of_its_kind_is_refused_unread() {
    // 257 bytes where a freshness statement has at most 256; the roster's limit is 128 KiB.
    let envelope = wire::Signed {
        payload: vec![0; 257],
        ..signed_freshness()
    };
    let error = Signed::<FreshnessStmt>::from_wire(envelope).expect_err("too long");
    let SignedError::Decode(ObjectError::PayloadTooLong { kind, len, max }) = error else {
        panic!("{error:?}")
    };
    assert_eq!((kind, len, max), (SignedKind::Freshness, 257, 256));

    let limits = [
        (SignedKind::Roster, signed::MAX_ROSTER_LEN),
        (SignedKind::NodeRecord, signed::MAX_NODE_RECORD_LEN),
        (SignedKind::Redemption, signed::MAX_REDEMPTION_LEN),
        (SignedKind::Freshness, signed::MAX_FRESHNESS_LEN),
    ];
    for (kind, max) in limits {
        let envelope = |len: usize| wire::Signed {
            kind: u32::from(kind),
            payload: vec![0; len],
            ..signed_freshness()
        };
        let (at, over) = (envelope(max), envelope(max + 1));
        let (at, over) = match kind {
            SignedKind::Roster => (
                Signed::<Roster>::from_wire(at).map(drop),
                Signed::<Roster>::from_wire(over).map(drop),
            ),
            SignedKind::NodeRecord => (
                Signed::<NodeRecord>::from_wire(at).map(drop),
                Signed::<NodeRecord>::from_wire(over).map(drop),
            ),
            SignedKind::Redemption => (
                Signed::<Redemption>::from_wire(at).map(drop),
                Signed::<Redemption>::from_wire(over).map(drop),
            ),
            SignedKind::Freshness => (
                Signed::<FreshnessStmt>::from_wire(at).map(drop),
                Signed::<FreshnessStmt>::from_wire(over).map(drop),
            ),
            SignedKind::Crl => (
                Signed::<hopak_proto::RevocationList>::from_wire(at).map(drop),
                Signed::<hopak_proto::RevocationList>::from_wire(over).map(drop),
            ),
            SignedKind::Hello => panic!("no envelope has the hello's kind"),
        };
        assert!(at.is_ok(), "{kind}: a payload at the limit is typed: {at:?}");
        assert!(
            matches!(over, Err(SignedError::Decode(ObjectError::PayloadTooLong { .. }))),
            "{kind}: {over:?}"
        );
    }
}

#[test]
fn an_envelope_field_of_the_wrong_shape_is_refused() {
    let refused = |envelope: wire::Signed| {
        let error = Signed::<FreshnessStmt>::from_wire(envelope).expect_err("a bad envelope");
        let SignedError::Envelope { kind, field, error } = error else {
            panic!("{error:?}")
        };
        assert_eq!(kind, SignedKind::Freshness);
        (field, error)
    };
    for alg in [0, 6, 255, u32::MAX] {
        let envelope = wire::Signed {
            alg,
            ..signed_freshness()
        };
        let unknown = ValueError::Unknown {
            what: "signature algorithm",
            got: alg,
        };
        assert_eq!(refused(envelope), ("alg", unknown));
    }
    for len in [0, 7, 9, 32] {
        let envelope = wire::Signed {
            key_id: vec![0x4B; len],
            ..signed_freshness()
        };
        let wrong = ValueError::Length {
            what: "key id",
            expected: 8,
            got: len,
        };
        assert_eq!(refused(envelope), ("key_id", wrong));
    }
    for len in [0, 63, 65, 128] {
        let envelope = wire::Signed {
            sig: vec![0x51; len],
            ..signed_freshness()
        };
        let wrong = ValueError::Length {
            what: "signature",
            expected: 64,
            got: len,
        };
        assert_eq!(refused(envelope), ("sig", wrong));
    }
    let envelope = wire::Signed {
        sig: vec![0x51; 63],
        ..signed_freshness()
    };
    let error = Signed::<FreshnessStmt>::from_wire(envelope).expect_err("a short signature");
    assert_eq!(
        error.to_string(),
        "signed freshness statement: sig: signature is 63 bytes long, expected 64"
    );
}

#[test]
fn bytes_that_are_no_signed_message_are_refused() {
    let error = Signed::<Roster>::decode(&[0xFF; 12]).expect_err("no message");
    assert!(
        matches!(error, SignedError::Decode(ObjectError::SignedMalformed { .. })),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "signed object is not a valid message");

    let error = Signed::<Roster>::decode(&vec![0; MAX_SIGNED_LEN + 1]).expect_err("too long");
    let SignedError::Decode(ObjectError::SignedTooLong { len }) = error else {
        panic!("{error:?}")
    };
    assert_eq!(len, MAX_SIGNED_LEN + 1);

    // The empty message is a `Signed` with every field at its default: kind 0.
    let error = Signed::<Roster>::decode(&[]).expect_err("kind 0");
    assert!(matches!(error, SignedError::Kind { got: 0, .. }), "{error:?}");
}

// How verification fails.

#[test]
fn a_key_other_than_the_one_the_envelope_names_is_refused() -> TestResult {
    let other = identity_key(0xA2).public_key();
    let error = Signed::<FreshnessStmt>::from_wire(signed_freshness())?
        .verify(mesh(), other.clone())
        .expect_err("another key");
    let SignedError::KeyId { kind, named, offered } = &error else {
        panic!("{error:?}")
    };
    assert_eq!(
        (*kind, *named, *offered),
        (SignedKind::Freshness, signer_public().key_id(), other.key_id())
    );
    assert_eq!(
        error.to_string(),
        format!(
            "freshness statement names key {} as its signer and was checked against key {}",
            signer_public().key_id(),
            other.key_id()
        )
    );
    Ok(())
}

#[test]
fn an_envelope_that_names_another_key_than_its_signer_is_refused() {
    // The signature is the signer's own and the envelope claims another key id. The key that is offered
    // is the true signer's, so only the comparison of the two ids stands in the way.
    let claimed = KeyId::from_bytes([0x4B; 8]);
    let envelope = wire::Signed {
        key_id: claimed.into(),
        ..signed_freshness()
    };
    let error = verify_freshness(envelope).expect_err("the envelope names another key");
    let SignedError::KeyId { named, offered, .. } = error else {
        panic!("{error:?}")
    };
    assert_eq!((named, offered), (claimed, signer_public().key_id()));
}

#[test]
fn a_key_that_is_no_point_is_refused() -> TestResult {
    // y = 2 is on no point of the curve.
    let mut encoded = [0_u8; 32];
    encoded[0] = 2;
    let key = SigPublicKey::ed25519(encoded);
    let envelope = wire::Signed {
        key_id: key.key_id().into(),
        ..signed_freshness()
    };
    let error = Signed::<FreshnessStmt>::from_wire(envelope)?
        .verify(mesh(), key.clone())
        .expect_err("no point");
    let SignedError::Key { kind, source } = &error else {
        panic!("{error:?}")
    };
    assert_eq!(
        (*kind, *source),
        (
            SignedKind::Freshness,
            KeyError::NotAPoint { key_id: key.key_id() }
        )
    );
    assert_eq!(error.to_string(), "freshness statement cannot be verified");
    let cause = std::error::Error::source(&error).expect("the key error is the cause");
    assert_eq!(
        cause.to_string(),
        format!("signature key {} is not a point of the curve", key.key_id())
    );
    Ok(())
}

#[test]
fn a_signature_does_not_carry_over_to_another_mesh() {
    let error = Signed::<FreshnessStmt>::from_wire(signed_freshness())
        .expect("a well-formed envelope")
        .verify(other_mesh(), signer_public())
        .expect_err("the signature binds the mesh");
    let SignedError::Signature { kind, key_id } = &error else {
        panic!("{error:?}")
    };
    assert_eq!(
        (*kind, *key_id),
        (SignedKind::Freshness, signer_public().key_id())
    );
    assert_eq!(
        error.to_string(),
        format!(
            "freshness statement signature does not verify under key {}",
            signer_public().key_id()
        )
    );
}

#[test]
fn a_signature_does_not_carry_over_to_another_kind() -> TestResult {
    // The kind is a byte of the signing input, so an envelope that is relabelled no longer verifies, and
    // it is refused for its signature before anyone asks whether the payload fits the new kind.
    let payload = encode_payload(&common::freshness_message(mesh()))?;
    let sent = raw_signed(&SEED, SignedKind::Freshness, mesh(), &payload);
    verify_freshness(sent.clone())?;
    for kind in [1, 2, 3] {
        let relabelled = wire::Signed { kind, ..sent.clone() };
        let error = match kind {
            1 => Signed::<Roster>::from_wire(relabelled)?
                .verify(mesh(), signer_public())
                .map(drop),
            2 => Signed::<NodeRecord>::from_wire(relabelled)?
                .verify(mesh(), signer_public())
                .map(drop),
            _ => Signed::<Redemption>::from_wire(relabelled)?
                .verify(mesh(), signer_public())
                .map(drop),
        }
        .expect_err("signed as a freshness statement");
        assert!(matches!(error, SignedError::Signature { .. }), "{error:?}");
    }
    Ok(())
}

// Verified before decoded.

#[test]
fn a_bad_signature_is_reported_before_the_payload_is_looked_at() {
    // Neither the payload nor the signature is any good. Were the payload decoded first, the error would
    // be about the payload.
    for payload in [vec![0xFF; 40], Vec::new(), vec![0x08, 0x02]] {
        let envelope = wire::Signed {
            payload,
            ..signed_freshness()
        };
        let error = verify_freshness(envelope.clone()).expect_err("the signature is of other bytes");
        assert!(matches!(error, SignedError::Signature { .. }), "{error:?}");

        // The same bytes as a roster of an unknown format: still the signature, not "upgrade required".
        let as_roster = wire::Signed { kind: 1, ..envelope };
        let error = Signed::<Roster>::from_wire(as_roster)
            .expect("a well-formed envelope")
            .verify(mesh(), signer_public())
            .expect_err("the signature is of other bytes");
        assert!(matches!(error, SignedError::Signature { .. }), "{error:?}");
    }
}

#[test]
fn a_signed_payload_that_is_no_valid_object_is_refused_as_the_signers_fault() {
    // The signature is good, so now the payload is read, and it is not a freshness statement.
    let sent = raw_signed(&SEED, SignedKind::Freshness, mesh(), &[0xFF; 40]);
    let error = verify_freshness(sent).expect_err("no statement");
    let SignedError::Invalid { kind, key_id, source } = &error else {
        panic!("{error:?}")
    };
    assert_eq!(
        (*kind, *key_id),
        (SignedKind::Freshness, signer_public().key_id())
    );
    assert!(matches!(**source, ValidationError::Decode(_)), "{source:?}");
    assert_eq!(
        error.to_string(),
        format!(
            "freshness statement signed by key {} is not a valid object",
            signer_public().key_id()
        )
    );

    // A statement that decodes and breaks a rule: serial 0.
    let mut message = common::freshness_message(mesh());
    message.serial = 0;
    let payload = encode_payload(&message).expect("a statement is short");
    let error =
        verify_freshness(raw_signed(&SEED, SignedKind::Freshness, mesh(), &payload)).expect_err("serial 0");
    let SignedError::Invalid { source, .. } = &error else {
        panic!("{error:?}")
    };
    assert_eq!(
        source.to_string(),
        "invalid freshness statement: serial is absent or zero"
    );
}

#[test]
fn a_roster_of_a_newer_format_reads_as_such_only_once_its_signature_holds() -> TestResult {
    // Format 7, signed by an authority: the node keeps its last roster and reports that an upgrade is
    // required (DESIGN.md section 3.2).
    let mut message = common::roster_message(mesh(), &[signer_public()], &identity_key(0xB1).public_key());
    message.format = 7;
    let payload = encode_payload(&message)?;
    let sent = raw_signed(&SEED, SignedKind::Roster, mesh(), &payload);

    let error = Signed::<Roster>::from_wire(sent.clone())?
        .verify(mesh(), signer_public())
        .expect_err("format 7");
    let SignedError::Invalid { source, .. } = error else {
        panic!("{error:?}")
    };
    assert!(
        matches!(*source, ValidationError::UnknownFormat { got: 7 }),
        "{source:?}"
    );

    // The same roster with one bit of its signature flipped is a bad signature and nothing more: nobody
    // can make a node report "upgrade required" without an authority's key.
    let mut forged = sent;
    forged.sig[10] ^= 0x01;
    let error = Signed::<Roster>::from_wire(forged)?
        .verify(mesh(), signer_public())
        .expect_err("a forged signature");
    assert!(matches!(error, SignedError::Signature { .. }), "{error:?}");
    Ok(())
}

#[test]
fn a_payload_that_names_another_mesh_than_it_was_signed_for_is_refused() {
    // The signing input binds the fixture mesh and the statement inside says another one. No honest
    // signer makes this: `sign` takes the mesh from the object.
    let payload = encode_payload(&common::freshness_message(other_mesh())).expect("a statement is short");
    let sent = raw_signed(&SEED, SignedKind::Freshness, mesh(), &payload);
    let error = verify_freshness(sent).expect_err("two meshes");
    let SignedError::Mesh {
        kind,
        key_id,
        expected,
        got,
    } = &error
    else {
        panic!("{error:?}")
    };
    assert_eq!(
        (*kind, *key_id, *expected, *got),
        (
            SignedKind::Freshness,
            signer_public().key_id(),
            mesh(),
            other_mesh()
        )
    );
    assert_eq!(
        error.to_string(),
        format!(
            "freshness statement signed by key {} for mesh {} names mesh {}",
            signer_public().key_id(),
            mesh(),
            other_mesh()
        )
    );
}

/// Signs the payload of an object of another mesh for the fixture mesh, with a good signature, and checks
/// that the result is refused for naming the other mesh.
fn refused_for_its_mesh<T: Validated + std::fmt::Debug>(of_other_mesh: &T) {
    let sent = raw_signed(&SEED, T::KIND, mesh(), of_other_mesh.payload());
    let error = Signed::<T>::from_wire(sent)
        .expect("a well-formed envelope")
        .verify(mesh(), signer_public())
        .expect_err("two meshes");
    let SignedError::Mesh {
        kind, expected, got, ..
    } = error
    else {
        panic!("{}: {error:?}", T::KIND)
    };
    assert_eq!((kind, expected, got), (T::KIND, mesh(), other_mesh()));
}

#[test]
fn every_kind_of_object_is_held_to_the_mesh_it_was_signed_for() {
    // The roster matters most: it is the object that tells a node which mesh it is in.
    refused_for_its_mesh(&common::roster(
        other_mesh(),
        &authority_key(0xA1),
        &identity_key(0xB1),
    ));
    refused_for_its_mesh(&common::record(other_mesh(), &wg_key(0x51)));
    refused_for_its_mesh(&common::redemption(other_mesh(), &identity_key(0xB4)));
    refused_for_its_mesh(&common::freshness(other_mesh()));
}

#[test]
fn an_error_about_the_algorithm_names_both_algorithms() {
    // Version one has a single algorithm, so no envelope reaches this error yet. Its text is pinned here.
    let key_id = signer_public().key_id();
    let error = SignedError::Alg {
        kind: SignedKind::NodeRecord,
        key_id,
        stated: SigAlg::Ed25519,
        key: SigAlg::Ed25519,
    };
    assert_eq!(
        error.to_string(),
        format!("node record is signed with Ed25519 and key {key_id} is a key of Ed25519")
    );
}

#[test]
fn no_error_shows_the_payload_or_the_signature() {
    // A payload and a signature of bytes that stand out in any rendering.
    let marked = wire::Signed {
        payload: vec![0xD7; 40],
        sig: vec![0xC3; 64],
        ..signed_freshness()
    };
    let unsigned = verify_freshness(marked).expect_err("a made-up signature");
    let invalid = verify_freshness(raw_signed(&SEED, SignedKind::Freshness, mesh(), &[0xD7; 40]))
        .expect_err("no statement");
    for error in [unsigned, invalid] {
        let cause = std::error::Error::source(&error)
            .map(ToString::to_string)
            .unwrap_or_default();
        for text in [error.to_string(), format!("{error:?}"), cause] {
            for marker in ["D7D7", "d7d7", "215, 215", "C3C3", "c3c3", "195, 195"] {
                assert!(!text.contains(marker), "{text}");
            }
        }
    }
}

// Properties.

/// An envelope with arbitrary fields, biased towards the values that pass a check.
fn any_envelope() -> impl Strategy<Value = wire::Signed> {
    let kind = prop_oneof![1_u32..=5, any::<u32>()];
    let alg = prop_oneof![Just(1_u32), any::<u32>()];
    let key_id = prop_oneof![common::bytes(12), any::<[u8; 8]>().prop_map(Vec::from)];
    let sig = prop_oneof![common::bytes(70), any::<[u8; 64]>().prop_map(Vec::from)];
    (kind, common::bytes(300), key_id, alg, sig).prop_map(|(kind, payload, key_id, alg, sig)| wire::Signed {
        kind,
        payload,
        key_id,
        alg,
        sig,
    })
}

/// Types an arbitrary envelope as `T` and compares the outcome with the rules written out again.
fn check_typing<T: Validated>(envelope: &wire::Signed, max: usize) -> Result<(), TestCaseError> {
    let outcome = Signed::<T>::from_wire(envelope.clone());
    // The encoded form, as a store holds it, is judged as the message is.
    let encoded = signed::encode(envelope).expect("the envelope is far below the limit");
    prop_assert_eq!(Signed::<T>::decode(&encoded).is_ok(), outcome.is_ok());
    if envelope.kind != u32::from(T::KIND) {
        prop_assert!(matches!(outcome, Err(SignedError::Kind { .. })), "{outcome:?}");
    } else if envelope.payload.len() > max {
        let too_long = matches!(
            outcome,
            Err(SignedError::Decode(ObjectError::PayloadTooLong { .. }))
        );
        prop_assert!(too_long, "{outcome:?}");
    } else if let Ok(alg) = SigAlg::try_from(envelope.alg) {
        if envelope.key_id.len() != 8 {
            let refused = matches!(outcome, Err(SignedError::Envelope { field: "key_id", .. }));
            prop_assert!(refused, "{outcome:?}");
        } else if envelope.sig.len() != alg.sig_len() {
            let refused = matches!(outcome, Err(SignedError::Envelope { field: "sig", .. }));
            prop_assert!(refused, "{outcome:?}");
        } else {
            let typed = outcome.map_err(|error| TestCaseError::fail(format!("{error:?}")))?;
            let key_id = typed.key_id();
            prop_assert_eq!(key_id.as_bytes().as_slice(), envelope.key_id.as_slice());
            // Nothing is lost between the message and the typed envelope.
            prop_assert_eq!(&typed.into_wire(), envelope);
        }
    } else {
        let refused = matches!(outcome, Err(SignedError::Envelope { field: "alg", .. }));
        prop_assert!(refused, "{outcome:?}");
    }
    Ok(())
}

proptest! {
    #[test]
    fn any_bytes_decode_as_an_envelope_or_fail_without_a_panic(bytes in common::bytes(600)) {
        let roster = Signed::<Roster>::decode(&bytes);
        let record = Signed::<NodeRecord>::decode(&bytes);
        let redemption = Signed::<Redemption>::decode(&bytes);
        let freshness = Signed::<FreshnessStmt>::decode(&bytes);
        // An envelope has one kind, so the same bytes are an envelope of one object at most.
        let typed = [roster.is_ok(), record.is_ok(), redemption.is_ok(), freshness.is_ok()];
        prop_assert!(typed.iter().filter(|ok| **ok).count() <= 1, "{typed:?}");
        if let Ok(envelope) = freshness {
            // What was typed is what the codec decoded, and it does not verify: nobody signed it.
            let decoded = signed::decode(&bytes).expect("the typed envelope was decoded from these bytes");
            let key_id = envelope.key_id();
            prop_assert_eq!(decoded.key_id.as_slice(), key_id.as_bytes().as_slice());
            let key = SigPublicKey::ed25519([0x11; 32]);
            prop_assert!(envelope.verify(mesh(), key).is_err());
        }
    }

    #[test]
    fn an_envelope_is_typed_exactly_when_every_field_fits(envelope in any_envelope()) {
        check_typing::<Roster>(&envelope, signed::MAX_ROSTER_LEN)?;
        check_typing::<NodeRecord>(&envelope, signed::MAX_NODE_RECORD_LEN)?;
        check_typing::<Redemption>(&envelope, signed::MAX_REDEMPTION_LEN)?;
        check_typing::<FreshnessStmt>(&envelope, signed::MAX_FRESHNESS_LEN)?;
    }

    #[test]
    fn what_any_key_signs_verifies_for_its_mesh_and_key_alone(
        seed in any::<[u8; 32]>(),
        (mesh, statement) in common::any_freshness(),
        other_seed in any::<[u8; 32]>(),
    ) {
        let key = hopak_trust::IdentitySecretKey::from_bytes(&seed);
        let sent = key.sign(&statement).into_wire();
        // The crate's signing input is the one the tests build by hand.
        prop_assert_eq!(&sent, &raw_signed(&seed, SignedKind::Freshness, mesh, statement.payload()));

        let verified = Signed::<FreshnessStmt>::from_wire(sent.clone())?.verify(mesh, key.public_key())?;
        prop_assert_eq!(verified.object(), &statement);
        prop_assert_eq!(verified.signer(), key.public_key());

        if other_seed != seed {
            let other = hopak_trust::IdentitySecretKey::from_bytes(&other_seed).public_key();
            let outcome = Signed::<FreshnessStmt>::from_wire(sent.clone())?.verify(mesh, other);
            prop_assert!(matches!(outcome, Err(SignedError::KeyId { .. })), "{outcome:?}");
        }
        if mesh != other_mesh() {
            let outcome = Signed::<FreshnessStmt>::from_wire(sent)?.verify(other_mesh(), key.public_key());
            prop_assert!(matches!(outcome, Err(SignedError::Signature { .. })), "{outcome:?}");
        }
    }

    #[test]
    fn one_changed_bit_anywhere_makes_verification_fail(
        (mesh, statement) in common::any_freshness(),
        part in 0_usize..4,
        position in any::<prop::sample::Index>(),
        bit in 0_u8..8,
    ) {
        let key = identity_key(0xA1);
        let mut sent = key.sign(&statement).into_wire();
        let mut mesh_bytes = *mesh.as_bytes();
        let field: &mut [u8] = match part {
            0 => &mut sent.payload,
            1 => &mut sent.sig,
            2 => &mut sent.key_id,
            _ => &mut mesh_bytes,
        };
        let index = position.index(field.len());
        field[index] ^= 1 << bit;

        let checked_for = hopak_proto::MeshId::from_bytes(mesh_bytes);
        let outcome = Signed::<FreshnessStmt>::from_wire(sent)?.verify(checked_for, key.public_key());
        match part {
            // A changed key id no longer names the key.
            2 => prop_assert!(matches!(outcome, Err(SignedError::KeyId { .. })), "{outcome:?}"),
            // Everything else is under the signature, and is refused before the payload is read.
            _ => prop_assert!(matches!(outcome, Err(SignedError::Signature { .. })), "{outcome:?}"),
        }
    }
}
