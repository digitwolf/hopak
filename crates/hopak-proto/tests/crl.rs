//! Validation and lifecycle tests for mesh CRLs (`RevocationList`) and periodic key rotation
//! (`KEY_ROTATION_SECS`, `KEY_MAX_LIFETIME_SECS`, `KeyLifecycle`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration tests may panic on assertion failures"
)]

use hopak_proto::signed::encode_payload;
use hopak_proto::{
    CrlNumber, KEY_MAX_LIFETIME_SECS, KEY_ROTATION_SECS, KeyId, KeyLifecycle, MAX_CRL_ENTRIES,
    MAX_CRL_VALIDITY_SECS, MeshId, NodeId, NodeRecord, RevocationList, RevocationReason, RevocationTarget,
    RevocationTargetKind, Rule, ValidationError, WallTime, WgPublicKey, wire,
};

const T0: u64 = 1_800_000_000;
const MESH: [u8; 32] = [0x4D; 32];

fn base_crl() -> wire::RevocationList {
    wire::RevocationList {
        format: RevocationList::FORMAT,
        mesh_id: MESH.to_vec(),
        crl_number: 1,
        issued_at: T0,
        next_update: T0 + 30 * 86_400,
        entries: vec![
            wire::RevocationEntry {
                target_kind: u32::from(RevocationTargetKind::WgKey),
                target: vec![0xAA; 32],
                revoked_at: T0,
                reason: u32::from(RevocationReason::KeyCompromise),
                node_id: 2,
            },
            wire::RevocationEntry {
                target_kind: u32::from(RevocationTargetKind::SigKeyId),
                target: vec![0xBB; 8],
                revoked_at: T0,
                reason: u32::from(RevocationReason::Superseded),
                node_id: 3,
            },
            wire::RevocationEntry {
                target_kind: u32::from(RevocationTargetKind::CertSerial),
                target: vec![0x01, 0x23, 0x45, 0x67],
                revoked_at: T0,
                reason: u32::from(RevocationReason::CessationOfOperation),
                node_id: 0,
            },
        ],
    }
}

#[test]
fn valid_crl_roundtrips_and_answers_lookups() {
    let bytes = encode_payload(&base_crl()).unwrap();
    let crl = RevocationList::from_payload(bytes.clone()).unwrap();
    assert_eq!(crl.payload(), bytes.as_slice());
    assert_eq!(crl.mesh_id(), MeshId::from_bytes(MESH));
    assert_eq!(crl.crl_number(), CrlNumber::from(1));
    assert_eq!(crl.issued_at(), WallTime::from(T0));
    assert_eq!(crl.next_update(), WallTime::from(T0 + 30 * 86_400));
    assert!(!crl.is_stale(WallTime::from(T0 + 30 * 86_400 - 1)));
    assert!(crl.is_stale(WallTime::from(T0 + 30 * 86_400)));
    assert_eq!(crl.entries().len(), 3);

    let wg = WgPublicKey::from_bytes([0xAA; 32]);
    assert!(crl.is_wg_key_revoked(wg));
    assert!(!crl.is_wg_key_revoked(WgPublicKey::from_bytes([0xAB; 32])));
    assert_eq!(
        crl.entry_for_wg_key(wg).unwrap().reason(),
        RevocationReason::KeyCompromise
    );
    assert_eq!(
        crl.entry_for_wg_key(wg).unwrap().node_id(),
        Some(NodeId::new(2).unwrap())
    );

    let key_id = KeyId::from_bytes([0xBB; 8]);
    assert!(crl.is_sig_key_revoked(key_id));
    assert!(!crl.is_sig_key_revoked(KeyId::from_bytes([0xBC; 8])));

    assert!(crl.is_cert_serial_revoked(&[0x01, 0x23, 0x45, 0x67]));
    assert!(!crl.is_cert_serial_revoked(&[0x01, 0x23, 0x45, 0x68]));
    assert_eq!(
        crl.entry_for_cert_serial(&[0x01, 0x23, 0x45, 0x67])
            .unwrap()
            .target(),
        &RevocationTarget::CertSerial(vec![0x01, 0x23, 0x45, 0x67])
    );
}

#[test]
fn crl_rejects_bad_validity_duplicates_and_bounds() {
    let mut bad_validity = base_crl();
    bad_validity.next_update = bad_validity.issued_at;
    let err = RevocationList::from_payload(encode_payload(&bad_validity).unwrap()).unwrap_err();
    assert!(
        matches!(
            err,
            ValidationError::Invalid {
                rule: Rule::EmptyCrlValidity { .. },
                ..
            }
        ),
        "{err:?}"
    );

    let mut too_long = base_crl();
    too_long.next_update = too_long.issued_at + MAX_CRL_VALIDITY_SECS + 1;
    let err = RevocationList::from_payload(encode_payload(&too_long).unwrap()).unwrap_err();
    assert!(
        matches!(
            err,
            ValidationError::Invalid {
                rule: Rule::LongCrlValidity { .. },
                ..
            }
        ),
        "{err:?}"
    );

    let mut dup = base_crl();
    dup.entries.push(dup.entries[0].clone());
    let err = RevocationList::from_payload(encode_payload(&dup).unwrap()).unwrap_err();
    assert!(
        matches!(
            err,
            ValidationError::Invalid {
                rule: Rule::DuplicateCrlTarget { .. },
                ..
            }
        ),
        "{err:?}"
    );

    let mut over_cap = base_crl();
    over_cap.entries = (0..=MAX_CRL_ENTRIES)
        .map(|i| wire::RevocationEntry {
            target_kind: u32::from(RevocationTargetKind::CertSerial),
            target: u32::try_from(i).unwrap().to_be_bytes().to_vec(),
            revoked_at: T0,
            reason: 0,
            node_id: 0,
        })
        .collect();
    let err = RevocationList::from_payload(encode_payload(&over_cap).unwrap()).unwrap_err();
    assert!(
        matches!(
            err,
            ValidationError::Invalid {
                rule: Rule::TooMany { field: "entries", .. },
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn node_record_key_lifecycle_90d_rotation_and_360d_mandatory_expiration() {
    assert_eq!(KEY_ROTATION_SECS, 90 * 86_400);
    assert_eq!(KEY_MAX_LIFETIME_SECS, 360 * 86_400);

    let key_born = T0 - 10 * 86_400;
    let wire_rec = wire::NodeRecord {
        mesh_id: MESH.to_vec(),
        node_id: 1,
        seq: T0,
        wg_pub: vec![0x51; 32],
        gw_pub: Vec::new(),
        wg_port: 51_821,
        gw_port: 0,
        cap: 4,
        features: 0,
        local_endpoints: Vec::new(),
        issued_at: T0,
        not_after: T0 + 90 * 86_400,
        next_wg_pub: Vec::new(),
        key_issued_at: key_born,
    };
    let rec = NodeRecord::from_payload(encode_payload(&wire_rec).unwrap()).unwrap();
    assert_eq!(rec.key_issued_at(), Some(WallTime::from(key_born)));
    assert_eq!(
        rec.key_rotation_due_at(),
        Some(WallTime::from(key_born + KEY_ROTATION_SECS))
    );
    assert_eq!(
        rec.key_expires_at(),
        Some(WallTime::from(key_born + KEY_MAX_LIFETIME_SECS))
    );

    // Day 89: Current
    assert_eq!(
        rec.key_lifecycle(WallTime::from(key_born + KEY_ROTATION_SECS - 1)),
        KeyLifecycle::Current
    );
    assert!(!rec.is_key_rotation_due(WallTime::from(key_born + KEY_ROTATION_SECS - 1)));
    assert!(!rec.is_key_expired(WallTime::from(key_born + KEY_ROTATION_SECS - 1)));

    // Day 90 through Day 359: RotationDue (soft rotation grace period)
    assert_eq!(
        rec.key_lifecycle(WallTime::from(key_born + KEY_ROTATION_SECS)),
        KeyLifecycle::RotationDue
    );
    assert!(rec.is_key_rotation_due(WallTime::from(key_born + KEY_ROTATION_SECS)));
    assert!(!rec.is_key_expired(WallTime::from(key_born + KEY_MAX_LIFETIME_SECS - 1)));

    // Day 360: Expired (mandatory hard cutoff)
    assert_eq!(
        rec.key_lifecycle(WallTime::from(key_born + KEY_MAX_LIFETIME_SECS)),
        KeyLifecycle::Expired
    );
    assert!(rec.is_key_expired(WallTime::from(key_born + KEY_MAX_LIFETIME_SECS)));

    // key_issued_at after issued_at is rejected structurally
    let mut bad = wire_rec;
    bad.key_issued_at = bad.issued_at + 1;
    let err = NodeRecord::from_payload(encode_payload(&bad).unwrap()).unwrap_err();
    assert!(
        matches!(
            err,
            ValidationError::Invalid {
                rule: Rule::KeyIssuedAfterRecord { .. },
                ..
            }
        ),
        "{err:?}"
    );
}
