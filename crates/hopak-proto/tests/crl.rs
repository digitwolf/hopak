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
    MAX_CRL_VALIDITY_SECS, MeshId, NodeId, NodeRecord, RevocationList, RevocationReason,
    RevocationReasonError, RevocationTarget, RevocationTargetKind, Rule, ValidationError, WallTime,
    WgPublicKey, wire,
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
        quic_spki_commit: Vec::new(),
        gw_quic_spki_commit: Vec::new(),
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

#[test]
fn crypto_02_node_record_quic_spki_commit_roundtrips_and_validates_length() {
    use hopak_proto::{QuicSpkiCommit, ValueError};

    let commit = QuicSpkiCommit::from_bytes([0x5A; 32]);
    let mut rec_msg = wire::NodeRecord {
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
        key_issued_at: T0,
        quic_spki_commit: commit.as_bytes().to_vec(),
        gw_quic_spki_commit: Vec::new(),
    };
    let rec = NodeRecord::from_payload(encode_payload(&rec_msg).unwrap()).unwrap();
    assert_eq!(rec.quic_spki_commit(), Some(commit));
    assert_eq!(rec.gw_quic_spki_commit(), None);

    let gw_commit = QuicSpkiCommit::from_bytes([0x6B; 32]);
    rec_msg.gw_quic_spki_commit = gw_commit.as_bytes().to_vec();
    let rec = NodeRecord::from_payload(encode_payload(&rec_msg).unwrap()).unwrap();
    assert_eq!(rec.gw_quic_spki_commit(), Some(gw_commit));

    rec_msg.gw_quic_spki_commit = vec![0x6B; 33];
    let err = NodeRecord::from_payload(encode_payload(&rec_msg).unwrap()).unwrap_err();
    assert!(
        matches!(
            err,
            ValidationError::Invalid {
                rule: Rule::Value {
                    field: "gw_quic_spki_commit",
                    error: ValueError::Length {
                        expected: 32,
                        got: 33,
                        ..
                    },
                },
                ..
            }
        ),
        "{err:?}"
    );
    rec_msg.gw_quic_spki_commit.clear();

    rec_msg.quic_spki_commit = vec![0x5A; 31];
    let err = NodeRecord::from_payload(encode_payload(&rec_msg).unwrap()).unwrap_err();
    assert!(
        matches!(
            err,
            ValidationError::Invalid {
                rule: Rule::Value {
                    field: "quic_spki_commit",
                    error: ValueError::Length {
                        expected: 32,
                        got: 31,
                        ..
                    },
                },
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn crypto_02_spoke_quic_spki_commit_roundtrips_and_validates_length() {
    use hopak_proto::{QuicSpkiCommit, Roles, Roster, ValueError};

    let commit = QuicSpkiCommit::from_bytes([0x5A; 32]);
    let mut roster_msg = wire::Roster {
        format: Roster::FORMAT,
        mesh_id: MESH.to_vec(),
        serial: 1,
        issued_at: T0,
        authorities: vec![[vec![1], vec![0xA1; 32]].concat()],
        params: Some(wire::Params {
            mesh4: "100.80.7.0/24".into(),
            mtu: 1280,
            dns_suffix: "mesh.internal".into(),
            min_cap: 1,
            freshness_mode: 1,
            freshness_ttl_s: 14 * 86_400,
            freshness_quorum: 1,
            pq_mode: 0,
            control_port: 8765,
            sync_port: 8767,
        }),
        members: vec![wire::Member {
            node_id: 1,
            name: "hub".into(),
            identity_pub: [vec![1], vec![0xB1; 32]].concat(),
            roles: Roles::ALL.bits(),
            ..Default::default()
        }],
        spokes: vec![wire::Spoke {
            node_id: 20,
            name: "phone".into(),
            wg_pub: vec![0xC1; 32],
            gateway: 1,
            tags: Vec::new(),
            psk_commit: vec![0xD1; 32],
            not_after: 0,
            renewals: 0,
            exit: false,
            quic_spki_commit: commit.as_bytes().to_vec(),
        }],
        ..Default::default()
    };
    let roster = Roster::from_payload(encode_payload(&roster_msg).unwrap()).unwrap();
    assert_eq!(
        roster.spoke(NodeId::new(20).unwrap()).unwrap().quic_spki_commit(),
        Some(commit)
    );

    roster_msg.spokes[0].quic_spki_commit = vec![0x5A; 33];
    let err = Roster::from_payload(encode_payload(&roster_msg).unwrap()).unwrap_err();
    assert!(
        matches!(
            err,
            ValidationError::Invalid {
                rule: Rule::Value {
                    field: "quic_spki_commit",
                    error: ValueError::Length {
                        expected: 32,
                        got: 33,
                        ..
                    },
                },
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn crypto_07_legacy_cap_below_4_expires_from_issued_at_and_cap_4_requires_key_issued_at() {
    let mut rec_msg = wire::NodeRecord {
        mesh_id: MESH.to_vec(),
        node_id: 1,
        seq: T0,
        wg_pub: vec![0x51; 32],
        gw_pub: Vec::new(),
        wg_port: 51_821,
        gw_port: 0,
        cap: 3,
        features: 0,
        local_endpoints: Vec::new(),
        issued_at: T0,
        not_after: T0 + 90 * 86_400,
        next_wg_pub: Vec::new(),
        key_issued_at: 0,
        quic_spki_commit: Vec::new(),
        gw_quic_spki_commit: Vec::new(),
    };
    let legacy = NodeRecord::from_payload(encode_payload(&rec_msg).unwrap()).unwrap();
    assert_eq!(legacy.key_issued_at(), None);
    assert_eq!(legacy.effective_key_issued_at(), WallTime::from(T0));
    assert_eq!(
        legacy.key_lifecycle(WallTime::from(T0 + KEY_MAX_LIFETIME_SECS - 1)),
        KeyLifecycle::RotationDue
    );
    assert_eq!(
        legacy.key_lifecycle(WallTime::from(T0 + KEY_MAX_LIFETIME_SECS)),
        KeyLifecycle::Expired
    );
    assert!(legacy.is_key_expired(WallTime::from(T0 + KEY_MAX_LIFETIME_SECS)));

    rec_msg.cap = 4;
    let err = NodeRecord::from_payload(encode_payload(&rec_msg).unwrap()).unwrap_err();
    assert!(
        matches!(
            err,
            ValidationError::Invalid {
                rule: Rule::Missing {
                    field: "key_issued_at"
                },
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn crypto_11_freshness_stmt_and_inband_head_carry_backward_compatible_crl_number() {
    use hopak_proto::{FreshnessStmt, InBand, RosterHash, Serial, inband};

    let stmt_msg = wire::FreshnessStmt {
        mesh_id: MESH.to_vec(),
        serial: 7,
        roster_hash: vec![0x33; 32],
        time: T0,
        crl_number: 42,
    };
    let stmt = FreshnessStmt::from_payload(encode_payload(&stmt_msg).unwrap()).unwrap();
    assert_eq!(stmt.crl_number(), Some(CrlNumber::from(42)));

    let legacy_stmt_msg = wire::FreshnessStmt {
        crl_number: 0,
        ..stmt_msg
    };
    let legacy_stmt = FreshnessStmt::from_payload(encode_payload(&legacy_stmt_msg).unwrap()).unwrap();
    assert_eq!(legacy_stmt.crl_number(), None);

    // InBand::Head with non-zero crl_number round-trips
    let head = InBand::Head {
        serial: Serial::from(9),
        roster_hash: RosterHash::from_bytes([0xAB; 32]),
        fresh_time: WallTime::from(T0),
        crl_number: CrlNumber::from(17),
    };
    let mut buf = Vec::new();
    inband::encode(&head, &mut buf).unwrap();
    assert_eq!(inband::decode(&buf).unwrap(), head);

    // Legacy 3-field Head (without field 4) decodes with crl_number = 0
    let legacy_head = InBand::Head {
        serial: Serial::from(9),
        roster_hash: RosterHash::from_bytes([0xAB; 32]),
        fresh_time: WallTime::from(T0),
        crl_number: CrlNumber::from(0),
    };
    inband::encode(&legacy_head, &mut buf).unwrap();
    assert_eq!(inband::decode(&buf).unwrap(), legacy_head);
}

#[test]
fn crypto_15_crl_pre_decode_format_check_and_canonical_cert_serial_normalization() {
    use hopak_proto::normalize_cert_serial;

    // Pre-decode format field-1 check: format = 2 with incompatible wire type (varint instead of bytes) on
    // field 2 MUST report UnknownFormat { got: 2 } rather than Decode(PayloadMalformed).
    // Field 1 varint = 2: [0x08, 0x02]; Field 2 varint = 99 (incompatible with bytes mesh_id): [0x10, 99].
    let future_crl = vec![0x08, 0x02, 0x10, 99];
    let err = RevocationList::from_payload(future_crl).unwrap_err();
    assert!(
        matches!(err, ValidationError::UnknownFormat { got: 2 }),
        "{err:?}"
    );

    // Missing format (format = 0) reports Rule::Missing { field: "format" }.
    let mut no_format = base_crl();
    no_format.format = 0;
    let err = RevocationList::from_payload(encode_payload(&no_format).unwrap()).unwrap_err();
    assert!(
        matches!(
            err,
            ValidationError::Invalid {
                rule: Rule::Missing { field: "format" },
                ..
            }
        ),
        "{err:?}"
    );

    // Canonical CertSerial normalization strips leading 0x00 octets and rejects empty/all-zero.
    assert_eq!(
        normalize_cert_serial(&[0x00, 0x80, 0x01]),
        Some(&[0x80, 0x01][..])
    );
    assert_eq!(normalize_cert_serial(&[0x00, 0x00, 0x05]), Some(&[0x05][..]));
    assert_eq!(normalize_cert_serial(&[0x00, 0x00]), None);
    assert_eq!(normalize_cert_serial(&[]), None);

    // Padded serial stored in CRL normalizes and matches unpadded & padded lookups identically.
    let mut padded = base_crl();
    padded.entries = vec![wire::RevocationEntry {
        target_kind: u32::from(RevocationTargetKind::CertSerial),
        target: vec![0x00, 0x80, 0x01],
        revoked_at: T0,
        reason: 0,
        node_id: 0,
    }];
    let crl = RevocationList::from_payload(encode_payload(&padded).unwrap()).unwrap();
    assert_eq!(
        crl.entries()[0].target(),
        &RevocationTarget::CertSerial(vec![0x80, 0x01])
    );
    assert!(crl.is_cert_serial_revoked(&[0x80, 0x01]));
    assert!(crl.is_cert_serial_revoked(&[0x00, 0x80, 0x01]));
    assert!(crl.is_cert_serial_revoked(&[0x00, 0x00, 0x80, 0x01]));

    // Padded and unpadded copies of the same serial are rejected as DuplicateCrlTarget.
    let mut dup_serial = padded;
    dup_serial.entries.push(wire::RevocationEntry {
        target_kind: u32::from(RevocationTargetKind::CertSerial),
        target: vec![0x80, 0x01],
        revoked_at: T0,
        reason: 0,
        node_id: 0,
    });
    let err = RevocationList::from_payload(encode_payload(&dup_serial).unwrap()).unwrap_err();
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

    // All-zero CertSerial is rejected.
    let mut zero_serial = base_crl();
    zero_serial.entries = vec![wire::RevocationEntry {
        target_kind: u32::from(RevocationTargetKind::CertSerial),
        target: vec![0x00, 0x00],
        revoked_at: T0,
        reason: 0,
        node_id: 0,
    }];
    let err = RevocationList::from_payload(encode_payload(&zero_serial).unwrap()).unwrap_err();
    assert!(matches!(err, ValidationError::Invalid { .. }), "{err:?}");
}

#[test]
fn crypto_15_asn1_der_21_byte_high_bit_serial_normalizes_and_21_byte_non_padded_is_rejected() {
    use hopak_proto::ValueError;

    // A valid RFC 5280 20-octet serial with MSB >= 0x80 is 21 bytes in ASN.1 DER INTEGER form:
    // `[0x00, 0x80, 0x01, ..., 0x01]`. It must decode, normalize to 20 bytes, and match both forms.
    let mut canonical_20 = vec![0x01; 20];
    canonical_20[0] = 0x80;
    let mut der_21 = Vec::with_capacity(21);
    der_21.push(0x00);
    der_21.extend_from_slice(&canonical_20);

    let mut crl_msg = base_crl();
    crl_msg.entries = vec![wire::RevocationEntry {
        target_kind: u32::from(RevocationTargetKind::CertSerial),
        target: der_21.clone(),
        revoked_at: T0,
        reason: 0,
        node_id: 0,
    }];
    let crl = RevocationList::from_payload(encode_payload(&crl_msg).unwrap()).unwrap();
    assert_eq!(
        crl.entries()[0].target(),
        &RevocationTarget::CertSerial(canonical_20.clone())
    );
    assert!(crl.is_cert_serial_revoked(&canonical_20));
    assert!(crl.is_cert_serial_revoked(&der_21));

    // A 21-byte non-padded serial (`[0x01; 21]`) exceeds RFC 5280's 20-octet cap and MUST be rejected.
    let mut too_long = base_crl();
    too_long.entries = vec![wire::RevocationEntry {
        target_kind: u32::from(RevocationTargetKind::CertSerial),
        target: vec![0x01; 21],
        revoked_at: T0,
        reason: 0,
        node_id: 0,
    }];
    let err = RevocationList::from_payload(encode_payload(&too_long).unwrap()).unwrap_err();
    assert!(
        matches!(
            err,
            ValidationError::Invalid {
                rule: Rule::Value {
                    field: "target",
                    error: ValueError::Length {
                        expected: 20,
                        got: 21,
                        ..
                    },
                },
                ..
            }
        ),
        "{err:?}"
    );

    assert_eq!(
        "key-compromise".parse::<RevocationReason>(),
        Ok(RevocationReason::KeyCompromise)
    );
    assert_eq!(
        "not-a-reason".parse::<RevocationReason>(),
        Err(RevocationReasonError)
    );
}
