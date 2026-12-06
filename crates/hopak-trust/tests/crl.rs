//! `TrustState` tests for authority-signed mesh CRLs, key revocation enforcement, and 90d/360d key lifecycle.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration tests may panic on assertion failures"
)]

mod common;

use hopak_proto::signed::encode_payload;
use hopak_proto::{
    CrlNumber, KEY_MAX_LIFETIME_SECS, KEY_ROTATION_SECS, RevocationList, RevocationReason,
    RevocationTargetKind, WallTime, WgPublicKey, wire,
};
use hopak_trust::{
    Alarm, Anchor, Applied, CrlRejection, PeerDrop, PeerStanding, Psk, RecordRejection, SpokeRefusal,
    SpokeStanding, TrustState,
};

use common::{
    BOX, DAY, HUB, NAS, T0, at, authority, identity, mesh, mesh_roster, node, own_record, record_message,
    signed_record, signed_roster,
};

fn sign_crl(
    auth_idx: u8,
    number: u64,
    issued_at: u64,
    entries: Vec<wire::RevocationEntry>,
) -> hopak_trust::Signed<RevocationList> {
    let raw = wire::RevocationList {
        format: RevocationList::FORMAT,
        mesh_id: mesh().into(),
        crl_number: number,
        issued_at,
        next_update: issued_at + 30 * DAY,
        entries,
    };
    let crl = RevocationList::from_payload(encode_payload(&raw).unwrap()).unwrap();
    authority(auth_idx).sign_crl(&crl)
}

fn started_state() -> TrustState {
    let mut state = TrustState::new(
        mesh(),
        Anchor::AuthorityKey {
            key: authority(0).public_key(),
        },
    );
    let _ok = state
        .apply_roster(signed_roster(authority(0), &mesh_roster(1)))
        .unwrap();
    state
}

#[test]
fn crl_monotonicity_idempotency_and_conflict_alarm() {
    let mut state = started_state();
    let entry_a = wire::RevocationEntry {
        target_kind: u32::from(RevocationTargetKind::WgKey),
        target: vec![0xAA; 32],
        revoked_at: T0,
        reason: u32::from(RevocationReason::KeyCompromise),
        node_id: u32::from(BOX),
    };

    // Unknown signer rejected
    let bad = sign_crl(9, 1, T0, vec![entry_a.clone()]);
    assert!(matches!(
        state.apply_crl(bad),
        Err(CrlRejection::UnknownSigner { .. })
    ));

    // CRL #1 applied
    let crl1 = sign_crl(0, 1, T0, vec![entry_a.clone()]);
    let Applied::Changed(change) = state.apply_crl(crl1).unwrap() else {
        panic!("expected changed");
    };
    assert_eq!(change.number, CrlNumber::from(1));
    assert_eq!(change.replaced, None);
    assert_eq!(change.entries, 1);

    // Same CRL #1 is unchanged
    let same = sign_crl(0, 1, T0, vec![entry_a.clone()]);
    assert_eq!(state.apply_crl(same).unwrap(), Applied::Unchanged);

    // Different CRL #1 raises conflict alarm
    let conflict = sign_crl(0, 1, T0 + 1, vec![entry_a.clone()]);
    let err = state.apply_crl(conflict).unwrap_err();
    assert!(matches!(err, CrlRejection::NumberConflict { .. }), "{err:?}");
    assert_eq!(
        err.alarm(),
        Some(Alarm::CrlConflict {
            number: CrlNumber::from(1)
        })
    );

    // CRL #2 supersedes #1; replaying #1 is refused as LowerNumber
    let crl2 = sign_crl(0, 2, T0 + 10, vec![entry_a]);
    assert!(state.apply_crl(crl2).unwrap().is_changed());
    let old = sign_crl(0, 1, T0, vec![]);
    assert!(matches!(
        state.apply_crl(old),
        Err(CrlRejection::LowerNumber { .. })
    ));
}

#[test]
fn crl_revokes_wg_key_blocks_replay_and_allows_rotated_key() {
    let mut state = started_state();
    let _ok = state.apply_record(own_record(BOX, T0)).unwrap();
    let _ok = state.apply_record(own_record(NAS, T0)).unwrap();
    let box_wg = state.record(node(BOX)).unwrap().object().wg_key();

    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(T0)),
        PeerStanding::Full
    );

    // Revoke BOX's current WireGuard key via CRL #1
    let crl = sign_crl(
        0,
        1,
        T0,
        vec![wire::RevocationEntry {
            target_kind: u32::from(RevocationTargetKind::WgKey),
            target: box_wg.as_bytes().to_vec(),
            revoked_at: T0,
            reason: u32::from(RevocationReason::KeyCompromise),
            node_id: u32::from(BOX),
        }],
    );
    assert!(state.apply_crl(crl).unwrap().is_changed());

    // Immediately dropped even for static hosts
    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(T0)),
        PeerStanding::Dropped(PeerDrop::KeyRevoked)
    );
    assert_eq!(
        state.peer_standing(node(HUB), node(BOX), at(T0)),
        PeerStanding::Dropped(PeerDrop::KeyRevoked)
    );

    // Re-publishing a newer record with the same revoked key is rejected
    let replay_revoked = own_record(BOX, T0 + 10);
    assert!(matches!(
        state.apply_record(replay_revoked),
        Err(RecordRejection::KeyRevoked { .. })
    ));

    // Rotating to a fresh WireGuard key restores PeerStanding::Full
    let mut rotated = record_message(BOX, T0 + 20);
    rotated.wg_pub = vec![0x99; 32];
    rotated.issued_at = T0 + 20;
    rotated.not_after = T0 + 20 + 90 * DAY;
    rotated.key_issued_at = T0 + 20;
    assert!(
        state
            .apply_record(signed_record(identity(BOX), &rotated))
            .unwrap()
            .is_changed()
    );
    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(T0 + 20)),
        PeerStanding::Full
    );
}

#[test]
fn crl_revokes_identity_key_and_spoke_key_and_survives_save_restore() {
    let dummy_psk = Psk::from_bytes(&[0x55; 32]);
    let spoke_id = node(20);
    let spoke_wg = WgPublicKey::from_bytes([0xCC; 32]);
    let mut r = mesh_roster(1);
    r.spokes.push(wire::Spoke {
        node_id: u32::from(spoke_id),
        name: "phone".into(),
        wg_pub: spoke_wg.as_bytes().to_vec(),
        gateway: u32::from(HUB),
        tags: vec!["phone".into()],
        psk_commit: dummy_psk.commit(mesh(), spoke_id).as_bytes().to_vec(),
        not_after: T0 + 180 * DAY,
        renewals: 0,
        exit: false,
    });
    let mut state = TrustState::new(
        mesh(),
        Anchor::AuthorityKey {
            key: authority(0).public_key(),
        },
    );
    let _ok = state.apply_roster(signed_roster(authority(0), &r)).unwrap();
    let _ok = state.apply_record(own_record(BOX, T0)).unwrap();
    let box_id_key = identity(BOX).public_key().key_id();

    let crl = sign_crl(
        0,
        1,
        T0,
        vec![
            wire::RevocationEntry {
                target_kind: u32::from(RevocationTargetKind::SigKeyId),
                target: box_id_key.as_bytes().to_vec(),
                revoked_at: T0,
                reason: u32::from(RevocationReason::KeyCompromise),
                node_id: u32::from(BOX),
            },
            wire::RevocationEntry {
                target_kind: u32::from(RevocationTargetKind::WgKey),
                target: spoke_wg.as_bytes().to_vec(),
                revoked_at: T0,
                reason: u32::from(RevocationReason::CessationOfOperation),
                node_id: u32::from(spoke_id),
            },
        ],
    );
    assert!(state.apply_crl(crl).unwrap().is_changed());

    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(T0)),
        PeerStanding::Dropped(PeerDrop::KeyRevoked)
    );
    assert!(matches!(
        state.apply_record(own_record(BOX, T0 + 100)),
        Err(RecordRejection::SignerRevoked { .. })
    ));
    assert_eq!(
        state.spoke_standing(spoke_id, at(T0)),
        Some(SpokeStanding::Revoked)
    );
    assert_eq!(
        state.admit_spoke(node(HUB), spoke_id, &dummy_psk, at(T0)),
        Err(SpokeRefusal::KeyRevoked { spoke: spoke_id })
    );

    // Save + restore preserves both the held record and the CRL enforcement cleanly
    let saved = state.save();
    let (restored, report) = TrustState::restore(
        mesh(),
        Anchor::AuthorityKey {
            key: authority(0).public_key(),
        },
        saved,
    );
    assert_eq!(report.refused(), 0, "{report:?}");
    assert_eq!(restored, state);
    assert!(restored.is_wg_key_revoked(WgPublicKey::from_bytes(*spoke_wg.as_bytes())));
    assert_eq!(
        restored.peer_standing(node(NAS), node(BOX), at(T0)),
        PeerStanding::Dropped(PeerDrop::KeyRevoked)
    );
}

#[test]
fn periodic_key_rotation_90d_alarm_and_360d_mandatory_expiration() {
    let mut state = started_state();
    let key_born = T0;

    // Issue a fresh record on day 350 for a key minted on day 0 (record itself is valid past day 360)
    let day_350 = key_born + 350 * DAY;
    let mut rec = record_message(BOX, day_350);
    rec.issued_at = day_350;
    rec.not_after = day_350 + 90 * DAY;
    rec.key_issued_at = key_born;
    assert!(
        state
            .apply_record(signed_record(identity(BOX), &rec))
            .unwrap()
            .is_changed()
    );

    // Day 350 is in the 90..360d soft-rotation grace window: peer stays Full, alarm fires
    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(day_350)),
        PeerStanding::Full
    );
    let alarms: Vec<Alarm> = state.key_rotation_due(at(day_350)).collect();
    assert_eq!(
        alarms,
        vec![Alarm::KeyRotationDue {
            node: node(BOX),
            key_issued_at: WallTime::from(key_born),
            expires_at: WallTime::from(key_born + KEY_MAX_LIFETIME_SECS),
        }]
    );

    // Day 359: still Full
    let day_359 = key_born + KEY_MAX_LIFETIME_SECS - 1;
    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(day_359)),
        PeerStanding::Full
    );

    // Day 360: mandatory hard expiration -> ordinary peer dropped with KeyExpired, static host ControlOnly
    let day_360 = key_born + KEY_MAX_LIFETIME_SECS;
    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(day_360)),
        PeerStanding::Dropped(PeerDrop::KeyExpired)
    );
    assert_eq!(
        state.peer_standing(node(HUB), node(BOX), at(day_360)),
        PeerStanding::ControlOnly
    );

    // Verify 90-day boundary for rotation alarm
    assert!(
        state
            .key_rotation_due(at(key_born + KEY_ROTATION_SECS - 1))
            .next()
            .is_none()
    );
    assert_eq!(
        state.key_rotation_due(at(key_born + KEY_ROTATION_SECS)).count(),
        1
    );
}
