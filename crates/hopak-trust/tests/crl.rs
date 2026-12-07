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
    Alarm, Anchor, Applied, Batch, CrlOutcome, CrlRejection, PeerDrop, PeerStanding, Psk, RecordRejection,
    SpokeRefusal, SpokeStanding, TrustState,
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
    assert_eq!(change.alarm, None);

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
        quic_spki_commit: Vec::new(),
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

#[test]
fn crl_number_step_is_bounded_and_evicted_when_signer_removed() {
    use common::authorities;

    let mut r1 = mesh_roster(1);
    r1.authorities = authorities(&[0, 1]);
    let mut state = TrustState::new(
        mesh(),
        Anchor::AuthorityKey {
            key: authority(0).public_key(),
        },
    );
    let _ok = state.apply_roster(signed_roster(authority(0), &r1)).unwrap();

    // CRYPTO-05: initial jump beyond CrlNumber::MAX_STEP is rejected.
    let too_high = sign_crl(1, CrlNumber::MAX_STEP + 1, T0, vec![]);
    assert!(matches!(
        state.apply_crl(too_high),
        Err(CrlRejection::NumberJump { held, got })
            if held == CrlNumber::from(0) && got == CrlNumber::from(CrlNumber::MAX_STEP + 1)
    ));

    // Exact MAX_STEP is accepted.
    let at_bound = sign_crl(1, CrlNumber::MAX_STEP, T0, vec![]);
    assert!(state.apply_crl(at_bound).unwrap().is_changed());

    // Successor jump beyond MAX_STEP is rejected.
    let bad_next = sign_crl(1, 2 * CrlNumber::MAX_STEP + 1, T0 + 1, vec![]);
    assert!(matches!(
        state.apply_crl(bad_next),
        Err(CrlRejection::NumberJump { .. })
    ));

    // Removing authority 1 in roster 2 evicts its held CRL so save()/restore() has zero refusals.
    let r2 = mesh_roster(2);
    let _ok = state.apply_roster(signed_roster(authority(0), &r2)).unwrap();
    assert!(state.crl().is_none());

    let (restored, report) = TrustState::restore(mesh(), state.anchor(), state.save());
    assert_eq!(report.refused(), 0, "{report:?}");
    assert_eq!(restored, state);
}

#[test]
fn rank_zero_crl_overrides_rank_one_and_equal_rank_converges() {
    use common::authorities;

    let mut r1 = mesh_roster(1);
    r1.authorities = authorities(&[0, 1]);
    let make_state = || {
        let mut s = TrustState::new(
            mesh(),
            Anchor::AuthorityKey {
                key: authority(0).public_key(),
            },
        );
        let _ok = s.apply_roster(signed_roster(authority(0), &r1)).unwrap();
        s
    };

    // Rank 1 installs CRL #500; rank 0 can override it with CRL #1 (resetting floor) and rank 1
    // cannot override rank 0 at equal number.
    let mut state = make_state();
    assert!(
        state
            .apply_crl(sign_crl(1, 500, T0, vec![]))
            .unwrap()
            .is_changed()
    );
    let Applied::Changed(change) = state.apply_crl(sign_crl(0, 1, T0 + 10, vec![])).unwrap() else {
        panic!("rank 0 should override rank 1 CRL");
    };
    assert_eq!(change.number, CrlNumber::from(1));
    assert_eq!(change.replaced, Some(CrlNumber::from(500)));
    assert_eq!(change.alarm, None);

    let outranked = state.apply_crl(sign_crl(1, 1, T0 + 20, vec![])).unwrap_err();
    assert!(
        matches!(
            outranked,
            CrlRejection::Outranked {
                rank: 1,
                held_rank: 0,
                ..
            }
        ),
        "{outranked:?}"
    );

    // Equal-rank equal-number distinct payloads converge deterministically in both arrival orders
    // AND emit `Alarm::CrlConflict` in both arrival orders via both `apply_crl` and `apply_batch`.
    let crl_a = || sign_crl(0, 5, T0, vec![]);
    let crl_b = || sign_crl(0, 5, T0 + 1, vec![]);
    let expected_alarm = Alarm::CrlConflict {
        number: CrlNumber::from(5),
    };
    let outcome_alarm = |outcome: &CrlOutcome| match outcome {
        Ok(Applied::Changed(change)) => change.alarm,
        Ok(Applied::Unchanged) => None,
        Err(rejection) => rejection.alarm(),
    };

    let mut ab = make_state();
    let ab_first = ab.apply_crl(crl_a());
    assert_eq!(outcome_alarm(&ab_first), None);
    assert!(ab_first.unwrap().is_changed());
    let ab_second = ab.apply_crl(crl_b());

    let mut ba = make_state();
    let ba_first = ba.apply_crl(crl_b());
    assert_eq!(outcome_alarm(&ba_first), None);
    assert!(ba_first.unwrap().is_changed());
    let ba_second = ba.apply_crl(crl_a());

    assert_eq!(ab, ba);
    assert_eq!(
        ab.crl().unwrap().object().payload(),
        ba.crl().unwrap().object().payload()
    );
    let one_changed =
        matches!(ab_second, Ok(Applied::Changed(_))) || matches!(ba_second, Ok(Applied::Changed(_)));
    let one_conflicted = matches!(ab_second, Err(CrlRejection::NumberConflict { .. }))
        || matches!(ba_second, Err(CrlRejection::NumberConflict { .. }));
    assert!(one_changed && one_conflicted, "ab={ab_second:?} ba={ba_second:?}");
    assert_eq!(
        outcome_alarm(&ab_second),
        Some(expected_alarm),
        "ab={ab_second:?}"
    );
    assert_eq!(
        outcome_alarm(&ba_second),
        Some(expected_alarm),
        "ba={ba_second:?}"
    );

    let mut batch_ab = make_state();
    let report_ab = batch_ab.apply_batch(Batch {
        crls: vec![crl_a().into_wire(), crl_b().into_wire()],
        ..Default::default()
    });
    let alarms_ab: Vec<Alarm> = report_ab.alarms().collect();
    assert_eq!(alarms_ab, vec![expected_alarm]);

    let mut batch_ba = make_state();
    let report_ba = batch_ba.apply_batch(Batch {
        crls: vec![crl_b().into_wire(), crl_a().into_wire()],
        ..Default::default()
    });
    let alarms_ba: Vec<Alarm> = report_ba.alarms().collect();
    assert_eq!(alarms_ba, vec![expected_alarm]);
    assert_eq!(batch_ab, batch_ba);
    assert_eq!(batch_ab, ab);
}

#[test]
fn apply_record_rejects_key_age_laundering_on_unchanged_wg_key() {
    let mut state = started_state();
    let mut first = record_message(BOX, T0);
    first.key_issued_at = T0 - 10 * DAY;
    assert!(
        state
            .apply_record(signed_record(identity(BOX), &first))
            .unwrap()
            .is_changed()
    );

    // Keeping the same wg_pub and same key_issued_at is allowed.
    let mut keep = record_message(BOX, T0 + DAY);
    keep.issued_at = T0 + DAY;
    keep.not_after = T0 + DAY + 90 * DAY;
    keep.wg_pub.clone_from(&first.wg_pub);
    keep.key_issued_at = first.key_issued_at;
    assert!(
        state
            .apply_record(signed_record(identity(BOX), &keep))
            .unwrap()
            .is_changed()
    );

    // Advancing key_issued_at while keeping the same wg_pub is rejected as KeyAgeLaundered.
    let mut launder = record_message(BOX, T0 + 2 * DAY);
    launder.issued_at = T0 + 2 * DAY;
    launder.not_after = T0 + 2 * DAY + 90 * DAY;
    launder.wg_pub.clone_from(&first.wg_pub);
    launder.key_issued_at = T0 + 2 * DAY;
    assert!(matches!(
        state.apply_record(signed_record(identity(BOX), &launder)),
        Err(RecordRejection::KeyAgeLaundered { .. })
    ));

    // Downgrading to cap=1 and stripping key_issued_at on the same wg_pub is also rejected.
    let mut stripped = record_message(BOX, T0 + 3 * DAY);
    stripped.issued_at = T0 + 3 * DAY;
    stripped.not_after = T0 + 3 * DAY + 90 * DAY;
    stripped.wg_pub.clone_from(&first.wg_pub);
    stripped.cap = 1;
    stripped.key_issued_at = 0;
    assert!(matches!(
        state.apply_record(signed_record(identity(BOX), &stripped)),
        Err(RecordRejection::KeyAgeLaundered { .. })
    ));

    // Rotating to a fresh wg_pub with a new key_issued_at succeeds.
    let mut rotated = record_message(BOX, T0 + 4 * DAY);
    rotated.issued_at = T0 + 4 * DAY;
    rotated.not_after = T0 + 4 * DAY + 90 * DAY;
    rotated.wg_pub = vec![0x77; 32];
    rotated.key_issued_at = T0 + 4 * DAY;
    assert!(
        state
            .apply_record(signed_record(identity(BOX), &rotated))
            .unwrap()
            .is_changed()
    );
}

#[test]
fn crl_blocks_revoked_invites_gateway_wg_and_non_root_rosters() {
    use common::authorities;
    use hopak_proto::{Redemption, Roles};
    use hopak_trust::{EnrolRejection, InviteSeed, RosterRejection};

    let new_id = node(9);
    let seed = InviteSeed::from_bytes(&[0x79; 32]);
    let cred = seed.credential_key(mesh(), new_id).unwrap();
    let inv_wg = seed.wg_key(mesh(), new_id).unwrap();
    let mut r1 = mesh_roster(1);
    r1.authorities = authorities(&[0, 1]);
    r1.invites = vec![wire::Invite {
        node_id: u32::from(new_id),
        name: "newbox".into(),
        cred_pub: cred.public_key().to_wire(),
        invite_wg_pub: inv_wg.public_key().into(),
        tags: vec!["server".into()],
        roles: Roles::NONE.bits(),
        not_after: T0 + 900,
        ..Default::default()
    }];
    let mut state = TrustState::new(
        mesh(),
        Anchor::AuthorityKey {
            key: authority(0).public_key(),
        },
    );
    let _ok = state.apply_roster(signed_roster(authority(0), &r1)).unwrap();

    // Install HUB's record with a gateway key (gw_pub + gw_port).
    let gw_key = [0x66; 32];
    let mut hub_rec = record_message(HUB, T0);
    hub_rec.gw_pub = gw_key.to_vec();
    hub_rec.gw_port = 51821;
    let _ok = state
        .apply_record(signed_record(identity(HUB), &hub_rec))
        .unwrap();
    assert_eq!(
        state.peer_standing(node(BOX), node(HUB), at(T0)),
        PeerStanding::Full
    );

    let red_msg = wire::Redemption {
        mesh_id: mesh().into(),
        node_id: u32::from(new_id),
        identity_pub: identity(9).public_key().to_wire(),
        time: T0 + 60,
    };
    let red = cred.sign(&Redemption::from_payload(encode_payload(&red_msg).unwrap()).unwrap());
    assert_eq!(state.open_invites(at(T0 + 60)).count(), 1);

    let entry = |kind: RevocationTargetKind, target: Vec<u8>, id: u32| wire::RevocationEntry {
        target_kind: u32::from(kind),
        target,
        revoked_at: T0,
        reason: u32::from(RevocationReason::KeyCompromise),
        node_id: id,
    };
    let crl1 = sign_crl(
        0,
        1,
        T0,
        vec![
            entry(
                RevocationTargetKind::SigKeyId,
                cred.public_key().key_id().as_bytes().to_vec(),
                u32::from(new_id),
            ),
            entry(RevocationTargetKind::WgKey, gw_key.to_vec(), u32::from(HUB)),
            entry(
                RevocationTargetKind::SigKeyId,
                authority(1).public_key().key_id().as_bytes().to_vec(),
                0,
            ),
            // Even if rank 0's own key id appears in a CRL, rank 0 must NEVER be blocked (recovery).
            entry(
                RevocationTargetKind::SigKeyId,
                authority(0).public_key().key_id().as_bytes().to_vec(),
                0,
            ),
        ],
    );
    assert!(state.apply_crl(crl1).unwrap().is_changed());

    assert_eq!(state.open_invites(at(T0 + 60)).count(), 0);
    assert!(matches!(
        state.verify_redemption(red, at(T0 + 60)),
        Err(EnrolRejection::InviteRevoked { .. })
    ));
    assert_eq!(
        state.peer_standing(node(BOX), node(HUB), at(T0)),
        PeerStanding::Dropped(PeerDrop::KeyRevoked)
    );

    // Revoked rank-1 authority cannot sign live roster 2, while rank-0 still can.
    let mut r2 = mesh_roster(2);
    r2.authorities = authorities(&[0, 1]);
    assert!(matches!(
        state.apply_roster(signed_roster(authority(1), &r2)),
        Err(RosterRejection::UnknownSigner { .. } | RosterRejection::NotAnAuthority { .. })
    ));
    assert!(
        state
            .apply_roster(signed_roster(authority(0), &r2))
            .unwrap()
            .is_changed()
    );
}

#[test]
fn crl_blocks_revoked_newcomer_identity_and_wg_keys_during_enrolment() {
    use hopak_proto::{Redemption, Roles};
    use hopak_trust::{EnrolRejection, InviteSeed, KeyError};

    let new_id = node(9);
    let seed = InviteSeed::from_bytes(&[0x79; 32]);
    let cred = seed.credential_key(mesh(), new_id).unwrap();
    let inv_wg = seed.wg_key(mesh(), new_id).unwrap();
    let mut r1 = mesh_roster(1);
    r1.invites = vec![wire::Invite {
        node_id: u32::from(new_id),
        name: "newbox".into(),
        cred_pub: cred.public_key().to_wire(),
        invite_wg_pub: inv_wg.public_key().into(),
        tags: vec!["server".into()],
        roles: Roles::NONE.bits(),
        not_after: T0 + 900,
        ..Default::default()
    }];
    let mut state = TrustState::new(
        mesh(),
        Anchor::AuthorityKey {
            key: authority(0).public_key(),
        },
    );
    let _ok = state.apply_roster(signed_roster(authority(0), &r1)).unwrap();

    let red_msg = wire::Redemption {
        mesh_id: mesh().into(),
        node_id: u32::from(new_id),
        identity_pub: identity(9).public_key().to_wire(),
        time: T0 + 60,
    };
    let newcomer_rec = own_record(9, T0 + 60);
    let newcomer_wg =
        WgPublicKey::from_bytes(record_message(9, T0 + 60).wg_pub.as_slice().try_into().unwrap());

    // CRL #1 revokes newcomer's wg_pub -> verify_enrolment fails with KeyRevoked.
    let crl1 = sign_crl(
        0,
        1,
        T0 + 1,
        vec![wire::RevocationEntry {
            target_kind: u32::from(RevocationTargetKind::WgKey),
            target: newcomer_wg.as_bytes().to_vec(),
            revoked_at: T0 + 1,
            reason: u32::from(RevocationReason::KeyCompromise),
            node_id: u32::from(new_id),
        }],
    );
    assert!(state.apply_crl(crl1).unwrap().is_changed());
    let red1 = cred.sign(&Redemption::from_payload(encode_payload(&red_msg).unwrap()).unwrap());
    assert!(matches!(
        state.verify_enrolment(red1, newcomer_rec, at(T0 + 60)),
        Err(EnrolRejection::KeyRevoked { .. })
    ));

    // CRL #2 revokes newcomer's identity key -> verify_redemption fails with KeyError::Revoked.
    let crl2 = sign_crl(
        0,
        2,
        T0 + 2,
        vec![wire::RevocationEntry {
            target_kind: u32::from(RevocationTargetKind::SigKeyId),
            target: identity(9).public_key().key_id().as_bytes().to_vec(),
            revoked_at: T0 + 2,
            reason: u32::from(RevocationReason::KeyCompromise),
            node_id: u32::from(new_id),
        }],
    );
    assert!(state.apply_crl(crl2).unwrap().is_changed());
    let red2 = cred.sign(&Redemption::from_payload(encode_payload(&red_msg).unwrap()).unwrap());
    assert!(matches!(
        state.verify_redemption(red2, at(T0 + 60)),
        Err(EnrolRejection::IdentityKey {
            source: KeyError::Revoked { .. },
            ..
        })
    ));
}

#[test]
fn legacy_cap_below_4_emits_rotation_alarm_and_schedules_key_expiry() {
    let mut state = started_state();
    // Legacy cap=3 record omits `key_issued_at` (0); lifecycle uses `issued_at` instead of immortality.
    let mut legacy = record_message(BOX, T0);
    legacy.cap = 3;
    legacy.issued_at = T0;
    legacy.not_after = T0 + 90 * DAY;
    legacy.key_issued_at = 0;
    let rec = signed_record(identity(BOX), &legacy);
    assert!(state.apply_record(rec).unwrap().is_changed());

    let rot_due = T0 + KEY_ROTATION_SECS;
    let key_exp = T0 + KEY_MAX_LIFETIME_SECS;
    assert_eq!(
        state.record(node(BOX)).unwrap().object().key_rotation_due_at(),
        Some(at(rot_due))
    );
    assert_eq!(
        state.record(node(BOX)).unwrap().object().key_expires_at(),
        Some(at(key_exp))
    );

    // At 90 days, legacy record emits Alarm::KeyRotationDue and schedules next_expiry at 360 days.
    let alarms: Vec<Alarm> = state.key_rotation_due(at(rot_due)).collect();
    assert_eq!(
        alarms,
        vec![Alarm::KeyRotationDue {
            node: node(BOX),
            key_issued_at: at(T0),
            expires_at: at(key_exp),
        }]
    );
    assert_eq!(state.next_expiry(at(T0 + 90 * DAY)), Some(at(key_exp)));
    assert_eq!(state.next_expiry(at(key_exp)), None);
    assert_eq!(
        state.peer_standing(node(NAS), node(BOX), at(key_exp)),
        PeerStanding::Dropped(PeerDrop::KeyExpired)
    );
}

#[test]
fn crl_revoked_witness_rejected_and_excluded_from_freshness_quorum() {
    use common::signed_statement;
    use hopak_trust::{FreshnessRejection, FreshnessVerdict};

    let mut state = started_state();
    let roster_hash = state.hash().unwrap();
    let vouched = T0 + 10 * DAY;
    let make_stmt = |time: u64| signed_statement(identity(NAS), 1, roster_hash, time);

    // Before revocation, NAS's witness statement keeps the roster fresh past T0 + 14 days.
    assert!(
        state
            .apply_freshness_at(make_stmt(vouched), at(vouched))
            .unwrap()
            .is_changed()
    );
    let after_roster_ttl = T0 + 15 * DAY;
    assert_eq!(
        state.freshness(at(after_roster_ttl)).unwrap().verdict,
        FreshnessVerdict::Fresh
    );
    assert_eq!(state.freshness(at(after_roster_ttl)).unwrap().witnesses, 1);

    // Revoke NAS's identity key via CRL #1 -> existing statement no longer counts toward quorum.
    let crl = sign_crl(
        0,
        1,
        vouched + 1,
        vec![wire::RevocationEntry {
            target_kind: u32::from(RevocationTargetKind::SigKeyId),
            target: identity(NAS).public_key().key_id().as_bytes().to_vec(),
            revoked_at: vouched + 1,
            reason: u32::from(RevocationReason::KeyCompromise),
            node_id: u32::from(NAS),
        }],
    );
    assert!(state.apply_crl(crl).unwrap().is_changed());
    let f = state.freshness(at(after_roster_ttl)).unwrap();
    assert_eq!(f.witnesses, 0);
    assert_eq!(f.verdict, FreshnessVerdict::Stale);

    // save()/restore() still succeeds with zero refusals and preserves the revocation exclusion.
    let (restored, report) = TrustState::restore(mesh(), state.anchor(), state.save());
    assert_eq!(report.refused(), 0, "{report:?}");
    assert_eq!(restored, state);
    assert_eq!(restored.freshness(at(after_roster_ttl)).unwrap().witnesses, 0);

    // New live statements from the revoked witness are rejected immediately.
    assert!(matches!(
        state.apply_freshness_at(make_stmt(after_roster_ttl), at(after_roster_ttl)),
        Err(FreshnessRejection::UnknownSigner { .. })
    ));
    assert!(matches!(
        state.apply_freshness(make_stmt(after_roster_ttl)),
        Err(FreshnessRejection::UnknownSigner { .. })
    ));
}
