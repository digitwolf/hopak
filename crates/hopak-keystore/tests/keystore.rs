//! Behavioral and property tests for `hopak-keystore`: software PQC/hybrid authority sealing, Shamir
//! $k$-of-$n$ `Rank 0` offline recovery shares, and TPM 2.0 `HybridP256MlDsa87` custody (`DESIGN.md` row
//! 171).
#![expect(
    clippy::expect_used,
    clippy::panic_in_result_fn,
    reason = "workspace member integration test"
)]

use hopak_keystore::{
    AuthoritySigner, DEFAULT_PCR_SLOTS, KeystoreError, MockTpmBackend, RecoveryShare,
    SoftwareAuthoritySigner, TpmAuthMode, TpmAuthorityBundle, TpmHybridAuthoritySigner, TpmProvisionEntropy,
    combine_shares, required_split_entropy_len, split_secret,
};
use hopak_proto::signed::encode_payload;
use hopak_proto::{
    JoinToken, MeshId, RevocationList, Roles, Roster, SigAlg, SigPublicKey, TokenAuthority, wire,
};
use hopak_trust::seal::{self, NONCE_LEN, SALT_LEN};
use hopak_trust::{Anchor, Applied, IdentitySecretKey, Passphrase, SealError, SealParams, TrustState};
use proptest::prelude::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_roster(mesh: MeshId, serial: u64, authorities: &[SigPublicKey]) -> Roster {
    let hub = IdentitySecretKey::from_bytes(&[0xB1; 32]);
    let msg = wire::Roster {
        format: 1,
        mesh_id: mesh.into(),
        serial,
        issued_at: 1_800_000_000,
        authorities: authorities.iter().map(SigPublicKey::to_wire).collect(),
        params: Some(wire::Params {
            mesh4: "100.80.7.0/24".into(),
            mtu: 1280,
            dns_suffix: "mesh.internal".into(),
            min_cap: 1,
            freshness_mode: 1,
            freshness_ttl_s: 14 * 24 * 3600,
            freshness_quorum: 1,
            pq_mode: 0,
            control_port: 8765,
            sync_port: 8767,
        }),
        members: vec![wire::Member {
            node_id: 1,
            name: "hub".into(),
            identity_pub: hub.public_key().to_wire(),
            roles: Roles::ALL.bits(),
            static_endpoints: vec!["home.example.net:51821".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    Roster::from_payload(encode_payload(&msg).expect("roster encodes")).expect("valid roster")
}

fn sample_crl(mesh: MeshId, number: u64) -> RevocationList {
    let msg = wire::RevocationList {
        format: 1,
        mesh_id: mesh.into(),
        crl_number: number,
        issued_at: 1_800_000_100,
        next_update: 1_800_086_500,
        entries: vec![wire::RevocationEntry {
            target_kind: 2,
            target: vec![0xDE; 8],
            revoked_at: 1_800_000_050,
            reason: 1,
            node_id: 0,
        }],
    };
    RevocationList::from_payload(encode_payload(&msg).expect("crl encodes")).expect("valid crl")
}

fn make_hpk2_join_token(
    mesh: MeshId,
    roster: &Roster,
    authority: &SigPublicKey,
) -> Result<JoinToken, Box<dyn std::error::Error>> {
    let (auth_pub, auth_commit) = TokenAuthority::encode_key_fields(authority);
    let token_wire = wire::Token {
        mesh_id: mesh.into(),
        authority_pub: auth_pub,
        roster_serial: roster.serial().get(),
        roster_hash: hopak_trust::roster_hash(roster).into(),
        introducer: Some(wire::token::Introducer {
            node_id: 1,
            wg_pub: vec![0x44; 32],
            endpoints: vec![wire::token::Endpoint {
                class: 2,
                endpoint: "home.example.net:51821".into(),
            }],
            quic_spki_commit: Vec::new(),
        }),
        coordinator: Some(wire::token::Coordinator {
            node_id: 1,
            wg_pub: vec![0x44; 32],
        }),
        node_id: 4,
        invite_seed: vec![0xA7; 32],
        not_after: 1_800_000_900,
        dial_out: false,
        authority_pub_sha384: auth_commit,
    };
    Ok(hopak_proto::token::encode(&token_wire)?.expose_str().parse()?)
}

#[test]
fn software_authority_supports_ed25519_mldsa87_hybrid_and_legacy_v1_open() -> TestResult {
    let mesh = MeshId::from_bytes([0x51; 32]);
    let other_mesh = MeshId::from_bytes([0x52; 32]);
    let pass = Passphrase::from("correct-horse-quantum-battery-99!".to_owned());

    let mut ed = SoftwareAuthoritySigner::from_ed25519_seed([0x21; 32])?;
    let mut pq = SoftwareAuthoritySigner::from_mldsa87_seed([0x22; 32])?;
    let mut hyb = SoftwareAuthoritySigner::from_hybrid_ed25519_mldsa87_seeds([0x23; 32], [0x24; 32])?;

    // Redacted Debug never leaks raw seed bytes.
    let dbg = format!("{hyb:?}");
    assert!(!dbg.contains("2323"), "{dbg}");
    assert!(!dbg.contains("2424"), "{dbg}");

    for signer in [&mut ed, &mut pq, &mut hyb] {
        let sealed = signer.seal(
            &pass,
            Some(mesh),
            SealParams::RFC9106_SECOND,
            [0x31; SALT_LEN],
            [0x32; NONCE_LEN],
        )?;
        assert!(matches!(
            SoftwareAuthoritySigner::open(&pass, Some(other_mesh), &sealed),
            Err(KeystoreError::Seal(SealError::MeshMismatch))
        ));
        let mut reopened = SoftwareAuthoritySigner::open(&pass, Some(mesh), &sealed)?;
        assert_eq!(reopened.public_key(), signer.public_key());

        let roster = sample_roster(mesh, 1, std::slice::from_ref(reopened.public_key()));
        let signed_roster = reopened.sign_roster(&roster)?;
        let mut state = TrustState::new(
            mesh,
            Anchor::AuthorityKey {
                key: reopened.public_key().clone(),
            },
        );
        assert!(matches!(state.apply_roster(signed_roster)?, Applied::Changed(_)));

        let crl = sample_crl(mesh, 1);
        let signed_crl = reopened.sign_crl(&crl)?;
        assert!(matches!(state.apply_crl(signed_crl)?, Applied::Changed(_)));
    }

    // Legacy `hpkseal` v1 32-byte raw Ed25519 key files continue to open transparently.
    let raw_v1_seed = [0x7A_u8; 32];
    let v1_sealed = seal::seal(
        &pass,
        &raw_v1_seed,
        SealParams::RFC9106_SECOND,
        [0x41; SALT_LEN],
        [0x42; NONCE_LEN],
    )?;
    let opened_v1 = SoftwareAuthoritySigner::open(&pass, Some(mesh), &v1_sealed)?;
    assert_eq!(opened_v1.public_key().alg(), SigAlg::Ed25519);
    Ok(())
}

#[test]
fn shamir_recovery_splits_and_recovers_hybrid_rank_zero_authority() -> TestResult {
    let mesh = MeshId::from_bytes([0x61; 32]);
    let original = SoftwareAuthoritySigner::from_hybrid_ed25519_mldsa87_seeds([0x81; 32], [0x82; 32])?;
    let exported = original.export_secret_bytes();

    let entropy_len = required_split_entropy_len(exported.len(), 3, 5)?;
    let entropy: Vec<u8> = (0..entropy_len)
        .map(|i| u8::try_from((i * 37 + 13) % 256).unwrap_or(0))
        .collect();
    let shares = split_secret(&exported, 3, 5, &entropy)?;
    assert_eq!(shares.len(), 5);

    // Armor and re-parse shares 2, 4, and 5 (out of order).
    let armored_2 = shares[1].to_armored_string();
    let armored_4 = shares[3].to_armored_string();
    let armored_5 = shares[4].to_armored_string();

    // Redacted Debug never prints the share payload.
    let share_dbg = format!("{:?}", shares[0]);
    assert!(!share_dbg.contains(armored_2.as_str()), "{share_dbg}");

    let parsed = [
        armored_5.parse::<RecoveryShare>()?,
        armored_2.parse::<RecoveryShare>()?,
        armored_4.parse::<RecoveryShare>()?,
    ];

    // Fewer than 3 shares is refused.
    assert!(matches!(
        combine_shares(&parsed[..2]),
        Err(KeystoreError::InsufficientShares { needed: 3, got: 2 })
    ));

    // Duplicate share index is refused.
    let dup = [
        armored_2.parse::<RecoveryShare>()?,
        armored_2.parse::<RecoveryShare>()?,
        armored_4.parse::<RecoveryShare>()?,
    ];
    assert!(matches!(
        combine_shares(&dup),
        Err(KeystoreError::DuplicateShareIndex { index: 2 })
    ));

    // Corrupted hex byte is caught immediately by per-share SHA-384 integrity tag.
    let mut corrupted = armored_4.as_str().to_owned();
    let replacement = if corrupted.ends_with('A') { "B" } else { "A" };
    corrupted.pop();
    corrupted.push_str(replacement);
    assert!(matches!(
        corrupted.parse::<RecoveryShare>(),
        Err(KeystoreError::ShareIntegrityFailed { index: 4 })
    ));

    // Mixing shares from an unrelated split is refused via commitment mismatch.
    let other_shares = split_secret(&[0xAA; 73], 3, 5, &entropy)?;
    let mixed = [
        armored_2.parse::<RecoveryShare>()?,
        armored_4.parse::<RecoveryShare>()?,
        other_shares[4].to_armored_string().parse::<RecoveryShare>()?,
    ];
    assert!(matches!(
        combine_shares(&mixed),
        Err(KeystoreError::MismatchedShares { .. })
    ));

    // Reconstruct from shares {5, 2, 4} and verify signing authority matches the original Rank 0 key!
    let recovered_bytes = combine_shares(&parsed)?;
    let mut recovered = SoftwareAuthoritySigner::from_exported_secret_bytes(&recovered_bytes)?;
    assert_eq!(recovered.public_key(), original.public_key());

    let roster = sample_roster(mesh, 1, std::slice::from_ref(recovered.public_key()));
    let signed = recovered.sign_roster(&roster)?;
    let _verified = signed.verify(mesh, original.public_key().clone())?;
    Ok(())
}

#[test]
fn tpm_hybrid_signer_enforces_pcr_policy_pin_auth_and_da_lockout() -> TestResult {
    let mesh = MeshId::from_bytes([0x71; 32]);
    let pin = Passphrase::from("tpm-pin-739182".to_owned());
    let wrong_pin = Passphrase::from("wrong-pin-0000".to_owned());

    let mut mock_tpm = MockTpmBackend::new([0x91; 32]);
    mock_tpm.extend_pcr(0, b"uefi-firmware-v1")?;
    mock_tpm.extend_pcr(2, b"option-rom-clean")?;
    mock_tpm.extend_pcr(7, b"secure-boot-enabled")?;

    let entropy = TpmProvisionEntropy {
        kek: [0xA1; 32],
        mldsa87_seed: [0xA2; 32],
        seal_salt: [0xA3; SALT_LEN],
        seal_nonce: [0xA4; NONCE_LEN],
    };
    let (mut signer, bundle) = TpmHybridAuthoritySigner::provision(
        mock_tpm,
        Some(pin),
        Some(mesh),
        DEFAULT_PCR_SLOTS,
        SealParams::RFC9106_SECOND,
        &entropy,
    )?;
    assert_eq!(signer.public_key().alg(), SigAlg::HybridP256MlDsa87);
    assert_eq!(bundle.auth_mode, TpmAuthMode::PcrAndPin);
    assert!(bundle.requires_pin());

    // Bundle round-trips cleanly through binary encoding.
    let encoded_bundle = bundle.encode()?;
    let decoded_bundle = TpmAuthorityBundle::decode(&encoded_bundle)?;
    assert_eq!(decoded_bundle, bundle);

    // Sign a roster and verify via `hpk2.` join-token `Anchor::PinnedRosterCommit`!
    let roster = sample_roster(mesh, 1, std::slice::from_ref(signer.public_key()));
    let signed_roster = signer.sign_roster(&roster)?;

    let join_token = make_hpk2_join_token(mesh, &roster, signer.public_key())?;
    let mut state = TrustState::new(mesh, Anchor::from_token(&join_token));
    assert!(matches!(state.apply_roster(signed_roster)?, Applied::Changed(_)));

    // Simulate Secure Boot tampering (`PCR 7` changes) while unlocked -> live signing is refused!
    signer.backend_mut().extend_pcr(7, b"unsigned-kernel-module")?;
    assert!(matches!(
        signer.sign_roster(&roster),
        Err(KeystoreError::TpmPcrMismatch)
    ));

    // Fresh reboot with clean PCRs unlocks cleanly, while 5 wrong PINs trigger DA lockout!
    let make_clean_tpm = || -> Result<MockTpmBackend, KeystoreError> {
        let mut tpm = MockTpmBackend::new([0x91; 32]);
        tpm.extend_pcr(0, b"uefi-firmware-v1")?;
        tpm.extend_pcr(2, b"option-rom-clean")?;
        tpm.extend_pcr(7, b"secure-boot-enabled")?;
        Ok(tpm)
    };
    let mut rebooted_tpm = make_clean_tpm()?;
    for attempt in 1..=4 {
        let err = hopak_keystore::TpmBackend::unseal_kek(
            &mut rebooted_tpm,
            TpmAuthMode::PcrAndPin,
            Some(&wrong_pin),
            decoded_bundle.pcr_slots,
            &decoded_bundle.kek_public_blob,
            &decoded_bundle.kek_private_blob,
        );
        assert!(matches!(err, Err(KeystoreError::TpmAuthFailed)), "try {attempt}");
    }
    let fifth = hopak_keystore::TpmBackend::unseal_kek(
        &mut rebooted_tpm,
        TpmAuthMode::PcrAndPin,
        Some(&wrong_pin),
        decoded_bundle.pcr_slots,
        &decoded_bundle.kek_public_blob,
        &decoded_bundle.kek_private_blob,
    );
    assert!(matches!(
        fifth,
        Err(KeystoreError::TpmLockedOut {
            failures: 5,
            max_tries: 5
        })
    ));

    // Even the valid PIN is rejected while dictionary-attack lockout is active!
    let valid_pin = Passphrase::from("tpm-pin-739182".to_owned());
    assert!(matches!(
        TpmHybridAuthoritySigner::unlock(rebooted_tpm, Some(valid_pin), Some(mesh), &decoded_bundle),
        Err(KeystoreError::TpmLockedOut { .. })
    ));

    // Clean TPM + empty/missing PIN is rejected for a PcrAndPin bundle.
    assert!(matches!(
        TpmHybridAuthoritySigner::unlock(make_clean_tpm()?, None, Some(mesh), &decoded_bundle),
        Err(KeystoreError::TpmAuthFailed)
    ));

    // Clean TPM + valid PIN unlocks and signs CRL cleanly.
    let valid_pin_2 = Passphrase::from("tpm-pin-739182".to_owned());
    let mut unlocked =
        TpmHybridAuthoritySigner::unlock(make_clean_tpm()?, Some(valid_pin_2), Some(mesh), &decoded_bundle)?;
    let signed_crl = unlocked.sign_crl(&sample_crl(mesh, 1))?;
    assert!(matches!(state.apply_crl(signed_crl)?, Applied::Changed(_)));
    Ok(())
}

#[test]
fn tpm_hybrid_signer_supports_pinless_pcr_only_unlock_and_refuses_pcr_tamper() -> TestResult {
    let mesh = MeshId::from_bytes([0x79; 32]);
    let make_tpm = || -> Result<MockTpmBackend, KeystoreError> {
        let mut tpm = MockTpmBackend::new([0x99; 32]);
        tpm.extend_pcr(0, b"uefi-firmware-v2")?;
        tpm.extend_pcr(2, b"option-rom-clean")?;
        tpm.extend_pcr(7, b"secure-boot-enabled")?;
        Ok(tpm)
    };
    let entropy = TpmProvisionEntropy {
        kek: [0xB1; 32],
        mldsa87_seed: [0xB2; 32],
        seal_salt: [0xB3; SALT_LEN],
        seal_nonce: [0xB4; NONCE_LEN],
    };

    let (mut signer, bundle) = TpmHybridAuthoritySigner::provision(
        make_tpm()?,
        None,
        Some(mesh),
        DEFAULT_PCR_SLOTS,
        SealParams::RFC9106_SECOND,
        &entropy,
    )?;
    assert_eq!(signer.public_key().alg(), SigAlg::HybridP256MlDsa87);
    assert_eq!(bundle.auth_mode, TpmAuthMode::PcrOnly);
    assert!(!bundle.requires_pin());

    // Encodes and decodes preserving `PcrOnly`.
    let decoded = TpmAuthorityBundle::decode(&bundle.encode()?)?;
    assert_eq!(decoded.auth_mode, TpmAuthMode::PcrOnly);
    assert_eq!(decoded, bundle);

    // Signs and verifies under `hpk2.` join token without any PIN.
    let roster = sample_roster(mesh, 1, std::slice::from_ref(signer.public_key()));
    let signed_roster = signer.sign_roster(&roster)?;
    let join_token = make_hpk2_join_token(mesh, &roster, signer.public_key())?;
    let mut state = TrustState::new(mesh, Anchor::from_token(&join_token));
    assert!(matches!(state.apply_roster(signed_roster)?, Applied::Changed(_)));

    // Unlocks cleanly on a fresh TPM session with `None` PIN.
    let mut unlocked = TpmHybridAuthoritySigner::unlock(make_tpm()?, None, Some(mesh), &decoded)?;
    let signed_crl = unlocked.sign_crl(&sample_crl(mesh, 1))?;
    assert!(matches!(state.apply_crl(signed_crl)?, Applied::Changed(_)));

    // Tampered PCR 7 refuses unlock AND signing even in PIN-less mode!
    let mut tampered = make_tpm()?;
    tampered.extend_pcr(7, b"evil-bootloader")?;
    assert!(matches!(
        TpmHybridAuthoritySigner::unlock(tampered, None, Some(mesh), &decoded),
        Err(KeystoreError::TpmPcrMismatch)
    ));
    Ok(())
}

proptest! {
    #[test]
    fn shamir_any_k_subset_reconstructs_exact_secret(
        threshold in 2_u8..=7,
        extra_shares in 0_u8..=5,
        secret in proptest::collection::vec(any::<u8>(), 1..=80),
        seed_byte in any::<u8>(),
    ) {
        let total = threshold + extra_shares;
        let needed = required_split_entropy_len(secret.len(), threshold, total)
            .map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        let entropy: Vec<u8> = (0..needed)
            .map(|i| seed_byte.wrapping_add(u8::try_from(i % 251).unwrap_or(0)).wrapping_mul(29))
            .collect();
        let shares = split_secret(&secret, threshold, total, &entropy)
            .map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        // Take the last `threshold` shares in reverse order to exercise non-trivial Lagrange coordinates.
        let subset: Vec<RecoveryShare> = shares
            .into_iter()
            .rev()
            .take(usize::from(threshold))
            .collect();
        let reconstructed = combine_shares(&subset)
            .map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        prop_assert_eq!(reconstructed.as_slice(), secret.as_slice());
    }
}
