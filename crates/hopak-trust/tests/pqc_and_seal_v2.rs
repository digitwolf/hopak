//! Behavioral tests for post-quantum/hybrid `SigAlg` (`2..=5`), `SignTranscript` fault-injection guards,
//! `hpk2.` `Anchor::PinnedRosterCommit` roster verification, and `hpkseal` v2 domain-separated
//! hardware/software sealing (`DESIGN.md` row 171).
#![expect(
    clippy::expect_used,
    clippy::panic_in_result_fn,
    reason = "workspace member integration test"
)]

use aws_lc_rs::encoding::{AsBigEndian, EcPublicKeyCompressedBin};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, PqdsaKeyPair};
use ed25519_dalek::Signer as _;
use hopak_proto::signed::encode_payload;
use hopak_proto::{JoinToken, MeshId, Roles, Roster, SigPublicKey, TokenAuthority, wire};
use hopak_trust::seal::{self, HEADER_V2_LEN, KdfMode, NONCE_LEN, SALT_LEN, SealPurpose, SealV2Context};
use hopak_trust::{
    Anchor, Applied, IdentitySecretKey, KeyError, Passphrase, RosterRejection, SealError, SealParams,
    SignTranscript, Signature, Signed, SignedError, TrustState, check_signature_key, normalize_p256_low_s,
    roster_hash,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Builds a valid minimal `Roster` listing `authorities` in rank order.
fn make_roster(mesh: MeshId, serial: u64, authorities: &[SigPublicKey]) -> Roster {
    let hub = IdentitySecretKey::from_bytes(&[0xB1; 32]);
    let message = wire::Roster {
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
    Roster::from_payload(encode_payload(&message).expect("roster encodes")).expect("valid roster")
}

/// Generates an `EcdsaP256` keypair and compressed SEC1 33-byte `SigPublicKey`.
fn gen_p256() -> (EcdsaKeyPair, [u8; 33], SigPublicKey) {
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("p256 keygen");
    let compressed =
        AsBigEndian::<EcPublicKeyCompressedBin>::as_be_bytes(pair.public_key()).expect("compressed p256");
    let raw: [u8; 33] = compressed.as_ref().try_into().expect("33 bytes");
    (pair, raw, SigPublicKey::ecdsa_p256(raw))
}

/// Deterministically derives an `ML-DSA-87` keypair from `seed`.
fn gen_mldsa87(seed: [u8; 32]) -> (PqdsaKeyPair, [u8; 2592], SigPublicKey) {
    let pair = PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &seed).expect("mldsa87 from seed");
    let raw: [u8; 2592] = pair.public_key().as_ref().try_into().expect("2592 bytes");
    (pair, raw, SigPublicKey::mldsa87(raw))
}

#[test]
fn ecdsa_p256_signs_via_transcript_and_rejects_high_s_malleability() -> TestResult {
    let mesh = MeshId::from_bytes([0x41; 32]);
    let (p256_pair, p256_raw, p256_pub) = gen_p256();
    check_signature_key(&p256_pub)?;

    // Uncompressed prefix byte (`0x04`) in 33-byte slot is rejected as non-canonical.
    let mut bad_prefix = p256_raw;
    bad_prefix[0] = 0x04;
    assert!(matches!(
        check_signature_key(&SigPublicKey::ecdsa_p256(bad_prefix)),
        Err(KeyError::NotCanonical { .. })
    ));

    let roster = make_roster(mesh, 1, std::slice::from_ref(&p256_pub));
    let transcript = SignTranscript::prepare(&roster, &p256_pub)?;
    assert_eq!(
        transcript.message_bytes().len(),
        hopak_trust::PQ_SIGNING_INPUT_LEN
    );

    let rng = SystemRandom::new();
    let raw_sig = p256_pair
        .sign(&rng, transcript.message_bytes())
        .map_err(|e| format!("{e:?}"))?;
    let mut sig64: [u8; 64] = raw_sig.as_ref().try_into()?;
    assert!(normalize_p256_low_s(&mut sig64));

    let signed = transcript.complete(Signature::ecdsa_p256(sig64))?;
    let verified = signed.verify(mesh, p256_pub.clone())?;
    assert_eq!(verified.signer(), p256_pub);

    // Construct the malleable `(r, n - s)` high-S counterpart and confirm strict verification rejects it.
    let order_n: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBC,
        0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
    ];
    let mut high_s = sig64;
    let mut borrow = 0_i16;
    for (s_byte, &n_byte) in high_s[32..].iter_mut().rev().zip(order_n.iter().rev()) {
        let diff = i16::from(n_byte) - i16::from(*s_byte) - borrow;
        if diff < 0 {
            *s_byte = u8::try_from(diff + 256)?;
            borrow = 1;
        } else {
            *s_byte = u8::try_from(diff)?;
            borrow = 0;
        }
    }
    let mut wire_msg = verified.to_wire();
    wire_msg.sig = high_s.to_vec();
    let malleable = Signed::<Roster>::from_wire(wire_msg)?;
    assert!(matches!(
        malleable.verify(mesh, p256_pub),
        Err(SignedError::Signature { .. })
    ));
    Ok(())
}

#[test]
fn mldsa87_and_hybrid_ed25519_enforce_dual_verification_and_fault_guard() -> TestResult {
    let mesh = MeshId::from_bytes([0x42; 32]);
    let (pq_pair, pq_raw, pq_pub) = gen_mldsa87([0x55; 32]);
    let ed_signing = ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]);
    let ed_pub_bytes = ed_signing.verifying_key().to_bytes();

    let hyb_ed_pub = SigPublicKey::hybrid_ed25519_mldsa87(ed_pub_bytes, &pq_raw);
    check_signature_key(&pq_pub)?;
    check_signature_key(&hyb_ed_pub)?;

    // 1. Pure ML-DSA-87 + fault-injection guard in `SignTranscript::complete`.
    let roster = make_roster(mesh, 1, &[pq_pub.clone(), hyb_ed_pub.clone()]);
    let tx_pq = SignTranscript::prepare(&roster, &pq_pub)?;
    let mut pq_sig = [0_u8; 4627];
    let written = pq_pair
        .sign(tx_pq.message_bytes(), &mut pq_sig)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(written, 4627);
    let mut faulty_pq_sig = pq_sig;
    faulty_pq_sig[100] ^= 0x01;
    let tx_fault = SignTranscript::prepare(&roster, &pq_pub)?;
    assert!(matches!(
        tx_fault.complete(Signature::mldsa87(faulty_pq_sig)),
        Err(SignedError::Signature { .. })
    ));
    let verified_pq = tx_pq.complete(Signature::mldsa87(pq_sig))?.verify(mesh, pq_pub)?;
    assert_eq!(verified_pq.object().serial().get(), 1);

    // 2. HybridEd25519MlDsa87: both halves must verify; corrupting either half alone fails.
    let tx_hyb_ed = SignTranscript::prepare(&roster, &hyb_ed_pub)?;
    let ed_sig = ed_signing.sign(tx_hyb_ed.message_bytes()).to_bytes();
    let mut pq_sig_ed = [0_u8; 4627];
    let _ = pq_pair
        .sign(tx_hyb_ed.message_bytes(), &mut pq_sig_ed)
        .map_err(|e| format!("{e:?}"))?;
    let signed_hyb_ed = tx_hyb_ed.complete(Signature::hybrid_ed25519_mldsa87(&ed_sig, &pq_sig_ed))?;
    let wire_hyb_ed = signed_hyb_ed.into_wire();

    let mut bad_classical = wire_hyb_ed.clone();
    bad_classical.sig[10] ^= 0x80;
    assert!(matches!(
        Signed::<Roster>::from_wire(bad_classical)?.verify(mesh, hyb_ed_pub.clone()),
        Err(SignedError::Signature { .. })
    ));

    let mut bad_pq = wire_hyb_ed.clone();
    bad_pq.sig[500] ^= 0x80;
    assert!(matches!(
        Signed::<Roster>::from_wire(bad_pq)?.verify(mesh, hyb_ed_pub.clone()),
        Err(SignedError::Signature { .. })
    ));

    let _ok = Signed::<Roster>::from_wire(wire_hyb_ed)?.verify(mesh, hyb_ed_pub)?;
    Ok(())
}

#[test]
fn hybrid_p256_mldsa87_anchors_trust_state_via_hpk2_token_commit() -> TestResult {
    let mesh = MeshId::from_bytes([0x43; 32]);
    let (pq_pair, pq_raw, _) = gen_mldsa87([0x57; 32]);
    let (p256_pair, p256_raw, _) = gen_p256();
    let hyb_p256_pub = SigPublicKey::hybrid_p256_mldsa87(p256_raw, &pq_raw);
    check_signature_key(&hyb_p256_pub)?;

    let roster = make_roster(mesh, 1, std::slice::from_ref(&hyb_p256_pub));
    let tx_hyb_p256 = SignTranscript::prepare(&roster, &hyb_p256_pub)?;
    let rng = SystemRandom::new();
    let p256_raw_sig = p256_pair
        .sign(&rng, tx_hyb_p256.message_bytes())
        .map_err(|e| format!("{e:?}"))?;
    let mut p256_sig64: [u8; 64] = p256_raw_sig.as_ref().try_into()?;
    assert!(normalize_p256_low_s(&mut p256_sig64));
    let mut pq_sig_p256 = [0_u8; 4627];
    let _ = pq_pair
        .sign(tx_hyb_p256.message_bytes(), &mut pq_sig_p256)
        .map_err(|e| format!("{e:?}"))?;
    let signed_hyb_p256 = tx_hyb_p256.complete(Signature::hybrid_p256_mldsa87(&p256_sig64, &pq_sig_p256))?;

    let (auth_pub, auth_commit) = TokenAuthority::encode_key_fields(&hyb_p256_pub);
    assert_eq!(auth_pub, [] as [u8; 0]);
    assert_eq!(auth_commit.len(), 48);
    let token_wire = wire::Token {
        mesh_id: mesh.into(),
        authority_pub: auth_pub,
        roster_serial: 1,
        roster_hash: roster_hash(&roster).into(),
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
    let encoded_token = hopak_proto::token::encode(&token_wire)?;
    assert!(encoded_token.expose_str().starts_with("hpk2."));
    let join_token: JoinToken = encoded_token.expose_str().parse()?;
    let anchor = Anchor::from_token(&join_token);
    assert!(matches!(anchor, Anchor::PinnedRosterCommit { .. }));

    let mut state = TrustState::new(mesh, anchor);
    // An unrelated authority's signed roster is rejected before full decode as `UnknownSigner`.
    let stranger = hopak_trust::AuthoritySecretKey::from_bytes(&[0xEE; 32]);
    let stranger_roster = make_roster(mesh, 1, &[stranger.public_key()]);
    assert!(matches!(
        state.apply_roster(stranger.sign(&stranger_roster)),
        Err(RosterRejection::UnknownSigner { .. })
    ));

    // The genuine hybrid-signed pinned roster verifies and anchors the TrustState!
    let outcome = state.apply_roster(signed_hyb_p256)?;
    assert!(matches!(outcome, Applied::Changed(_)));
    assert_eq!(state.serial().map(u64::from), Some(1));
    Ok(())
}

#[test]
fn hpkseal_v2_enforces_purpose_mesh_hardware_combiner_and_passphrase_policy() -> TestResult {
    for candidate in ["short", "aaaaaaaaaaaaaaaaaaaa", "abcdefghijklmnop"] {
        let weak = Passphrase::from(candidate.to_owned());
        assert!(matches!(
            weak.validate_software_policy(),
            Err(SealError::WeakPassphrase { .. })
        ));
    }

    let strong = Passphrase::from("horse-staple-quantum-tpm-2026!".to_owned());
    strong.validate_software_policy()?;

    // RAM-adaptive parameters stay within `SealParams::new` bounds at every memory tier.
    for avail_mib in [128_u64, 512, 1024, 2048, 8192] {
        let p = SealParams::for_available_ram_kib(avail_mib * 1024);
        assert_eq!(SealParams::new(p.memory_kib(), p.passes(), p.lanes())?, p);
    }

    let mesh_a = MeshId::from_bytes([0xAA; 32]);
    let mesh_b = MeshId::from_bytes([0xBB; 32]);
    let hw_secret = [0x77_u8; 32];
    let wrong_hw = [0x78_u8; 32];
    let salt = [0x11_u8; SALT_LEN];
    let nonce = [0x22_u8; NONCE_LEN];
    let secret_payload = [0x99_u8; 64];

    let hw_ctx = SealV2Context::hardware(SealPurpose::AuthorityKey, Some(mesh_a), &hw_secret);
    let sealed_hw = seal::seal_v2(
        &strong,
        hw_ctx,
        &secret_payload,
        SealParams::RFC9106_SECOND,
        salt,
        nonce,
    )?;
    assert_eq!(
        sealed_hw.len(),
        HEADER_V2_LEN + secret_payload.len() + seal::TAG_LEN
    );

    let Some(info) = seal::peek_v2_header(&sealed_hw)? else {
        return Err("expected v2 header".into());
    };
    assert_eq!(info.purpose, SealPurpose::AuthorityKey);
    assert_eq!(info.kdf_mode, KdfMode::Argon2idHardware);
    assert_eq!(info.mesh_id, Some(mesh_a));

    // Purpose, KDF-mode, mesh, and hardware-KEK mismatches all fail cleanly.
    assert!(matches!(
        seal::open_v2(
            &strong,
            SealV2Context::hardware(SealPurpose::WebAdminCa, Some(mesh_a), &hw_secret),
            &sealed_hw,
        ),
        Err(SealError::PurposeMismatch {
            expected: SealPurpose::WebAdminCa,
            got: SealPurpose::AuthorityKey,
        })
    ));
    assert!(matches!(
        seal::open_v2(
            &strong,
            SealV2Context::software(SealPurpose::AuthorityKey, Some(mesh_a)),
            &sealed_hw,
        ),
        Err(SealError::KdfModeMismatch { .. })
    ));
    assert!(matches!(
        seal::open_v2(
            &strong,
            SealV2Context::hardware(SealPurpose::AuthorityKey, Some(mesh_b), &hw_secret),
            &sealed_hw,
        ),
        Err(SealError::MeshMismatch)
    ));
    assert!(matches!(
        seal::open_v2(
            &strong,
            SealV2Context::hardware(SealPurpose::AuthorityKey, Some(mesh_a), &wrong_hw),
            &sealed_hw,
        ),
        Err(SealError::WrongPassphrase)
    ));

    let opened = seal::open_any(&strong, hw_ctx, &sealed_hw)?;
    assert_eq!(opened.expose_bytes(), &secret_payload);

    // `open_any` also transparently opens v1 sealed files when no hardware secret is expected.
    let v1 = seal::seal(&strong, &secret_payload, SealParams::RFC9106_SECOND, salt, nonce)?;
    assert_eq!(seal::peek_v2_header(&v1)?, None);
    let opened_v1 = seal::open_any(
        &strong,
        SealV2Context::software(SealPurpose::AuthorityKey, Some(mesh_a)),
        &v1,
    )?;
    assert_eq!(opened_v1.expose_bytes(), &secret_payload);
    Ok(())
}
