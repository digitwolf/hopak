//! Integration tests for strict 3-tier PKI typestates (`RootCa` -> `IssuingCa` -> Leaf),
//! cert-bound `AuthN`/`AuthZ` claims, Security Posture Verification (SPV) per-participant
//! preferences, hardware key attestation, automatic permission-change re-issuance & rotation,
//! and certificate-bound operational signatures (`DESIGN.md` sections 3.6 and 10.4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration tests panic on assertion failure"
)]

use std::collections::BTreeSet;
use std::time::Duration;

use hopak_pki::{
    AttestationTrustAnchors, CERT_ROTATION_SECS, CRL_REASON_SUPERSEDED, CaSigner, CertRotationRegistry,
    ChainVerifyError, DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS, DEFAULT_ROOT_CA_LIFETIME_SECS,
    DEFAULT_ROTATION_CRL_VALIDITY_SECS, IssuingCa, KeyAttestationEvidence, LeafClaims, LeafUsage,
    NameConstraintsSpec, OID_ANDROID_KEY_ATTESTATION, PkiError, PkiKeyPair, PkiSigAlg, RootCa,
    SubjectAltName, TrustPolicy, TrustStore, VerifiedCsr, build_csr, extract_basic_constraints,
    extract_leaf_claims, has_critical_name_constraints, peer_mesh_dns_name, sign_with_operational_leaf,
    tpm2_attestation_signing_input, verify_cert_bound_signature, verify_key_attestation,
    verify_key_attestation_with_anchors,
};
use hopak_proto::{
    AttestationLevel, CertRole, HardwareRot, MeshId, NodeId, OsFamily, OsPosture, OsVersion, PosturePolicy,
    PostureViolation, SecurityPosture, WgPublicKey,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

/// Reference timestamp: `2026-12-11T00:00:00Z`.
const NOW_UNIX: u64 = 1_796_947_200;

fn unix_time(secs: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(secs))
}

fn setup_three_tier_ca(alg: PkiSigAlg, mesh_id: MeshId) -> (RootCa, IssuingCa, TrustStore) {
    let root = RootCa::new_root(
        PkiKeyPair::generate(alg).expect("root key"),
        "Hopak Embedded Test Root G1",
        NOW_UNIX - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("root CA");
    let constraints = NameConstraintsSpec::for_mesh(mesh_id, Vec::new());
    let issuing = root
        .issue_issuing_ca(
            PkiKeyPair::generate(alg).expect("issuing key"),
            "Hopak Mesh Issuing CA",
            Some(&constraints),
            NOW_UNIX - 600,
            DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
        )
        .expect("issuing CA");
    let store = TrustStore::from_policy(&TrustPolicy::Explicit {
        roots_der: vec![root.cert_der().to_vec()],
    })
    .expect("trust store");
    (root, issuing, store)
}

#[test]
fn strict_three_tier_rejects_root_to_leaf_shortcuts_and_ca_as_leaf() {
    let mesh = MeshId::from_bytes([0x11; 32]);
    let peer = WgPublicKey::from_bytes([0x22; 32]);
    let (root, issuing, store) = setup_three_tier_ca(PkiSigAlg::MlDsa87, mesh);

    // Typestate checks on load: RootCa rejects pathLen=0 Issuing CA, IssuingCa rejects Root CA.
    let issuing_key_dup =
        PkiKeyPair::from_pkcs8(issuing.key_pair().to_pkcs8_der().expect("pk8").secret_pkcs8_der())
            .expect("reload issuing key");
    let _err = RootCa::from_key_and_cert(issuing_key_dup, issuing.cert_der())
        .expect_err("pathLen=0 Issuing CA must not load as Tier-0 RootCa");

    let root_key_dup = PkiKeyPair::from_pkcs8(
        root.key_pair()
            .to_pkcs8_der()
            .expect("root pk8")
            .secret_pkcs8_der(),
    )
    .expect("reload root key");
    let _err = IssuingCa::from_key_and_cert(root_key_dup, root.cert_der())
        .expect_err("Tier-0 Root CA must not load as Tier-1 IssuingCa");

    // 1. Presenting an Issuing CA directly as an operational leaf is rejected with CaCertUsedAsLeaf.
    let err = store
        .verify_chain(
            &CertificateDer::from(issuing.cert_der()),
            &[],
            &[],
            LeafUsage::MutualPeerAuth,
            None,
            unix_time(NOW_UNIX),
        )
        .expect_err("Issuing CA must never be accepted as an operational leaf");
    assert!(
        matches!(
            err,
            PkiError::Chain {
                kind: ChainVerifyError::CaCertUsedAsLeaf
            }
        ),
        "expected CaCertUsedAsLeaf, got {err:?}"
    );

    // 2. Direct Root -> Leaf shortcut (bypassing Issuing CA) is rejected with MissingIssuingCa.
    let raw_root_signer = CaSigner::from_key_and_cert(
        PkiKeyPair::from_pkcs8(
            root.key_pair()
                .to_pkcs8_der()
                .expect("root pk8")
                .secret_pkcs8_der(),
        )
        .expect("reload root"),
        root.cert_der(),
    )
    .expect("raw root signer");
    let leaf_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("leaf key");
    let dns = peer_mesh_dns_name(peer, mesh);
    let direct_leaf = raw_root_signer
        .issue_leaf_for_spki(
            leaf_key.spki_der(),
            &dns,
            &[SubjectAltName::Dns(dns.clone())],
            LeafUsage::MutualPeerAuth,
            NOW_UNIX - 60,
            CERT_ROTATION_SECS,
        )
        .expect("direct root-signed leaf");
    let err = store
        .verify_chain(
            &CertificateDer::from(direct_leaf.as_slice()),
            &[],
            &[],
            LeafUsage::MutualPeerAuth,
            Some(&ServerName::try_from(dns.as_str()).expect("sn")),
            unix_time(NOW_UNIX),
        )
        .expect_err("direct Root -> Leaf shortcut must fail closed");
    assert!(
        matches!(
            err,
            PkiError::Chain {
                kind: ChainVerifyError::MissingIssuingCa
            }
        ),
        "expected MissingIssuingCa, got {err:?}"
    );
}

/// Builds a real signed X.509 v3 leaf certificate with custom raw DER extensions (used to craft
/// vendor Android Key Attestation certificates carrying OID `1.3.6.1.4.1.11129.2.1.17` as well as
/// negative RFC 5280 duplicate-extension fixtures).
fn sign_custom_ext_cert(
    issuer: &CaSigner,
    issuer_name: &str,
    subject_name: &str,
    subject_spki: &[u8],
    extra_extensions_der: &[Vec<u8>],
    serial_byte: u8,
) -> Vec<u8> {
    use hopak_pki::der::{
        der_bit_string, der_explicit_context, der_octet_string, der_oid, der_sequence, der_set,
        der_utf8_string, encode_der_positive_int_bytes, encode_der_u64, encode_validity_window,
    };

    fn cn_dn(cn: &str) -> Vec<u8> {
        let mut atv = der_oid(&[0x55, 0x04, 0x03]);
        atv.extend_from_slice(&der_utf8_string(cn));
        der_sequence(&der_set(&der_sequence(&atv)))
    }

    fn ext(oid: &[u8], critical: bool, val: &[u8]) -> Vec<u8> {
        let mut inner = der_oid(oid);
        if critical {
            inner.extend_from_slice(&[0x01, 0x01, 0xFF]);
        }
        inner.extend_from_slice(&der_octet_string(val));
        der_sequence(&inner)
    }

    let issuer_dn = cn_dn(issuer_name);
    let subject_dn = cn_dn(subject_name);
    let mut exts = ext(&[0x55, 0x1D, 0x13], true, &der_sequence(&[]));
    exts.extend_from_slice(&ext(&[0x55, 0x1D, 0x0F], true, &der_bit_string(7, &[0x80])));
    for extra in extra_extensions_der {
        exts.extend_from_slice(extra);
    }

    let mut tbs = der_explicit_context(0, &encode_der_u64(2));
    tbs.extend_from_slice(&encode_der_positive_int_bytes(&[serial_byte, 0x11, 0x22, 0x33]).expect("serial"));
    tbs.extend_from_slice(&issuer.key_pair().alg().signature_alg_id_der());
    tbs.extend_from_slice(&issuer_dn);
    tbs.extend_from_slice(
        &encode_validity_window(NOW_UNIX - 600, NOW_UNIX + CERT_ROTATION_SECS).expect("val"),
    );
    tbs.extend_from_slice(&subject_dn);
    tbs.extend_from_slice(subject_spki);
    tbs.extend_from_slice(&der_explicit_context(3, &der_sequence(&exts)));
    issuer
        .key_pair()
        .sign_asn1_container(&der_sequence(&tbs))
        .expect("sign custom ext cert")
}

/// Encodes an Android Key Attestation `KeyDescription` extension (`1.3.6.1.4.1.11129.2.1.17`)
/// with the given `(attestation_security_level, keymaster_security_level)` (`0=SW, 1=TEE, 2=SB`).
fn encode_android_key_description_ext(att_level: u8, km_level: u8) -> Vec<u8> {
    use hopak_pki::der::{der_octet_string, der_oid, der_sequence, der_tlv, encode_der_u64};

    let mut kd = encode_der_u64(300);
    kd.extend_from_slice(&der_tlv(0x0A, &[att_level]));
    kd.extend_from_slice(&encode_der_u64(300));
    kd.extend_from_slice(&der_tlv(0x0A, &[km_level]));
    let kd_seq = der_sequence(&kd);

    let mut ext_inner = der_oid(OID_ANDROID_KEY_ATTESTATION);
    ext_inner.extend_from_slice(&der_octet_string(&kd_seq));
    der_sequence(&ext_inner)
}

struct AttestedMintSpec<'a> {
    mesh: MeshId,
    peer: WgPublicKey,
    peer_key: &'a PkiKeyPair,
    evidence: &'a KeyAttestationEvidence,
    anchors: &'a AttestationTrustAnchors,
    os: OsPosture,
    claims: LeafClaims,
}

fn mint_attested_peer_leaf(issuing: &IssuingCa, spec: AttestedMintSpec<'_>) -> (Vec<u8>, String) {
    let dns = peer_mesh_dns_name(spec.peer, spec.mesh);
    let csr = VerifiedCsr::parse_and_verify(
        &build_csr(spec.peer_key, "hopak-peer", &[SubjectAltName::Dns(dns.clone())])
            .expect("csr")
            .csr_der,
    )
    .expect("verified csr");
    let leaf = issuing
        .issue_leaf_from_attested_csr_with_anchors(
            &csr,
            spec.evidence,
            spec.anchors,
            spec.os,
            1,
            spec.claims,
            &[SubjectAltName::Dns(dns.clone())],
            LeafUsage::MutualPeerAuth,
            NOW_UNIX - 60,
            CERT_ROTATION_SECS,
        )
        .expect("attested peer leaf");
    (leaf, dns)
}

fn build_test_vendor_roots_and_tpm_evidence(
    tpm_peer_key: &PkiKeyPair,
    ios_peer_key: &PkiKeyPair,
) -> (
    AttestationTrustAnchors,
    KeyAttestationEvidence,
    KeyAttestationEvidence,
) {
    let vendor_tpm_root = CaSigner::new_root(
        PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("vendor tpm key"),
        "Vendor Attestation Root",
        NOW_UNIX - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("vendor tpm root");
    let vendor_apple_root = CaSigner::new_root(
        PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("vendor apple key"),
        "Apple Test App Attest Root",
        NOW_UNIX - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("vendor apple root");
    let anchors = AttestationTrustAnchors {
        tpm2_ek_roots_der: vec![vendor_tpm_root.cert_der().to_vec()],
        apple_roots_der: vec![vendor_apple_root.cert_der().to_vec()],
        ..AttestationTrustAnchors::default()
    };

    let tpm_ak_key = PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("tpm ak key");
    let tpm_ak_cert = vendor_tpm_root
        .issue_leaf_for_spki(
            tpm_ak_key.spki_der(),
            "tpm2-ak-cert",
            &[SubjectAltName::Uri("urn:tpm:ak:01".to_owned())],
            LeafUsage::ClientAuth,
            NOW_UNIX - 600,
            CERT_ROTATION_SECS,
        )
        .expect("tpm ak cert");
    let quote_digest = [0xA7; 32];
    let pcr_mask = 0b1000_0101;
    let attest_sig = tpm_ak_key
        .sign(&tpm2_attestation_signing_input(
            tpm_peer_key.spki_der(),
            &quote_digest,
            pcr_mask,
        ))
        .expect("tpm ak sig");
    let tpm_ev = KeyAttestationEvidence::Tpm2 {
        ek_cert_chain_der: vec![tpm_ak_cert],
        sig_alg: PkiSigAlg::EcdsaP521Sha512,
        attest_signature: attest_sig,
        quote_digest,
        pcr_mask,
    };

    let ios_attest_cert = vendor_apple_root
        .issue_leaf_for_spki(
            ios_peer_key.spki_der(),
            "apple-app-attest-cred",
            &[SubjectAltName::Uri("urn:apple:app-attest:01".to_owned())],
            LeafUsage::ClientAuth,
            NOW_UNIX - 600,
            CERT_ROTATION_SECS,
        )
        .expect("apple attest cert");
    let ios_ev = KeyAttestationEvidence::AppleSecureEnclave {
        cert_chain_der: vec![ios_attest_cert],
        app_attest_digest: [0x5B; 32],
    };
    (anchors, tpm_ev, ios_ev)
}

struct SpvScenarioLeaves {
    tpm: (Vec<u8>, String),
    sw: (Vec<u8>, String),
    ios: (Vec<u8>, String),
}

fn mint_spv_scenario_leaves(issuing: &IssuingCa, mesh: MeshId) -> SpvScenarioLeaves {
    let peer_tpm = WgPublicKey::from_bytes([0x44; 32]);
    let peer_sw = WgPublicKey::from_bytes([0x55; 32]);
    let peer_old_ios = WgPublicKey::from_bytes([0x66; 32]);
    let tpm_peer_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("tpm peer key");
    let sw_peer_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("sw peer key");
    let ios_peer_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("ios peer key");
    let (anchors, tpm_ev, ios_ev) = build_test_vendor_roots_and_tpm_evidence(&tpm_peer_key, &ios_peer_key);

    let tpm = mint_attested_peer_leaf(
        issuing,
        AttestedMintSpec {
            mesh,
            peer: peer_tpm,
            peer_key: &tpm_peer_key,
            evidence: &tpm_ev,
            anchors: &anchors,
            os: OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 4)),
            claims: LeafClaims::new()
                .with_mesh_id(mesh)
                .with_node_id(NodeId::try_from(1_u32).expect("node 1"))
                .with_peer_key(peer_tpm)
                .with_role(CertRole::Hub)
                .with_role(CertRole::Gateway)
                .with_tag("prod"),
        },
    );
    let empty_anchors = AttestationTrustAnchors::default();
    let sw = mint_attested_peer_leaf(
        issuing,
        AttestedMintSpec {
            mesh,
            peer: peer_sw,
            peer_key: &sw_peer_key,
            evidence: &KeyAttestationEvidence::SoftwareOnly,
            anchors: &empty_anchors,
            os: OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 4)),
            claims: LeafClaims::new()
                .with_mesh_id(mesh)
                .with_peer_key(peer_sw)
                .with_role(CertRole::Hub)
                .with_tag("lab"),
        },
    );
    let ios = mint_attested_peer_leaf(
        issuing,
        AttestedMintSpec {
            mesh,
            peer: peer_old_ios,
            peer_key: &ios_peer_key,
            evidence: &ios_ev,
            anchors: &anchors,
            os: OsPosture::new(OsFamily::Ios, OsVersion::new(16, 5, 0)),
            claims: LeafClaims::new()
                .with_mesh_id(mesh)
                .with_peer_key(peer_old_ios)
                .with_role(CertRole::Spoke),
        },
    );
    SpvScenarioLeaves { tpm, sw, ios }
}

#[test]
fn spv_per_participant_preferences_and_hardware_key_attestation() {
    let mesh = MeshId::from_bytes([0x33; 32]);
    let (_root, issuing, store) = setup_three_tier_ca(PkiSigAlg::MlDsa87, mesh);
    let SpvScenarioLeaves {
        tpm: (tpm_leaf, tpm_dns),
        sw: (sw_leaf, sw_dns),
        ios: (ios_leaf, ios_dns),
    } = mint_spv_scenario_leaves(&issuing, mesh);

    let inter = [CertificateDer::from(issuing.cert_der())];
    let check = |leaf: &[u8], dns: &str, policy: &PosturePolicy| {
        store.verify_chain_with_claims(
            &CertificateDer::from(leaf),
            &inter,
            &[],
            LeafUsage::MutualPeerAuth,
            Some(&ServerName::try_from(dns).expect("sn")),
            Some(mesh),
            policy,
            unix_time(NOW_UNIX),
        )
    };

    // Participant 1 (permissive): accepts software-only device and reports its Software RoT.
    let sw_claims = check(&sw_leaf, &sw_dns, &PosturePolicy::permissive())
        .expect("permissive peer accepts software-only device");
    assert_eq!(
        sw_claims.posture.as_ref().map(|p| p.rot),
        Some(HardwareRot::Software)
    );

    // Participant 2 (strict hardware RoT + min iOS 18.0): accepts TPM hub, rejects software & old iOS.
    let strict = PosturePolicy::strict_hardware_attested()
        .with_min_os_version(OsFamily::Ios, OsVersion::new(18, 0, 0));

    let tpm_claims = check(&tpm_leaf, &tpm_dns, &strict).expect("TPM 2.0 hub passes strict SPV");
    assert_eq!(
        tpm_claims.posture.as_ref().map(|p| (p.rot, p.attestation)),
        Some((HardwareRot::Tpm2, AttestationLevel::MeasuredBoot))
    );
    assert!(tpm_claims.roles.contains(&CertRole::Gateway));
    assert!(tpm_claims.tags.contains("prod"));

    let sw_err = check(&sw_leaf, &sw_dns, &strict).expect_err("strict peer must reject software-only device");
    assert!(
        matches!(
            sw_err,
            PkiError::Posture { ref violation }
                if matches!(**violation, PostureViolation::NoHardwareRot { got: HardwareRot::Software })
        ),
        "expected NoHardwareRot, got {sw_err:?}"
    );

    let ios_err = check(&ios_leaf, &ios_dns, &strict).expect_err("strict peer must reject outdated iOS 16.5");
    assert!(
        matches!(
            ios_err,
            PkiError::Posture { ref violation }
                if matches!(
                    **violation,
                    PostureViolation::OsVersionTooOld {
                        family: OsFamily::Ios,
                        ..
                    }
                )
        ),
        "expected OsVersionTooOld, got {ios_err:?}"
    );
}

#[test]
fn automatic_reissuance_and_crl_revocation_on_permission_change() {
    let mesh = MeshId::from_bytes([0x77; 32]);
    let peer = WgPublicKey::from_bytes([0x88; 32]);
    let (_root, issuing, store) = setup_three_tier_ca(PkiSigAlg::MlDsa87, mesh);
    let device_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("device key");
    let dns = peer_mesh_dns_name(peer, mesh);

    let mut registry = CertRotationRegistry::new();
    let initial = registry
        .enroll(
            &issuing,
            "hub-home",
            &dns,
            device_key.spki_der().to_vec(),
            vec![SubjectAltName::Dns(dns.clone())],
            LeafClaims::new()
                .with_mesh_id(mesh)
                .with_peer_key(peer)
                .with_role(CertRole::Hub)
                .with_tag("home")
                .with_posture(
                    SecurityPosture::new(
                        OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 4)),
                        HardwareRot::Tpm2,
                        AttestationLevel::MeasuredBoot,
                        1,
                    )
                    .with_attestation_digest([0xC1; 32]),
                ),
            LeafUsage::MutualPeerAuth,
            NOW_UNIX - 120,
            CERT_ROTATION_SECS,
        )
        .expect("initial enrollment");

    // Promote hub-home to Gateway + Exit -> triggers automatic revocation of old cert + re-issuance.
    let new_roles: BTreeSet<CertRole> = [CertRole::Hub, CertRole::Gateway, CertRole::Exit]
        .into_iter()
        .collect();
    let rotated = registry
        .rotate_on_permission_change(
            &issuing,
            "hub-home",
            Some(new_roles),
            None,
            None,
            None,
            NOW_UNIX - 30,
            CERT_ROTATION_SECS,
            DEFAULT_ROTATION_CRL_VALIDITY_SECS,
        )
        .expect("automatic rotation on permission change");

    assert_ne!(rotated.revoked_serial, rotated.new_serial);
    assert_eq!(rotated.new_epoch, 2);
    assert_eq!(rotated.updated_crl.crl_number, 1);
    assert_eq!(
        registry.revoked_entries().first().and_then(|e| e.reason),
        Some(CRL_REASON_SUPERSEDED)
    );

    let inter = [CertificateDer::from(issuing.cert_der())];
    let crls = vec![rotated.updated_crl.crl_der.clone()];
    let sn = ServerName::try_from(dns.as_str()).expect("sn");

    // Superseded certificate is IMMEDIATELY rejected by the updated Issuing CA CRL.
    let old_err = store
        .verify_chain_with_claims(
            &CertificateDer::from(initial.active_cert_der.as_slice()),
            &inter,
            &crls,
            LeafUsage::MutualPeerAuth,
            Some(&sn),
            Some(mesh),
            &PosturePolicy::require_hardware_rot(),
            unix_time(NOW_UNIX),
        )
        .expect_err("superseded leaf must be revoked immediately");
    assert!(
        matches!(
            old_err,
            PkiError::Chain {
                kind: ChainVerifyError::Revoked
            }
        ),
        "expected Revoked, got {old_err:?}"
    );

    // Newly re-issued leaf (same hardware SPKI!) passes immediately with Exit + Gateway roles and epoch 2.
    let new_claims = store
        .verify_chain_with_claims(
            &CertificateDer::from(rotated.new_cert_der.as_slice()),
            &inter,
            &crls,
            LeafUsage::MutualPeerAuth,
            Some(&sn),
            Some(mesh),
            &PosturePolicy::require_hardware_rot().with_required_role(CertRole::Exit),
            unix_time(NOW_UNIX),
        )
        .expect("re-issued leaf verifies with updated Exit role");
    assert_eq!(new_claims.spki_der, device_key.spki_der());
    assert_eq!(new_claims.posture.as_ref().map(|p| p.posture_epoch), Some(2));
    assert!(new_claims.roles.contains(&CertRole::Exit));
    assert_eq!(
        extract_leaf_claims(&rotated.new_cert_der)
            .expect("extract")
            .serial,
        rotated.new_serial
    );
}

#[test]
fn cert_bound_operational_signatures_enforce_role_chain_crl_and_spv() {
    let mesh = MeshId::from_bytes([0xAA; 32]);
    let (_root, issuing, store) = setup_three_tier_ca(PkiSigAlg::MlDsa87, mesh);

    // Authority operational leaf (Tier 2) signed by Tier-1 Issuing CA.
    let auth_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("authority leaf key");
    let auth_dns = format!("auth.{}", hopak_pki::mesh_dns_zone(mesh));
    let auth_leaf = issuing
        .issue_operational_leaf(
            auth_key.spki_der(),
            &auth_dns,
            &[SubjectAltName::Dns(auth_dns.clone())],
            &LeafClaims::new()
                .with_mesh_id(mesh)
                .with_role(CertRole::Authority)
                .with_posture(
                    SecurityPosture::new(
                        OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 4)),
                        HardwareRot::Tpm2,
                        AttestationLevel::MeasuredBoot,
                        1,
                    )
                    .with_attestation_digest([0xC1; 32]),
                ),
            LeafUsage::ClientAuth,
            NOW_UNIX - 60,
            CERT_ROTATION_SECS,
        )
        .expect("authority leaf");

    let payload = b"roster-serial-42-canonical-bytes";
    let bound = sign_with_operational_leaf(
        &auth_key,
        vec![auth_leaf, issuing.cert_der().to_vec()],
        b"roster",
        payload,
    )
    .expect("sign with authority leaf");

    // Verifies under strict hardware-attested policy when Authority role is required.
    let claims = verify_cert_bound_signature(
        &bound,
        &store,
        &[],
        CertRole::Authority,
        Some(mesh),
        &PosturePolicy::strict_hardware_attested(),
        b"roster",
        payload,
        unix_time(NOW_UNIX),
    )
    .expect("authority leaf signature verifies");
    assert!(claims.roles.contains(&CertRole::Authority));

    // Rejects tampered payload.
    let _err = verify_cert_bound_signature(
        &bound,
        &store,
        &[],
        CertRole::Authority,
        Some(mesh),
        &PosturePolicy::strict_hardware_attested(),
        b"roster",
        b"tampered",
        unix_time(NOW_UNIX),
    )
    .expect_err("tampered payload must fail signature check");

    // Rejects wrong required role (Hub instead of Authority).
    let role_err = verify_cert_bound_signature(
        &bound,
        &store,
        &[],
        CertRole::Hub,
        Some(mesh),
        &PosturePolicy::strict_hardware_attested(),
        b"roster",
        payload,
        unix_time(NOW_UNIX),
    )
    .expect_err("authority cert must not authorize Hub operation without Hub role");
    assert!(matches!(
        role_err,
        PkiError::Posture { ref violation }
            if matches!(**violation, PostureViolation::MissingRole { required: CertRole::Hub })
    ));
}

fn make_vendor_and_rogue_roots() -> (CaSigner, CaSigner, AttestationTrustAnchors) {
    let vendor_root = CaSigner::new_root(
        PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("vendor key"),
        "Vendor Attestation Root",
        NOW_UNIX - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("vendor root");
    let rogue_root = CaSigner::new_root(
        PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("rogue key"),
        "Vendor Attestation Root",
        NOW_UNIX - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("rogue root");
    let anchors = AttestationTrustAnchors {
        tpm2_ek_roots_der: vec![vendor_root.cert_der().to_vec()],
        apple_roots_der: vec![vendor_root.cert_der().to_vec()],
        android_roots_der: vec![vendor_root.cert_der().to_vec()],
        hsm_roots_der: vec![vendor_root.cert_der().to_vec()],
    };
    (vendor_root, rogue_root, anchors)
}

#[test]
fn android_key_attestation_verifies_key_description_and_fails_closed() {
    let device_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("device key");
    let other_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("other key");
    let (vendor_root, rogue_root, anchors) = make_vendor_and_rogue_roots();

    let sb_cert = sign_custom_ext_cert(
        &vendor_root,
        "Vendor Attestation Root",
        "android-strongbox",
        device_key.spki_der(),
        &[encode_android_key_description_ext(2, 2)],
        0x11,
    );
    let sb_ev = KeyAttestationEvidence::AndroidKeyAttestation {
        cert_chain_der: vec![sb_cert],
    };
    let _no_anchor = verify_key_attestation(&sb_ev, device_key.spki_der())
        .expect_err("Android attestation without anchors MUST fail closed");
    let verified_sb =
        verify_key_attestation_with_anchors(&sb_ev, device_key.spki_der(), &anchors, unix_time(NOW_UNIX))
            .expect("valid StrongBox chain must verify");
    assert_eq!(verified_sb.rot, HardwareRot::StrongBox);
    assert_eq!(verified_sb.level, AttestationLevel::HardwareAttested);
    assert!(verified_sb.digest.is_some());
    let _wrong_spki =
        verify_key_attestation_with_anchors(&sb_ev, other_key.spki_der(), &anchors, unix_time(NOW_UNIX))
            .expect_err("Android attestation with mismatched SPKI MUST fail closed");

    let tee_cert = sign_custom_ext_cert(
        &vendor_root,
        "Vendor Attestation Root",
        "android-tee",
        device_key.spki_der(),
        &[encode_android_key_description_ext(1, 2)],
        0x12,
    );
    let verified_tee = verify_key_attestation_with_anchors(
        &KeyAttestationEvidence::AndroidKeyAttestation {
            cert_chain_der: vec![tee_cert],
        },
        device_key.spki_der(),
        &anchors,
        unix_time(NOW_UNIX),
    )
    .expect("valid TEE chain must verify");
    assert_eq!(verified_tee.rot, HardwareRot::AndroidTee);

    for (cn, exts, serial, issuer) in [
        (
            "android-sw",
            vec![encode_android_key_description_ext(0, 2)],
            0x13,
            &vendor_root,
        ),
        ("android-missing-ext", Vec::new(), 0x14, &vendor_root),
        (
            "android-rogue",
            vec![encode_android_key_description_ext(2, 2)],
            0x15,
            &rogue_root,
        ),
    ] {
        let cert = sign_custom_ext_cert(
            issuer,
            "Vendor Attestation Root",
            cn,
            device_key.spki_der(),
            &exts,
            serial,
        );
        let _err = verify_key_attestation_with_anchors(
            &KeyAttestationEvidence::AndroidKeyAttestation {
                cert_chain_der: vec![cert],
            },
            device_key.spki_der(),
            &anchors,
            unix_time(NOW_UNIX),
        )
        .expect_err("forged/software/unanchored Android chain MUST fail closed");
    }
}

#[test]
fn hsm_and_software_attestation_verify_and_fail_closed() {
    let device_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("device key");
    let other_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("other key");
    let (vendor_root, _rogue_root, anchors) = make_vendor_and_rogue_roots();

    let sw = verify_key_attestation(&KeyAttestationEvidence::SoftwareOnly, device_key.spki_der())
        .expect("SoftwareOnly must succeed without anchors");
    assert_eq!(sw.rot, HardwareRot::Software);
    assert_eq!(sw.level, AttestationLevel::SelfReported);
    assert!(sw.digest.is_none());

    let hsm_cert = vendor_root
        .issue_leaf_for_spki(
            device_key.spki_der(),
            "yubikey-slot-9a",
            &[SubjectAltName::Uri("urn:hsm:piv:9a".to_owned())],
            LeafUsage::ClientAuth,
            NOW_UNIX - 600,
            CERT_ROTATION_SECS,
        )
        .expect("hsm cert");
    let hsm_ev = KeyAttestationEvidence::Hsm {
        vendor_id: "yubikey-5".to_owned(),
        cert_chain_der: vec![hsm_cert],
        attestation_digest: [0x42; 32],
    };
    let _hsm_no_anchors = verify_key_attestation(&hsm_ev, device_key.spki_der())
        .expect_err("HSM attestation without anchors MUST fail closed");
    let hsm_ok =
        verify_key_attestation_with_anchors(&hsm_ev, device_key.spki_der(), &anchors, unix_time(NOW_UNIX))
            .expect("valid HSM attestation must verify");
    assert_eq!(hsm_ok.rot, HardwareRot::Hsm);
    assert_eq!(hsm_ok.level, AttestationLevel::HardwareAttested);
    let _hsm_wrong_spki =
        verify_key_attestation_with_anchors(&hsm_ev, other_key.spki_der(), &anchors, unix_time(NOW_UNIX))
            .expect_err("HSM attestation for mismatched SPKI MUST fail closed");
}

#[test]
fn tpm2_attestation_verifies_ak_sig_and_fails_closed_on_forged_evidence() {
    let device_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("device key");
    let other_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("other key");
    let (vendor_root, _rogue_root, anchors) = make_vendor_and_rogue_roots();

    let ak_key = PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("ak key");
    let ak_cert = vendor_root
        .issue_leaf_for_spki(
            ak_key.spki_der(),
            "tpm2-ak",
            &[SubjectAltName::Uri("urn:tpm:ak:test".to_owned())],
            LeafUsage::ClientAuth,
            NOW_UNIX - 600,
            CERT_ROTATION_SECS,
        )
        .expect("ak cert");
    let qd = [0x99; 32];
    let good_sig = ak_key
        .sign(&tpm2_attestation_signing_input(device_key.spki_der(), &qd, 0))
        .expect("good tpm sig");
    let tpm_ok = verify_key_attestation_with_anchors(
        &KeyAttestationEvidence::Tpm2 {
            ek_cert_chain_der: vec![ak_cert.clone()],
            sig_alg: PkiSigAlg::EcdsaP521Sha512,
            attest_signature: good_sig.clone(),
            quote_digest: qd,
            pcr_mask: 0,
        },
        device_key.spki_der(),
        &anchors,
        unix_time(NOW_UNIX),
    )
    .expect("valid TPM 2.0 attestation without PCRs must verify as HardwareAttested");
    assert_eq!(tpm_ok.rot, HardwareRot::Tpm2);
    assert_eq!(tpm_ok.level, AttestationLevel::HardwareAttested);

    let _forged_pcr = verify_key_attestation_with_anchors(
        &KeyAttestationEvidence::Tpm2 {
            ek_cert_chain_der: vec![ak_cert.clone()],
            sig_alg: PkiSigAlg::EcdsaP521Sha512,
            attest_signature: good_sig.clone(),
            quote_digest: qd,
            pcr_mask: 1,
        },
        device_key.spki_der(),
        &anchors,
        unix_time(NOW_UNIX),
    )
    .expect_err("forged TPM2 pcr_mask MUST fail signature verification");
    let _wrong_tpm_spki = verify_key_attestation_with_anchors(
        &KeyAttestationEvidence::Tpm2 {
            ek_cert_chain_der: vec![ak_cert],
            sig_alg: PkiSigAlg::EcdsaP521Sha512,
            attest_signature: good_sig,
            quote_digest: qd,
            pcr_mask: 0,
        },
        other_key.spki_der(),
        &anchors,
        unix_time(NOW_UNIX),
    )
    .expect_err("replayed TPM2 attestation for different SPKI MUST fail closed");
    let _garbage_tpm = verify_key_attestation_with_anchors(
        &KeyAttestationEvidence::Tpm2 {
            ek_cert_chain_der: vec![vec![0x30, 0x00]],
            sig_alg: PkiSigAlg::EcdsaP521Sha512,
            attest_signature: vec![0x01, 0x02, 0x03],
            quote_digest: [0x11; 32],
            pcr_mask: 1,
        },
        device_key.spki_der(),
        &anchors,
        unix_time(NOW_UNIX),
    )
    .expect_err("forged non-cert TPM2 blob MUST fail closed");
}

fn mint_raw_uri_leaf(issuing: &IssuingCa, key: &PkiKeyPair, dns: &str, uris: &[&str]) -> Vec<u8> {
    let mut sans = vec![SubjectAltName::Dns(dns.to_owned())];
    for u in uris {
        sans.push(SubjectAltName::Uri((*u).to_owned()));
    }
    issuing
        .issue_leaf_for_spki(
            key.spki_der(),
            "test-leaf",
            &sans,
            LeafUsage::MutualPeerAuth,
            NOW_UNIX - 60,
            CERT_ROTATION_SECS,
        )
        .expect("mint leaf")
}

#[test]
fn extract_leaf_claims_rejects_duplicate_singletons_partial_spv_and_missing_attest_digest() {
    let mesh = MeshId::from_bytes([0x51; 32]);
    let (_root, issuing, _store) = setup_three_tier_ca(PkiSigAlg::MlDsa87, mesh);
    let key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("leaf key");
    let dns = peer_mesh_dns_name(WgPublicKey::from_bytes([0x01; 32]), mesh);

    let peer_a = format!("urn:hopak:peer:{}", "11".repeat(32));
    let peer_b = format!("urn:hopak:peer:{}", "22".repeat(32));
    let mesh_a = format!("urn:hopak:mesh:{}", "AA".repeat(32));
    let mesh_b = format!("urn:hopak:mesh:{}", "BB".repeat(32));
    let attest_a = format!("urn:hopak:attest:{}", "CC".repeat(32));
    let attest_b = format!("urn:hopak:attest:{}", "DD".repeat(32));

    let rejected_cases: &[&[&str]] = &[
        &[&peer_a, &peer_b],
        &[&mesh_a, &mesh_b],
        &["urn:hopak:node:1", "urn:hopak:node:2"],
        &["urn:hopak:admin:a", "urn:hopak:admin:b"],
        &[
            "urn:hopak:rot:tpm2",
            "urn:hopak:rot:software",
            "urn:hopak:os:linux:6.12.4",
        ],
        &[
            "urn:hopak:rot:software",
            "urn:hopak:os:linux:6.12.4",
            "urn:hopak:os:ios:18.0.0",
        ],
        &[
            "urn:hopak:rot:software",
            "urn:hopak:os:linux:6.12.4",
            "urn:hopak:spv:self-reported",
            "urn:hopak:spv:self-reported",
        ],
        &[
            "urn:hopak:rot:software",
            "urn:hopak:os:linux:6.12.4",
            "urn:hopak:epoch:1",
            "urn:hopak:epoch:2",
        ],
        &[
            "urn:hopak:rot:tpm2",
            "urn:hopak:os:linux:6.12.4",
            "urn:hopak:spv:hardware-attested",
            &attest_a,
            &attest_b,
        ],
        &["urn:hopak:rot:software"],
        &["urn:hopak:os:linux:6.12.4"],
        &["urn:hopak:spv:self-reported"],
        &["urn:hopak:epoch:2"],
        &[&attest_a],
        &["urn:hopak:rot:tpm2", "urn:hopak:epoch:1"],
        &["urn:hopak:os:linux:6.12.4", "urn:hopak:spv:self-reported"],
        &[
            "urn:hopak:rot:tpm2",
            "urn:hopak:os:linux:6.12.4",
            "urn:hopak:spv:hardware-attested",
        ],
        &[
            "urn:hopak:rot:tpm2",
            "urn:hopak:os:linux:6.12.4",
            "urn:hopak:spv:measured-boot",
        ],
    ];
    for uris in rejected_cases {
        let cert = mint_raw_uri_leaf(&issuing, &key, &dns, uris);
        let err = extract_leaf_claims(&cert).expect_err("malformed SPV/duplicate URI MUST be rejected");
        assert!(
            matches!(err, PkiError::Certificate { .. }),
            "expected Certificate error for {uris:?}, got {err:?}"
        );
    }

    let valid_cert = mint_raw_uri_leaf(
        &issuing,
        &key,
        &dns,
        &[
            &peer_a,
            "urn:hopak:rot:tpm2",
            "urn:hopak:os:linux:6.12.4",
            "urn:hopak:spv:measured-boot",
            "urn:hopak:epoch:3",
            &attest_a,
        ],
    );
    let parsed = extract_leaf_claims(&valid_cert).expect("complete attested SPV must parse");
    assert_eq!(parsed.posture.as_ref().map(|p| p.rot), Some(HardwareRot::Tpm2));
    assert_eq!(
        parsed.posture.as_ref().map(|p| p.attestation),
        Some(AttestationLevel::MeasuredBoot)
    );
    assert!(
        parsed
            .posture
            .as_ref()
            .and_then(|p| p.attestation_digest)
            .is_some()
    );
}

#[test]
fn ca_spki_mismatch_and_duplicate_extension_oid_rejected() {
    use hopak_pki::der::{der_octet_string, der_oid, der_sequence};

    let ca_key_a = PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("ca key A");
    let ca_key_b = PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("ca key B");
    let issuer = CaSigner::new_root(
        PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("issuer"),
        "Test Issuer",
        NOW_UNIX - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("issuer");

    // 1. P2-1: Embed `ca_key_a`'s exact SPKI bytes inside an arbitrary non-SPKI extension of a cert
    // whose real SubjectPublicKeyInfo belongs to `ca_key_b`. Previously `.windows().any()` matched!
    let mut spoof_ext = der_oid(&[0x2A, 0x03, 0x04, 0x05]);
    spoof_ext.extend_from_slice(&der_octet_string(ca_key_a.spki_der()));
    let spoofed_cert = sign_custom_ext_cert(
        &issuer,
        "Test Issuer",
        "spoofed-ca",
        ca_key_b.spki_der(),
        &[der_sequence(&spoof_ext)],
        0x55,
    );
    let _err1 = CaSigner::from_key_and_cert(
        PkiKeyPair::from_pkcs8(ca_key_a.to_pkcs8_der().expect("pk8").secret_pkcs8_der()).expect("dup a"),
        &spoofed_cert,
    )
    .expect_err("from_key_and_cert MUST compare exact extracted SPKI, not substring match");
    let _err2 = CaSigner::from_existing(ca_key_a, spoofed_cert, "spoofed-ca")
        .expect_err("from_existing MUST compare exact extracted SPKI, not substring match");

    // 2. P2-1: Duplicate extension OID (RFC 5280 §4.2) must be rejected by find_cert_extension!
    let mut dup_bc = der_oid(&[0x55, 0x1D, 0x13]); // BasicConstraints already emitted by sign_custom_ext_cert
    dup_bc.extend_from_slice(&der_octet_string(&der_sequence(&[])));
    let dup_ext_cert = sign_custom_ext_cert(
        &issuer,
        "Test Issuer",
        "dup-ext-leaf",
        ca_key_b.spki_der(),
        &[der_sequence(&dup_bc)],
        0x56,
    );
    let _err_bc = extract_basic_constraints(&dup_ext_cert)
        .expect_err("duplicate BasicConstraints extension OID MUST be rejected");
    let _err_claims = extract_leaf_claims(&dup_ext_cert)
        .expect_err("duplicate extension OID MUST cause extract_leaf_claims to fail closed");
}

/// DER `ExtendedKeyUsage` extension carrying only `tcg-kp-EKCertificate` (`2.23.133.8.1`).
fn encode_tpm_ek_only_eku_ext() -> Vec<u8> {
    use hopak_pki::der::{der_octet_string, der_oid, der_sequence};

    let eku_value = der_sequence(&der_oid(&[0x67, 0x81, 0x05, 0x08, 0x01]));
    let mut ext = der_oid(&[0x55, 0x1D, 0x25]);
    ext.extend_from_slice(&der_octet_string(&eku_value));
    der_sequence(&ext)
}

#[test]
fn tpm2_ek_certificate_eku_is_accepted_only_for_tpm2_chains() {
    let device_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("device key");
    let (vendor_root, _rogue_root, anchors) = make_vendor_and_rogue_roots();

    let ak_key = PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("ak key");
    let ek_cert = sign_custom_ext_cert(
        &vendor_root,
        "Vendor Attestation Root",
        "tpm2-ek-cert",
        ak_key.spki_der(),
        &[encode_tpm_ek_only_eku_ext()],
        0x31,
    );
    let qd = [0x77; 32];
    let sig = ak_key
        .sign(&tpm2_attestation_signing_input(device_key.spki_der(), &qd, 0b101))
        .expect("tpm sig");
    let tpm_ok = verify_key_attestation_with_anchors(
        &KeyAttestationEvidence::Tpm2 {
            ek_cert_chain_der: vec![ek_cert],
            sig_alg: PkiSigAlg::EcdsaP521Sha512,
            attest_signature: sig,
            quote_digest: qd,
            pcr_mask: 0b101,
        },
        device_key.spki_der(),
        &anchors,
        unix_time(NOW_UNIX),
    )
    .expect("TPM 2.0 EK certificate with tcg-kp-EKCertificate EKU must verify");
    assert_eq!(tpm_ok.rot, HardwareRot::Tpm2);
    assert_eq!(tpm_ok.level, AttestationLevel::MeasuredBoot);

    // The same EKU-only certificate bound to the device key is NOT acceptable as HSM evidence.
    let hsm_cert = sign_custom_ext_cert(
        &vendor_root,
        "Vendor Attestation Root",
        "hsm-ek-eku",
        device_key.spki_der(),
        &[encode_tpm_ek_only_eku_ext()],
        0x32,
    );
    let _hsm_err = verify_key_attestation_with_anchors(
        &KeyAttestationEvidence::Hsm {
            vendor_id: "yubikey-5".to_owned(),
            cert_chain_der: vec![hsm_cert],
            attestation_digest: [0x42; 32],
        },
        device_key.spki_der(),
        &anchors,
        unix_time(NOW_UNIX),
    )
    .expect_err("tcg-kp-EKCertificate EKU MUST NOT satisfy non-TPM hardware attestation");
}

#[test]
fn trust_store_name_constraints_guard_requires_critical_constraints_on_issuing_ca() {
    let mesh = MeshId::from_bytes([0x61; 32]);
    let peer = WgPublicKey::from_bytes([0x62; 32]);
    let root = RootCa::new_root(
        PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("root key"),
        "Guard Test Root",
        NOW_UNIX - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("root");
    let constrained = root
        .issue_issuing_ca(
            PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("constrained key"),
            "Constrained Issuing CA",
            Some(&NameConstraintsSpec::for_mesh(mesh, Vec::new())),
            NOW_UNIX - 600,
            DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
        )
        .expect("constrained issuing");
    let unconstrained = root
        .issue_issuing_ca(
            PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("unconstrained key"),
            "Unconstrained Issuing CA",
            None,
            NOW_UNIX - 600,
            DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
        )
        .expect("unconstrained issuing");

    let leaf_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("leaf key");
    let dns = peer_mesh_dns_name(peer, mesh);
    let issue = |ca: &IssuingCa| {
        ca.issue_leaf_for_spki(
            leaf_key.spki_der(),
            "guard-leaf",
            &[SubjectAltName::Dns(dns.clone())],
            LeafUsage::MutualPeerAuth,
            NOW_UNIX - 60,
            CERT_ROTATION_SECS,
        )
        .expect("leaf")
    };
    let leaf_ok = issue(&constrained);
    let leaf_open = issue(&unconstrained);

    let lenient = TrustStore::from_policy(&TrustPolicy::Explicit {
        roots_der: vec![root.cert_der().to_vec()],
    })
    .expect("lenient store");
    let strict = lenient.clone().with_require_issuing_ca_name_constraints(true);
    let verify = |store: &TrustStore, leaf: &[u8], ca: &IssuingCa| {
        store.verify_chain(
            &CertificateDer::from(leaf),
            &[CertificateDer::from(ca.cert_der())],
            &[],
            LeafUsage::MutualPeerAuth,
            None,
            unix_time(NOW_UNIX),
        )
    };

    verify(&lenient, &leaf_open, &unconstrained).expect("default store keeps legacy unconstrained CAs");
    verify(&strict, &leaf_ok, &constrained).expect("strict store accepts critical NameConstraints");
    let err = verify(&strict, &leaf_open, &unconstrained)
        .expect_err("strict store MUST reject an Issuing CA without NameConstraints");
    assert!(
        matches!(
            err,
            PkiError::Chain {
                kind: ChainVerifyError::NameConstraintViolation
            }
        ),
        "expected NameConstraintViolation, got {err:?}"
    );
    assert!(has_critical_name_constraints(constrained.cert_der()).expect("parse constrained"));
    assert!(!has_critical_name_constraints(unconstrained.cert_der()).expect("parse unconstrained"));
    let _official_strict = TrustStore::official_strict().expect("official strict store");
}
