//! Integration tests for `hopak-pki`: hardcoded official multi-root trust store, 3-tier
//! `Root -> Intermediate -> Leaf` chains, critical `NameConstraints` mesh isolation, PKCS#10 CSR
//! Proof-of-Possession, `RevocationCheckDepth::Chain` CRLs, `hpkseal` CA keys, and guarded custom
//! roots.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration tests panic on assertion failure"
)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use hopak_pki::{
    CERT_ROTATION_SECS, CaSigner, ChainVerifyError, DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
    DEFAULT_ROOT_CA_LIFETIME_SECS, IpSubtree, LeafUsage, NameConstraintsSpec, OFFICIAL_ROOT_CAS, PkiError,
    PkiKeyPair, PkiSigAlg, RevokedSerialEntry, SubjectAltName, TrustPolicy, TrustStore, VerifiedCsr,
    build_csr, cert_sha256_hex, extract_cert_serial, extract_cert_validity, peer_mesh_dns_name,
};
use hopak_proto::{MeshId, WgPublicKey};
use hopak_trust::{Passphrase, SealParams};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

/// Reference timestamp: `2026-12-06T00:00:00Z`.
const NOW_UNIX: u64 = 1_796_515_200;

fn unix_time(secs: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(secs))
}

#[test]
fn verify_official_hardcoded_root_cas() {
    let store = TrustStore::official().expect("official hardcoded roots must be valid X.509 anchors");
    assert_eq!(store.mode(), "official-only");
    assert_eq!(store.roots_der().len(), 3);
    assert_eq!(store.custom_root_fingerprints(), &[] as &[String]);

    let mut fps = Vec::new();
    for root in OFFICIAL_ROOT_CAS {
        let (nb, na) = extract_cert_validity(root.cert_der).expect("valid GeneralizedTime root window");
        assert!(
            na > 2_500_000_000,
            "25-year root must use GeneralizedTime past 2049"
        );
        assert!(na > nb);
        let fp = cert_sha256_hex(root.cert_der);
        assert!(
            !fps.contains(&fp),
            "each official root must have a distinct keypair"
        );
        fps.push(fp);
    }
}

fn run_multi_root_rollover(alg: PkiSigAlg) -> (CaSigner, VerifiedCsr, Vec<SubjectAltName>, TrustStore) {
    let root_a = CaSigner::new_root(
        PkiKeyPair::generate(alg).expect("root A key"),
        "Test Root A",
        NOW_UNIX - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("root A");
    let root_b = CaSigner::new_root(
        PkiKeyPair::generate(alg).expect("root B key"),
        "Test Root B",
        NOW_UNIX - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("root B");
    let store = TrustStore::from_policy(&TrustPolicy::Explicit {
        roots_der: vec![root_a.cert_der().to_vec(), root_b.cert_der().to_vec()],
    })
    .expect("plural trust store");

    let ica_a = root_a
        .issue_intermediate(
            PkiKeyPair::generate(alg).expect("ica A key"),
            "Issuing CA A",
            None,
            NOW_UNIX - 600,
            DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
        )
        .expect("ica A");
    let ica_b = root_b
        .issue_intermediate(
            PkiKeyPair::generate(alg).expect("ica B key"),
            "Issuing CA B",
            None,
            NOW_UNIX - 600,
            DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
        )
        .expect("ica B");

    let leaf_key_a = PkiKeyPair::generate(alg).expect("leaf A key");
    let sans = vec![SubjectAltName::Dns("hub.example.net".to_owned())];
    let csr_a = build_csr(&leaf_key_a, "hub.example.net", &sans).expect("csr A");
    let verified_csr_a = VerifiedCsr::parse_and_verify(csr_a.csr_pem.as_bytes()).expect("verify csr A");
    let leaf_a = ica_a
        .issue_leaf_from_csr(
            &verified_csr_a,
            None,
            &sans,
            LeafUsage::MutualPeerAuth,
            NOW_UNIX - 60,
            CERT_ROTATION_SECS,
        )
        .expect("leaf A");

    let leaf_key_b = PkiKeyPair::generate(alg).expect("leaf B key");
    let csr_b = build_csr(&leaf_key_b, "hub.example.net", &sans).expect("csr B");
    let verified_csr_b = VerifiedCsr::parse_and_verify(&csr_b.csr_der).expect("verify csr B");
    let leaf_b = ica_b
        .issue_leaf_from_csr(
            &verified_csr_b,
            None,
            &sans,
            LeafUsage::MutualPeerAuth,
            NOW_UNIX - 60,
            CERT_ROTATION_SECS,
        )
        .expect("leaf B");

    let sn = ServerName::try_from("hub.example.net").expect("server name");
    store
        .verify_chain(
            &CertificateDer::from(leaf_a.as_slice()),
            &[CertificateDer::from(ica_a.cert_der())],
            &[],
            LeafUsage::MutualPeerAuth,
            Some(&sn),
            unix_time(NOW_UNIX),
        )
        .expect("chain under Root A must verify");
    store
        .verify_chain(
            &CertificateDer::from(leaf_b.as_slice()),
            &[CertificateDer::from(ica_b.cert_der())],
            &[],
            LeafUsage::MutualPeerAuth,
            Some(&sn),
            unix_time(NOW_UNIX),
        )
        .expect("chain under Backup Root B must verify seamlessly");

    (ica_a, verified_csr_a, sans, store)
}

#[test]
fn three_tier_multi_root_rollover_and_pathlen_enforcement() {
    for alg in [PkiSigAlg::MlDsa87, PkiSigAlg::EcdsaP521Sha512] {
        let (ica_a, verified_csr_a, sans, store) = run_multi_root_rollover(alg);
        let sn = ServerName::try_from("hub.example.net").expect("server name");

        let rogue_root = CaSigner::new_root(
            PkiKeyPair::generate(alg).expect("rogue key"),
            "Rogue Root",
            NOW_UNIX - 3600,
            DEFAULT_ROOT_CA_LIFETIME_SECS,
        )
        .expect("rogue root");
        let rogue_ica = rogue_root
            .issue_intermediate(
                PkiKeyPair::generate(alg).expect("rogue ica key"),
                "Rogue ICA",
                None,
                NOW_UNIX - 600,
                DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
            )
            .expect("rogue ica");
        let rogue_leaf = rogue_ica
            .issue_leaf_from_csr(
                &verified_csr_a,
                None,
                &sans,
                LeafUsage::MutualPeerAuth,
                NOW_UNIX - 60,
                CERT_ROTATION_SECS,
            )
            .expect("rogue leaf");
        let err = store
            .verify_chain(
                &CertificateDer::from(rogue_leaf.as_slice()),
                &[CertificateDer::from(rogue_ica.cert_der())],
                &[],
                LeafUsage::MutualPeerAuth,
                Some(&sn),
                unix_time(NOW_UNIX),
            )
            .expect_err("rogue CA chain must fail");
        assert!(
            matches!(
                err,
                PkiError::Chain {
                    kind: ChainVerifyError::UnknownIssuer
                }
            ),
            "unexpected error: {err:?}"
        );

        // Intermediate CA has pathLenConstraint = 0, so a sub-intermediate minted by `ica_a` fails.
        let illegal_sub_ica = ica_a
            .issue_intermediate(
                PkiKeyPair::generate(alg).expect("sub ica key"),
                "Illegal Sub-ICA",
                None,
                NOW_UNIX - 300,
                DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
            )
            .expect("sub ica");
        let illegal_leaf = illegal_sub_ica
            .issue_leaf_from_csr(
                &verified_csr_a,
                None,
                &sans,
                LeafUsage::MutualPeerAuth,
                NOW_UNIX - 60,
                CERT_ROTATION_SECS,
            )
            .expect("illegal leaf");
        let path_err = store
            .verify_chain(
                &CertificateDer::from(illegal_leaf.as_slice()),
                &[
                    CertificateDer::from(illegal_sub_ica.cert_der()),
                    CertificateDer::from(ica_a.cert_der()),
                ],
                &[],
                LeafUsage::MutualPeerAuth,
                Some(&sn),
                unix_time(NOW_UNIX),
            )
            .expect_err("pathLenConstraint=0 violation must be rejected");
        assert!(matches!(path_err, PkiError::Chain { .. }), "{path_err:?}");
    }
}

fn build_constrained_mesh_sub_ca(mesh_a: MeshId) -> (TrustStore, CaSigner) {
    let root = CaSigner::new_root(
        PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("root key"),
        "Hopak Root G1",
        NOW_UNIX - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("root");
    let store = TrustStore::from_policy(&TrustPolicy::Explicit {
        roots_der: vec![root.cert_der().to_vec()],
    })
    .expect("store");

    let constraints_a = NameConstraintsSpec::for_mesh(
        mesh_a,
        vec![
            IpSubtree::V4 {
                network: Ipv4Addr::new(100, 80, 7, 0),
                prefix_len: 24,
            },
            IpSubtree::V6 {
                network: "fd5e:1c2b:3a49::".parse::<Ipv6Addr>().expect("ula"),
                prefix_len: 48,
            },
        ],
    );
    let sub_ca_a = root
        .issue_intermediate(
            PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("subca key"),
            "Mesh A Sub-CA",
            Some(&constraints_a),
            NOW_UNIX - 600,
            DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
        )
        .expect("subca A");
    (store, sub_ca_a)
}

fn assert_name_constraint_violation(err: &PkiError) {
    assert!(
        matches!(
            err,
            PkiError::Chain {
                kind: ChainVerifyError::NameConstraintViolation
            }
        ),
        "{err:?}"
    );
}

#[test]
fn delegated_mesh_sub_ca_name_constraints_prevent_cross_mesh_impersonation() {
    let mesh_a = MeshId::from_bytes([0xAA; 32]);
    let mesh_b = MeshId::from_bytes([0xBB; 32]);
    let peer_key = WgPublicKey::from_bytes([0x42; 32]);
    let (store, sub_ca_a) = build_constrained_mesh_sub_ca(mesh_a);
    let node_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("node key");

    let valid_dns = peer_mesh_dns_name(peer_key, mesh_a);
    let valid_sans = vec![
        SubjectAltName::Dns(valid_dns.clone()),
        SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 5))),
        SubjectAltName::Uri(
            "urn:hopak:peer:4242424242424242424242424242424242424242424242424242424242424242".to_owned(),
        ),
    ];
    let csr_ok = build_csr(&node_key, "node-5", &valid_sans).expect("csr ok");
    let verified_ok = VerifiedCsr::parse_and_verify(&csr_ok.csr_der).expect("verify ok");
    let leaf_ok = sub_ca_a
        .issue_leaf_from_csr(
            &verified_ok,
            None,
            &valid_sans,
            LeafUsage::MutualPeerAuth,
            NOW_UNIX - 60,
            CERT_ROTATION_SECS,
        )
        .expect("leaf ok");
    let sn_a = ServerName::try_from(valid_dns.as_str()).expect("sn A");
    store
        .verify_chain(
            &CertificateDer::from(leaf_ok.as_slice()),
            &[CertificateDer::from(sub_ca_a.cert_der())],
            &[],
            LeafUsage::MutualPeerAuth,
            Some(&sn_a),
            unix_time(NOW_UNIX),
        )
        .expect("in-scope Mesh A leaf must pass NameConstraints");

    let evil_dns = peer_mesh_dns_name(peer_key, mesh_b);
    let leaf_evil_dns = sub_ca_a
        .issue_leaf_for_spki(
            node_key.spki_der(),
            "evil-cross-mesh",
            &[SubjectAltName::Dns(evil_dns.clone())],
            LeafUsage::MutualPeerAuth,
            NOW_UNIX - 60,
            CERT_ROTATION_SECS,
        )
        .expect("evil leaf");
    let sn_b = ServerName::try_from(evil_dns.as_str()).expect("sn B");
    assert_name_constraint_violation(
        &store
            .verify_chain(
                &CertificateDer::from(leaf_evil_dns.as_slice()),
                &[CertificateDer::from(sub_ca_a.cert_der())],
                &[],
                LeafUsage::MutualPeerAuth,
                Some(&sn_b),
                unix_time(NOW_UNIX),
            )
            .expect_err("cross-mesh DNS SAN must fail NameConstraints"),
    );

    let leaf_evil_ip = sub_ca_a
        .issue_leaf_for_spki(
            node_key.spki_der(),
            "evil-ip",
            &[
                SubjectAltName::Dns(valid_dns),
                SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::new(100, 99, 1, 5))),
            ],
            LeafUsage::MutualPeerAuth,
            NOW_UNIX - 60,
            CERT_ROTATION_SECS,
        )
        .expect("evil ip leaf");
    assert_name_constraint_violation(
        &store
            .verify_chain(
                &CertificateDer::from(leaf_evil_ip.as_slice()),
                &[CertificateDer::from(sub_ca_a.cert_der())],
                &[],
                LeafUsage::MutualPeerAuth,
                None,
                unix_time(NOW_UNIX),
            )
            .expect_err("out-of-subnet IP SAN must fail NameConstraints"),
    );
}

fn build_classical_crl_fixture() -> (TrustStore, CaSigner, CaSigner, Vec<u8>, Vec<u8>) {
    let root = CaSigner::new_root(
        PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("root key"),
        "Hopak Classical Root E1",
        NOW_UNIX - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("root");
    let store = TrustStore::from_policy(&TrustPolicy::Explicit {
        roots_der: vec![root.cert_der().to_vec()],
    })
    .expect("store");
    let ica = root
        .issue_intermediate(
            PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("ica key"),
            "Hub Issuing CA",
            None,
            NOW_UNIX - 600,
            DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
        )
        .expect("ica");
    let sans = vec![SubjectAltName::Dns("hub.example.net".to_owned())];
    let leaf_1 = ica
        .issue_leaf_for_spki(
            PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512)
                .expect("k1")
                .spki_der(),
            "admin-1",
            &sans,
            LeafUsage::ClientAuth,
            NOW_UNIX - 60,
            CERT_ROTATION_SECS,
        )
        .expect("leaf 1");
    let leaf_2 = ica
        .issue_leaf_for_spki(
            PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512)
                .expect("k2")
                .spki_der(),
            "admin-2",
            &sans,
            LeafUsage::ClientAuth,
            NOW_UNIX - 60,
            CERT_ROTATION_SECS,
        )
        .expect("leaf 2");
    (store, root, ica, leaf_1, leaf_2)
}

#[test]
fn chain_depth_crl_revokes_both_leaves_and_compromised_intermediate_cas() {
    let (store, root, ica, leaf_1, leaf_2) = build_classical_crl_fixture();

    let leaf_1_serial = extract_cert_serial(&leaf_1).expect("serial 1");
    let ica_crl = ica
        .issue_crl(
            1,
            NOW_UNIX,
            NOW_UNIX + 7 * 86_400,
            &[RevokedSerialEntry {
                serial: leaf_1_serial,
                revoked_at: NOW_UNIX,
                reason: Some(1),
            }],
        )
        .expect("ica crl");

    let rev_err = store
        .verify_chain(
            &CertificateDer::from(leaf_1.as_slice()),
            &[CertificateDer::from(ica.cert_der())],
            std::slice::from_ref(&ica_crl.crl_der),
            LeafUsage::ClientAuth,
            None,
            unix_time(NOW_UNIX + 10),
        )
        .expect_err("revoked leaf_1 must fail");
    assert!(
        matches!(
            rev_err,
            PkiError::Chain {
                kind: ChainVerifyError::Revoked
            }
        ),
        "{rev_err:?}"
    );
    store
        .verify_chain(
            &CertificateDer::from(leaf_2.as_slice()),
            &[CertificateDer::from(ica.cert_der())],
            std::slice::from_ref(&ica_crl.crl_der),
            LeafUsage::ClientAuth,
            None,
            unix_time(NOW_UNIX + 10),
        )
        .expect("unrevoked leaf_2 must still succeed");

    let ica_serial = extract_cert_serial(ica.cert_der()).expect("ica serial");
    let root_crl = root
        .issue_crl(
            1,
            NOW_UNIX,
            NOW_UNIX + 30 * 86_400,
            &[RevokedSerialEntry {
                serial: ica_serial,
                revoked_at: NOW_UNIX,
                reason: Some(2),
            }],
        )
        .expect("root crl");
    let ica_rev_err = store
        .verify_chain(
            &CertificateDer::from(leaf_2.as_slice()),
            &[CertificateDer::from(ica.cert_der())],
            &[root_crl.crl_der],
            LeafUsage::ClientAuth,
            None,
            unix_time(NOW_UNIX + 10),
        )
        .expect_err("revoking Intermediate CA must immediately reject all its leaves");
    assert!(
        matches!(
            ica_rev_err,
            PkiError::Chain {
                kind: ChainVerifyError::Revoked
            }
        ),
        "{ica_rev_err:?}"
    );

    let expired_err = store
        .verify_chain(
            &CertificateDer::from(leaf_2.as_slice()),
            &[CertificateDer::from(ica.cert_der())],
            &[ica_crl.crl_der],
            LeafUsage::ClientAuth,
            None,
            unix_time(NOW_UNIX + 8 * 86_400),
        )
        .expect_err("expired CRL must fail closed");
    assert!(
        matches!(
            expired_err,
            PkiError::Chain {
                kind: ChainVerifyError::CrlExpired
            }
        ),
        "{expired_err:?}"
    );
}

#[test]
fn csr_proof_of_possession_rejects_tampering_and_sealed_keys_roundtrip() {
    for alg in [PkiSigAlg::MlDsa87, PkiSigAlg::EcdsaP521Sha512] {
        let kp = PkiKeyPair::generate(alg).expect("keypair");
        let sans = vec![
            SubjectAltName::Dns("node1.example.net".to_owned()),
            SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            SubjectAltName::Uri("urn:hopak:admin:adm-1234".to_owned()),
        ];
        let csr = build_csr(&kp, "node1", &sans).expect("build csr");
        let verified = VerifiedCsr::parse_and_verify(&csr.csr_der).expect("valid PoP");
        assert_eq!(verified.common_name(), "node1");
        assert_eq!(verified.spki_der(), kp.spki_der());
        assert_eq!(verified.requested_sans(), sans.as_slice());

        // Flip 1 bit near the end (inside signature) -> MUST fail PoP!
        let mut bad_sig = csr.csr_der.clone();
        let last_idx = bad_sig.len() - 3;
        bad_sig[last_idx] ^= 0x01;
        VerifiedCsr::parse_and_verify(&bad_sig).expect_err("tampered signature must fail");

        // Flip 1 bit inside CertificationRequestInfo -> MUST fail PoP!
        let mut bad_cri = csr.csr_der;
        bad_cri[24] ^= 0x01;
        VerifiedCsr::parse_and_verify(&bad_cri).expect_err("tampered CRI must fail");

        // Seal & unseal CA key under Argon2id passphrase.
        let pass = Passphrase::from_bytes(b"correct-horse-battery-staple".to_vec());
        let wrong = Passphrase::from_bytes(b"wrong-passphrase".to_vec());
        let sealed = kp.seal(&pass, SealParams::RFC9106_SECOND).expect("seal");
        PkiKeyPair::open_sealed(&wrong, &sealed).expect_err("wrong passphrase must fail");
        let reopened = PkiKeyPair::open_sealed(&pass, &sealed).expect("reopen");
        assert_eq!(reopened.spki_der(), kp.spki_der());
    }
}

#[test]
fn guarded_custom_roots_enforce_opt_in_and_reject_world_writable_files() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let custom_root = CaSigner::new_root(
        PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("custom key"),
        "Enterprise Custom Root",
        NOW_UNIX - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("custom root");
    let crt_path = tmp.path().join("enterprise.pem");
    fs::write(&crt_path, custom_root.cert_pem()).expect("write pem");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).expect("dir 0755");
        fs::set_permissions(&crt_path, fs::Permissions::from_mode(0o644)).expect("file 0644");
    }

    let plus_store = TrustStore::from_policy(&TrustPolicy::OfficialPlusCustom {
        dir: tmp.path().to_path_buf(),
        require_root_owner: false,
    })
    .expect("official+custom store");
    assert_eq!(plus_store.roots_der().len(), 4);
    assert_eq!(plus_store.custom_root_fingerprints().len(), 1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // World-writable root file MUST be rejected!
        fs::set_permissions(&crt_path, fs::Permissions::from_mode(0o666)).expect("file 0666");
        let err = TrustStore::from_policy(&TrustPolicy::OfficialPlusCustom {
            dir: tmp.path().to_path_buf(),
            require_root_owner: false,
        })
        .expect_err("world-writable custom root must fail closed");
        assert!(matches!(err, PkiError::UntrustedRootFile { .. }), "{err:?}");
    }
}
