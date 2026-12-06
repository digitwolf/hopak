//! Integration tests for `hopak-quinn` 90d/360d X.509 certificate lifecycle and RFC 5280 `ML-DSA` CRLs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions use expect/unwrap for concise diagnostics"
)]

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hopak_core::{DeviceId, DeviceSpec, IpNet, PeerOp, WgBackend as _};
use hopak_quinn::{
    CERT_MAX_LIFETIME_SECS, CERT_ROTATION_SECS, CaSecretSeed, CertMode, CongestionKind,
    MIN_CERT_LIFETIME_SECS, OwnerCaMaterial, OwnerCaSigner, PqKem, PqSig, QuicIdentitySeed, QuinnBackend,
    QuinnSettings, RevokedCertEntry, derive_participant_spki_from_seed, extract_cert_serial,
    verify_owner_ca_chain_with_crls,
};
use hopak_trust::WgSecretKey;
use rustls_pki_types::UnixTime;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs()
}

#[test]
fn participant_cert_enforces_360_day_cap_and_distinct_rotation_serials() {
    let ca = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x41; 32]), PqSig::MlDsa87);
    let root = ca.root_ca_cert_der().expect("root ca");
    let sk = WgSecretKey::from_bytes(&[0x11; 32]);
    let id_seed = QuicIdentitySeed::from_bytes(&[0x91; 32]);
    let spki = derive_participant_spki_from_seed(&id_seed, sk.public_key(), PqSig::MlDsa87).expect("spki");
    let now = unix_now();

    assert!(
        ca.issue_participant_cert_at(sk.public_key(), &spki, now, 0)
            .is_err(),
        "0-second lifetime must be rejected"
    );
    assert!(
        ca.issue_participant_cert_at(sk.public_key(), &spki, now, MIN_CERT_LIFETIME_SECS - 1)
            .is_err(),
        "sub-day lifetime must be rejected"
    );
    assert!(
        ca.issue_participant_cert_at(sk.public_key(), &spki, now, CERT_MAX_LIFETIME_SECS + 1)
            .is_err(),
        "lifetime above 360 days must be rejected"
    );

    let cert_90d = ca
        .issue_participant_cert_at(sk.public_key(), &spki, now, CERT_ROTATION_SECS)
        .expect("90-day cert");
    let cert_rotated = ca
        .issue_participant_cert_at(sk.public_key(), &spki, now + 60, CERT_ROTATION_SECS)
        .expect("rotated 90-day cert");
    let cert_360d = ca
        .issue_participant_cert_at(sk.public_key(), &spki, now, CERT_MAX_LIFETIME_SECS)
        .expect("360-day max cert");

    let s1 = extract_cert_serial(&cert_90d).expect("serial 1");
    let s2 = extract_cert_serial(&cert_rotated).expect("serial 2");
    assert_ne!(s1, s2, "re-issued cert must get a distinct serial");

    let at_now = UnixTime::since_unix_epoch(Duration::from_secs(now + 10));
    verify_owner_ca_chain_with_crls(&cert_90d, &root, &[], at_now).expect("valid at now");
    verify_owner_ca_chain_with_crls(&cert_360d, &root, &[], at_now).expect("360d valid at now");

    let after_90d = UnixTime::since_unix_epoch(Duration::from_secs(now + CERT_ROTATION_SECS + 1));
    assert!(
        verify_owner_ca_chain_with_crls(&cert_90d, &root, &[], after_90d).is_err(),
        "90-day cert must expire after 90 days"
    );
    verify_owner_ca_chain_with_crls(&cert_360d, &root, &[], after_90d)
        .expect("360-day cert still valid at day 91");

    let after_360d = UnixTime::since_unix_epoch(Duration::from_secs(now + CERT_MAX_LIFETIME_SECS + 1));
    assert!(
        verify_owner_ca_chain_with_crls(&cert_360d, &root, &[], after_360d).is_err(),
        "360-day cert must expire after 360 days"
    );
}

#[test]
fn mldsa_crl_revokes_matching_serial_and_rejects_expired_or_rogue_crl() {
    let ca = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x51; 32]), PqSig::MlDsa87);
    let rogue_ca = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x52; 32]), PqSig::MlDsa87);
    let root = ca.root_ca_cert_der().expect("root ca");

    let sk_a = WgSecretKey::from_bytes(&[0x21; 32]);
    let sk_b = WgSecretKey::from_bytes(&[0x22; 32]);
    let id_a = QuicIdentitySeed::from_bytes(&[0xA1; 32]);
    let id_b = QuicIdentitySeed::from_bytes(&[0xA2; 32]);
    let spki_a = derive_participant_spki_from_seed(&id_a, sk_a.public_key(), PqSig::MlDsa87).expect("spki a");
    let spki_b = derive_participant_spki_from_seed(&id_b, sk_b.public_key(), PqSig::MlDsa87).expect("spki b");

    let now = unix_now();
    let cert_a = ca
        .issue_participant_cert_at(sk_a.public_key(), &spki_a, now, CERT_ROTATION_SECS)
        .expect("cert a");
    let cert_b = ca
        .issue_participant_cert_at(sk_b.public_key(), &spki_b, now, CERT_ROTATION_SECS)
        .expect("cert b");
    let serial_b = extract_cert_serial(&cert_b).expect("serial b");

    assert!(
        ca.issue_crl(0, now, now + 86_400, &[]).is_err(),
        "crl_number 0 invalid"
    );
    assert!(ca.issue_crl(1, now, now, &[]).is_err(), "empty validity invalid");
    assert!(
        ca.issue_crl(1, now, now + CERT_MAX_LIFETIME_SECS + 1, &[])
            .is_err(),
        "CRL validity above 360d invalid"
    );

    // Empty CRL: both certs accepted.
    let empty_crl = ca.issue_crl(1, now, now + 86_400, &[]).expect("empty crl");
    assert!(empty_crl.crl_pem.starts_with("-----BEGIN X509 CRL-----\n"));
    assert!(empty_crl.crl_pem.ends_with("-----END X509 CRL-----\n"));
    let check_now = UnixTime::since_unix_epoch(Duration::from_secs(now + 60));
    let empty_vec = vec![empty_crl.crl_der];
    verify_owner_ca_chain_with_crls(&cert_a, &root, &empty_vec, check_now).expect("a ok on empty crl");
    verify_owner_ca_chain_with_crls(&cert_b, &root, &empty_vec, check_now).expect("b ok on empty crl");

    // Populated CRL revoking B: A stays valid, B is rejected.
    let rev_crl = ca
        .issue_crl(
            2,
            now,
            now + 86_400,
            &[RevokedCertEntry {
                serial: serial_b,
                revoked_at: now,
                reason: Some(1), // keyCompromise
            }],
        )
        .expect("revocation crl");
    let rev_vec = vec![rev_crl.crl_der];
    verify_owner_ca_chain_with_crls(&cert_a, &root, &rev_vec, check_now).expect("a still valid");
    assert!(
        verify_owner_ca_chain_with_crls(&cert_b, &root, &rev_vec, check_now).is_err(),
        "b must be rejected by CRL"
    );

    // Expired CRL must reject even unrevoked cert A.
    let after_crl = UnixTime::since_unix_epoch(Duration::from_secs(now + 86_401));
    assert!(
        verify_owner_ca_chain_with_crls(&cert_a, &root, &rev_vec, after_crl).is_err(),
        "expired CRL must be enforced"
    );

    // Rogue CA CRL must fail signature verification.
    let rogue_crl = rogue_ca.issue_crl(1, now, now + 86_400, &[]).expect("rogue crl");
    assert!(
        verify_owner_ca_chain_with_crls(&cert_a, &root, &[rogue_crl.crl_der], check_now).is_err(),
        "CRL signed by wrong CA must be rejected"
    );
}

async fn open_owner_ca_node(
    ca: &OwnerCaSigner,
    root: &[u8],
    key_byte: u8,
    now: u64,
    crls: Vec<Vec<u8>>,
) -> (QuinnBackend, hopak_quinn::PacketTap, WgSecretKey, Vec<u8>) {
    let sk = WgSecretKey::from_bytes(&[key_byte; 32]);
    let id_seed = QuicIdentitySeed::from_bytes(&[key_byte.wrapping_add(0x80); 32]);
    let spki = derive_participant_spki_from_seed(&id_seed, sk.public_key(), PqSig::MlDsa65).expect("spki");
    let cert = ca
        .issue_participant_cert_at(sk.public_key(), &spki, now, CERT_ROTATION_SECS)
        .expect("cert");
    let serial = extract_cert_serial(&cert).expect("serial");
    let settings = QuinnSettings {
        cert_mode: CertMode::OwnerCa,
        pq_kem: PqKem::X25519MlKem768,
        pq_sig: PqSig::MlDsa65,
        congestion: CongestionKind::Unconstrained,
        owner_ca: Some(OwnerCaMaterial {
            root_ca_cert_der: root.to_vec(),
            participant_cert_der: cert.as_ref().to_vec(),
        }),
        owner_ca_crls: crls,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..QuinnSettings::default()
    };
    let (mut backend, tap) = QuinnBackend::open_in_memory(DeviceId::Mesh, settings).expect("open");
    backend = backend.with_identity_seed(id_seed);
    backend
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: WgSecretKey::from_bytes(&[key_byte; 32]),
            listen_port: 0,
            mtu: 1280,
        })
        .await
        .expect("configure");
    (backend, tap, sk, serial)
}

#[tokio::test]
async fn quic_mtls_rejects_revoked_peer_and_supports_crl_hot_reload() {
    let ca = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x61; 32]), PqSig::MlDsa65);
    let root = ca.root_ca_cert_der().expect("root");
    let now = unix_now();
    let empty_crl = ca.issue_crl(1, now, now + 86_400, &[]).expect("empty crl");

    let (mut srv, _tap_srv, sk_srv, _serial_srv) =
        open_owner_ca_node(&ca, root.as_ref(), 0x31, now, vec![empty_crl.crl_der]).await;
    let (mut ok_cli, _tap_ok, sk_ok, _serial_ok) =
        open_owner_ca_node(&ca, root.as_ref(), 0x32, now, Vec::new()).await;
    let (mut rev_cli, _tap_rev, sk_rev, serial_rev) =
        open_owner_ca_node(&ca, root.as_ref(), 0x33, now, Vec::new()).await;

    let revoke_crl = ca
        .issue_crl(
            2,
            now,
            now + 86_400,
            &[RevokedCertEntry {
                serial: serial_rev,
                revoked_at: now,
                reason: Some(1),
            }],
        )
        .expect("revoke crl");
    // Hot-reload CRL revoking `sk_rev` on the running server before clients connect.
    srv.update_crls(vec![revoke_crl.crl_der]);

    let srv_addr = srv.local_udp_addr().expect("srv addr");
    let cidr_srv = IpNet::host(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)));
    let cidr_ok = IpNet::host(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)));
    let cidr_rev = IpNet::host(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 3)));

    srv.apply(&[
        PeerOp::Upsert {
            key: sk_ok.public_key(),
            psk: None,
            allowed_ips: vec![cidr_ok],
            keepalive_s: 0,
            initial_endpoint: None,
        },
        PeerOp::Upsert {
            key: sk_rev.public_key(),
            psk: None,
            allowed_ips: vec![cidr_rev],
            keepalive_s: 0,
            initial_endpoint: None,
        },
    ])
    .await
    .expect("srv upsert");
    for cli in [&mut ok_cli, &mut rev_cli] {
        cli.apply(&[PeerOp::Upsert {
            key: sk_srv.public_key(),
            psk: None,
            allowed_ips: vec![cidr_srv],
            keepalive_s: 1,
            initial_endpoint: Some(srv_addr),
        }])
        .await
        .expect("cli upsert");
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut ok_handshaked = false;
    while tokio::time::Instant::now() < deadline {
        let stats = srv.snapshot().await.expect("snap");
        if stats
            .iter()
            .any(|s| s.key == sk_ok.public_key() && s.handshake_age.is_some())
        {
            ok_handshaked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ok_handshaked, "unrevoked peer should complete PQC mTLS handshake");

    tokio::time::sleep(Duration::from_millis(400)).await;
    let stats = srv.snapshot().await.expect("snap");
    assert!(
        !stats
            .iter()
            .any(|s| s.key == sk_rev.public_key() && s.handshake_age.is_some()),
        "revoked peer certificate must be rejected by hot-reloaded CRL"
    );

    ok_cli.close().await;
    rev_cli.close().await;
    srv.close().await;
}
