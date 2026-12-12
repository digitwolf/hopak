//! End-to-end PQC mTLS, certificate-mode, adversarial, and `WgBackend` contract (`C1`–`C5`) tests
//! for `hopak-quinn`.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "workspace member integration test"
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use hopak_core::{DeviceId, DeviceSpec, IpNet, PeerOp, PeerStats, WgBackend};
use hopak_proto::WgPublicKey;
use hopak_quinn::{
    BackendKind, CERT_ROTATION_SECS, CaSecretSeed, CertMode, CongestionKind, OwnerCaMaterial, OwnerCaSigner,
    PacketTap, PqKem, PqSig, QuicIdentitySeed, QuicSpkiCommit, QuinnBackend, QuinnSettings,
    UnconstrainedTunnelConfig, build_node_cert_with_seed, derive_participant_spki_from_seed, peer_uri,
};
use hopak_trust::WgSecretKey;
use sha2::{Digest as _, Sha256};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const IPV6_A: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 1);
const IPV6_B: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 2);
const IPV6_SPOOF: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 99);

fn secret_key(seed_byte: u8) -> WgSecretKey {
    WgSecretKey::from_bytes(&[seed_byte; 32])
}

fn identity_seed(seed_byte: u8) -> QuicIdentitySeed {
    QuicIdentitySeed::from_bytes(&[seed_byte.wrapping_add(0x80); 32])
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after unix epoch")
        .as_secs()
}

fn host_net(addr: Ipv6Addr) -> IpNet {
    IpNet::new(IpAddr::V6(addr), 128).expect("128-bit prefix is valid for IPv6")
}

/// Builds a valid minimal 40-byte IPv6 + payload packet from `src` to `dst`.
fn make_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Bytes {
    let payload_len = u16::try_from(payload.len()).expect("test payload fits in u16");
    let mut pkt = Vec::with_capacity(40 + payload.len());
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&payload_len.to_be_bytes());
    pkt.push(59);
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(payload);
    Bytes::from(pkt)
}

fn loopback_settings(mode: CertMode, kem: PqKem, sig: PqSig, cc: CongestionKind) -> QuinnSettings {
    QuinnSettings {
        cert_mode: mode,
        pq_kem: kem,
        pq_sig: sig,
        congestion: cc,
        owner_ca: None,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..QuinnSettings::default()
    }
}

async fn find_peer(backend: &mut QuinnBackend, key: WgPublicKey) -> PeerStats {
    let list = backend.snapshot().await.expect("snapshot succeeds");
    list.into_iter()
        .find(|s| s.key == key)
        .expect("peer exists in snapshot")
}

#[test]
fn deterministic_spki_keys_owner_ca_cross_check_and_secret_debug() {
    let sk = secret_key(0x11);
    let pk = sk.public_key();
    let id_seed = identity_seed(0x11);

    for sig in [PqSig::MlDsa87, PqSig::MlDsa65] {
        let s = loopback_settings(
            CertMode::SelfIssued,
            PqKem::MlKem1024,
            sig,
            CongestionKind::Unconstrained,
        );
        let b1 = build_node_cert_with_seed(pk, &id_seed, &s).expect("first build succeeds");
        let b2 = build_node_cert_with_seed(pk, &id_seed, &s).expect("second build succeeds");
        // Key derivation (SPKI, QuicSpkiCommit, PKCS#8 seed) is 100% deterministic across invocations,
        // while FIPS 204 ML-DSA signatures are hedged against fault injection.
        assert_eq!(b1.spki_der, b2.spki_der);
        assert_eq!(b1.spki_commit, b2.spki_commit);
        assert_eq!(b1.pkcs8_der.secret_pkcs8_der(), b2.pkcs8_der.secret_pkcs8_der());
        assert_eq!(
            derive_participant_spki_from_seed(&id_seed, pk, sig).expect("spki"),
            b1.spki_der
        );
    }

    let ca_seed_bytes = [0xAB_u8; 32];
    let ca_seed = CaSecretSeed::from_bytes(&ca_seed_bytes);
    let dbg_str = format!("{ca_seed:?}");
    assert!(dbg_str.starts_with("CaSecretSeed(#"), "{dbg_str}");
    assert!(!dbg_str.contains("ABABABAB"), "{dbg_str}");

    let signer1 = OwnerCaSigner::new(CaSecretSeed::from_bytes(&ca_seed_bytes), PqSig::MlDsa87);
    let signer2 = OwnerCaSigner::new(CaSecretSeed::from_bytes(&ca_seed_bytes), PqSig::MlDsa87);
    let root2 = signer2.root_ca_cert_der().expect("root2");
    let spki = derive_participant_spki_from_seed(&id_seed, pk, PqSig::MlDsa87).expect("participant spki");
    let leaf1 = signer1
        .issue_participant_cert_at(pk, &spki, unix_now().saturating_sub(60), CERT_ROTATION_SECS)
        .expect("issue leaf1");

    // Verify `leaf1` issued by `signer1` validates against `root2` from `signer2` (proving deterministic
    // Root CA keypair & Subject DN derivation).
    let mut ca_settings = loopback_settings(
        CertMode::OwnerCa,
        PqKem::MlKem1024,
        PqSig::MlDsa87,
        CongestionKind::Unconstrained,
    );
    ca_settings.owner_ca = Some(OwnerCaMaterial {
        root_ca_cert_der: root2.to_vec(),
        participant_cert_der: leaf1.to_vec(),
    });
    ca_settings.require_three_tier = false;
    let bundle =
        build_node_cert_with_seed(pk, &id_seed, &ca_settings).expect("cross-verified OwnerCa bundle");
    assert_eq!(bundle.spki_der, spki);
    assert!(peer_uri(pk).starts_with("urn:hopak:peer:"));

    assert_eq!(
        "kernel".parse::<BackendKind>().expect("kernel"),
        BackendKind::Kernel
    );
    assert_eq!("quinn".parse::<BackendKind>().expect("quinn"), BackendKind::Quinn);
    assert_eq!(
        "self-issued".parse::<CertMode>().expect("self-issued"),
        CertMode::SelfIssued
    );
    assert_eq!(
        "owner-ca".parse::<CertMode>().expect("owner-ca"),
        CertMode::OwnerCa
    );
    assert_eq!(QuinnSettings::default().pq_kem, PqKem::MlKem1024);
    assert_eq!("mlkem1024".parse::<PqKem>().expect("mlkem1024"), PqKem::MlKem1024);
    assert_eq!("mldsa87".parse::<PqSig>().expect("mldsa87"), PqSig::MlDsa87);
    assert_eq!("bbr".parse::<CongestionKind>().expect("bbr"), CongestionKind::Bbr);
}

#[tokio::test]
async fn self_issued_hybrid_and_cnsa2_lazy_handshake_and_stats() {
    for (kem, sig, pin) in [
        (PqKem::X25519MlKem768, PqSig::MlDsa65, false),
        (PqKem::MlKem1024, PqSig::MlDsa87, true),
    ] {
        let sk_a = secret_key(0x21);
        let sk_b = secret_key(0x22);
        let pk_a = sk_a.public_key();
        let pk_b = sk_b.public_key();

        let mut settings = loopback_settings(CertMode::SelfIssued, kem, sig, CongestionKind::Unconstrained);
        // Unpinned TOFU fails closed by default (CRYPTO-02); opt in explicitly only for the
        // `pin = false` legacy compatibility sub-case.
        settings.allow_unpinned_self_issued_tofu = !pin;
        let (mut back_a, mut tap_a) =
            QuinnBackend::open_in_memory(DeviceId::Mesh, settings.clone()).expect("open A");
        let (mut back_b, mut tap_b) = QuinnBackend::open_in_memory(DeviceId::Mesh, settings).expect("open B");

        back_a
            .configure(&DeviceSpec {
                device: DeviceId::Mesh,
                private_key: sk_a,
                listen_port: 0,
                mtu: 1360,
            })
            .await
            .expect("configure A");
        back_b
            .configure(&DeviceSpec {
                device: DeviceId::Mesh,
                private_key: sk_b,
                listen_port: 0,
                mtu: 1360,
            })
            .await
            .expect("configure B");

        if pin {
            let commit_a = back_a.local_spki_commit().expect("commit A");
            let commit_b = back_b.local_spki_commit().expect("commit B");
            back_a.pin_peer_spki(pk_b, commit_b);
            back_b.pin_peer_spki(pk_a, commit_a);
        }

        let addr_a = back_a.local_udp_addr().expect("addr A");
        let addr_b = back_b.local_udp_addr().expect("addr B");

        // C4: keepalive_s = 0 means no handshake starts until an outbound IP packet is queued.
        back_a
            .apply(&[PeerOp::Upsert {
                key: pk_b,
                psk: None,
                allowed_ips: vec![host_net(IPV6_B)],
                keepalive_s: 0,
                initial_endpoint: Some(addr_b),
            }])
            .await
            .expect("apply A");
        back_b
            .apply(&[PeerOp::Upsert {
                key: pk_a,
                psk: None,
                allowed_ips: vec![host_net(IPV6_A)],
                keepalive_s: 0,
                initial_endpoint: Some(addr_a),
            }])
            .await
            .expect("apply B");

        assert_eq!(find_peer(&mut back_a, pk_b).await.handshake_age, None);

        let pkt_ab = make_ipv6_packet(IPV6_A, IPV6_B, b"hello pqc from A to B");
        let pkt_ab_len = u64::try_from(pkt_ab.len()).expect("u64");
        tap_a.send_ip(pkt_ab.clone()).await.expect("send A->B");

        let got_at_b = timeout(Duration::from_secs(3), tap_b.recv_ip())
            .await
            .expect("timed out waiting for lazy handshake packet")
            .expect("tap B open");
        assert_eq!(got_at_b, pkt_ab);

        let pkt_ba = make_ipv6_packet(IPV6_B, IPV6_A, b"reply pqc from B to A");
        let pkt_ba_len = u64::try_from(pkt_ba.len()).expect("u64");
        tap_b.send_ip(pkt_ba.clone()).await.expect("send B->A");

        let got_at_a = timeout(Duration::from_secs(3), tap_a.recv_ip())
            .await
            .expect("timed out waiting for return packet")
            .expect("tap A open");
        assert_eq!(got_at_a, pkt_ba);

        // C3 & C5: snapshot reports handshake_age and exact decrypted/transmitted IP byte counts.
        let stats_a = find_peer(&mut back_a, pk_b).await;
        let stats_b = find_peer(&mut back_b, pk_a).await;
        assert!(stats_a.handshake_age.is_some(), "{stats_a:?}");
        assert!(stats_b.handshake_age.is_some(), "{stats_b:?}");
        assert_eq!(stats_a.tx_bytes, pkt_ab_len);
        assert_eq!(stats_a.rx_bytes, pkt_ba_len);
        assert_eq!(stats_b.tx_bytes, pkt_ba_len);
        assert_eq!(stats_b.rx_bytes, pkt_ab_len);
    }
}

fn build_owner_ca_node_settings(
    signer: &OwnerCaSigner,
    root_der: &[u8],
    sk: &WgSecretKey,
    id_seed: &QuicIdentitySeed,
    cc: CongestionKind,
) -> QuinnSettings {
    let spki = derive_participant_spki_from_seed(id_seed, sk.public_key(), PqSig::MlDsa87).expect("spki");
    let cert = signer
        .issue_participant_cert_at(
            sk.public_key(),
            &spki,
            unix_now().saturating_sub(60),
            CERT_ROTATION_SECS,
        )
        .expect("issue cert")
        .to_vec();
    let mut set = loopback_settings(CertMode::OwnerCa, PqKem::MlKem1024, PqSig::MlDsa87, cc);
    set.owner_ca = Some(OwnerCaMaterial {
        root_ca_cert_der: root_der.to_vec(),
        participant_cert_der: cert,
    });
    set.require_three_tier = false;
    set
}

#[tokio::test]
async fn owner_ca_mode_mutual_auth_bbr_and_revocation() {
    let ca_signer = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x77; 32]), PqSig::MlDsa87);
    let root_der = ca_signer.root_ca_cert_der().expect("root CA").to_vec();

    let sk_a = secret_key(0x31);
    let sk_b = secret_key(0x32);
    let id_a = identity_seed(0x31);
    let id_b = identity_seed(0x32);
    let pk_a = sk_a.public_key();
    let pk_b = sk_b.public_key();

    let set_a = build_owner_ca_node_settings(&ca_signer, &root_der, &sk_a, &id_a, CongestionKind::Bbr);
    let set_b = build_owner_ca_node_settings(&ca_signer, &root_der, &sk_b, &id_b, CongestionKind::Bbr);

    let (mut back_a, mut tap_a) = QuinnBackend::open_in_memory(DeviceId::Mesh, set_a).expect("open A");
    let (mut back_b, mut tap_b) = QuinnBackend::open_in_memory(DeviceId::Mesh, set_b).expect("open B");
    back_a = back_a.with_identity_seed(id_a);
    back_b = back_b.with_identity_seed(id_b);

    back_a
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_a,
            listen_port: 0,
            mtu: 1420,
        })
        .await
        .expect("cfg A");
    back_b
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_b,
            listen_port: 0,
            mtu: 1420,
        })
        .await
        .expect("cfg B");

    // Responder A starts with initial_endpoint = None (simulating a hub before a NATted spoke dials).
    let addr_a = back_a.local_udp_addr().expect("addr A");
    let addr_b = back_b.local_udp_addr().expect("addr B");
    back_a
        .apply(&[PeerOp::Upsert {
            key: pk_b,
            psk: None,
            allowed_ips: vec![host_net(IPV6_B)],
            keepalive_s: 0,
            initial_endpoint: None,
        }])
        .await
        .expect("apply A");
    back_b
        .apply(&[PeerOp::Upsert {
            key: pk_a,
            psk: None,
            allowed_ips: vec![host_net(IPV6_A)],
            keepalive_s: 0,
            initial_endpoint: Some(addr_a),
        }])
        .await
        .expect("apply B");

    // Full nested-size packet (1342 B payload + 40 B IPv6 = 1382 B inside a 1420 B device MTU) fits
    // inside a single RFC 9221 DATAGRAM frame (`DESIGN.md` section 5.8).
    let pkt1 = make_ipv6_packet(IPV6_B, IPV6_A, &[0x5A; 1342]);
    tap_b.send_ip(pkt1.clone()).await.expect("send B->A");
    let got1 = timeout(Duration::from_secs(3), tap_a.recv_ip())
        .await
        .expect("B->A packet")
        .expect("tap A");
    assert_eq!(got1, pkt1);
    assert_eq!(find_peer(&mut back_a, pk_b).await.endpoint, Some(addr_b));

    let pkt2 = make_ipv6_packet(IPV6_A, IPV6_B, b"hub to spoke over learned endpoint");
    tap_a.send_ip(pkt2.clone()).await.expect("send A->B");
    let got2 = timeout(Duration::from_secs(2), tap_b.recv_ip())
        .await
        .expect("A->B packet")
        .expect("tap B");
    assert_eq!(got2, pkt2);

    // Instant revocation: removing pk_b from A's peer table cuts traffic immediately even though B
    // holds an unexpired Owner-CA certificate.
    back_a
        .apply(&[PeerOp::Remove { key: pk_b }])
        .await
        .expect("remove B");
    assert_eq!(back_a.snapshot().await.expect("snap"), []);

    tap_b
        .send_ip(make_ipv6_packet(IPV6_B, IPV6_A, b"after revocation"))
        .await
        .expect("send after remove");
    let _timed_out = timeout(Duration::from_millis(200), tap_a.recv_ip())
        .await
        .expect_err("revoked peer dropped");
}

#[tokio::test]
async fn unauthorized_peer_and_wrong_spki_pin_are_rejected() {
    // 1. Unauthorized peer (not in A's PeerTable) is rejected during handshake.
    let sk_a = secret_key(0x41);
    let sk_b = secret_key(0x42);
    let pk_a = sk_a.public_key();
    let set = loopback_settings(
        CertMode::SelfIssued,
        PqKem::X25519MlKem768,
        PqSig::MlDsa87,
        CongestionKind::Unconstrained,
    );
    let (mut back_a, mut tap_a) = QuinnBackend::open_in_memory(DeviceId::Mesh, set.clone()).expect("A");
    let (mut back_b, tap_b) = QuinnBackend::open_in_memory(DeviceId::Mesh, set).expect("B");
    back_a
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_a,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("cfg A");
    back_b
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_b,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("cfg B");
    let addr_a = back_a.local_udp_addr().expect("addr A");
    back_b
        .apply(&[PeerOp::Upsert {
            key: pk_a,
            psk: None,
            allowed_ips: vec![host_net(IPV6_A)],
            keepalive_s: 0,
            initial_endpoint: Some(addr_a),
        }])
        .await
        .expect("apply B");
    tap_b
        .send_ip(make_ipv6_packet(IPV6_B, IPV6_A, b"uninvited"))
        .await
        .expect("send");
    let _timed_out = timeout(Duration::from_millis(250), tap_a.recv_ip())
        .await
        .expect_err("unauthorized peer dropped");

    // 2. Mismatched QuicSpkiCommit pin on A rejects B's handshake.
    let sk_c = secret_key(0x43);
    let pk_c = sk_c.public_key();
    let set_c = loopback_settings(
        CertMode::SelfIssued,
        PqKem::X25519MlKem768,
        PqSig::MlDsa87,
        CongestionKind::Unconstrained,
    );
    let (mut back_c, tap_c) = QuinnBackend::open_in_memory(DeviceId::Mesh, set_c).expect("C");
    back_c
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_c,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("cfg C");
    back_a.pin_peer_spki(pk_c, QuicSpkiCommit::from_bytes([0xEE; 32]));
    let addr_c = back_c.local_udp_addr().expect("addr C");
    back_a
        .apply(&[PeerOp::Upsert {
            key: pk_c,
            psk: None,
            allowed_ips: vec![host_net(IPV6_B)],
            keepalive_s: 0,
            initial_endpoint: Some(addr_c),
        }])
        .await
        .expect("apply A for C");
    back_c
        .apply(&[PeerOp::Upsert {
            key: pk_a,
            psk: None,
            allowed_ips: vec![host_net(IPV6_A)],
            keepalive_s: 0,
            initial_endpoint: Some(addr_a),
        }])
        .await
        .expect("apply C");
    tap_c
        .send_ip(make_ipv6_packet(IPV6_B, IPV6_A, b"wrong pin"))
        .await
        .expect("send C");
    let _timed_out = timeout(Duration::from_millis(250), tap_a.recv_ip())
        .await
        .expect_err("unauthorized peer dropped");
    assert_eq!(find_peer(&mut back_a, pk_c).await.handshake_age, None);
}

#[tokio::test]
async fn rogue_owner_ca_and_spoofed_inner_source_ip_are_rejected() {
    // 1. Rogue Root CA in OwnerCa mode rejects TLS 1.3 handshake.
    let ca_good = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x51; 32]), PqSig::MlDsa87);
    let ca_rogue = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x52; 32]), PqSig::MlDsa87);
    let root_good = ca_good.root_ca_cert_der().expect("root good").to_vec();
    let root_rogue = ca_rogue.root_ca_cert_der().expect("root rogue").to_vec();

    let sk_a = secret_key(0x45);
    let sk_b = secret_key(0x46);
    let id_a = identity_seed(0x45);
    let id_b = identity_seed(0x46);
    let pk_a = sk_a.public_key();
    let pk_b = sk_b.public_key();

    let set_a =
        build_owner_ca_node_settings(&ca_good, &root_good, &sk_a, &id_a, CongestionKind::Unconstrained);
    let set_b = build_owner_ca_node_settings(
        &ca_rogue,
        &root_rogue,
        &sk_b,
        &id_b,
        CongestionKind::Unconstrained,
    );

    let (mut back_a, mut tap_a) = QuinnBackend::open_in_memory(DeviceId::Mesh, set_a).expect("A");
    let (mut back_b, tap_b) = QuinnBackend::open_in_memory(DeviceId::Mesh, set_b).expect("B");
    back_a = back_a.with_identity_seed(id_a);
    back_b = back_b.with_identity_seed(id_b);
    back_a
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_a,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("cfg A");
    back_b
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_b,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("cfg B");
    let addr_a = back_a.local_udp_addr().expect("addr A");
    let addr_b = back_b.local_udp_addr().expect("addr B");
    back_a
        .apply(&[PeerOp::Upsert {
            key: pk_b,
            psk: None,
            allowed_ips: vec![host_net(IPV6_B)],
            keepalive_s: 0,
            initial_endpoint: Some(addr_b),
        }])
        .await
        .expect("apply A");
    back_b
        .apply(&[PeerOp::Upsert {
            key: pk_a,
            psk: None,
            allowed_ips: vec![host_net(IPV6_A)],
            keepalive_s: 0,
            initial_endpoint: Some(addr_a),
        }])
        .await
        .expect("apply B");
    tap_b
        .send_ip(make_ipv6_packet(IPV6_B, IPV6_A, b"rogue ca"))
        .await
        .expect("send");
    let _timed_out = timeout(Duration::from_millis(250), tap_a.recv_ip())
        .await
        .expect_err("unauthorized peer dropped");

    // 2. Inner source-IP spoofing (Cryptokey Routing) dropped on authenticated session.
    let (mut live_a, mut live_tap_a, _live_b, live_tap_b, live_pk_b) = setup_live_pair(0x47, 0x48).await;
    live_tap_b
        .send_ip(make_ipv6_packet(IPV6_SPOOF, IPV6_A, b"spoofed inner src"))
        .await
        .expect("send spoofed");
    let _timed_out = timeout(Duration::from_millis(200), live_tap_a.recv_ip())
        .await
        .expect_err("spoofed inner src dropped");

    let valid = make_ipv6_packet(IPV6_B, IPV6_A, b"valid inner src");
    let valid_len = u64::try_from(valid.len()).expect("u64");
    let baseline_rx = find_peer(&mut live_a, live_pk_b).await.rx_bytes;
    live_tap_b.send_ip(valid.clone()).await.expect("send valid");
    let got = timeout(Duration::from_secs(2), live_tap_a.recv_ip())
        .await
        .expect("valid arrives")
        .expect("tap");
    assert_eq!(got, valid);
    assert_eq!(
        find_peer(&mut live_a, live_pk_b).await.rx_bytes,
        baseline_rx + valid_len
    );
}

async fn setup_live_pair(
    seed_first: u8,
    seed_second: u8,
) -> (QuinnBackend, PacketTap, QuinnBackend, PacketTap, WgPublicKey) {
    let sk_a = secret_key(seed_first);
    let sk_b = secret_key(seed_second);
    let pk_a = sk_a.public_key();
    let pk_b = sk_b.public_key();
    let set = loopback_settings(
        CertMode::SelfIssued,
        PqKem::X25519MlKem768,
        PqSig::MlDsa65,
        CongestionKind::Unconstrained,
    );
    let (mut back_a, mut pipe_a) = QuinnBackend::open_in_memory(DeviceId::Mesh, set.clone()).expect("open A");
    let (mut back_b, pipe_b) = QuinnBackend::open_in_memory(DeviceId::Mesh, set).expect("open B");
    back_a
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_a,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("cfg A");
    back_b
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_b,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("cfg B");
    let addr_a = back_a.local_udp_addr().expect("addr A");
    let addr_b = back_b.local_udp_addr().expect("addr B");
    back_a.pin_peer_spki(pk_b, back_b.local_spki_commit().expect("B spki"));
    back_b.pin_peer_spki(pk_a, back_a.local_spki_commit().expect("A spki"));
    back_a
        .apply(&[PeerOp::Upsert {
            key: pk_b,
            psk: None,
            allowed_ips: vec![host_net(IPV6_B)],
            keepalive_s: 0,
            initial_endpoint: Some(addr_b),
        }])
        .await
        .expect("apply A");
    back_b
        .apply(&[PeerOp::Upsert {
            key: pk_a,
            psk: None,
            allowed_ips: vec![host_net(IPV6_A)],
            keepalive_s: 0,
            initial_endpoint: Some(addr_a),
        }])
        .await
        .expect("apply B");

    let warm = make_ipv6_packet(IPV6_B, IPV6_A, b"warmup");
    pipe_b.send_ip(warm).await.expect("warm send");
    let _ = timeout(Duration::from_secs(3), pipe_a.recv_ip())
        .await
        .expect("warm recv")
        .expect("tap");
    (back_a, pipe_a, back_b, pipe_b, pk_b)
}

struct UdpRelay {
    client_addr: std::net::SocketAddr,
    server_addr: std::net::SocketAddr,
    forwarded: Arc<AtomicUsize>,
    captured_wire: Arc<Mutex<Option<Vec<u8>>>>,
    task_ba: tokio::task::JoinHandle<()>,
    task_ab: tokio::task::JoinHandle<()>,
}

async fn spawn_udp_relay(addr_a: std::net::SocketAddr, addr_b: std::net::SocketAddr) -> UdpRelay {
    let relay_client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("relay_client"));
    let relay_server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("relay_server"));
    let client_addr = relay_client.local_addr().expect("client_addr");
    let server_addr = relay_server.local_addr().expect("server_addr");
    let forwarded = Arc::new(AtomicUsize::new(0));
    let captured_wire: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));

    let rc_rx = Arc::clone(&relay_client);
    let rs_tx = Arc::clone(&relay_server);
    let fwd_ba = Arc::clone(&forwarded);
    let cap_ba = Arc::clone(&captured_wire);
    let task_ba = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        while let Ok((n, _src)) = rc_rx.recv_from(&mut buf).await {
            fwd_ba.fetch_add(1, Ordering::Relaxed);
            {
                let mut slot = cap_ba.lock().expect("cap lock");
                if slot.is_none() {
                    *slot = Some(buf[..n].to_vec());
                }
            }
            let _best_effort = rs_tx.send_to(&buf[..n], addr_a).await;
        }
    });

    let rs_rx = Arc::clone(&relay_server);
    let rc_tx = Arc::clone(&relay_client);
    let task_ab = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        while let Ok((n, _src)) = rs_rx.recv_from(&mut buf).await {
            let _best_effort = rc_tx.send_to(&buf[..n], addr_b).await;
        }
    });

    UdpRelay {
        client_addr,
        server_addr,
        forwarded,
        captured_wire,
        task_ba,
        task_ab,
    }
}

#[tokio::test]
async fn c1_authenticated_roaming_and_c2_hitless_set_endpoint() {
    let pk_a = secret_key(0x61).public_key();
    let pk_b = secret_key(0x62).public_key();

    let (mut back_a, mut pipe_a, mut back_b, mut pipe_b, _) = setup_live_pair(0x61, 0x62).await;
    let addr_a = back_a.local_udp_addr().expect("addr A");
    let addr_b = back_b.local_udp_addr().expect("addr B");
    let attacker = UdpSocket::bind("127.0.0.1:0").await.expect("attacker bind");
    let attacker_addr = attacker.local_addr().expect("attacker addr");
    let relay = spawn_udp_relay(addr_a, addr_b).await;

    back_b
        .apply(&[PeerOp::SetEndpointIf {
            key: pk_a,
            expect: attacker_addr,
            endpoint: relay.client_addr,
        }])
        .await
        .expect("set_endpoint_if mismatch");
    assert_eq!(find_peer(&mut back_b, pk_a).await.endpoint, Some(addr_a));

    back_b
        .apply(&[PeerOp::SetEndpointIf {
            key: pk_a,
            expect: addr_a,
            endpoint: relay.client_addr,
        }])
        .await
        .expect("set_endpoint_if match");
    assert_eq!(
        find_peer(&mut back_b, pk_a).await.endpoint,
        Some(relay.client_addr)
    );

    let roam_pkt = make_ipv6_packet(IPV6_B, IPV6_A, b"roamed over proxy without rehandshake");
    pipe_b.send_ip(roam_pkt.clone()).await.expect("roam send");
    let got_roam = timeout(Duration::from_secs(2), pipe_a.recv_ip())
        .await
        .expect("roam recv")
        .expect("tap A");
    assert_eq!(got_roam, roam_pkt);
    assert!(relay.forwarded.load(Ordering::Relaxed) >= 1);
    assert_eq!(
        find_peer(&mut back_a, pk_b).await.endpoint,
        Some(relay.server_addr)
    );

    let reply_pkt = make_ipv6_packet(IPV6_A, IPV6_B, b"return traffic over roamed path");
    pipe_a.send_ip(reply_pkt.clone()).await.expect("reply send");
    let got_reply = timeout(Duration::from_secs(2), pipe_b.recv_ip())
        .await
        .expect("reply recv")
        .expect("tap B");
    assert_eq!(got_reply, reply_pkt);

    // Replaying the captured genuine 1-RTT wire datagram from `attacker_addr` alongside genuine traffic
    // is rejected by `ReplayWindow` and never moves `pk_b`'s endpoint.
    let replayed = relay
        .captured_wire
        .lock()
        .expect("cap lock")
        .clone()
        .expect("captured wire packet");
    attacker.send_to(&replayed, addr_a).await.expect("replay send");
    let genuine = make_ipv6_packet(IPV6_B, IPV6_A, b"concurrent genuine packet");
    pipe_b.send_ip(genuine.clone()).await.expect("genuine send");
    assert_eq!(
        timeout(Duration::from_secs(2), pipe_a.recv_ip())
            .await
            .expect("genuine recv")
            .expect("tap A"),
        genuine
    );
    assert_eq!(
        find_peer(&mut back_a, pk_b).await.endpoint,
        Some(relay.server_addr)
    );

    relay.task_ba.abort();
    relay.task_ab.abort();
}

#[tokio::test]
async fn outer_stealth_silence_and_initial_replay_resistance() {
    let sk_a = secret_key(0x64);
    let sk_b = secret_key(0x65);
    let pk_a = sk_a.public_key();
    let pk_b = sk_b.public_key();

    let (mut back_a, _pipe_a, back_b, _pipe_b, _) = setup_live_pair(0x64, 0x65).await;
    let addr_a = back_a.local_udp_addr().expect("addr A");
    let addr_b = back_b.local_udp_addr().expect("addr B");
    let attacker = UdpSocket::bind("127.0.0.1:0").await.expect("attacker bind");

    // 1. ≥1200-byte unknown-version QUIC scanner probe & roster-reader forgery elicit zero reply.
    let mut scanner_probe = vec![0xFF, 0xAB, 0xCD, 0xEF, 0x01];
    scanner_probe.resize(1280, 0x42);
    attacker
        .send_to(&scanner_probe, addr_a)
        .await
        .expect("scanner send");

    let mut roster_hasher = Sha256::new();
    roster_hasher.update(pk_a.as_bytes());
    roster_hasher.update(pk_b.as_bytes());
    let roster_digest = roster_hasher.finalize();
    let mut forged = Vec::with_capacity(88);
    forged.extend_from_slice(&roster_digest[..24]);
    forged.extend_from_slice(&[0x42_u8; 64]);
    attacker.send_to(&forged, addr_a).await.expect("forged send");

    let mut silence_buf = [0_u8; 256];
    let _timed_out = timeout(Duration::from_millis(40), attacker.recv_from(&mut silence_buf))
        .await
        .expect_err("stealth silence");
    assert_eq!(find_peer(&mut back_a, pk_b).await.endpoint, Some(addr_b));

    // 2. Capture a real cold QUIC `Initial` (`ClientHello`) datagram from peer `C`, deliver it once to
    //    `A`, and replay it from `attacker`; `ReplayWindow` drops the replay with zero `ServerHello`.
    let sk_c = secret_key(0x66);
    let pk_c = sk_c.public_key();
    let capture_sock = UdpSocket::bind("127.0.0.1:0").await.expect("capture bind");
    let capture_addr = capture_sock.local_addr().expect("capture addr");
    back_a
        .apply(&[PeerOp::Upsert {
            key: pk_c,
            psk: None,
            allowed_ips: vec![host_net(IPV6_SPOOF)],
            keepalive_s: 0,
            initial_endpoint: None,
        }])
        .await
        .expect("upsert C on A");
    let set_c = loopback_settings(
        CertMode::SelfIssued,
        PqKem::X25519MlKem768,
        PqSig::MlDsa65,
        CongestionKind::Unconstrained,
    );
    let (mut back_c, pipe_c) = QuinnBackend::open_in_memory(DeviceId::Mesh, set_c).expect("open C");
    back_c
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_c,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("cfg C");
    back_c
        .apply(&[PeerOp::Upsert {
            key: pk_a,
            psk: None,
            allowed_ips: vec![host_net(IPV6_A)],
            keepalive_s: 0,
            initial_endpoint: Some(capture_addr),
        }])
        .await
        .expect("upsert A on C");
    pipe_c
        .send_ip(make_ipv6_packet(IPV6_SPOOF, IPV6_A, b"trigger initial"))
        .await
        .expect("trigger C initial");
    let mut init_buf = [0_u8; 2048];
    let (init_len, _) = timeout(Duration::from_secs(1), capture_sock.recv_from(&mut init_buf))
        .await
        .expect("capture C initial")
        .expect("recv initial");
    capture_sock
        .send_to(&init_buf[..init_len], addr_a)
        .await
        .expect("deliver initial once");
    let _server_hello = timeout(Duration::from_secs(1), capture_sock.recv_from(&mut silence_buf))
        .await
        .expect("first initial elicits ServerHello");
    attacker
        .send_to(&init_buf[..init_len], addr_a)
        .await
        .expect("replay initial from attacker");
    assert!(
        timeout(Duration::from_millis(60), attacker.recv_from(&mut silence_buf))
            .await
            .is_err(),
        "replayed Initial datagram must elicit zero ServerHello bytes"
    );
}

#[tokio::test]
async fn simultaneous_open_and_key_rotation_preserve_peers() {
    let sk_a1 = secret_key(0x71);
    let sk_b = secret_key(0x72);
    let pk_a1 = sk_a1.public_key();
    let pk_b = sk_b.public_key();

    let set = loopback_settings(
        CertMode::SelfIssued,
        PqKem::X25519MlKem768,
        PqSig::MlDsa65,
        CongestionKind::Unconstrained,
    );
    let (mut back_a, mut pipe_a) = QuinnBackend::open_in_memory(DeviceId::Mesh, set.clone()).expect("open A");
    let (mut back_b, mut pipe_b) = QuinnBackend::open_in_memory(DeviceId::Mesh, set).expect("open B");

    back_a
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_a1,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("cfg A1");
    back_b
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_b,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("cfg B");

    let addr_a1 = back_a.local_udp_addr().expect("addr A1");
    let addr_b = back_b.local_udp_addr().expect("addr B");
    back_a.pin_peer_spki(pk_b, back_b.local_spki_commit().expect("B spki"));
    back_b.pin_peer_spki(pk_a1, back_a.local_spki_commit().expect("A spki"));

    back_a
        .apply(&[PeerOp::Upsert {
            key: pk_b,
            psk: None,
            allowed_ips: vec![host_net(IPV6_B)],
            keepalive_s: 25,
            initial_endpoint: Some(addr_b),
        }])
        .await
        .expect("apply A");
    back_b
        .apply(&[PeerOp::Upsert {
            key: pk_a1,
            psk: None,
            allowed_ips: vec![host_net(IPV6_A)],
            keepalive_s: 25,
            initial_endpoint: Some(addr_a1),
        }])
        .await
        .expect("apply B");

    tokio::time::sleep(Duration::from_millis(200)).await;
    let p1 = make_ipv6_packet(IPV6_A, IPV6_B, b"simultaneous A->B");
    let p2 = make_ipv6_packet(IPV6_B, IPV6_A, b"simultaneous B->A");
    pipe_a.send_ip(p1.clone()).await.expect("send p1");
    pipe_b.send_ip(p2.clone()).await.expect("send p2");
    assert_eq!(
        timeout(Duration::from_secs(2), pipe_b.recv_ip())
            .await
            .expect("recv p1")
            .expect("tap B"),
        p1
    );
    assert_eq!(
        timeout(Duration::from_secs(2), pipe_a.recv_ip())
            .await
            .expect("recv p2")
            .expect("tap A"),
        p2
    );

    let sk_a2 = secret_key(0x73);
    back_a
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_a2,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("rekey A2");
    let rotated = find_peer(&mut back_a, pk_b).await;
    assert_eq!(rotated.handshake_age, None);
    assert_eq!(rotated.endpoint, Some(addr_b));
}

#[tokio::test]
async fn unconstrained_tunnel_caps_in_flight_on_blackhole_and_recovers() {
    use std::sync::atomic::AtomicU64;

    let (mut back_a, pipe_a, back_b, mut pipe_b, pk_b) = setup_live_pair(0x81, 0x82).await;
    let addr_b = back_b.local_udp_addr().expect("addr B");

    // Redirect Peer A's endpoint to a silent sink that drains UDP packets continuously so OS socket
    // drops cannot mask an uncapped sender.
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind blackhole sink");
    let sink_addr = sink.local_addr().expect("sink addr");
    let sink_bytes = Arc::new(AtomicU64::new(0));
    let sink_bytes_task = Arc::clone(&sink_bytes);
    let sink_task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        while let Ok(n) = sink.recv(&mut buf).await {
            sink_bytes_task.fetch_add(u64::try_from(n).unwrap_or(0), Ordering::Relaxed);
        }
    });

    back_a
        .apply(&[PeerOp::SetEndpoint {
            key: pk_b,
            endpoint: sink_addr,
        }])
        .await
        .expect("redirect to blackhole");

    // Flood 50% more payload bytes than the configured tunnel window ceiling.
    let window_cap = UnconstrainedTunnelConfig::DEFAULT_WINDOW_BYTES;
    let payload_unit = vec![0x5A_u8; 1280];
    let flood_pkt = make_ipv6_packet(IPV6_A, IPV6_B, &payload_unit);
    let pkt_len = u64::try_from(flood_pkt.len()).expect("pkt len");
    let target_flood_bytes = window_cap + (window_cap / 2);
    let packets_to_send = usize::try_from(target_flood_bytes / pkt_len).expect("packet count");

    for i in 0..packets_to_send {
        pipe_a.send_ip(flood_pkt.clone()).await.expect("send flood");
        if i % 64 == 63 {
            tokio::task::yield_now().await;
        }
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    sink_task.abort();

    let observed_bytes = sink_bytes.load(Ordering::Relaxed);
    // Outer stealth + QUIC 1-RTT framing adds ~53 B per ~1320 B packet (~4%); allow 15% headroom
    // for framing + PTO probes while still proving the sender stopped well short of the 1.5x flood.
    let max_expected_wire = window_cap + (window_cap * 15 / 100);
    assert!(
        observed_bytes >= window_cap / 2,
        "blackhole sink should observe real traffic before the cap trips (got {observed_bytes} B)"
    );
    assert!(
        observed_bytes <= max_expected_wire,
        "unconstrained tunnel exceeded blackhole cap: observed {observed_bytes} B > {max_expected_wire} B \
         (flooded {target_flood_bytes} B, window_cap {window_cap} B)"
    );

    // Restore Peer B's real endpoint and verify the connection recovers cleanly once PTO elicits ACKs.
    back_a
        .apply(&[PeerOp::SetEndpoint {
            key: pk_b,
            endpoint: addr_b,
        }])
        .await
        .expect("restore endpoint");

    let recovery_pkt = make_ipv6_packet(IPV6_A, IPV6_B, b"recovered after blackhole");
    let mut recovered = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        pipe_a.send_ip(recovery_pkt.clone()).await.expect("send recovery");
        match timeout(Duration::from_millis(150), pipe_b.recv_ip()).await {
            Ok(Some(pkt)) if pkt == recovery_pkt => {
                recovered = true;
                break;
            }
            Ok(Some(_stale_queued_flood)) => {}
            Ok(None) | Err(_) => {}
        }
    }
    assert!(recovered, "peer tunnel did not recover after blackhole cleared");
}

#[tokio::test(flavor = "current_thread")]
async fn rekey_on_same_fixed_udp_port_with_active_session_never_hits_busy() {
    let settings = loopback_settings(
        CertMode::SelfIssued,
        PqKem::MlKem1024,
        PqSig::MlDsa87,
        CongestionKind::Unconstrained,
    );
    let (invite_secret, mesh_secret, hub_secret) = (secret_key(0x51), secret_key(0x52), secret_key(0x53));
    let (invite_pub, mesh_pub, hub_pub) = (
        invite_secret.public_key(),
        mesh_secret.public_key(),
        hub_secret.public_key(),
    );

    let (mut client, pipe_a) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, settings.clone()).expect("open client");
    client.set_identity_seed(identity_seed(0x51));
    let (mut hub, mut pipe_b) = QuinnBackend::open_in_memory(DeviceId::Mesh, settings).expect("open hub");
    hub.set_identity_seed(identity_seed(0x53));

    let spec = |private_key, listen_port| DeviceSpec {
        device: DeviceId::Mesh,
        private_key,
        listen_port,
        mtu: 1360,
    };
    client
        .configure(&spec(invite_secret, 0))
        .await
        .expect("initial client configure");
    let fixed_client_port = client.local_udp_addr().expect("client udp addr").port();
    hub.configure(&spec(hub_secret, 0)).await.expect("hub configure");
    let hub_addr = hub.local_udp_addr().expect("hub udp addr");

    client.pin_peer_spki(hub_pub, hub.local_spki_commit().expect("hub spki"));
    hub.pin_peer_spki(invite_pub, client.local_spki_commit().expect("invite spki"));
    hub.apply(&[PeerOp::Upsert {
        key: invite_pub,
        psk: None,
        allowed_ips: vec![host_net(IPV6_A)],
        keepalive_s: 0,
        initial_endpoint: None,
    }])
    .await
    .expect("hub add invite peer");
    let hub_upsert = PeerOp::Upsert {
        key: hub_pub,
        psk: None,
        allowed_ips: vec![host_net(IPV6_B)],
        keepalive_s: 25,
        initial_endpoint: Some(hub_addr),
    };
    client
        .apply(std::slice::from_ref(&hub_upsert))
        .await
        .expect("client add hub peer");

    // Establish an active PQC QUIC mTLS session before rekeying on the same fixed UDP port.
    let probe = make_ipv6_packet(IPV6_A, IPV6_B, b"enrol-session-live");
    pipe_a.send_ip(probe.clone()).await.expect("send invite probe");
    let received = timeout(Duration::from_secs(5), pipe_b.recv_ip())
        .await
        .expect("hub receives invite packet")
        .expect("hub pipe open");
    assert_eq!(received, probe);

    // Rekey client (invite -> mesh) on the EXACT same fixed UDP port: must detach old Quinn
    // EndpointDriver/ConnectionDriver UDP socket references synchronously without WgError::Busy.
    client.set_identity_seed(identity_seed(0x52));
    client
        .configure(&spec(mesh_secret, fixed_client_port))
        .await
        .expect("rekey configure on same fixed UDP port must not fail with Busy/AddrInUse");
    assert_eq!(
        client.local_udp_addr().expect("rebound udp addr").port(),
        fixed_client_port
    );

    // Authorize the new mesh key on the hub and confirm a new PQC QUIC handshake completes.
    hub.pin_peer_spki(mesh_pub, client.local_spki_commit().expect("mesh spki"));
    hub.apply(&[
        PeerOp::Remove { key: invite_pub },
        PeerOp::Upsert {
            key: mesh_pub,
            psk: None,
            allowed_ips: vec![host_net(IPV6_A)],
            keepalive_s: 0,
            initial_endpoint: None,
        },
    ])
    .await
    .expect("hub swap invite for mesh peer");
    client
        .apply(&[hub_upsert])
        .await
        .expect("client refresh hub peer");

    let mut handshook = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if find_peer(&mut client, hub_pub).await.handshake_age.is_some()
            && find_peer(&mut hub, mesh_pub).await.handshake_age.is_some()
        {
            handshook = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(handshook, "mesh session did not establish after same-port rekey");
    client.close().await;
    hub.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn set_endpoint_aborts_stalled_handshake_and_connects_to_new_endpoint() {
    let settings = loopback_settings(
        CertMode::SelfIssued,
        PqKem::MlKem1024,
        PqSig::MlDsa87,
        CongestionKind::Unconstrained,
    );

    let sk_a = secret_key(0x61);
    let pk_a = sk_a.public_key();
    let seed_a = identity_seed(0x61);

    let sk_b = secret_key(0x62);
    let pk_b = sk_b.public_key();
    let seed_b = identity_seed(0x62);

    // Bind a silent blackhole UDP socket that never replies (models a non-hairpinning WAN IP).
    let blackhole = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind blackhole");
    let blackhole_addr = blackhole.local_addr().expect("blackhole addr");

    let (mut peer_a, pipe_a) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, settings.clone()).expect("open peer a");
    peer_a.set_identity_seed(seed_a);

    let (mut peer_b, mut pipe_b) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, settings).expect("open peer b");
    peer_b.set_identity_seed(seed_b);

    peer_a
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_a,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("configure a");
    peer_b
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_b,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("configure b");
    let real_b_addr = peer_b.local_udp_addr().expect("b addr");

    peer_a.pin_peer_spki(pk_b, peer_b.local_spki_commit().expect("b spki"));
    peer_b.pin_peer_spki(pk_a, peer_a.local_spki_commit().expect("a spki"));

    peer_b
        .apply(&[PeerOp::Upsert {
            key: pk_a,
            psk: None,
            allowed_ips: vec![host_net(IPV6_A)],
            keepalive_s: 0,
            initial_endpoint: None,
        }])
        .await
        .expect("b upsert a");

    // Start A dialing the unresponsive blackhole endpoint first.
    peer_a
        .apply(&[PeerOp::Upsert {
            key: pk_b,
            psk: None,
            allowed_ips: vec![host_net(IPV6_B)],
            keepalive_s: 25,
            initial_endpoint: Some(blackhole_addr),
        }])
        .await
        .expect("a upsert b on blackhole");
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Rotating to B's reachable endpoint must abort the stalled handshake and connect promptly.
    peer_a
        .apply(&[PeerOp::SetEndpoint {
            key: pk_b,
            endpoint: real_b_addr,
        }])
        .await
        .expect("set endpoint to real b");

    let msg = make_ipv6_packet(IPV6_A, IPV6_B, b"switched-to-lan");
    let mut delivered = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        pipe_a.send_ip(msg.clone()).await.expect("send msg");
        if let Ok(Some(pkt)) = timeout(Duration::from_millis(150), pipe_b.recv_ip()).await
            && pkt == msg
        {
            delivered = true;
            break;
        }
    }
    assert!(
        delivered,
        "peer did not connect promptly after SetEndpoint rotated away from unresponsive endpoint"
    );

    drop(blackhole);
    peer_a.close().await;
    peer_b.close().await;
}
