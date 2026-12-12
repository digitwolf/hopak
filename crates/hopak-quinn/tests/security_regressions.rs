//! Security regression tests for `hopak-quinn` covering CRYPTO-01, CRYPTO-02, CRYPTO-03, CRYPTO-04,
//! CRYPTO-06, CRYPTO-07, CRYPTO-08, CRYPTO-10, and CRYPTO-15.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "integration test assertions use expect and slice indexing for concise diagnostics"
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use hopak_core::defense::{DefenseEvent, RejectReason};
use hopak_core::{DeviceId, DeviceSpec, IpNet, PeerOp, WgBackend as _};
use hopak_quinn::tun::{
    GroCoalescer, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV6,
    VIRTIO_NET_HDR_LEN, VirtioNetHdr, decode_virtio_frame,
};
use hopak_quinn::{
    CERT_ROTATION_SECS, CaSecretSeed, CertMode, CongestionKind, DEFAULT_DEFENSE_CHANNEL_CAPACITY,
    DefenseTelemetry, OwnerCaMaterial, OwnerCaSigner, PqKem, PqSig, QuicIdentitySeed, QuicSpkiCommit,
    QuinnBackend, QuinnSettings, RevokedCertEntry, TcpFallbackMode, TcpFallbackSettings,
    build_node_cert_with_seed, derive_participant_spki, derive_participant_spki_from_seed,
    extract_cert_serial, extract_cert_validity,
};
use hopak_trust::WgSecretKey;
use tokio::net::TcpStream;
use tokio::time::timeout;

const IPV6_A: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 1);
const IPV6_B: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 2);

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
}

fn host_v6(addr: Ipv6Addr) -> IpNet {
    IpNet::new(IpAddr::V6(addr), 128).expect("valid v6 host")
}

fn make_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Bytes {
    let payload_len = u16::try_from(payload.len()).expect("u16");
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

fn ref_checksum(slices: &[&[u8]]) -> u16 {
    let mut sum = 0_u32;
    for slice in slices {
        let mut i = 0_usize;
        while i + 1 < slice.len() {
            sum += u32::from(u16::from_be_bytes([slice[i], slice[i + 1]]));
            i += 2;
        }
        if i < slice.len() {
            sum += u32::from(u16::from_be_bytes([slice[i], 0]));
        }
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    #[expect(clippy::cast_possible_truncation, reason = "folded sum fits in u16")]
    let folded = sum as u16;
    !folded
}

fn build_valid_tcp_v4(src: Ipv4Addr, dst: Ipv4Addr, ip_id: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let total_len = 40 + payload.len();
    let total_u16 = u16::try_from(total_len).expect("u16");
    let mut pkt = vec![0_u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_u16.to_be_bytes());
    pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_csum = ref_checksum(&[&pkt[..20]]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&44_321_u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&5201_u16.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&1_u32.to_be_bytes());
    pkt[32] = 0x50;
    pkt[33] = 0x10; // ACK
    pkt[34..36].copy_from_slice(&65_000_u16.to_be_bytes());
    pkt[40..].copy_from_slice(payload);

    let tcp_len = u16::try_from(20 + payload.len()).expect("u16");
    let mut pseudo = [0_u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = 6;
    pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());
    let tcp_csum = ref_checksum(&[&pseudo, &pkt[20..]]);
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

#[tokio::test]
async fn crypto_01_mldsa_identity_is_decoupled_from_x25519_wg_secret() {
    let master = [0x4A_u8; 32];
    let (wg_secret, id_seed) = QuicIdentitySeed::derive_from_master(&master).expect("HKDF-SHA384 split");
    let pk = wg_secret.public_key();

    // Debug output redacts the raw seed bytes.
    let dbg = format!("{id_seed:?}");
    assert!(dbg.starts_with("QuicIdentitySeed(#"), "{dbg}");
    assert!(!dbg.contains("4A4A4A4A"), "{dbg}");

    // Independent seed SPKI differs completely from legacy WgSecretKey-derived SPKI, and changing
    // the QuicIdentitySeed changes the ML-DSA key even for the exact same WgSecretKey.
    let spki_pq = derive_participant_spki_from_seed(&id_seed, pk, PqSig::MlDsa87).expect("pq spki");
    let spki_legacy = derive_participant_spki(&wg_secret, PqSig::MlDsa87).expect("legacy spki");
    assert_ne!(spki_pq, spki_legacy);

    let other_seed = QuicIdentitySeed::from_bytes(&[0x99; 32]);
    let spki_other = derive_participant_spki_from_seed(&other_seed, pk, PqSig::MlDsa87).expect("other spki");
    assert_ne!(spki_pq, spki_other);

    // SelfIssued QuinnBackend with NO explicit seed generates an independent CSPRNG seed per
    // instance, so two backends sharing the exact same WgSecretKey NEVER produce the same ML-DSA key.
    let settings = QuinnSettings {
        cert_mode: CertMode::SelfIssued,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..QuinnSettings::default()
    };
    let (mut b1, _t1) = QuinnBackend::open_in_memory(DeviceId::Mesh, settings.clone()).expect("open 1");
    let (mut b2, _t2) = QuinnBackend::open_in_memory(DeviceId::Mesh, settings).expect("open 2");
    b1.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: WgSecretKey::from_bytes(wg_secret.expose_bytes()),
        listen_port: 0,
        mtu: 1360,
    })
    .await
    .expect("cfg 1");
    b2.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: WgSecretKey::from_bytes(wg_secret.expose_bytes()),
        listen_port: 0,
        mtu: 1360,
    })
    .await
    .expect("cfg 2");
    assert_ne!(
        b1.local_spki_commit(),
        b2.local_spki_commit(),
        "SelfIssued backends must draw independent CSPRNG ML-DSA seeds"
    );

    // OwnerCa mode MUST fail closed if no independent QuicIdentitySeed is provided.
    let ca = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x33; 32]), PqSig::MlDsa87);
    let root = ca.root_ca_cert_der().expect("root").to_vec();
    let leaf = ca
        .issue_participant_cert_at(pk, &spki_pq, unix_now().saturating_sub(60), CERT_ROTATION_SECS)
        .expect("leaf")
        .to_vec();
    let ca_settings = QuinnSettings {
        cert_mode: CertMode::OwnerCa,
        owner_ca: Some(OwnerCaMaterial {
            root_ca_cert_der: root,
            participant_cert_der: leaf,
        }),
        require_three_tier: false,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..QuinnSettings::default()
    };
    let (mut missing_seed_backend, _tap) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, ca_settings).expect("open ca");
    assert!(
        missing_seed_backend
            .configure(&DeviceSpec {
                device: DeviceId::Mesh,
                private_key: wg_secret,
                listen_port: 0,
                mtu: 1360,
            })
            .await
            .is_err(),
        "OwnerCa configure without QuicIdentitySeed must fail closed"
    );
}

#[tokio::test]
async fn crypto_02_unpinned_self_issued_fails_closed_by_default() {
    let sk_a = WgSecretKey::from_bytes(&[0x11; 32]);
    let sk_b = WgSecretKey::from_bytes(&[0x22; 32]);
    let pk_a = sk_a.public_key();
    let pk_b = sk_b.public_key();

    let settings = QuinnSettings {
        cert_mode: CertMode::SelfIssued,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..QuinnSettings::default()
    };
    assert!(!settings.allow_unpinned_self_issued_tofu);

    let (mut a, mut tap_a) = QuinnBackend::open_in_memory(DeviceId::Mesh, settings.clone()).expect("open A");
    let (mut b, tap_b) = QuinnBackend::open_in_memory(DeviceId::Mesh, settings).expect("open B");
    a.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: sk_a,
        listen_port: 0,
        mtu: 1360,
    })
    .await
    .expect("cfg A");
    b.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: sk_b,
        listen_port: 0,
        mtu: 1360,
    })
    .await
    .expect("cfg B");

    let addr_a = a.local_udp_addr().expect("addr A");
    let addr_b = b.local_udp_addr().expect("addr B");
    // Upsert peers WITHOUT calling pin_peer_spki -> default fail-closed MUST reject handshake!
    a.apply(&[PeerOp::Upsert {
        key: pk_b,
        psk: None,
        allowed_ips: vec![host_v6(IPV6_B)],
        keepalive_s: 0,
        initial_endpoint: Some(addr_b),
    }])
    .await
    .expect("upsert A");
    b.apply(&[PeerOp::Upsert {
        key: pk_a,
        psk: None,
        allowed_ips: vec![host_v6(IPV6_A)],
        keepalive_s: 0,
        initial_endpoint: Some(addr_a),
    }])
    .await
    .expect("upsert B");

    tap_b
        .send_ip(make_ipv6_packet(IPV6_B, IPV6_A, b"unpinned tofu attempt"))
        .await
        .expect("send");
    assert!(
        timeout(Duration::from_millis(300), tap_a.recv_ip())
            .await
            .is_err(),
        "unpinned SelfIssued peer must be rejected by default"
    );
}

async fn spawn_self_issued_backend(
    settings: QuinnSettings,
    secret: &WgSecretKey,
    seed: Option<QuicIdentitySeed>,
) -> (QuinnBackend, hopak_quinn::PacketTap) {
    let (mut backend, tap) = QuinnBackend::open_in_memory(DeviceId::Mesh, settings).expect("open");
    if let Some(id_seed) = seed {
        backend = backend.with_identity_seed(id_seed);
    }
    backend
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: WgSecretKey::from_bytes(secret.expose_bytes()),
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("cfg");
    (backend, tap)
}

#[tokio::test]
async fn crypto_03_peer_reboot_with_fresh_boot_epoch_reconnects_without_replay_lockout() {
    let srv_secret = WgSecretKey::from_bytes(&[0x31; 32]);
    let cli_secret = WgSecretKey::from_bytes(&[0x32; 32]);
    let srv_pub = srv_secret.public_key();
    let cli_pub = cli_secret.public_key();
    let id_srv = QuicIdentitySeed::from_bytes(&[0xA1; 32]);
    let id_cli = QuicIdentitySeed::from_bytes(&[0xA2; 32]);

    let settings = QuinnSettings {
        cert_mode: CertMode::SelfIssued,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..QuinnSettings::default()
    };

    let (mut srv, mut tap_srv) = spawn_self_issued_backend(settings.clone(), &srv_secret, Some(id_srv)).await;
    let srv_addr = srv.local_udp_addr().expect("srv addr");
    let srv_commit = srv.local_spki_commit().expect("srv commit");

    // Boot 1 of client B.
    let (mut cli1, mut tap_cli1) =
        spawn_self_issued_backend(settings.clone(), &cli_secret, Some(id_cli.clone_secret())).await;
    let cli_commit = cli1.local_spki_commit().expect("cli commit");
    srv.pin_peer_spki(cli_pub, cli_commit);
    cli1.pin_peer_spki(srv_pub, srv_commit);
    srv.apply(&[PeerOp::Upsert {
        key: cli_pub,
        psk: None,
        allowed_ips: vec![host_v6(IPV6_B)],
        keepalive_s: 0,
        initial_endpoint: None,
    }])
    .await
    .expect("srv upsert");
    cli1.apply(&[PeerOp::Upsert {
        key: srv_pub,
        psk: None,
        allowed_ips: vec![host_v6(IPV6_A)],
        keepalive_s: 0,
        initial_endpoint: Some(srv_addr),
    }])
    .await
    .expect("cli1 upsert");

    let pkt1 = make_ipv6_packet(IPV6_B, IPV6_A, b"boot-1-traffic");
    tap_cli1.send_ip(pkt1.clone()).await.expect("send boot 1");
    assert_eq!(
        timeout(Duration::from_secs(3), tap_srv.recv_ip())
            .await
            .expect("boot 1 arrives")
            .expect("tap"),
        pkt1
    );
    let reply1 = make_ipv6_packet(IPV6_A, IPV6_B, b"boot-1-reply");
    tap_srv.send_ip(reply1.clone()).await.expect("reply boot 1");
    assert_eq!(
        timeout(Duration::from_secs(3), tap_cli1.recv_ip())
            .await
            .expect("reply 1 arrives")
            .expect("tap"),
        reply1
    );

    // Simulate hard reboot of client B (fresh process, fresh random boot_epoch, zero prior state).
    cli1.close().await;
    drop(cli1);

    let (mut cli2, mut tap_cli2) = spawn_self_issued_backend(settings, &cli_secret, Some(id_cli)).await;
    cli2.pin_peer_spki(srv_pub, srv_commit);
    cli2.apply(&[PeerOp::Upsert {
        key: srv_pub,
        psk: None,
        allowed_ips: vec![host_v6(IPV6_A)],
        keepalive_s: 0,
        initial_endpoint: Some(srv_addr),
    }])
    .await
    .expect("cli2 upsert");

    let pkt2 = make_ipv6_packet(IPV6_B, IPV6_A, b"boot-2-after-reboot");
    tap_cli2.send_ip(pkt2.clone()).await.expect("send boot 2");
    assert_eq!(
        timeout(Duration::from_secs(3), tap_srv.recv_ip())
            .await
            .expect("boot 2 must reconnect cleanly without replay lockout")
            .expect("tap"),
        pkt2
    );
    let reply2 = make_ipv6_packet(IPV6_A, IPV6_B, b"boot-2-reply");
    tap_srv.send_ip(reply2.clone()).await.expect("reply boot 2");
    assert_eq!(
        timeout(Duration::from_secs(3), tap_cli2.recv_ip())
            .await
            .expect("reply 2 arrives")
            .expect("tap"),
        reply2
    );

    cli2.close().await;
    srv.close().await;
}

async fn spawn_owner_ca_backend(
    root: &[u8],
    leaf: Vec<u8>,
    crls: Vec<Vec<u8>>,
    secret: &WgSecretKey,
    seed: QuicIdentitySeed,
) -> (QuinnBackend, hopak_quinn::PacketTap) {
    let settings = QuinnSettings {
        cert_mode: CertMode::OwnerCa,
        pq_kem: PqKem::X25519MlKem768,
        pq_sig: PqSig::MlDsa65,
        congestion: CongestionKind::Unconstrained,
        owner_ca: Some(OwnerCaMaterial {
            root_ca_cert_der: root.to_vec(),
            participant_cert_der: leaf,
        }),
        require_three_tier: false,
        owner_ca_crls: crls,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..QuinnSettings::default()
    };
    spawn_self_issued_backend(settings, secret, Some(seed)).await
}

#[tokio::test]
async fn crypto_04_live_crl_immediately_evicts_active_session_and_blocks_resumption() {
    let ca = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x65; 32]), PqSig::MlDsa65);
    let root = ca.root_ca_cert_der().expect("root").to_vec();
    let now = unix_now().saturating_sub(60);
    let empty_crl = ca.issue_crl(1, now, now + 86_400, &[]).expect("empty crl");

    let sk_srv = WgSecretKey::from_bytes(&[0x41; 32]);
    let sk_cli = WgSecretKey::from_bytes(&[0x42; 32]);
    let id_srv = QuicIdentitySeed::from_bytes(&[0xC1; 32]);
    let id_cli = QuicIdentitySeed::from_bytes(&[0xC2; 32]);
    let spki_srv =
        derive_participant_spki_from_seed(&id_srv, sk_srv.public_key(), PqSig::MlDsa65).expect("spki");
    let spki_cli =
        derive_participant_spki_from_seed(&id_cli, sk_cli.public_key(), PqSig::MlDsa65).expect("spki");
    let cert_srv = ca
        .issue_participant_cert_at(sk_srv.public_key(), &spki_srv, now, CERT_ROTATION_SECS)
        .expect("cert srv");
    let cert_cli = ca
        .issue_participant_cert_at(sk_cli.public_key(), &spki_cli, now, CERT_ROTATION_SECS)
        .expect("cert cli");
    let serial_cli = extract_cert_serial(&cert_cli).expect("serial cli");

    let (mut srv, mut tap_srv) =
        spawn_owner_ca_backend(&root, cert_srv.to_vec(), vec![empty_crl.crl_der], &sk_srv, id_srv).await;
    let (mut cli, tap_cli) =
        spawn_owner_ca_backend(&root, cert_cli.to_vec(), Vec::new(), &sk_cli, id_cli).await;

    let srv_addr = srv.local_udp_addr().expect("srv addr");
    srv.apply(&[PeerOp::Upsert {
        key: sk_cli.public_key(),
        psk: None,
        allowed_ips: vec![host_v6(IPV6_B)],
        keepalive_s: 25,
        initial_endpoint: None,
    }])
    .await
    .expect("srv upsert");
    cli.apply(&[PeerOp::Upsert {
        key: sk_srv.public_key(),
        psk: None,
        allowed_ips: vec![host_v6(IPV6_A)],
        keepalive_s: 25,
        initial_endpoint: Some(srv_addr),
    }])
    .await
    .expect("cli upsert");

    let before_rev = make_ipv6_packet(IPV6_B, IPV6_A, b"before-live-crl-revocation");
    tap_cli.send_ip(before_rev.clone()).await.expect("send");
    assert_eq!(
        timeout(Duration::from_secs(3), tap_srv.recv_ip())
            .await
            .expect("before revocation arrives")
            .expect("tap"),
        before_rev
    );

    let rev_crl = ca
        .issue_crl(
            2,
            now,
            now + 86_400,
            &[RevokedCertEntry {
                serial: serial_cli,
                revoked_at: now,
                reason: Some(1),
            }],
        )
        .expect("rev crl");
    srv.update_crls(vec![rev_crl.crl_der]);

    let stats_after = srv.snapshot().await.expect("snap");
    let cli_stat = stats_after
        .iter()
        .find(|s| s.key == sk_cli.public_key())
        .expect("cli in snap");
    assert_eq!(
        cli_stat.handshake_age, None,
        "revoked peer active session must be closed immediately by update_crls (CRYPTO-04)"
    );

    for _ in 0..3 {
        tap_cli
            .send_ip(make_ipv6_packet(IPV6_B, IPV6_A, b"after-revocation"))
            .await
            .expect("send after rev");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        timeout(Duration::from_millis(250), tap_srv.recv_ip())
            .await
            .is_err(),
        "revoked peer must not deliver traffic or resume TLS 1.3 session"
    );

    cli.close().await;
    srv.close().await;
}

#[tokio::test]
async fn crypto_04_live_spki_repin_immediately_evicts_active_session() {
    let sk_1 = WgSecretKey::from_bytes(&[0x45; 32]);
    let sk_2 = WgSecretKey::from_bytes(&[0x46; 32]);
    let s = QuinnSettings {
        cert_mode: CertMode::SelfIssued,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..QuinnSettings::default()
    };
    let (mut n1, mut tap1) = spawn_self_issued_backend(s.clone(), &sk_1, None).await;
    let (mut n2, tap2) = spawn_self_issued_backend(s, &sk_2, None).await;
    n1.pin_peer_spki(sk_2.public_key(), n2.local_spki_commit().expect("c2"));
    n2.pin_peer_spki(sk_1.public_key(), n1.local_spki_commit().expect("c1"));
    let addr1 = n1.local_udp_addr().expect("addr1");
    n1.apply(&[PeerOp::Upsert {
        key: sk_2.public_key(),
        psk: None,
        allowed_ips: vec![host_v6(IPV6_B)],
        keepalive_s: 0,
        initial_endpoint: None,
    }])
    .await
    .expect("n1 upsert");
    n2.apply(&[PeerOp::Upsert {
        key: sk_1.public_key(),
        psk: None,
        allowed_ips: vec![host_v6(IPV6_A)],
        keepalive_s: 0,
        initial_endpoint: Some(addr1),
    }])
    .await
    .expect("n2 upsert");
    let warm = make_ipv6_packet(IPV6_B, IPV6_A, b"warm-before-repin");
    tap2.send_ip(warm.clone()).await.expect("send");
    assert_eq!(
        timeout(Duration::from_secs(3), tap1.recv_ip())
            .await
            .expect("warm")
            .expect("tap"),
        warm
    );

    n1.pin_peer_spki(sk_2.public_key(), QuicSpkiCommit::from_bytes([0xFE; 32]));
    let snap = n1.snapshot().await.expect("snap");
    let s2 = snap
        .iter()
        .find(|st| st.key == sk_2.public_key())
        .expect("n2 stat");
    assert_eq!(
        s2.handshake_age, None,
        "re-pinning SPKI to a new commitment must immediately evict mismatched active session"
    );
    n2.close().await;
    n1.close().await;
}

#[test]
fn crypto_07_self_issued_cert_validity_is_bounded_by_rotation_interval() {
    let sk = WgSecretKey::from_bytes(&[0x55; 32]);
    let id_seed = QuicIdentitySeed::from_bytes(&[0xD5; 32]);
    let bundle = build_node_cert_with_seed(sk.public_key(), &id_seed, &QuinnSettings::default())
        .expect("build self-issued cert");
    let (not_before, not_after) = extract_cert_validity(&bundle.cert_der).expect("extract validity");
    assert_eq!(
        not_after.saturating_sub(not_before),
        CERT_ROTATION_SECS,
        "SelfIssued leaf cert validity must equal CERT_ROTATION_SECS (90d), not 25 years"
    );
}

#[test]
fn crypto_08_gro_rejects_bad_ipv4_and_tcp_checksums_and_excludes_ipv6_routing_header() {
    let src = Ipv4Addr::new(192, 0, 2, 10);
    let dst = Ipv4Addr::new(198, 51, 100, 20);
    let seg1 = build_valid_tcp_v4(src, dst, 100, 1000, &[0xAA; 1000]);
    let seg2 = build_valid_tcp_v4(src, dst, 101, 2000, &[0xBB; 1000]);

    // 1. Corrupt IPv4 header checksum on seg2 -> MUST NOT coalesce with seg1 or set NEEDS_CSUM!
    let mut bad_ip_csum = seg2.clone();
    bad_ip_csum[10] ^= 0xFF;
    let mut gro = GroCoalescer::new();
    let mut frames = Vec::new();
    gro.push(&seg1, &mut |f| frames.push(f.to_vec()));
    gro.push(&bad_ip_csum, &mut |f| frames.push(f.to_vec()));
    gro.flush_all(&mut |f| frames.push(f.to_vec()));
    assert_eq!(frames.len(), 2, "corrupted IPv4 checksum must not coalesce");
    for frame in &frames {
        let hdr = VirtioNetHdr::parse(frame).expect("vhdr");
        assert_eq!(hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM, 0);
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
    }
    assert_eq!(&frames[1][VIRTIO_NET_HDR_LEN..], bad_ip_csum.as_slice());

    // 2. Corrupt TCP payload byte (invalidating TCP checksum while IPv4 header checksum stays valid).
    let mut bad_tcp_csum = seg2;
    bad_tcp_csum[50] ^= 0x01;
    let mut gro2 = GroCoalescer::new();
    let mut frames2 = Vec::new();
    gro2.push(&seg1, &mut |f| frames2.push(f.to_vec()));
    gro2.push(&bad_tcp_csum, &mut |f| frames2.push(f.to_vec()));
    gro2.flush_all(&mut |f| frames2.push(f.to_vec()));
    assert_eq!(frames2.len(), 2, "corrupted TCP checksum must not coalesce");
    for frame in &frames2 {
        let hdr = VirtioNetHdr::parse(frame).expect("vhdr");
        assert_eq!(hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM, 0);
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
    }
    assert_eq!(&frames2[1][VIRTIO_NET_HDR_LEN..], bad_tcp_csum.as_slice());

    // 3. IPv6 packet with Routing Header (next_header = 43) must bypass BOTH GRO and GSO!
    let make_v6_rh_tcp = |seq: u32, payload: &[u8]| -> Vec<u8> {
        let rh_len = 8_usize; // minimal 8-byte Routing Header (hdr_ext_len = 0)
        let tcp_len = 20 + payload.len();
        let v6_pay = u16::try_from(rh_len + tcp_len).expect("u16");
        let mut pkt = vec![0_u8; 40 + rh_len + tcp_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&v6_pay.to_be_bytes());
        pkt[6] = 43; // Routing Header
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&IPV6_A.octets());
        pkt[24..40].copy_from_slice(&IPV6_B.octets());
        // Routing Header: next_hdr = 6 (TCP), hdr_ext_len = 0 (8 bytes), routing_type = 0, segs_left = 0
        pkt[40] = 6;
        let t = 48;
        pkt[t..t + 2].copy_from_slice(&44_321_u16.to_be_bytes());
        pkt[t + 2..t + 4].copy_from_slice(&5201_u16.to_be_bytes());
        pkt[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
        pkt[t + 12] = 0x50;
        pkt[t + 13] = 0x10;
        pkt[t + 20..].copy_from_slice(payload);
        let tcp_u32 = u32::try_from(tcp_len).expect("u32");
        let mut pseudo = [0_u8; 40];
        pseudo[0..16].copy_from_slice(&IPV6_A.octets());
        pseudo[16..32].copy_from_slice(&IPV6_B.octets());
        pseudo[32..36].copy_from_slice(&tcp_u32.to_be_bytes());
        pseudo[39] = 6;
        let csum = ref_checksum(&[&pseudo, &pkt[t..]]);
        pkt[t + 16..t + 18].copy_from_slice(&csum.to_be_bytes());
        pkt
    };
    let rh1 = make_v6_rh_tcp(1000, &[0x11; 500]);
    let rh2 = make_v6_rh_tcp(1500, &[0x22; 500]);
    let mut gro_rh = GroCoalescer::new();
    let mut rh_frames = Vec::new();
    gro_rh.push(&rh1, &mut |f| rh_frames.push(f.to_vec()));
    gro_rh.push(&rh2, &mut |f| rh_frames.push(f.to_vec()));
    gro_rh.flush_all(&mut |f| rh_frames.push(f.to_vec()));
    assert_eq!(rh_frames.len(), 2, "IPv6 Routing Header (43) must bypass GRO");
    for frame in &rh_frames {
        let hdr = VirtioNetHdr::parse(frame).expect("vhdr");
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
        assert_eq!(hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM, 0);
    }

    // GSO segmentation on IPv6 with Routing Header (43) must also refuse offload cleanly.
    let mut gso_frame = Vec::with_capacity(VIRTIO_NET_HDR_LEN + rh1.len());
    gso_frame.extend_from_slice(
        &VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 68,
            gso_size: 250,
            csum_start: 48,
            csum_offset: 16,
        }
        .to_bytes(),
    );
    gso_frame.extend_from_slice(&rh1);
    let mut emitted = Vec::new();
    decode_virtio_frame(&gso_frame, &mut |seg| emitted.push(seg));
    assert!(
        emitted.is_empty(),
        "GSO TCPv6 with Routing Header (43) must be excluded from GSO fast path"
    );
}

#[tokio::test]
async fn crypto_10_tcp_listener_caps_per_source_handshakes_and_emits_timeout_telemetry() {
    let (telemetry, mut rx) = DefenseTelemetry::channel(DEFAULT_DEFENSE_CHANNEL_CAPACITY);
    let settings = QuinnSettings {
        cert_mode: CertMode::SelfIssued,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        tcp_fallback: TcpFallbackSettings {
            mode: TcpFallbackMode::Auto,
            listen_port: Some(0),
            ..TcpFallbackSettings::default()
        },
        ..QuinnSettings::default()
    };
    let (mut backend, _tap) = QuinnBackend::open_in_memory(DeviceId::Mesh, settings).expect("open");
    backend = backend.with_defense_channel(telemetry);
    backend
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: WgSecretKey::from_bytes(&[0x88; 32]),
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("configure");
    let tcp_addr: SocketAddr = backend.local_tcp_addr().expect("tcp listener bound");

    // Open 2 idle connections from 127.0.0.1 (consuming the per-source cap of 2), then open a 3rd
    // which must be immediately rejected and emit MalformedInitial DefenseTelemetry!
    let _c1 = TcpStream::connect(tcp_addr).await.expect("connect c1");
    let _c2 = TcpStream::connect(tcp_addr).await.expect("connect c2");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _c3 = TcpStream::connect(tcp_addr).await.expect("connect c3");

    let ev = timeout(Duration::from_secs(2), async {
        loop {
            let item = rx.recv().await.expect("telemetry open");
            if matches!(
                item,
                DefenseEvent::Reject {
                    src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    reason: RejectReason::MalformedInitial,
                    ..
                }
            ) {
                return item;
            }
        }
    })
    .await
    .expect("per-source TCP handshake cap overflow must emit MalformedInitial telemetry");
    assert!(matches!(
        ev,
        DefenseEvent::Reject {
            reason: RejectReason::MalformedInitial,
            ..
        }
    ));
    assert!(backend.tcp_fallback_stats().rejected_upgrades >= 1);

    backend.close().await;
}

struct HubFixture {
    settings: QuinnSettings,
    backend: QuinnBackend,
    tap: hopak_quinn::PacketTap,
    wg_pub: hopak_proto::WgPublicKey,
    spki_commit: hopak_quinn::QuicSpkiCommit,
    addr: SocketAddr,
}

async fn assert_wrong_bootstrap_seed_rejected(hub: &mut HubFixture, invite_wg: &WgSecretKey) {
    let (mut rogue, tap_rogue) = spawn_self_issued_backend(
        hub.settings.clone(),
        invite_wg,
        Some(QuicIdentitySeed::from_bytes(&[0xEE; 32])),
    )
    .await;
    rogue.pin_peer_spki(hub.wg_pub, hub.spki_commit);
    rogue
        .apply(&[PeerOp::Upsert {
            key: hub.wg_pub,
            psk: None,
            allowed_ips: vec![host_v6(IPV6_A)],
            keepalive_s: 0,
            initial_endpoint: Some(hub.addr),
        }])
        .await
        .expect("rogue upsert hub");
    tap_rogue
        .send_ip(make_ipv6_packet(IPV6_B, IPV6_A, b"wrong invite quic seed"))
        .await
        .expect("rogue send");
    assert!(
        timeout(Duration::from_millis(300), hub.tap.recv_ip())
            .await
            .is_err(),
        "wrong bootstrap QUIC seed must fail closed"
    );
    rogue.close().await;
}

async fn assert_member_transition_succeeds(
    hub: &mut HubFixture,
    invite_wg_pub: hopak_proto::WgPublicKey,
    member_wg: &WgSecretKey,
    member_quic_seed: QuicIdentitySeed,
    member_spki_commit: hopak_quinn::QuicSpkiCommit,
) {
    let (mut member, tap_member) =
        spawn_self_issued_backend(hub.settings.clone(), member_wg, Some(member_quic_seed)).await;
    assert_eq!(member.local_spki_commit(), Some(member_spki_commit));
    member.pin_peer_spki(hub.wg_pub, hub.spki_commit);
    member
        .apply(&[PeerOp::Upsert {
            key: hub.wg_pub,
            psk: None,
            allowed_ips: vec![host_v6(IPV6_A)],
            keepalive_s: 0,
            initial_endpoint: Some(hub.addr),
        }])
        .await
        .expect("member upsert hub");

    hub.backend
        .pin_peer_spki(member_wg.public_key(), member_spki_commit);
    hub.backend
        .apply(&[
            PeerOp::Remove { key: invite_wg_pub },
            PeerOp::Upsert {
                key: member_wg.public_key(),
                psk: None,
                allowed_ips: vec![host_v6(IPV6_B)],
                keepalive_s: 0,
                initial_endpoint: None,
            },
        ])
        .await
        .expect("hub switch to member");

    let member_pkt = make_ipv6_packet(IPV6_B, IPV6_A, b"pqc quic confirmed member");
    tap_member.send_ip(member_pkt.clone()).await.expect("member send");
    let got_member = timeout(Duration::from_secs(3), hub.tap.recv_ip())
        .await
        .expect("member packet must arrive after switching to permanent seed")
        .expect("tap open");
    assert_eq!(got_member, member_pkt);
    member.close().await;
}

async fn spawn_bootstrap_hub(
    invite_wg_pub: hopak_proto::WgPublicKey,
    invite_spki_commit: hopak_quinn::QuicSpkiCommit,
) -> HubFixture {
    let hub_wg = WgSecretKey::from_bytes(&[0x11; 32]);
    let settings = QuinnSettings {
        cert_mode: CertMode::SelfIssued,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..QuinnSettings::default()
    };
    assert!(!settings.allow_unpinned_self_issued_tofu);
    let (mut backend, tap) = spawn_self_issued_backend(
        settings.clone(),
        &hub_wg,
        Some(QuicIdentitySeed::from_bytes(&[0xA1; 32])),
    )
    .await;
    let addr = backend.local_udp_addr().expect("hub addr");
    let spki_commit = backend.local_spki_commit().expect("hub SPKI commit");
    backend.pin_peer_spki(invite_wg_pub, invite_spki_commit);
    backend
        .apply(&[PeerOp::Upsert {
            key: invite_wg_pub,
            psk: None,
            allowed_ips: vec![host_v6(IPV6_B)],
            keepalive_s: 0,
            initial_endpoint: None,
        }])
        .await
        .expect("hub upsert invite");
    HubFixture {
        settings,
        backend,
        tap,
        wg_pub: hub_wg.public_key(),
        spki_commit,
        addr,
    }
}

#[tokio::test]
async fn pqc_quic_bootstrap_invite_spki_pinning_works_fail_closed_and_transitions_to_member() {
    let mesh = hopak_proto::MeshId::from_bytes([0x42; 32]);
    let newcomer_id = hopak_proto::NodeId::new(3).expect("node 3");
    let invite_seed = hopak_trust::InviteSeed::from_bytes(&[0x5E; 32]);
    let invite_wg = invite_seed.wg_key(mesh, newcomer_id).expect("invite wg");
    let invite_wg_pub = invite_wg.public_key();
    let invite_quic_raw = invite_seed
        .quic_identity_seed(mesh, newcomer_id)
        .expect("invite quic seed");
    let invite_quic_seed = QuicIdentitySeed::from_bytes(invite_quic_raw.expose_bytes());
    let invite_spki_der = hopak_quinn::derive_participant_spki_from_seed(
        &invite_quic_seed,
        invite_wg_pub,
        hopak_core::PqSig::MlDsa87,
    )
    .expect("derive invite SPKI");
    let invite_spki_commit = hopak_quinn::QuicSpkiCommit::compute(&invite_spki_der);

    let mut hub = spawn_bootstrap_hub(invite_wg_pub, invite_spki_commit).await;
    assert_wrong_bootstrap_seed_rejected(&mut hub, &invite_wg).await;

    let member_wg = WgSecretKey::from_bytes(&[0x22; 32]);
    let member_quic_seed = QuicIdentitySeed::from_bytes(&[0xB2; 32]);
    let (mut newcomer, tap_newcomer) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, hub.settings.clone()).expect("open newcomer");
    newcomer = newcomer.with_identity_seed(member_quic_seed.clone_secret());
    assert!(newcomer.replace_identity_seed(invite_quic_seed));
    newcomer.pin_peer_spki(hub.wg_pub, hub.spki_commit);
    newcomer
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: WgSecretKey::from_bytes(invite_wg.expose_bytes()),
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("configure newcomer bootstrap");
    assert_eq!(newcomer.local_spki_commit(), Some(invite_spki_commit));
    newcomer
        .apply(&[PeerOp::Upsert {
            key: hub.wg_pub,
            psk: None,
            allowed_ips: vec![host_v6(IPV6_A)],
            keepalive_s: 0,
            initial_endpoint: Some(hub.addr),
        }])
        .await
        .expect("newcomer upsert hub");

    let boot_pkt = make_ipv6_packet(IPV6_B, IPV6_A, b"pqc quic bootstrap hello");
    tap_newcomer
        .send_ip(boot_pkt.clone())
        .await
        .expect("bootstrap send");
    let got_boot = timeout(Duration::from_secs(3), hub.tap.recv_ip())
        .await
        .expect("bootstrap packet must arrive over fail-closed PQC QUIC")
        .expect("tap open");
    assert_eq!(got_boot, boot_pkt);

    let member_wg_for_live = WgSecretKey::from_bytes(member_wg.expose_bytes());
    let member_seed_for_live = member_quic_seed.clone_secret();
    assert!(newcomer.replace_identity_seed(member_quic_seed));
    assert!(!newcomer.replace_identity_seed(QuicIdentitySeed::from_bytes(&[0xB2; 32])));
    newcomer
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: member_wg,
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("configure newcomer member");
    let member_spki_commit = newcomer.local_spki_commit().expect("member SPKI commit");
    assert_ne!(member_spki_commit, invite_spki_commit);
    newcomer.close().await;

    assert_member_transition_succeeds(
        &mut hub,
        invite_wg_pub,
        &member_wg_for_live,
        member_seed_for_live,
        member_spki_commit,
    )
    .await;
    hub.backend.close().await;
}
