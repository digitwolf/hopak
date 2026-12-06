//! Integration tests for `hopak-quinn` UDP port defense: pre-GMAC `FastDropCache` (IPv4 `/32`
//! and IPv6 `/64`), coalesced `DefenseEvent::Reject` telemetry on scanner probes, post-stealth
//! mTLS `UnknownPeer` telemetry, and immediate `PeerAuthenticated` emission on handshake and roam.
#![expect(
    clippy::expect_used,
    reason = "integration tests assert directly on structured fixture state"
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use hopak_core::defense::{BanKey, DefenseEvent, RejectReason};
use hopak_core::{DeviceId, DeviceSpec, IpNet, PeerOp, WgBackend};
use hopak_quinn::{
    CertMode, CongestionKind, DEFAULT_DEFENSE_CHANNEL_CAPACITY, DefenseTelemetry, DefenseTelemetryReceiver,
    FastDropCache, PqKem, PqSig, QuicSpkiCommit, QuinnBackend, QuinnSettings,
};
use hopak_trust::WgSecretKey;
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

const IPV6_A: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 1);
const IPV6_B: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 2);

fn secret_key(seed_byte: u8) -> WgSecretKey {
    WgSecretKey::from_bytes(&[seed_byte; 32])
}

fn host_net(addr: Ipv6Addr) -> IpNet {
    IpNet::new(IpAddr::V6(addr), 128).expect("128-bit prefix is valid for IPv6")
}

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

fn settings_on(bind_ip: IpAddr) -> QuinnSettings {
    QuinnSettings {
        cert_mode: CertMode::SelfIssued,
        pq_kem: PqKem::X25519MlKem768,
        pq_sig: PqSig::MlDsa65,
        congestion: CongestionKind::Unconstrained,
        owner_ca: None,
        bind_ip,
        ..QuinnSettings::default()
    }
}

async fn recv_matching(
    rx: &mut DefenseTelemetryReceiver,
    limit: Duration,
    mut pred: impl FnMut(&DefenseEvent) -> bool,
) -> DefenseEvent {
    timeout(limit, async {
        loop {
            let ev = rx.recv().await.expect("defense telemetry channel closed early");
            if pred(&ev) {
                return ev;
            }
        }
    })
    .await
    .expect("timed out waiting for expected DefenseEvent")
}

#[tokio::test]
async fn fast_drop_cache_drops_banned_v4_and_v6_slash64_before_gmac() {
    // Part 1: IPv4 /32 ban drops packets pre-GMAC with zero reject telemetry.
    let (telemetry, mut rx) = DefenseTelemetry::channel(DEFAULT_DEFENSE_CHANNEL_CAPACITY);
    let fast_drop = FastDropCache::with_capacity(64);
    let (mut backend, _tap) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, settings_on(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .expect("open v4 backend");
    backend = backend
        .with_fast_drop_cache(fast_drop.clone())
        .with_defense_channel(telemetry);

    let sk_srv = secret_key(0x31);
    backend
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk_srv,
            listen_port: 0,
            mtu: 1280,
        })
        .await
        .expect("configure v4 backend");
    let srv_addr = backend.local_udp_addr().expect("local addr");

    // Ban 127.0.0.1 in FastDropCache before sending scanner probes.
    fast_drop.insert(BanKey::V4(Ipv4Addr::LOCALHOST));
    let scanner = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind scanner");
    for _ in 0..16 {
        let _ = scanner.send_to(&[0xAB; 64], srv_addr).await.expect("send probe");
    }

    timeout(Duration::from_secs(2), async {
        while fast_drop.dropped_total() < 16 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("FastDropCache must drop all 16 IPv4 probes");
    sleep(Duration::from_millis(40)).await;
    assert_eq!(
        rx.try_recv(),
        None,
        "banned IPv4 probes must drop before GMAC and emit zero reject telemetry"
    );

    // Unban 127.0.0.1 -> next probe reaches GMAC and emits BadStealthTag.
    fast_drop.remove(BanKey::V4(Ipv4Addr::LOCALHOST));
    let _ = scanner.send_to(&[0xCD; 64], srv_addr).await.expect("send probe");
    let ev = recv_matching(&mut rx, Duration::from_secs(2), |e| {
        matches!(
            e,
            DefenseEvent::Reject {
                reason: RejectReason::BadStealthTag,
                ..
            }
        )
    })
    .await;
    assert!(
        matches!(
            ev,
            DefenseEvent::Reject {
                src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                reason: RejectReason::BadStealthTag,
                ..
            }
        ),
        "unexpected event after unban: {ev:?}"
    );
    backend.close().await;

    // Part 2: IPv6 /64 prefix ban drops IPv6 loopback packets before GMAC.
    if let Ok(probe_v6) = UdpSocket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).await {
        let (telemetry_v6, mut rx_v6) = DefenseTelemetry::channel(DEFAULT_DEFENSE_CHANNEL_CAPACITY);
        let fast_drop_v6 = FastDropCache::with_capacity(64);
        let (mut backend_v6, _tap_v6) =
            QuinnBackend::open_in_memory(DeviceId::Mesh, settings_on(IpAddr::V6(Ipv6Addr::LOCALHOST)))
                .expect("open v6 backend");
        backend_v6 = backend_v6
            .with_fast_drop_cache(fast_drop_v6.clone())
            .with_defense_channel(telemetry_v6);
        backend_v6
            .configure(&DeviceSpec {
                device: DeviceId::Mesh,
                private_key: secret_key(0x32),
                listen_port: 0,
                mtu: 1280,
            })
            .await
            .expect("configure v6 backend");
        let srv_v6 = backend_v6.local_udp_addr().expect("v6 local addr");

        fast_drop_v6.insert(BanKey::v6_net(Ipv6Addr::LOCALHOST));
        for _ in 0..8 {
            let _ = probe_v6
                .send_to(&[0xEE; 64], srv_v6)
                .await
                .expect("send v6 probe");
        }
        timeout(Duration::from_secs(2), async {
            while fast_drop_v6.dropped_total() < 8 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("FastDropCache must drop all 8 IPv6 /64 probes");
        sleep(Duration::from_millis(40)).await;
        assert_eq!(rx_v6.try_recv(), None);
        backend_v6.close().await;
    }
}

#[tokio::test]
async fn scanner_probes_emit_coalesced_size_violation_and_bad_stealth_tag_silently() {
    let (telemetry, mut rx) = DefenseTelemetry::channel(DEFAULT_DEFENSE_CHANNEL_CAPACITY);
    let (mut backend, _tap) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, settings_on(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .expect("open backend");
    backend = backend.with_defense_channel(telemetry);
    backend
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: secret_key(0x41),
            listen_port: 0,
            mtu: 1280,
        })
        .await
        .expect("configure");
    let srv_addr = backend.local_udp_addr().expect("local addr");

    let runt_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind runt sock");
    let runt_port = runt_sock.local_addr().expect("runt addr").port();
    for _ in 0..10 {
        let _ = runt_sock.send_to(&[0x01; 12], srv_addr).await.expect("send runt");
    }

    let garbage_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind garbage sock");
    let garbage_port = garbage_sock.local_addr().expect("garbage addr").port();
    for _ in 0..10 {
        let _ = garbage_sock
            .send_to(&[0x5A; 80], srv_addr)
            .await
            .expect("send garbage");
    }

    let mut size_total = 0_u32;
    let mut bad_tag_total = 0_u32;
    timeout(Duration::from_secs(3), async {
        while size_total < 10 || bad_tag_total < 10 {
            match rx.recv().await.expect("telemetry open") {
                DefenseEvent::Reject {
                    src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    src_port,
                    local_port,
                    reason: RejectReason::SizeViolation,
                    count,
                } if src_port == runt_port && local_port == srv_addr.port() => {
                    size_total = size_total.saturating_add(count);
                }
                DefenseEvent::Reject {
                    src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    src_port,
                    local_port,
                    reason: RejectReason::BadStealthTag,
                    count,
                } if src_port == garbage_port && local_port == srv_addr.port() => {
                    bad_tag_total = bad_tag_total.saturating_add(count);
                }
                other => panic!("unexpected telemetry event: {other:?}"),
            }
        }
    })
    .await
    .expect("must receive all 10 SizeViolation and 10 BadStealthTag counts");

    // Verify cryptographic silence: neither scanner receives any reply datagram.
    let mut reply_buf = [0_u8; 64];
    assert!(
        timeout(Duration::from_millis(80), runt_sock.recv_from(&mut reply_buf))
            .await
            .is_err(),
        "scanner must receive zero replies"
    );
    assert!(
        timeout(Duration::from_millis(80), garbage_sock.recv_from(&mut reply_buf))
            .await
            .is_err(),
        "scanner must receive zero replies"
    );

    backend.close().await;
}

async fn configure_loopback(backend: &mut QuinnBackend, sk: WgSecretKey) -> SocketAddr {
    backend
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk,
            listen_port: 0,
            mtu: 1280,
        })
        .await
        .expect("configure backend");
    backend.local_udp_addr().expect("bound udp addr")
}

#[tokio::test]
async fn immediate_peer_authenticated_on_handshake_and_roam_without_snapshot() {
    let sk_a = secret_key(0x51);
    let sk_b = secret_key(0x52);
    let pk_a = sk_a.public_key();
    let pk_b = sk_b.public_key();

    let (telemetry_b, mut rx_b) = DefenseTelemetry::channel(DEFAULT_DEFENSE_CHANNEL_CAPACITY);
    let (mut a, tap_a) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, settings_on(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .expect("open A");
    let (mut b, mut tap_b) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, settings_on(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .expect("open B");
    b = b.with_defense_channel(telemetry_b);

    let addr_a_1 = configure_loopback(&mut a, sk_a).await;
    let addr_b = configure_loopback(&mut b, sk_b).await;
    a.pin_peer_spki(pk_b, b.local_spki_commit().expect("B spki"));
    b.pin_peer_spki(pk_a, a.local_spki_commit().expect("A spki"));

    b.apply(&[PeerOp::Upsert {
        key: pk_a,
        psk: None,
        allowed_ips: vec![host_net(IPV6_A)],
        keepalive_s: 0,
        initial_endpoint: None,
    }])
    .await
    .expect("upsert A on B");
    a.apply(&[PeerOp::Upsert {
        key: pk_b,
        psk: None,
        allowed_ips: vec![host_net(IPV6_B)],
        keepalive_s: 0,
        initial_endpoint: Some(addr_b),
    }])
    .await
    .expect("upsert B on A");

    // Trigger handshake from A -> B and verify immediate PeerAuthenticated WITHOUT calling B.snapshot().
    tap_a
        .send_ip(make_ipv6_packet(IPV6_A, IPV6_B, b"hello-initial"))
        .await
        .expect("inject initial");
    let _pkt = timeout(Duration::from_secs(5), tap_b.recv_ip())
        .await
        .expect("B receives initial packet")
        .expect("packet present");

    let auth_1 = recv_matching(&mut rx_b, Duration::from_secs(2), |ev| {
        matches!(
            ev,
            DefenseEvent::PeerAuthenticated {
                endpoint,
                local_port,
            } if *endpoint == addr_a_1 && *local_port == addr_b.port()
        )
    })
    .await;
    assert_eq!(
        auth_1,
        DefenseEvent::PeerAuthenticated {
            endpoint: addr_a_1,
            local_port: addr_b.port(),
        }
    );

    // Roam A onto a fresh UDP port and send another packet. B must immediately emit
    // PeerAuthenticated for the new endpoint WITHOUT waiting for snapshot().
    let addr_a_2 = a.rebind_udp().expect("rebind A");
    assert_ne!(addr_a_1, addr_a_2);
    tap_a
        .send_ip(make_ipv6_packet(IPV6_A, IPV6_B, b"hello-roamed"))
        .await
        .expect("inject roamed");
    let _pkt2 = timeout(Duration::from_secs(5), tap_b.recv_ip())
        .await
        .expect("B receives roamed packet")
        .expect("packet present");

    let auth_2 = recv_matching(&mut rx_b, Duration::from_secs(2), |ev| {
        matches!(
            ev,
            DefenseEvent::PeerAuthenticated {
                endpoint,
                local_port,
            } if *endpoint == addr_a_2 && *local_port == addr_b.port()
        )
    })
    .await;
    assert_eq!(
        auth_2,
        DefenseEvent::PeerAuthenticated {
            endpoint: addr_a_2,
            local_port: addr_b.port(),
        }
    );

    a.close().await;
    b.close().await;
}

#[tokio::test]
async fn post_stealth_mtls_pin_rejection_emits_unknown_peer() {
    let sk_a = secret_key(0x61);
    let sk_b = secret_key(0x62);
    let pk_a = sk_a.public_key();
    let pk_b = sk_b.public_key();

    let (telemetry_b, mut rx_b) = DefenseTelemetry::channel(DEFAULT_DEFENSE_CHANNEL_CAPACITY);
    let (mut a, tap_a) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, settings_on(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .expect("open A");
    let (mut b, _tap_b) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, settings_on(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .expect("open B");
    b = b.with_defense_channel(telemetry_b);
    // Pin a mismatched SPKI commit for A on B so A passes the outer static-DH stealth tag check
    // but fails mTLS verification inside `HopakVerifier`.
    b.pin_peer_spki(pk_a, QuicSpkiCommit::from_bytes([0x99; 32]));

    a.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: sk_a,
        listen_port: 0,
        mtu: 1280,
    })
    .await
    .expect("configure A");
    b.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: sk_b,
        listen_port: 0,
        mtu: 1280,
    })
    .await
    .expect("configure B");

    let addr_a = a.local_udp_addr().expect("A addr");
    let addr_b = b.local_udp_addr().expect("B addr");

    b.apply(&[PeerOp::Upsert {
        key: pk_a,
        psk: None,
        allowed_ips: vec![host_net(IPV6_A)],
        keepalive_s: 0,
        initial_endpoint: None,
    }])
    .await
    .expect("upsert A on B");
    a.apply(&[PeerOp::Upsert {
        key: pk_b,
        psk: None,
        allowed_ips: vec![host_net(IPV6_B)],
        keepalive_s: 0,
        initial_endpoint: Some(addr_b),
    }])
    .await
    .expect("upsert B on A");

    tap_a
        .send_ip(make_ipv6_packet(IPV6_A, IPV6_B, b"trigger-mtls"))
        .await
        .expect("inject packet");

    let ev = recv_matching(&mut rx_b, Duration::from_secs(5), |e| {
        matches!(
            e,
            DefenseEvent::Reject {
                src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                src_port,
                local_port,
                reason: RejectReason::UnknownPeer,
                count: 1,
            } if *src_port == addr_a.port() && *local_port == addr_b.port()
        )
    })
    .await;
    assert_eq!(
        ev,
        DefenseEvent::Reject {
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            src_port: addr_a.port(),
            local_port: addr_b.port(),
            reason: RejectReason::UnknownPeer,
            count: 1,
        }
    );

    a.close().await;
    b.close().await;
}
