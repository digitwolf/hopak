//! End-to-end behavioral tests for the TLS 1.3 + HTTP/1.1 Upgrade TCP/443 fallback carrier
//! (`designs/tcp-443-fallback.md`): forced TCP mode, automatic UDP-blackhole failover, hitless UDP
//! recovery, and `404 Not Found` active-probe decoy resistance.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration test assertions panic on unexpected failures"
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hopak_core::defense::BanKey;
use hopak_core::{DeviceId, DeviceSpec, IpNet, PeerOp, WgBackend as _};
use hopak_quinn::{
    CertMode, CongestionKind, FastDropCache, PacketTap, PeerCarrier, PqKem, PqSig, QuinnBackend,
    QuinnSettings, TcpFallbackMode, TcpFallbackSettings,
};
use hopak_trust::WgSecretKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::version::TLS13;
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

fn secret_key(seed: u8) -> WgSecretKey {
    WgSecretKey::from_bytes(&[seed; 32])
}

fn make_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Bytes {
    let total_len = u16::try_from(20 + payload.len()).expect("ipv4 len");
    let mut pkt = Vec::with_capacity(usize::from(total_len));
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 17, 0x00, 0x00]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(payload);
    Bytes::from(pkt)
}

async fn recv_with_timeout(tap: &mut PacketTap, limit: Duration) -> Option<Bytes> {
    tokio::time::timeout(limit, tap.recv_ip()).await.ok().flatten()
}

fn settings_with_tcp(tcp: TcpFallbackSettings) -> QuinnSettings {
    QuinnSettings {
        cert_mode: CertMode::SelfIssued,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        congestion: CongestionKind::Unconstrained,
        owner_ca: None,
        owner_ca_crls: Vec::new(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        tcp_fallback: tcp,
        ..QuinnSettings::default()
    }
}

#[derive(Debug)]
struct AcceptAnyCoverCert;

impl ServerCertVerifier for AcceptAnyCoverCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[tokio::test]
async fn force_tcp_fallback_completes_cnsa2_handshake_and_bidirectional_l3_traffic_with_udp_blocked() {
    let sk_a = secret_key(0x51);
    let sk_b = secret_key(0x52);
    let ip_a = Ipv4Addr::new(100, 64, 10, 1);
    let ip_b = Ipv4Addr::new(100, 64, 10, 2);

    // Dummy UDP sink blackholing all UDP packets directed to Peer B so ONLY TCP/443 can succeed.
    let blackhole_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind blackhole udp");
    let blackhole_addr = blackhole_udp.local_addr().expect("blackhole addr");

    let (mut b, mut tap_b) = QuinnBackend::open_in_memory(
        DeviceId::Mesh,
        settings_with_tcp(TcpFallbackSettings {
            mode: TcpFallbackMode::Auto,
            listen_port: Some(0),
            sni: "relay.hopak.internal".to_owned(),
            ..TcpFallbackSettings::default()
        }),
    )
    .expect("open peer B");
    b.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: secret_key(0x52),
        listen_port: 0,
        mtu: 1360,
    })
    .await
    .expect("configure B");
    let b_tcp_port = b.local_tcp_addr().expect("B TCP listener bound").port();

    let (mut a, mut tap_a) = QuinnBackend::open_in_memory(
        DeviceId::Mesh,
        settings_with_tcp(TcpFallbackSettings {
            mode: TcpFallbackMode::Force,
            port: b_tcp_port,
            listen_port: None,
            sni: "relay.hopak.internal".to_owned(),
            ..TcpFallbackSettings::default()
        }),
    )
    .expect("open peer A");
    a.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: secret_key(0x51),
        listen_port: 0,
        mtu: 1360,
    })
    .await
    .expect("configure A");

    a.pin_peer_spki(sk_b.public_key(), b.local_spki_commit().expect("B spki"));
    b.pin_peer_spki(sk_a.public_key(), a.local_spki_commit().expect("A spki"));

    b.apply(&[PeerOp::Upsert {
        key: sk_a.public_key(),
        psk: None,
        allowed_ips: vec![IpNet::host(IpAddr::V4(ip_a))],
        keepalive_s: 0,
        initial_endpoint: None,
    }])
    .await
    .expect("B upsert A");
    a.apply(&[PeerOp::Upsert {
        key: sk_b.public_key(),
        psk: None,
        allowed_ips: vec![IpNet::host(IpAddr::V4(ip_b))],
        keepalive_s: 0,
        initial_endpoint: Some(blackhole_addr),
    }])
    .await
    .expect("A upsert B");

    let pkt_ab = make_ipv4_packet(ip_a, ip_b, b"cnsa2-over-tcp443-ping");
    tap_a.send_ip(pkt_ab.clone()).await.expect("send A->B");

    let got_b = recv_with_timeout(&mut tap_b, Duration::from_secs(5))
        .await
        .expect("B receives L3 packet over TCP/443 fallback");
    assert_eq!(got_b, pkt_ab);

    let pkt_ba = make_ipv4_packet(ip_b, ip_a, b"cnsa2-over-tcp443-pong");
    tap_b.send_ip(pkt_ba.clone()).await.expect("send B->A");

    let got_a = recv_with_timeout(&mut tap_a, Duration::from_secs(5))
        .await
        .expect("A receives L3 reply over TCP/443 fallback");
    assert_eq!(got_a, pkt_ba);

    assert_eq!(a.peer_carrier(&sk_b.public_key()), Some(PeerCarrier::Tcp));
    assert_eq!(b.peer_carrier(&sk_a.public_key()), Some(PeerCarrier::Tcp));
    assert_eq!(a.tcp_fallback_stats().active_peers, 1);
    assert_eq!(b.tcp_fallback_stats().active_peers, 1);
    assert!(a.tcp_fallback_stats().failover_switches >= 1);

    a.close().await;
    b.close().await;
}

async fn open_configured_pair(
    seed_a: u8,
    seed_b: u8,
    tcp_a_mode: TcpFallbackMode,
    timing: (Duration, Duration),
    initial_b_endpoint: SocketAddr,
) -> (QuinnBackend, PacketTap, QuinnBackend, PacketTap) {
    let sk_a = secret_key(seed_a);
    let sk_b = secret_key(seed_b);
    let (mut b, tap_b) = QuinnBackend::open_in_memory(
        DeviceId::Mesh,
        settings_with_tcp(TcpFallbackSettings {
            mode: TcpFallbackMode::Auto,
            listen_port: Some(0),
            failover_timeout: timing.0,
            udp_probe_interval: timing.1,
            ..TcpFallbackSettings::default()
        }),
    )
    .expect("open B");
    b.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: secret_key(seed_b),
        listen_port: 0,
        mtu: 1360,
    })
    .await
    .expect("configure B");
    let b_tcp_port = b.local_tcp_addr().expect("B tcp addr").port();

    let (mut a, tap_a) = QuinnBackend::open_in_memory(
        DeviceId::Mesh,
        settings_with_tcp(TcpFallbackSettings {
            mode: tcp_a_mode,
            port: b_tcp_port,
            listen_port: None,
            failover_timeout: timing.0,
            udp_probe_interval: timing.1,
            ..TcpFallbackSettings::default()
        }),
    )
    .expect("open A");
    a.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: secret_key(seed_a),
        listen_port: 0,
        mtu: 1360,
    })
    .await
    .expect("configure A");

    a.pin_peer_spki(sk_b.public_key(), b.local_spki_commit().expect("B spki"));
    b.pin_peer_spki(sk_a.public_key(), a.local_spki_commit().expect("A spki"));

    let ip_a = Ipv4Addr::new(100, 64, 11, 1);
    let ip_b = Ipv4Addr::new(100, 64, 11, 2);
    b.apply(&[PeerOp::Upsert {
        key: sk_a.public_key(),
        psk: None,
        allowed_ips: vec![IpNet::host(IpAddr::V4(ip_a))],
        keepalive_s: 0,
        initial_endpoint: None,
    }])
    .await
    .expect("B upsert");
    a.apply(&[PeerOp::Upsert {
        key: sk_b.public_key(),
        psk: None,
        allowed_ips: vec![IpNet::host(IpAddr::V4(ip_b))],
        keepalive_s: 0,
        initial_endpoint: Some(initial_b_endpoint),
    }])
    .await
    .expect("A upsert");
    (a, tap_a, b, tap_b)
}

#[tokio::test]
async fn auto_failover_triggers_on_udp_blackhole_and_hitlessly_recovers_when_udp_unblocks() {
    let sk_a = secret_key(0x61);
    let sk_b = secret_key(0x62);
    let ip_a = Ipv4Addr::new(100, 64, 11, 1);
    let ip_b = Ipv4Addr::new(100, 64, 11, 2);

    let blackhole_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind blackhole udp");
    let blackhole_addr = blackhole_udp.local_addr().expect("blackhole addr");

    let (mut a, mut tap_a, mut b, mut tap_b) = open_configured_pair(
        0x61,
        0x62,
        TcpFallbackMode::Auto,
        (Duration::from_millis(400), Duration::from_millis(400)),
        blackhole_addr,
    )
    .await;
    let b_udp_addr = b.local_udp_addr().expect("B udp addr");

    // 1. Trigger cold start while UDP is blackholed -> Auto fails over to TCP within ~0.5-1.5 s.
    let pkt1 = make_ipv4_packet(ip_a, ip_b, b"phase1-auto-failover");
    tap_a.send_ip(pkt1.clone()).await.expect("send pkt1");
    let got1 = recv_with_timeout(&mut tap_b, Duration::from_secs(5))
        .await
        .expect("B receives pkt1 via automatic TCP failover");
    assert_eq!(got1, pkt1);
    assert_eq!(a.peer_carrier(&sk_b.public_key()), Some(PeerCarrier::Tcp));
    assert_eq!(b.peer_carrier(&sk_a.public_key()), Some(PeerCarrier::Tcp));

    // 2. Unblock UDP by pointing A's UDP endpoint at B's real UDP socket (same IP, so TCP stays
    //    live while periodic UDP recovery probes run).
    a.apply(&[PeerOp::SetEndpoint {
        key: sk_b.public_key(),
        endpoint: b_udp_addr,
    }])
    .await
    .expect("set B real UDP endpoint");

    // Drive periodic packets until both sides hitlessly recover back to UDP.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut seq = 0_u32;
    while tokio::time::Instant::now() < deadline {
        seq += 1;
        let payload = format!("phase2-recover-{seq}");
        let p_ab = make_ipv4_packet(ip_a, ip_b, payload.as_bytes());
        tap_a.send_ip(p_ab.clone()).await.expect("send p_ab");
        let got_b = recv_with_timeout(&mut tap_b, Duration::from_secs(2))
            .await
            .expect("B receives packet during recovery");
        assert_eq!(got_b, p_ab);

        let p_ba = make_ipv4_packet(ip_b, ip_a, payload.as_bytes());
        tap_b.send_ip(p_ba.clone()).await.expect("send p_ba");
        let got_a = recv_with_timeout(&mut tap_a, Duration::from_secs(2))
            .await
            .expect("A receives reply during recovery");
        assert_eq!(got_a, p_ba);

        if a.peer_carrier(&sk_b.public_key()) == Some(PeerCarrier::Udp)
            && b.peer_carrier(&sk_a.public_key()) == Some(PeerCarrier::Udp)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    assert_eq!(
        a.peer_carrier(&sk_b.public_key()),
        Some(PeerCarrier::Udp),
        "A should recover hitlessly back to UDP"
    );
    assert_eq!(
        b.peer_carrier(&sk_a.public_key()),
        Some(PeerCarrier::Udp),
        "B should recover hitlessly back to UDP"
    );
    assert!(a.tcp_fallback_stats().udp_recoveries >= 1);
    assert!(b.tcp_fallback_stats().udp_recoveries >= 1);

    a.close().await;
    b.close().await;
}

#[tokio::test]
async fn unauthenticated_https_probe_and_banned_ip_are_defended_with_404_decoy() {
    let fast_drop = FastDropCache::new();
    let (mut server, _tap) = QuinnBackend::open_in_memory(
        DeviceId::Mesh,
        settings_with_tcp(TcpFallbackSettings {
            mode: TcpFallbackMode::Auto,
            listen_port: Some(0),
            sni: "relay.hopak.internal".to_owned(),
            ..TcpFallbackSettings::default()
        }),
    )
    .expect("open server");
    server = server.with_fast_drop_cache(fast_drop.clone());
    server
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: secret_key(0x71),
            listen_port: 0,
            mtu: 1360,
        })
        .await
        .expect("configure server");
    let tcp_addr = server.local_tcp_addr().expect("server TCP listener");

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .expect("tls13")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCoverCert))
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_cfg));

    // 1. Plain HTTPS GET / probe receives normal HTTP/1.1 404 Not Found decoy.
    let stream = TcpStream::connect(tcp_addr).await.expect("connect");
    let sni = ServerName::try_from("relay.hopak.internal").expect("sni");
    let mut tls = connector.connect(sni.clone(), stream).await.expect("tls connect");
    tls.write_all(b"GET / HTTP/1.1\r\nHost: relay.hopak.internal\r\n\r\n")
        .await
        .expect("write GET");
    tls.flush().await.expect("flush GET");
    let mut resp = Vec::new();
    let _eof = tls.read_to_end(&mut resp).await;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "expected 404 decoy, got: {resp_str:?}"
    );
    assert!(resp_str.ends_with("\r\n\r\nNot Found\n"));

    // 2. Forged WebSocket Upgrade with bogus Bearer token also receives 404 decoy.
    let stream2 = TcpStream::connect(tcp_addr).await.expect("connect2");
    let mut tls2 = connector.connect(sni, stream2).await.expect("tls connect2");
    tls2.write_all(
        b"GET /ws HTTP/1.1\r\n\
          Host: relay.hopak.internal\r\n\
          Connection: Upgrade\r\n\
          Upgrade: websocket\r\n\
          Sec-WebSocket-Version: 13\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Authorization: Bearer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n\
          \r\n",
    )
    .await
    .expect("write forged upgrade");
    tls2.flush().await.expect("flush forged");
    let mut forged_resp = Vec::new();
    let _eof = tls2.read_to_end(&mut forged_resp).await;
    let forged_str = String::from_utf8_lossy(&forged_resp);
    assert!(
        forged_str.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "expected 404 decoy for forged upgrade, got: {forged_str:?}"
    );

    // Give the server task a moment to update counters.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let stats = server.tcp_fallback_stats();
    assert_eq!(stats.active_peers, 0);
    assert!(stats.decoy_responses >= 2, "stats = {stats:?}");
    assert!(stats.rejected_upgrades >= 2, "stats = {stats:?}");

    // 3. FastDropCache ban drops new TCP connections from 127.0.0.1 immediately before TLS.
    fast_drop.sync_active_bans([BanKey::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))]);
    let mut stream3 = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_addr.port()))
        .await
        .expect("connect3");
    let mut byte = [0_u8; 1];
    let read_res = tokio::time::timeout(Duration::from_secs(1), stream3.read(&mut byte)).await;
    assert!(
        matches!(read_res, Ok(Ok(0) | Err(_))),
        "banned IP should be closed before TLS, got {read_res:?}"
    );

    server.close().await;
}
