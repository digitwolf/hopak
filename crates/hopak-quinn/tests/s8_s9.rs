//! Spike S8 stealth matrix and Spike S9 dual-end roaming, spoof resistance, `C6`/`C7` nested relay,
//! and 1280-byte direct/relayed wire MTU verification (`DESIGN.md` sections 5.2, 5.8, and 16.1).
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "workspace member integration test"
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use bytes::Bytes;
use hopak_core::{DeviceId, DeviceSpec, IpNet, PeerOp, PeerStats, WgBackend};
use hopak_proto::WgPublicKey;
use hopak_quinn::{
    CertMode, CongestionKind, PacketTap, PqKem, PqSig, QuinnBackend, QuinnSettings, WIRE_HEADER_LEN,
};
use hopak_trust::WgSecretKey;
use sha2::{Digest as _, Sha256};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;

const APP_A_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 1);
const APP_B_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 2);
const APP_C_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 3);
const APP_D_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 4);
const APP_E_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 5);

const APP_A_V4: Ipv4Addr = Ipv4Addr::new(100, 80, 7, 1);
const APP_B_V4: Ipv4Addr = Ipv4Addr::new(100, 80, 7, 2);

/// Transport-plane IPv6 addresses inside `hpk0` for Relay R (`DESIGN.md` section 5.4 & 7.1).
const TRANS_PREFIX: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0x1001, 0, 0, 0, 0, 0);
const TRANS_A_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0x1001, 0, 0, 0, 0, 1);
const TRANS_B_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0x1001, 0, 0, 0, 0, 2);
const RELAY_QUIC_PORT: u16 = 51_822;
const NESTED_LINK_MTU: usize = 1400;

const IPV4_UDP_OVERHEAD: usize = 20 + 8;
const IPV6_UDP_OVERHEAD: usize = 40 + 8;
const PPPOE_MTU: usize = 1492;
const E2E_SECRET_MARKER: &[u8] = b"HOPAK-S9-E2E-PLAINTEXT-MARKER-1280";

fn secret_key(seed: u8) -> WgSecretKey {
    WgSecretKey::from_bytes(&[seed; 32])
}

fn host_v6(addr: Ipv6Addr) -> IpNet {
    IpNet::new(IpAddr::V6(addr), 128).expect("valid IPv6 /128")
}

fn host_v4(addr: Ipv4Addr) -> IpNet {
    IpNet::new(IpAddr::V4(addr), 32).expect("valid IPv4 /32")
}

fn prefix_v6(addr: Ipv6Addr, len: u8) -> IpNet {
    IpNet::new(IpAddr::V6(addr), len).expect("valid IPv6 prefix")
}

fn cnsa2_settings(bind_ip: IpAddr) -> QuinnSettings {
    QuinnSettings {
        cert_mode: CertMode::SelfIssued,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        congestion: CongestionKind::Unconstrained,
        owner_ca: None,
        bind_ip,
        ..QuinnSettings::default()
    }
}

fn make_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Bytes {
    let payload_len = u16::try_from(payload.len()).expect("payload fits in u16");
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

fn make_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Bytes {
    let total_len = u16::try_from(20 + payload.len()).expect("packet fits in u16");
    let mut pkt = Vec::with_capacity(20 + payload.len());
    pkt.extend_from_slice(&[0x45, 0x00]);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00, 0x40, 0x00, 64, 17, 0x00, 0x00]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(payload);
    Bytes::from(pkt)
}

/// Encapsulates a UDP datagram inside IPv6+UDP, fragmenting with RFC 8200 Fragment Headers (next-header
/// = 44) only when larger than `NESTED_LINK_MTU` (matching Linux `hpk0` for oversized handshake flights).
struct NestedEncapsulator {
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_frag_id: AtomicU32,
    fragmented: Arc<AtomicUsize>,
}

impl NestedEncapsulator {
    fn wrap(&self, udp_payload: &[u8]) -> Vec<Bytes> {
        let udp_len = u16::try_from(8 + udp_payload.len()).expect("udp len fits in u16");
        let mut udp_block = Vec::with_capacity(8 + udp_payload.len());
        udp_block.extend_from_slice(&RELAY_QUIC_PORT.to_be_bytes());
        udp_block.extend_from_slice(&RELAY_QUIC_PORT.to_be_bytes());
        udp_block.extend_from_slice(&udp_len.to_be_bytes());
        udp_block.extend_from_slice(&[0x00, 0x00]);
        udp_block.extend_from_slice(udp_payload);

        if 40 + udp_block.len() <= NESTED_LINK_MTU {
            let mut pkt = Vec::with_capacity(40 + udp_block.len());
            pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
            pkt.extend_from_slice(&udp_len.to_be_bytes());
            pkt.push(17);
            pkt.push(64);
            pkt.extend_from_slice(&self.src.octets());
            pkt.extend_from_slice(&self.dst.octets());
            pkt.extend_from_slice(&udp_block);
            return vec![Bytes::from(pkt)];
        }

        self.fragmented.fetch_add(1, Ordering::Relaxed);
        let frag_id = self.next_frag_id.fetch_add(1, Ordering::Relaxed);
        let max_chunk = ((NESTED_LINK_MTU - 48) / 8) * 8;
        let mut out = Vec::new();
        let mut offset = 0_usize;
        while offset < udp_block.len() {
            let end = (offset + max_chunk).min(udp_block.len());
            let more = end < udp_block.len();
            let chunk = &udp_block[offset..end];
            let ipv6_payload_len = u16::try_from(8 + chunk.len()).expect("frag fits u16");
            let off_m = u16::try_from(offset).expect("offset fits u16") | u16::from(more);
            let mut pkt = Vec::with_capacity(48 + chunk.len());
            pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
            pkt.extend_from_slice(&ipv6_payload_len.to_be_bytes());
            pkt.push(44);
            pkt.push(64);
            pkt.extend_from_slice(&self.src.octets());
            pkt.extend_from_slice(&self.dst.octets());
            pkt.push(17);
            pkt.push(0);
            pkt.extend_from_slice(&off_m.to_be_bytes());
            pkt.extend_from_slice(&frag_id.to_be_bytes());
            pkt.extend_from_slice(chunk);
            out.push(Bytes::from(pkt));
            offset = end;
        }
        out
    }
}

#[derive(Default)]
struct FragmentBuffer {
    total_len: Option<usize>,
    chunks: BTreeMap<usize, Vec<u8>>,
}

/// Reassembles RFC 8200 IPv6 UDP packets (both unfragmented next-header = 17 and fragmented
/// next-header = 44) arriving on a node's nested transport address.
#[derive(Default)]
struct Ipv6UdpReassembler {
    pending: BTreeMap<u32, FragmentBuffer>,
}

impl Ipv6UdpReassembler {
    fn feed(&mut self, pkt: &[u8]) -> Option<(Ipv6Addr, Ipv6Addr, Vec<u8>)> {
        if pkt.len() < 48 || (pkt[0] >> 4) != 6 {
            return None;
        }
        let next_hdr = pkt[6];
        let src = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).ok()?);
        let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).ok()?);
        if next_hdr == 17 {
            let udp_len = usize::from(u16::from_be_bytes([pkt[44], pkt[45]]));
            if udp_len < 8 || 40 + udp_len > pkt.len() {
                return None;
            }
            return Some((src, dst, pkt[48..40 + udp_len].to_vec()));
        }
        if next_hdr != 44 || pkt[40] != 17 {
            return None;
        }
        let off_m = u16::from_be_bytes([pkt[42], pkt[43]]);
        let offset = usize::from(off_m & !0x7_u16);
        let more = (off_m & 1) != 0;
        let frag_id = u32::from_be_bytes([pkt[44], pkt[45], pkt[46], pkt[47]]);
        let chunk = pkt[48..].to_vec();
        let chunk_end = offset + chunk.len();

        let entry = self.pending.entry(frag_id).or_default();
        if !more {
            entry.total_len = Some(chunk_end);
        }
        entry.chunks.insert(offset, chunk);

        let total_len = entry.total_len?;
        let mut assembled = Vec::with_capacity(total_len);
        let mut cursor = 0_usize;
        for (&off, data) in &entry.chunks {
            if off != cursor {
                return None;
            }
            assembled.extend_from_slice(data);
            cursor += data.len();
        }
        if cursor != total_len || assembled.len() < 8 {
            return None;
        }
        self.pending.remove(&frag_id);
        let udp_len = usize::from(u16::from_be_bytes([assembled[4], assembled[5]]));
        if udp_len < 8 || udp_len > assembled.len() {
            return None;
        }
        Some((src, dst, assembled[8..udp_len].to_vec()))
    }
}

fn deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    for _ in 0..len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.push(u8::try_from((state >> 56) & 0xFF).expect("byte"));
    }
    out
}

async fn open_configured(seed: u8, bind_ip: IpAddr, mtu: u16) -> (QuinnBackend, PacketTap, WgPublicKey) {
    let sk = secret_key(seed);
    let pk = sk.public_key();
    let (mut backend, tap) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, cnsa2_settings(bind_ip)).expect("open backend");
    backend
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk,
            listen_port: 0,
            mtu,
        })
        .await
        .expect("configure backend");
    (backend, tap, pk)
}

async fn find_peer(backend: &mut QuinnBackend, key: WgPublicKey) -> PeerStats {
    backend
        .snapshot()
        .await
        .expect("snapshot succeeds")
        .into_iter()
        .find(|p| p.key == key)
        .expect("peer exists in snapshot")
}

/// Capturing bidirectional UDP proxy that records wire packets and exact datagram lengths.
struct WireProxy {
    left_addr: SocketAddr,
    right_addr: SocketAddr,
    left_to_right: Arc<Mutex<Vec<Vec<u8>>>>,
    right_to_left: Arc<Mutex<Vec<Vec<u8>>>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for WireProxy {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn spawn_wire_proxy(bind_ip: IpAddr, left_target: SocketAddr, right_target: SocketAddr) -> WireProxy {
    let left_sock = Arc::new(
        UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .expect("bind left proxy"),
    );
    let right_sock = Arc::new(
        UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .expect("bind right proxy"),
    );
    let left_addr = left_sock.local_addr().expect("left local addr");
    let right_addr = right_sock.local_addr().expect("right local addr");
    let left_to_right: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let right_to_left: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));

    let lr_rx = Arc::clone(&left_sock);
    let lr_tx = Arc::clone(&right_sock);
    let lr_cap = Arc::clone(&left_to_right);
    let forward_lr = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((n, _src)) = lr_rx.recv_from(&mut buf).await {
            lr_cap.lock().expect("lr lock").push(buf[..n].to_vec());
            let _best_effort = lr_tx.send_to(&buf[..n], right_target).await;
        }
    });

    let rl_rx = Arc::clone(&right_sock);
    let rl_tx = Arc::clone(&left_sock);
    let rl_cap = Arc::clone(&right_to_left);
    let forward_rl = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((n, _src)) = rl_rx.recv_from(&mut buf).await {
            rl_cap.lock().expect("rl lock").push(buf[..n].to_vec());
            let _best_effort = rl_tx.send_to(&buf[..n], left_target).await;
        }
    });

    WireProxy {
        left_addr,
        right_addr,
        left_to_right,
        right_to_left,
        tasks: vec![forward_lr, forward_rl],
    }
}

async fn send_s8_scanner_vectors(prober: &UdpSocket, target: SocketAddr) {
    // Vector 1: Random, all-zero, and all-0xFF datagrams spanning 1 to 1500 bytes.
    for &size in &[
        1_usize, 2, 7, 16, 23, 24, 25, 48, 64, 128, 512, 1199, 1200, 1280, 1450, 1500,
    ] {
        let rand_pkt = deterministic_bytes(u64::try_from(size).expect("u64"), size);
        prober.send_to(&rand_pkt, target).await.expect("send random");
        prober
            .send_to(&vec![0x00_u8; size], target)
            .await
            .expect("send zero");
        prober
            .send_to(&vec![0xFF_u8; size], target)
            .await
            .expect("send ff");
    }

    // Vector 2: Unsupported QUIC versions >= 1200 B (would elicit Version Negotiation on stock quinn).
    for version in [
        0x0000_0002_u32,
        0x6B33_43CF,
        0x0A0A_0A0A,
        0xABCD_EF01,
        0xFACE_B00C,
    ] {
        for &size in &[1200_usize, 1280, 1500] {
            let mut pkt = vec![0xC0_u8; size];
            pkt[1..5].copy_from_slice(&version.to_be_bytes());
            pkt[5] = 8;
            pkt[6..14].copy_from_slice(&[0x11; 8]);
            pkt[14] = 8;
            pkt[15..23].copy_from_slice(&[0x22; 8]);
            prober.send_to(&pkt, target).await.expect("send unsupported ver");

            let mut prefixed = deterministic_bytes(u64::from(version), WIRE_HEADER_LEN);
            prefixed.extend_from_slice(&pkt[..size - WIRE_HEADER_LEN]);
            prober
                .send_to(&prefixed, target)
                .await
                .expect("send prefixed ver");
        }
    }

    // Vector 3: Short-header packets with random CIDs (would elicit Stateless Reset on stock quinn).
    for (idx, &(cid_len, total_len)) in [(8_usize, 25_usize), (8, 43), (8, 128), (16, 64), (20, 1280)]
        .iter()
        .enumerate()
    {
        let mut short_pkt = deterministic_bytes(0x500 + u64::try_from(idx).expect("u64"), total_len);
        short_pkt[0] = (short_pkt[0] & 0x3F) | 0x40;
        let cid_bytes = deterministic_bytes(0x900 + u64::try_from(idx).expect("u64"), cid_len);
        short_pkt[1..=cid_len].copy_from_slice(&cid_bytes);
        prober.send_to(&short_pkt, target).await.expect("send short hdr");

        let mut prefixed = deterministic_bytes(0xA00 + u64::try_from(idx).expect("u64"), WIRE_HEADER_LEN);
        prefixed.extend_from_slice(&short_pkt);
        prober
            .send_to(&prefixed, target)
            .await
            .expect("send prefixed short hdr");
    }
}

async fn send_s8_initial_forgery_vectors(
    prober: &UdpSocket,
    target: SocketAddr,
    server_pk: WgPublicKey,
    peer_pk: WgPublicKey,
    captured_initial: &[u8],
) {
    let raw_quic_initial = &captured_initial[WIRE_HEADER_LEN..];

    // Vector 4: Untagged Initial (raw QUIC v1 Initial without the 24-byte stealth header).
    prober
        .send_to(raw_quic_initial, target)
        .await
        .expect("send untagged initial");

    // Vector 5: Wrong-tag Initial (bit-flipped seq, GMAC tag, payload, or random 24-byte header).
    for flip_idx in [0_usize, 7, 8, 23, WIRE_HEADER_LEN, captured_initial.len() - 1] {
        let mut wrong = captured_initial.to_vec();
        wrong[flip_idx] ^= 0x01;
        prober
            .send_to(&wrong, target)
            .await
            .expect("send wrong-tag initial");
    }
    let mut random_hdr = deterministic_bytes(0xBEEF, WIRE_HEADER_LEN);
    random_hdr.extend_from_slice(raw_quic_initial);
    prober
        .send_to(&random_hdr, target)
        .await
        .expect("send random-hdr initial");

    // Vector 6: Pubkey-only-tag Initial (attacker knowing only public keys from the roster).
    let digest_pub = Sha256::digest(server_pk.as_bytes());
    let mut pub_only = Vec::with_capacity(WIRE_HEADER_LEN + raw_quic_initial.len());
    pub_only.extend_from_slice(&digest_pub[..WIRE_HEADER_LEN]);
    pub_only.extend_from_slice(raw_quic_initial);
    prober
        .send_to(&pub_only, target)
        .await
        .expect("send pubkey sha256");

    let mut roster_hasher = Sha256::new();
    roster_hasher.update(server_pk.as_bytes());
    roster_hasher.update(peer_pk.as_bytes());
    let mut roster_tag = roster_hasher.finalize()[..WIRE_HEADER_LEN].to_vec();
    roster_tag.extend_from_slice(raw_quic_initial);
    prober
        .send_to(&roster_tag, target)
        .await
        .expect("send roster digest");

    let pub_gmac =
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, server_pk.as_bytes()).expect("aes-256 key"));
    let mut empty = [];
    let fake_tag = pub_gmac
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(*b"HPK\x01\x00\x00\x00\x00\x00\x00\x00\x01"),
            Aad::from(raw_quic_initial),
            &mut empty,
        )
        .expect("gmac");
    let mut pub_gmac_pkt = Vec::with_capacity(WIRE_HEADER_LEN + raw_quic_initial.len());
    pub_gmac_pkt.extend_from_slice(&1_u64.to_be_bytes());
    pub_gmac_pkt.extend_from_slice(fake_tag.as_ref());
    pub_gmac_pkt.extend_from_slice(raw_quic_initial);
    prober
        .send_to(&pub_gmac_pkt, target)
        .await
        .expect("send pubkey gmac");
}

async fn verify_s8_replay_vectors(
    prober: &UdpSocket,
    server: &mut QuinnBackend,
    server_tap: &mut PacketTap,
    server_pk: WgPublicKey,
    server_addr: SocketAddr,
    peer_d: (&mut QuinnBackend, &PacketTap),
    peer_e: (&mut QuinnBackend, &PacketTap, WgPublicKey),
) {
    let mut init_buf = [0_u8; 2048];
    let mut reply_buf = [0_u8; 2048];

    // Vector 8a: Replayed Initial from another address AFTER the original elicits zero bytes.
    let sock_after = UdpSocket::bind("127.0.0.1:0").await.expect("bind sock_after");
    let after_addr = sock_after.local_addr().expect("after addr");
    peer_d
        .0
        .apply(&[PeerOp::Upsert {
            key: server_pk,
            psk: None,
            allowed_ips: vec![host_v6(APP_A_V6)],
            keepalive_s: 0,
            initial_endpoint: Some(after_addr),
        }])
        .await
        .expect("apply D");
    peer_d
        .1
        .send_ip(make_ipv6_packet(APP_D_V6, APP_A_V6, b"trigger D"))
        .await
        .expect("trigger D");
    let (orig_len, _) = timeout(Duration::from_secs(2), sock_after.recv_from(&mut init_buf))
        .await
        .expect("capture D initial")
        .expect("recv D");
    sock_after
        .send_to(&init_buf[..orig_len], server_addr)
        .await
        .expect("deliver D original");
    let (sh_len, _) = timeout(Duration::from_secs(2), sock_after.recv_from(&mut reply_buf))
        .await
        .expect("A answers D original")
        .expect("recv SH");
    assert!(sh_len > 0);
    prober
        .send_to(&init_buf[..orig_len], server_addr)
        .await
        .expect("replay D after original");

    // Assert strictly 0 bytes replied to `prober` across all silent vectors 1..=8a.
    let mut leak_buf = [0_u8; 2048];
    let _silent = timeout(Duration::from_millis(120), prober.recv_from(&mut leak_buf))
        .await
        .expect_err("S8 stealth violation: server replied to unauthorized probe");

    // Vector 8b: Member E's Initial replayed from another address AHEAD of the original.
    let sock_ahead = UdpSocket::bind("127.0.0.1:0").await.expect("bind sock_ahead");
    let ahead_addr = sock_ahead.local_addr().expect("ahead addr");
    let prober_ahead = UdpSocket::bind("127.0.0.1:0").await.expect("prober_ahead");
    peer_e
        .0
        .apply(&[PeerOp::Upsert {
            key: server_pk,
            psk: None,
            allowed_ips: vec![host_v6(APP_A_V6)],
            keepalive_s: 0,
            initial_endpoint: Some(ahead_addr),
        }])
        .await
        .expect("apply E");
    peer_e
        .1
        .send_ip(make_ipv6_packet(APP_E_V6, APP_A_V6, b"hello from E"))
        .await
        .expect("trigger E");
    let (ahead_len, _) = timeout(Duration::from_secs(2), sock_ahead.recv_from(&mut init_buf))
        .await
        .expect("capture E initial")
        .expect("recv E");
    prober_ahead
        .send_to(&init_buf[..ahead_len], server_addr)
        .await
        .expect("overtaking replay");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(find_peer(server, peer_e.2).await.handshake_age, None);
    peer_e
        .0
        .apply(&[PeerOp::SetEndpoint {
            key: server_pk,
            endpoint: server_addr,
        }])
        .await
        .expect("restore E endpoint");
    let got_e = timeout(Duration::from_secs(5), server_tap.recv_ip())
        .await
        .expect("E connects after overtaking replay")
        .expect("server tap");
    assert_eq!(got_e, make_ipv6_packet(APP_E_V6, APP_A_V6, b"hello from E"));
}

async fn send_s8_capture_and_stale_vectors(
    prober: &UdpSocket,
    server_tap: &mut PacketTap,
    server_pk: WgPublicKey,
    server_addr: SocketAddr,
    peer_c: &mut QuinnBackend,
    tap_c: &PacketTap,
    pk_c: WgPublicKey,
) {
    let bind_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let proxy_c = spawn_wire_proxy(bind_v4, peer_c.local_udp_addr().expect("C addr"), server_addr).await;
    peer_c
        .apply(&[PeerOp::Upsert {
            key: server_pk,
            psk: None,
            allowed_ips: vec![host_v6(APP_A_V6)],
            keepalive_s: 0,
            initial_endpoint: Some(proxy_c.left_addr),
        }])
        .await
        .expect("apply C");
    tap_c
        .send_ip(make_ipv6_packet(APP_C_V6, APP_A_V6, b"c handshake"))
        .await
        .expect("send C");
    let _ = timeout(Duration::from_secs(3), server_tap.recv_ip())
        .await
        .expect("C connects")
        .expect("server tap");
    let captured_initial = proxy_c
        .left_to_right
        .lock()
        .expect("cap C")
        .first()
        .expect("captured C initial")
        .clone();
    send_s8_initial_forgery_vectors(prober, server_addr, server_pk, pk_c, &captured_initial).await;

    // Vector 7: Stale-tag Initial (advance C past the 128-packet replay window, then replay old Initial).
    for seq in 0_u32..140 {
        tap_c
            .send_ip(make_ipv6_packet(APP_C_V6, APP_A_V6, &seq.to_be_bytes()))
            .await
            .expect("advance C window");
    }
    for _ in 0..135 {
        let _ = timeout(Duration::from_secs(2), server_tap.recv_ip())
            .await
            .expect("drain C")
            .expect("server tap");
    }
    while timeout(Duration::from_millis(60), server_tap.recv_ip())
        .await
        .is_ok()
    {}
    prober
        .send_to(&captured_initial, server_addr)
        .await
        .expect("send stale initial");
    let mut zero_seq = captured_initial;
    zero_seq[..8].fill(0);
    prober
        .send_to(&zero_seq, server_addr)
        .await
        .expect("send zero-seq initial");
}

#[tokio::test]
async fn s8_stealth_matrix_is_strictly_silent_while_legitimate_member_connects() {
    let bind_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (mut server, mut server_tap, server_pk) = open_configured(0x81, bind_v4, 1400).await;
    let (mut member, mut member_tap, member_pk) = open_configured(0x82, bind_v4, 1400).await;
    let (mut peer_c, tap_c, pk_c) = open_configured(0x83, bind_v4, 1400).await;
    let (mut peer_d, tap_d, pk_d) = open_configured(0x84, bind_v4, 1400).await;
    let (mut peer_e, tap_e, pk_e) = open_configured(0x85, bind_v4, 1400).await;

    let server_addr = server.local_udp_addr().expect("server addr");
    let member_addr = member.local_udp_addr().expect("member addr");
    for (pk, commit) in [
        (member_pk, member.local_spki_commit().expect("commit member")),
        (pk_c, peer_c.local_spki_commit().expect("commit C")),
        (pk_d, peer_d.local_spki_commit().expect("commit D")),
        (pk_e, peer_e.local_spki_commit().expect("commit E")),
    ] {
        server.pin_peer_spki(pk, commit);
    }
    let server_commit = server.local_spki_commit().expect("server commit");
    for client in [&mut member, &mut peer_c, &mut peer_d, &mut peer_e] {
        client.pin_peer_spki(server_pk, server_commit);
    }

    let peer_ops = [
        (member_pk, APP_B_V6, Some(member_addr)),
        (pk_c, APP_C_V6, None),
        (pk_d, APP_D_V6, None),
        (pk_e, APP_E_V6, None),
    ]
    .map(|(key, ip, ep)| PeerOp::Upsert {
        key,
        psk: None,
        allowed_ips: vec![host_v6(ip)],
        keepalive_s: 0,
        initial_endpoint: ep,
    });
    server.apply(&peer_ops).await.expect("apply server");

    let prober = UdpSocket::bind("127.0.0.1:0").await.expect("prober bind");
    send_s8_scanner_vectors(&prober, server_addr).await;
    send_s8_capture_and_stale_vectors(
        &prober,
        &mut server_tap,
        server_pk,
        server_addr,
        &mut peer_c,
        &tap_c,
        pk_c,
    )
    .await;
    verify_s8_replay_vectors(
        &prober,
        &mut server,
        &mut server_tap,
        server_pk,
        server_addr,
        (&mut peer_d, &tap_d),
        (&mut peer_e, &tap_e, pk_e),
    )
    .await;

    // Legitimate member connects and exchanges bidirectional IP packets cleanly.
    member
        .apply(&[PeerOp::Upsert {
            key: server_pk,
            psk: None,
            allowed_ips: vec![host_v6(APP_A_V6)],
            keepalive_s: 0,
            initial_endpoint: Some(server_addr),
        }])
        .await
        .expect("apply member");
    exchange_pair(&member_tap, &mut server_tap, APP_B_V6, APP_A_V6, b"member B->A").await;
    exchange_pair(&server_tap, &mut member_tap, APP_A_V6, APP_B_V6, b"member A->B").await;
}

async fn exchange_pair(
    sender_tap: &PacketTap,
    receiver_tap: &mut PacketTap,
    src: Ipv6Addr,
    dst: Ipv6Addr,
    body: &[u8],
) {
    let pkt = make_ipv6_packet(src, dst, body);
    sender_tap.send_ip(pkt.clone()).await.expect("send packet");
    assert_eq!(
        timeout(Duration::from_secs(3), receiver_tap.recv_ip())
            .await
            .expect("packet arrives")
            .expect("tap open"),
        pkt
    );
}

async fn verify_c2_proxy_roam(
    server: &mut QuinnBackend,
    server_tap: &mut PacketTap,
    server_pk: WgPublicKey,
    client: &mut QuinnBackend,
    client_tap: &mut PacketTap,
    client_pk: WgPublicKey,
    endpoints: (SocketAddr, SocketAddr, SocketAddr),
) {
    let (client_orig, server_moved, client_moved) = endpoints;
    let proxy = spawn_wire_proxy(IpAddr::V4(Ipv4Addr::LOCALHOST), server_moved, client_moved).await;
    server
        .apply(&[PeerOp::SetEndpointIf {
            key: client_pk,
            expect: client_orig,
            endpoint: proxy.left_addr,
        }])
        .await
        .expect("mismatch SetEndpointIf");
    assert_eq!(find_peer(server, client_pk).await.endpoint, Some(client_moved));
    server
        .apply(&[PeerOp::SetEndpointIf {
            key: client_pk,
            expect: client_moved,
            endpoint: proxy.left_addr,
        }])
        .await
        .expect("matching SetEndpointIf");
    exchange_pair(server_tap, client_tap, APP_A_V6, APP_B_V6, b"via proxy").await;
    assert_eq!(
        find_peer(client, server_pk).await.endpoint,
        Some(proxy.right_addr)
    );

    client
        .apply(&[PeerOp::SetEndpoint {
            key: server_pk,
            endpoint: server_moved,
        }])
        .await
        .expect("SetEndpoint back direct");
    exchange_pair(client_tap, server_tap, APP_B_V6, APP_A_V6, b"back direct").await;
    assert_eq!(find_peer(server, client_pk).await.endpoint, Some(client_moved));
}

#[tokio::test]
async fn s9_dual_end_roaming_dialled_and_accepted_without_rehandshake() {
    let bind_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (mut server, mut server_tap, server_pk) = open_configured(0x91, bind_v4, 1400).await;
    let (mut client, mut client_tap, client_pk) = open_configured(0x92, bind_v4, 1400).await;

    let server_orig = server.local_udp_addr().expect("server orig");
    let client_orig = client.local_udp_addr().expect("client orig");
    server.pin_peer_spki(client_pk, client.local_spki_commit().expect("client spki"));
    client.pin_peer_spki(server_pk, server.local_spki_commit().expect("server spki"));

    server
        .apply(&[PeerOp::Upsert {
            key: client_pk,
            psk: None,
            allowed_ips: vec![host_v6(APP_B_V6)],
            keepalive_s: 0,
            initial_endpoint: None,
        }])
        .await
        .expect("apply server");
    client
        .apply(&[PeerOp::Upsert {
            key: server_pk,
            psk: None,
            allowed_ips: vec![host_v6(APP_A_V6)],
            keepalive_s: 0,
            initial_endpoint: Some(server_orig),
        }])
        .await
        .expect("apply client");

    exchange_pair(&client_tap, &mut server_tap, APP_B_V6, APP_A_V6, b"dial").await;
    assert_eq!(
        find_peer(&mut server, client_pk).await.endpoint,
        Some(client_orig)
    );
    assert_eq!(
        find_peer(&mut client, server_pk).await.endpoint,
        Some(server_orig)
    );

    tokio::time::sleep(Duration::from_millis(120)).await;
    let srv_age_0 = find_peer(&mut server, client_pk)
        .await
        .handshake_age
        .expect("age");
    let cli_age_0 = find_peer(&mut client, server_pk)
        .await
        .handshake_age
        .expect("age");

    // Phase 1: Dialled (client) end roams via `rebind_udp()` onto a new port.
    let client_moved = client.rebind_udp().expect("rebind client");
    assert_ne!(client_moved, client_orig);
    exchange_pair(&client_tap, &mut server_tap, APP_B_V6, APP_A_V6, b"client roam").await;
    assert_eq!(
        find_peer(&mut server, client_pk).await.endpoint,
        Some(client_moved)
    );
    exchange_pair(&server_tap, &mut client_tap, APP_A_V6, APP_B_V6, b"reply roam").await;
    let srv_age_1 = find_peer(&mut server, client_pk)
        .await
        .handshake_age
        .expect("age");
    let cli_age_1 = find_peer(&mut client, server_pk)
        .await
        .handshake_age
        .expect("age");
    assert!(srv_age_1 >= srv_age_0 && cli_age_1 >= cli_age_0);

    // Phase 2: Accepted (server) end roams via `rebind_udp()` onto a new port without re-handshake.
    let server_moved = server.rebind_udp().expect("rebind server");
    assert_ne!(server_moved, server_orig);
    exchange_pair(&server_tap, &mut client_tap, APP_A_V6, APP_B_V6, b"server roam").await;
    assert_eq!(
        find_peer(&mut client, server_pk).await.endpoint,
        Some(server_moved)
    );
    exchange_pair(&client_tap, &mut server_tap, APP_B_V6, APP_A_V6, b"reply srv").await;
    let srv_age_2 = find_peer(&mut server, client_pk)
        .await
        .handshake_age
        .expect("age");
    let cli_age_2 = find_peer(&mut client, server_pk)
        .await
        .handshake_age
        .expect("age");
    assert!(srv_age_2 >= srv_age_1 && cli_age_2 >= cli_age_1);

    // Phase 3: Hitless `SetEndpointIf` and `SetEndpoint` (`C2`) on BOTH accepted and dialled ends.
    verify_c2_proxy_roam(
        &mut server,
        &mut server_tap,
        server_pk,
        &mut client,
        &mut client_tap,
        client_pk,
        (client_orig, server_moved, client_moved),
    )
    .await;
    let srv_age_3 = find_peer(&mut server, client_pk)
        .await
        .handshake_age
        .expect("age");
    let cli_age_3 = find_peer(&mut client, server_pk)
        .await
        .handshake_age
        .expect("age");
    assert!(srv_age_3 >= srv_age_2 && cli_age_3 >= cli_age_2);
}

fn build_spoof_payloads(proxy: &WireProxy, server_pk: WgPublicKey, client_pk: WgPublicKey) -> Vec<Vec<u8>> {
    let captured_in = proxy
        .left_to_right
        .lock()
        .expect("lr")
        .last()
        .expect("captured in")
        .clone();
    let captured_out = proxy
        .right_to_left
        .lock()
        .expect("rl")
        .last()
        .expect("captured out")
        .clone();
    let mut flip_seq = captured_in.clone();
    flip_seq[0] ^= 0x80;
    let mut flip_gmac = captured_in.clone();
    flip_gmac[12] ^= 0x40;
    let mut flip_aead = captured_in.clone();
    let tail = flip_aead.len() - 1;
    flip_aead[tail] ^= 0x01;
    let mut hasher = Sha256::new();
    hasher.update(server_pk.as_bytes());
    hasher.update(client_pk.as_bytes());
    let mut roster_forged = hasher.finalize()[..WIRE_HEADER_LEN].to_vec();
    roster_forged.extend_from_slice(&[0x40; 96]);
    vec![
        captured_in,
        captured_out,
        flip_seq,
        flip_gmac,
        flip_aead,
        roster_forged,
    ]
}

#[tokio::test]
async fn s9_spoofed_and_replayed_packets_never_move_endpoint_under_active_traffic() {
    let bind_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (mut server, mut server_tap, server_pk) = open_configured(0x95, bind_v4, 1400).await;
    let (mut client, mut client_tap, client_pk) = open_configured(0x96, bind_v4, 1400).await;
    let server_addr = server.local_udp_addr().expect("server addr");
    let client_addr = client.local_udp_addr().expect("client addr");
    server.pin_peer_spki(client_pk, client.local_spki_commit().expect("client spki"));
    client.pin_peer_spki(server_pk, server.local_spki_commit().expect("server spki"));

    let proxy = spawn_wire_proxy(bind_v4, client_addr, server_addr).await;
    server
        .apply(&[PeerOp::Upsert {
            key: client_pk,
            psk: None,
            allowed_ips: vec![host_v6(APP_B_V6)],
            keepalive_s: 0,
            initial_endpoint: None,
        }])
        .await
        .expect("apply server");
    client
        .apply(&[PeerOp::Upsert {
            key: server_pk,
            psk: None,
            allowed_ips: vec![host_v6(APP_A_V6)],
            keepalive_s: 0,
            initial_endpoint: Some(proxy.left_addr),
        }])
        .await
        .expect("apply client");

    exchange_pair(&client_tap, &mut server_tap, APP_B_V6, APP_A_V6, b"estab in").await;
    exchange_pair(&server_tap, &mut client_tap, APP_A_V6, APP_B_V6, b"estab out").await;
    exchange_pair(&client_tap, &mut server_tap, APP_B_V6, APP_A_V6, b"sample in").await;
    exchange_pair(&server_tap, &mut client_tap, APP_A_V6, APP_B_V6, b"sample out").await;
    assert_eq!(
        find_peer(&mut server, client_pk).await.endpoint,
        Some(proxy.right_addr)
    );

    let attacks = build_spoof_payloads(&proxy, server_pk, client_pk);
    let attacker = UdpSocket::bind("127.0.0.1:0").await.expect("attacker bind");
    assert_ne!(attacker.local_addr().expect("addr"), proxy.right_addr);

    for round in 0_u32..140 {
        let genuine = make_ipv6_packet(APP_B_V6, APP_A_V6, &round.to_be_bytes());
        client_tap.send_ip(genuine.clone()).await.expect("genuine send");
        for attack in &attacks {
            attacker.send_to(attack, server_addr).await.expect("attack send");
        }
        let rand_pkt = deterministic_bytes(u64::from(round), 96);
        attacker
            .send_to(&rand_pkt, server_addr)
            .await
            .expect("rand attack");

        let got = timeout(Duration::from_secs(2), server_tap.recv_ip())
            .await
            .expect("genuine arrives")
            .expect("server tap");
        assert_eq!(got, genuine);
        assert_eq!(
            find_peer(&mut server, client_pk).await.endpoint,
            Some(proxy.right_addr),
            "endpoint moved on round {round}"
        );
    }

    // After >128 genuine packets, `attacks[0]` is also stale behind the replay window.
    attacker
        .send_to(&attacks[0], server_addr)
        .await
        .expect("stale replay");
    exchange_pair(&client_tap, &mut server_tap, APP_B_V6, APP_A_V6, b"post-attack").await;
    assert_eq!(
        find_peer(&mut server, client_pk).await.endpoint,
        Some(proxy.right_addr)
    );

    let mut buf = [0_u8; 256];
    let _silent = timeout(Duration::from_millis(60), attacker.recv_from(&mut buf))
        .await
        .expect_err("attacker received reply");
}

/// Measures direct 1280-byte IPv4 & IPv6 wire UDP payload lengths over the given underlay family.
async fn measure_direct_1280_on_underlay(bind_ip: IpAddr, seed_src: u8, seed_dst: u8) -> (usize, usize) {
    let (mut sender, mut sender_tap, sender_pk) = open_configured(seed_src, bind_ip, 1400).await;
    let (mut receiver, mut receiver_tap, receiver_pk) = open_configured(seed_dst, bind_ip, 1400).await;
    let sender_addr = sender.local_udp_addr().expect("sender addr");
    let receiver_addr = receiver.local_udp_addr().expect("receiver addr");
    sender.pin_peer_spki(receiver_pk, receiver.local_spki_commit().expect("receiver spki"));
    receiver.pin_peer_spki(sender_pk, sender.local_spki_commit().expect("sender spki"));
    let proxy = spawn_wire_proxy(bind_ip, sender_addr, receiver_addr).await;

    sender
        .apply(&[PeerOp::Upsert {
            key: receiver_pk,
            psk: None,
            allowed_ips: vec![host_v6(APP_B_V6), host_v4(APP_B_V4)],
            keepalive_s: 0,
            initial_endpoint: Some(proxy.left_addr),
        }])
        .await
        .expect("apply sender");
    receiver
        .apply(&[PeerOp::Upsert {
            key: sender_pk,
            psk: None,
            allowed_ips: vec![host_v6(APP_A_V6), host_v4(APP_A_V4)],
            keepalive_s: 0,
            initial_endpoint: None,
        }])
        .await
        .expect("apply receiver");

    exchange_pair(&sender_tap, &mut receiver_tap, APP_A_V6, APP_B_V6, b"warm").await;
    // Complete one reverse packet + unidirectional flush so post-handshake QUIC control frames
    // (`HANDSHAKE_DONE` ACK, `ACK_FREQUENCY`, `NEW_CONNECTION_ID`) settle before measuring the
    // pure single-datagram 1280-byte wire size.
    exchange_pair(&receiver_tap, &mut sender_tap, APP_B_V6, APP_A_V6, b"warm-reply").await;
    exchange_pair(&sender_tap, &mut receiver_tap, APP_A_V6, APP_B_V6, b"warm-flush").await;

    proxy.left_to_right.lock().expect("clear").clear();
    let pkt_v6 = make_ipv6_packet(APP_A_V6, APP_B_V6, &[0x6B; 1240]);
    assert_eq!(pkt_v6.len(), 1280);
    sender_tap.send_ip(pkt_v6.clone()).await.expect("send 1280 v6");
    assert_eq!(
        timeout(Duration::from_secs(2), receiver_tap.recv_ip())
            .await
            .expect("recv 1280 v6")
            .expect("receiver tap"),
        pkt_v6
    );
    let v6_udp = proxy
        .left_to_right
        .lock()
        .expect("cap v6")
        .iter()
        .map(Vec::len)
        .max()
        .expect("captured v6");

    proxy.left_to_right.lock().expect("clear").clear();
    let pkt_v4 = make_ipv4_packet(APP_A_V4, APP_B_V4, &[0x4B; 1260]);
    assert_eq!(pkt_v4.len(), 1280);
    sender_tap.send_ip(pkt_v4.clone()).await.expect("send 1280 v4");
    assert_eq!(
        timeout(Duration::from_secs(2), receiver_tap.recv_ip())
            .await
            .expect("recv 1280 v4")
            .expect("receiver tap"),
        pkt_v4
    );
    let v4_udp = proxy
        .left_to_right
        .lock()
        .expect("cap v4")
        .iter()
        .map(Vec::len)
        .max()
        .expect("captured v4");

    (v6_udp, v4_udp)
}

/// Three-node `C6`/`C7` nested relay rig (`left <-> relay <-> right`) over real PQC QUIC tunnels.
struct NestedRelayRig {
    left: QuinnBackend,
    right: QuinnBackend,
    _relay: QuinnBackend,
    left_pk: WgPublicKey,
    right_pk: WgPublicKey,
    left_addr: SocketAddr,
    right_addr: SocketAddr,
    right_relay_handle: SocketAddr,
    wire_left_relay: WireProxy,
    inject_left: mpsc::Sender<Bytes>,
    inject_right: mpsc::Sender<Bytes>,
    app_rx_left: mpsc::Receiver<Bytes>,
    app_rx_right: mpsc::Receiver<Bytes>,
    max_nested_inner_ip: Arc<AtomicUsize>,
    relay_saw_plaintext: Arc<AtomicBool>,
    frag_count: Arc<AtomicUsize>,
    right_pin_active: Arc<AtomicBool>,
    right_pin_dropped: Arc<AtomicUsize>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for NestedRelayRig {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

struct TunPumpConfig {
    nest_sock: Arc<UdpSocket>,
    local_udp: SocketAddr,
    expect_src: Ipv6Addr,
    expect_dst: Ipv6Addr,
    pin: Option<(Arc<AtomicBool>, Arc<AtomicUsize>)>,
}

fn spawn_tun_pump(
    mut tap: PacketTap,
    mut inject_rx: mpsc::Receiver<Bytes>,
    app_out: mpsc::Sender<Bytes>,
    cfg: TunPumpConfig,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut reasm = Ipv6UdpReassembler::default();
        loop {
            tokio::select! {
                Some(pkt) = inject_rx.recv() => {
                    let _best_effort = tap.send_ip(pkt).await;
                }
                Some(in_pkt) = tap.recv_ip() => {
                    if in_pkt.len() >= 48 && (in_pkt[0] >> 4) == 6 && matches!(in_pkt[6], 17 | 44) {
                        if let Some((src, dst, udp_payload)) = reasm.feed(&in_pkt)
                            && src == cfg.expect_src
                            && dst == cfg.expect_dst
                        {
                            if let Some((ref flag, ref drops)) = cfg.pin
                                && flag.load(Ordering::Acquire)
                            {
                                drops.fetch_add(1, Ordering::Relaxed);
                            } else {
                                let _best_effort = cfg.nest_sock.send_to(&udp_payload, cfg.local_udp).await;
                            }
                        }
                    } else {
                        let _best_effort = app_out.send(in_pkt).await;
                    }
                }
                else => break,
            }
        }
    })
}

fn spawn_nest_bridge(
    sock: Arc<UdpSocket>,
    inject: mpsc::Sender<Bytes>,
    src: Ipv6Addr,
    dst: Ipv6Addr,
    first_frag_id: u32,
    fragmented: Arc<AtomicUsize>,
) -> tokio::task::JoinHandle<()> {
    let enc = NestedEncapsulator {
        src,
        dst,
        next_frag_id: AtomicU32::new(first_frag_id),
        fragmented,
    };
    tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        while let Ok((n, _)) = sock.recv_from(&mut buf).await {
            for wrapped in enc.wrap(&buf[..n]) {
                let _best_effort = inject.send(wrapped).await;
            }
        }
    })
}

async fn apply_relay_topology(
    relay: &mut QuinnBackend,
    left: &mut QuinnBackend,
    right: &mut QuinnBackend,
    keys: (WgPublicKey, WgPublicKey, WgPublicKey),
    addrs: (SocketAddr, SocketAddr, SocketAddr, SocketAddr),
) {
    let (relay_pk, left_pk, right_pk) = keys;
    let (relay_addr, wire_left_addr, left_handle, right_handle) = addrs;
    relay
        .apply(&[
            PeerOp::Upsert {
                key: left_pk,
                psk: None,
                allowed_ips: vec![host_v6(TRANS_A_V6)],
                keepalive_s: 0,
                initial_endpoint: None,
            },
            PeerOp::Upsert {
                key: right_pk,
                psk: None,
                allowed_ips: vec![host_v6(TRANS_B_V6)],
                keepalive_s: 0,
                initial_endpoint: None,
            },
        ])
        .await
        .expect("apply relay");
    left.apply(&[
        PeerOp::Upsert {
            key: relay_pk,
            psk: None,
            allowed_ips: vec![prefix_v6(TRANS_PREFIX, 64)],
            keepalive_s: 25,
            initial_endpoint: Some(wire_left_addr),
        },
        PeerOp::Upsert {
            key: right_pk,
            psk: None,
            allowed_ips: vec![host_v6(APP_B_V6), host_v4(APP_B_V4)],
            keepalive_s: 0,
            initial_endpoint: Some(left_handle),
        },
    ])
    .await
    .expect("apply left");
    right
        .apply(&[
            PeerOp::Upsert {
                key: relay_pk,
                psk: None,
                allowed_ips: vec![prefix_v6(TRANS_PREFIX, 64)],
                keepalive_s: 25,
                initial_endpoint: Some(relay_addr),
            },
            PeerOp::Upsert {
                key: left_pk,
                psk: None,
                allowed_ips: vec![host_v6(APP_A_V6), host_v4(APP_A_V4)],
                keepalive_s: 0,
                initial_endpoint: Some(right_handle),
            },
        ])
        .await
        .expect("apply right");
}

fn spawn_relay_forwarder(
    mut tap_relay: PacketTap,
    relay_saw_plaintext: Arc<AtomicBool>,
    max_nested_inner_ip: Arc<AtomicUsize>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(pkt) = tap_relay.recv_ip().await {
            if pkt
                .windows(E2E_SECRET_MARKER.len())
                .any(|w| w == E2E_SECRET_MARKER)
            {
                relay_saw_plaintext.store(true, Ordering::Relaxed);
            }
            max_nested_inner_ip.fetch_max(pkt.len(), Ordering::Relaxed);
            let _best_effort = tap_relay.send_ip(pkt).await;
        }
    })
}

async fn wait_for_relay_legs(left: &mut QuinnBackend, right: &mut QuinnBackend, relay_pk: WgPublicKey) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        if find_peer(left, relay_pk).await.handshake_age.is_some()
            && find_peer(right, relay_pk).await.handshake_age.is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(find_peer(left, relay_pk).await.handshake_age.is_some());
    assert!(find_peer(right, relay_pk).await.handshake_age.is_some());
}

struct RelayCounters {
    max_nested_inner_ip: Arc<AtomicUsize>,
    relay_saw_plaintext: Arc<AtomicBool>,
    frag_count: Arc<AtomicUsize>,
    right_pin_active: Arc<AtomicBool>,
    right_pin_dropped: Arc<AtomicUsize>,
}

impl RelayCounters {
    fn new() -> Self {
        Self {
            max_nested_inner_ip: Arc::new(AtomicUsize::new(0)),
            relay_saw_plaintext: Arc::new(AtomicBool::new(false)),
            frag_count: Arc::new(AtomicUsize::new(0)),
            right_pin_active: Arc::new(AtomicBool::new(false)),
            right_pin_dropped: Arc::new(AtomicUsize::new(0)),
        }
    }
}

struct RelayChannels {
    inject_left: mpsc::Sender<Bytes>,
    inject_left_rx: mpsc::Receiver<Bytes>,
    inject_right: mpsc::Sender<Bytes>,
    inject_right_rx: mpsc::Receiver<Bytes>,
    left_app_in: mpsc::Sender<Bytes>,
    right_app_in: mpsc::Sender<Bytes>,
}

fn spawn_relay_tasks(
    taps: (PacketTap, PacketTap, PacketTap),
    sockets: (Arc<UdpSocket>, Arc<UdpSocket>, SocketAddr, SocketAddr),
    channels: RelayChannels,
    counters: &RelayCounters,
) -> Vec<tokio::task::JoinHandle<()>> {
    let (tap_left, tap_relay, tap_right) = taps;
    let (nest_left, nest_right, left_addr, right_addr) = sockets;
    vec![
        spawn_relay_forwarder(
            tap_relay,
            Arc::clone(&counters.relay_saw_plaintext),
            Arc::clone(&counters.max_nested_inner_ip),
        ),
        spawn_nest_bridge(
            Arc::clone(&nest_left),
            channels.inject_left,
            TRANS_A_V6,
            TRANS_B_V6,
            1,
            Arc::clone(&counters.frag_count),
        ),
        spawn_nest_bridge(
            Arc::clone(&nest_right),
            channels.inject_right,
            TRANS_B_V6,
            TRANS_A_V6,
            1000,
            Arc::clone(&counters.frag_count),
        ),
        spawn_tun_pump(
            tap_left,
            channels.inject_left_rx,
            channels.left_app_in,
            TunPumpConfig {
                nest_sock: nest_left,
                local_udp: left_addr,
                expect_src: TRANS_B_V6,
                expect_dst: TRANS_A_V6,
                pin: None,
            },
        ),
        spawn_tun_pump(
            tap_right,
            channels.inject_right_rx,
            channels.right_app_in,
            TunPumpConfig {
                nest_sock: nest_right,
                local_udp: right_addr,
                expect_src: TRANS_A_V6,
                expect_dst: TRANS_B_V6,
                pin: Some((
                    Arc::clone(&counters.right_pin_active),
                    Arc::clone(&counters.right_pin_dropped),
                )),
            },
        ),
    ]
}

async fn setup_nested_relay_rig() -> NestedRelayRig {
    let bind_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (mut left, tap_left, left_pk) = open_configured(0xB1, bind_v4, 1400).await;
    let (mut relay, tap_relay, relay_pk) = open_configured(0xB2, bind_v4, 1400).await;
    let (mut right, tap_right, right_pk) = open_configured(0xB3, bind_v4, 1400).await;
    let left_commit = left.local_spki_commit().expect("left spki");
    let relay_commit = relay.local_spki_commit().expect("relay spki");
    let right_commit = right.local_spki_commit().expect("right spki");
    relay.pin_peer_spki(left_pk, left_commit);
    relay.pin_peer_spki(right_pk, right_commit);
    left.pin_peer_spki(relay_pk, relay_commit);
    left.pin_peer_spki(right_pk, right_commit);
    right.pin_peer_spki(relay_pk, relay_commit);
    right.pin_peer_spki(left_pk, left_commit);

    let left_addr = left.local_udp_addr().expect("left addr");
    let relay_addr = relay.local_udp_addr().expect("relay addr");
    let right_addr = right.local_udp_addr().expect("right addr");
    let wire_left_relay = spawn_wire_proxy(bind_v4, left_addr, relay_addr).await;

    let nest_left = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("nest left"));
    let nest_right = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("nest right"));
    let left_relay_handle = nest_left.local_addr().expect("left handle");
    let right_relay_handle = nest_right.local_addr().expect("right handle");

    apply_relay_topology(
        &mut relay,
        &mut left,
        &mut right,
        (relay_pk, left_pk, right_pk),
        (
            relay_addr,
            wire_left_relay.left_addr,
            left_relay_handle,
            right_relay_handle,
        ),
    )
    .await;

    let (left_app_in, app_rx_left) = mpsc::channel(64);
    let (right_app_in, app_rx_right) = mpsc::channel(64);
    let (inject_left, inject_left_rx) = mpsc::channel(128);
    let (inject_right, inject_right_rx) = mpsc::channel(128);
    let counters = RelayCounters::new();
    let tasks = spawn_relay_tasks(
        (tap_left, tap_relay, tap_right),
        (nest_left, nest_right, left_addr, right_addr),
        RelayChannels {
            inject_left: inject_left.clone(),
            inject_left_rx,
            inject_right: inject_right.clone(),
            inject_right_rx,
            left_app_in,
            right_app_in,
        },
        &counters,
    );

    wait_for_relay_legs(&mut left, &mut right, relay_pk).await;

    NestedRelayRig {
        left,
        right,
        _relay: relay,
        left_pk,
        right_pk,
        left_addr,
        right_addr,
        right_relay_handle,
        wire_left_relay,
        inject_left,
        inject_right,
        app_rx_left,
        app_rx_right,
        max_nested_inner_ip: counters.max_nested_inner_ip,
        relay_saw_plaintext: counters.relay_saw_plaintext,
        frag_count: counters.frag_count,
        right_pin_active: counters.right_pin_active,
        right_pin_dropped: counters.right_pin_dropped,
        tasks,
    }
}

async fn wait_for_pin_drop(counter: &AtomicUsize, above: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while counter.load(Ordering::Relaxed) <= above && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        counter.load(Ordering::Relaxed) > above,
        "C7 pin did not drop late nested datagram"
    );
}

async fn verify_c7_pinned_upgrade(rig: &mut NestedRelayRig) {
    let age_before = find_peer(&mut rig.right, rig.left_pk)
        .await
        .handshake_age
        .expect("age before C7");
    rig.right_pin_active.store(true, Ordering::Release);
    rig.inject_left
        .send(make_ipv6_packet(APP_A_V6, APP_B_V6, b"dropped by C7 pin"))
        .await
        .expect("send late relayed");
    wait_for_pin_drop(&rig.right_pin_dropped, 0).await;

    rig.left
        .apply(&[PeerOp::SetEndpoint {
            key: rig.right_pk,
            endpoint: rig.right_addr,
        }])
        .await
        .expect("upgrade left to direct");
    let direct_pkt = make_ipv6_packet(APP_A_V6, APP_B_V6, b"C7 direct packet");
    rig.inject_left
        .send(direct_pkt.clone())
        .await
        .expect("send direct");
    assert_eq!(
        timeout(Duration::from_secs(2), rig.app_rx_right.recv())
            .await
            .expect("direct arrives")
            .expect("app_rx_right"),
        direct_pkt
    );
    assert_eq!(
        find_peer(&mut rig.right, rig.left_pk).await.endpoint,
        Some(rig.left_addr)
    );

    // Late nested datagram traversing A -> R -> B while pinned is dropped and never reverts endpoint.
    let drops_before = rig.right_pin_dropped.load(Ordering::Relaxed);
    let late_enc = NestedEncapsulator {
        src: TRANS_A_V6,
        dst: TRANS_B_V6,
        next_frag_id: AtomicU32::new(5000),
        fragmented: Arc::clone(&rig.frag_count),
    };
    for pkt in late_enc.wrap(&[0xCC; 120]) {
        rig.inject_left.send(pkt).await.expect("inject late");
    }
    wait_for_pin_drop(&rig.right_pin_dropped, drops_before).await;

    let direct_reply = make_ipv6_packet(APP_B_V6, APP_A_V6, b"C7 direct reply");
    rig.inject_right
        .send(direct_reply.clone())
        .await
        .expect("send direct reply");
    assert_eq!(
        timeout(Duration::from_secs(2), rig.app_rx_left.recv())
            .await
            .expect("direct reply arrives")
            .expect("app_rx_left"),
        direct_reply
    );
    assert_eq!(
        find_peer(&mut rig.right, rig.left_pk).await.endpoint,
        Some(rig.left_addr)
    );
    assert!(
        find_peer(&mut rig.right, rig.left_pk)
            .await
            .handshake_age
            .expect("age after C7")
            >= age_before
    );
}

async fn relay_deliver(tx: &mpsc::Sender<Bytes>, rx: &mut mpsc::Receiver<Bytes>, pkt: Bytes) {
    tx.send(pkt.clone()).await.expect("relay send");
    let got = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("relay recv timeout")
        .expect("relay channel open");
    assert_eq!(got, pkt);
}

#[tokio::test]
async fn s9_c6_c7_nested_relay_and_1280_byte_wire_mtu_measurements() {
    // Part 1: Direct 1280-byte IPv4 and IPv6 measurements on BOTH IPv4 and IPv6 underlays.
    let (v4_u_v6_udp, v4_u_v4_udp) =
        measure_direct_1280_on_underlay(IpAddr::V4(Ipv4Addr::LOCALHOST), 0xA1, 0xA2).await;
    let (v6_u_v6_udp, v6_u_v4_udp) =
        measure_direct_1280_on_underlay(IpAddr::V6(Ipv6Addr::LOCALHOST), 0xA3, 0xA4).await;

    for measured_udp in [v4_u_v6_udp, v4_u_v4_udp, v6_u_v6_udp, v6_u_v4_udp] {
        // 1280 B inner + 24 B stealth + 31..=34 B QUIC 1-RTT/DATAGRAM (12 B HMAC-SHA256 CID,
        // CRYPTO-15) = 1335..=1338 B UDP payload.
        assert!(
            (1335..=1338).contains(&measured_udp),
            "unexpected direct 1280 B outer UDP payload: {measured_udp} B"
        );
        assert!(measured_udp + IPV4_UDP_OVERHEAD <= PPPOE_MTU);
        assert!(measured_udp + IPV6_UDP_OVERHEAD <= PPPOE_MTU);
    }

    // Part 2: C6 real 3-node nested relay carrying 1280-byte packets unfragmented.
    let mut rig = setup_nested_relay_rig().await;
    let warm = make_ipv6_packet(APP_A_V6, APP_B_V6, b"nested C6 warmup");
    relay_deliver(&rig.inject_left, &mut rig.app_rx_right, warm).await;
    let reply = make_ipv6_packet(APP_B_V6, APP_A_V6, b"nested C6 reply");
    relay_deliver(&rig.inject_right, &mut rig.app_rx_left, reply).await;
    assert_eq!(
        find_peer(&mut rig.right, rig.left_pk).await.endpoint,
        Some(rig.right_relay_handle)
    );

    // Flush any pending QUIC ACK for `reply` on both `left -> right` and `left -> relay` with a
    // tiny unidirectional packet before measuring the pure single-datagram 1280-byte wire sizes.
    let flush = make_ipv6_packet(APP_A_V6, APP_B_V6, b"nested C6 ack flush");
    relay_deliver(&rig.inject_left, &mut rig.app_rx_right, flush).await;
    rig.wire_left_relay.left_to_right.lock().expect("clear").clear();
    rig.max_nested_inner_ip.store(0, Ordering::Relaxed);
    rig.frag_count.store(0, Ordering::Relaxed);

    let mut payload_v6 = vec![0x7E_u8; 1240];
    payload_v6[..E2E_SECRET_MARKER.len()].copy_from_slice(E2E_SECRET_MARKER);
    let relayed_v6 = make_ipv6_packet(APP_A_V6, APP_B_V6, &payload_v6);
    assert_eq!(relayed_v6.len(), 1280);
    relay_deliver(&rig.inject_left, &mut rig.app_rx_right, relayed_v6).await;

    let mut payload_v4 = vec![0x7D_u8; 1260];
    payload_v4[..E2E_SECRET_MARKER.len()].copy_from_slice(E2E_SECRET_MARKER);
    let relayed_v4 = make_ipv4_packet(APP_A_V4, APP_B_V4, &payload_v4);
    assert_eq!(relayed_v4.len(), 1280);
    relay_deliver(&rig.inject_left, &mut rig.app_rx_right, relayed_v4).await;

    assert_eq!(rig.frag_count.load(Ordering::Relaxed), 0);
    assert!(!rig.relay_saw_plaintext.load(Ordering::Relaxed));

    // Measured S9 wire sizes for an exact 1280-byte inner IP packet with 12-byte HMAC-SHA256 CIDs
    // (1-byte PN on fresh session; widens by +1..+3 B per layer as PN grows to 2..4 B per RFC 9000):
    // - Direct outer UDP payload:     1335 B (max 1338 B) -> IPv4 1363 B, IPv6 1383 B (<= 1492 PPPoE)
    // - Nested inner IPv6+UDP (hpk0): 1383 B (max 1386 B; unfragmented inside hpk0 MTU 1400)
    // - Relayed outer UDP payload:    1438 B (max 1444 B) -> IPv4 1466 B, IPv6 1486 B (<= 1492 PPPoE)
    let nested_inner = rig.max_nested_inner_ip.load(Ordering::Relaxed);
    let relayed_udp = rig
        .wire_left_relay
        .left_to_right
        .lock()
        .expect("cap")
        .iter()
        .map(Vec::len)
        .max()
        .expect("captured relayed outer UDP");
    assert!(
        (1383..=1386).contains(&nested_inner),
        "nested inner {nested_inner}"
    );
    assert!((1438..=1444).contains(&relayed_udp), "relayed udp {relayed_udp}");
    assert!(relayed_udp + IPV4_UDP_OVERHEAD <= PPPOE_MTU);
    assert!(relayed_udp + IPV6_UDP_OVERHEAD <= PPPOE_MTU);
    tracing::info!(
        direct_v4_underlay_v6_udp = v4_u_v6_udp,
        direct_v4_underlay_v4_udp = v4_u_v4_udp,
        direct_v6_underlay_v6_udp = v6_u_v6_udp,
        direct_v6_underlay_v4_udp = v6_u_v4_udp,
        nested_inner_ipv6_udp = nested_inner,
        relayed_outer_udp = relayed_udp,
        relayed_ipv4_wire = relayed_udp + IPV4_UDP_OVERHEAD,
        relayed_ipv6_wire = relayed_udp + IPV6_UDP_OVERHEAD,
        "S9 measured wire sizes for 1280-byte direct and nested relayed packets"
    );

    // Part 3: C7 pinned direct upgrade — relay pin blocks late nested datagrams.
    verify_c7_pinned_upgrade(&mut rig).await;
}
