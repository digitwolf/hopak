//! Spike S7: Head-to-head side-by-side benchmark comparing classical WireGuard (`gotatun` Noise
//! `IKpsk2`, `X25519` + `ChaCha20-Poly1305`) against `hopak-quinn` (`quinn` + `rustls` `aws-lc-rs`
//! PQC mTLS over UDP) across `SelfIssued` and `OwnerCa` certificate modes, `X25519MLKEM768` and
//! `MLKEM1024` KEMs, `ML-DSA-65` and `ML-DSA-87` signatures, and `Unconstrained` vs. `Bbr` congestion.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{Tunn, TunnResult};
use gotatun::packet::Packet;
use gotatun::tun::MtuWatcher;
use gotatun::x25519;
use hopak_core::{DeviceId, DeviceSpec, IpNet, PeerOp, WgBackend};
use hopak_quinn::{
    CaSecretSeed, CertMode, CongestionKind, OwnerCaMaterial, OwnerCaSigner, PqKem, PqSig, QuinnBackend,
    QuinnSettings, build_node_cert, derive_participant_spki,
};
use hopak_trust::{Psk, WgSecretKey};
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::time::timeout;

/// Counting global allocator tracking live heap bytes per tunnel configuration.
struct CountingAlloc;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Delegates directly to the system allocator with `layout`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let cur = LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK_BYTES.fetch_max(cur, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: Delegates directly to the system allocator with matching `ptr` and `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

const IPV6_A: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 1);
const IPV6_B: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 2);
const INNER_IP_LEN: usize = 1280;
const HANDSHAKE_RUNS: usize = 25;
const RTT_ROUNDS: usize = 1500;
const BULK_PACKETS: usize = 12_000;
const BULK_WINDOW: usize = 32;

#[derive(Debug, Clone)]
struct BenchReport {
    name: &'static str,
    cert_bytes: usize,
    spki_bytes: usize,
    handshake_wire_bytes: u64,
    handshake_udp_pkts: u64,
    data_overhead_bytes: usize,
    hs_p50_us: u64,
    hs_p95_us: u64,
    rtt_p50_us: u64,
    rtt_p99_us: u64,
    throughput_mbps: f64,
    throughput_kpps: f64,
    roam_us: u64,
    tunnel_heap_kib: f64,
}

/// Transparent bidirectional UDP meter between `side_a` and `side_b` counting outer UDP packets and bytes.
struct UdpMeter {
    listen_for_a: SocketAddr,
    bytes: Arc<AtomicU64>,
    pkts: Arc<AtomicU64>,
    last_pkt_len: Arc<AtomicUsize>,
    task_ab: tokio::task::JoinHandle<()>,
    task_ba: tokio::task::JoinHandle<()>,
}

impl UdpMeter {
    async fn start(real_a: SocketAddr, real_b: SocketAddr) -> Self {
        let sock_for_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("meter A"));
        let sock_for_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("meter B"));
        let listen_for_a = sock_for_a.local_addr().expect("addr A");

        let bytes = Arc::new(AtomicU64::new(0));
        let pkts = Arc::new(AtomicU64::new(0));
        let last_pkt_len = Arc::new(AtomicUsize::new(0));

        let sa_rx = Arc::clone(&sock_for_a);
        let sb_tx = Arc::clone(&sock_for_b);
        let b1 = Arc::clone(&bytes);
        let p1 = Arc::clone(&pkts);
        let l1 = Arc::clone(&last_pkt_len);
        let task_ab = tokio::spawn(async move {
            let mut buf = [0_u8; 2048];
            while let Ok((n, _)) = sa_rx.recv_from(&mut buf).await {
                b1.fetch_add(n as u64, Ordering::Relaxed);
                p1.fetch_add(1, Ordering::Relaxed);
                l1.store(n, Ordering::Relaxed);
                let _ = sb_tx.send_to(&buf[..n], real_b).await;
            }
        });

        let sb_rx = Arc::clone(&sock_for_b);
        let sa_tx = Arc::clone(&sock_for_a);
        let b2 = Arc::clone(&bytes);
        let p2 = Arc::clone(&pkts);
        let l2 = Arc::clone(&last_pkt_len);
        let task_ba = tokio::spawn(async move {
            let mut buf = [0_u8; 2048];
            while let Ok((n, _)) = sb_rx.recv_from(&mut buf).await {
                b2.fetch_add(n as u64, Ordering::Relaxed);
                p2.fetch_add(1, Ordering::Relaxed);
                l2.store(n, Ordering::Relaxed);
                let _ = sa_tx.send_to(&buf[..n], real_a).await;
            }
        });

        Self {
            listen_for_a,
            bytes,
            pkts,
            last_pkt_len,
            task_ab,
            task_ba,
        }
    }

    fn reset(&self) {
        self.bytes.store(0, Ordering::Relaxed);
        self.pkts.store(0, Ordering::Relaxed);
    }

    fn stop(self) {
        self.task_ab.abort();
        self.task_ba.abort();
    }
}

fn make_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, seq: u64, total_len: usize) -> Bytes {
    let payload_len = total_len.saturating_sub(40);
    let mut pkt = Vec::with_capacity(total_len);
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&(payload_len as u16).to_be_bytes());
    pkt.push(59);
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&seq.to_be_bytes());
    if payload_len > 8 {
        pkt.resize(40 + payload_len, 0xA5);
    }
    Bytes::from(pkt)
}

fn seq_of(packet: &[u8]) -> u64 {
    u64::from_be_bytes(packet[40..48].try_into().expect("8-byte seq"))
}

fn percentile_us(samples: &mut [u64], pct: usize) -> u64 {
    samples.sort_unstable();
    let idx = ((samples.len() - 1) * pct) / 100;
    samples[idx]
}

// ---------------------------------------------------------------------------
// Classical WireGuard (`gotatun` 0.10.3 Noise IKpsk2) over OS UDP sockets
// ---------------------------------------------------------------------------

struct WgPeerHarness {
    udp_addr: SocketAddr,
    tx_out: tokio::sync::mpsc::Sender<Bytes>,
    rx_in: tokio::sync::mpsc::Receiver<Bytes>,
    peer_endpoint: Arc<std::sync::Mutex<SocketAddr>>,
    task: tokio::task::JoinHandle<()>,
}

impl WgPeerHarness {
    async fn spawn(
        own_secret_bytes: [u8; 32],
        peer_pub_bytes: [u8; 32],
        psk: [u8; 32],
        initial_peer_addr: SocketAddr,
    ) -> Self {
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("wg udp"));
        let udp_addr = udp.local_addr().expect("wg local_addr");
        let static_priv = x25519::StaticSecret::from(own_secret_bytes);
        let static_pub = x25519::PublicKey::from(&static_priv);
        let peer_pub = x25519::PublicKey::from(peer_pub_bytes);
        let limiter = Arc::new(RateLimiter::new(&static_pub, 10_000));
        let mut tunn = Tunn::new(
            static_priv,
            peer_pub,
            Some(psk),
            None,
            IndexTable::from_os_rng(),
            limiter,
        );
        let mut mtu_watcher = MtuWatcher::new(1420);

        let (tx_out, mut rx_out) = tokio::sync::mpsc::channel::<Bytes>(512);
        let (tx_in, rx_in) = tokio::sync::mpsc::channel::<Bytes>(512);
        let peer_endpoint = Arc::new(std::sync::Mutex::new(initial_peer_addr));
        let ep_ref = Arc::clone(&peer_endpoint);
        let udp_ref = Arc::clone(&udp);

        let task = tokio::spawn(async move {
            let mut net_buf = [0_u8; 2048];
            loop {
                tokio::select! {
                    Some(ip_pkt) = rx_out.recv() => {
                        let dest = *ep_ref.lock().expect("ep lock");
                        let pkt = Packet::<[u8]>::copy_from(ip_pkt.as_ref());
                        if let Some(wg_out) = tunn.handle_outgoing_packet(pkt, None) {
                            let raw: Packet<[u8]> = Packet::from(wg_out);
                            let _ = udp_ref.send_to(raw.as_ref(), dest).await;
                        }
                    }
                    Ok((n, src)) = udp_ref.recv_from(&mut net_buf) => {
                        let Ok(wg_in) = Packet::<[u8]>::copy_from(&net_buf[..n]).try_into_wg() else {
                            continue;
                        };
                        match tunn.handle_incoming_packet(wg_in) {
                            TunnResult::Done | TunnResult::Err(_) => {}
                            TunnResult::WriteToNetwork(resp) => {
                                *ep_ref.lock().expect("ep lock") = src;
                                let raw: Packet<[u8]> = Packet::from(resp);
                                let _ = udp_ref.send_to(raw.as_ref(), src).await;
                                let mut queued_raw = Vec::new();
                                for queued in tunn.get_queued_packets(&mut mtu_watcher) {
                                    let qraw: Packet<[u8]> = Packet::from(queued);
                                    queued_raw.push(Bytes::copy_from_slice(qraw.as_ref()));
                                }
                                for qbytes in queued_raw {
                                    let _ = udp_ref.send_to(&qbytes, src).await;
                                }
                            }
                            TunnResult::WriteToTunnel(dec) => {
                                *ep_ref.lock().expect("ep lock") = src;
                                let _ = tx_in.try_send(Bytes::copy_from_slice(dec.as_ref()));
                            }
                        }
                    }
                    else => break,
                }
            }
        });

        Self {
            udp_addr,
            tx_out,
            rx_in,
            peer_endpoint,
            task,
        }
    }

    fn abort(self) {
        self.task.abort();
    }
}

async fn bench_wireguard() -> BenchReport {
    let sk_a_bytes = [0x11_u8; 32];
    let sk_b_bytes = [0x22_u8; 32];
    let pk_a_bytes = *x25519::PublicKey::from(&x25519::StaticSecret::from(sk_a_bytes)).as_bytes();
    let pk_b_bytes = *x25519::PublicKey::from(&x25519::StaticSecret::from(sk_b_bytes)).as_bytes();
    let psk = [0x33_u8; 32];
    let dummy: SocketAddr = "127.0.0.1:9".parse().expect("dummy");

    // 1. Cold handshake latency across HANDSHAKE_RUNS pairs.
    let mut hs_samples = Vec::with_capacity(HANDSHAKE_RUNS);
    for i in 0..HANDSHAKE_RUNS {
        let b = WgPeerHarness::spawn(sk_b_bytes, pk_a_bytes, psk, dummy).await;
        let mut a = WgPeerHarness::spawn(sk_a_bytes, pk_b_bytes, psk, b.udp_addr).await;
        *b.peer_endpoint.lock().expect("ep") = a.udp_addr;
        let mut b_rx = b.rx_in;

        let pkt = make_ipv6_packet(IPV6_A, IPV6_B, i as u64, INNER_IP_LEN);
        let t0 = Instant::now();
        a.tx_out.send(pkt).await.expect("send");
        let _ = timeout(Duration::from_secs(2), b_rx.recv())
            .await
            .expect("wg hs")
            .expect("pkt");
        hs_samples.push(t0.elapsed().as_micros() as u64);

        a.task.abort();
        b.task.abort();
        let _ = &mut a;
    }

    // 2. Measure exact handshake wire bytes, data overhead, RTT, bulk throughput, roaming, and heap!
    let heap_before = LIVE_BYTES.load(Ordering::Relaxed);
    let mut b = WgPeerHarness::spawn(sk_b_bytes, pk_a_bytes, psk, dummy).await;
    let mut a = WgPeerHarness::spawn(sk_a_bytes, pk_b_bytes, psk, dummy).await;
    let meter = UdpMeter::start(a.udp_addr, b.udp_addr).await;
    *a.peer_endpoint.lock().expect("ep") = meter.listen_for_a;

    // Trigger handshake + 1st 1280B packet through meter.
    let first_pkt = make_ipv6_packet(IPV6_A, IPV6_B, 0, INNER_IP_LEN);
    a.tx_out.send(first_pkt).await.expect("send 0");
    let _ = b.rx_in.recv().await.expect("recv 0");
    tokio::time::sleep(Duration::from_millis(5)).await;
    let total_first_bytes = meter.bytes.load(Ordering::Relaxed);
    let total_first_pkts = meter.pkts.load(Ordering::Relaxed);
    // Send one steady-state 1280B packet to measure pure per-packet encapsulation overhead.
    meter.reset();
    a.tx_out
        .send(make_ipv6_packet(IPV6_A, IPV6_B, 1, INNER_IP_LEN))
        .await
        .expect("send 1");
    let _ = b.rx_in.recv().await.expect("recv 1");
    let steady_wire_len = meter.last_pkt_len.load(Ordering::Relaxed);
    let data_overhead_bytes = steady_wire_len.saturating_sub(INNER_IP_LEN);
    let handshake_wire_bytes = total_first_bytes.saturating_sub(steady_wire_len as u64);
    let handshake_udp_pkts = total_first_pkts.saturating_sub(1);
    let heap_after = LIVE_BYTES.load(Ordering::Relaxed);
    let tunnel_heap_kib = (heap_after.saturating_sub(heap_before)) as f64 / 1024.0;

    // Switch to direct loopback (without meter hop) for fair RTT & throughput measurement.
    *a.peer_endpoint.lock().expect("ep") = b.udp_addr;
    *b.peer_endpoint.lock().expect("ep") = a.udp_addr;
    meter.stop();

    // 3. Steady-state RTT (ping-pong).
    let mut rtt_samples = Vec::with_capacity(RTT_ROUNDS);
    for seq in 0..RTT_ROUNDS {
        let p = make_ipv6_packet(IPV6_A, IPV6_B, seq as u64, INNER_IP_LEN);
        let t0 = Instant::now();
        a.tx_out.send(p).await.expect("ping");
        let got = b.rx_in.recv().await.expect("b recv");
        let pong = make_ipv6_packet(IPV6_B, IPV6_A, seq_of(&got), INNER_IP_LEN);
        b.tx_out.send(pong).await.expect("pong");
        let _ = a.rx_in.recv().await.expect("a recv");
        rtt_samples.push(t0.elapsed().as_micros() as u64);
    }

    // 4. Bulk L3 throughput (pipelined window, bounded drain on unreliable UDP).
    let t_bulk = Instant::now();
    let mut sent = 0_usize;
    let mut recvd = 0_usize;
    while sent < BULK_PACKETS {
        while sent < BULK_PACKETS && sent.saturating_sub(recvd) < BULK_WINDOW {
            let pkt = make_ipv6_packet(IPV6_A, IPV6_B, sent as u64, INNER_IP_LEN);
            if a.tx_out.try_send(pkt).is_ok() {
                sent += 1;
            } else {
                break;
            }
        }
        match timeout(Duration::from_millis(2), b.rx_in.recv()).await {
            Ok(Some(_)) => {
                recvd += 1;
                while b.rx_in.try_recv().is_ok() {
                    recvd += 1;
                }
            }
            Ok(None) => break,
            Err(_) => {
                // Unblock window if a UDP datagram dropped in kernel SO_RCVBUF.
                recvd = sent.saturating_sub(BULK_WINDOW / 2);
            }
        }
    }
    let mut delivered = recvd;
    while let Ok(Some(_)) = timeout(Duration::from_millis(10), b.rx_in.recv()).await {
        delivered += 1;
    }
    let bulk_secs = t_bulk.elapsed().as_secs_f64();
    let total_bits = (delivered.min(BULK_PACKETS) * INNER_IP_LEN * 8) as f64;
    let throughput_mbps = (total_bits / bulk_secs) / 1_000_000.0;
    let throughput_kpps = (delivered.min(BULK_PACKETS) as f64 / bulk_secs) / 1_000.0;

    // 5. Hitless roam latency via new relay socket.
    let roam_meter = UdpMeter::start(a.udp_addr, b.udp_addr).await;
    let t_roam = Instant::now();
    *a.peer_endpoint.lock().expect("ep") = roam_meter.listen_for_a;
    a.tx_out
        .send(make_ipv6_packet(IPV6_A, IPV6_B, 999_999, INNER_IP_LEN))
        .await
        .expect("roam send");
    let got = b.rx_in.recv().await.expect("roam recv");
    b.tx_out
        .send(make_ipv6_packet(IPV6_B, IPV6_A, seq_of(&got), INNER_IP_LEN))
        .await
        .expect("roam reply");
    let _ = a.rx_in.recv().await.expect("roam ack");
    let roam_us = t_roam.elapsed().as_micros() as u64;
    roam_meter.stop();

    a.abort();
    b.abort();

    BenchReport {
        name: "WireGuard (GotaTun X25519 + ChaCha20-Poly1305)",
        cert_bytes: 0,
        spki_bytes: 32,
        handshake_wire_bytes,
        handshake_udp_pkts,
        data_overhead_bytes,
        hs_p50_us: percentile_us(&mut hs_samples, 50),
        hs_p95_us: percentile_us(&mut hs_samples, 95),
        rtt_p50_us: percentile_us(&mut rtt_samples, 50),
        rtt_p99_us: percentile_us(&mut rtt_samples, 99),
        throughput_mbps,
        throughput_kpps,
        roam_us,
        tunnel_heap_kib,
    }
}

// ---------------------------------------------------------------------------
// `hopak-quinn` (`QuinnBackend` PQC mTLS over UDP)
// ---------------------------------------------------------------------------

fn make_quinn_pair_settings(
    mode: CertMode,
    kem: PqKem,
    sig: PqSig,
    cc: CongestionKind,
    sk_a: &WgSecretKey,
    sk_b: &WgSecretKey,
) -> (QuinnSettings, QuinnSettings) {
    let base = QuinnSettings {
        cert_mode: mode,
        pq_kem: kem,
        pq_sig: sig,
        congestion: cc,
        owner_ca: None,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    if mode == CertMode::SelfIssued {
        return (base.clone(), base);
    }
    let signer = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x99; 32]), sig);
    let root = signer.root_ca_cert_der().expect("root CA").to_vec();
    let spki_a = derive_participant_spki(sk_a, sig).expect("spki A");
    let spki_b = derive_participant_spki(sk_b, sig).expect("spki B");
    let cert_a = signer
        .issue_participant_cert(sk_a.public_key(), &spki_a)
        .expect("cert A")
        .to_vec();
    let cert_b = signer
        .issue_participant_cert(sk_b.public_key(), &spki_b)
        .expect("cert B")
        .to_vec();
    let mut sa = base.clone();
    sa.owner_ca = Some(OwnerCaMaterial {
        root_ca_cert_der: root.clone(),
        participant_cert_der: cert_a,
    });
    let mut sb = base;
    sb.owner_ca = Some(OwnerCaMaterial {
        root_ca_cert_der: root,
        participant_cert_der: cert_b,
    });
    (sa, sb)
}

async fn bench_quinn(
    name: &'static str,
    mode: CertMode,
    kem: PqKem,
    sig: PqSig,
    cc: CongestionKind,
) -> BenchReport {
    let sk_a = WgSecretKey::from_bytes(&[0x41; 32]);
    let sk_b = WgSecretKey::from_bytes(&[0x42; 32]);
    let pk_a = sk_a.public_key();
    let pk_b = sk_b.public_key();
    let (template_a, template_b) = make_quinn_pair_settings(mode, kem, sig, cc, &sk_a, &sk_b);

    let bundle_info = build_node_cert(&sk_a, &template_a).expect("bundle info");
    let cert_bytes = bundle_info.cert_der.as_ref().len();
    let spki_bytes = bundle_info.spki_der.len();

    let net_a = IpNet::new(IpAddr::V6(IPV6_A), 128).expect("net A");
    let net_b = IpNet::new(IpAddr::V6(IPV6_B), 128).expect("net B");
    let psk = Some(Psk::from_bytes(&[0x55; 32]));

    // Measure clean steady-state heap delta of one live QuinnBackend pair before churn loops.
    let heap_before = LIVE_BYTES.load(Ordering::Relaxed);
    let (mut mem_a, mem_tap_a) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, template_a.clone()).expect("mem A");
    let (mut mem_b, mut mem_tap_b) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, template_b.clone()).expect("mem B");
    mem_a
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: WgSecretKey::from_bytes(&[0x41; 32]),
            listen_port: 0,
            mtu: 1420,
        })
        .await
        .expect("mem cfg A");
    mem_b
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: WgSecretKey::from_bytes(&[0x42; 32]),
            listen_port: 0,
            mtu: 1420,
        })
        .await
        .expect("mem cfg B");
    let mem_addr_a = mem_a.local_udp_addr().expect("mem addr A");
    let mem_addr_b = mem_b.local_udp_addr().expect("mem addr B");
    mem_a
        .apply(&[PeerOp::Upsert {
            key: pk_b,
            psk: None,
            allowed_ips: vec![net_b],
            keepalive_s: 0,
            initial_endpoint: Some(mem_addr_b),
        }])
        .await
        .expect("mem apply A");
    mem_b
        .apply(&[PeerOp::Upsert {
            key: pk_a,
            psk: None,
            allowed_ips: vec![net_a],
            keepalive_s: 0,
            initial_endpoint: Some(mem_addr_a),
        }])
        .await
        .expect("mem apply B");
    mem_tap_a
        .send_ip(make_ipv6_packet(IPV6_A, IPV6_B, 0, INNER_IP_LEN))
        .await
        .expect("mem send");
    let _ = mem_tap_b.recv_ip().await.expect("mem recv");
    let heap_after = LIVE_BYTES.load(Ordering::Relaxed);
    let tunnel_heap_kib = (heap_after.saturating_sub(heap_before)) as f64 / 1024.0;
    drop((mem_a, mem_b, mem_tap_a, mem_tap_b));

    // 1. Cold lazy-handshake-to-first-packet latency across HANDSHAKE_RUNS pairs.
    let mut hs_samples = Vec::with_capacity(HANDSHAKE_RUNS);
    for i in 0..HANDSHAKE_RUNS {
        let (mut ba, tap_a) =
            QuinnBackend::open_in_memory(DeviceId::Mesh, template_a.clone()).expect("open A");
        let (mut bb, mut tap_b) =
            QuinnBackend::open_in_memory(DeviceId::Mesh, template_b.clone()).expect("open B");
        ba.configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: WgSecretKey::from_bytes(&[0x41; 32]),
            listen_port: 0,
            mtu: 1420,
        })
        .await
        .expect("cfg A");
        bb.configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: WgSecretKey::from_bytes(&[0x42; 32]),
            listen_port: 0,
            mtu: 1420,
        })
        .await
        .expect("cfg B");

        let addr_a = ba.local_udp_addr().expect("addr A");
        let addr_b = bb.local_udp_addr().expect("addr B");
        ba.apply(&[PeerOp::Upsert {
            key: pk_b,
            psk: psk.as_ref().map(|p| Psk::from_bytes(p.expose_bytes())),
            allowed_ips: vec![net_b],
            keepalive_s: 0,
            initial_endpoint: Some(addr_b),
        }])
        .await
        .expect("apply A");
        bb.apply(&[PeerOp::Upsert {
            key: pk_a,
            psk: None,
            allowed_ips: vec![net_a],
            keepalive_s: 0,
            initial_endpoint: Some(addr_a),
        }])
        .await
        .expect("apply B");

        let pkt = make_ipv6_packet(IPV6_A, IPV6_B, i as u64, INNER_IP_LEN);
        let t0 = Instant::now();
        tap_a.send_ip(pkt).await.expect("send");
        let _ = timeout(Duration::from_secs(3), tap_b.recv_ip())
            .await
            .expect("quinn hs")
            .expect("tap B");
        hs_samples.push(t0.elapsed().as_micros() as u64);
    }

    // 2. Live tunnel pair for wire-byte metering, RTT, bulk throughput, and roaming.
    let (mut ba, mut tap_a) = QuinnBackend::open_in_memory(DeviceId::Mesh, template_a).expect("open A");
    let (mut bb, mut tap_b) = QuinnBackend::open_in_memory(DeviceId::Mesh, template_b).expect("open B");
    ba.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: WgSecretKey::from_bytes(&[0x41; 32]),
        listen_port: 0,
        mtu: 1420,
    })
    .await
    .expect("cfg A");
    bb.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: WgSecretKey::from_bytes(&[0x42; 32]),
        listen_port: 0,
        mtu: 1420,
    })
    .await
    .expect("cfg B");

    let addr_a = ba.local_udp_addr().expect("addr A");
    let addr_b = bb.local_udp_addr().expect("addr B");
    let meter = UdpMeter::start(addr_a, addr_b).await;

    ba.apply(&[PeerOp::Upsert {
        key: pk_b,
        psk: None,
        allowed_ips: vec![net_b],
        keepalive_s: 0,
        initial_endpoint: Some(meter.listen_for_a),
    }])
    .await
    .expect("apply A");
    bb.apply(&[PeerOp::Upsert {
        key: pk_a,
        psk: None,
        allowed_ips: vec![net_a],
        keepalive_s: 0,
        initial_endpoint: None,
    }])
    .await
    .expect("apply B");

    tap_a
        .send_ip(make_ipv6_packet(IPV6_A, IPV6_B, 0, INNER_IP_LEN))
        .await
        .expect("send 0");
    let _ = tap_b.recv_ip().await.expect("recv 0");
    // Let trailing QUIC HandshakeDone / final ACK settle before reading handshake wire bytes.
    tokio::time::sleep(Duration::from_millis(35)).await;
    let total_first_bytes = meter.bytes.load(Ordering::Relaxed);
    let total_first_pkts = meter.pkts.load(Ordering::Relaxed);

    meter.reset();
    tap_a
        .send_ip(make_ipv6_packet(IPV6_A, IPV6_B, 1, INNER_IP_LEN))
        .await
        .expect("send 1");
    let _ = tap_b.recv_ip().await.expect("recv 1");
    let steady_wire_len = meter.last_pkt_len.load(Ordering::Relaxed);
    let data_overhead_bytes = steady_wire_len.saturating_sub(INNER_IP_LEN);
    let handshake_wire_bytes = total_first_bytes.saturating_sub(steady_wire_len as u64);
    let handshake_udp_pkts = total_first_pkts.saturating_sub(1);

    // Switch directly to loopback (`SetEndpoint`) so RTT and bulk throughput measure pure backend cost.
    ba.apply(&[PeerOp::SetEndpoint {
        key: pk_b,
        endpoint: addr_b,
    }])
    .await
    .expect("set direct A->B");
    bb.apply(&[PeerOp::SetEndpoint {
        key: pk_a,
        endpoint: addr_a,
    }])
    .await
    .expect("set direct B->A");
    meter.stop();

    // 3. Steady-state RTT (ping-pong, with timeout retry since L3 datagrams are unreliable).
    let mut rtt_samples = Vec::with_capacity(RTT_ROUNDS);
    let mut seq = 10_u64;
    while rtt_samples.len() < RTT_ROUNDS {
        seq += 1;
        let p = make_ipv6_packet(IPV6_A, IPV6_B, seq, INNER_IP_LEN);
        let t0 = Instant::now();
        tap_a.send_ip(p).await.expect("ping");
        let Ok(Some(echo)) = timeout(Duration::from_millis(50), tap_b.recv_ip()).await else {
            continue;
        };
        if seq_of(&echo) != seq {
            continue;
        }
        let pong = make_ipv6_packet(IPV6_B, IPV6_A, seq, INNER_IP_LEN);
        tap_b.send_ip(pong).await.expect("pong");
        let Ok(Some(back)) = timeout(Duration::from_millis(50), tap_a.recv_ip()).await else {
            continue;
        };
        if seq_of(&back) == seq {
            rtt_samples.push(t0.elapsed().as_micros() as u64);
        }
    }

    // 4. Bulk L3 throughput (pipelined window, bounded drain on unreliable UDP).
    let t_bulk = Instant::now();
    let mut sent = 0_usize;
    let mut recvd = 0_usize;
    while sent < BULK_PACKETS {
        while sent < BULK_PACKETS && sent.saturating_sub(recvd) < BULK_WINDOW {
            let pkt = make_ipv6_packet(IPV6_A, IPV6_B, sent as u64, INNER_IP_LEN);
            if tap_a.try_send_ip(pkt).is_ok() {
                sent += 1;
            } else {
                break;
            }
        }
        match timeout(Duration::from_millis(2), tap_b.recv_ip()).await {
            Ok(Some(_)) => {
                recvd += 1;
                while tap_b.try_recv_ip().is_ok() {
                    recvd += 1;
                }
            }
            Ok(None) => break,
            Err(_) => {
                recvd = sent.saturating_sub(BULK_WINDOW / 2);
            }
        }
    }
    let mut delivered = recvd;
    while let Ok(Some(_)) = timeout(Duration::from_millis(10), tap_b.recv_ip()).await {
        delivered += 1;
    }
    let bulk_secs = t_bulk.elapsed().as_secs_f64();
    let total_bits = (delivered.min(BULK_PACKETS) * INNER_IP_LEN * 8) as f64;
    let throughput_mbps = (total_bits / bulk_secs) / 1_000_000.0;
    let throughput_kpps = (delivered.min(BULK_PACKETS) as f64 / bulk_secs) / 1_000.0;

    // 5. Hitless roam (`SetEndpoint` + inbound `C1` roam) round-trip latency.
    let roam_meter = UdpMeter::start(addr_a, addr_b).await;
    let t_roam = Instant::now();
    ba.apply(&[PeerOp::SetEndpoint {
        key: pk_b,
        endpoint: roam_meter.listen_for_a,
    }])
    .await
    .expect("roam set_endpoint");
    tap_a
        .send_ip(make_ipv6_packet(IPV6_A, IPV6_B, 777_777, INNER_IP_LEN))
        .await
        .expect("roam send");
    let got = tap_b.recv_ip().await.expect("roam recv");
    tap_b
        .send_ip(make_ipv6_packet(IPV6_B, IPV6_A, seq_of(&got), INNER_IP_LEN))
        .await
        .expect("roam reply");
    let _ = tap_a.recv_ip().await.expect("roam ack");
    let roam_us = t_roam.elapsed().as_micros() as u64;
    roam_meter.stop();

    BenchReport {
        name,
        cert_bytes,
        spki_bytes,
        handshake_wire_bytes,
        handshake_udp_pkts,
        data_overhead_bytes,
        hs_p50_us: percentile_us(&mut hs_samples, 50),
        hs_p95_us: percentile_us(&mut hs_samples, 95),
        rtt_p50_us: percentile_us(&mut rtt_samples, 50),
        rtt_p99_us: percentile_us(&mut rtt_samples, 99),
        throughput_mbps,
        throughput_kpps,
        roam_us,
        tunnel_heap_kib,
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut reports = Vec::new();
    eprintln!("[1/5] WireGuard...");
    reports.push(bench_wireguard().await);
    eprintln!("[2/5] Quinn Hybrid...");
    reports.push(
        bench_quinn(
            "Quinn (SelfIssued, X25519MLKEM768 + ML-DSA-65, Unconstrained)",
            CertMode::SelfIssued,
            PqKem::X25519MlKem768,
            PqSig::MlDsa65,
            CongestionKind::Unconstrained,
        )
        .await,
    );
    eprintln!("[3/5] Quinn SelfIssued CNSA 2.0...");
    reports.push(
        bench_quinn(
            "Quinn (SelfIssued, CNSA 2.0 MLKEM1024 + ML-DSA-87, Unconstrained)",
            CertMode::SelfIssued,
            PqKem::MlKem1024,
            PqSig::MlDsa87,
            CongestionKind::Unconstrained,
        )
        .await,
    );
    eprintln!("[4/5] Quinn OwnerCa CNSA 2.0 Unconstrained...");
    reports.push(
        bench_quinn(
            "Quinn (OwnerCa, CNSA 2.0 MLKEM1024 + ML-DSA-87, Unconstrained)",
            CertMode::OwnerCa,
            PqKem::MlKem1024,
            PqSig::MlDsa87,
            CongestionKind::Unconstrained,
        )
        .await,
    );
    eprintln!("[5/5] Quinn OwnerCa CNSA 2.0 BBR...");
    reports.push(
        bench_quinn(
            "Quinn (OwnerCa, CNSA 2.0 MLKEM1024 + ML-DSA-87, BBR)",
            CertMode::OwnerCa,
            PqKem::MlKem1024,
            PqSig::MlDsa87,
            CongestionKind::Bbr,
        )
        .await,
    );

    println!(
        "| Mode | Cert / SPKI (B) | Handshake Wire (B / pkts) | Data Overhead (B) | Cold Handshake p50 / p95 (µs) | Ping-Pong RTT p50 / p99 (µs) | Bulk Throughput (Mbps / kpps) | Roam RTT (µs) | Tunnel Pair Heap (KiB) |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|");
    for r in &reports {
        println!(
            "| {} | {} / {} | {} / {} | {} | {} / {} | {} / {} | {:.1} / {:.1} | {} | {:.1} |",
            r.name,
            r.cert_bytes,
            r.spki_bytes,
            r.handshake_wire_bytes,
            r.handshake_udp_pkts,
            r.data_overhead_bytes,
            r.hs_p50_us,
            r.hs_p95_us,
            r.rtt_p50_us,
            r.rtt_p99_us,
            r.throughput_mbps,
            r.throughput_kpps,
            r.roam_us,
            r.tunnel_heap_kib,
        );
    }

    let peak_mib = PEAK_BYTES.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
    let summary_json = json!({
        "inner_ip_bytes": INNER_IP_LEN,
        "handshake_runs": HANDSHAKE_RUNS,
        "rtt_rounds": RTT_ROUNDS,
        "bulk_packets": BULK_PACKETS,
        "peak_process_heap_mib": peak_mib,
        "modes": reports.iter().map(|r| json!({
            "name": r.name,
            "cert_bytes": r.cert_bytes,
            "spki_bytes": r.spki_bytes,
            "handshake_wire_bytes": r.handshake_wire_bytes,
            "handshake_udp_pkts": r.handshake_udp_pkts,
            "data_overhead_bytes": r.data_overhead_bytes,
            "hs_p50_us": r.hs_p50_us,
            "hs_p95_us": r.hs_p95_us,
            "rtt_p50_us": r.rtt_p50_us,
            "rtt_p99_us": r.rtt_p99_us,
            "throughput_mbps": r.throughput_mbps,
            "throughput_kpps": r.throughput_kpps,
            "roam_us": r.roam_us,
            "tunnel_heap_kib": r.tunnel_heap_kib,
        })).collect::<Vec<_>>(),
    });
    println!(
        "\nJSON_SUMMARY={}",
        serde_json::to_string_pretty(&summary_json).expect("json")
    );
}
