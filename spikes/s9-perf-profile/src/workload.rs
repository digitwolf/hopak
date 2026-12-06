//! Sustained bidirectional CNSA 2.0 `QuinnBackend` bulk data-plane workload for profiling.
//!
//! Drives both `peer -> hub` and `hub -> peer` simultaneously over real loopback UDP sockets with
//! `ML-KEM-1024 + ML-DSA-87`, `PeerMuxSocket` (`sendmmsg`/`recvmsg` + outer AES-256-GMAC stealth),
//! `FastDropCache`, and inner L3 IPv6 packet framing so CPU and memory profilers capture true
//! steady-state production hot paths.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hopak_core::{DeviceId, DeviceSpec, IpNet, PeerOp, WgBackend};
use hopak_quinn::{
    CertMode, CongestionKind, DEFAULT_DEFENSE_CHANNEL_CAPACITY, DEFAULT_FAST_DROP_CAP, DefenseTelemetry,
    FastDropCache, PacketTap, PqKem, PqSig, QuicIdentitySeed, QuinnBackend, QuinnSettings,
    TcpFallbackSettings,
};
use hopak_trust::WgSecretKey;
use tokio::time::timeout;

use crate::cpu_sampler::{
    DEFAULT_SAMPLE_INTERVAL_US, drain_cpu_samples, start_cpu_sampling, stop_cpu_sampling,
};
use crate::mem_profiler::{
    HeapSnapshot, SIZE_BUCKET_COUNT, drain_mem_samples, reset_heap_window, snapshot_heap,
    start_mem_stack_sampling, stop_mem_sampling,
};

const INNER_HUB_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 1);
const INNER_PEER_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 2);
/// Realistic inner L3 IPv6 packet size fitting comfortably inside 1420 MTU + QUIC datagram framing.
const INNER_PKT_LEN: usize = 1280;
/// In-flight packet window per direction keeping `PeerMuxSocket` `sendmmsg` batching saturated.
const PIPELINE_WINDOW: usize = 48;

/// Raw profiling capture returned from one sustained bidirectional CNSA 2.0 transfer run.
pub(crate) struct ProfileRunOutput {
    pub(crate) duration_s: f64,
    pub(crate) packet_len: usize,
    pub(crate) tx_packets_peer_to_hub: u64,
    pub(crate) rx_packets_peer_to_hub: u64,
    pub(crate) tx_packets_hub_to_peer: u64,
    pub(crate) rx_packets_hub_to_peer: u64,
    pub(crate) total_delivered_packets: u64,
    pub(crate) total_delivered_bytes: u64,
    pub(crate) bidir_goodput_mbps: f64,
    pub(crate) bidir_kpps: f64,
    pub(crate) idle_heap_bytes: usize,
    pub(crate) peak_heap_bytes: usize,
    pub(crate) post_steady_retained_bytes: usize,
    pub(crate) post_teardown_retained_bytes: usize,
    pub(crate) window_alloc_count: u64,
    pub(crate) window_dealloc_count: u64,
    pub(crate) window_realloc_count: u64,
    pub(crate) window_alloc_bytes: u64,
    pub(crate) window_dealloc_bytes: u64,
    pub(crate) allocs_per_packet: f64,
    pub(crate) bytes_alloc_per_packet: f64,
    pub(crate) bucket_counts: [u64; SIZE_BUCKET_COUNT],
    pub(crate) bucket_bytes: [u64; SIZE_BUCKET_COUNT],
    pub(crate) cpu_signals_total: u64,
    pub(crate) cpu_samples_dropped: u64,
    pub(crate) mem_samples_dropped: u64,
    pub(crate) cpu_samples: Vec<(u64, Vec<usize>)>,
    pub(crate) mem_samples: Vec<(u64, Vec<usize>)>,
}

struct ConnectedPair {
    hub: QuinnBackend,
    peer: QuinnBackend,
    tap_hub: PacketTap,
    tap_peer: PacketTap,
}

fn make_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, seq: u64, total_len: usize) -> Bytes {
    let payload_len = total_len.saturating_sub(40);
    let mut buf = vec![0_u8; total_len.max(48)];
    if let Some(hdr) = buf.get_mut(..40) {
        if let Some(b0) = hdr.get_mut(0) {
            *b0 = 0x60;
        }
        let plen_u16 = u16::try_from(payload_len).unwrap_or(0);
        if let Some(pl) = hdr.get_mut(4..6) {
            pl.copy_from_slice(&plen_u16.to_be_bytes());
        }
        if let Some(nh) = hdr.get_mut(6) {
            *nh = 17;
        }
        if let Some(hl) = hdr.get_mut(7) {
            *hl = 64;
        }
        if let Some(s) = hdr.get_mut(8..24) {
            s.copy_from_slice(&src.octets());
        }
        if let Some(d) = hdr.get_mut(24..40) {
            d.copy_from_slice(&dst.octets());
        }
    }
    if let Some(seq_dst) = buf.get_mut(40..48) {
        seq_dst.copy_from_slice(&seq.to_be_bytes());
    }
    Bytes::from(buf)
}

fn cnsa_settings() -> QuinnSettings {
    QuinnSettings {
        cert_mode: CertMode::SelfIssued,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        congestion: CongestionKind::Unconstrained,
        owner_ca: None,
        owner_ca_crls: Vec::new(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        tcp_fallback: TcpFallbackSettings::default(),
        allow_unpinned_self_issued_tofu: false,
    }
}

fn pin_mutual_spkis(
    hub: &mut QuinnBackend,
    pk_hub: hopak_proto::WgPublicKey,
    peer: &mut QuinnBackend,
    pk_peer: hopak_proto::WgPublicKey,
) -> Result<(), String> {
    let hub_spki = hub
        .local_spki_commit()
        .ok_or_else(|| "hub local_spki_commit missing".to_owned())?;
    let peer_spki = peer
        .local_spki_commit()
        .ok_or_else(|| "peer local_spki_commit missing".to_owned())?;
    hub.pin_peer_spki(pk_peer, peer_spki);
    peer.pin_peer_spki(pk_hub, hub_spki);
    Ok(())
}

async fn setup_and_warmup_pair() -> Result<ConnectedPair, String> {
    let sk_hub = WgSecretKey::from_bytes(&[0x61; 32]);
    let sk_peer = WgSecretKey::from_bytes(&[0x62; 32]);
    let pk_hub = sk_hub.public_key();
    let pk_peer = sk_peer.public_key();

    let (telemetry, _rx_defense) = DefenseTelemetry::channel(DEFAULT_DEFENSE_CHANNEL_CAPACITY);
    let fast_drop = FastDropCache::with_capacity(DEFAULT_FAST_DROP_CAP);

    let (mut hub, mut tap_hub) = QuinnBackend::open_in_memory(DeviceId::Mesh, cnsa_settings())
        .map_err(|e| format!("open hub: {e}"))?;
    hub = hub
        .with_identity_seed(QuicIdentitySeed::from_bytes(&[0x71; 32]))
        .with_fast_drop_cache(fast_drop)
        .with_defense_channel(telemetry);

    let (mut peer, mut tap_peer) = QuinnBackend::open_in_memory(DeviceId::Mesh, cnsa_settings())
        .map_err(|e| format!("open peer: {e}"))?;
    peer = peer.with_identity_seed(QuicIdentitySeed::from_bytes(&[0x72; 32]));

    hub.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: sk_hub,
        listen_port: 0,
        mtu: 1420,
    })
    .await
    .map_err(|e| format!("configure hub: {e}"))?;
    peer.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: sk_peer,
        listen_port: 0,
        mtu: 1420,
    })
    .await
    .map_err(|e| format!("configure peer: {e}"))?;

    pin_mutual_spkis(&mut hub, pk_hub, &mut peer, pk_peer)?;

    let hub_addr = hub
        .local_udp_addr()
        .ok_or_else(|| "hub local_udp_addr missing".to_owned())?;
    let peer_addr = peer
        .local_udp_addr()
        .ok_or_else(|| "peer local_udp_addr missing".to_owned())?;

    let net_hub = IpNet::new(IpAddr::V6(INNER_HUB_V6), 128).map_err(|e| format!("net_hub: {e}"))?;
    let net_peer = IpNet::new(IpAddr::V6(INNER_PEER_V6), 128).map_err(|e| format!("net_peer: {e}"))?;

    hub.apply(&[PeerOp::Upsert {
        key: pk_peer,
        psk: None,
        allowed_ips: vec![net_peer],
        keepalive_s: 0,
        initial_endpoint: Some(peer_addr),
    }])
    .await
    .map_err(|e| format!("hub apply: {e}"))?;
    peer.apply(&[PeerOp::Upsert {
        key: pk_hub,
        psk: None,
        allowed_ips: vec![net_hub],
        keepalive_s: 0,
        initial_endpoint: Some(hub_addr),
    }])
    .await
    .map_err(|e| format!("peer apply: {e}"))?;

    tap_peer
        .send_ip(make_ipv6_packet(INNER_PEER_V6, INNER_HUB_V6, 1, 512))
        .await
        .map_err(|e| format!("handshake send: {e}"))?;
    let _ = timeout(Duration::from_secs(5), tap_hub.recv_ip())
        .await
        .map_err(|_| "CNSA 2.0 handshake timed out".to_owned())?
        .ok_or_else(|| "hub tap closed during handshake".to_owned())?;

    for i in 0_u64..128 {
        let _ = tap_peer
            .send_ip(make_ipv6_packet(
                INNER_PEER_V6,
                INNER_HUB_V6,
                10 + i,
                INNER_PKT_LEN,
            ))
            .await;
        let _ = tap_hub
            .send_ip(make_ipv6_packet(
                INNER_HUB_V6,
                INNER_PEER_V6,
                10 + i,
                INNER_PKT_LEN,
            ))
            .await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    while tap_hub.try_recv_ip().is_ok() {}
    while tap_peer.try_recv_ip().is_ok() {}

    Ok(ConnectedPair {
        hub,
        peer,
        tap_hub,
        tap_peer,
    })
}

fn spawn_tap_driver(
    mut tap: PacketTap,
    tx_pkt: Bytes,
    stop: Arc<AtomicBool>,
    tx_counter: Arc<AtomicU64>,
    rx_counter: Arc<AtomicU64>,
) -> tokio::task::JoinHandle<PacketTap> {
    tokio::spawn(async move {
        let mut local_tx = 0_u64;
        let mut local_rx = 0_u64;
        while !stop.load(Ordering::Relaxed) {
            let mut pushed = 0_usize;
            while pushed < PIPELINE_WINDOW {
                if tap.try_send_ip(tx_pkt.clone()).is_ok() {
                    local_tx = local_tx.saturating_add(1);
                    pushed += 1;
                } else {
                    break;
                }
            }
            let mut drained = 0_usize;
            while drained < PIPELINE_WINDOW.saturating_mul(2) && tap.try_recv_ip().is_ok() {
                local_rx = local_rx.saturating_add(1);
                drained += 1;
            }
            if pushed == 0 && drained == 0 {
                if let Ok(Some(_)) = timeout(Duration::from_millis(1), tap.recv_ip()).await {
                    local_rx = local_rx.saturating_add(1);
                }
            } else {
                tokio::task::yield_now().await;
            }
        }
        while tap.try_recv_ip().is_ok() {
            local_rx = local_rx.saturating_add(1);
        }
        tx_counter.store(local_tx, Ordering::Relaxed);
        rx_counter.store(local_rx, Ordering::Relaxed);
        tap
    })
}

async fn run_mem_stack_phase(
    tap_peer: PacketTap,
    tap_hub: PacketTap,
    pkt_p2h: Bytes,
    pkt_h2p: Bytes,
) -> Result<(PacketTap, PacketTap), String> {
    let stop = Arc::new(AtomicBool::new(false));
    start_mem_stack_sampling();
    let t_peer = spawn_tap_driver(
        tap_peer,
        pkt_p2h,
        Arc::clone(&stop),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    );
    let t_hub = spawn_tap_driver(
        tap_hub,
        pkt_h2p,
        Arc::clone(&stop),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    stop.store(true, Ordering::Relaxed);
    stop_mem_sampling();
    let mut peer_done = t_peer.await.map_err(|e| format!("join mem peer: {e}"))?;
    let mut hub_done = t_hub.await.map_err(|e| format!("join mem hub: {e}"))?;
    while peer_done.try_recv_ip().is_ok() {}
    while hub_done.try_recv_ip().is_ok() {}
    Ok((peer_done, hub_done))
}

/// Runs sustained bidirectional bulk transfer over a real CNSA 2.0 `QuinnBackend` pair while
/// capturing both `SIGPROF` CPU call stacks and global-allocator memory call stacks.
pub(crate) async fn run_profiled_workload(duration: Duration) -> Result<ProfileRunOutput, String> {
    let mut pair = setup_and_warmup_pair().await?;
    let pkt_p2h = make_ipv6_packet(INNER_PEER_V6, INNER_HUB_V6, 0xCAFE_0001, INNER_PKT_LEN);
    let pkt_h2p = make_ipv6_packet(INNER_HUB_V6, INNER_PEER_V6, 0xCAFE_0002, INNER_PKT_LEN);
    let idle_snap: HeapSnapshot = snapshot_heap();

    // Phase 1: Pure SIGPROF CPU sampling + exact lock-free heap counters (no alloc stack walks).
    reset_heap_window();
    start_cpu_sampling(DEFAULT_SAMPLE_INTERVAL_US)?;

    let stop = Arc::new(AtomicBool::new(false));
    let tx_p2h = Arc::new(AtomicU64::new(0));
    let rx_p2h = Arc::new(AtomicU64::new(0));
    let tx_h2p = Arc::new(AtomicU64::new(0));
    let rx_h2p = Arc::new(AtomicU64::new(0));

    let t_start = Instant::now();
    let task_peer = spawn_tap_driver(
        pair.tap_peer,
        pkt_p2h.clone(),
        Arc::clone(&stop),
        Arc::clone(&tx_p2h),
        Arc::clone(&rx_h2p),
    );
    let task_hub = spawn_tap_driver(
        pair.tap_hub,
        pkt_h2p.clone(),
        Arc::clone(&stop),
        Arc::clone(&tx_h2p),
        Arc::clone(&rx_p2h),
    );

    tokio::time::sleep(duration).await;
    stop.store(true, Ordering::Relaxed);
    stop_cpu_sampling();
    let window_snap = snapshot_heap();
    let elapsed_s = t_start.elapsed().as_secs_f64().max(1e-9);

    let mut tap_peer_back = task_peer.await.map_err(|e| format!("join task_peer: {e}"))?;
    let mut tap_hub_back = task_hub.await.map_err(|e| format!("join task_hub: {e}"))?;

    tokio::time::sleep(Duration::from_millis(120)).await;
    while tap_peer_back.try_recv_ip().is_ok() {}
    while tap_hub_back.try_recv_ip().is_ok() {}
    let post_steady_snap = snapshot_heap();

    // Phase 2: Dedicated allocation call-stack sampling (SIGPROF off, zero mutual bias).
    let (tap_peer_done, tap_hub_done) =
        run_mem_stack_phase(tap_peer_back, tap_hub_back, pkt_p2h, pkt_h2p).await?;
    drop(tap_peer_done);
    drop(tap_hub_done);
    pair.peer.close().await;
    pair.hub.close().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let post_teardown_snap = snapshot_heap();

    let (raw_cpu_samples, cpu_signals_total, cpu_samples_dropped) = drain_cpu_samples();
    let (mem_samples, mem_samples_dropped) = drain_mem_samples();

    let tx_p2h_val = tx_p2h.load(Ordering::Relaxed);
    let rx_p2h_val = rx_p2h.load(Ordering::Relaxed);
    let tx_h2p_val = tx_h2p.load(Ordering::Relaxed);
    let rx_h2p_val = rx_h2p.load(Ordering::Relaxed);
    let total_delivered_packets = rx_p2h_val.saturating_add(rx_h2p_val);
    let total_delivered_bytes =
        total_delivered_packets.saturating_mul(u64::try_from(INNER_PKT_LEN).unwrap_or(1280));
    let bidir_goodput_mbps = ((total_delivered_bytes as f64) * 8.0 / elapsed_s) / 1_000_000.0;
    let bidir_kpps = (total_delivered_packets as f64 / elapsed_s) / 1_000.0;
    let denom = total_delivered_packets.max(1) as f64;

    Ok(ProfileRunOutput {
        duration_s: elapsed_s,
        packet_len: INNER_PKT_LEN,
        tx_packets_peer_to_hub: tx_p2h_val,
        rx_packets_peer_to_hub: rx_p2h_val,
        tx_packets_hub_to_peer: tx_h2p_val,
        rx_packets_hub_to_peer: rx_h2p_val,
        total_delivered_packets,
        total_delivered_bytes,
        bidir_goodput_mbps,
        bidir_kpps,
        idle_heap_bytes: idle_snap.live_bytes,
        peak_heap_bytes: window_snap.peak_bytes,
        post_steady_retained_bytes: post_steady_snap.live_bytes,
        post_teardown_retained_bytes: post_teardown_snap.live_bytes,
        window_alloc_count: window_snap.alloc_count,
        window_dealloc_count: window_snap.dealloc_count,
        window_realloc_count: window_snap.realloc_count,
        window_alloc_bytes: window_snap.cumulative_alloc_bytes,
        window_dealloc_bytes: window_snap.cumulative_dealloc_bytes,
        allocs_per_packet: window_snap.alloc_count as f64 / denom,
        bytes_alloc_per_packet: window_snap.cumulative_alloc_bytes as f64 / denom,
        bucket_counts: window_snap.bucket_counts,
        bucket_bytes: window_snap.bucket_bytes,
        cpu_signals_total,
        cpu_samples_dropped,
        mem_samples_dropped,
        cpu_samples: raw_cpu_samples.into_iter().map(|s| (1_u64, s)).collect(),
        mem_samples,
    })
}
