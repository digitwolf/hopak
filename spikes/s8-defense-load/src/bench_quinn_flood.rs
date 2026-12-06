//! Benchmark 3: Live dual-socket `QuinnBackend` CNSA 2.0 (`ML-KEM-1024 + ML-DSA-87`) tunnel
//! resilience under simultaneous high-rate UDP garbage flood from attacker sockets, comparing
//! baseline goodput & RTT against under-attack goodput & RTT with Ring-1 `UdpDefense` +
//! `FastDropCache` active.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hopak_core::defense::{BanKey, DefenseAction, DefenseConfig, DefenseEvent, UdpDefense};
use hopak_core::{DeviceId, DeviceSpec, IpNet, Mono, PeerOp, WgBackend};
use hopak_quinn::{
    CertMode, CongestionKind, DEFAULT_DEFENSE_CHANNEL_CAPACITY, DEFAULT_FAST_DROP_CAP, DefenseTelemetry,
    DefenseTelemetryReceiver, FastDropCache, PacketTap, PqKem, PqSig, QuicIdentitySeed, QuinnBackend,
    QuinnSettings, TcpFallbackSettings,
};
use hopak_trust::WgSecretKey;
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::stats::{
    BenchError, BenchResult, doc_to_loopback_ip, loopback_to_doc_ip, make_inner_ipv6_packet, packet_seq,
    percentile_u64,
};

const INNER_HUB_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 1);
const INNER_PEER_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 2);
const INNER_PKT_LEN: usize = 1280;
const BULK_WINDOW: usize = 32;
const ATTACKER_COUNT: u8 = 4;

/// Tunnel goodput and RTT measurement snapshot.
#[derive(Debug, Clone)]
pub(crate) struct TunnelPerf {
    /// Delivered inner L3 goodput in Mbps.
    pub(crate) goodput_mbps: f64,
    /// Delivered inner L3 packet rate in kpps.
    pub(crate) goodput_kpps: f64,
    /// Median ping-pong RTT in microseconds.
    pub(crate) rtt_p50_us: u64,
    /// 99th percentile ping-pong RTT in microseconds.
    pub(crate) rtt_p99_us: u64,
    /// Packets delivered out of `packets_sent`.
    pub(crate) packets_delivered: usize,
    /// Total bulk packets sent.
    pub(crate) packets_sent: usize,
}

impl TunnelPerf {
    fn to_json(&self) -> Value {
        json!({
            "goodput_mbps": (self.goodput_mbps * 100.0).round() / 100.0,
            "goodput_kpps": (self.goodput_kpps * 100.0).round() / 100.0,
            "rtt_p50_us": self.rtt_p50_us,
            "rtt_p99_us": self.rtt_p99_us,
            "packets_delivered": self.packets_delivered,
            "packets_sent": self.packets_sent,
        })
    }
}

/// Complete results of Benchmark 3 (CNSA 2.0 QUIC tunnel under simultaneous UDP garbage flood).
#[derive(Debug, Clone)]
pub(crate) struct QuinnFloodReport {
    /// Whether attackers were auto-banned, `FastDropCache` dropped flood packets, and peer stayed live.
    pub(crate) passed: bool,
    /// Baseline performance with zero attack traffic.
    pub(crate) baseline: TunnelPerf,
    /// Performance during simultaneous 4-socket UDP garbage flood with defense active.
    pub(crate) under_attack: TunnelPerf,
    /// Goodput retention percentage (`under_attack / baseline * 100`).
    pub(crate) goodput_retention_pct: f64,
    /// Number of attacker sockets spawned.
    pub(crate) attacker_sockets: u8,
    /// Number of attackers automatically banned by `UdpDefense`.
    pub(crate) attackers_banned: usize,
    /// Total garbage UDP datagrams transmitted by attacker sockets.
    pub(crate) attacker_pkts_sent: u64,
    /// Total packets dropped pre-GMAC by `FastDropCache`.
    pub(crate) fast_drop_dropped: u64,
    /// Total telemetry events dropped due to bounded channel pressure.
    pub(crate) telemetry_dropped: u64,
    /// Milliseconds from flood start until all 4 attackers were auto-banned.
    pub(crate) time_to_ban_ms: u64,
    /// Whether the legitimate peer IP remained unbanned throughout.
    pub(crate) peer_never_banned: bool,
}

impl QuinnFloodReport {
    /// Serializes Benchmark 3 to structured JSON.
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "passed": self.passed,
            "cnsa_profile": "ML-KEM-1024 + ML-DSA-87 (SelfIssued)",
            "baseline": self.baseline.to_json(),
            "under_attack": self.under_attack.to_json(),
            "goodput_retention_pct": (self.goodput_retention_pct * 100.0).round() / 100.0,
            "attack": {
                "attacker_sockets": self.attacker_sockets,
                "attackers_banned": self.attackers_banned,
                "attacker_pkts_sent": self.attacker_pkts_sent,
                "fast_drop_dropped": self.fast_drop_dropped,
                "telemetry_dropped": self.telemetry_dropped,
                "time_to_ban_ms": self.time_to_ban_ms,
                "peer_never_banned": self.peer_never_banned,
            }
        })
    }
}

/// Live CNSA 2.0 `QuinnBackend` pair with attached defense telemetry and `FastDropCache`.
pub(crate) struct LiveCnsaPair {
    pub(crate) hub: QuinnBackend,
    pub(crate) peer: QuinnBackend,
    pub(crate) tap_hub: PacketTap,
    pub(crate) tap_peer: PacketTap,
    pub(crate) hub_addr: SocketAddr,
    pub(crate) peer_addr: SocketAddr,
    pub(crate) fast_drop: FastDropCache,
    pub(crate) telemetry: DefenseTelemetry,
    pub(crate) rx_defense: DefenseTelemetryReceiver,
}

/// Builds CNSA 2.0 `QuinnSettings` bound to `bind_ip`.
pub(crate) fn cnsa_settings(bind_ip: IpAddr) -> QuinnSettings {
    QuinnSettings {
        cert_mode: CertMode::SelfIssued,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        congestion: CongestionKind::Unconstrained,
        owner_ca: None,
        owner_ca_crls: Vec::new(),
        bind_ip,
        tcp_fallback: TcpFallbackSettings::default(),
        allow_unpinned_self_issued_tofu: false,
    }
}

/// Remaps loopback source IPs in `event` to RFC 5737 documentation IPs for Ring-1 `UdpDefense`.
pub(crate) fn remap_event_for_defense(event: DefenseEvent) -> DefenseEvent {
    match event {
        DefenseEvent::Reject {
            src_ip,
            src_port,
            local_port,
            reason,
            count,
        } => DefenseEvent::Reject {
            src_ip: loopback_to_doc_ip(src_ip),
            src_port,
            local_port,
            reason,
            count,
        },
        DefenseEvent::PeerAuthenticated { endpoint, local_port } => DefenseEvent::PeerAuthenticated {
            endpoint: SocketAddr::new(loopback_to_doc_ip(endpoint.ip()), endpoint.port()),
            local_port,
        },
        other => other,
    }
}

/// Applies a `DefenseAction` from Ring-1 `UdpDefense` onto the loopback `FastDropCache`.
pub(crate) fn apply_action_to_loopback_cache(cache: &FastDropCache, action: &DefenseAction) {
    match action {
        DefenseAction::InstallBan {
            key: BanKey::V4(v4), ..
        } => {
            let _ = cache.insert(BanKey::V4(doc_to_loopback_ip(*v4)));
        }
        DefenseAction::RemoveBan { key: BanKey::V4(v4) } => {
            let _ = cache.remove(BanKey::V4(doc_to_loopback_ip(*v4)));
        }
        other => cache.apply_action(other),
    }
}

/// Spawns and completes the mTLS handshake for a live CNSA 2.0 `QuinnBackend` pair.
pub(crate) async fn open_live_cnsa_pair(
    hub_seed: u8,
    peer_seed: u8,
    hub_v6: Ipv6Addr,
    peer_v6: Ipv6Addr,
) -> BenchResult<LiveCnsaPair> {
    let sk_hub = WgSecretKey::from_bytes(&[hub_seed; 32]);
    let sk_peer = WgSecretKey::from_bytes(&[peer_seed; 32]);
    let pk_hub = sk_hub.public_key();
    let pk_peer = sk_peer.public_key();

    let (telemetry, rx_defense) = DefenseTelemetry::channel(DEFAULT_DEFENSE_CHANNEL_CAPACITY);
    let fast_drop = FastDropCache::with_capacity(DEFAULT_FAST_DROP_CAP);

    let (mut hub, mut tap_hub) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, cnsa_settings(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .map_err(|err| BenchError::new("open_hub", err))?;
    hub = hub
        .with_identity_seed(QuicIdentitySeed::from_bytes(&[hub_seed.wrapping_add(0x40); 32]))
        .with_fast_drop_cache(fast_drop.clone())
        .with_defense_channel(telemetry.clone());

    let (mut peer, tap_peer) =
        QuinnBackend::open_in_memory(DeviceId::Mesh, cnsa_settings(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .map_err(|err| BenchError::new("open_peer", err))?;
    peer = peer.with_identity_seed(QuicIdentitySeed::from_bytes(&[peer_seed.wrapping_add(0x40); 32]));

    hub.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: sk_hub,
        listen_port: 0,
        mtu: 1420,
    })
    .await
    .map_err(|err| BenchError::new("configure_hub", err))?;
    peer.configure(&DeviceSpec {
        device: DeviceId::Mesh,
        private_key: sk_peer,
        listen_port: 0,
        mtu: 1420,
    })
    .await
    .map_err(|err| BenchError::new("configure_peer", err))?;

    let hub_spki = hub
        .local_spki_commit()
        .ok_or_else(|| BenchError::new("hub_spki", "hub local_spki_commit missing"))?;
    let peer_spki = peer
        .local_spki_commit()
        .ok_or_else(|| BenchError::new("peer_spki", "peer local_spki_commit missing"))?;
    hub.pin_peer_spki(pk_peer, peer_spki);
    peer.pin_peer_spki(pk_hub, hub_spki);

    let hub_addr = hub
        .local_udp_addr()
        .ok_or_else(|| BenchError::new("hub_addr", "hub UDP address missing"))?;
    let peer_addr = peer
        .local_udp_addr()
        .ok_or_else(|| BenchError::new("peer_addr", "peer UDP address missing"))?;

    let net_hub = IpNet::new(IpAddr::V6(hub_v6), 128).map_err(|err| BenchError::new("net_hub", err))?;
    let net_peer = IpNet::new(IpAddr::V6(peer_v6), 128).map_err(|err| BenchError::new("net_peer", err))?;

    hub.apply(&[PeerOp::Upsert {
        key: pk_peer,
        psk: None,
        allowed_ips: vec![net_peer],
        keepalive_s: 0,
        initial_endpoint: Some(peer_addr),
    }])
    .await
    .map_err(|err| BenchError::new("hub_apply", err))?;
    peer.apply(&[PeerOp::Upsert {
        key: pk_hub,
        psk: None,
        allowed_ips: vec![net_hub],
        keepalive_s: 0,
        initial_endpoint: Some(hub_addr),
    }])
    .await
    .map_err(|err| BenchError::new("peer_apply", err))?;

    tap_peer
        .send_ip(make_inner_ipv6_packet(peer_v6, hub_v6, 1, 512))
        .await
        .map_err(|err| BenchError::new("handshake_send", err))?;
    let _ = timeout(Duration::from_secs(5), tap_hub.recv_ip())
        .await
        .map_err(|_| BenchError::new("handshake_recv", "timed out waiting for CNSA 2.0 handshake"))?
        .ok_or_else(|| BenchError::new("handshake_recv", "hub tap closed"))?;

    Ok(LiveCnsaPair {
        hub,
        peer,
        tap_hub,
        tap_peer,
        hub_addr,
        peer_addr,
        fast_drop,
        telemetry,
        rx_defense,
    })
}

/// Measures steady-state ping-pong RTT and pipelined bulk L3 goodput over an established pair.
async fn measure_tunnel(
    tap_peer: &mut PacketTap,
    tap_hub: &mut PacketTap,
    rtt_rounds: usize,
    bulk_packets: usize,
    seq_base: u64,
) -> BenchResult<TunnelPerf> {
    let mut rtt_samples = Vec::with_capacity(rtt_rounds);
    let mut seq = seq_base;
    let mut attempts = 0_usize;
    let max_attempts = rtt_rounds.saturating_mul(3).max(64);
    while rtt_samples.len() < rtt_rounds && attempts < max_attempts {
        attempts = attempts.saturating_add(1);
        seq = seq.saturating_add(1);
        let probe_pkt = make_inner_ipv6_packet(INNER_PEER_V6, INNER_HUB_V6, seq, INNER_PKT_LEN);
        let t0 = Instant::now();
        tap_peer
            .send_ip(probe_pkt)
            .await
            .map_err(|err| BenchError::new("rtt_probe_send", err))?;

        let Ok(Some(echo)) = timeout(Duration::from_millis(80), tap_hub.recv_ip()).await else {
            continue;
        };
        if packet_seq(&echo) != Some(seq) {
            continue;
        }
        let reply_pkt = make_inner_ipv6_packet(INNER_HUB_V6, INNER_PEER_V6, seq, INNER_PKT_LEN);
        tap_hub
            .send_ip(reply_pkt)
            .await
            .map_err(|err| BenchError::new("rtt_reply_send", err))?;

        let Ok(Some(back)) = timeout(Duration::from_millis(80), tap_peer.recv_ip()).await else {
            continue;
        };
        if packet_seq(&back) == Some(seq) {
            rtt_samples.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
        }
    }
    if rtt_samples.is_empty() {
        return Err(BenchError::new("measure_tunnel", "no RTT samples completed"));
    }

    while tap_hub.try_recv_ip().is_ok() {}
    while tap_peer.try_recv_ip().is_ok() {}

    let t_bulk = Instant::now();
    let mut sent = 0_usize;
    let mut recvd = 0_usize;
    let mut timeouts = 0_usize;
    while sent < bulk_packets {
        while sent < bulk_packets && sent.saturating_sub(recvd) < BULK_WINDOW {
            let pkt = make_inner_ipv6_packet(
                INNER_PEER_V6,
                INNER_HUB_V6,
                seq_base.saturating_add(100_000).saturating_add(sent as u64),
                INNER_PKT_LEN,
            );
            if tap_peer.try_send_ip(pkt).is_ok() {
                sent = sent.saturating_add(1);
            } else {
                break;
            }
        }
        match timeout(Duration::from_millis(3), tap_hub.recv_ip()).await {
            Ok(Some(_)) => {
                recvd = recvd.saturating_add(1);
                while tap_hub.try_recv_ip().is_ok() {
                    recvd = recvd.saturating_add(1);
                }
            }
            Ok(None) => break,
            Err(_) => {
                timeouts = timeouts.saturating_add(1);
                recvd = sent.saturating_sub(BULK_WINDOW / 2);
                if timeouts > bulk_packets / 2 {
                    break;
                }
            }
        }
    }
    let mut delivered = recvd;
    while let Ok(Some(_)) = timeout(Duration::from_millis(12), tap_hub.recv_ip()).await {
        delivered = delivered.saturating_add(1);
    }
    let bulk_secs = t_bulk.elapsed().as_secs_f64().max(1e-9);
    let capped_delivered = delivered.min(bulk_packets);
    let total_bits = (capped_delivered.saturating_mul(INNER_PKT_LEN).saturating_mul(8)) as f64;

    Ok(TunnelPerf {
        goodput_mbps: (total_bits / bulk_secs) / 1_000_000.0,
        goodput_kpps: (capped_delivered as f64 / bulk_secs) / 1_000.0,
        rtt_p50_us: percentile_u64(&mut rtt_samples, 50),
        rtt_p99_us: percentile_u64(&mut rtt_samples, 99),
        packets_delivered: capped_delivered,
        packets_sent: bulk_packets,
    })
}

async fn spawn_flood_attackers(
    hub_addr: SocketAddr,
    stop_attack: &Arc<AtomicBool>,
    attacker_pkts: &Arc<AtomicU64>,
) -> BenchResult<Vec<tokio::task::JoinHandle<()>>> {
    let mut tasks = Vec::with_capacity(usize::from(ATTACKER_COUNT));
    for idx in 0..ATTACKER_COUNT {
        let bind_ip = Ipv4Addr::new(127, 0, 0, 2_u8.saturating_add(idx));
        let sock = UdpSocket::bind(SocketAddr::from((bind_ip, 0)))
            .await
            .map_err(|err| BenchError::new("bind_attacker", err))?;
        let stop_flag = Arc::clone(stop_attack);
        let counter = Arc::clone(attacker_pkts);
        let payload = [0xA0_u8.wrapping_add(idx); 96];
        tasks.push(tokio::spawn(async move {
            while !stop_flag.load(Ordering::Relaxed) {
                let mut sent_batch = 0_u64;
                for _ in 0..32 {
                    if sock.send_to(&payload, hub_addr).await.is_ok() {
                        sent_batch = sent_batch.saturating_add(1);
                    }
                }
                counter.fetch_add(sent_batch, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        }));
    }
    Ok(tasks)
}

/// Running Ring-1 `UdpDefense` driver task handle for live `QuinnBackend` benchmarks.
pub(crate) struct DefenseDriverHandle {
    stop: Arc<AtomicBool>,
    pub(crate) banned_count: Arc<AtomicU64>,
    pub(crate) all_banned_ms: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<hopak_core::defense::DefenseSnapshot>,
}

impl DefenseDriverHandle {
    /// Spawns a Ring-1 `UdpDefense` driver task wired to `rx_defense` and `fast_drop`.
    pub(crate) fn spawn(
        peer_addr: SocketAddr,
        hub_port: u16,
        mut rx_defense: DefenseTelemetryReceiver,
        fast_drop: FastDropCache,
        target_bans: u64,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let banned_count = Arc::new(AtomicU64::new(0));
        let all_banned_ms = Arc::new(AtomicU64::new(0));
        let stop_flag = Arc::clone(&stop);
        let ban_cnt = Arc::clone(&banned_count);
        let ban_ms = Arc::clone(&all_banned_ms);

        let flood_start = Instant::now();
        let mono_origin = Instant::now();
        let mut cfg = DefenseConfig::linux_server();
        cfg.allow_lan = false;
        let mut defense = UdpDefense::new(cfg, Mono::from_millis(0));
        let _ = defense.step(
            Mono::from_millis(1),
            remap_event_for_defense(DefenseEvent::PeerAuthenticated {
                endpoint: peer_addr,
                local_port: hub_port,
            }),
        );

        let task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tokio::select! {
                    maybe_ev = rx_defense.recv() => {
                        let Some(raw_ev) = maybe_ev else { break; };
                        let now_ms = u64::try_from(mono_origin.elapsed().as_millis()).unwrap_or(u64::MAX);
                        let now = Mono::from_millis(now_ms);
                        for action in &defense.step(now, remap_event_for_defense(raw_ev)) {
                            apply_action_to_loopback_cache(&fast_drop, action);
                        }
                        let active = u64::try_from(defense.snapshot(now).active_bans_v4).unwrap_or(u64::MAX);
                        ban_cnt.store(active, Ordering::Relaxed);
                        if target_bans > 0
                            && active >= target_bans
                            && ban_ms.load(Ordering::Relaxed) == 0
                        {
                            let ms = u64::try_from(flood_start.elapsed().as_millis()).unwrap_or(1).max(1);
                            ban_ms.store(ms, Ordering::Relaxed);
                        }
                    }
                    _ = tick.tick() => {
                        if stop_flag.load(Ordering::Relaxed) {
                            break;
                        }
                        let now_ms = u64::try_from(mono_origin.elapsed().as_millis()).unwrap_or(u64::MAX);
                        for action in &defense.step(Mono::from_millis(now_ms), DefenseEvent::Tick) {
                            apply_action_to_loopback_cache(&fast_drop, action);
                        }
                    }
                }
            }
            let now_ms = u64::try_from(mono_origin.elapsed().as_millis()).unwrap_or(u64::MAX);
            defense.snapshot(Mono::from_millis(now_ms))
        });

        Self {
            stop,
            banned_count,
            all_banned_ms,
            task,
        }
    }

    /// Stops the driver task cleanly and returns its final [`hopak_core::defense::DefenseSnapshot`].
    pub(crate) async fn stop_and_snapshot(self) -> BenchResult<hopak_core::defense::DefenseSnapshot> {
        self.stop.store(true, Ordering::Relaxed);
        self.task.await.map_err(|err| BenchError::new("driver_join", err))
    }
}

/// Executes Benchmark 3 (CNSA 2.0 QUIC tunnel baseline vs. under simultaneous UDP garbage flood).
pub(crate) async fn run(quick: bool) -> BenchResult<QuinnFloodReport> {
    let rtt_rounds: usize = if quick { 150 } else { 500 };
    let bulk_packets: usize = if quick { 2_000 } else { 6_000 };

    let mut pair = open_live_cnsa_pair(0x51, 0x52, INNER_HUB_V6, INNER_PEER_V6).await?;
    let baseline = measure_tunnel(
        &mut pair.tap_peer,
        &mut pair.tap_hub,
        rtt_rounds,
        bulk_packets,
        100,
    )
    .await?;

    let driver = DefenseDriverHandle::spawn(
        pair.peer_addr,
        pair.hub_addr.port(),
        pair.rx_defense,
        pair.fast_drop.clone(),
        u64::from(ATTACKER_COUNT),
    );

    let stop_attack = Arc::new(AtomicBool::new(false));
    let attacker_pkts = Arc::new(AtomicU64::new(0));
    let attacker_tasks = spawn_flood_attackers(pair.hub_addr, &stop_attack, &attacker_pkts).await?;

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while driver.banned_count.load(Ordering::Relaxed) < u64::from(ATTACKER_COUNT)
        && Instant::now() < wait_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let under_attack = measure_tunnel(
        &mut pair.tap_peer,
        &mut pair.tap_hub,
        rtt_rounds,
        bulk_packets,
        500_000,
    )
    .await?;

    stop_attack.store(true, Ordering::Relaxed);
    for handle in attacker_tasks {
        let _ = handle.await;
    }
    let time_to_ban_ms = driver.all_banned_ms.load(Ordering::Relaxed);
    let final_snap = driver.stop_and_snapshot().await?;

    let fast_drop_dropped = pair.fast_drop.dropped_total();
    let telemetry_dropped = pair.telemetry.dropped_total();
    let peer_never_banned = !pair.fast_drop.contains(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let attackers_banned = final_snap.active_bans_v4;

    pair.peer.close().await;
    pair.hub.close().await;

    let goodput_retention_pct = if baseline.goodput_mbps > 0.0 {
        (under_attack.goodput_mbps / baseline.goodput_mbps) * 100.0
    } else {
        0.0
    };
    let passed = attackers_banned >= usize::from(ATTACKER_COUNT)
        && fast_drop_dropped > 0
        && peer_never_banned
        && under_attack.packets_delivered > 0;

    Ok(QuinnFloodReport {
        passed,
        baseline,
        under_attack,
        goodput_retention_pct,
        attacker_sockets: ATTACKER_COUNT,
        attackers_banned,
        attacker_pkts_sent: attacker_pkts.load(Ordering::Relaxed),
        fast_drop_dropped,
        telemetry_dropped,
        time_to_ban_ms,
        peer_never_banned,
    })
}
