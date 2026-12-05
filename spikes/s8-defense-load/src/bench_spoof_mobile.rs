//! Benchmark 4: Spoofed active-peer IP / CGNAT self-DoS resilience over a live CNSA 2.0
//! `QuinnBackend` tunnel + Mobile (`DefenseConfig::mobile()`) `ShedMemory` heap & RSS budget check.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hopak_core::Mono;
use hopak_core::defense::{
    BanKey, DefenseConfig, DefenseEvent, MOBILE_MAX_ACTIVE_BANS, MOBILE_MAX_TRACKED_SOURCES, RejectReason,
    SHED_TRACKED_SOURCES, UdpDefense,
};
use hopak_quinn::FastDropCache;
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::bench_quinn_flood::{DefenseDriverHandle, open_live_cnsa_pair};
use crate::stats::{
    BenchError, BenchResult, SplitMix64, bytes_to_kib, live_heap_bytes, make_inner_ipv6_packet, packet_seq,
    peak_heap_bytes, percentile_u64, read_process_rss_kib, reset_heap_peak,
};

const INNER_HUB_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 0x11);
const INNER_PEER_V6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0x4850, 0, 0, 0, 0, 0, 0x12);
/// Design budget ceiling for mobile `UdpDefense` + `FastDropCache` under flood
/// (`designs/udp-port-defense-firewall.md` §4, §5.1).
const MOBILE_HEAP_BUDGET_KIB: f64 = 128.0;

/// Results of Benchmark 4a (spoofed active-peer IP / shared CGNAT resilience).
#[derive(Debug, Clone)]
pub(crate) struct SpoofResilienceReport {
    /// Whether zero self-DoS occurred and 100% of peer probes succeeded.
    pub(crate) passed: bool,
    /// Total spoofed garbage UDP packets blasted from the legitimate peer's source IP.
    pub(crate) spoof_pkts_sent: u64,
    /// Total reject batches ignored by `UdpDefense` due to Tier-2 known-peer IP immunity.
    pub(crate) known_peer_rejects_ignored: u64,
    /// Active bans installed during spoof attack (must be `0`).
    pub(crate) bans_installed: usize,
    /// Whether `FastDropCache` ever banned the peer IP (must be `false`).
    pub(crate) peer_banned_in_fast_drop: bool,
    /// Legitimate tunnel probes completed out of `probes_sent`.
    pub(crate) probes_delivered: usize,
    /// Total legitimate tunnel probes attempted during the spoof flood.
    pub(crate) probes_sent: usize,
    /// Median peer RTT during spoof attack in microseconds.
    pub(crate) rtt_p50_us: u64,
    /// 99th percentile peer RTT during spoof attack in microseconds.
    pub(crate) rtt_p99_us: u64,
}

/// Results of Benchmark 4b (Mobile `DefenseConfig::mobile()` + `ShedMemory` heap/RSS budget).
#[derive(Debug, Clone)]
pub(crate) struct MobileBudgetReport {
    /// Whether mobile table caps and heap ceiling passed before and after `ShedMemory`.
    pub(crate) passed: bool,
    /// Number of random IPs sprayed into mobile `UdpDefense`.
    pub(crate) flood_sources: usize,
    /// Live heap KiB at idle.
    pub(crate) idle_heap_kib: f64,
    /// Live heap KiB under flood before `ShedMemory`.
    pub(crate) flood_heap_kib: f64,
    /// Peak heap KiB during mobile flood.
    pub(crate) flood_peak_kib: f64,
    /// Live heap KiB immediately after `DefenseEvent::ShedMemory`.
    pub(crate) post_shed_heap_kib: f64,
    /// Tracked sources before `ShedMemory` (must be `<= 256`).
    pub(crate) tracked_before_shed: usize,
    /// Tracked sources after `ShedMemory` (must be `<= 64`).
    pub(crate) tracked_after_shed: usize,
    /// Active bans preserved before `ShedMemory`.
    pub(crate) bans_before_shed: usize,
    /// Active bans preserved after `ShedMemory` (must equal `bans_before_shed`).
    pub(crate) bans_after_shed: usize,
    /// Process `VmRSS` in KiB from `/proc/self/status` if available.
    pub(crate) process_rss_kib: Option<u64>,
    /// Budget ceiling in KiB (`128 KiB` gate from §5.1).
    pub(crate) budget_ceiling_kib: f64,
}

/// Combined results for Benchmark 4.
#[derive(Debug, Clone)]
pub(crate) struct SpoofAndMobileReport {
    /// Overall pass/fail across both sub-benchmarks.
    pub(crate) passed: bool,
    /// Spoofed active-peer IP resilience metrics.
    pub(crate) spoof: SpoofResilienceReport,
    /// Mobile `ShedMemory` memory budget metrics.
    pub(crate) mobile: MobileBudgetReport,
}

impl SpoofAndMobileReport {
    /// Serializes Benchmark 4 to structured JSON.
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "passed": self.passed,
            "spoof_resilience": {
                "passed": self.spoof.passed,
                "spoof_pkts_sent": self.spoof.spoof_pkts_sent,
                "known_peer_rejects_ignored": self.spoof.known_peer_rejects_ignored,
                "bans_installed": self.spoof.bans_installed,
                "peer_banned_in_fast_drop": self.spoof.peer_banned_in_fast_drop,
                "probes_delivered": self.spoof.probes_delivered,
                "probes_sent": self.spoof.probes_sent,
                "rtt_p50_us": self.spoof.rtt_p50_us,
                "rtt_p99_us": self.spoof.rtt_p99_us,
            },
            "mobile_shed_memory": {
                "passed": self.mobile.passed,
                "flood_sources": self.mobile.flood_sources,
                "idle_heap_kib": (self.mobile.idle_heap_kib * 100.0).round() / 100.0,
                "flood_heap_kib": (self.mobile.flood_heap_kib * 100.0).round() / 100.0,
                "flood_peak_kib": (self.mobile.flood_peak_kib * 100.0).round() / 100.0,
                "post_shed_heap_kib": (self.mobile.post_shed_heap_kib * 100.0).round() / 100.0,
                "tracked_before_shed": self.mobile.tracked_before_shed,
                "tracked_after_shed": self.mobile.tracked_after_shed,
                "bans_before_shed": self.mobile.bans_before_shed,
                "bans_after_shed": self.mobile.bans_after_shed,
                "process_rss_kib": self.mobile.process_rss_kib,
                "budget_ceiling_kib": self.mobile.budget_ceiling_kib,
            }
        })
    }
}

async fn run_spoof_resilience(quick: bool) -> BenchResult<SpoofResilienceReport> {
    let probes_sent: usize = if quick { 60 } else { 200 };
    let mut pair = open_live_cnsa_pair(0x61, 0x62, INNER_HUB_V6, INNER_PEER_V6).await?;
    let driver = DefenseDriverHandle::spawn(
        pair.peer_addr,
        pair.hub_addr.port(),
        pair.rx_defense,
        pair.fast_drop.clone(),
        0,
    );

    // Attacker binds the EXACT SAME source IP (`127.0.0.1` -> mapped to `203.0.113.10`) as the
    // legitimate peer (different source port = spoofed IP / shared CGNAT neighbor).
    let stop_spoof = Arc::new(AtomicBool::new(false));
    let spoof_sent = Arc::new(AtomicU64::new(0));
    let spoofer_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .map_err(|err| BenchError::new("bind_spoofer", err))?;
    let spoofer_stop = Arc::clone(&stop_spoof);
    let spoofer_cnt = Arc::clone(&spoof_sent);
    let target_addr = pair.hub_addr;
    let spoofer_task = tokio::spawn(async move {
        let garbage = [0xDE_u8; 80];
        while !spoofer_stop.load(Ordering::Relaxed) {
            for _ in 0..32 {
                if spoofer_sock.send_to(&garbage, target_addr).await.is_ok() {
                    spoofer_cnt.fetch_add(1, Ordering::Relaxed);
                }
            }
            tokio::task::yield_now().await;
        }
    });

    tokio::time::sleep(Duration::from_millis(80)).await;

    let mut rtt_samples = Vec::with_capacity(probes_sent);
    for idx in 0..probes_sent {
        let seq = 10_000_u64.saturating_add(idx as u64);
        let t0 = Instant::now();
        pair.tap_peer
            .send_ip(make_inner_ipv6_packet(INNER_PEER_V6, INNER_HUB_V6, seq, 512))
            .await
            .map_err(|err| BenchError::new("spoof_probe_send", err))?;

        if let Ok(Some(echo)) = timeout(Duration::from_millis(120), pair.tap_hub.recv_ip()).await
            && packet_seq(&echo) == Some(seq)
        {
            pair.tap_hub
                .send_ip(make_inner_ipv6_packet(INNER_HUB_V6, INNER_PEER_V6, seq, 512))
                .await
                .map_err(|err| BenchError::new("spoof_reply_send", err))?;
            if let Ok(Some(back)) = timeout(Duration::from_millis(120), pair.tap_peer.recv_ip()).await
                && packet_seq(&back) == Some(seq)
            {
                rtt_samples.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
            }
        }
    }

    stop_spoof.store(true, Ordering::Relaxed);
    let _ = spoofer_task.await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    let snap = driver.stop_and_snapshot().await?;

    let peer_banned_in_fast_drop = pair.fast_drop.contains(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let bans_installed = snap
        .active_bans_v4
        .saturating_add(snap.active_bans_v6)
        .saturating_add(snap.active_bans_v6_net);
    let known_peer_rejects_ignored = snap.counters.known_peer_reject_ignored;
    let probes_delivered = rtt_samples.len();

    pair.peer.close().await;
    pair.hub.close().await;

    let passed = bans_installed == 0
        && !peer_banned_in_fast_drop
        && known_peer_rejects_ignored > 0
        && probes_delivered == probes_sent;

    Ok(SpoofResilienceReport {
        passed,
        spoof_pkts_sent: spoof_sent.load(Ordering::Relaxed),
        known_peer_rejects_ignored,
        bans_installed,
        peer_banned_in_fast_drop,
        probes_delivered,
        probes_sent,
        rtt_p50_us: percentile_u64(&mut rtt_samples, 50),
        rtt_p99_us: percentile_u64(&mut rtt_samples, 99),
    })
}

fn run_mobile_shed_budget(quick: bool) -> MobileBudgetReport {
    let flood_sources: usize = if quick { 2_500 } else { 10_000 };

    // Pre-build deterministic RFC 2544 source list outside the heap delta window.
    let mut addrs: Vec<IpAddr> = Vec::with_capacity(flood_sources);
    for idx in 0..flood_sources {
        let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
        addrs.push(IpAddr::V4(SplitMix64::bench_v4(idx_u32)));
    }

    let heap_base = reset_heap_peak();
    let mut cfg = DefenseConfig::mobile();
    cfg.allow_lan = false;
    let mut now = Mono::from_millis(1_000);
    let mut defense = UdpDefense::new(cfg, now);
    let fast_drop = FastDropCache::with_capacity(MOBILE_MAX_ACTIVE_BANS);
    let idle_heap_bytes = live_heap_bytes().saturating_sub(heap_base);

    // Seed 32 active bans first so `ShedMemory` proves active bans stay intact, then spray
    // `flood_sources` distinct low-score sources to saturate `tracked_sources` at 256.
    for b in 0_u8..32 {
        let attacker = Ipv4Addr::new(198, 51, 100, b.saturating_add(1));
        let actions = defense.step(
            now,
            DefenseEvent::Reject {
                src_ip: IpAddr::V4(attacker),
                src_port: 40_000,
                local_port: 51_822,
                reason: RejectReason::BadStealthTag,
                count: 10,
            },
        );
        for action in &actions {
            fast_drop.apply_action(action);
        }
    }

    for (idx, &src_ip) in addrs.iter().enumerate() {
        if idx % 200 == 0 {
            now = now.saturating_add(Duration::from_millis(10));
        }
        let actions = defense.step(
            now,
            DefenseEvent::Reject {
                src_ip,
                src_port: 50_000,
                local_port: 51_822,
                reason: RejectReason::BadStealthTag,
                count: 1,
            },
        );
        for action in &actions {
            fast_drop.apply_action(action);
        }
    }

    let flood_heap_bytes = live_heap_bytes().saturating_sub(heap_base);
    let flood_peak_bytes = peak_heap_bytes().saturating_sub(heap_base);
    let before_snap = defense.snapshot(now);
    let tracked_before_shed = before_snap.tracked_sources;
    let bans_before_shed = before_snap.active_bans_v4;

    let _ = defense.step(now, DefenseEvent::ShedMemory);
    let post_shed_heap_bytes = live_heap_bytes().saturating_sub(heap_base);
    let after_snap = defense.snapshot(now);
    let tracked_after_shed = after_snap.tracked_sources;
    let bans_after_shed = after_snap.active_bans_v4;

    let ban_key_intact = fast_drop.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
    let _ = BanKey::V4(Ipv4Addr::new(198, 51, 100, 1));
    drop((defense, fast_drop));

    let flood_heap_kib = bytes_to_kib(flood_heap_bytes);
    let post_shed_heap_kib = bytes_to_kib(post_shed_heap_bytes);
    let passed = tracked_before_shed <= MOBILE_MAX_TRACKED_SOURCES
        && tracked_after_shed <= SHED_TRACKED_SOURCES
        && bans_before_shed >= 32
        && bans_after_shed == bans_before_shed
        && ban_key_intact
        && flood_heap_kib < MOBILE_HEAP_BUDGET_KIB
        && post_shed_heap_kib <= flood_heap_kib;

    MobileBudgetReport {
        passed,
        flood_sources,
        idle_heap_kib: bytes_to_kib(idle_heap_bytes),
        flood_heap_kib,
        flood_peak_kib: bytes_to_kib(flood_peak_bytes),
        post_shed_heap_kib,
        tracked_before_shed,
        tracked_after_shed,
        bans_before_shed,
        bans_after_shed,
        process_rss_kib: read_process_rss_kib(),
        budget_ceiling_kib: MOBILE_HEAP_BUDGET_KIB,
    }
}

/// Executes Benchmark 4 (Spoofed active-peer IP resilience + Mobile `ShedMemory` footprint).
pub(crate) async fn run(quick: bool) -> BenchResult<SpoofAndMobileReport> {
    let spoof = run_spoof_resilience(quick).await?;
    let mobile = run_mobile_shed_budget(quick);
    Ok(SpoofAndMobileReport {
        passed: spoof.passed && mobile.passed,
        spoof,
        mobile,
    })
}
