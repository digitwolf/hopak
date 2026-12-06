//! Benchmark 1: Ring-1 `UdpDefense` sustained 100,000-source random-IP spray, bounded-memory
//! invariants, Flood Mode transition & clean disarm, and IPv6 `/64` IID-rotation escalation.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use hopak_core::Mono;
use hopak_core::defense::{
    BanKey, DefenseAction, DefenseConfig, DefenseEvent, FloodPhase, MAX_ACTIVE_BANS, MAX_TRACKED_SOURCES,
    RejectReason, UdpDefense,
};
use serde_json::{Value, json};

use crate::stats::{
    BenchError, BenchResult, SplitMix64, bytes_to_kib, live_heap_bytes, peak_heap_bytes, percentile_u64,
    reset_heap_peak,
};

/// Protected QUIC mesh UDP port targeted by the synthetic random-IP spray.
const SPRAY_PORT: u16 = 51_822;
/// Latency sampling stride so 100,000 ops collect 10,000 exact timing samples without bloating RAM.
const SAMPLE_STRIDE: usize = 10;

/// Results of Benchmark 1 (`UdpDefense` 100k random-IP spray + IPv6 `/64` escalation).
#[derive(Debug, Clone)]
pub(crate) struct CoreSprayReport {
    /// Whether all bounded-memory, Flood Mode, and IPv6 `/64` invariants passed.
    pub(crate) passed: bool,
    /// Number of distinct random source IPs sprayed into `UdpDefense::step`.
    pub(crate) total_sources: usize,
    /// Total `step()` calls executed (rejects + periodic ticks).
    pub(crate) total_steps: usize,
    /// Total wall-clock elapsed milliseconds for the spray loop.
    pub(crate) wall_ms: f64,
    /// Sustained `UdpDefense::step` throughput in operations per second.
    pub(crate) ops_per_sec: f64,
    /// Median `step()` latency in nanoseconds.
    pub(crate) p50_ns: u64,
    /// 95th percentile `step()` latency in nanoseconds.
    pub(crate) p95_ns: u64,
    /// 99th percentile `step()` latency in nanoseconds.
    pub(crate) p99_ns: u64,
    /// Maximum observed `tracked_sources` across the entire spray (must be `<= 4096`).
    pub(crate) peak_tracked_sources: usize,
    /// Maximum observed active bans across the entire spray (must be `<= 4096`).
    pub(crate) peak_active_bans: usize,
    /// Wall-clock microseconds from spray start until `SetFloodPort` armed Flood Mode.
    pub(crate) flood_arm_wall_us: u64,
    /// Number of sprayed sources processed when Flood Mode armed.
    pub(crate) flood_arm_at_source: usize,
    /// Whether Flood Mode disarmed cleanly via `ClearFloodPort` after cooldown.
    pub(crate) flood_disarmed_cleanly: bool,
    /// Live heap delta (KiB) occupied by `UdpDefense` after the spray.
    pub(crate) heap_delta_kib: f64,
    /// Peak heap delta (KiB) during the spray.
    pub(crate) heap_peak_kib: f64,
    /// Whether the IPv6 `/64` IID-rotation sub-test escalated to `/64` while keeping a known peer exempt.
    pub(crate) ipv6_slash64_escalated: bool,
}

impl CoreSprayReport {
    /// Serializes the benchmark report to structured JSON.
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "passed": self.passed,
            "total_sources": self.total_sources,
            "total_steps": self.total_steps,
            "wall_ms": (self.wall_ms * 100.0).round() / 100.0,
            "ops_per_sec": self.ops_per_sec.round(),
            "step_latency_ns": {
                "p50": self.p50_ns,
                "p95": self.p95_ns,
                "p99": self.p99_ns,
            },
            "bounds": {
                "max_tracked_cap": MAX_TRACKED_SOURCES,
                "peak_tracked_sources": self.peak_tracked_sources,
                "max_active_bans_cap": MAX_ACTIVE_BANS,
                "peak_active_bans": self.peak_active_bans,
            },
            "flood_mode": {
                "armed_wall_us": self.flood_arm_wall_us,
                "armed_at_source": self.flood_arm_at_source,
                "disarmed_cleanly": self.flood_disarmed_cleanly,
            },
            "memory": {
                "heap_delta_kib": (self.heap_delta_kib * 100.0).round() / 100.0,
                "heap_peak_kib": (self.heap_peak_kib * 100.0).round() / 100.0,
            },
            "ipv6_slash64_escalated": self.ipv6_slash64_escalated,
        })
    }
}

/// Pre-generates `total_sources` deterministic RFC 2544 + RFC 3849 source addresses.
fn generate_spray_sources(total_sources: usize) -> Vec<IpAddr> {
    let v4_sources = (total_sources * 3) / 4;
    let mut rng = SplitMix64::new(0x484F_5041_4B5F_5338);
    let mut sources = Vec::with_capacity(total_sources);
    for idx in 0..total_sources {
        let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
        if idx < v4_sources {
            sources.push(IpAddr::V4(SplitMix64::bench_v4(idx_u32)));
        } else {
            let subnet = u16::try_from((idx_u32 >> 4) & 0xFFFF).unwrap_or(1);
            sources.push(IpAddr::V6(rng.next_doc_v6(subnet)));
        }
    }
    sources
}

/// Advances monotonic time past `flood_min_hold` + `flood_exit_quiet` and checks clean disarm.
fn verify_flood_disarm(defense: &mut UdpDefense, now: &mut Mono) -> bool {
    let mut disarmed = false;
    let disarm_ticks = [
        Duration::from_secs(61),
        Duration::from_secs(10),
        Duration::from_secs(31),
    ];
    let has_clear = |actions: &[DefenseAction]| {
        actions.iter().any(|act| {
            matches!(
                act,
                DefenseAction::ClearFloodPort {
                    local_port: SPRAY_PORT
                }
            )
        })
    };
    for step_dt in disarm_ticks {
        *now = now.saturating_add(step_dt);
        let kc_actions = defense.step(
            *now,
            DefenseEvent::KernelCounters {
                port_flood_drops: vec![(SPRAY_PORT, 0)],
            },
        );
        if has_clear(&kc_actions) {
            disarmed = true;
        }
        let tick_actions = defense.step(*now, DefenseEvent::Tick);
        if has_clear(&tick_actions) {
            disarmed = true;
        }
    }
    let post_disarm = defense.snapshot(*now);
    let port_normal = post_disarm
        .port_flood_states
        .iter()
        .all(|st| st.local_port != SPRAY_PORT || st.phase == FloodPhase::Normal);
    disarmed && port_normal
}

fn armed_flood_port(actions: &[DefenseAction]) -> bool {
    actions.iter().any(|act| {
        matches!(
            act,
            DefenseAction::SetFloodPort {
                local_port: SPRAY_PORT,
                ..
            }
        )
    })
}

fn total_active_bans(snap: &hopak_core::defense::DefenseSnapshot) -> usize {
    snap.active_bans_v4
        .saturating_add(snap.active_bans_v6)
        .saturating_add(snap.active_bans_v6_net)
}

/// Executes Benchmark 1 (`100_000` distinct sources in full mode, `20_000` in `--quick` mode).
pub(crate) fn run(quick: bool) -> BenchResult<CoreSprayReport> {
    let total_sources: usize = if quick { 20_000 } else { 100_000 };
    let sources = generate_spray_sources(total_sources);
    let mut samples_ns: Vec<u64> = Vec::with_capacity(total_sources / SAMPLE_STRIDE + 16);
    let heap_base = reset_heap_peak();

    let mut cfg = DefenseConfig::linux_server();
    cfg.allow_lan = false;
    let mut now = Mono::from_millis(1_000);
    let mut defense = UdpDefense::new(cfg, now);

    let mut peak_tracked = 0_usize;
    let mut peak_bans = 0_usize;
    let mut flood_arm_wall_us: Option<u64> = None;
    let mut flood_arm_at_source: usize = 0;
    let mut total_steps = 0_usize;

    let t_start = Instant::now();
    for (idx, &src_ip) in sources.iter().enumerate() {
        if idx % 100 == 0 {
            now = now.saturating_add(Duration::from_millis(1));
        }

        let t_op = (idx % SAMPLE_STRIDE == 0).then(Instant::now);
        let actions = defense.step(
            now,
            DefenseEvent::Reject {
                src_ip,
                src_port: u16::try_from(10_000 + (idx % 50_000)).unwrap_or(10_000),
                local_port: SPRAY_PORT,
                reason: RejectReason::BadStealthTag,
                count: 2,
            },
        );
        if let Some(t0) = t_op {
            samples_ns.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        }
        total_steps = total_steps.saturating_add(1);

        if flood_arm_wall_us.is_none() && armed_flood_port(&actions) {
            flood_arm_wall_us = Some(u64::try_from(t_start.elapsed().as_micros()).unwrap_or(u64::MAX));
            flood_arm_at_source = idx.saturating_add(1);
        }

        if idx % 2_000 == 1_999 {
            let _ = defense.step(
                now,
                DefenseEvent::KernelCounters {
                    port_flood_drops: vec![(SPRAY_PORT, 2_000)],
                },
            );
            total_steps = total_steps.saturating_add(1);
            let snap = defense.snapshot(now);
            peak_tracked = peak_tracked.max(snap.tracked_sources);
            peak_bans = peak_bans.max(total_active_bans(&snap));
        }
    }
    let wall_elapsed = t_start.elapsed();
    let heap_after = live_heap_bytes();
    let heap_peak = peak_heap_bytes();

    let final_snap = defense.snapshot(now);
    peak_tracked = peak_tracked.max(final_snap.tracked_sources);
    peak_bans = peak_bans.max(total_active_bans(&final_snap));

    let flood_disarmed_cleanly = verify_flood_disarm(&mut defense, &mut now);
    drop(defense);

    let ipv6_slash64_escalated = verify_ipv6_slash64_escalation()?;
    let wall_secs = wall_elapsed.as_secs_f64().max(1e-9);
    let passed = peak_tracked <= MAX_TRACKED_SOURCES
        && peak_bans <= MAX_ACTIVE_BANS
        && flood_arm_wall_us.is_some()
        && flood_disarmed_cleanly
        && ipv6_slash64_escalated;

    Ok(CoreSprayReport {
        passed,
        total_sources,
        total_steps,
        wall_ms: wall_secs * 1_000.0,
        ops_per_sec: (total_steps as f64) / wall_secs,
        p50_ns: percentile_u64(&mut samples_ns, 50),
        p95_ns: percentile_u64(&mut samples_ns, 95),
        p99_ns: percentile_u64(&mut samples_ns, 99),
        peak_tracked_sources: peak_tracked,
        peak_active_bans: peak_bans,
        flood_arm_wall_us: flood_arm_wall_us.unwrap_or(0),
        flood_arm_at_source,
        flood_disarmed_cleanly,
        heap_delta_kib: bytes_to_kib(heap_after.saturating_sub(heap_base)),
        heap_peak_kib: bytes_to_kib(heap_peak.saturating_sub(heap_base)),
        ipv6_slash64_escalated,
    })
}

/// Verifies both post-`CORE-09` IPv6 `/64` invariants:
/// 1. When a `/64` prefix (`2001:db8:cafe:1::/64`) contains an authenticated peer (`::99`), 4 offending
///    `/128`s receive host bans without collateral `/64` escalation and the peer remains exempt.
/// 2. When an attacker-only `/64` prefix (`2001:db8:cafe:2::/64`) has no known peer, 4 offending `/128`s
///    escalate to a single `/64` ban that catches rotated IIDs.
fn verify_ipv6_slash64_escalation() -> BenchResult<bool> {
    let mut cfg = DefenseConfig::linux_server();
    cfg.allow_lan = false;
    let now = Mono::from_millis(5_000);
    let mut defense = UdpDefense::new(cfg, now);

    // 1. Prefix with a co-resident authenticated peer must never escalate to `/64` (CORE-09).
    let peer_v6 = Ipv6Addr::new(0x2001, 0x0DB8, 0xCAFE, 0x0001, 0, 0, 0, 0x0099);
    let _ = defense.step(
        now,
        DefenseEvent::PeerAuthenticated {
            endpoint: SocketAddr::from((peer_v6, 51_822)),
            local_port: SPRAY_PORT,
        },
    );

    let mut collateral_escalated = false;
    for host in 1_u16..=4 {
        let attacker = Ipv6Addr::new(0x2001, 0x0DB8, 0xCAFE, 0x0001, 0, 0, 0, host);
        let actions = defense.step(
            now,
            DefenseEvent::Reject {
                src_ip: IpAddr::V6(attacker),
                src_port: 40_000_u16.saturating_add(host),
                local_port: SPRAY_PORT,
                reason: RejectReason::BadStealthTag,
                count: 10,
            },
        );
        if actions.iter().any(|act| {
            matches!(
                act,
                DefenseAction::InstallBan {
                    key: BanKey::V6Net(_),
                    ..
                }
            )
        }) {
            collateral_escalated = true;
        }
    }

    let peer_exempt = !defense.is_banned(IpAddr::V6(peer_v6), now);
    if !peer_exempt {
        return Err(BenchError::new(
            "ipv6_slash64",
            "known peer inside shared /64 was unexpectedly banned",
        ));
    }
    if collateral_escalated {
        return Err(BenchError::new(
            "ipv6_slash64",
            "shared /64 with authenticated peer unexpectedly escalated to V6Net ban",
        ));
    }

    // 2. Attacker-only prefix (`2001:db8:cafe:2::/64`) must still fold into a `/64` ban.
    let mut escalated = false;
    for host in 1_u16..=4 {
        let attacker = Ipv6Addr::new(0x2001, 0x0DB8, 0xCAFE, 0x0002, 0, 0, 0, host);
        let actions = defense.step(
            now,
            DefenseEvent::Reject {
                src_ip: IpAddr::V6(attacker),
                src_port: 41_000_u16.saturating_add(host),
                local_port: SPRAY_PORT,
                reason: RejectReason::BadStealthTag,
                count: 10,
            },
        );
        if actions.iter().any(|act| {
            matches!(
                act,
                DefenseAction::InstallBan {
                    key: BanKey::V6Net(_),
                    ..
                }
            )
        }) {
            escalated = true;
        }
    }

    let rotated = Ipv6Addr::new(0x2001, 0x0DB8, 0xCAFE, 0x0002, 0x1234, 0x5678, 0x9ABC, 0xDEF0);
    let rotated_banned = defense.is_banned(IpAddr::V6(rotated), now);
    Ok(!collateral_escalated && escalated && rotated_banned && peer_exempt)
}
