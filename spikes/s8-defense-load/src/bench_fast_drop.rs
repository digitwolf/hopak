//! Benchmark 2: `hopak-quinn` `FastDropCache` pre-GMAC rejection throughput in Mpps and ns/packet
//! for banned IPv4 `/32`, banned IPv6 `/128`, banned IPv6 `/64` (IID rotation), and non-banned
//! pass-through traffic at full capacity (`DEFAULT_FAST_DROP_CAP = 1024`).

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use hopak_core::defense::BanKey;
use hopak_quinn::{DEFAULT_FAST_DROP_CAP, FastDropCache};
use serde_json::{Value, json};

use crate::stats::{BenchError, BenchResult};

/// Throughput and latency measurement for one `FastDropCache` lookup class.
#[derive(Debug, Clone)]
pub(crate) struct LookupMetric {
    /// Machine-readable benchmark case name.
    pub(crate) case: &'static str,
    /// Human-readable label.
    pub(crate) label: &'static str,
    /// Total lookups executed.
    pub(crate) lookups: usize,
    /// Lookups returning `true` (dropped).
    pub(crate) hits: usize,
    /// Sustained throughput in million packets per second (Mpps).
    pub(crate) mpps: f64,
    /// Average latency per lookup in nanoseconds.
    pub(crate) ns_per_pkt: f64,
}

impl LookupMetric {
    fn to_json(&self) -> Value {
        json!({
            "case": self.case,
            "label": self.label,
            "lookups": self.lookups,
            "hits": self.hits,
            "mpps": (self.mpps * 100.0).round() / 100.0,
            "ns_per_pkt": (self.ns_per_pkt * 100.0).round() / 100.0,
        })
    }
}

/// Combined results for Benchmark 2 (`FastDropCache` pre-GMAC lookup throughput).
#[derive(Debug, Clone)]
pub(crate) struct FastDropReport {
    /// Whether every case matched its exact expected hit/miss invariant.
    pub(crate) passed: bool,
    /// Number of active ban entries populated into `FastDropCache`.
    pub(crate) table_entries: usize,
    /// Individual lookup-class metrics.
    pub(crate) metrics: Vec<LookupMetric>,
}

impl FastDropReport {
    /// Serializes Benchmark 2 to structured JSON.
    pub(crate) fn to_json(&self) -> Value {
        let items: Vec<Value> = self.metrics.iter().map(LookupMetric::to_json).collect();
        json!({
            "passed": self.passed,
            "table_entries": self.table_entries,
            "metrics": items,
        })
    }
}

fn measure_case(
    cache: &FastDropCache,
    case: &'static str,
    label: &'static str,
    probes: &[IpAddr],
    lookups: usize,
    expect_all_hits: bool,
) -> BenchResult<LookupMetric> {
    if probes.is_empty() {
        return Err(BenchError::new("fast_drop", "empty probe set"));
    }
    let mask = probes.len().saturating_sub(1);
    let is_pow2 = probes.len().is_power_of_two();

    // Warm-up pass to stabilize caches.
    let mut warm_hits = 0_usize;
    for &ip in probes {
        if cache.contains(black_box(ip)) {
            warm_hits = warm_hits.saturating_add(1);
        }
    }
    let _ = black_box(warm_hits);

    let t0 = Instant::now();
    let mut hits = 0_usize;
    for i in 0..lookups {
        let idx = if is_pow2 { i & mask } else { i % probes.len() };
        if let Some(&ip) = probes.get(idx)
            && cache.contains(black_box(ip))
        {
            hits = hits.saturating_add(1);
        }
    }
    let elapsed = t0.elapsed();
    let expected_hits = if expect_all_hits { lookups } else { 0 };
    if hits != expected_hits {
        return Err(BenchError::new(
            case,
            format!("expected {expected_hits} hits, observed {hits}"),
        ));
    }

    let secs = elapsed.as_secs_f64().max(1e-9);
    let mpps = (lookups as f64) / secs / 1_000_000.0;
    let ns_per_pkt = (secs * 1_000_000_000.0) / (lookups as f64);

    Ok(LookupMetric {
        case,
        label,
        lookups,
        hits,
        mpps,
        ns_per_pkt,
    })
}

struct ProbeSets {
    banned_v4: Vec<IpAddr>,
    banned_v6_128: Vec<IpAddr>,
    banned_v6_64: Vec<IpAddr>,
    clean_v4: Vec<IpAddr>,
    clean_v6: Vec<IpAddr>,
}

fn populate_cache() -> (FastDropCache, ProbeSets) {
    let cache = FastDropCache::with_capacity(DEFAULT_FAST_DROP_CAP);
    let mut banned_v4 = Vec::with_capacity(512);
    for i in 0_u16..512 {
        let hi = u8::try_from((i >> 8) & 0xFF).unwrap_or(0);
        let lo = u8::try_from(i & 0xFF).unwrap_or(0);
        let addr = Ipv4Addr::new(198, 18, hi, lo);
        let _ = cache.insert(BanKey::V4(addr));
        banned_v4.push(IpAddr::V4(addr));
    }

    let mut banned_v6_128 = Vec::with_capacity(256);
    for i in 0_u16..256 {
        let addr = Ipv6Addr::new(0x2001, 0x0DB8, 0x0001, 0x0001, 0, 0, 0, i.saturating_add(1));
        let _ = cache.insert(BanKey::V6(addr));
        banned_v6_128.push(IpAddr::V6(addr));
    }

    let mut banned_v6_64 = Vec::with_capacity(256);
    for i in 0_u16..256 {
        let prefix = Ipv6Addr::new(0x2001, 0x0DB8, 0x0002, i, 0, 0, 0, 0);
        let _ = cache.insert(BanKey::v6_net(prefix));
        let rotated = Ipv6Addr::new(
            0x2001,
            0x0DB8,
            0x0002,
            i,
            0xAAAA ^ i,
            0x5555 ^ i,
            0x1357,
            i.saturating_add(7),
        );
        banned_v6_64.push(IpAddr::V6(rotated));
    }

    let clean_v4 = (0_u16..256)
        .map(|i| IpAddr::V4(Ipv4Addr::new(203, 0, 113, u8::try_from(i & 0xFF).unwrap_or(0))))
        .collect();
    let clean_v6 = (0_u16..256)
        .map(|i| {
            IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0x0DB8,
                0x0009,
                i,
                0,
                0,
                0,
                i.saturating_add(1),
            ))
        })
        .collect();

    (
        cache,
        ProbeSets {
            banned_v4,
            banned_v6_128,
            banned_v6_64,
            clean_v4,
            clean_v6,
        },
    )
}

/// Executes Benchmark 2 across a full-capacity (`1024`-entry) `FastDropCache`.
pub(crate) fn run(quick: bool) -> BenchResult<FastDropReport> {
    let lookups: usize = if quick { 250_000 } else { 2_000_000 };
    let (cache, probes) = populate_cache();

    let table_entries = cache.len();
    if table_entries != DEFAULT_FAST_DROP_CAP {
        return Err(BenchError::new(
            "fast_drop",
            format!("expected {DEFAULT_FAST_DROP_CAP} entries, got {table_entries}"),
        ));
    }

    let metrics = vec![
        measure_case(
            &cache,
            "banned_v4_32",
            "Banned IPv4 /32 drop",
            &probes.banned_v4,
            lookups,
            true,
        )?,
        measure_case(
            &cache,
            "banned_v6_128",
            "Banned IPv6 /128 drop",
            &probes.banned_v6_128,
            lookups,
            true,
        )?,
        measure_case(
            &cache,
            "banned_v6_64",
            "Banned IPv6 /64 IID-rotation drop",
            &probes.banned_v6_64,
            lookups,
            true,
        )?,
        measure_case(
            &cache,
            "pass_through_v4",
            "Clean IPv4 pass-through",
            &probes.clean_v4,
            lookups,
            false,
        )?,
        measure_case(
            &cache,
            "pass_through_v6",
            "Clean IPv6 pass-through",
            &probes.clean_v6,
            lookups,
            false,
        )?,
    ];

    Ok(FastDropReport {
        passed: true,
        table_entries,
        metrics,
    })
}
