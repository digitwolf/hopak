//! Spike S8: High-PPS UDP port defense load & resilience benchmark harness
//! (`designs/udp-port-defense-firewall.md` §4, §5.1).
//!
//! Runs four reproducible benchmarks with zero external network access and zero personal data:
//! 1. Ring-1 `UdpDefense` sustained 100,000-source random-IP spray (`198.18.0.0/15` + `2001:db8::/32`).
//! 2. `hopak-quinn` `FastDropCache` pre-GMAC rejection throughput in Mpps / ns per packet.
//! 3. Live dual-socket `QuinnBackend` CNSA 2.0 (`ML-KEM-1024 + ML-DSA-87`) tunnel under simultaneous
//!    high-rate UDP garbage flood from 4 attacker sockets.
//! 4. Spoofed active-peer IP resilience + Mobile (`DefenseConfig::mobile()`) `ShedMemory` heap check.

mod bench_core;
mod bench_fast_drop;
mod bench_quinn_flood;
mod bench_spoof_mobile;
mod stats;

use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::bench_core::CoreSprayReport;
use crate::bench_fast_drop::FastDropReport;
use crate::bench_quinn_flood::QuinnFloodReport;
use crate::bench_spoof_mobile::SpoofAndMobileReport;
use crate::stats::{BenchError, BenchResult, LIVE_HEAP_BYTES, PEAK_HEAP_BYTES};

/// Counting global allocator tracking live and peak heap bytes across benchmarks.
struct CountingAlloc;

#[expect(
    unsafe_code,
    reason = "GlobalAlloc trait requires unsafe impl to measure exact live heap bytes for mobile ShedMemory budget verification"
)]
// SAFETY: `CountingAlloc` delegates every allocation and deallocation directly to
// `std::alloc::System` with unmodified `Layout` and pointer arguments, updating only relaxed
// atomic counters.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Delegates directly to `System::alloc` with caller's valid `layout`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let cur = LIVE_HEAP_BYTES
                .fetch_add(layout.size(), Ordering::Relaxed)
                .saturating_add(layout.size());
            PEAK_HEAP_BYTES.fetch_max(cur, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_HEAP_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: Delegates directly to `System.dealloc` with matching `ptr` and `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

#[derive(Debug, Default)]
struct CliOptions {
    quick: bool,
    json_out: Option<PathBuf>,
    markdown_out: Option<PathBuf>,
}

fn parse_args() -> BenchResult<CliOptions> {
    let mut opts = CliOptions::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--quick" => opts.quick = true,
            "--json" => {
                let path = args
                    .next()
                    .ok_or_else(|| BenchError::new("args", "--json requires a file path"))?;
                opts.json_out = Some(PathBuf::from(path));
            }
            "--markdown" => {
                let path = args
                    .next()
                    .ok_or_else(|| BenchError::new("args", "--markdown requires a file path"))?;
                opts.markdown_out = Some(PathBuf::from(path));
            }
            "-h" | "--help" => {
                let _ = writeln!(
                    std::io::stdout(),
                    "Usage: s8-defense-load [--quick] [--json <path>] [--markdown <path>]\n\
                     \n\
                     Options:\n\
                     \x20 --quick            Run fast CI smoke iteration counts\n\
                     \x20 --json <path>      Write structured JSON report to <path>\n\
                     \x20 --markdown <path>  Write Markdown summary table to <path>"
                );
                std::process::exit(0);
            }
            other => {
                return Err(BenchError::new("args", format!("unknown option `{other}`")));
            }
        }
    }
    Ok(opts)
}

fn append_core_and_fast_drop(out: &mut String, core: &CoreSprayReport, fast_drop: &FastDropReport) {
    let _ = writeln!(out, "## 1. Ring-1 `UdpDefense` Random-IP Spray\n");
    let _ = writeln!(
        out,
        "| Metric | Value |\n|---|---|\n\
         | Sources sprayed | {} |\n\
         | Sustained throughput | {:.0} ops/s |\n\
         | Step latency (p50 / p95 / p99) | {} ns / {} ns / {} ns |\n\
         | Peak tracked sources / active bans | {} / {} (cap 4096) |\n\
         | Flood Mode armed at | source #{} ({} µs) |\n\
         | Flood Mode clean disarm | {} |\n\
         | IPv6 `/64` escalation + peer exemption | {} |\n\
         | Heap delta / peak | {:.2} KiB / {:.2} KiB |\n",
        core.total_sources,
        core.ops_per_sec,
        core.p50_ns,
        core.p95_ns,
        core.p99_ns,
        core.peak_tracked_sources,
        core.peak_active_bans,
        core.flood_arm_at_source,
        core.flood_arm_wall_us,
        core.flood_disarmed_cleanly,
        core.ipv6_slash64_escalated,
        core.heap_delta_kib,
        core.heap_peak_kib,
    );

    let _ = writeln!(
        out,
        "## 2. `hopak-quinn` `FastDropCache` Pre-GMAC Throughput ({} entries)\n",
        fast_drop.table_entries
    );
    let _ = writeln!(out, "| Lookup Class | Throughput | Latency | Hits / Lookups |");
    let _ = writeln!(out, "|---|---:|---:|---:|");
    for m in &fast_drop.metrics {
        let _ = writeln!(
            out,
            "| {} | {:.2} Mpps | {:.2} ns/pkt | {} / {} |",
            m.label, m.mpps, m.ns_per_pkt, m.hits, m.lookups
        );
    }
    let _ = writeln!(out);
}

fn format_markdown(
    quick: bool,
    core: &CoreSprayReport,
    fast_drop: &FastDropReport,
    quinn: &QuinnFloodReport,
    spoof_mobile: &SpoofAndMobileReport,
) -> String {
    let mut out = String::with_capacity(2048);
    let mode = if quick { "quick" } else { "full" };
    let _ = writeln!(out, "# Hopak UDP Port Defense Load Benchmark (`{mode}`)\n");
    append_core_and_fast_drop(&mut out, core, fast_drop);

    let _ = writeln!(
        out,
        "## 3. Live CNSA 2.0 (`ML-KEM-1024 + ML-DSA-87`) Tunnel Under UDP Flood\n"
    );
    let _ = writeln!(
        out,
        "| Phase | Goodput | Packet Rate | RTT p50 / p99 | Delivered |\n\
         |---|---:|---:|---:|---:|\n\
         | Baseline (no attack) | {:.1} Mbps | {:.1} kpps | {} / {} µs | {}/{} |\n\
         | Under 4-socket flood (defense active) | {:.1} Mbps ({:.1}%) | {:.1} kpps | {} / {} µs | {}/{} |\n",
        quinn.baseline.goodput_mbps,
        quinn.baseline.goodput_kpps,
        quinn.baseline.rtt_p50_us,
        quinn.baseline.rtt_p99_us,
        quinn.baseline.packets_delivered,
        quinn.baseline.packets_sent,
        quinn.under_attack.goodput_mbps,
        quinn.goodput_retention_pct,
        quinn.under_attack.goodput_kpps,
        quinn.under_attack.rtt_p50_us,
        quinn.under_attack.rtt_p99_us,
        quinn.under_attack.packets_delivered,
        quinn.under_attack.packets_sent,
    );
    let _ = writeln!(
        out,
        "- Attackers auto-banned: **{}/{}** in **{} ms** | Attacker packets sent: **{}** | Pre-GMAC `FastDropCache` drops: **{}** | Peer never banned: **{}**\n",
        quinn.attackers_banned,
        quinn.attacker_sockets,
        quinn.time_to_ban_ms,
        quinn.attacker_pkts_sent,
        quinn.fast_drop_dropped,
        quinn.peer_never_banned,
    );

    let _ = writeln!(
        out,
        "## 4. Spoofed Active-Peer IP Resilience & Mobile `ShedMemory`\n"
    );
    let _ = writeln!(
        out,
        "- **Spoofed peer IP:** {} spoofed UDP packets sent from peer IP -> **{}** known-peer reject batches ignored, **{}** bans installed, peer probes delivered **{}/{}** (RTT p50 {} µs / p99 {} µs).\n\
         - **Mobile `ShedMemory` ({} flooded sources):** idle **{:.2} KiB**, under flood **{:.2} KiB** (peak **{:.2} KiB**, gate < {:.0} KiB), post-shed **{:.2} KiB**; tracked sources **{} -> {}**, active bans preserved **{} -> {}**.\n",
        spoof_mobile.spoof.spoof_pkts_sent,
        spoof_mobile.spoof.known_peer_rejects_ignored,
        spoof_mobile.spoof.bans_installed,
        spoof_mobile.spoof.probes_delivered,
        spoof_mobile.spoof.probes_sent,
        spoof_mobile.spoof.rtt_p50_us,
        spoof_mobile.spoof.rtt_p99_us,
        spoof_mobile.mobile.flood_sources,
        spoof_mobile.mobile.idle_heap_kib,
        spoof_mobile.mobile.flood_heap_kib,
        spoof_mobile.mobile.flood_peak_kib,
        spoof_mobile.mobile.budget_ceiling_kib,
        spoof_mobile.mobile.post_shed_heap_kib,
        spoof_mobile.mobile.tracked_before_shed,
        spoof_mobile.mobile.tracked_after_shed,
        spoof_mobile.mobile.bans_before_shed,
        spoof_mobile.mobile.bans_after_shed,
    );
    out
}

fn write_output(path: &PathBuf, content: &str) -> BenchResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| BenchError::new("create_dir_all", err))?;
    }
    fs::write(path, content).map_err(|err| BenchError::new("write_output", err))
}

async fn run_all(opts: &CliOptions) -> BenchResult<bool> {
    let _ = writeln!(std::io::stderr(), "[1/4] Ring-1 UdpDefense random-IP spray...");
    let core = bench_core::run(opts.quick)?;

    let _ = writeln!(
        std::io::stderr(),
        "[2/4] hopak-quinn FastDropCache pre-GMAC throughput..."
    );
    let fast_drop = bench_fast_drop::run(opts.quick)?;

    let _ = writeln!(
        std::io::stderr(),
        "[3/4] Live CNSA 2.0 QuinnBackend under simultaneous UDP flood..."
    );
    let quinn = bench_quinn_flood::run(opts.quick).await?;

    let _ = writeln!(
        std::io::stderr(),
        "[4/4] Spoofed active-peer IP resilience + Mobile ShedMemory..."
    );
    let spoof_mobile = bench_spoof_mobile::run(opts.quick).await?;

    let all_passed = core.passed && fast_drop.passed && quinn.passed && spoof_mobile.passed;
    let timestamp_unix_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    let report_json: Value = json!({
        "schema_version": 1,
        "suite": "s8-defense-load",
        "mode": if opts.quick { "quick" } else { "full" },
        "timestamp_unix_s": timestamp_unix_s,
        "all_passed": all_passed,
        "benchmarks": {
            "core_random_ip_spray": core.to_json(),
            "fast_drop_cache": fast_drop.to_json(),
            "quinn_cnsa_live_flood": quinn.to_json(),
            "spoof_and_mobile": spoof_mobile.to_json(),
        }
    });

    let markdown = format_markdown(opts.quick, &core, &fast_drop, &quinn, &spoof_mobile);
    let _ = write!(std::io::stdout(), "{markdown}");

    if let Some(json_path) = &opts.json_out {
        let serialized = serde_json::to_string_pretty(&report_json)
            .map_err(|err| BenchError::new("serialize_json", err))?;
        write_output(json_path, &format!("{serialized}\n"))?;
        let _ = writeln!(std::io::stderr(), "Wrote JSON report to {}", json_path.display());
    }
    if let Some(md_path) = &opts.markdown_out {
        write_output(md_path, &markdown)?;
        let _ = writeln!(
            std::io::stderr(),
            "Wrote Markdown summary to {}",
            md_path.display()
        );
    }

    Ok(all_passed)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> ExitCode {
    let opts = match parse_args() {
        Ok(opts) => opts,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "error: {err}");
            return ExitCode::FAILURE;
        }
    };

    match run_all(&opts).await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            let _ = writeln!(
                std::io::stderr(),
                "s8-defense-load: one or more defense invariants FAILED"
            );
            ExitCode::FAILURE
        }
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "s8-defense-load failed: {err}");
            ExitCode::FAILURE
        }
    }
}
