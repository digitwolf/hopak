//! Spike S9: Real `SIGPROF` CPU call-stack profiler and `#[global_allocator]` memory allocation
//! call-stack profiler for Hopak's CNSA 2.0 (`ML-KEM-1024 + ML-DSA-87`) PQC QUIC data plane.
//!
//! Emits Brendan-Gregg folded stack files (`cpu.folded`, `mem.folded`) symbolized via `addr2line`
//! plus a structured JSON summary of throughput, allocation rate per packet, size-class histograms,
//! and idle/peak/retained/post-teardown heap metrics.

mod cpu_sampler;
mod mem_profiler;
mod stack_walk;
mod symbolize;
mod workload;

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::mem_profiler::{ProfilingAlloc, SIZE_BUCKET_COUNT, SIZE_BUCKET_LABELS};
use crate::stack_walk::register_current_thread_stack;
use crate::symbolize::fold_weighted_stacks;
use crate::workload::run_profiled_workload;

#[global_allocator]
static ALLOC: ProfilingAlloc = ProfilingAlloc;

#[derive(Debug)]
struct CliOpts {
    duration_s: u64,
    cpu_folded: PathBuf,
    mem_folded: PathBuf,
    json_out: PathBuf,
}

impl Default for CliOpts {
    fn default() -> Self {
        Self {
            duration_s: 6,
            cpu_folded: PathBuf::from("/tmp/s9-cpu.folded"),
            mem_folded: PathBuf::from("/tmp/s9-mem.folded"),
            json_out: PathBuf::from("/tmp/s9-perf-profile.json"),
        }
    }
}

fn parse_args() -> Result<CliOpts, String> {
    let mut opts = CliOpts::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--quick" => opts.duration_s = 2,
            "--duration" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--duration requires seconds".to_owned())?;
                opts.duration_s = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --duration `{raw}`"))?
                    .clamp(1, 60);
            }
            "--cpu-folded" => {
                let path = args
                    .next()
                    .ok_or_else(|| "--cpu-folded requires a path".to_owned())?;
                opts.cpu_folded = PathBuf::from(path);
            }
            "--mem-folded" => {
                let path = args
                    .next()
                    .ok_or_else(|| "--mem-folded requires a path".to_owned())?;
                opts.mem_folded = PathBuf::from(path);
            }
            "--json" => {
                let path = args.next().ok_or_else(|| "--json requires a path".to_owned())?;
                opts.json_out = PathBuf::from(path);
            }
            "-h" | "--help" => {
                let _ = writeln!(
                    std::io::stdout(),
                    "Usage: s9-perf-profile [--quick] [--duration <secs>] [--cpu-folded <path>] [--mem-folded <path>] [--json <path>]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    Ok(opts)
}

fn write_file_ensuring_parent(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all {}: {e}", parent.display()))?;
    }
    fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))
}

fn build_report_json(
    opts: &CliOpts,
    out: &workload::ProfileRunOutput,
    cpu_unique_stacks: usize,
    mem_unique_stacks: usize,
) -> Value {
    let mut size_classes: Vec<Value> = Vec::with_capacity(SIZE_BUCKET_COUNT);
    for i in 0..SIZE_BUCKET_COUNT {
        let label = SIZE_BUCKET_LABELS.get(i).copied().unwrap_or("unknown");
        let count = out.bucket_counts.get(i).copied().unwrap_or(0);
        let bytes = out.bucket_bytes.get(i).copied().unwrap_or(0);
        let pct_count = if out.window_alloc_count > 0 {
            (count as f64 / out.window_alloc_count as f64) * 100.0
        } else {
            0.0
        };
        let pct_bytes = if out.window_alloc_bytes > 0 {
            (bytes as f64 / out.window_alloc_bytes as f64) * 100.0
        } else {
            0.0
        };
        size_classes.push(json!({
            "bucket": label,
            "alloc_count": count,
            "alloc_bytes": bytes,
            "pct_count": (pct_count * 100.0).round() / 100.0,
            "pct_bytes": (pct_bytes * 100.0).round() / 100.0,
        }));
    }

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    json!({
        "schema_version": 1,
        "suite": "s9-perf-profile",
        "timestamp_unix_s": ts,
        "cnsa_profile": "ML-KEM-1024 + ML-DSA-87 (SelfIssued, AES-256-GCM + outer AES-256-GMAC)",
        "workload": {
            "duration_s": (out.duration_s * 1000.0).round() / 1000.0,
            "packet_len_bytes": out.packet_len,
            "tx_packets_peer_to_hub": out.tx_packets_peer_to_hub,
            "rx_packets_peer_to_hub": out.rx_packets_peer_to_hub,
            "tx_packets_hub_to_peer": out.tx_packets_hub_to_peer,
            "rx_packets_hub_to_peer": out.rx_packets_hub_to_peer,
            "total_delivered_packets": out.total_delivered_packets,
            "total_delivered_bytes": out.total_delivered_bytes,
            "bidir_goodput_mbps": (out.bidir_goodput_mbps * 100.0).round() / 100.0,
            "bidir_kpps": (out.bidir_kpps * 100.0).round() / 100.0,
        },
        "cpu_profile": {
            "sampler": "SIGPROF (ITIMER_PROF 997 Hz, verified FP unwind + addr2line -C -f -i)",
            "signals_received": out.cpu_signals_total,
            "samples_captured": out.cpu_samples.len(),
            "samples_dropped": out.cpu_samples_dropped,
            "unique_stacks": cpu_unique_stacks,
            "folded_path": opts.cpu_folded.display().to_string(),
        },
        "memory_profile": {
            "sampler": "GlobalAlloc System wrapper (stride=16 for <4KiB, stride=1 for >=4KiB, byte-weighted)",
            "samples_captured": out.mem_samples.len(),
            "samples_dropped": out.mem_samples_dropped,
            "unique_stacks": mem_unique_stacks,
            "folded_path": opts.mem_folded.display().to_string(),
            "idle_heap_bytes": out.idle_heap_bytes,
            "peak_heap_bytes": out.peak_heap_bytes,
            "post_steady_retained_bytes": out.post_steady_retained_bytes,
            "post_teardown_retained_bytes": out.post_teardown_retained_bytes,
            "window_alloc_count": out.window_alloc_count,
            "window_dealloc_count": out.window_dealloc_count,
            "window_realloc_count": out.window_realloc_count,
            "window_alloc_bytes": out.window_alloc_bytes,
            "window_dealloc_bytes": out.window_dealloc_bytes,
            "allocs_per_packet": (out.allocs_per_packet * 1000.0).round() / 1000.0,
            "bytes_alloc_per_packet": (out.bytes_alloc_per_packet * 100.0).round() / 100.0,
            "size_classes": size_classes,
        },
    })
}

fn run(opts: &CliOpts) -> Result<(), String> {
    register_current_thread_stack();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("s9-quinn-worker")
        .on_thread_start(register_current_thread_stack)
        .enable_all()
        .build()
        .map_err(|e| format!("build tokio runtime: {e}"))?;

    let _ = writeln!(
        std::io::stderr(),
        "[s9-perf-profile] running {}s bidirectional CNSA 2.0 (ML-KEM-1024 + ML-DSA-87) data-plane profiling...",
        opts.duration_s
    );
    let out = rt.block_on(run_profiled_workload(Duration::from_secs(opts.duration_s)))?;

    let _ = writeln!(
        std::io::stderr(),
        "[s9-perf-profile] symbolizing {} CPU stacks and {} memory allocation stacks via addr2line...",
        out.cpu_samples.len(),
        out.mem_samples.len()
    );

    let (cpu_folded_text, cpu_unique_stacks) = fold_weighted_stacks(&out.cpu_samples);
    let (mem_folded_text, mem_unique_stacks) = fold_weighted_stacks(&out.mem_samples);

    write_file_ensuring_parent(&opts.cpu_folded, &cpu_folded_text)?;
    write_file_ensuring_parent(&opts.mem_folded, &mem_folded_text)?;

    let doc = build_report_json(opts, &out, cpu_unique_stacks, mem_unique_stacks);
    let pretty = serde_json::to_string_pretty(&doc).map_err(|e| format!("serialize json: {e}"))?;
    write_file_ensuring_parent(&opts.json_out, &(pretty + "\n"))?;

    let _ = writeln!(
        std::io::stdout(),
        "s9-perf-profile OK: {:.1} Mbps ({:.1} kpps, {} pkts) | CPU samples={} (unique={}) | MEM samples={} (unique={}) | {:.2} allocs/pkt, {:.0} B/pkt | heap idle={:.2} MiB peak={:.2} MiB retained={:.2} MiB teardown={:.2} MiB",
        out.bidir_goodput_mbps,
        out.bidir_kpps,
        out.total_delivered_packets,
        out.cpu_samples.len(),
        cpu_unique_stacks,
        out.mem_samples.len(),
        mem_unique_stacks,
        out.allocs_per_packet,
        out.bytes_alloc_per_packet,
        out.idle_heap_bytes as f64 / (1024.0 * 1024.0),
        out.peak_heap_bytes as f64 / (1024.0 * 1024.0),
        out.post_steady_retained_bytes as f64 / (1024.0 * 1024.0),
        out.post_teardown_retained_bytes as f64 / (1024.0 * 1024.0),
    );
    Ok(())
}

fn main() -> ExitCode {
    let opts = match parse_args() {
        Ok(o) => o,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "s9-perf-profile error: {err}");
            return ExitCode::FAILURE;
        }
    };
    match run(&opts) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "s9-perf-profile error: {err}");
            ExitCode::FAILURE
        }
    }
}
