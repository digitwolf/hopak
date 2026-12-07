#!/usr/bin/env python3
"""Release Performance Gate & Regression Detector for Hopak.

Runs Hopak's self-contained Rust performance suites (`spikes/s9-perf-profile` and
`spikes/s8-defense-load`), enforces hard design budgets and invariants from
`tools/perf-budgets.json`, and detects performance regressions against a previous
release baseline using interleaved same-runner A/B execution (or cross-host
historical comparison when an older baseline tag cannot be built locally).

Also verifies stripped release binary sizes (`hopak`, `hopakd`, `hopak-coord`)
against hard size ceilings and previous-release regression budgets.

Zero external dependencies (Python 3 stdlib only), zero personal data.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

MIB = 1024.0 * 1024.0
SEMVER_TAG_RE = re.compile(
    r"^v(?P<major>0|[1-9][0-9]*)\.(?P<minor>0|[1-9][0-9]*)\.(?P<patch>0|[1-9][0-9]*)"
    r"(?:-(?P<prerelease>[0-9A-Za-z.-]+))?$"
)


def parse_semver_tag(tag: str) -> tuple[int, int, int, tuple[tuple[int, int | str], ...] | None] | None:
    """Parse a `vX.Y.Z[-prerelease]` tag into a sortable SemVer key, or `None`."""
    m = SEMVER_TAG_RE.fullmatch(tag.strip())
    if not m:
        return None
    major = int(m.group("major"))
    minor = int(m.group("minor"))
    patch = int(m.group("patch"))
    pre_raw = m.group("prerelease")
    if pre_raw is None:
        return (major, minor, patch, None)
    parts: list[tuple[int, int | str]] = []
    for ident in pre_raw.split("."):
        if ident.isdigit():
            parts.append((0, int(ident)))
        else:
            parts.append((1, ident))
    return (major, minor, patch, tuple(parts))


def semver_sort_key(
    parsed: tuple[int, int, int, tuple[tuple[int, int | str], ...] | None],
) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
    """Convert `parse_semver_tag` output into a strictly comparable SemVer 2.0 tuple."""
    major, minor, patch, pre = parsed
    # Stable release (pre is None) sorts AFTER any prerelease of the same X.Y.Z.
    if pre is None:
        return (major, minor, patch, 1, ())
    return (major, minor, patch, 0, pre)


def resolve_previous_release_tag(
    current_tag: str,
    available_tags: list[str],
    *,
    include_prereleases: bool = False,
) -> str | None:
    """Return the highest SemVer release tag strictly older than `current_tag`."""
    cur_parsed = parse_semver_tag(current_tag)
    cur_key = semver_sort_key(cur_parsed) if cur_parsed is not None else None

    candidates: list[tuple[tuple[int, int, int, int, tuple[tuple[int, int | str], ...]], str]] = []
    for tag in available_tags:
        cleaned = tag.strip()
        if not cleaned or cleaned == current_tag:
            continue
        parsed = parse_semver_tag(cleaned)
        if parsed is None:
            continue
        is_prerelease = parsed[3] is not None
        if is_prerelease and not include_prereleases:
            continue
        key = semver_sort_key(parsed)
        if cur_key is not None and key >= cur_key:
            continue
        candidates.append((key, cleaned))

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def list_git_tags(repo_root: Path) -> list[str]:
    """List local `v*.*.*` git tags in `repo_root`."""
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "tag", "--list", "v*.*.*"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def git_short_rev(repo_root: Path, ref: str = "HEAD") -> str:
    """Return short commit hash for `ref`, or `unknown`."""
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--short=12", ref],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return "unknown"
    return proc.stdout.strip() or "unknown"


def read_cpu_model() -> str:
    """Read generic CPU model name from `/proc/cpuinfo` without personal data."""
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        try:
            for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("model name") and ":" in line:
                    return line.split(":", 1)[1].strip()
        except OSError:
            pass
    return platform.processor() or platform.machine() or "unknown"


def capture_environment() -> dict[str, Any]:
    """Capture non-personal hardware/kernel metadata for perf provenance."""
    return {
        "cpu_model": read_cpu_model(),
        "logical_cpus": os.cpu_count() or 0,
        "arch": platform.machine() or "unknown",
        "os": platform.system() or "unknown",
        "kernel_release": platform.release() or "unknown",
    }


def extract_s9_sample(s9_doc: dict[str, Any]) -> tuple[dict[str, float], dict[str, bool]]:
    """Extract normalized metric values from one `s9-perf-profile` JSON document."""
    workload = s9_doc.get("workload", {})
    mem = s9_doc.get("memory_profile", {})
    metrics: dict[str, float] = {
        "s9.bidir_goodput_mbps": float(workload["bidir_goodput_mbps"]),
        "s9.bidir_kpps": float(workload["bidir_kpps"]),
        "s9.allocs_per_packet": float(mem["allocs_per_packet"]),
        "s9.bytes_alloc_per_packet": float(mem["bytes_alloc_per_packet"]),
        "s9.idle_heap_mib": round(float(mem["idle_heap_bytes"]) / MIB, 4),
        "s9.peak_heap_mib": round(float(mem["peak_heap_bytes"]) / MIB, 4),
        "s9.post_steady_retained_mib": round(float(mem["post_steady_retained_bytes"]) / MIB, 4),
        "s9.post_teardown_retained_mib": round(float(mem["post_teardown_retained_bytes"]) / MIB, 4),
    }
    return metrics, {}


def extract_s8_sample(s8_doc: dict[str, Any]) -> tuple[dict[str, float], dict[str, bool]]:
    """Extract normalized metrics and boolean invariants from one `s8-defense-load` JSON document."""
    benches = s8_doc.get("benchmarks", {})
    core = benches.get("core_random_ip_spray", {})
    fast = benches.get("fast_drop_cache", {})
    quinn = benches.get("quinn_cnsa_live_flood", {})
    spoof_mob = benches.get("spoof_and_mobile", {})
    spoof = spoof_mob.get("spoof_resilience", {})
    mobile = spoof_mob.get("mobile_shed_memory", {})

    fast_metrics = fast.get("metrics", [])
    if not fast_metrics:
        raise ValueError("s8-defense-load JSON missing fast_drop_cache.metrics")
    fast_by_case = {str(m["case"]): float(m["mpps"]) for m in fast_metrics}
    fast_min_mpps = min(fast_by_case.values())
    fast_v4_mpps = fast_by_case.get("banned_v4_32", fast_min_mpps)

    metrics: dict[str, float] = {
        "s8.core_ops_per_sec": float(core["ops_per_sec"]),
        "s8.core_p50_ns": float(core["step_latency_ns"]["p50"]),
        "s8.core_p99_ns": float(core["step_latency_ns"]["p99"]),
        "s8.core_peak_tracked_sources": float(core["bounds"]["peak_tracked_sources"]),
        "s8.core_peak_active_bans": float(core["bounds"]["peak_active_bans"]),
        "s8.core_heap_peak_kib": float(core["memory"]["heap_peak_kib"]),
        "s8.fast_drop_min_mpps": fast_min_mpps,
        "s8.fast_drop_v4_mpps": fast_v4_mpps,
        "s8.quinn_baseline_goodput_mbps": float(quinn["baseline"]["goodput_mbps"]),
        "s8.quinn_flood_goodput_mbps": float(quinn["under_attack"]["goodput_mbps"]),
        "s8.quinn_flood_retention_pct": float(quinn["goodput_retention_pct"]),
        "s8.quinn_time_to_ban_ms": float(quinn["attack"]["time_to_ban_ms"]),
        "s8.mobile_flood_peak_kib": float(mobile["flood_peak_kib"]),
        "s8.mobile_post_shed_kib": float(mobile["post_shed_heap_kib"]),
    }

    invariants: dict[str, bool] = {
        "s8.all_passed": bool(s8_doc.get("all_passed", False)),
        "s8.core_flood_disarmed_cleanly": bool(core.get("flood_mode", {}).get("disarmed_cleanly", False)),
        "s8.core_ipv6_slash64_escalated": bool(core.get("ipv6_slash64_escalated", False)),
        "s8.quinn_peer_never_banned": bool(quinn.get("attack", {}).get("peer_never_banned", False)),
        "s8.spoof_passed": bool(spoof.get("passed", False)),
        "s8.mobile_passed": bool(mobile.get("passed", False)),
    }
    return metrics, invariants


def aggregate_samples(
    samples: list[tuple[dict[str, float], dict[str, bool]]],
) -> dict[str, Any]:
    """Aggregate repeated benchmark runs using exact medians for metrics and logical AND for invariants."""
    if not samples:
        raise ValueError("cannot aggregate empty sample list")

    metric_series: dict[str, list[float]] = {}
    invariant_series: dict[str, list[bool]] = {}
    for m_map, inv_map in samples:
        for k, v in m_map.items():
            metric_series.setdefault(k, []).append(v)
        for k, v in inv_map.items():
            invariant_series.setdefault(k, []).append(v)

    medians = {k: round(float(statistics.median(vals)), 4) for k, vals in sorted(metric_series.items())}
    raw_series = {k: [round(v, 4) for v in vals] for k, vals in sorted(metric_series.items())}
    invariants = {k: all(vals) for k, vals in sorted(invariant_series.items())}

    return {
        "iterations": len(samples),
        "metrics": medians,
        "invariants": invariants,
        "raw_samples": raw_series,
    }


def merge_suite_aggregates(s9_agg: dict[str, Any], s8_agg: dict[str, Any]) -> dict[str, Any]:
    """Combine aggregated `s9` and `s8` datasets into a single normalized snapshot."""
    metrics: dict[str, float] = {}
    metrics.update(s9_agg["metrics"])
    metrics.update(s8_agg["metrics"])

    invariants: dict[str, bool] = {}
    invariants.update(s9_agg["invariants"])
    invariants.update(s8_agg["invariants"])

    raw_samples: dict[str, list[float]] = {}
    raw_samples.update(s9_agg["raw_samples"])
    raw_samples.update(s8_agg["raw_samples"])

    return {
        "iterations": {
            "s9": s9_agg["iterations"],
            "s8": s8_agg["iterations"],
        },
        "metrics": metrics,
        "invariants": invariants,
        "raw_samples": raw_samples,
    }


def pct_change(baseline: float, current: float) -> float:
    """Return signed percentage change `((current - baseline) / baseline) * 100`."""
    if baseline == 0.0:
        return 0.0 if current == 0.0 else 100.0
    return round(((current - baseline) / baseline) * 100.0, 2)


def evaluate_snapshot(
    current: dict[str, Any],
    budgets: dict[str, Any],
    *,
    baseline: dict[str, Any] | None = None,
    comparison_mode: str = "none",
    allow_regression: bool = False,
) -> dict[str, Any]:
    """Evaluate hard invariants, hard budgets, and optional baseline regression thresholds.

    `comparison_mode`:
      - `"none"`: hard invariants + hard budgets only.
      - `"same-runner"`: both `structural` and `timing` metrics fail on regression beyond threshold.
      - `"cross-host"`: `structural` metrics fail strictly; `timing` metrics emit advisory warnings.

    `allow_regression`:
      - Never relaxes hard invariants or hard budgets.
      - Downgrades baseline delta regression failures to advisory warnings.
    """
    inv_results: list[dict[str, Any]] = []
    hard_failures: list[str] = []
    regression_failures: list[str] = []
    warnings: list[str] = []

    cur_invariants = current.get("invariants", {})
    for spec in budgets.get("invariants", []):
        inv_id = str(spec["id"])
        required = bool(spec.get("required", True))
        actual = bool(cur_invariants.get(inv_id, False))
        status = "PASS" if actual == required else "FAIL"
        if status == "FAIL":
            hard_failures.append(f"Invariant failed: {spec['label']} ({inv_id}={actual}, required={required})")
        inv_results.append({
            "id": inv_id,
            "label": str(spec["label"]),
            "required": required,
            "actual": actual,
            "status": status,
        })

    cur_metrics = current.get("metrics", {})
    base_metrics = baseline.get("metrics", {}) if baseline is not None else {}
    metric_results: list[dict[str, Any]] = []

    for metric_id, spec in budgets.get("metrics", {}).items():
        if metric_id not in cur_metrics:
            hard_failures.append(f"Missing required metric `{metric_id}` in current perf snapshot")
            metric_results.append({
                "id": metric_id,
                "label": str(spec["label"]),
                "suite": str(spec["suite"]),
                "unit": str(spec["unit"]),
                "direction": str(spec["direction"]),
                "kind": str(spec["kind"]),
                "current": None,
                "baseline": base_metrics.get(metric_id),
                "delta_pct": None,
                "status": "FAIL",
                "reason": "metric missing from current snapshot",
            })
            continue

        cur_val = float(cur_metrics[metric_id])
        direction = str(spec["direction"])
        kind = str(spec["kind"])
        unit = str(spec["unit"])
        label = str(spec["label"])

        status = "PASS"
        reasons: list[str] = []

        # 1. Hard budget check (always enforced, regardless of baseline or allow_regression).
        if "min" in spec and cur_val < float(spec["min"]):
            status = "FAIL"
            msg = f"{label}: {cur_val:.2f} {unit} < hard floor {float(spec['min']):.2f} {unit}"
            reasons.append(msg)
            hard_failures.append(msg)
        if "max" in spec and cur_val > float(spec["max"]):
            status = "FAIL"
            msg = f"{label}: {cur_val:.2f} {unit} > hard ceiling {float(spec['max']):.2f} {unit}"
            reasons.append(msg)
            hard_failures.append(msg)

        # 2. Baseline regression comparison.
        base_val: float | None = None
        delta_pct_val: float | None = None
        if baseline is not None and comparison_mode != "none" and metric_id in base_metrics:
            base_val = float(base_metrics[metric_id])
            delta_pct_val = pct_change(base_val, cur_val)
            min_abs = float(spec.get("min_abs_delta", 0.0))

            if direction == "higher":
                # Regression means current dropped below baseline.
                no_reg_above = spec.get("no_regression_above")
                if no_reg_above is not None and cur_val >= float(no_reg_above):
                    reg_pct = 0.0
                    abs_reg = 0.0
                else:
                    reg_pct = -delta_pct_val if delta_pct_val < 0.0 else 0.0
                    abs_reg = max(0.0, base_val - cur_val)
            else:
                # Regression means current rose above baseline.
                no_reg_below = spec.get("no_regression_below")
                if no_reg_below is not None and cur_val <= float(no_reg_below):
                    reg_pct = 0.0
                    abs_reg = 0.0
                else:
                    reg_pct = delta_pct_val if delta_pct_val > 0.0 else 0.0
                    abs_reg = max(0.0, cur_val - base_val)

            if comparison_mode == "same-runner":
                limit_pct = spec.get("max_regression_pct")
                if limit_pct is not None and reg_pct > float(limit_pct) and abs_reg >= min_abs:
                    msg = (
                        f"{label} regressed by {reg_pct:.1f}% "
                        f"({base_val:.2f} -> {cur_val:.2f} {unit}, limit {float(limit_pct):.1f}%)"
                    )
                    if allow_regression:
                        if status == "PASS":
                            status = "WARN"
                        reasons.append(f"advisory (allow_regression): {msg}")
                        warnings.append(msg)
                    else:
                        status = "FAIL"
                        reasons.append(msg)
                        regression_failures.append(msg)
            elif comparison_mode == "cross-host":
                if kind == "structural" and "cross_host_max_regression_pct" in spec:
                    limit_pct = float(spec["cross_host_max_regression_pct"])
                    if reg_pct > limit_pct and abs_reg >= min_abs:
                        msg = (
                            f"{label} structural regression {reg_pct:.1f}% vs cross-host baseline "
                            f"({base_val:.2f} -> {cur_val:.2f} {unit}, limit {limit_pct:.1f}%)"
                        )
                        if allow_regression:
                            if status == "PASS":
                                status = "WARN"
                            reasons.append(f"advisory (allow_regression): {msg}")
                            warnings.append(msg)
                        else:
                            status = "FAIL"
                            reasons.append(msg)
                            regression_failures.append(msg)
                elif "cross_host_warn_pct" in spec:
                    warn_pct = float(spec["cross_host_warn_pct"])
                    if reg_pct > warn_pct and abs_reg >= min_abs:
                        msg = (
                            f"{label} shifted by {reg_pct:.1f}% vs cross-host baseline "
                            f"({base_val:.2f} -> {cur_val:.2f} {unit}, warn>{warn_pct:.1f}%)"
                        )
                        if status == "PASS":
                            status = "WARN"
                        reasons.append(msg)
                        warnings.append(msg)

        metric_results.append({
            "id": metric_id,
            "label": label,
            "suite": str(spec["suite"]),
            "unit": unit,
            "direction": direction,
            "kind": kind,
            "current": round(cur_val, 4),
            "baseline": round(base_val, 4) if base_val is not None else None,
            "delta_pct": delta_pct_val,
            "budget_min": spec.get("min"),
            "budget_max": spec.get("max"),
            "max_regression_pct": spec.get("max_regression_pct"),
            "status": status,
            "reason": "; ".join(reasons),
        })

    passed = len(hard_failures) == 0 and len(regression_failures) == 0
    return {
        "passed": passed,
        "comparison_mode": comparison_mode,
        "allow_regression": allow_regression,
        "hard_failures": hard_failures,
        "regression_failures": regression_failures,
        "warnings": warnings,
        "invariants": inv_results,
        "metrics": metric_results,
    }


def evaluate_binaries(
    bin_sizes_bytes: dict[str, int],
    budgets: dict[str, Any],
    *,
    target: str,
    baseline_sizes_bytes: dict[str, int] | None = None,
    allow_regression: bool = False,
) -> dict[str, Any]:
    """Check stripped release binary sizes against ceilings and optional baseline sizes."""
    hard_failures: list[str] = []
    regression_failures: list[str] = []
    warnings: list[str] = []
    rows: list[dict[str, Any]] = []

    for name, spec in budgets.get("binaries", {}).items():
        if name not in bin_sizes_bytes:
            msg = f"Missing release binary `{name}` for target `{target}`"
            hard_failures.append(msg)
            rows.append({
                "binary": name,
                "label": str(spec["label"]),
                "target": target,
                "size_bytes": None,
                "size_mib": None,
                "baseline_mib": None,
                "delta_pct": None,
                "max_mib": float(spec["max_mib"]),
                "status": "FAIL",
                "reason": msg,
            })
            continue

        size_bytes = int(bin_sizes_bytes[name])
        size_mib = round(size_bytes / MIB, 3)
        max_mib = float(spec["max_mib"])
        status = "PASS"
        reasons: list[str] = []

        if size_mib > max_mib:
            status = "FAIL"
            msg = f"{name} ({target}): {size_mib:.2f} MiB > hard ceiling {max_mib:.2f} MiB"
            reasons.append(msg)
            hard_failures.append(msg)

        base_mib: float | None = None
        delta_pct_val: float | None = None
        if baseline_sizes_bytes and name in baseline_sizes_bytes:
            base_mib = round(int(baseline_sizes_bytes[name]) / MIB, 3)
            delta_pct_val = pct_change(base_mib, size_mib)
            abs_delta = max(0.0, size_mib - base_mib)
            limit_pct = float(spec.get("max_regression_pct", 15.0))
            min_abs = float(spec.get("min_abs_delta_mib", 0.5))
            if delta_pct_val > limit_pct and abs_delta >= min_abs:
                msg = (
                    f"{name} ({target}) grew by +{delta_pct_val:.1f}% "
                    f"({base_mib:.2f} -> {size_mib:.2f} MiB, limit +{limit_pct:.1f}%)"
                )
                if allow_regression:
                    if status == "PASS":
                        status = "WARN"
                    reasons.append(f"advisory (allow_regression): {msg}")
                    warnings.append(msg)
                else:
                    status = "FAIL"
                    reasons.append(msg)
                    regression_failures.append(msg)

        rows.append({
            "binary": name,
            "label": str(spec["label"]),
            "target": target,
            "size_bytes": size_bytes,
            "size_mib": size_mib,
            "baseline_mib": base_mib,
            "delta_pct": delta_pct_val,
            "max_mib": max_mib,
            "status": status,
            "reason": "; ".join(reasons),
        })

    return {
        "target": target,
        "passed": len(hard_failures) == 0 and len(regression_failures) == 0,
        "hard_failures": hard_failures,
        "regression_failures": regression_failures,
        "warnings": warnings,
        "binaries": rows,
        "sizes_bytes": bin_sizes_bytes,
    }


def _fmt_val(val: float | None, unit: str) -> str:
    if val is None:
        return "—"
    if unit in ("ops/s", "ns", "entries", "ms"):
        return f"{val:,.0f}"
    if unit == "allocs/pkt":
        return f"{val:.3f}"
    if unit in ("B/pkt", "Mbps", "kpps", "Mpps", "%", "KiB", "MiB"):
        return f"{val:,.2f}"
    return f"{val:,.2f}"


def _fmt_budget(row: dict[str, Any]) -> str:
    unit = row["unit"]
    parts: list[str] = []
    if row.get("budget_min") is not None:
        parts.append(f">= {_fmt_val(float(row['budget_min']), unit)}")
    if row.get("budget_max") is not None:
        parts.append(f"<= {_fmt_val(float(row['budget_max']), unit)}")
    if row.get("max_regression_pct") is not None:
        sign = "-" if row["direction"] == "higher" else "+"
        parts.append(f"delta {sign}{float(row['max_regression_pct']):.0f}%")
    return " / ".join(parts) if parts else "—"


def render_markdown_summary(report: dict[str, Any]) -> str:
    """Render a concise, release-ready Markdown summary for GitHub Step Summary and Release Notes."""
    verdict = report["evaluation"]
    meta = report.get("metadata", {})
    status_label = "PASS" if verdict["passed"] else "FAIL"
    lines: list[str] = [
        f"## Hopak Release Performance & Regression Gate: {status_label}",
        "",
    ]

    tag = meta.get("tag") or "working-tree"
    commit = meta.get("commit") or "unknown"
    base_label = meta.get("baseline_label") or "none"
    mode = verdict.get("comparison_mode", "none")
    env = report.get("environment", {})

    lines.append(
        f"- **Release:** `{tag}` (`{commit}`) | **Baseline:** `{base_label}` "
        f"(mode: `{mode}`)"
    )
    lines.append(
        f"- **Runner:** {env.get('cpu_model', 'unknown')} "
        f"({env.get('logical_cpus', '?')} vCPU, `{env.get('arch', '?')}`, "
        f"kernel `{env.get('kernel_release', '?')}`)"
    )
    iters = report.get("current", {}).get("iterations", {})
    if iters:
        lines.append(
            f"- **Sampling:** median of `s9` x{iters.get('s9', '?')} "
            f"and `s8` x{iters.get('s8', '?')}"
        )
    if verdict.get("allow_regression"):
        lines.append("- **Override:** `allow_regression=true` (A/B deltas advisory; hard budgets enforced)")
    lines.append("")

    if verdict["hard_failures"]:
        lines.append("### Hard Budget / Invariant Failures")
        for msg in verdict["hard_failures"]:
            lines.append(f"- FAIL: {msg}")
        lines.append("")

    if verdict["regression_failures"]:
        lines.append("### Performance Regressions Detected")
        for msg in verdict["regression_failures"]:
            lines.append(f"- FAIL: {msg}")
        lines.append("")

    if verdict["warnings"]:
        lines.append("### Advisory Warnings")
        for msg in verdict["warnings"]:
            lines.append(f"- WARN: {msg}")
        lines.append("")

    has_baseline = any(r.get("baseline") is not None for r in verdict["metrics"])
    lines.append("### Benchmark Metrics")
    if has_baseline:
        lines.append("| Suite | Metric | Current | Baseline | Delta | Budget | Status |")
        lines.append("|---|---|---:|---:|---:|---|---|")
    else:
        lines.append("| Suite | Metric | Current | Budget | Status |")
        lines.append("|---|---|---:|---|---|")

    for row in verdict["metrics"]:
        cur_str = f"{_fmt_val(row['current'], row['unit'])} {row['unit']}"
        budget_str = _fmt_budget(row)
        if has_baseline:
            base_str = (
                f"{_fmt_val(row['baseline'], row['unit'])} {row['unit']}"
                if row["baseline"] is not None
                else "—"
            )
            delta_str = f"{row['delta_pct']:+.2f}%" if row["delta_pct"] is not None else "—"
            lines.append(
                f"| `{row['suite']}` | {row['label']} | {cur_str} | {base_str} | "
                f"{delta_str} | {budget_str} | **{row['status']}** |"
            )
        else:
            lines.append(
                f"| `{row['suite']}` | {row['label']} | {cur_str} | {budget_str} | **{row['status']}** |"
            )

    lines.append("")
    lines.append("### Hard Invariants")
    lines.append("| Invariant | Actual | Required | Status |")
    lines.append("|---|---|---|---|")
    for inv in verdict["invariants"]:
        lines.append(
            f"| {inv['label']} | `{inv['actual']}` | `{inv['required']}` | **{inv['status']}** |"
        )

    binaries_by_target = report.get("binaries", {})
    if binaries_by_target:
        lines.append("")
        lines.append("### Release Binary Sizes")
        lines.append("| Target | Binary | Size | Baseline | Delta | Ceiling | Status |")
        lines.append("|---|---|---:|---:|---:|---:|---|")
        for target, b_eval in sorted(binaries_by_target.items()):
            for brow in b_eval.get("binaries", []):
                sz = f"{brow['size_mib']:.2f} MiB" if brow["size_mib"] is not None else "—"
                bsz = f"{brow['baseline_mib']:.2f} MiB" if brow["baseline_mib"] is not None else "—"
                dlt = f"{brow['delta_pct']:+.2f}%" if brow["delta_pct"] is not None else "—"
                lines.append(
                    f"| `{target}` | `{brow['binary']}` | {sz} | {bsz} | {dlt} | "
                    f"<= {brow['max_mib']:.1f} MiB | **{brow['status']}** |"
                )

    lines.append("")
    return "\n".join(lines)


def build_spike_binary(
    checkout_dir: Path,
    spike_rel: str,
    bin_name: str,
    target_dir: Path,
    *,
    locked: bool,
    allow_unlock_fallback: bool,
    offline: bool,
) -> Path:
    """Build a standalone spike binary (`s9-perf-profile` or `s8-defense-load`) in release mode."""
    manifest = checkout_dir / spike_rel / "Cargo.toml"
    if not manifest.is_file():
        raise FileNotFoundError(f"missing benchmark manifest: {manifest}")

    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    if bin_name == "s9-perf-profile":
        # Preserve frame pointers so SIGPROF stack walking stays accurate on every toolchain.
        existing = env.get("RUSTFLAGS", "").strip()
        if "force-frame-pointers" not in existing:
            env["RUSTFLAGS"] = f"{existing} -C force-frame-pointers=yes".strip()

    def _run(use_locked: bool) -> subprocess.CompletedProcess[str]:
        cmd = ["cargo", "build", "--release", "--manifest-path", str(manifest)]
        if use_locked:
            cmd.append("--locked")
        if offline:
            cmd.append("--offline")
        return subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)

    proc = _run(locked)
    if proc.returncode != 0 and locked and allow_unlock_fallback:
        print(
            f"[perf_gate] locked build failed for {bin_name} at {checkout_dir}; retrying unlocked...",
            file=sys.stderr,
        )
        proc = _run(False)

    if proc.returncode != 0:
        tail = "\n".join((proc.stderr or proc.stdout).splitlines()[-40:])
        raise RuntimeError(f"failed building {bin_name} ({manifest}):\n{tail}")

    binary = target_dir / "release" / bin_name
    if not binary.is_file():
        raise FileNotFoundError(f"expected built binary at {binary}")
    return binary


def run_s9_once(binary: Path, duration_s: int, work_dir: Path, label: str) -> tuple[dict[str, float], dict[str, bool]]:
    """Run `s9-perf-profile` once and extract its normalized metrics."""
    cpu_folded = work_dir / f"{label}-cpu.folded"
    mem_folded = work_dir / f"{label}-mem.folded"
    json_path = work_dir / f"{label}-s9.json"
    cmd = [
        str(binary),
        "--duration",
        str(duration_s),
        "--cpu-folded",
        str(cpu_folded),
        "--mem-folded",
        str(mem_folded),
        "--json",
        str(json_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"s9-perf-profile failed (rc={proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
    doc = json.loads(json_path.read_text(encoding="utf-8"))
    return extract_s9_sample(doc)


def run_s8_once(binary: Path, quick: bool, work_dir: Path, label: str) -> tuple[dict[str, float], dict[str, bool]]:
    """Run `s8-defense-load` once and extract its normalized metrics and invariants."""
    json_path = work_dir / f"{label}-s8.json"
    cmd = [str(binary), "--json", str(json_path)]
    if quick:
        cmd.append("--quick")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    # Note: s8 exits non-zero when an invariant fails, but still writes JSON. Parse JSON if present!
    if not json_path.is_file():
        raise RuntimeError(f"s8-defense-load failed without JSON output (rc={proc.returncode}):\n{proc.stderr}")
    doc = json.loads(json_path.read_text(encoding="utf-8"))
    return extract_s8_sample(doc)


def _write_outputs(
    report: dict[str, Any],
    markdown: str,
    json_out: str | None,
    markdown_out: str | None,
    github_summary: bool,
) -> None:
    if json_out:
        p = Path(json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if markdown_out:
        p = Path(markdown_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(markdown, encoding="utf-8")
    if github_summary:
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with Path(summary_path).open("a", encoding="utf-8") as fh:
                fh.write("\n" + markdown + "\n")


def cmd_resolve_baseline(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    tags = list_git_tags(repo_root)
    prev = resolve_previous_release_tag(
        args.tag,
        tags,
        include_prereleases=bool(args.include_prereleases),
    )
    if prev:
        print(prev)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    budgets = json.loads(Path(args.budgets).read_text(encoding="utf-8"))
    defaults = budgets.get("runner_defaults", {})
    iterations = int(args.iterations or defaults.get("iterations", 3))
    s9_duration = int(args.s9_duration or defaults.get("s9_duration_s", 3))
    s8_quick = bool(args.s8_quick or defaults.get("s8_quick", False))

    baseline_ref: str | None = args.baseline_ref or None
    if args.auto_baseline and not baseline_ref and args.tag:
        baseline_ref = resolve_previous_release_tag(args.tag, list_git_tags(repo_root))

    with tempfile.TemporaryDirectory(prefix="hopak-perf-gate-") as tmp_str:
        tmp_dir = Path(tmp_str)
        cand_target = tmp_dir / "target-candidate"
        work_dir = tmp_dir / "runs"
        work_dir.mkdir(parents=True, exist_ok=True)

        print(f"[perf_gate] building candidate harnesses from {repo_root}...", file=sys.stderr)
        cand_s9 = build_spike_binary(
            repo_root,
            "spikes/s9-perf-profile",
            "s9-perf-profile",
            cand_target,
            locked=bool(args.locked),
            allow_unlock_fallback=not bool(args.locked),
            offline=bool(args.offline),
        )
        cand_s8 = build_spike_binary(
            repo_root,
            "spikes/s8-defense-load",
            "s8-defense-load",
            cand_target,
            locked=bool(args.locked),
            allow_unlock_fallback=not bool(args.locked),
            offline=bool(args.offline),
        )

        base_s9: Path | None = None
        base_s8: Path | None = None
        base_worktree: Path | None = None
        baseline_snapshot: dict[str, Any] | None = None
        comparison_mode = "none"
        baseline_label = "none"
        baseline_commit: str | None = None

        try:
            if baseline_ref:
                base_worktree = tmp_dir / "worktree-baseline"
                base_target = tmp_dir / "target-baseline"
                print(
                    f"[perf_gate] preparing same-runner A/B baseline worktree at `{baseline_ref}`...",
                    file=sys.stderr,
                )
                wt_proc = subprocess.run(
                    [
                        "git",
                        "-C",
                        str(repo_root),
                        "worktree",
                        "add",
                        "--detach",
                        str(base_worktree),
                        baseline_ref,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if wt_proc.returncode != 0:
                    print(
                        f"[perf_gate] WARNING: failed to checkout baseline `{baseline_ref}`: "
                        f"{wt_proc.stderr.strip()}",
                        file=sys.stderr,
                    )
                    base_worktree = None
                else:
                    try:
                        base_s9 = build_spike_binary(
                            base_worktree,
                            "spikes/s9-perf-profile",
                            "s9-perf-profile",
                            base_target,
                            locked=True,
                            allow_unlock_fallback=True,
                            offline=bool(args.offline),
                        )
                        base_s8 = build_spike_binary(
                            base_worktree,
                            "spikes/s8-defense-load",
                            "s8-defense-load",
                            base_target,
                            locked=True,
                            allow_unlock_fallback=True,
                            offline=bool(args.offline),
                        )
                        comparison_mode = "same-runner"
                        baseline_label = baseline_ref
                        baseline_commit = git_short_rev(repo_root, baseline_ref)
                    except (FileNotFoundError, RuntimeError) as exc:
                        print(
                            f"[perf_gate] WARNING: baseline `{baseline_ref}` could not be built on this "
                            f"runner ({exc}); falling back if baseline JSON was provided.",
                            file=sys.stderr,
                        )
                        base_s9 = None
                        base_s8 = None

            # Interleave baseline & candidate executions to cancel shared-runner thermal/CPU drift.
            cand_s9_samples: list[tuple[dict[str, float], dict[str, bool]]] = []
            cand_s8_samples: list[tuple[dict[str, float], dict[str, bool]]] = []
            base_s9_samples: list[tuple[dict[str, float], dict[str, bool]]] = []
            base_s8_samples: list[tuple[dict[str, float], dict[str, bool]]] = []

            for i in range(1, iterations + 1):
                if base_s9 is not None and base_s8 is not None:
                    print(f"[perf_gate] iter {i}/{iterations}: running baseline `{baseline_label}`...", file=sys.stderr)
                    base_s9_samples.append(run_s9_once(base_s9, s9_duration, work_dir, f"base-{i}"))
                    base_s8_samples.append(run_s8_once(base_s8, s8_quick, work_dir, f"base-{i}"))
                print(f"[perf_gate] iter {i}/{iterations}: running candidate...", file=sys.stderr)
                cand_s9_samples.append(run_s9_once(cand_s9, s9_duration, work_dir, f"cand-{i}"))
                cand_s8_samples.append(run_s8_once(cand_s8, s8_quick, work_dir, f"cand-{i}"))

            current_snapshot = merge_suite_aggregates(
                aggregate_samples(cand_s9_samples),
                aggregate_samples(cand_s8_samples),
            )

            if base_s9_samples and base_s8_samples:
                baseline_snapshot = merge_suite_aggregates(
                    aggregate_samples(base_s9_samples),
                    aggregate_samples(base_s8_samples),
                )
            elif args.baseline_json or args.fallback_baseline_json:
                bpath = Path(args.baseline_json or args.fallback_baseline_json)
                if bpath.is_file():
                    bdoc = json.loads(bpath.read_text(encoding="utf-8"))
                    baseline_snapshot = bdoc.get("current", bdoc)
                    comparison_mode = "cross-host"
                    baseline_label = bdoc.get("metadata", {}).get("tag") or bpath.name
                    baseline_commit = bdoc.get("metadata", {}).get("commit")
        finally:
            if base_worktree is not None and base_worktree.exists():
                subprocess.run(
                    ["git", "-C", str(repo_root), "worktree", "remove", "--force", str(base_worktree)],
                    capture_output=True,
                    check=False,
                )
                shutil.rmtree(base_worktree, ignore_errors=True)

    evaluation = evaluate_snapshot(
        current_snapshot,
        budgets,
        baseline=baseline_snapshot,
        comparison_mode=comparison_mode,
        allow_regression=bool(args.allow_regression),
    )

    report: dict[str, Any] = {
        "schema_version": 1,
        "suite": "hopak-release-perf-gate",
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "metadata": {
            "tag": args.tag or "working-tree",
            "commit": git_short_rev(repo_root, "HEAD"),
            "baseline_label": baseline_label,
            "baseline_commit": baseline_commit,
            "s9_duration_s": s9_duration,
            "s8_mode": "quick" if s8_quick else "full",
            "iterations": iterations,
        },
        "environment": capture_environment(),
        "current": current_snapshot,
        "baseline": baseline_snapshot,
        "evaluation": evaluation,
    }

    markdown = render_markdown_summary(report)
    _write_outputs(report, markdown, args.json_out, args.markdown_out, bool(args.github_summary))
    print(markdown)
    return 0 if evaluation["passed"] else 1


def cmd_compare(args: argparse.Namespace) -> int:
    budgets = json.loads(Path(args.budgets).read_text(encoding="utf-8"))
    if args.current:
        cur_doc = json.loads(Path(args.current).read_text(encoding="utf-8"))
        current_snapshot = cur_doc.get("current", cur_doc)
        cur_meta = cur_doc.get("metadata", {})
        env = cur_doc.get("environment", capture_environment())
    elif args.s9 and args.s8:
        s9_doc = json.loads(Path(args.s9).read_text(encoding="utf-8"))
        s8_doc = json.loads(Path(args.s8).read_text(encoding="utf-8"))
        current_snapshot = merge_suite_aggregates(
            aggregate_samples([extract_s9_sample(s9_doc)]),
            aggregate_samples([extract_s8_sample(s8_doc)]),
        )
        cur_meta = {"tag": args.tag or "local"}
        env = capture_environment()
    else:
        print("compare requires either --current <json> or both --s9 <json> and --s8 <json>", file=sys.stderr)
        return 2

    baseline_snapshot: dict[str, Any] | None = None
    baseline_label = "none"
    baseline_commit: str | None = None
    comparison_mode = "none"

    if args.baseline:
        bpath = Path(args.baseline)
        bdoc = json.loads(bpath.read_text(encoding="utf-8"))
        baseline_snapshot = bdoc.get("current", bdoc)
        baseline_label = bdoc.get("metadata", {}).get("tag") or bpath.name
        baseline_commit = bdoc.get("metadata", {}).get("commit")
        comparison_mode = args.comparison_mode

    evaluation = evaluate_snapshot(
        current_snapshot,
        budgets,
        baseline=baseline_snapshot,
        comparison_mode=comparison_mode,
        allow_regression=bool(args.allow_regression),
    )

    report: dict[str, Any] = {
        "schema_version": 1,
        "suite": "hopak-release-perf-gate",
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "metadata": {
            "tag": args.tag or cur_meta.get("tag", "local"),
            "commit": cur_meta.get("commit", "unknown"),
            "baseline_label": baseline_label,
            "baseline_commit": baseline_commit,
        },
        "environment": env,
        "current": current_snapshot,
        "baseline": baseline_snapshot,
        "evaluation": evaluation,
    }

    markdown = render_markdown_summary(report)
    _write_outputs(report, markdown, args.json_out, args.markdown_out, bool(args.github_summary))
    print(markdown)
    return 0 if evaluation["passed"] else 1


def cmd_check_binaries(args: argparse.Namespace) -> int:
    budgets = json.loads(Path(args.budgets).read_text(encoding="utf-8"))
    bin_dir = Path(args.bin_dir)
    sizes: dict[str, int] = {}
    for name in budgets.get("binaries", {}):
        path = bin_dir / name
        if path.is_file():
            sizes[name] = path.stat().st_size

    baseline_sizes: dict[str, int] | None = None
    if args.baseline_json:
        bpath = Path(args.baseline_json)
        if bpath.is_file():
            bdoc = json.loads(bpath.read_text(encoding="utf-8"))
            if "binaries" in bdoc and isinstance(bdoc["binaries"], dict):
                target_entry = bdoc["binaries"].get(args.target)
                if isinstance(target_entry, dict) and isinstance(target_entry.get("sizes_bytes"), dict):
                    baseline_sizes = {str(k): int(v) for k, v in target_entry["sizes_bytes"].items()}
            elif isinstance(bdoc.get("sizes_bytes"), dict):
                baseline_sizes = {str(k): int(v) for k, v in bdoc["sizes_bytes"].items()}

    result = evaluate_binaries(
        sizes,
        budgets,
        target=args.target,
        baseline_sizes_bytes=baseline_sizes,
        allow_regression=bool(args.allow_regression),
    )

    lines = [
        f"### Release Binary Size Check (`{args.target}`): {'PASS' if result['passed'] else 'FAIL'}",
        "",
        "| Binary | Size | Baseline | Delta | Ceiling | Status |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for row in result["binaries"]:
        sz = f"{row['size_mib']:.2f} MiB" if row["size_mib"] is not None else "—"
        bsz = f"{row['baseline_mib']:.2f} MiB" if row["baseline_mib"] is not None else "—"
        dlt = f"{row['delta_pct']:+.2f}%" if row["delta_pct"] is not None else "—"
        lines.append(
            f"| `{row['binary']}` | {sz} | {bsz} | {dlt} | <= {row['max_mib']:.1f} MiB | **{row['status']}** |"
        )
    lines.append("")
    markdown = "\n".join(lines)

    _write_outputs(result, markdown, args.json_out, args.markdown_out, bool(args.github_summary))
    print(markdown)
    return 0 if result["passed"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Hopak Release Performance Gate & Regression Detector")
    sub = parser.add_subparsers(dest="command", required=True)

    p_res = sub.add_parser("resolve-baseline", help="Find the previous stable SemVer tag for a release tag")
    p_res.add_argument("--tag", required=True, help="Target release tag (e.g. v0.5.0)")
    p_res.add_argument("--repo-root", default=".", help="Git repository root")
    p_res.add_argument("--include-prereleases", action="store_true", help="Allow prerelease tags as baseline")
    p_res.set_defaults(func=cmd_resolve_baseline)

    p_run = sub.add_parser("run", help="Build and run s9 + s8 perf suites and evaluate regressions")
    p_run.add_argument("--repo-root", default=".", help="Repository root path")
    p_run.add_argument("--budgets", default="tools/perf-budgets.json", help="Path to budgets JSON")
    p_run.add_argument("--tag", default="", help="Release tag label for metadata")
    p_run.add_argument("--iterations", type=int, default=0, help="Iterations per suite (default from budgets)")
    p_run.add_argument("--s9-duration", type=int, default=0, help="s9 duration seconds (default from budgets)")
    p_run.add_argument("--s8-quick", action="store_true", help="Run s8-defense-load in --quick mode")
    p_run.add_argument("--baseline-ref", default="", help="Git ref/tag for same-runner interleaved A/B baseline")
    p_run.add_argument("--auto-baseline", action="store_true", help="Auto-detect previous stable tag from --tag")
    p_run.add_argument("--baseline-json", default="", help="Explicit cross-host baseline perf-report.json")
    p_run.add_argument(
        "--fallback-baseline-json",
        default="",
        help="Fallback cross-host baseline JSON if --baseline-ref fails to build",
    )
    p_run.add_argument("--locked", action="store_true", help="Require --locked for candidate harness builds")
    p_run.add_argument("--offline", action="store_true", help="Pass --offline to cargo builds")
    p_run.add_argument(
        "--allow-regression",
        action="store_true",
        help="Treat baseline delta regressions as advisory warnings (hard budgets/invariants still fail)",
    )
    p_run.add_argument("--json-out", default="", help="Write unified perf report JSON to this path")
    p_run.add_argument("--markdown-out", default="", help="Write Markdown summary to this path")
    p_run.add_argument("--github-summary", action="store_true", help="Append summary to $GITHUB_STEP_SUMMARY")
    p_run.set_defaults(func=cmd_run)

    p_cmp = sub.add_parser("compare", help="Evaluate pre-collected perf JSON against budgets and baseline")
    p_cmp.add_argument("--budgets", default="tools/perf-budgets.json", help="Path to budgets JSON")
    p_cmp.add_argument("--current", default="", help="Path to current perf-report.json")
    p_cmp.add_argument("--s9", default="", help="Path to raw s9-perf-profile JSON (with --s8)")
    p_cmp.add_argument("--s8", default="", help="Path to raw s8-defense-load JSON (with --s9)")
    p_cmp.add_argument("--baseline", default="", help="Path to baseline perf-report.json")
    p_cmp.add_argument(
        "--comparison-mode",
        choices=("same-runner", "cross-host", "none"),
        default="same-runner",
        help="Regression enforcement mode when --baseline is provided",
    )
    p_cmp.add_argument("--tag", default="", help="Release tag label")
    p_cmp.add_argument("--allow-regression", action="store_true", help="Downgrade regressions to warnings")
    p_cmp.add_argument("--json-out", default="", help="Output report JSON path")
    p_cmp.add_argument("--markdown-out", default="", help="Output Markdown summary path")
    p_cmp.add_argument("--github-summary", action="store_true", help="Append summary to $GITHUB_STEP_SUMMARY")
    p_cmp.set_defaults(func=cmd_compare)

    p_bin = sub.add_parser("check-binaries", help="Check stripped release binary sizes against budgets")
    p_bin.add_argument("--bin-dir", required=True, help="Directory containing release binaries")
    p_bin.add_argument("--target", required=True, help="Target triple (e.g. x86_64-unknown-linux-gnu)")
    p_bin.add_argument("--budgets", default="tools/perf-budgets.json", help="Path to budgets JSON")
    p_bin.add_argument("--baseline-json", default="", help="Optional previous release perf-report.json")
    p_bin.add_argument("--allow-regression", action="store_true", help="Downgrade size growth to warning")
    p_bin.add_argument("--json-out", default="", help="Output binary check JSON path")
    p_bin.add_argument("--markdown-out", default="", help="Output Markdown summary path")
    p_bin.add_argument("--github-summary", action="store_true", help="Append summary to $GITHUB_STEP_SUMMARY")
    p_bin.set_defaults(func=cmd_check_binaries)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
