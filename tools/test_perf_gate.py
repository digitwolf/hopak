#!/usr/bin/env python3
"""Unit tests for `tools/perf_gate.py`."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import perf_gate as pg  # noqa: E402


def sample_s9(
    *,
    goodput: float = 4200.0,
    kpps: float = 410.0,
    allocs: float = 0.53,
    bytes_per_pkt: float = 1528.0,
    idle_bytes: int = 1_380_000,
    peak_bytes: int = 2_300_000,
    steady_bytes: int = 1_430_000,
    teardown_bytes: int = 315_000,
) -> dict:
    return {
        "schema_version": 1,
        "suite": "s9-perf-profile",
        "workload": {
            "bidir_goodput_mbps": goodput,
            "bidir_kpps": kpps,
        },
        "memory_profile": {
            "allocs_per_packet": allocs,
            "bytes_alloc_per_packet": bytes_per_pkt,
            "idle_heap_bytes": idle_bytes,
            "peak_heap_bytes": peak_bytes,
            "post_steady_retained_bytes": steady_bytes,
            "post_teardown_retained_bytes": teardown_bytes,
        },
    }


def sample_s8(
    *,
    all_passed: bool = True,
    ops_per_sec: float = 340_000.0,
    p50_ns: int = 2900,
    p99_ns: int = 3800,
    peak_tracked: int = 4096,
    peak_bans: int = 0,
    heap_peak_kib: float = 394.0,
    fast_v4_mpps: float = 52.0,
    fast_v6_mpps: float = 21.0,
    base_mbps: float = 1040.0,
    flood_mbps: float = 1080.0,
    retention_pct: float = 103.8,
    time_to_ban_ms: int = 1,
    peer_never_banned: bool = True,
    spoof_passed: bool = True,
    mobile_passed: bool = True,
    mobile_peak_kib: float = 38.6,
    mobile_post_shed_kib: float = 23.2,
) -> dict:
    return {
        "schema_version": 1,
        "suite": "s8-defense-load",
        "all_passed": all_passed,
        "benchmarks": {
            "core_random_ip_spray": {
                "ops_per_sec": ops_per_sec,
                "step_latency_ns": {"p50": p50_ns, "p95": 3200, "p99": p99_ns},
                "bounds": {
                    "peak_tracked_sources": peak_tracked,
                    "peak_active_bans": peak_bans,
                },
                "flood_mode": {"disarmed_cleanly": True},
                "memory": {"heap_peak_kib": heap_peak_kib},
                "ipv6_slash64_escalated": True,
            },
            "fast_drop_cache": {
                "metrics": [
                    {"case": "banned_v4_32", "mpps": fast_v4_mpps},
                    {"case": "pass_through_v6", "mpps": fast_v6_mpps},
                ]
            },
            "quinn_cnsa_live_flood": {
                "baseline": {"goodput_mbps": base_mbps},
                "under_attack": {"goodput_mbps": flood_mbps},
                "goodput_retention_pct": retention_pct,
                "attack": {
                    "time_to_ban_ms": time_to_ban_ms,
                    "peer_never_banned": peer_never_banned,
                },
            },
            "spoof_and_mobile": {
                "spoof_resilience": {"passed": spoof_passed},
                "mobile_shed_memory": {
                    "passed": mobile_passed,
                    "flood_peak_kib": mobile_peak_kib,
                    "post_shed_heap_kib": mobile_post_shed_kib,
                },
            },
        },
    }


def make_snapshot(s9_doc: dict | None = None, s8_doc: dict | None = None) -> dict:
    s9_agg = pg.aggregate_samples([pg.extract_s9_sample(s9_doc or sample_s9())])
    s8_agg = pg.aggregate_samples([pg.extract_s8_sample(s8_doc or sample_s8())])
    return pg.merge_suite_aggregates(s9_agg, s8_agg)


class PerfGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.budgets = json.loads((TOOLS_DIR / "perf-budgets.json").read_text(encoding="utf-8"))

    def test_resolve_previous_release_tag_semver_ordering(self) -> None:
        tags = ["v0.2.0", "v0.10.0", "v0.3.0", "v0.4.0", "v0.5.0-rc.1", "v0.5.0", "not-a-tag"]
        self.assertEqual(pg.resolve_previous_release_tag("v0.5.0", tags), "v0.4.0")
        self.assertEqual(pg.resolve_previous_release_tag("v0.5.0-rc.2", tags), "v0.4.0")
        self.assertEqual(
            pg.resolve_previous_release_tag("v0.5.0-rc.2", tags, include_prereleases=True),
            "v0.5.0-rc.1",
        )
        self.assertEqual(pg.resolve_previous_release_tag("v0.10.0", tags), "v0.5.0")
        self.assertIsNone(pg.resolve_previous_release_tag("v0.2.0", tags))

    def test_aggregate_samples_uses_median_and_logical_and(self) -> None:
        samples = [
            pg.extract_s8_sample(sample_s8(ops_per_sec=100_000.0, all_passed=True)),
            pg.extract_s8_sample(sample_s8(ops_per_sec=350_000.0, all_passed=False)),
            pg.extract_s8_sample(sample_s8(ops_per_sec=340_000.0, all_passed=True)),
        ]
        agg = pg.aggregate_samples(samples)
        self.assertEqual(agg["iterations"], 3)
        self.assertEqual(agg["metrics"]["s8.core_ops_per_sec"], 340_000.0)
        # If ANY iteration fails an invariant, the aggregate invariant MUST fail.
        self.assertFalse(agg["invariants"]["s8.all_passed"])

    def test_clean_snapshot_passes_without_and_with_baseline(self) -> None:
        snap = make_snapshot()
        ev = pg.evaluate_snapshot(snap, self.budgets)
        self.assertTrue(ev["passed"], ev)
        self.assertEqual(ev["hard_failures"], [])
        self.assertEqual(ev["regression_failures"], [])

        ev_ab = pg.evaluate_snapshot(snap, self.budgets, baseline=snap, comparison_mode="same-runner")
        self.assertTrue(ev_ab["passed"], ev_ab)

    def test_hard_invariant_and_hard_budget_failures_never_bypassed(self) -> None:
        bad = make_snapshot(
            s9_doc=sample_s9(allocs=1.20),  # > 0.85 hard ceiling
            s8_doc=sample_s8(peer_never_banned=False, mobile_peak_kib=140.0),  # invariant + > 128 KiB
        )
        ev = pg.evaluate_snapshot(bad, self.budgets, allow_regression=True)
        self.assertFalse(ev["passed"])
        self.assertGreaterEqual(len(ev["hard_failures"]), 3)

    def test_same_runner_ab_detects_throughput_and_alloc_regressions(self) -> None:
        base = make_snapshot(s9_doc=sample_s9(goodput=2000.0, allocs=0.53))
        # Goodput dropped 25% (limit 15%) and allocs jumped +32% (0.53 -> 0.70, still under 0.85 hard cap).
        cand = make_snapshot(s9_doc=sample_s9(goodput=1500.0, allocs=0.70))

        ev = pg.evaluate_snapshot(cand, self.budgets, baseline=base, comparison_mode="same-runner")
        self.assertFalse(ev["passed"])
        self.assertEqual(ev["hard_failures"], [])
        self.assertEqual(len(ev["regression_failures"]), 2)

        # allow_regression downgrades A/B regressions to advisory warnings when hard budgets still hold.
        ev_adv = pg.evaluate_snapshot(
            cand,
            self.budgets,
            baseline=base,
            comparison_mode="same-runner",
            allow_regression=True,
        )
        self.assertTrue(ev_adv["passed"])
        self.assertEqual(len(ev_adv["warnings"]), 2)

    def test_small_absolute_jitter_does_not_trigger_false_positive(self) -> None:
        base = make_snapshot(s8_doc=sample_s8(time_to_ban_ms=1, p99_ns=3800))
        # 1 ms -> 25 ms is +2400% relative, but below min_abs_delta (50 ms) -> MUST PASS.
        # p99 3800 -> 5800 ns (+52%) is below min_abs_delta (2500 ns) -> MUST PASS.
        cand = make_snapshot(s8_doc=sample_s8(time_to_ban_ms=25, p99_ns=5800))
        ev = pg.evaluate_snapshot(cand, self.budgets, baseline=base, comparison_mode="same-runner")
        self.assertTrue(ev["passed"], ev)

        # 1 ms -> 60 ms exceeds both +50% and 50 ms absolute delta -> MUST FAIL.
        cand_bad = make_snapshot(s8_doc=sample_s8(time_to_ban_ms=60))
        ev_bad = pg.evaluate_snapshot(cand_bad, self.budgets, baseline=base, comparison_mode="same-runner")
        self.assertFalse(ev_bad["passed"])

    def test_core_p50_and_peak_heap_calibration(self) -> None:
        base = make_snapshot(
            s9_doc=sample_s9(peak_bytes=int(2.20 * pg.MIB)),
            s8_doc=sample_s8(p50_ns=2900),
        )
        # Normal QUIC burst heap fluctuation (2.20 -> 2.85 MiB, +0.65 MiB < 0.85 MiB) -> MUST PASS.
        cand_ok = make_snapshot(s9_doc=sample_s9(peak_bytes=int(2.85 * pg.MIB)))
        ev_ok = pg.evaluate_snapshot(cand_ok, self.budgets, baseline=base, comparison_mode="same-runner")
        self.assertTrue(ev_ok["passed"], ev_ok)

        # Historical pre-opt peak heap (6.17 MiB > 5.0 MiB hard ceiling) -> MUST FAIL.
        cand_heap_bad = make_snapshot(s9_doc=sample_s9(peak_bytes=int(6.17 * pg.MIB)))
        ev_heap = pg.evaluate_snapshot(cand_heap_bad, self.budgets)
        self.assertFalse(ev_heap["passed"])

        # Median step latency regression (2900 -> 4000 ns, +37.9% and +1100 ns) -> MUST FAIL.
        cand_p50_bad = make_snapshot(s8_doc=sample_s8(p50_ns=4000))
        ev_p50 = pg.evaluate_snapshot(cand_p50_bad, self.budgets, baseline=base, comparison_mode="same-runner")
        self.assertFalse(ev_p50["passed"])

    def test_retention_above_100_pct_never_triggers_false_regression(self) -> None:
        base = make_snapshot(s8_doc=sample_s8(retention_pct=125.0))
        # 125% -> 102% still means zero flood degradation (>= 100%) -> MUST PASS.
        cand_ok = make_snapshot(s8_doc=sample_s8(retention_pct=102.0))
        ev_ok = pg.evaluate_snapshot(cand_ok, self.budgets, baseline=base, comparison_mode="same-runner")
        self.assertTrue(ev_ok["passed"], ev_ok)

        # 105% -> 82% drops below 100% by > 15% and > 10 pp -> MUST FAIL.
        base2 = make_snapshot(s8_doc=sample_s8(retention_pct=105.0))
        cand_bad = make_snapshot(s8_doc=sample_s8(retention_pct=82.0))
        ev_bad = pg.evaluate_snapshot(cand_bad, self.budgets, baseline=base2, comparison_mode="same-runner")
        self.assertFalse(ev_bad["passed"])

    def test_cross_host_mode_enforces_structural_and_warns_on_timing(self) -> None:
        base = make_snapshot(s9_doc=sample_s9(goodput=4200.0, allocs=0.53))
        # Throughput dropped 50% (different CPU SKU -> warning only), allocs unchanged -> PASS with warning.
        cand_slower_cpu = make_snapshot(s9_doc=sample_s9(goodput=2100.0, allocs=0.53))
        ev_cpu = pg.evaluate_snapshot(
            cand_slower_cpu,
            self.budgets,
            baseline=base,
            comparison_mode="cross-host",
        )
        self.assertTrue(ev_cpu["passed"], ev_cpu)
        self.assertTrue(any("Goodput" in w for w in ev_cpu["warnings"]))

        # Structural regression (allocs 0.53 -> 0.70, +32%) MUST FAIL even in cross-host mode!
        cand_alloc_reg = make_snapshot(s9_doc=sample_s9(goodput=4200.0, allocs=0.70))
        ev_alloc = pg.evaluate_snapshot(
            cand_alloc_reg,
            self.budgets,
            baseline=base,
            comparison_mode="cross-host",
        )
        self.assertFalse(ev_alloc["passed"])
        self.assertEqual(len(ev_alloc["regression_failures"]), 1)

    def test_binary_size_budget_and_regression_detection(self) -> None:
        mib = int(pg.MIB)
        base_sizes = {"hopak": 14 * mib, "hopakd": 12 * mib, "hopak-coord": 4 * mib}
        ok_sizes = {"hopak": int(14.5 * mib), "hopakd": 12 * mib, "hopak-coord": int(4.2 * mib)}
        ev_ok = pg.evaluate_binaries(
            ok_sizes,
            self.budgets,
            target="x86_64-unknown-linux-gnu",
            baseline_sizes_bytes=base_sizes,
        )
        self.assertTrue(ev_ok["passed"], ev_ok)

        # +25% jump on hopakd (12 -> 15 MiB, still below 20 MiB ceiling) -> regression FAIL.
        reg_sizes = {"hopak": 14 * mib, "hopakd": 15 * mib, "hopak-coord": 4 * mib}
        ev_reg = pg.evaluate_binaries(
            reg_sizes,
            self.budgets,
            target="x86_64-unknown-linux-gnu",
            baseline_sizes_bytes=base_sizes,
        )
        self.assertFalse(ev_reg["passed"])
        self.assertEqual(len(ev_reg["regression_failures"]), 1)

        # Hard ceiling exceeded on hopak (25 MiB > 22 MiB) -> hard FAIL even with allow_regression.
        huge_sizes = {"hopak": 25 * mib, "hopakd": 12 * mib, "hopak-coord": 4 * mib}
        ev_huge = pg.evaluate_binaries(
            huge_sizes,
            self.budgets,
            target="x86_64-unknown-linux-gnu",
            baseline_sizes_bytes=base_sizes,
            allow_regression=True,
        )
        self.assertFalse(ev_huge["passed"])
        self.assertEqual(len(ev_huge["hard_failures"]), 1)

    def test_compare_cli_and_markdown_rendering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            s9_path = tmp_path / "s9.json"
            s8_path = tmp_path / "s8.json"
            out_json = tmp_path / "report.json"
            out_md = tmp_path / "summary.md"
            s9_path.write_text(json.dumps(sample_s9()), encoding="utf-8")
            s8_path.write_text(json.dumps(sample_s8()), encoding="utf-8")

            rc = pg.main([
                "compare",
                "--budgets",
                str(TOOLS_DIR / "perf-budgets.json"),
                "--s9",
                str(s9_path),
                "--s8",
                str(s8_path),
                "--tag",
                "v0.5.0",
                "--json-out",
                str(out_json),
                "--markdown-out",
                str(out_md),
            ])
            self.assertEqual(rc, 0)
            md = out_md.read_text(encoding="utf-8")
            self.assertIn("Hopak Release Performance & Regression Gate: PASS", md)
            self.assertIn("CNSA 2.0 Bidir Goodput", md)
            self.assertIn("Hard Invariants", md)


if __name__ == "__main__":
    unittest.main()
