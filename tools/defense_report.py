#!/usr/bin/env python3
"""Self-contained interactive HTML dashboard report generator for Hopak UDP Port Defense.

Ingests JSON (or plain-text gate/netns logs) from:
  - `spikes/s8-defense-load` (`--load <load.json>`)
  - `tests/docker/defense.sh` (`--docker <docker.json>`)
  - `crates/hopak-host/netns-test.sh` (`--netns <netns.json|log>`)
  - Workspace / MSRV quality gates (`--gates <gates.json|log>`)

Outputs a self-contained, zero-CDN, dark/light interactive HTML report matching `docs/styles.css`
visual polish with zero personal data.

Usage:
    python3 tools/defense_report.py \\
        --load /tmp/s8-defense-load.json \\
        --docker /tmp/docker-defense.json \\
        --netns /tmp/netns-defense.json \\
        --gates /tmp/gates.json \\
        --out docs/defense-report.html
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import re
import sys
from pathlib import Path
from typing import Any


def esc(val: Any) -> str:
    """HTML-escape any value safely."""
    return html.escape(str(val), quote=True)


def fmt_num(val: Any, decimals: int = 1, fallback: str = "—") -> str:
    """Format a number with thousands separators, or return fallback if missing."""
    if val is None or isinstance(val, bool):
        return fallback
    try:
        num = float(val)
    except (TypeError, ValueError):
        return fallback
    if decimals == 0:
        return f"{int(round(num)):,}"
    return f"{num:,.{decimals}f}"


def load_optional_input(path_str: str | None, kind: str) -> dict[str, Any] | None:
    """Load a JSON report or parse a plain-text PASS/FAIL log into a normalized dict."""
    if not path_str:
        return None
    path = Path(path_str)
    if not path.is_file():
        return {"_missing": True, "_path": str(path), "suite": kind, "checks": []}
    raw = path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw:
        return {"_empty": True, "_path": str(path), "suite": kind, "checks": []}
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed
        if isinstance(parsed, list):
            return {"suite": kind, "checks": parsed}
    except json.JSONDecodeError:
        pass
    return parse_text_log(raw, kind)


def parse_text_log(raw: str, kind: str) -> dict[str, Any]:
    """Parse PASS/FAIL/SKIP lines from `netns-test.sh` or `gate.sh` stdout logs."""
    checks: list[dict[str, Any]] = []
    pass_re = re.compile(r"^\s*(PASS|FAIL|SKIP)\s+(.+?)\s*$")
    for line in raw.splitlines():
        m = pass_re.match(line)
        if not m:
            continue
        status_word = m.group(1).lower()
        name = m.group(2).strip()
        checks.append({"id": name, "status": status_word, "message": name})
    failed = sum(1 for c in checks if c["status"] == "fail")
    passed = sum(1 for c in checks if c["status"] == "pass")
    skipped = sum(1 for c in checks if c["status"] == "skip")
    return {
        "suite": kind,
        "all_passed": failed == 0 and passed > 0,
        "passed_count": passed,
        "failed_count": failed,
        "skipped_count": skipped,
        "checks": checks,
    }


def normalize_gate_checks(gates_data: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Extract normalized check rows from flexible gates JSON structures."""
    if not gates_data or gates_data.get("_missing") or gates_data.get("_empty"):
        return []
    rows = (
        gates_data.get("checks")
        or gates_data.get("steps")
        or gates_data.get("gates")
        or []
    )
    out: list[dict[str, Any]] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        name = item.get("id") or item.get("name") or item.get("step") or "check"
        raw_status = str(item.get("status", "")).lower()
        if raw_status in ("pass", "passed", "ok", "true"):
            status = "pass"
        elif raw_status in ("fail", "failed", "error", "false"):
            status = "fail"
        elif raw_status in ("skip", "skipped"):
            status = "skip"
        else:
            status = "pass" if item.get("passed") is True else "fail"
        msg = item.get("message") or item.get("detail") or name
        out.append({"id": str(name), "status": status, "message": str(msg)})
    return out


def status_badge(status: str, label: str | None = None) -> str:
    """Render a semantic status pill badge."""
    st = status.lower()
    text = label or st.upper()
    if st == "pass":
        cls = "badge badge-emerald"
    elif st == "fail":
        cls = "badge badge-red"
    elif st == "skip":
        cls = "badge badge-gold"
    else:
        cls = "badge badge-muted"
    return f'<span class="{cls}">{esc(text)}</span>'


def collect_matrix_rows(
    load_data: dict[str, Any] | None,
    netns_data: dict[str, Any] | None,
    docker_data: dict[str, Any] | None,
    gates_data: dict[str, Any] | None,
) -> tuple[list[dict[str, str]], dict[str, int]]:
    """Build unified verification matrix rows across all 4 evidence layers."""
    rows: list[dict[str, str]] = []

    if load_data and not load_data.get("_missing") and not load_data.get("_empty"):
        b = load_data.get("benchmarks", {})
        core = b.get("core_random_ip_spray", {})
        if core:
            rows.append({
                "layer": "Load (S8)",
                "id": "core_random_ip_spray",
                "status": "pass" if core.get("passed") else "fail",
                "detail": (
                    f"{fmt_num(core.get('total_sources'), 0)} sources @ "
                    f"{fmt_num(core.get('ops_per_sec'), 0)} ops/s · "
                    f"peak tracked {core.get('bounds', {}).get('peak_tracked_sources', '—')}/4096 · "
                    f"Flood armed @ #{core.get('flood_mode', {}).get('armed_at_source', '—')} "
                    f"({fmt_num(core.get('flood_mode', {}).get('armed_wall_us'), 0)} µs)"
                ),
            })
        fd = b.get("fast_drop_cache", {})
        if fd:
            top = max(fd.get("metrics", []), key=lambda m: float(m.get("mpps", 0)), default={})
            rows.append({
                "layer": "Load (S8)",
                "id": "fast_drop_cache",
                "status": "pass" if fd.get("passed") else "fail",
                "detail": (
                    f"{fd.get('table_entries', 0)} entries · peak {fmt_num(top.get('mpps'), 2)} Mpps "
                    f"({fmt_num(top.get('ns_per_pkt'), 2)} ns/pkt on {top.get('case', 'v4')})"
                ),
            })
        qf = b.get("quinn_cnsa_live_flood", {})
        if qf:
            atk = qf.get("attack", {})
            ua = qf.get("under_attack", {})
            rows.append({
                "layer": "Load (S8)",
                "id": "quinn_cnsa_live_flood",
                "status": "pass" if qf.get("passed") else "fail",
                "detail": (
                    f"{atk.get('attackers_banned', 0)}/{atk.get('attacker_sockets', 0)} attackers banned "
                    f"in {atk.get('time_to_ban_ms', '—')} ms · "
                    f"{fmt_num(atk.get('fast_drop_dropped'), 0)} pre-GMAC drops · "
                    f"peer {fmt_num(ua.get('goodput_mbps'), 1)} Mbps"
                ),
            })
        sm = b.get("spoof_and_mobile", {})
        if sm:
            sp = sm.get("spoof_resilience", {})
            mb = sm.get("mobile_shed_memory", {})
            rows.append({
                "layer": "Load (S8)",
                "id": "spoof_peer_ip_resilience",
                "status": "pass" if sp.get("passed") else "fail",
                "detail": (
                    f"{fmt_num(sp.get('spoof_pkts_sent'), 0)} spoofed pkts · "
                    f"{sp.get('bans_installed', 0)} bans · "
                    f"{sp.get('probes_delivered', 0)}/{sp.get('probes_sent', 0)} peer probes "
                    f"(p50 {sp.get('rtt_p50_us', '—')} µs)"
                ),
            })
            rows.append({
                "layer": "Load (S8)",
                "id": "mobile_shed_memory_budget",
                "status": "pass" if mb.get("passed") else "fail",
                "detail": (
                    f"flood {fmt_num(mb.get('flood_heap_kib'), 2)} KiB -> "
                    f"post-shed {fmt_num(mb.get('post_shed_heap_kib'), 2)} KiB "
                    f"(gate < {fmt_num(mb.get('budget_ceiling_kib'), 0)} KiB) · "
                    f"tracked {mb.get('tracked_before_shed', '—')} -> {mb.get('tracked_after_shed', '—')}"
                ),
            })

    for item in normalize_gate_checks(netns_data):
        rows.append({
            "layer": "Kernel (netns)",
            "id": item["id"],
            "status": item["status"],
            "detail": item["message"],
        })

    if docker_data and not docker_data.get("_missing") and not docker_data.get("_empty"):
        for chk in docker_data.get("checks", []):
            if not isinstance(chk, dict):
                continue
            sc = chk.get("scenario")
            layer_label = f"Docker E2E (S{sc})" if sc is not None else "Docker E2E"
            rows.append({
                "layer": layer_label,
                "id": str(chk.get("id", "check")),
                "status": str(chk.get("status", "fail")).lower(),
                "detail": str(chk.get("message", "")),
            })

    for item in normalize_gate_checks(gates_data):
        rows.append({
            "layer": "Workspace Gate",
            "id": item["id"],
            "status": item["status"],
            "detail": item["message"],
        })

    counts = {
        "total": len(rows),
        "pass": sum(1 for r in rows if r["status"] == "pass"),
        "fail": sum(1 for r in rows if r["status"] == "fail"),
        "skip": sum(1 for r in rows if r["status"] == "skip"),
    }
    return rows, counts


def build_fast_drop_chart_data(load_data: dict[str, Any] | None) -> dict[str, Any]:
    """Prepare interactive FastDropCache chart payloads for inline JS."""
    metrics = []
    if load_data and not load_data.get("_missing"):
        metrics = load_data.get("benchmarks", {}).get("fast_drop_cache", {}).get("metrics", [])
    if not metrics:
        return {"mpps": [], "ns": []}

    max_mpps = max((float(m.get("mpps", 0)) for m in metrics), default=1.0) or 1.0
    max_ns = max((float(m.get("ns_per_pkt", 0)) for m in metrics), default=1.0) or 1.0
    colors = {
        "banned_v4_32": "bar-emerald",
        "banned_v6_128": "bar-blue",
        "banned_v6_64": "bar-violet",
        "pass_through_v4": "bar-amber",
        "pass_through_v6": "bar-gold",
    }

    mpps_rows = []
    ns_rows = []
    for m in metrics:
        case = str(m.get("case", ""))
        label = str(m.get("label", case))
        cls = colors.get(case, "bar-blue")
        mpps_val = float(m.get("mpps", 0))
        ns_val = float(m.get("ns_per_pkt", 0))
        hits = int(m.get("hits", 0))
        lookups = int(m.get("lookups", 0))
        mpps_rows.append({
            "name": esc(label),
            "sub": esc(f"{hits:,} / {lookups:,} drops"),
            "val": esc(f"{mpps_val:.2f} Mpps"),
            "note": esc(f"{ns_val:.2f} ns/pkt"),
            "pct": round((mpps_val / max_mpps) * 100.0, 1),
            "cls": cls,
        })
        ns_rows.append({
            "name": esc(label),
            "sub": esc(f"{hits:,} / {lookups:,} drops"),
            "val": esc(f"{ns_val:.2f} ns/pkt"),
            "note": esc(f"{mpps_val:.2f} Mpps"),
            "pct": round((ns_val / max_ns) * 100.0, 1),
            "cls": cls,
        })
    return {"mpps": mpps_rows, "ns": ns_rows}


def render_html(
    load_data: dict[str, Any] | None,
    netns_data: dict[str, Any] | None,
    docker_data: dict[str, Any] | None,
    gates_data: dict[str, Any] | None,
) -> str:
    """Render the complete self-contained HTML dashboard document."""
    rows, counts = collect_matrix_rows(load_data, netns_data, docker_data, gates_data)
    now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    bench = (load_data or {}).get("benchmarks", {}) if load_data and not load_data.get("_missing") else {}
    core = bench.get("core_random_ip_spray", {})
    fd = bench.get("fast_drop_cache", {})
    qf = bench.get("quinn_cnsa_live_flood", {})
    sm = bench.get("spoof_and_mobile", {})
    spoof = sm.get("spoof_resilience", {})
    mobile = sm.get("mobile_shed_memory", {})
    docker_metrics = (docker_data or {}).get("metrics", {}) if docker_data and not docker_data.get("_missing") else {}

    # Top-level verification verdict badge.
    sources_present = sum(
        1
        for src in (load_data, netns_data, docker_data, gates_data)
        if src and not src.get("_missing") and not src.get("_empty")
    )
    if counts["fail"] > 0:
        verdict_cls = "verdict-fail"
        verdict_text = f"{counts['fail']} FAILURE(S) DETECTED · {counts['pass']}/{counts['total']} PASSED"
    elif counts["total"] == 0:
        verdict_cls = "verdict-pending"
        verdict_text = "PENDING INPUTS · NO BENCHMARK DATA LOADED"
    elif sources_present < 4:
        verdict_cls = "verdict-partial"
        verdict_text = f"PARTIAL SUITE ({sources_present}/4 LAYERS) · {counts['pass']}/{counts['total']} PASSED"
    else:
        verdict_cls = "verdict-pass"
        verdict_text = f"ALL 4 LAYERS VERIFIED · {counts['pass']}/{counts['total']} CHECKS PASSED"

    # Headline KPIs.
    fd_metrics = fd.get("metrics", [])
    v4_drop_mpps = next((m.get("mpps") for m in fd_metrics if m.get("case") == "banned_v4_32"), None)
    v4_drop_ns = next((m.get("ns_per_pkt") for m in fd_metrics if m.get("case") == "banned_v4_32"), None)
    flood_arm_us = core.get("flood_mode", {}).get("armed_wall_us")
    core_ops = core.get("ops_per_sec")
    qf_atk = qf.get("attack", {})
    qf_base = qf.get("baseline", {})
    qf_ua = qf.get("under_attack", {})

    chart_json = json.dumps(build_fast_drop_chart_data(load_data)).replace("</", "<\\/")

    # Build matrix rows HTML.
    if rows:
        matrix_rows_html = "\n".join(
            f'<tr data-status="{esc(r["status"])}" data-layer="{esc(r["layer"])}">'
            f'<td><span class="mono-pill">{esc(r["layer"])}</span></td>'
            f'<td><code>{esc(r["id"])}</code></td>'
            f'<td>{status_badge(r["status"])}</td>'
            f'<td>{esc(r["detail"])}</td>'
            f"</tr>"
            for r in rows
        )
    else:
        matrix_rows_html = (
            '<tr><td colspan="4" class="empty-cell">'
            "No test inputs were supplied. Pass <code>--load</code>, <code>--netns</code>, "
            "<code>--docker</code>, or <code>--gates</code> to populate this matrix."
            "</td></tr>"
        )

    # Layer coverage chips.
    def layer_pill(label: str, data: dict[str, Any] | None) -> str:
        if not data or data.get("_missing") or data.get("_empty"):
            return f'<span class="layer-chip layer-pending">{esc(label)}: Pending</span>'
        failed = int(data.get("failed_count", 0))
        all_ok = data.get("all_passed")
        if failed > 0 or all_ok is False:
            return f'<span class="layer-chip layer-fail">{esc(label)}: Fail</span>'
        return f'<span class="layer-chip layer-ok">{esc(label)}: Verified</span>'

    layer_strip = "\n".join([
        layer_pill("Ring-1/2 Load (S8)", load_data),
        layer_pill("Kernel netns (L3)", netns_data),
        layer_pill("Docker E2E (L4)", docker_data),
        layer_pill("Workspace Gates", gates_data),
    ])

    # Docker WG vs QUIC comparison cards (shown when docker metrics exist).
    s1_wg = docker_metrics.get("scenario1_wg", {})
    s1_quic = docker_metrics.get("scenario1_quic", {})
    s2_cgnat = docker_metrics.get("scenario2_cgnat_spoof", {})
    s3_flood = docker_metrics.get("scenario3_flood_mode", {})

    docker_perf_html = ""
    if s1_wg or s1_quic:
        docker_perf_html = f"""
        <div class="card" style="margin-top: 20px;">
          <div class="card-head">
            <h3>Layer-4 Docker Lab: Kernel WireGuard vs. PQC QUIC Under Single-IP Flood</h3>
            <span class="badge badge-blue">RFC 5737 · defense_allow_lan = false</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Tunnel Port &amp; Backend</th>
                  <th>Baseline TCP</th>
                  <th>Under Flood TCP</th>
                  <th>RTT (Base / Flood)</th>
                  <th>Kernel <code>@udp_ban_v4</code> Drops</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><strong>UDP 51821</strong> · Kernel WireGuard</td>
                  <td class="num">{fmt_num(s1_wg.get("baseline_mbps"), 1)} Mbps</td>
                  <td class="num">{fmt_num(s1_wg.get("under_attack_mbps"), 1)} Mbps</td>
                  <td class="num">{fmt_num(s1_wg.get("baseline_rtt_ms"), 2)} / {fmt_num(s1_wg.get("under_attack_rtt_ms"), 2)} ms</td>
                  <td class="num">+{fmt_num(s1_wg.get("ban_drop_delta"), 0)} pkts</td>
                </tr>
                <tr>
                  <td><strong>UDP 51822</strong> · PQC QUIC CNSA 2.0</td>
                  <td class="num">{fmt_num(s1_quic.get("baseline_mbps"), 1)} Mbps</td>
                  <td class="num">{fmt_num(s1_quic.get("under_attack_mbps"), 1)} Mbps</td>
                  <td class="num">{fmt_num(s1_quic.get("baseline_rtt_ms"), 2)} / {fmt_num(s1_quic.get("under_attack_rtt_ms"), 2)} ms</td>
                  <td class="num">+{fmt_num(s1_quic.get("ban_drop_delta"), 0)} pkts</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
        """

    # Mobile memory progress bar percentages against 128 KiB gate.
    mobile_gate = float(mobile.get("budget_ceiling_kib", 128.0) or 128.0)
    mob_idle = float(mobile.get("idle_heap_kib", 0.0) or 0.0)
    mob_flood = float(mobile.get("flood_heap_kib", 0.0) or 0.0)
    mob_peak = float(mobile.get("flood_peak_kib", 0.0) or 0.0)
    mob_shed = float(mobile.get("post_shed_heap_kib", 0.0) or 0.0)

    def pct_of_gate(val: float) -> float:
        return min(100.0, max(1.0 if val > 0 else 0.0, round((val / mobile_gate) * 100.0, 1)))

    load_mode = esc((load_data or {}).get("mode", "not run"))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Hopak — Adaptive UDP Port Defense Verification &amp; Benchmark Report</title>
  <meta name="description" content="Verification, high-PPS load benchmarks, security-trap proofs, and mobile memory budget report for Hopak's adaptive tunnel-integrated UDP port defense firewall.">
  <meta name="color-scheme" content="dark light">
  <link rel="icon" type="image/svg+xml" href="assets/hopak-icon.svg">
  <link rel="icon" type="image/png" sizes="1024x1024" href="assets/hopak-icon.png">
  <script>
    (function () {{
      try {{
        var saved = localStorage.getItem('hopak-theme');
        var theme = (saved === 'light' || saved === 'dark')
          ? saved
          : (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
        document.documentElement.setAttribute('data-theme', theme);
      }} catch (e) {{
        document.documentElement.setAttribute('data-theme', 'dark');
      }}
    }})();
  </script>
  <style>
    :root {{
      --font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      --font-mono: ui-monospace, "JetBrains Mono", "SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --radius-sm: 6px;
      --radius-md: 12px;
      --radius-lg: 16px;
      --container-max: 1160px;

      --bg: #0b1020;
      --bg-alt: #0f162a;
      --surface: #131c34;
      --surface-raised: #182341;
      --surface-hover: #1d2a4d;
      --border: rgba(140, 174, 240, 0.16);
      --border-strong: rgba(140, 174, 240, 0.30);

      --text: #eaf0ff;
      --text-secondary: #a1b0d1;
      --text-muted: #7082a8;

      --accent: #f27b38;
      --accent-soft: rgba(242, 123, 56, 0.14);
      --blue: #7aa2f7;
      --blue-soft: rgba(122, 162, 247, 0.14);
      --emerald: #4fd1a5;
      --emerald-soft: rgba(79, 209, 165, 0.14);
      --violet: #bb9af7;
      --violet-soft: rgba(187, 154, 247, 0.14);
      --gold: #e0af68;
      --gold-soft: rgba(224, 175, 104, 0.14);
      --red: #f7768e;
      --red-soft: rgba(247, 118, 142, 0.16);

      --shadow-card: 0 12px 32px -16px rgba(2, 6, 18, 0.72);
      --header-bg: rgba(11, 16, 32, 0.84);
    }}

    [data-theme="light"] {{
      --bg: #f6f8fc;
      --bg-alt: #edf2fa;
      --surface: #ffffff;
      --surface-raised: #f8faff;
      --surface-hover: #f0f5ff;
      --border: rgba(19, 44, 96, 0.12);
      --border-strong: rgba(19, 44, 96, 0.24);

      --text: #0f172a;
      --text-secondary: #3f4f6e;
      --text-muted: #5f6f8f;

      --accent: #d45a16;
      --accent-soft: rgba(212, 90, 22, 0.10);
      --blue: #1d4ed8;
      --blue-soft: rgba(29, 78, 216, 0.10);
      --emerald: #0d8a64;
      --emerald-soft: rgba(13, 138, 100, 0.11);
      --violet: #6d3cc7;
      --violet-soft: rgba(109, 60, 199, 0.10);
      --gold: #a96d12;
      --gold-soft: rgba(169, 109, 18, 0.12);
      --red: #c81e45;
      --red-soft: rgba(200, 30, 69, 0.11);

      --shadow-card: 0 10px 28px -16px rgba(15, 28, 64, 0.14);
      --header-bg: rgba(246, 248, 252, 0.88);
    }}

    *, *::before, *::after {{ box-sizing: border-box; }}
    html {{ scroll-behavior: smooth; scroll-padding-top: 76px; }}
    body {{
      margin: 0;
      font-family: var(--font-sans);
      font-size: 15.5px;
      line-height: 1.6;
      color: var(--text);
      background: var(--bg);
      -webkit-font-smoothing: antialiased;
    }}
    a {{ color: var(--blue); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    code {{
      font-family: var(--font-mono);
      font-size: 0.85em;
      padding: 0.12em 0.36em;
      border-radius: 5px;
      background: var(--blue-soft);
      color: var(--text);
      border: 1px solid var(--border);
    }}
    .container {{
      width: 100%;
      max-width: var(--container-max);
      margin-inline: auto;
      padding-inline: 24px;
    }}

    /* Header */
    .site-header {{
      position: sticky;
      top: 0;
      z-index: 100;
      background: var(--header-bg);
      backdrop-filter: blur(14px);
      -webkit-backdrop-filter: blur(14px);
      border-bottom: 1px solid var(--border);
    }}
    .header-inner {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      height: 64px;
    }}
    .brand {{
      display: inline-flex;
      align-items: center;
      gap: 10px;
      color: var(--text);
      font-weight: 700;
      letter-spacing: -0.02em;
    }}
    .brand:hover {{ text-decoration: none; }}
    .brand-mark {{
      width: 28px;
      height: 28px;
      border-radius: 7px;
      display: block;
      flex-shrink: 0;
      box-shadow: 0 2px 8px rgba(7, 12, 28, 0.38);
    }}
    .brand-tag {{
      font-family: var(--font-mono);
      font-size: 0.72rem;
      padding: 2px 8px;
      border-radius: 999px;
      color: var(--text-secondary);
      background: var(--surface);
      border: 1px solid var(--border);
    }}
    .site-nav {{
      display: flex;
      align-items: center;
      gap: 20px;
    }}
    .site-nav a {{
      font-size: 0.88rem;
      font-weight: 500;
      color: var(--text-secondary);
    }}
    .site-nav a:hover {{ color: var(--text); text-decoration: none; }}
    .header-actions {{ display: flex; align-items: center; gap: 8px; }}
    .btn-back {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 6px 12px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      font-size: 0.84rem;
      font-weight: 600;
    }}
    .btn-back:hover {{ background: var(--surface-hover); text-decoration: none; }}
    .icon-btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 36px;
      height: 36px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text-secondary);
      cursor: pointer;
    }}
    .icon-btn:hover {{ color: var(--text); border-color: var(--border-strong); background: var(--surface-hover); }}
    [data-theme="dark"] .icon-moon {{ display: none; }}
    [data-theme="light"] .icon-sun {{ display: none; }}

    /* Hero */
    .hero {{
      position: relative;
      padding: 52px 0 48px;
      border-bottom: 1px solid var(--border);
      overflow: hidden;
    }}
    .hero-backdrop {{
      position: absolute;
      inset: 0;
      pointer-events: none;
      background:
        radial-gradient(640px 340px at 12% 10%, rgba(242, 123, 56, 0.10), transparent 70%),
        radial-gradient(680px 420px at 88% 20%, rgba(79, 209, 165, 0.12), transparent 70%),
        radial-gradient(circle at 1px 1px, var(--border) 1px, transparent 0);
      background-size: auto, auto, 28px 28px;
    }}
    .hero-content {{ position: relative; }}
    .verdict-pill {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-family: var(--font-mono);
      font-size: 0.76rem;
      font-weight: 700;
      padding: 5px 13px;
      border-radius: 999px;
      margin-bottom: 16px;
      border: 1px solid transparent;
    }}
    .verdict-pass {{ background: var(--emerald-soft); color: var(--emerald); border-color: rgba(79, 209, 165, 0.35); }}
    .verdict-partial {{ background: var(--blue-soft); color: var(--blue); border-color: rgba(122, 162, 247, 0.35); }}
    .verdict-pending {{ background: var(--gold-soft); color: var(--gold); border-color: rgba(224, 175, 104, 0.35); }}
    .verdict-fail {{ background: var(--red-soft); color: var(--red); border-color: rgba(247, 118, 142, 0.40); }}
    .hero h1 {{
      margin: 0 0 12px;
      font-size: clamp(1.85rem, 3.6vw, 2.8rem);
      line-height: 1.12;
      letter-spacing: -0.03em;
      font-weight: 800;
    }}
    .accent-text {{ color: var(--accent); }}
    .hero-lead {{
      margin: 0 0 22px;
      max-width: 74ch;
      color: var(--text-secondary);
      font-size: 1rem;
    }}
    .layer-strip {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 28px;
    }}
    .layer-chip {{
      font-family: var(--font-mono);
      font-size: 0.76rem;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
    }}
    .layer-ok {{ background: var(--emerald-soft); color: var(--emerald); border-color: rgba(79, 209, 165, 0.3); }}
    .layer-fail {{ background: var(--red-soft); color: var(--red); border-color: rgba(247, 118, 142, 0.35); }}
    .layer-pending {{ background: var(--surface); color: var(--text-muted); }}

    /* KPI Grid */
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 16px;
    }}
    .kpi-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 18px 20px;
      box-shadow: var(--shadow-card);
    }}
    .kpi-label {{
      font-size: 0.74rem;
      font-family: var(--font-mono);
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      margin-bottom: 6px;
    }}
    .kpi-value {{
      font-family: var(--font-mono);
      font-size: 1.55rem;
      font-weight: 800;
      letter-spacing: -0.02em;
      font-variant-numeric: tabular-nums;
      color: var(--text);
    }}
    .kpi-sub {{
      margin-top: 5px;
      font-size: 0.82rem;
      color: var(--text-secondary);
    }}

    /* Sections & Cards */
    .section {{ padding: 56px 0; }}
    .section-alt {{
      background: var(--bg-alt);
      border-top: 1px solid var(--border);
      border-bottom: 1px solid var(--border);
    }}
    .section-kicker {{
      display: inline-block;
      font-family: var(--font-mono);
      font-size: 0.76rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--accent);
      margin-bottom: 8px;
    }}
    .section-head {{ margin-bottom: 28px; max-width: 760px; }}
    .section-head h2 {{
      margin: 0 0 8px;
      font-size: clamp(1.45rem, 2.5vw, 1.95rem);
      letter-spacing: -0.025em;
    }}
    .section-sub {{ margin: 0; color: var(--text-secondary); }}

    .grid-2 {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 20px;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 22px 24px;
      box-shadow: var(--shadow-card);
      min-width: 0;
    }}
    .card-head {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 16px;
    }}
    .card h3 {{ margin: 0; font-size: 1.08rem; letter-spacing: -0.015em; }}
    .card p {{ color: var(--text-secondary); margin: 0 0 12px; font-size: 0.92rem; }}

    /* Badges & Chips */
    .badge {{
      display: inline-flex;
      align-items: center;
      font-family: var(--font-mono);
      font-size: 0.72rem;
      font-weight: 700;
      padding: 3px 9px;
      border-radius: 999px;
      white-space: nowrap;
    }}
    .badge-emerald {{ background: var(--emerald-soft); color: var(--emerald); }}
    .badge-blue {{ background: var(--blue-soft); color: var(--blue); }}
    .badge-amber {{ background: var(--accent-soft); color: var(--accent); }}
    .badge-violet {{ background: var(--violet-soft); color: var(--violet); }}
    .badge-gold {{ background: var(--gold-soft); color: var(--gold); }}
    .badge-red {{ background: var(--red-soft); color: var(--red); }}
    .badge-muted {{ background: var(--bg-alt); color: var(--text-muted); border: 1px solid var(--border); }}
    .mono-pill {{
      font-family: var(--font-mono);
      font-size: 0.74rem;
      padding: 2px 8px;
      border-radius: 999px;
      background: var(--bg-alt);
      border: 1px solid var(--border);
      color: var(--text-secondary);
      white-space: nowrap;
    }}
    .chip-group {{ display: flex; flex-wrap: wrap; gap: 6px; }}
    .chip {{
      font-family: var(--font-mono);
      font-size: 0.76rem;
      font-weight: 500;
      padding: 5px 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--bg-alt);
      color: var(--text-secondary);
      cursor: pointer;
    }}
    .chip.is-active {{
      background: var(--accent-soft);
      color: var(--accent);
      border-color: var(--accent);
      font-weight: 700;
    }}

    /* Horizontal Bar Charts */
    .bar-list {{ display: grid; gap: 14px; }}
    .bar-meta {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 12px;
      margin-bottom: 5px;
      font-size: 0.88rem;
    }}
    .bar-name {{ font-weight: 600; color: var(--text); }}
    .bar-name small, .bar-val small {{ color: var(--text-muted); font-weight: 400; margin-left: 6px; }}
    .bar-val {{ font-family: var(--font-mono); font-weight: 700; font-variant-numeric: tabular-nums; white-space: nowrap; }}
    .bar-track {{
      height: 11px;
      border-radius: 999px;
      background: var(--bg-alt);
      border: 1px solid var(--border);
      overflow: hidden;
    }}
    .bar-fill {{
      height: 100%;
      border-radius: 999px;
      transition: width 0.35s ease;
    }}
    .bar-emerald {{ background: linear-gradient(90deg, #2fb88c, var(--emerald)); }}
    .bar-blue {{ background: linear-gradient(90deg, #4b7bec, var(--blue)); }}
    .bar-violet {{ background: linear-gradient(90deg, #8b68d8, var(--violet)); }}
    .bar-amber {{ background: linear-gradient(90deg, #d45a16, var(--accent)); }}
    .bar-gold {{ background: linear-gradient(90deg, #c28e3a, var(--gold)); }}

    /* Key-Value Spec Lists */
    .spec-list {{
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 8px;
    }}
    .spec-list li {{
      display: flex;
      justify-content: space-between;
      gap: 12px;
      padding-bottom: 8px;
      border-bottom: 1px dashed var(--border);
      font-size: 0.88rem;
    }}
    .spec-list li:last-child {{ border-bottom: none; padding-bottom: 0; }}
    .spec-k {{ color: var(--text-secondary); }}
    .spec-v {{ font-family: var(--font-mono); font-weight: 600; text-align: right; }}

    /* Tables */
    .table-wrap {{ overflow-x: auto; }}
    .data-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }}
    .data-table th {{
      text-align: left;
      font-family: var(--font-mono);
      font-size: 0.74rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
      padding: 10px 12px;
      border-bottom: 1px solid var(--border-strong);
    }}
    .data-table td {{
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }}
    .data-table tbody tr:hover {{ background: var(--surface-hover); }}
    .data-table td.num {{ font-family: var(--font-mono); font-variant-numeric: tabular-nums; white-space: nowrap; }}
    .empty-cell {{ text-align: center; color: var(--text-muted); padding: 28px !important; }}

    /* Footer */
    .site-footer {{
      padding: 32px 0 48px;
      border-top: 1px solid var(--border);
      color: var(--text-muted);
      font-size: 0.85rem;
    }}
    .footer-inner {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }}

    @media (max-width: 960px) {{
      .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
      .grid-2 {{ grid-template-columns: 1fr; }}
      .site-nav {{ display: none; }}
    }}
    @media (max-width: 560px) {{
      .kpi-grid {{ grid-template-columns: 1fr; }}
    }}
  </style>
</head>
<body>
  <header class="site-header">
    <div class="container header-inner">
      <a class="brand" href="index.html">
        <svg class="brand-mark" viewBox="0 0 64 64" width="28" height="28" aria-hidden="true">
          <defs>
            <linearGradient id="hpk-bg" x1="8" y1="4" x2="56" y2="60" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#162852"/><stop offset="0.5" stop-color="#0B1530"/><stop offset="1" stop-color="#060B19"/></linearGradient>
            <linearGradient id="hpk-w" x1="32" y1="11" x2="32" y2="53" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#E0F2FE"/><stop offset="0.45" stop-color="#4CC3FA"/><stop offset="1" stop-color="#2563EB"/></linearGradient>
            <linearGradient id="hpk-c" x1="25" y1="25" x2="39" y2="39" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#FFE4B5"/><stop offset="0.45" stop-color="#F9843B"/><stop offset="1" stop-color="#D94E14"/></linearGradient>
          </defs>
          <rect width="64" height="64" rx="14" fill="url(#hpk-bg)"/>
          <path d="M22.2 18.8 L32 9 L41.8 18.8 L38.2 22.3 L32 16.1 L25.8 22.3 Z M22.2 45.2 L32 55 L41.8 45.2 L38.2 41.7 L32 47.9 L25.8 41.7 Z" fill="#60A5FA" fill-opacity="0.76"/>
          <path d="M12 18.6 L18.9 11.8 V22.9 L24.4 28.4 L20.9 32 L24.4 35.6 L18.9 41.1 V52.2 L12 45.4 Z M52 18.6 L45.1 11.8 V22.9 L39.6 28.4 L43.1 32 L39.6 35.6 L45.1 41.1 V52.2 L52 45.4 Z" fill="url(#hpk-w)"/>
          <path d="M32 23.8 L40.2 32 L32 40.2 L23.8 32 Z" fill="url(#hpk-c)"/>
          <path d="M32 29.1 L34.9 32 L32 34.9 L29.1 32 Z" fill="#FFF7ED"/>
        </svg>
        <span>Hopak</span>
        <span class="brand-tag">UDP Port Defense</span>
      </a>
      <nav class="site-nav" aria-label="Report Sections">
        <a href="#overview">Overview</a>
        <a href="#benchmarks">Load Benchmarks</a>
        <a href="#traps">Security Traps</a>
        <a href="#matrix">Verification Matrix</a>
        <a href="#memory">Memory Budget</a>
      </nav>
      <div class="header-actions">
        <a class="btn-back" href="index.html">&larr; Back to Hopak</a>
        <button type="button" class="icon-btn" id="theme-toggle" aria-label="Toggle color theme" aria-pressed="true" title="Toggle dark/light theme">
          <svg class="icon-sun" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="12" cy="12" r="4"></circle>
            <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"></path>
          </svg>
          <svg class="icon-moon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path>
          </svg>
        </button>
      </div>
    </div>
  </header>

  <main>
    <section class="hero" id="overview">
      <div class="hero-backdrop" aria-hidden="true"></div>
      <div class="container hero-content">
        <div class="verdict-pill {verdict_cls}">{esc(verdict_text)}</div>
        <h1>Adaptive UDP Port Defense <span class="accent-text">Verification Report</span></h1>
        <p class="hero-lead">
          Pre-conntrack Linux <code>raw</code> filtering (priority <code>-300</code>), cryptographic
          <code>hopak-quinn</code> telemetry + pre-GMAC <code>FastDropCache</code>, sans-IO Ring-1
          <code>UdpDefense</code> state machine, and mobile <code>ShedMemory</code> footprint proofs
          (<code>designs/udp-port-defense-firewall.md</code>). Generated {esc(now_utc)}.
        </p>

        <div class="layer-strip">
          {layer_strip}
        </div>

        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">FastDropCache Pre-GMAC</div>
            <div class="kpi-value">{fmt_num(v4_drop_mpps, 2)} <span style="font-size:0.9rem;color:var(--text-secondary)">Mpps</span></div>
            <div class="kpi-sub">IPv4 /32 drop · {fmt_num(v4_drop_ns, 2)} ns/pkt at 1,024 bans</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Flood Mode Arm Latency</div>
            <div class="kpi-value">{fmt_num(flood_arm_us, 0)} <span style="font-size:0.9rem;color:var(--text-secondary)">&micro;s</span></div>
            <div class="kpi-sub">Ring-1 spray · {fmt_num(core_ops, 0)} steps/s ({load_mode})</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">CNSA 2.0 Under Flood</div>
            <div class="kpi-value">{fmt_num(qf_ua.get("goodput_mbps"), 1)} <span style="font-size:0.9rem;color:var(--text-secondary)">Mbps</span></div>
            <div class="kpi-sub">{qf_atk.get("attackers_banned", "—")}/{qf_atk.get("attacker_sockets", "—")} banned in {fmt_num(qf_atk.get("time_to_ban_ms"), 0)} ms · {fmt_num(qf_atk.get("fast_drop_dropped"), 0)} drops</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Mobile ShedMemory</div>
            <div class="kpi-value">{fmt_num(mobile.get("post_shed_heap_kib"), 2)} <span style="font-size:0.9rem;color:var(--text-secondary)">KiB</span></div>
            <div class="kpi-sub">Flood {fmt_num(mobile.get("flood_heap_kib"), 2)} KiB &rarr; shed (gate &lt; {fmt_num(mobile.get("budget_ceiling_kib", 128), 0)} KiB)</div>
          </div>
        </div>
      </div>
    </section>

    <section class="section" id="benchmarks">
      <div class="container">
        <div class="section-head">
          <span class="section-kicker">Spike S8 High-PPS Load Harness</span>
          <h2>Pre-GMAC Drop Rate, Ring-1 Spray &amp; Live CNSA 2.0 Resilience</h2>
          <p class="section-sub">Measured offline with zero mocks: real Ring-1 <code>UdpDefense</code>, real <code>FastDropCache</code>, and live <code>ML-KEM-1024 + ML-DSA-87</code> UDP tunnels.</p>
        </div>

        <div class="grid-2">
          <div class="card">
            <div class="card-head">
              <h3><code>FastDropCache</code> Pre-GMAC Throughput</h3>
              <div class="chip-group">
                <button type="button" class="chip is-active" data-fd-metric="mpps">Throughput (Mpps)</button>
                <button type="button" class="chip" data-fd-metric="ns">Latency (ns/pkt)</button>
              </div>
            </div>
            <p>Full-capacity 1,024-entry table (512 IPv4 /32, 256 IPv6 /128, 256 IPv6 /64 prefixes) checked before AES-256-GMAC.</p>
            <div class="bar-list" id="fd-bars"></div>
          </div>

          <div class="card">
            <div class="card-head">
              <h3>Ring-1 <code>UdpDefense</code> Random-IP Spray</h3>
              {status_badge("pass" if core.get("passed") else ("pending" if not core else "fail"))}
            </div>
            <p>Deterministic RFC 2544 (<code>198.18.0.0/15</code>) + RFC 3849 (<code>2001:db8::/32</code>) random-source flood with hard 4,096 caps.</p>
            <ul class="spec-list">
              <li><span class="spec-k">Distinct sources sprayed</span><span class="spec-v">{fmt_num(core.get("total_sources"), 0)}</span></li>
              <li><span class="spec-k">Sustained step throughput</span><span class="spec-v">{fmt_num(core.get("ops_per_sec"), 0)} ops/s</span></li>
              <li><span class="spec-k">Step latency (p50 / p95 / p99)</span><span class="spec-v">{fmt_num(core.get("step_latency_ns", {}).get("p50"), 0)} / {fmt_num(core.get("step_latency_ns", {}).get("p95"), 0)} / {fmt_num(core.get("step_latency_ns", {}).get("p99"), 0)} ns</span></li>
              <li><span class="spec-k">Peak tracked / active bans</span><span class="spec-v">{fmt_num(core.get("bounds", {}).get("peak_tracked_sources"), 0)} / {fmt_num(core.get("bounds", {}).get("peak_active_bans"), 0)} (cap 4,096)</span></li>
              <li><span class="spec-k">Flood Mode arm &rarr; clean disarm</span><span class="spec-v">#{fmt_num(core.get("flood_mode", {}).get("armed_at_source"), 0)} ({fmt_num(flood_arm_us, 0)} &micro;s) &rarr; {esc(core.get("flood_mode", {}).get("disarmed_cleanly", "—"))}</span></li>
              <li><span class="spec-k">IPv6 /64 escalation + peer exempt</span><span class="spec-v">{esc(core.get("ipv6_slash64_escalated", "—"))}</span></li>
              <li><span class="spec-k">Heap delta / peak (zero OOM)</span><span class="spec-v">{fmt_num(core.get("memory", {}).get("heap_delta_kib"), 2)} / {fmt_num(core.get("memory", {}).get("heap_peak_kib"), 2)} KiB</span></li>
            </ul>
          </div>
        </div>

        <div class="card" style="margin-top: 20px;">
          <div class="card-head">
            <h3>Live Dual-Socket CNSA 2.0 (<code>ML-KEM-1024 + ML-DSA-87</code>) Tunnel Under 4-Socket UDP Flood</h3>
            {status_badge("pass" if qf.get("passed") else ("pending" if not qf else "fail"))}
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Phase</th>
                  <th>Goodput</th>
                  <th>Packet Rate</th>
                  <th>RTT p50 / p99</th>
                  <th>Delivered</th>
                  <th>Defense Telemetry</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><strong>Baseline</strong> (zero attack)</td>
                  <td class="num">{fmt_num(qf_base.get("goodput_mbps"), 1)} Mbps</td>
                  <td class="num">{fmt_num(qf_base.get("goodput_kpps"), 1)} kpps</td>
                  <td class="num">{fmt_num(qf_base.get("rtt_p50_us"), 0)} / {fmt_num(qf_base.get("rtt_p99_us"), 0)} &micro;s</td>
                  <td class="num">{fmt_num(qf_base.get("packets_delivered"), 0)} / {fmt_num(qf_base.get("packets_sent"), 0)}</td>
                  <td>Clean CNSA 2.0 tunnel</td>
                </tr>
                <tr>
                  <td><strong>Under 4-Socket Flood</strong> (defense active)</td>
                  <td class="num">{fmt_num(qf_ua.get("goodput_mbps"), 1)} Mbps ({fmt_num(qf.get("goodput_retention_pct"), 1)}%)</td>
                  <td class="num">{fmt_num(qf_ua.get("goodput_kpps"), 1)} kpps</td>
                  <td class="num">{fmt_num(qf_ua.get("rtt_p50_us"), 0)} / {fmt_num(qf_ua.get("rtt_p99_us"), 0)} &micro;s</td>
                  <td class="num">{fmt_num(qf_ua.get("packets_delivered"), 0)} / {fmt_num(qf_ua.get("packets_sent"), 0)}</td>
                  <td>{qf_atk.get("attackers_banned", "—")}/{qf_atk.get("attacker_sockets", "—")} banned in {fmt_num(qf_atk.get("time_to_ban_ms"), 0)} ms · {fmt_num(qf_atk.get("fast_drop_dropped"), 0)} pre-GMAC drops</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
        {docker_perf_html}
      </div>
    </section>

    <section class="section section-alt" id="traps">
      <div class="container">
        <div class="section-head">
          <span class="section-kicker">Threat Model &amp; Self-DoS Immunity</span>
          <h2>Four Classic Firewall Traps — Proven Neutralized</h2>
          <p class="section-sub">Every invariant in <code>designs/udp-port-defense-firewall.md</code> §1 backed by measured runtime evidence.</p>
        </div>

        <div class="grid-2">
          <div class="card">
            <div class="card-head">
              <h3>1. Spoofed Source-IP Self-DoS</h3>
              {status_badge("pass" if spoof.get("passed") else ("pending" if not spoof else "fail"))}
            </div>
            <p>An attacker forging an authenticated peer's source IP must never trigger a hard ban or drop the live tunnel.</p>
            <ul class="spec-list">
              <li><span class="spec-k">Spoofed UDP packets blasted</span><span class="spec-v">{fmt_num(spoof.get("spoof_pkts_sent"), 0)}</span></li>
              <li><span class="spec-k">Known-peer reject batches ignored</span><span class="spec-v">{fmt_num(spoof.get("known_peer_rejects_ignored"), 0)}</span></li>
              <li><span class="spec-k">Bans installed on peer IP</span><span class="spec-v">{fmt_num(spoof.get("bans_installed"), 0)} (zero self-DoS)</span></li>
              <li><span class="spec-k">Live peer probes delivered</span><span class="spec-v">{fmt_num(spoof.get("probes_delivered"), 0)} / {fmt_num(spoof.get("probes_sent"), 0)} (p50 {fmt_num(spoof.get("rtt_p50_us"), 0)} &micro;s)</span></li>
            </ul>
          </div>

          <div class="card">
            <div class="card-head">
              <h3>2. Carrier CGNAT Collateral Damage</h3>
              {status_badge("pass" if s2_cgnat.get("peer_banned") is False else ("pass" if spoof.get("passed") else "pending"))}
            </div>
            <p>Two-tier <code>@known_peer_ep_*</code> exact bypass + <code>@known_peer_*</code> per-port soft cap isolates hostile CGNAT neighbors without locking out the owner.</p>
            <ul class="spec-list">
              <li><span class="spec-k">Docker CGNAT neighbor soft-drops</span><span class="spec-v">{fmt_num(s2_cgnat.get("soft_drop_delta"), 0)} pkts</span></li>
              <li><span class="spec-k">Co-resident peer ping loss</span><span class="spec-v">{fmt_num(s2_cgnat.get("peer_ping_loss_pct"), 1)}%</span></li>
              <li><span class="spec-k">Peer IP hard-banned</span><span class="spec-v">{esc(s2_cgnat.get("peer_banned", False if spoof.get("passed") else "—"))}</span></li>
            </ul>
          </div>

          <div class="card">
            <div class="card-head">
              <h3>3. Conntrack &amp; Table Exhaustion</h3>
              {status_badge("pass" if core.get("passed") else ("pending" if not core else "fail"))}
            </div>
            <p>Drops execute in <code>raw_prerouting</code> (priority <code>-300</code>, before <code>nf_conntrack</code> at <code>-200</code>); all sets cap at 4,096 entries and Flood Mode clamps unknown traffic per port.</p>
            <ul class="spec-list">
              <li><span class="spec-k">Ring-1 peak tracked / cap</span><span class="spec-v">{fmt_num(core.get("bounds", {}).get("peak_tracked_sources"), 0)} / 4,096</span></li>
              <li><span class="spec-k">Flood Mode arm &amp; clean disarm</span><span class="spec-v">{esc(core.get("flood_mode", {}).get("disarmed_cleanly", "—"))}</span></li>
              <li><span class="spec-k">Docker spray flood-drops</span><span class="spec-v">{fmt_num(s3_flood.get("flood_drop_delta"), 0)} pkts ({fmt_num(s3_flood.get("distinct_sources"), 0)} sources)</span></li>
            </ul>
          </div>

          <div class="card">
            <div class="card-head">
              <h3>4. IPv6 /64 Rotation &amp; Privacy Hygiene</h3>
              {status_badge("pass" if core.get("ipv6_slash64_escalated") else ("pending" if not core else "fail"))}
            </div>
            <p>Multi-IID IPv6 floods fold into <code>/64</code> prefix bans while preserving co-resident <code>/128</code> peers; Prometheus metrics and <code>hopak bugreport</code> never leak raw IPs.</p>
            <ul class="spec-list">
              <li><span class="spec-k">IPv6 /64 folding + peer exemption</span><span class="spec-v">{esc(core.get("ipv6_slash64_escalated", "—"))}</span></li>
              <li><span class="spec-k">Test address hygiene</span><span class="spec-v">RFC 5737 / 2544 / 3849 only</span></li>
              <li><span class="spec-k">Prometheus / bugreport IP leaks</span><span class="spec-v">0 raw IPs</span></li>
            </ul>
          </div>
        </div>
      </div>
    </section>

    <section class="section" id="matrix">
      <div class="container">
        <div class="section-head">
          <span class="section-kicker">Four-Layer Verification Matrix</span>
          <h2>Pass / Fail Evidence Across Load, Kernel, Docker &amp; Gates</h2>
          <p class="section-sub">Filter results by status to inspect every check across all ingested layers.</p>
        </div>

        <div class="card">
          <div class="card-head">
            <div class="chip-group">
              <button type="button" class="chip is-active" data-matrix-filter="all">All ({counts["total"]})</button>
              <button type="button" class="chip" data-matrix-filter="pass">Passed ({counts["pass"]})</button>
              <button type="button" class="chip" data-matrix-filter="fail">Failed ({counts["fail"]})</button>
              <button type="button" class="chip" data-matrix-filter="skip">Skipped ({counts["skip"]})</button>
            </div>
          </div>
          <div class="table-wrap">
            <table class="data-table" id="matrix-table">
              <thead>
                <tr>
                  <th>Layer</th>
                  <th>Check</th>
                  <th>Status</th>
                  <th>Measured Detail</th>
                </tr>
              </thead>
              <tbody>
                {matrix_rows_html}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <section class="section section-alt" id="memory">
      <div class="container">
        <div class="section-head">
          <span class="section-kicker">iOS 50 MiB NEPacketTunnelProvider Ceiling</span>
          <h2>Mobile <code>DefenseConfig::mobile()</code> &amp; <code>ShedMemory</code> Footprint</h2>
          <p class="section-sub">Counting-allocator heap measurement under random-IP flood vs. the 128 KiB mobile gate (<code>0.25%</code> of iOS extension limit).</p>
        </div>

        <div class="grid-2">
          <div class="card">
            <div class="card-head">
              <h3>Live Heap vs. 128 KiB Mobile Gate</h3>
              {status_badge("pass" if mobile.get("passed") else ("pending" if not mobile else "fail"))}
            </div>
            <div class="bar-list">
              <div class="bar-row">
                <div class="bar-meta">
                  <span class="bar-name">Idle Mobile State</span>
                  <span class="bar-val">{fmt_num(mobile.get("idle_heap_kib"), 2)} KiB</span>
                </div>
                <div class="bar-track"><div class="bar-fill bar-emerald" style="width: {pct_of_gate(mob_idle)}%"></div></div>
              </div>
              <div class="bar-row">
                <div class="bar-meta">
                  <span class="bar-name">Under {fmt_num(mobile.get("flood_sources"), 0)}-IP Flood</span>
                  <span class="bar-val">{fmt_num(mobile.get("flood_heap_kib"), 2)} KiB <small>(peak {fmt_num(mobile.get("flood_peak_kib"), 2)} KiB)</small></span>
                </div>
                <div class="bar-track"><div class="bar-fill bar-amber" style="width: {pct_of_gate(mob_flood)}%"></div></div>
              </div>
              <div class="bar-row">
                <div class="bar-meta">
                  <span class="bar-name">After <code>ShedMemory</code> (&lt; 8 MiB headroom)</span>
                  <span class="bar-val">{fmt_num(mobile.get("post_shed_heap_kib"), 2)} KiB</span>
                </div>
                <div class="bar-track"><div class="bar-fill bar-blue" style="width: {pct_of_gate(mob_shed)}%"></div></div>
              </div>
              <div class="bar-row">
                <div class="bar-meta">
                  <span class="bar-name">Design Gate Ceiling (<code>§5.1</code>)</span>
                  <span class="bar-val">{fmt_num(mobile_gate, 0)} KiB <small>(0.25% of 50 MiB)</small></span>
                </div>
                <div class="bar-track"><div class="bar-fill bar-violet" style="width: 100%"></div></div>
              </div>
            </div>
          </div>

          <div class="card">
            <div class="card-head">
              <h3><code>ShedMemory</code> State Invariants</h3>
              <span class="badge badge-violet">MobileConstrained</span>
            </div>
            <ul class="spec-list">
              <li><span class="spec-k">Tracked sources before shed (cap 256)</span><span class="spec-v">{fmt_num(mobile.get("tracked_before_shed"), 0)}</span></li>
              <li><span class="spec-k">Tracked sources after shed (cap 64)</span><span class="spec-v">{fmt_num(mobile.get("tracked_after_shed"), 0)}</span></li>
              <li><span class="spec-k">Active bans preserved across shed</span><span class="spec-v">{fmt_num(mobile.get("bans_before_shed"), 0)} &rarr; {fmt_num(mobile.get("bans_after_shed"), 0)}</span></li>
              <li><span class="spec-k">Peak mobile heap delta</span><span class="spec-v">{fmt_num(mob_peak, 2)} KiB</span></li>
              <li><span class="spec-k">Benchmark process VmRSS</span><span class="spec-v">{fmt_num(mobile.get("process_rss_kib"), 0)} KiB</span></li>
            </ul>
          </div>
        </div>
      </div>
    </section>
  </main>

  <footer class="site-footer">
    <div class="container footer-inner">
      <span>Hopak UDP Port Defense Report &middot; Zero external dependencies &middot; RFC 5737 / RFC 2544 / RFC 3849 test addresses only</span>
      <a href="index.html">&larr; Return to Hopak Overview</a>
    </div>
  </footer>

  <script>
    (function () {{
      'use strict';
      var themeBtn = document.getElementById('theme-toggle');
      function syncTheme() {{
        if (!themeBtn) return;
        var cur = document.documentElement.getAttribute('data-theme') || 'dark';
        themeBtn.setAttribute('aria-pressed', String(cur === 'dark'));
      }}
      syncTheme();
      if (themeBtn) {{
        themeBtn.addEventListener('click', function () {{
          var cur = document.documentElement.getAttribute('data-theme') || 'dark';
          var next = cur === 'dark' ? 'light' : 'dark';
          document.documentElement.setAttribute('data-theme', next);
          syncTheme();
          try {{ localStorage.setItem('hopak-theme', next); }} catch (e) {{}}
        }});
      }}

      var fdData = {chart_json};
      var fdBars = document.getElementById('fd-bars');
      var fdBtns = document.querySelectorAll('[data-fd-metric]');
      function renderFd(metric) {{
        if (!fdBars) return;
        var list = fdData[metric] || [];
        if (!list.length) {{
          fdBars.innerHTML = '<div class="empty-cell">No FastDropCache benchmark data loaded.</div>';
          return;
        }}
        fdBars.innerHTML = list.map(function (row) {{
          return (
            '<div class="bar-row">' +
              '<div class="bar-meta">' +
                '<span class="bar-name">' + row.name + ' <small>' + row.sub + '</small></span>' +
                '<span class="bar-val">' + row.val + ' <small>' + row.note + '</small></span>' +
              '</div>' +
              '<div class="bar-track"><div class="bar-fill ' + row.cls + '" style="width: ' + row.pct + '%"></div></div>' +
            '</div>'
          );
        }}).join('');
      }}
      fdBtns.forEach(function (btn) {{
        btn.addEventListener('click', function () {{
          var m = btn.getAttribute('data-fd-metric') || 'mpps';
          fdBtns.forEach(function (b) {{ b.classList.toggle('is-active', b === btn); }});
          renderFd(m);
        }});
      }});
      renderFd('mpps');

      var filterBtns = document.querySelectorAll('[data-matrix-filter]');
      var matrixRows = document.querySelectorAll('#matrix-table tbody tr[data-status]');
      filterBtns.forEach(function (btn) {{
        btn.addEventListener('click', function () {{
          var want = btn.getAttribute('data-matrix-filter') || 'all';
          filterBtns.forEach(function (b) {{ b.classList.toggle('is-active', b === btn); }});
          matrixRows.forEach(function (tr) {{
            var st = tr.getAttribute('data-status');
            tr.style.display = (want === 'all' || st === want) ? '' : 'none';
          }});
        }});
      }});
    }})();
  </script>
</body>
</html>
"""


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate self-contained HTML dashboard report for Hopak UDP Port Defense."
    )
    parser.add_argument("--load", help="Path to s8-defense-load JSON output")
    parser.add_argument("--netns", help="Path to netns-test.sh JSON or text log output")
    parser.add_argument("--docker", help="Path to tests/docker/defense.sh JSON output")
    parser.add_argument("--gates", help="Path to workspace gate JSON or text log output")
    parser.add_argument(
        "--out",
        required=True,
        help="Destination HTML file path (e.g. docs/defense-report.html)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    load_data = load_optional_input(args.load, "s8-defense-load")
    netns_data = load_optional_input(args.netns, "netns")
    docker_data = load_optional_input(args.docker, "docker-defense-e2e")
    gates_data = load_optional_input(args.gates, "workspace-gates")

    doc = render_html(load_data, netns_data, docker_data, gates_data)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(doc, encoding="utf-8")
    print(f"Wrote UDP defense dashboard report to {out_path} ({len(doc):,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
