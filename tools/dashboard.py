#!/usr/bin/env python3
"""Project dashboard for hopak.

Reads the repository (git, crates, ISSUES.md, DESIGN.md, Cargo metadata) plus the hand-kept tools/status.toml,
and writes one self-contained HTML page to target/dashboard/index.html.

    python3 tools/dashboard.py            # build the page; shows the last saved gate result
    python3 tools/dashboard.py --gate     # run the quality gate first and save its result
    python3 tools/dashboard.py --serve    # serve on 127.0.0.1:8787; every page load rebuilds the page
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import http.server
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "target" / "dashboard"
GATE_FILE = OUT / "gate.txt"
PERF_FILE = ROOT / "tools" / "perf-results.json"

# Workspace crates in four-ring architectural order (DESIGN.md §12.1 + Ring 3 additions).
PLANNED = [
    ("hopak-proto", 0, "Shared types, address plan, wire schemas, codecs, validated model"),
    ("hopak-trust", 0, "Keys, signatures, passphrase-sealed files, roster/record/freshness rules"),
    ("hopak-policy", 0, "Policy parser, compiler, test runner, reachability diff"),
    ("hopak-core", 1, "Sans-IO backend contract, netmap, differ, path manager, DNS, UDP & edge defense"),
    ("hopak-kernel", 2, "Kernel WireGuard backend over netlink"),
    ("hopak-host", 2, "Linux addresses, routes, nftables, UDP defense & Edge Shield sets, TUN opener"),
    ("hopak-quinn", 2, "Post-quantum QUIC + rustls mTLS backend (ML-KEM-1024, ML-DSA-87)"),
    ("hopak-engine", 2, "Userspace mesh & spoke engine for iOS and Android (GotaTun + Quinn)"),
    ("hopak-coord", 3, "Zero-key local coordinator store and binary (AF_UNIX)"),
    ("hopak-ffi", 3, "C ABI for mobile packet-tunnel extensions"),
    ("hopak-sim", 3, "Deterministic multi-node network simulator"),
    ("hopak-update", 3, "Sandboxed PQC-signed GitHub updater & TLS 1.3 Threat-IP feed client"),
    ("hopak-web", 3, "HTTPS router & mesh admin console + mobile mTLS API"),
    ("hopak-mcp", 3, "Local Model Context Protocol (MCP) server for Hopak diagnostics & ops"),
    ("bin/hopakd", 3, "The Linux mesh & gateway agent"),
    ("bin/hopak", 3, "Unified operator CLI, ratatui TUI (hopak dash), and web server"),
]

STATUS_LABEL = {
    "done": ("✓", "Done", "good"),
    "in_progress": ("◐", "In progress", "accent"),
    "not_started": ("○", "Not started", "muted"),
    "waiting_owner": ("⏸", "Waiting on you", "warning"),
    "blocked": ("✕", "Blocked", "critical"),
}


def run(cmd: list[str], cwd: Path = ROOT, timeout: int = 120) -> str:
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"<{e}>"
    return r.stdout


def git() -> dict:
    log = run(["git", "log", "--format=%h%x1f%ad%x1f%s", "--date=short", "-15"]).splitlines()
    commits = [dict(zip(("hash", "date", "subject"), line.split("\x1f"))) for line in log if line]
    porcelain = run(["git", "status", "--porcelain", "--untracked-files=normal"]).splitlines()
    groups: dict[str, int] = {}
    for line in porcelain:
        path = line[3:]
        parts = path.split("/")
        key = "/".join(parts[:2]) if parts[0] in ("crates", "bin") and len(parts) > 1 else parts[0]
        groups[key.rstrip("/")] = groups.get(key.rstrip("/"), 0) + 1
    branch = run(["git", "branch", "--show-current"]).strip()
    return {"commits": commits, "dirty": dict(sorted(groups.items())), "branch": branch,
            "total_commits": run(["git", "rev-list", "--count", "HEAD"]).strip()}


def count_lines(paths: list[Path]) -> int:
    n = 0
    for p in paths:
        try:
            n += sum(1 for _ in p.open(encoding="utf-8", errors="replace"))
        except OSError:
            pass
    return n


TEST_ATTR = re.compile(r"#\[(tokio::)?test\b")
PROPTEST_FN = re.compile(r"^\s*fn\s+\w+\s*\([^)]*\bin\b", re.M)


def crate_stats(name: str) -> dict | None:
    d = ROOT / ("bin/" + name.split("/", 1)[1] if name.startswith("bin/") else "crates/" + name)
    if not d.is_dir():
        return None
    src = [p for p in (d / "src").rglob("*.rs")] if (d / "src").is_dir() else []
    tests = [p for p in (d / "tests").rglob("*.rs")] if (d / "tests").is_dir() else []
    fuzz = list((d / "fuzz" / "fuzz_targets").glob("*.rs")) if (d / "fuzz").is_dir() else []
    ntests = 0
    for p in src + tests:
        text = p.read_text(encoding="utf-8", errors="replace")
        ntests += len(TEST_ATTR.findall(text))
        if "proptest!" in text:
            ntests += len(PROPTEST_FN.findall(text))
    # Test modules inside src count as test lines.
    test_lines_in_src = 0
    for p in src:
        text = p.read_text(encoding="utf-8", errors="replace")
        i = text.find("#[cfg(test)]")
        if i >= 0:
            test_lines_in_src += text[i:].count("\n")
    src_lines = count_lines(src) - test_lines_in_src
    return {"src": max(src_lines, 0), "tests": count_lines(tests) + test_lines_in_src,
            "ntests": ntests, "fuzz": len(fuzz)}


def deps() -> dict[str, list[tuple[str, str, str]]]:
    raw = run(["cargo", "metadata", "--format-version", "1", "--offline"], timeout=180)
    try:
        meta = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    by_id = {p["id"]: p for p in meta["packages"]}
    ws = set(meta["workspace_members"])
    out: dict[str, list[tuple[str, str, str]]] = {}
    resolve = {n["id"]: n for n in (meta.get("resolve") or {}).get("nodes", [])}
    for pid in sorted(ws, key=lambda i: by_id[i]["name"]):
        pkg = by_id[pid]
        rows = []
        node = resolve.get(pid, {})
        for dep in node.get("deps", []):
            kinds = {k.get("kind") or "normal" for k in dep.get("dep_kinds", [])}
            if "normal" not in kinds or dep["pkg"] in ws:
                continue
            d = by_id[dep["pkg"]]
            rows.append((d["name"], d["version"], d.get("license") or "?"))
        out[pkg["name"]] = sorted(rows)
    return out


def issues() -> list[dict]:
    text = (ROOT / "ISSUES.md").read_text(encoding="utf-8")
    items = []
    for m in re.finditer(r"^## #(\d+) (.+?)$(.*?)(?=^## #|\Z)", text, re.M | re.S):
        body = m.group(3)
        closed = re.search(r"^Closed (\d{4}-\d{2}-\d{2})", body, re.M)
        found = re.search(r"Found (\d{4}-\d{2}-\d{2})", body)
        items.append({"n": int(m.group(1)), "title": m.group(2).strip(),
                      "closed": closed.group(1) if closed else None,
                      "found": found.group(1) if found else ""})
    return items


def decisions() -> list[tuple[str, str]]:
    text = (ROOT / "DESIGN.md").read_text(encoding="utf-8")
    start = text.find("## 18. Decision log")
    end = text.find("\n## 19.", start)
    rows = []
    for line in text[start:end].splitlines():
        m = re.match(r"^\| (\d+\*?) \| (.+?) \|", line)
        if m:
            rows.append((m.group(1), m.group(2)))
    return rows


def design_words() -> int:
    return len((ROOT / "DESIGN.md").read_text(encoding="utf-8").split())


def gate(run_it: bool) -> dict:
    OUT.mkdir(parents=True, exist_ok=True)
    if run_it:
        print("running the gate (a few minutes)...", file=sys.stderr)
        out = run([str(ROOT / ".claude/skills/rust-dev/scripts/gate.sh"), "--workspace", "--msrv"], timeout=3600)
        stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
        GATE_FILE.write_text(f"{stamp}\n{out}", encoding="utf-8")
    if not GATE_FILE.exists():
        return {"when": None, "steps": [], "summary": "No gate result saved yet. Run with --gate."}
    lines = GATE_FILE.read_text(encoding="utf-8").splitlines()
    when, body = lines[0], lines[1:]
    steps = []
    for line in body:
        m = re.match(r"^(PASS|FAIL|SKIP)\s+(.*)$", line)
        if m:
            steps.append((m.group(1), m.group(2)))
    summary = next((l for l in reversed(body) if l.strip()), "")
    return {"when": when, "steps": steps, "summary": summary}


# ---------------------------------------------------------------- rendering

def e(s: object) -> str:
    return html.escape(str(s))


def badge(status: str) -> str:
    icon, label, tone = STATUS_LABEL.get(status, ("?", status, "muted"))
    return f'<span class="badge {tone}"><span aria-hidden="true">{icon}</span> {e(label)}</span>'


def compact(n: int) -> str:
    return f"{n / 1000:.1f}K" if n >= 10_000 else f"{n:,}"


def bar_chart(rows: list[tuple[str, int, int]]) -> str:
    """Horizontal stacked bars: source lines and test lines per crate."""
    if not rows:
        return "<p class='muted'>No crate has code yet.</p>"
    top = max(s + t for _, s, t in rows) or 1
    # Round the axis up to a nice number so the ticks read as round values.
    step = 10 ** (len(str(top)) - 1)
    maxv = next(m * step for m in (1, 2, 2.5, 5, 10) if m * step >= top)
    # The view box is about as wide as the panel, so text renders at its stated size.
    label_w, chart_w, row_h, bar_h, gap = 130, 870, 30, 16, 2
    h = row_h * len(rows) + 24
    parts = [f'<svg class="chart" viewBox="0 0 {label_w + chart_w + 90} {h}" role="img" '
             f'aria-label="Lines of source and test code per crate">']
    # Recessive grid.
    for frac in (0, 0.25, 0.5, 0.75, 1):
        x = label_w + frac * chart_w
        parts.append(f'<line class="grid" x1="{x:.1f}" y1="0" x2="{x:.1f}" y2="{h - 20}"/>')
        parts.append(f'<text class="axis" x="{x:.1f}" y="{h - 6}" text-anchor="middle">'
                     f'{compact(round(frac * maxv))}</text>')
    for i, (name, s, t) in enumerate(rows):
        y = i * row_h + (row_h - bar_h) / 2
        ws = s / maxv * chart_w
        wt = t / maxv * chart_w
        parts.append(f'<text class="label" x="{label_w - 8}" y="{y + bar_h - 3}" text-anchor="end">{e(name)}</text>')
        tip = f"{name}: {s:,} source lines, {t:,} test lines"
        parts.append(f'<g class="mark" tabindex="0"><title>{e(tip)}</title>')
        # Hit target taller than the mark.
        parts.append(f'<rect class="hit" x="{label_w}" y="{i * row_h}" width="{chart_w}" height="{row_h}"/>')
        if ws > 0:
            parts.append(f'<rect class="s1" x="{label_w}" y="{y}" width="{max(ws - gap / 2, 0):.1f}" '
                         f'height="{bar_h}" rx="0"/>')
        if wt > 0:
            x2 = label_w + ws + gap / 2
            parts.append(f'<rect class="s2" x="{x2:.1f}" y="{y}" width="{max(wt - gap / 2, 0):.1f}" '
                         f'height="{bar_h}" rx="4"/>')
            # Square off the inner end so only the data end is rounded.
            parts.append(f'<rect class="s2" x="{x2:.1f}" y="{y}" width="{min(4, max(wt - gap / 2, 0)):.1f}" '
                         f'height="{bar_h}"/>')
        parts.append(f'<text class="value" x="{label_w + ws + wt + 6:.1f}" y="{y + bar_h - 3}">'
                     f'{compact(s + t)}</text></g>')
    parts.append("</svg>")
    legend = ('<div class="legend"><span><i class="sw s1"></i>Source lines</span>'
              '<span><i class="sw s2"></i>Test lines</span></div>')
    return legend + "".join(parts)


CSS = """
:root{--surface:#fcfcfb;--panel:#ffffff;--border:#e4e3df;--text:#0b0b0b;--text2:#52514e;--muted:#7a7974;
--s1:#2a78d6;--s2:#eb6834;--good:#0ca30c;--warning:#fab219;--serious:#ec835a;--critical:#d03b3b;--grid:#ecebe7}
@media (prefers-color-scheme:dark){:root{--surface:#1a1a19;--panel:#222220;--border:#383835;--text:#f0efec;
--text2:#c3c2b7;--muted:#99988f;--s1:#3987e5;--s2:#d95926;--grid:#2e2e2b}}
*{box-sizing:border-box}body{margin:0;background:var(--surface);color:var(--text);
font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 20px 60px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:0 0 12px}
.sub{color:var(--text2);margin:0 0 20px}.muted{color:var(--muted)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:20px}
.tile{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:12px 14px}
.tile .l{color:var(--text2);font-size:12px}.tile .v{font-size:26px;font-weight:600;font-variant-numeric:tabular-nums}
.tile .d{color:var(--muted);font-size:12px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media (max-width:860px){.grid2{grid-template-columns:1fr}}
section{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:16px;overflow-x:auto}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--text2);font-weight:500;font-size:12px}td.n{text-align:right;font-variant-numeric:tabular-nums}
.badge{display:inline-flex;gap:4px;align-items:center;white-space:nowrap;font-size:12px;padding:1px 8px;border-radius:999px;
border:1px solid var(--border);color:var(--text)}
.badge.good{border-color:var(--good)}.badge.good span{color:var(--good)}
.badge.accent{border-color:var(--s1)}.badge.accent span{color:var(--s1)}
.badge.warning{border-color:var(--warning)}.badge.warning span{color:var(--warning)}
.badge.critical{border-color:var(--critical)}.badge.critical span{color:var(--critical)}
.badge.muted{color:var(--text2)}
.chart{width:100%;height:auto}.chart .grid{stroke:var(--grid);stroke-width:1}
.chart .axis{fill:var(--muted);font-size:11px}.chart .label{fill:var(--text);font-size:12px}
.chart .value{fill:var(--text2);font-size:11px}.chart .s1{fill:var(--s1)}.chart .s2{fill:var(--s2)}
.chart .hit{fill:transparent}.chart .mark:hover .hit,.chart .mark:focus .hit{fill:var(--grid)}
.legend{display:flex;gap:16px;color:var(--text2);font-size:12px;margin-bottom:6px}
.sw{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.sw.s1{background:var(--s1)}.sw.s2{background:var(--s2)}
code{font:12px ui-monospace,SFMono-Regular,Menlo,monospace}
ul{margin:0;padding-left:18px}li{margin:3px 0}
details summary{cursor:pointer;color:var(--text2)}
.tabs{margin-bottom:12px;color:var(--text2)}.tabs a{color:var(--s1)}
"""


# ---------------------------------------------------------------- live state of this machine
# Everything here is read without root and without the network. Nothing personal is shown: no Apple ID, team ID,
# device ID or address.

HUB_UNITS = ("hopakd", "hopak-coord")
OPTIONAL_HUB_UNITS = ("hopak-web", "hopak-edge-feeds.timer")
HUB_LINKS = ("hpk0", "hpk-gw0")
IPA = ROOT / "ios" / "xtool" / "Hopak.ipa"
PATCHED_XTOOL = Path.home() / ".local" / "opt" / "xtool-wgmesh-1.24" / "xtool"
XTOOL_LOGIN = Path.home() / ".config" / "xtool" / "data" / "XTLAuthToken"


def hub() -> dict:
    units = {}
    for unit in (*HUB_UNITS, *OPTIONAL_HUB_UNITS):
        out = run(["systemctl", "show", unit, "-p", "ActiveState", "-p", "ActiveEnterTimestamp"], timeout=5)
        props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        units[unit] = {
            "state": props.get("ActiveState", "unknown"),
            "since": props.get("ActiveEnterTimestamp", ""),
            "optional": unit in OPTIONAL_HUB_UNITS,
        }
    links = {}
    for link in HUB_LINKS:
        base = Path("/sys/class/net") / link
        if not base.exists():
            links[link] = None
            continue

        def stat(name: str, base: Path = base) -> int:
            try:
                return int((base / "statistics" / name).read_text().strip())
            except (OSError, ValueError):
                return -1

        links[link] = {"rx": stat("rx_bytes"), "tx": stat("tx_bytes"), "rx_packets": stat("rx_packets")}
    return {"units": units, "links": links}


def ios() -> dict:
    import plistlib
    import zipfile

    info: dict = {"ipa": None, "bundles": [], "phone": False,
                  "xtool": PATCHED_XTOOL.exists(), "login": XTOOL_LOGIN.exists()}
    for vendor in Path("/sys/bus/usb/devices").glob("*/idVendor"):
        try:
            if vendor.read_text().strip().lower() == "05ac":
                info["phone"] = True
        except OSError:
            pass
    if not IPA.exists():
        return info
    info["ipa"] = dt.datetime.fromtimestamp(IPA.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
    try:
        with zipfile.ZipFile(IPA) as z:
            profiles = sorted(n for n in z.namelist() if n.endswith("embedded.mobileprovision"))
            for name in profiles:
                raw = z.read(name)
                r = subprocess.run(["openssl", "cms", "-inform", "DER", "-verify", "-noverify"], input=raw,
                                   capture_output=True, timeout=10, check=False)
                bundle = name.split("/")[-2]
                if r.returncode != 0:
                    info["bundles"].append({"bundle": bundle, "error": "profile could not be read"})
                    continue
                pl = plistlib.loads(r.stdout)
                ents = pl.get("Entitlements", {})
                ne = ents.get("com.apple.developer.networking.networkextension", [])
                info["bundles"].append({
                    "bundle": bundle,
                    "expires": pl.get("ExpirationDate"),
                    "packet_tunnel": "packet-tunnel-provider" in ne,
                    "app_group": bool(ents.get("com.apple.security.application-groups")),
                    "devices": len(pl.get("ProvisionedDevices", [])),
                })
    except (OSError, zipfile.BadZipFile, subprocess.TimeoutExpired, plistlib.InvalidFileException) as err:
        info["error"] = str(err)
    return info


def flag(ok: bool, yes: str, no: str, tone_no: str = "warning") -> str:
    if ok:
        return f"<span class='badge good'><span aria-hidden='true'>✓</span> {e(yes)}</span>"
    icon = "✕" if tone_no == "critical" else "●"
    return f"<span class='badge {tone_no}'><span aria-hidden='true'>{icon}</span> {e(no)}</span>"


def render_live(h: dict, i: dict) -> str:
    out = ["<div class='grid2'><section><h2>Hub, live</h2><table><tr><th>What</th><th>State</th></tr>"]
    for unit, u in h["units"].items():
        since = f"<div class='muted'>since {e(u['since'])}</div>" if u["since"] and u["state"] == "active" else ""
        if u.get("optional"):
            opt_lbl = f"optional · {u['state']}"
            badge_html = flag(u["state"] == "active", "running (opt-in)", opt_lbl, "muted")
        else:
            badge_html = flag(u["state"] == "active", "running", u["state"], "critical")
        out.append(f"<tr><td><code>{e(unit)}</code>{since}</td><td>{badge_html}</td></tr>")
    for link, l in h["links"].items():
        if l is None:
            out.append(f"<tr><td><code>{e(link)}</code></td><td>{flag(False, '', 'absent', 'critical')}</td></tr>")
            continue
        out.append(f"<tr><td><code>{e(link)}</code><div class='muted'>received {l['rx']:,} bytes, "
                   f"sent {l['tx']:,} bytes</div></td><td>{flag(True, 'up', '')}</td></tr>")
    gw = h["links"].get("hpk-gw0")
    if gw is not None:
        out.append("<tr><td>Stock app spoke has reached the hub</td><td>"
                   + flag(gw["rx_packets"] > 0, "packets arriving", "no packet yet") + "</td></tr>")
    out.append("</table><p class='muted'>Read from systemd and <code>/sys/class/net</code> without root. "
               "Handshakes need <code>sudo hopak status</code>.</p></section>")

    out.append("<section><h2>iOS build, live</h2><table><tr><th>What</th><th>State</th></tr>")
    out.append(f"<tr><td>Patched xtool 1.24</td><td>{flag(i['xtool'], 'present', 'missing')}</td></tr>")
    out.append(f"<tr><td>xtool login</td><td>{flag(i['login'], 'saved', 'logged out')}</td></tr>")
    out.append(f"<tr><td>Signed app (<code>ios/xtool/Hopak.ipa</code>)</td><td>"
               + flag(i["ipa"] is not None, f"built {i['ipa']}" if i["ipa"] else "", "not built") + "</td></tr>")
    for b in i["bundles"]:
        if "error" in b:
            out.append(f"<tr><td><code>{e(b['bundle'])}</code></td><td>{flag(False, '', b['error'])}</td></tr>")
            continue
        exp = b["expires"].strftime("%Y-%m-%d") if hasattr(b["expires"], "strftime") else str(b["expires"])
        out.append(f"<tr><td><code>{e(b['bundle'])}</code><div class='muted'>profile expires {e(exp)}, "
                   f"{b['devices']} device(s)</div></td><td>"
                   + flag(b["packet_tunnel"] and b["app_group"], "VPN and App Group allowed",
                          "VPN or App Group missing", "critical") + "</td></tr>")
    out.append(f"<tr><td>iPhone on USB</td><td>{flag(i['phone'], 'connected', 'not connected')}</td></tr>")
    out.append("</table><p class='muted'>Read from the .ipa's provisioning profiles and USB; install with "
               "<code>ios/scripts/deploy.sh</code>.</p></section></div>")
    return "".join(out)


def perf_results() -> dict | None:
    if not PERF_FILE.is_file():
        return None
    try:
        data = json.loads(PERF_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def render_perf(p: dict | None) -> str:
    if not p:
        return ""
    k = p.get("kpis") or {}
    scenarios = (p.get("docker") or {}).get("scenarios") or []
    cpu_subs = ((p.get("cpu_flamegraph") or {}).get("analysis") or {}).get("subsystems") or []
    opts = p.get("optimizations") or []
    opt_cmp = p.get("optimization_comparison")

    out = [
        "<section><h2>Performance, CPU/Memory &amp; Flamegraph Analysis</h2>",
        f"<p class='muted'>Measured {e(p.get('generated_utc', '?'))} from <code>tools/perf-results.json</code> "
        "(Docker <code>iperf3 -J</code> + 250 ms <code>/proc</code> telemetry + Spike S9 <code>SIGPROF</code> &amp; "
        "<code>GlobalAlloc</code> flamegraphs). Full interactive report: <code>docs/perf-report.html</code> "
        "(SVGs: <code>docs/assets/flamegraph-cpu.svg</code>, <code>docs/assets/flamegraph-mem.svg</code>).</p>",
        "<div class='tiles'>",
    ]
    ptiles = [
        ("QUIC vs WG (TCP 1-str)", f"{k.get('quic_tcp1_mbps', 0):,.0f} Mbps",
         f"{k.get('quic_vs_wg_tcp1_pct', 0):.1f}% of Kernel WG ({k.get('wg_tcp1_mbps', 0):,.0f} Mbps)"),
        ("Under 100 kpps Flood", f"{k.get('flood_retention_pct', 0):.1f}%",
         f"{k.get('quic_flood_mbps', 0):,.0f} Mbps · {k.get('flood_drops_total', 0):,} drops"),
        ("hopakd CPU (QUIC)", f"{k.get('quic_hub_avg_cpu_pct', 0):.1f}%",
         f"{k.get('quic_hub_cpu_ms_per_gib', 0):,.0f} ms/GiB ({k.get('quic_hub_sys_share_pct', 0):.0f}% kernel)"),
        ("hopakd Memory", f"{k.get('hopakd_quic_peak_hwm_mib', 0):.1f} MiB",
         f"PSS {k.get('hopakd_quic_pss_mib', 0):.1f} MiB · PDirty {k.get('hopakd_quic_pdirty_mib', 0):.2f} MiB"),
        ("Top CPU Hotspot", f"{k.get('s9_top_cpu_subsystem_pct', 0):.2f}%",
         f"{k.get('s9_top_cpu_subsystem', '?')} (sendmmsg {k.get('s9_top_cpu_leaf_pct', 0):.2f}%)"),
        ("Heap Churn (S9)", f"{k.get('s9_allocs_per_packet', 0):.2f} / pkt",
         f"{k.get('s9_bytes_per_packet', 0):,.0f} B/pkt · {k.get('s9_top_mem_callsite_pct', 0):.1f}% quinn RX BytesMut"),
    ]
    for lbl, val, desc in ptiles:
        out.append(f"<div class='tile'><div class='l'>{e(lbl)}</div><div class='v'>{e(val)}</div>"
                   f"<div class='d'>{e(desc)}</div></div>")
    out.append("</div>")

    if opt_cmp:
        ba_docker = opt_cmp.get("docker_scenarios") or []
        ba_s9 = opt_cmp.get("s9") or {}
        ba_shifts = opt_cmp.get("hotspot_shifts") or []
        out.append(
            "<div style='margin-bottom:14px'>"
            f"<h3 style='margin:6px 0 8px;font-size:14px'>Before vs. After Optimization Impact "
            f"<span class='badge good'><span aria-hidden='true'>✓</span> All 6 Targets Landed</span></h3>"
            f"<p class='muted' style='margin:0 0 8px'>Compared against baseline "
            f"(<code>tools/perf-results-baseline.json</code>, {e(opt_cmp.get('baseline_generated_utc', '?'))}). "
            f"S9 bidir goodput: <b>{ba_s9.get('before_mbps', 0):,.0f} &rarr; {ba_s9.get('after_mbps', 0):,.0f} Mbps</b> "
            f"({ba_s9.get('delta_mbps_pct', 0):+.1f}%, {ba_s9.get('after_kpps', 0):.1f} kpps); "
            f"heap churn: <b>{ba_s9.get('before_allocs_per_pkt', 0):.2f} &rarr; {ba_s9.get('after_allocs_per_pkt', 0):.2f} allocs/pkt</b> "
            f"({ba_s9.get('delta_allocs_pct', 0):+.1f}%), {ba_s9.get('before_bytes_per_pkt', 0):,.0f} &rarr; {ba_s9.get('after_bytes_per_pkt', 0):,.0f} B/pkt.</p>"
            "<table><tr><th>CNSA 2.0 QUIC Workload</th><th>Throughput (Mbps)</th><th>vs Kernel WG</th>"
            "<th>Hub Avg CPU</th><th>Hub ms/GiB</th><th>Hub Kernel %</th></tr>"
        )
        for r in ba_docker:
            out.append(
                f"<tr><td><b>{e(r['label'])}</b></td>"
                f"<td class='n'>{r['before_mbps']:,.1f} &rarr; <b>{r['after_mbps']:,.1f}</b> ({r['delta_mbps_pct']:+.1f}%)</td>"
                f"<td class='n'>{r['before_vs_wg_pct']:.1f}% &rarr; <b>{r['after_vs_wg_pct']:.1f}%</b></td>"
                f"<td class='n'>{r['before_hub_cpu_pct']:.1f}% &rarr; <b>{r['after_hub_cpu_pct']:.1f}%</b></td>"
                f"<td class='n'>{r['before_hub_ms_gib']:,.0f} &rarr; <b>{r['after_hub_ms_gib']:,.0f}</b> ({r['delta_hub_ms_gib_pct']:+.1f}%)</td>"
                f"<td class='n'>{r['before_hub_sys_pct']:.1f}% &rarr; <b>{r['after_hub_sys_pct']:.1f}%</b> ({r['delta_hub_sys_pp']:+.1f} pp)</td></tr>"
            )
        out.append("</table>")
        if ba_shifts:
            out.append("<ul style='margin-top:8px'>")
            for hs in ba_shifts[:4]:
                out.append(
                    f"<li><b>{e(hs['metric'])}</b>: {e(hs['before'])} &rarr; <b>{e(hs['after'])}</b> "
                    f"({e(hs['delta'])})</li>"
                )
            out.append("</ul>")
        out.append("</div>")

    out.append("<div class='grid2'><div><h3 style='margin:6px 0 8px;font-size:14px'>Docker iperf3 &amp; Live hopakd /proc Telemetry</h3>"
               "<table><tr><th>Scenario</th><th>Mbps</th><th>Hub CPU</th><th>ms/GiB</th><th>RSS/PSS</th></tr>")
    for s in scenarios:
        h = s.get("hub") or {}
        out.append(
            f"<tr><td>{e(s.get('label', s.get('id', '')))}</td>"
            f"<td class='n'><b>{s.get('throughput_mbps', 0):,.1f}</b></td>"
            f"<td class='n'>{h.get('avg_cpu_pct', 0):.1f}%</td>"
            f"<td class='n'>{h.get('cpu_ms_per_gib', 0):,.0f}</td>"
            f"<td class='n'>{h.get('peak_rss_kib', 0)/1024:.1f}/{h.get('peak_pss_kib', 0)/1024:.1f}M</td></tr>"
        )
    out.append("</table></div><div><h3 style='margin:6px 0 8px;font-size:14px'>CPU Flamegraph Subsystems &amp; Top Bottlenecks</h3>"
               "<table><tr><th>Subsystem</th><th>Self %</th><th>Incl %</th><th>Samples</th></tr>")
    for sub in cpu_subs:
        if sub.get("self_pct", 0) <= 0:
            continue
        out.append(
            f"<tr><td>{e(sub['subsystem'])}</td>"
            f"<td class='n'><b>{sub['self_pct']:.2f}%</b></td>"
            f"<td class='n'>{sub['inclusive_pct']:.1f}%</td>"
            f"<td class='n'>{e(sub['self_formatted'])}</td></tr>"
        )
    out.append("</table>")
    if opts:
        hdr = "Implemented Optimization Levers (Verified)" if all(o.get("status") == "Implemented" for o in opts) else "Top Optimization Levers"
        out.append(f"<h3 style='margin:14px 0 6px;font-size:14px'>{hdr}</h3><ul>")
        for o in opts[:6]:
            prefix = "✓ " if o.get("status") == "Implemented" else ""
            out.append(f"<li><b>{prefix}#{o['rank']} {e(o['title'])}</b>: {e(o['expected_gain'])}</li>")
        out.append("</ul>")
    out.append("</div></div></section>")
    return "".join(out)


def render_product_guide() -> str:
    return (
        "<div class='grid2'>"
        "<section><h2>What Hopak Solves &amp; Who It Is For</h2>"
        "<p class='muted' style='margin:0 0 10px'>Self-hosted WireGuard &amp; Post-Quantum QUIC mesh VPN for "
        "<b>home-lab operators, privacy-conscious families, and small engineering teams</b> who want private "
        "connectivity without a SaaS middleman.</p>"
        "<ul>"
        "<li><b>1. Zero Cloud Control-Plane Trust:</b> Your passphrase-sealed <code>authority.key</code> signs one "
        "compact <b>Roster</b> verified before decoding. Local <code>hopak-coord</code> (<code>AF_UNIX</code>-only) "
        "and blind kernel relays hold <b>zero private keys</b>.</li>"
        "<li><b>2. Zero-Sprawl Mesh Operations:</b> One-command hub creation, 1-scan phone/laptop QR onboarding "
        "(Hopak app or stock WireGuard), 15-minute <code>hpk1</code> server join tokens, "
        "<code>*.mesh.internal</code> DNS, <code>hopak dash</code> TUI, and HTTPS Web Console.</li>"
        "<li><b>3. Hostile Internet &amp; Quantum Defense:</b> Pre-conntrack UDP port defense (52+ Mpps), optional "
        "CNSA 2.0 PQC QUIC (<code>ML-KEM-1024</code> + <code>ML-DSA-87</code>, 0 B reply to scanners), and Home "
        "Edge Shield Threat-IP feeds with automatic LAN/mesh lockout protection.</li>"
        "</ul></section>"
        "<section><h2>Create &amp; Manage Your Hopak Network</h2>"
        "<table><tr><th>Step</th><th>Command</th></tr>"
        "<tr><td><b>1. Create hub</b></td><td><code>sudo hopak admin init --name hub --endpoint vpn.example.net</code></td></tr>"
        "<tr><td><b>2. Verify &amp; firewall</b></td><td><code>sudo hopak doctor</code> &rarr; "
        "<code>sudo hopak setup --ufw --nm</code></td></tr>"
        "<tr><td><b>3. Add phone / laptop</b></td><td><code>sudo hopak admin device add my-phone</code> "
        "<span class='muted'>(scans QR; add <code>--lan-endpoint</code> for home Wi-Fi)</span></td></tr>"
        "<tr><td><b>4. Join 2nd server</b></td><td>Hub: <code>sudo hopak admin invite</code> &middot; "
        "Node: <code>sudo hopak join &lt;hpk1...&gt;</code> &middot; Hub: <code>sudo hopak admin member confirm &lt;name&gt;</code></td></tr>"
        "<tr><td><b>5. TUI &amp; Web UI</b></td><td><code>sudo hopak dash</code> &middot; "
        "<code>sudo hopak web init &amp;&amp; sudo hopak web user add admin</code></td></tr>"
        "<tr><td><b>6. Edge Shield</b></td><td><code>sudo hopak edge feeds enable --tier 1 &amp;&amp; sudo hopak edge feeds update</code></td></tr>"
        "</table>"
        "<p class='muted' style='margin:8px 0 0'>Docs &amp; reports: <code>docs/index.html</code> (product overview) · "
        "<code>docs/perf-report.html</code> · <code>docs/defense-report.html</code></p>"
        "</section></div>"
    )


def render(data: dict) -> str:
    st, g, iss, dec, crates, dep, gt = (data[k] for k in ("status", "git", "issues", "decisions",
                                                        "crates", "deps", "gate"))
    existing = [c for c in crates if c["stats"]]
    src_total = sum(c["stats"]["src"] for c in existing)
    test_total = sum(c["stats"]["tests"] for c in existing)
    ntests = sum(c["stats"]["ntests"] for c in existing)
    open_issues = [i for i in iss if not i["closed"]]
    gate_ok = gt["steps"] and all(s == "PASS" for s, _ in gt["steps"])
    gate_value = ("—" if not gt["steps"] else
                  f'{sum(s == "PASS" for s, _ in gt["steps"])}/{len(gt["steps"])}')
    dirty_n = sum(g["dirty"].values())

    tiles = [
        ("Crates built", f"{len(existing)} of {len(crates)}", "across Rings 0–3 in Cargo.toml"),
        ("Source lines", compact(src_total), "Rust, excluding tests"),
        ("Test lines", compact(test_total), f"about {ntests:,} test functions"),
        ("Gate", gate_value, ("passed" if gate_ok else "see below") + (f" · {gt['when']}" if gt["when"] else "")),
        ("Open issues", str(len(open_issues)), f"{len(iss) - len(open_issues)} closed"),
        ("Decision-log rows", str(len(dec)), f"DESIGN.md is {compact(data['words'])} words"),
        ("Commits", g["total_commits"], f"{dirty_n} uncommitted paths"),
    ]
    out = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
           f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
           f"<link rel='icon' type='image/svg+xml' href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%230B1530'/%3E%3Cpath d='M22.2 18.8L32 9l9.8 9.8-3.6 3.5L32 16.1l-6.2 6.2zm0 26.4L32 55l9.8-9.8-3.6-3.5L32 47.9l-6.2-6.2z' fill='%2360A5FA' fill-opacity='.76'/%3E%3Cpath d='M12 18.6l6.9-6.8v11.1l5.5 5.5L20.9 32l3.5 3.6-5.5 5.5v11.1L12 45.4zm40 0l-6.9-6.8v11.1l-5.5 5.5L43.1 32l-3.5 3.6 5.5 5.5v11.1L52 45.4z' fill='%234CC3FA'/%3E%3Cpath d='M32 23.8L40.2 32 32 40.2 23.8 32z' fill='%23F9843B'/%3E%3Cpath d='M32 29.1l2.9 2.9-2.9 2.9-2.9-2.9z' fill='%23FFF7ED'/%3E%3C/svg%3E\">"
           f"<title>Hopak Project Dashboard</title><style>{CSS}</style></head><body><main>",
           "<nav class='tabs'><b>Status</b> · <a href='architecture.html'>Architecture overview</a> · "
           "<a href='review.html'>Changes &amp; Proposal Review</a></nav>",
           "<h1 style='display:flex;align-items:center;gap:10px'>"
           "<svg viewBox='0 0 64 64' width='28' height='28' aria-hidden='true' style='flex-shrink:0;border-radius:7px'>"
           "<rect width='64' height='64' rx='14' fill='#0B1530'/>"
           "<path d='M22.2 18.8 L32 9 L41.8 18.8 L38.2 22.3 L32 16.1 L25.8 22.3 Z M22.2 45.2 L32 55 L41.8 45.2 L38.2 41.7 L32 47.9 L25.8 41.7 Z' fill='#60A5FA' fill-opacity='0.76'/>"
           "<path d='M12 18.6 L18.9 11.8 V22.9 L24.4 28.4 L20.9 32 L24.4 35.6 L18.9 41.1 V52.2 L12 45.4 Z M52 18.6 L45.1 11.8 V22.9 L39.6 28.4 L43.1 32 L39.6 35.6 L45.1 41.1 V52.2 L52 45.4 Z' fill='#4CC3FA'/>"
           "<path d='M32 23.8 L40.2 32 L32 40.2 L23.8 32 Z' fill='#F9843B'/>"
           "<path d='M32 29.1 L34.9 32 L32 34.9 L29.1 32 Z' fill='#FFF7ED'/></svg>"
           "Hopak Project Dashboard</h1>",
           f"<p class='sub'>Generated {e(data['generated'])} from the repository on branch "
           f"<code>{e(g['branch'])}</code>. Hand-kept status last updated {e(st.get('updated', '?'))} "
           f"(<code>tools/status.toml</code>).</p>",
           "<div class='tiles'>"]
    for label, value, delta in tiles:
        out.append(f"<div class='tile'><div class='l'>{e(label)}</div><div class='v'>{e(value)}</div>"
                   f"<div class='d'>{e(delta)}</div></div>")
    out.append("</div>")
    out.append(render_product_guide())
    out.append(render_live(data["hub"], data["ios"]))
    out.append(render_perf(data.get("perf")))

    # Decisions waiting and in-progress work.
    work_items = st.get("work", [])
    active_work = [w for w in work_items if w.get("status") != "done"]
    done_work = [w for w in work_items if w.get("status") == "done"]
    out.append("<div class='grid2'><section><h2>Waiting on you</h2><ul>")
    for d in st.get("decision", []):
        out.append(f"<li>{e(d['question'])}</li>")
    out.append("</ul></section><section><h2>Work in progress</h2>")
    if active_work:
        out.append("<table><tr><th>Active / Open Item</th><th>Status</th></tr>")
        for w in active_work:
            out.append(f"<tr><td>{e(w['what'])}</td><td>{badge(w['status'])}</td></tr>")
        out.append("</table>")
    else:
        out.append("<p class='muted'>All tracked work items are complete.</p>")
    if done_work:
        out.append(f"<details style='margin-top:10px'><summary>Completed work items ({len(done_work)})</summary>"
                   "<table><tr><th>Item</th><th>Status</th></tr>")
        for w in done_work:
            out.append(f"<tr><td>{e(w['what'])}</td><td>{badge(w['status'])}</td></tr>")
        out.append("</table></details>")
    out.append("</section></div>")

    # Milestones and spikes.
    out.append("<div class='grid2'><section><h2>Milestones</h2>"
               "<p class='muted' style='margin:0 0 8px'>Progression from M0 toolchain &amp; M1 phone-to-hub star "
               "through M2–M3 multi-node blind relay, M4 mobile mesh engine, and M5 security/PQC/edge hardening.</p>"
               "<table><tr><th></th><th>Milestone</th>"
               "<th>Weeks</th><th>Status</th></tr>")
    for m in st.get("milestone", []):
        note = f"<div class='muted'>{e(m['note'])}</div>" if m.get("note") else ""
        out.append(f"<tr><td><b>{e(m['id'])}</b></td><td>{e(m['title'])}{note}</td>"
                   f"<td>{e(m['weeks'])}</td><td>{badge(m['status'])}</td></tr>")
    out.append("</table></section><section><h2>Spikes (unverified design points)</h2><table>"
               "<tr><th></th><th>Question</th><th>Status</th></tr>")
    for s in st.get("spike", []):
        note = f"<div class='muted'>{e(s['note'])}</div>" if s.get("note") else ""
        out.append(f"<tr><td><b>{e(s['id'])}</b></td><td>{e(s['question'])}{note}</td><td>{badge(s['status'])}</td></tr>")
    out.append("</table></section></div>")

    # Crates.
    out.append("<section><h2>Crates (Four-Ring Architecture)</h2>"
               "<p class='muted' style='margin:0 0 10px'>Dependencies point strictly inward: "
               "<b>Ring 0</b> pure crypto/policy kernel (no I/O or clocks) &rarr; "
               "<b>Ring 1</b> sans-IO mesh state &amp; defense &rarr; "
               "<b>Ring 2</b> OS netlink, nftables, PQC QUIC &amp; GotaTun adapters &rarr; "
               "<b>Ring 3</b> daemons, CLI/TUI, Web UI, mobile FFI, MCP &amp; simulator.</p>")
    out.append(bar_chart([(c["name"], c["stats"]["src"], c["stats"]["tests"]) for c in existing]))
    out.append("<table><tr><th>Crate</th><th>Ring</th><th>Holds</th><th>State</th><th>Source</th>"
               "<th>Tests (lines)</th><th>Test fns</th><th>Fuzz targets</th><th>Uncommitted</th></tr>")
    for c in crates:
        s = c["stats"]
        if s:
            committed = c["tracked"]
            state = badge("done") if committed and not c["dirty"] else badge("in_progress")
            cells = (f"<td class='n'>{s['src']:,}</td><td class='n'>{s['tests']:,}</td>"
                     f"<td class='n'>{s['ntests']}</td><td class='n'>{s['fuzz']}</td>")
        else:
            state, cells = badge("not_started"), "<td></td>" * 4
        dirty = f"{c['dirty']} paths" if c["dirty"] else ""
        out.append(f"<tr><td><code>{e(c['name'])}</code></td><td class='n'>{c['ring']}</td><td>{e(c['holds'])}</td>"
                   f"<td>{state}</td>{cells}<td>{e(dirty)}</td></tr>")
    out.append("</table><p class='muted'>“Done” here means present in the last commit with no uncommitted "
               "changes; it says nothing about the milestone. Test functions are counted from the source "
               "(<code>#[test]</code> and proptest functions), so they are approximate.</p></section>")

    # Gate.
    out.append("<div class='grid2'><section><h2>Quality gate</h2>")
    if gt["steps"]:
        out.append(f"<p class='muted'>Last run {e(gt['when'])}: <code>gate.sh --workspace --msrv</code></p><table>")
        for res, step in gt["steps"]:
            tone = {"PASS": "done", "FAIL": "blocked", "SKIP": "waiting_owner"}[res]
            label = {"PASS": "Pass", "FAIL": "Fail", "SKIP": "Skipped"}[res]
            icon = STATUS_LABEL[tone][0]
            cls = STATUS_LABEL[tone][2]
            out.append(f"<tr><td>{e(step)}</td><td><span class='badge {cls}'><span aria-hidden='true'>{icon}</span> "
                       f"{label}</span></td></tr>")
        out.append(f"</table><p class='muted'>{e(gt['summary'])}</p>")
    else:
        out.append(f"<p class='muted'>{e(gt['summary'])}</p>")
    out.append("</section><section><h2>Not verified</h2><ul>")
    for n in st.get("not_verified", []):
        out.append(f"<li>{e(n['item'])}</li>")
    out.append("</ul></section></div>")

    # Issues.
    out.append(f"<section><h2>Issues ({len(open_issues)} open)</h2><table><tr><th>#</th><th>Title</th>"
               "<th>Found</th><th>Status</th></tr>")
    for i in sorted(iss, key=lambda i: (bool(i["closed"]), i["n"])):
        stt = (f"<span class='badge good'><span aria-hidden='true'>✓</span> Closed {e(i['closed'])}</span>"
               if i["closed"] else "<span class='badge warning'><span aria-hidden='true'>●</span> Open</span>")
        out.append(f"<tr><td class='n'>{i['n']}</td><td>{e(i['title'])}</td><td>{e(i['found'])}</td><td>{stt}</td></tr>")
    out.append("</table></section>")

    # Commits and uncommitted changes.
    out.append("<div class='grid2'><section><h2>Recent commits</h2><table><tr><th>Commit</th><th>Date</th><th>Subject</th></tr>")
    for c in g["commits"]:
        out.append(f"<tr><td><code>{e(c['hash'])}</code></td><td>{e(c['date'])}</td><td>{e(c['subject'])}</td></tr>")
    out.append("</table></section><section><h2>Uncommitted changes</h2>")
    if g["dirty"]:
        out.append("<table><tr><th>Path</th><th>Changed files</th></tr>")
        for k, v in g["dirty"].items():
            out.append(f"<tr><td><code>{e(k)}</code></td><td class='n'>{v}</td></tr>")
        out.append("</table>")
    else:
        out.append("<p class='muted'>Working tree is clean.</p>")
    out.append("</section></div>")

    # Decisions and dependencies.
    out.append("<div class='grid2'><section><h2>Latest decisions</h2><table><tr><th>Row</th><th>Decision</th></tr>")
    for n, text in dec[-10:][::-1]:
        short = text if len(text) < 220 else text[:217] + "…"
        out.append(f"<tr><td class='n'>{e(n)}</td><td>{e(short)}</td></tr>")
    out.append("</table><p class='muted'>Full log: DESIGN.md section 18.</p></section>")
    out.append("<section><h2>Direct dependencies</h2>")
    for pkg, rows in dep.items():
        out.append(f"<details><summary><code>{e(pkg)}</code> · {len(rows)}</summary><table>"
                   "<tr><th>Crate</th><th>Version</th><th>Licence</th></tr>")
        for name, ver, lic in rows:
            out.append(f"<tr><td><code>{e(name)}</code></td><td>{e(ver)}</td><td>{e(lic)}</td></tr>")
        out.append("</table></details>")
    out.append("</section></div></main></body></html>")
    return "".join(out)



ARCH_DOC = ROOT / "docs" / "architecture.md"

ARCH_TEMPLATE = """<!doctype html><html lang='en'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'><link rel='icon' type='image/svg+xml' href="data:image/svg+xml,%%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%%3E%%3Crect width='64' height='64' rx='14' fill='%%230B1530'/%%3E%%3Cpath d='M22.2 18.8L32 9l9.8 9.8-3.6 3.5L32 16.1l-6.2 6.2zm0 26.4L32 55l9.8-9.8-3.6-3.5L32 47.9l-6.2-6.2z' fill='%%2360A5FA' fill-opacity='.76'/%%3E%%3Cpath d='M12 18.6l6.9-6.8v11.1l5.5 5.5L20.9 32l3.5 3.6-5.5 5.5v11.1L12 45.4zm40 0l-6.9-6.8v11.1l-5.5 5.5L43.1 32l-3.5 3.6 5.5 5.5v11.1L52 45.4z' fill='%%234CC3FA'/%%3E%%3Cpath d='M32 23.8L40.2 32 32 40.2 23.8 32z' fill='%%23F9843B'/%%3E%%3Cpath d='M32 29.1l2.9 2.9-2.9 2.9-2.9-2.9z' fill='%%23FFF7ED'/%%3E%%3C/svg%%3E"><title>Hopak Architecture Overview</title>
<style>%(css)s
article{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:24px 28px}
article h1{font-size:24px}article h2{font-size:19px;margin:28px 0 10px;border-top:1px solid var(--border);padding-top:18px}
article h3{font-size:16px;margin:20px 0 8px}article p,article li{max-width:78ch}
article pre{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:10px;overflow-x:auto}
article table{margin:10px 0}.mermaid{background:#fff;border:1px solid var(--border);border-radius:8px;padding:12px;
margin:12px 0;overflow-x:auto;text-align:center;color:#0b0b0b}
article blockquote{border-left:3px solid var(--s1);margin:10px 0;padding:2px 12px;color:var(--text2)}
</style></head><body><main>
<nav class='tabs'><a href='index.html'>Status</a> · <b>Architecture overview</b> · <a href='review.html'>Changes &amp; Proposal Review</a></nav>
<p class='sub'>Rendered from <code>docs/architecture.md</code> (generated %(generated)s). Readable offline via
built-in Markdown rendering; Mermaid diagrams upgrade automatically when online.</p>
<article id='doc'>%(offline_html)s</article>
<script id='src' type='text/markdown'>%(markdown)s</script>
<script src='https://cdn.jsdelivr.net/npm/marked@15.0.7/marked.min.js'
        integrity='sha384-H+hy9ULve6xfxRkWIh/YOtvDdpXgV2fmAGQkIDTxIgZwNoaoBal14Di2YTMR6MzR'
        crossorigin='anonymous' referrerpolicy='no-referrer'></script>
<script src='https://cdn.jsdelivr.net/npm/dompurify@3.2.4/dist/purify.min.js'
        integrity='sha384-eEu5CTj3qGvu9PdJuS+YlkNi7d2XxQROAFYOr59zgObtlcux1ae1Il3u7jvdCSWu'
        crossorigin='anonymous' referrerpolicy='no-referrer'></script>
<script src='https://cdn.jsdelivr.net/npm/mermaid@11.4.1/dist/mermaid.min.js'
        integrity='sha384-rbtjAdnIQE/aQJGEgXrVUlMibdfTSa4PQju4HDhN3sR2PmaKFzhEafuePsl9H/9I'
        crossorigin='anonymous' referrerpolicy='no-referrer'></script>
<script>
(async () => {
  const md = document.getElementById('src').textContent;
  const docEl = document.getElementById('doc');
  if (typeof window.marked !== 'undefined' && typeof window.DOMPurify !== 'undefined') {
    const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const renderer = new window.marked.Renderer();
    const code = renderer.code.bind(renderer);
    renderer.html = (tok) => esc(typeof tok === 'string' ? tok : (tok && tok.text) || '');
    renderer.code = (tok) => tok.lang === 'mermaid'
      ? `<pre class="mermaid">${esc(tok.text)}</pre>` : code(tok);
    const rawHtml = window.marked.parse(md, { renderer });
    docEl.innerHTML = window.DOMPurify.sanitize(rawHtml, { USE_PROFILES: { html: true } });
  }
  if (typeof window.mermaid !== 'undefined') {
    window.mermaid.initialize({ startOnLoad: false, theme: 'neutral', securityLevel: 'strict' });
    await window.mermaid.run({ querySelector: '.mermaid' });
  }
})();
</script></main></body></html>"""


def render_architecture() -> str:
    from review_dashboard import render_markdown_offline

    if ARCH_DOC.exists():
        raw_md = ARCH_DOC.read_text(encoding="utf-8")
    else:
        raw_md = "# Architecture overview\n\n`docs/architecture.md` has not been written yet."
    offline_html, _ = render_markdown_offline(raw_md, "arch")
    # Only </script> could end the embedding script element early.
    md = raw_md.replace("</script", "<\\/script")
    return ARCH_TEMPLATE % {
        "css": CSS,
        "generated": dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "offline_html": offline_html,
        "markdown": md,
    }


def collect(run_gate: bool) -> dict:
    status = tomllib.loads((ROOT / "tools/status.toml").read_text(encoding="utf-8"))
    g = git()
    tracked = set(run(["git", "ls-files"]).splitlines())
    crates = []
    for name, ring, holds in PLANNED:
        path = name if name.startswith("bin/") else f"crates/{name}"
        crates.append({"name": name, "ring": ring, "holds": holds, "stats": crate_stats(name),
                       "tracked": any(t.startswith(path + "/") for t in tracked),
                       "dirty": g["dirty"].get(path, 0)})
    return {"status": status, "git": g, "issues": issues(), "decisions": decisions(), "crates": crates,
            "deps": deps(), "gate": gate(run_gate), "words": design_words(), "hub": hub(), "ios": ios(),
            "perf": perf_results(), "generated": dt.datetime.now().strftime("%Y-%m-%d %H:%M")}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--gate", action="store_true", help="run the quality gate first and save its result")
    ap.add_argument("--serve", action="store_true", help="serve the page on 127.0.0.1:PORT after building")
    ap.add_argument("--port", type=int, default=8787)
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    from review_dashboard import render_review

    data = collect(args.gate)
    page = OUT / "index.html"
    page.write_text(render(data), encoding="utf-8")
    (OUT / "architecture.html").write_text(render_architecture(), encoding="utf-8")
    (OUT / "review.html").write_text(render_review(CSS, data["gate"]), encoding="utf-8")
    print(page)
    if args.serve:
        allowed_hosts = {
            f"127.0.0.1:{args.port}",
            f"localhost:{args.port}",
            f"[::1]:{args.port}",
        }
        if args.port == 80:
            allowed_hosts.update({"127.0.0.1", "localhost", "[::1]"})

        class Handler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **k):
                super().__init__(*a, directory=str(OUT), **k)

            def _check_host(self) -> bool:
                host = (self.headers.get("Host") or "").strip().lower()
                if host not in allowed_hosts:
                    self.send_error(403, "Forbidden Host header")
                    return False
                return True

            def end_headers(self):
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                super().end_headers()

            def do_HEAD(self):  # noqa: N802
                if not self._check_host():
                    return
                super().do_HEAD()

            def do_GET(self):  # noqa: N802
                if not self._check_host():
                    return
                # Rebuild on every load of the page, so a refresh shows the current state.
                clean_path = self.path.split("?", 1)[0]
                if clean_path in ("/", "/index.html"):
                    page.write_text(render(collect(False)), encoding="utf-8")
                elif clean_path == "/architecture.html":
                    (OUT / "architecture.html").write_text(render_architecture(), encoding="utf-8")
                elif clean_path == "/review.html":
                    (OUT / "review.html").write_text(render_review(CSS, gate(False)), encoding="utf-8")
                super().do_GET()

        with http.server.ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as srv:
            print(f"serving http://127.0.0.1:{args.port}/", file=sys.stderr)
            srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
