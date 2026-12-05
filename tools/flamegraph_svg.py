#!/usr/bin/env python3
"""Interactive Brendan-Gregg SVG flamegraph renderer and structured hotspot analyzer.

Reads Brendan-Gregg collapsed/folded stack files (`root;frame1;frame2 <weight>`) and:
  1. Generates a self-contained, dark-theme-friendly interactive SVG flamegraph with hover
     tooltips, click-to-zoom, reset zoom, search highlight, and subsystem color coding.
  2. Extracts structured hotspot breakdowns: top 15 inclusive & self-time/self-byte functions
     and subsystem groupings (Crypto/AEAD+GMAC, QUIC Protocol/quinn-proto, Socket I/O,
     Tokio Runtime/Scheduling, TUN Framing/Copy, Allocator/Memory).

Zero external dependencies (Python 3 stdlib only).

Usage:
    python3 tools/flamegraph_svg.py \\
        --input /tmp/s9-cpu.folded \\
        --svg docs/assets/flamegraph-cpu.svg \\
        --analysis-json /tmp/s9-cpu-analysis.json \\
        --title "Hopak CNSA 2.0 QUIC — CPU Flamegraph (SIGPROF 997 Hz)" \\
        --unit samples --palette warm
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


SUBSYSTEMS = [
    "Crypto / AEAD + GMAC",
    "QUIC Protocol (quinn-proto)",
    "Socket I/O (sendmmsg/recvmsg)",
    "Tokio Runtime / Scheduling",
    "TUN Framing / Packet Copy",
    "Allocator / Memory",
    "Other / Harness",
]

SUBSYSTEM_COLORS_WARM = {
    "Crypto / AEAD + GMAC": (239, 83, 60),        # fiery crimson-orange
    "QUIC Protocol (quinn-proto)": (242, 139, 56), # vibrant amber-orange
    "Socket I/O (sendmmsg/recvmsg)": (224, 175, 76), # warm gold
    "Tokio Runtime / Scheduling": (187, 134, 240), # soft violet
    "TUN Framing / Packet Copy": (79, 195, 161),   # emerald-teal
    "Allocator / Memory": (235, 100, 145),         # rose-magenta
    "Other / Harness": (118, 142, 184),            # muted slate-blue
}

SUBSYSTEM_COLORS_COOL = {
    "Crypto / AEAD + GMAC": (167, 139, 250),       # violet
    "QUIC Protocol (quinn-proto)": (96, 165, 250), # sky blue
    "Socket I/O (sendmmsg/recvmsg)": (56, 189, 248), # cyan
    "Tokio Runtime / Scheduling": (129, 140, 248), # indigo
    "TUN Framing / Packet Copy": (52, 211, 153),   # emerald
    "Allocator / Memory": (244, 114, 182),         # pink-rose
    "Other / Harness": (118, 142, 184),            # slate
}


def classify_frame(name: str) -> str:
    """Classify a single demangled symbol into one of the 6 core data-plane subsystems."""
    low = name.lower()

    # 1. Crypto / AEAD + GMAC (hardware AES-NI, GHASH, aws-lc-rs, outer stealth GMAC, rustls crypto)
    if any(
        tok in low
        for tok in (
            "aws_lc",
            "aws-lc",
            "aesni",
            "aes_hw",
            "vpaes",
            "ghash",
            "gcm_",
            "gcm128",
            "aead",
            "evp_",
            "chacha",
            "poly1305",
            "sha256",
            "sha384",
            "sha512",
            "hkdf",
            "hmac",
            "mlkem",
            "mldsa",
            "stealth",
            "seal_header",
            "compute_pkt_tag",
            "compute_seq_mask",
            "unmask_seq",
            "verify_tag",
            "rustls::crypto",
            "crypto::ring_like",
            "headerprotection",
            "packetkey",
            "cipher",
        )
    ):
        return "Crypto / AEAD + GMAC"

    # 2. Allocator / Memory
    if any(
        tok in low
        for tok in (
            "alloc::alloc",
            "__rust_alloc",
            "__rust_dealloc",
            "__rust_realloc",
            "alloc::raw_vec",
            "rawvec",
            "global::alloc",
            "_int_malloc",
            "_int_free",
            "sysmalloc",
            "tcache",
            "libc::malloc",
            "libc::free",
            "libc::realloc",
            "libc::calloc",
            "libc::cfree",
            "arena_",
            "malloc_consolidate",
            "morecore",
            "__default_morecore",
        )
    ):
        return "Allocator / Memory"

    # 3. Socket I/O (sendmmsg / recvmsg / epoll / PeerMuxSocket / rustix)
    if any(
        tok in low
        for tok in (
            "sendmmsg",
            "recvmsg",
            "sendmsg",
            "recvmmsg",
            "epoll",
            "peermuxsocket",
            "drain_rx_batch",
            "send_segments",
            "send_single",
            "authenticate_rx_batch",
            "prefilter_rx_batch",
            "fastdropcache",
            "hopak_quinn::mux",
            "hopak_quinn::defense",
            "rustix::net",
            "rustix::backend",
            "quinn_udp",
            "mio::sys",
            "mio::poll",
            "libc::send",
            "libc::recv",
            "libc::__libc_send",
            "libc::__libc_recv",
            "libc::write",
            "libc::read",
            "socket",
        )
    ):
        return "Socket I/O (sendmmsg/recvmsg)"

    # 4. QUIC Protocol (quinn-proto / quinn state machine / rustls)
    if any(
        tok in low
        for tok in (
            "quinn_proto::",
            "quinn::connection",
            "quinn::endpoint",
            "quinn::recv_stream",
            "quinn::send_stream",
            "quinn::work_limiter",
            "quinn::runtime",
            "rustls::",
            "webpki::",
        )
    ):
        return "QUIC Protocol (quinn-proto)"

    # 5. TUN Framing / Packet Copy
    if any(
        tok in low
        for tok in (
            "hopak_quinn::backend::dataplane",
            "hopak_quinn::tun",
            "parse_ip_endpoints",
            "handle_egress_packet",
            "spawn_egress_loop",
            "spawn_peer_reader",
            "write_ip",
            "bytes::bytes_mut",
            "bytes::bytes",
            "memcpy",
            "memmove",
            "memset",
            "__memmove",
            "__memcpy",
            "copy_nonoverlapping",
        )
    ):
        return "TUN Framing / Packet Copy"

    # 6. Tokio Runtime / Scheduling
    if any(
        tok in low
        for tok in (
            "tokio::",
            "futures_",
            "futures::",
            "parking_lot",
            "std::sync::",
            "pthread_mutex",
            "pthread_cond",
            "futex",
            "sched_yield",
            "core::task",
        )
    ):
        return "Tokio Runtime / Scheduling"

    return "Other / Harness"


def classify_stack_leaf(frames: list[str]) -> str:
    """Classify a root->leaf stack by its leaf, climbing past generic std/core wrappers."""
    for frame in reversed(frames):
        sub = classify_frame(frame)
        if sub != "Other / Harness":
            return sub
    return "Other / Harness"


def shorten_symbol(name: str, max_len: int = 92) -> str:
    """Produce a concise human-readable label while retaining crate and method identity."""
    s = re.sub(r"<[^>]{28,}>", "<…>", name)
    if len(s) <= max_len:
        return s
    return s[: max_len - 1] + "…"


def fmt_weight(val: int, unit: str) -> str:
    """Format sample counts or byte weights cleanly."""
    if unit == "bytes":
        if val >= 1024 ** 3:
            return f"{val / (1024 ** 3):.2f} GiB"
        if val >= 1024 ** 2:
            return f"{val / (1024 ** 2):.2f} MiB"
        if val >= 1024:
            return f"{val / 1024:.1f} KiB"
        return f"{val:,} B"
    return f"{val:,} samples"


def collapse_tokio_harness(frames: list[str]) -> list[str]:
    """Collapse repetitive Tokio worker thread/task poll boilerplate at the base of a stack into
    one compact `tokio::runtime::worker` frame so data-plane towers fill the flamegraph cleanly."""
    cut_idx = -1
    for i, f in enumerate(frames):
        if any(
            marker in f
            for marker in (
                "tokio::runtime::task::harness::poll_future",
                "tokio::runtime::task::core::Core<",
                "tokio::runtime::task::raw::poll",
            )
        ):
            cut_idx = i
    if cut_idx >= 0:
        # Advance past immediate `Pin<Box<dyn Future>>::poll` / `Instrumented::poll` / `catch_unwind` wrappers.
        start = cut_idx + 1
        while start < len(frames) - 1 and any(
            w in frames[start]
            for w in (
                "catch_unwind",
                "AssertUnwindSafe",
                "UnsafeCell",
                "with_mut",
                "FnOnce",
                "task::core::Core",
                "task::harness",
                "Pin<alloc::boxed::Box<dyn core::future::future::Future",
            )
        ):
            start += 1
        if start < len(frames):
            return ["tokio::runtime::worker"] + frames[start:]
    return frames


def parse_folded(path: Path) -> list[tuple[list[str], int]]:
    """Parse a Brendan-Gregg folded stack file into `[(frames_root_to_leaf, weight), ...]`."""
    entries: list[tuple[list[str], int]] = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        sp = line.rfind(" ")
        if sp <= 0:
            continue
        stack_part = line[:sp].strip()
        weight_part = line[sp + 1:].strip()
        try:
            weight = int(weight_part)
        except ValueError:
            continue
        if weight <= 0:
            continue
        frames = [f for f in stack_part.split(";") if f]
        if frames:
            entries.append((collapse_tokio_harness(frames), weight))
    return entries


def analyze_folded(entries: list[tuple[list[str], int]], unit: str) -> dict[str, Any]:
    """Compute inclusive/self hotspots and subsystem breakdowns from folded stacks."""
    total_weight = sum(w for _, w in entries)
    max_depth = max((len(frames) for frames, _ in entries), default=0)

    inclusive: dict[str, int] = defaultdict(int)
    self_wt: dict[str, int] = defaultdict(int)
    subsystem_self: dict[str, int] = defaultdict(int)
    subsystem_inclusive: dict[str, int] = defaultdict(int)
    top_stacks_sorted = sorted(entries, key=lambda x: x[1], reverse=True)

    for frames, weight in entries:
        leaf = frames[-1]
        self_wt[leaf] += weight
        sub_leaf = classify_stack_leaf(frames)
        subsystem_self[sub_leaf] += weight

        seen_funcs: set[str] = set()
        seen_subs: set[str] = set()
        for f in frames:
            if f not in seen_funcs:
                inclusive[f] += weight
                seen_funcs.add(f)
            sub = classify_frame(f)
            if sub not in seen_subs:
                subsystem_inclusive[sub] += weight
                seen_subs.add(sub)

    def pct(w: int) -> float:
        return round((w / total_weight) * 100.0, 2) if total_weight > 0 else 0.0

    def is_runtime_boilerplate(fn_name: str) -> bool:
        return any(
            tok in fn_name
            for tok in (
                "__clone",
                "pthread_condattr_setpshared",
                "thread_start",
                "spawn_unchecked",
                "catch_unwind",
                "AssertUnwindSafe",
                "__rust_begin_short_backtrace",
                "FnOnce",
                "blocking::pool",
                "task::harness",
                "task::core::Core",
                "task::raw::poll",
                "loom::std::unsafe_cell",
                "CachedParkThread",
                "runtime::scheduler::multi_thread::worker::Context::run",
            )
        )

    def top_table(
        mapping: dict[str, int], limit: int = 15, skip_boilerplate: bool = False
    ) -> list[dict[str, Any]]:
        rows = []
        for name, w in sorted(mapping.items(), key=lambda kv: kv[1], reverse=True):
            if skip_boilerplate and is_runtime_boilerplate(name):
                continue
            rows.append({
                "function": name,
                "short_name": shorten_symbol(name, 78),
                "subsystem": classify_frame(name),
                "weight": w,
                "formatted": fmt_weight(w, unit),
                "pct": pct(w),
                "self_weight": self_wt.get(name, 0),
                "self_pct": pct(self_wt.get(name, 0)),
                "inclusive_weight": inclusive.get(name, 0),
                "inclusive_pct": pct(inclusive.get(name, 0)),
            })
            if len(rows) >= limit:
                break
        return rows

    subsystems_out = []
    for sub in SUBSYSTEMS:
        w = subsystem_self.get(sub, 0)
        inc_w = subsystem_inclusive.get(sub, 0)
        subsystems_out.append({
            "subsystem": sub,
            "self_weight": w,
            "self_formatted": fmt_weight(w, unit),
            "self_pct": pct(w),
            "inclusive_weight": inc_w,
            "inclusive_formatted": fmt_weight(inc_w, unit),
            "inclusive_pct": pct(inc_w),
        })
    subsystems_out.sort(key=lambda x: x["self_weight"], reverse=True)

    top_callstacks = []
    for frames, w in top_stacks_sorted[:12]:
        leaf = frames[-1]
        caller = frames[-2] if len(frames) >= 2 else "(root)"
        top_callstacks.append({
            "leaf": shorten_symbol(leaf, 72),
            "caller": shorten_symbol(caller, 72),
            "subsystem": classify_stack_leaf(frames),
            "weight": w,
            "formatted": fmt_weight(w, unit),
            "pct": pct(w),
            "stack": ";".join(frames[-6:]),
        })

    return {
        "unit": unit,
        "total_weight": total_weight,
        "total_formatted": fmt_weight(total_weight, unit),
        "unique_stacks": len(entries),
        "max_depth": max_depth,
        "subsystems": subsystems_out,
        "top_self": top_table(self_wt, 15, skip_boilerplate=False),
        "top_inclusive": top_table(inclusive, 15, skip_boilerplate=True),
        "top_callstacks": top_callstacks,
    }


def frame_color(name: str, palette: str) -> str:
    """Pick a deterministic, high-contrast dark-theme-friendly fill color per subsystem & symbol."""
    sub = classify_frame(name)
    base_map = SUBSYSTEM_COLORS_WARM if palette == "warm" else SUBSYSTEM_COLORS_COOL
    r, g, b = base_map.get(sub, (130, 150, 190))
    digest = hashlib.sha256(name.encode("utf-8")).digest()
    dr = (digest[0] % 33) - 16
    dg = (digest[1] % 29) - 14
    db = (digest[2] % 29) - 14
    r = max(38, min(245, r + dr))
    g = max(38, min(230, g + dg))
    b = max(48, min(248, b + db))
    return f"rgb({r},{g},{b})"


def build_merged_rectangles(
    entries: list[tuple[list[str], int]],
    total_weight: int,
    width_px: float,
    min_width_px: float,
) -> tuple[list[dict[str, Any]], int]:
    """Merge adjacent identical frames at each level (classic Brendan Gregg flamegraph layout)."""
    # Sort lexicographically by stack so identical prefixes coalesce cleanly.
    sorted_entries = sorted(entries, key=lambda item: item[0])
    rects: list[dict[str, Any]] = []

    # Open frame tracker per depth: depth -> (name, x_start_weight, self_weight, width_weight)
    active: dict[int, list[Any]] = {}
    cursor = 0
    max_level = 0

    def close_from(level: int) -> None:
        for lv in sorted([k for k in active if k >= level], reverse=True):
            name, start_w, total_w, self_w = active.pop(lv)
            px_w = (total_w / total_weight) * width_px if total_weight > 0 else 0.0
            if px_w >= min_width_px:
                rects.append({
                    "level": lv,
                    "name": name,
                    "x_w": start_w,
                    "w": total_w,
                    "self_w": self_w,
                })

    for frames, weight in sorted_entries:
        # Prefix with synthetic "all" root at level 0.
        full = ["all"] + frames
        if len(full) - 1 > max_level:
            max_level = len(full) - 1

        # Find deepest matching level with currently active frames.
        common = 0
        while common < len(full) and common in active and active[common][0] == full[common]:
            common += 1

        close_from(common)

        for lv in range(common):
            active[lv][2] += weight
        for lv in range(common, len(full)):
            active[lv] = [full[lv], cursor, weight, 0]
        active[len(full) - 1][3] += weight
        cursor += weight

    close_from(0)
    return rects, max_level


def render_svg(
    entries: list[tuple[list[str], int]],
    title: str,
    subtitle: str,
    unit: str,
    palette: str,
    svg_width: int = 1200,
    min_width_px: float = 0.6,
) -> str:
    """Render an interactive dark-theme SVG flamegraph with hover, click-to-zoom, and search."""
    total_weight = sum(w for _, w in entries)
    pad_x = 14
    plot_w = float(svg_width - 2 * pad_x)
    rects, max_level = build_merged_rectangles(entries, max(total_weight, 1), plot_w, min_width_px)

    frame_h = 18
    header_h = 62
    legend_h = 26
    footer_h = 34
    chart_h = (max_level + 1) * frame_h + 10
    svg_height = header_h + legend_h + chart_h + footer_h
    baseline_y = header_h + legend_h + chart_h - frame_h

    base_map = SUBSYSTEM_COLORS_WARM if palette == "warm" else SUBSYSTEM_COLORS_COOL

    out: list[str] = [
        f'<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" version="1.1" '
        f'viewBox="0 0 {svg_width} {svg_height}" width="100%" '
        f'style="background:#0f162a;border-radius:10px;display:block;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;" '
        f'data-total="{total_weight}" data-unit="{html.escape(unit)}">',
        "<style>",
        "  .fg-title { fill: #eaf0ff; font-size: 15px; font-weight: 700; }",
        "  .fg-sub { fill: #8ea1c7; font-size: 11.5px; }",
        "  .fg-btn { cursor: pointer; }",
        "  .fg-btn rect { fill: #182341; stroke: rgba(140,174,240,0.34); rx: 5; }",
        "  .fg-btn:hover rect { fill: #23335c; }",
        "  .fg-btn text { fill: #eaf0ff; font-size: 11px; font-weight: 600; }",
        "  .fg-frame { cursor: pointer; }",
        "  .fg-frame rect { stroke: rgba(11,16,32,0.55); stroke-width: 0.7; rx: 2; }",
        "  .fg-frame:hover rect { stroke: #ffffff; stroke-width: 1.2; filter: brightness(1.12); }",
        "  .fg-label { fill: #0a0f1c; font-size: 10.5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; pointer-events: none; font-weight: 600; }",
        "  .fg-status { fill: #cbd8f6; font-size: 11.5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }",
        "  .fg-legend { fill: #a1b0d1; font-size: 10.5px; }",
        "  .fg-dim rect { opacity: 0.34; }",
        "  .fg-match rect { fill: #facc15 !important; stroke: #ffffff !important; stroke-width: 1.1; }",
        "</style>",
        f'<rect x="0" y="0" width="{svg_width}" height="{svg_height}" fill="#0f162a"/>',
        f'<text class="fg-title" x="{pad_x}" y="24">{html.escape(title)}</text>',
        f'<text class="fg-sub" x="{pad_x}" y="43">{html.escape(subtitle)} · Total: {html.escape(fmt_weight(total_weight, unit))} · Click frame to zoom</text>',
        # Controls: Reset Zoom & Search
        f'<g class="fg-btn" id="btn-reset" transform="translate({svg_width - 196}, 14)" onclick="fgReset()">'
        f'<rect width="88" height="24"/><text x="44" y="16" text-anchor="middle">Reset Zoom</text></g>',
        f'<g class="fg-btn" id="btn-search" transform="translate({svg_width - 100}, 14)" onclick="fgPromptSearch()">'
        f'<rect width="86" height="24"/><text x="43" y="16" text-anchor="middle">Search</text></g>',
    ]

    # Compact subsystem color legend
    lx = pad_x
    ly = header_h + 12
    for sub in SUBSYSTEMS[:6]:
        r, g, b = base_map[sub]
        short_sub = sub.split(" (")[0]
        out.append(
            f'<rect x="{lx}" y="{ly - 9}" width="10" height="10" rx="2" fill="rgb({r},{g},{b})"/>'
        )
        out.append(
            f'<text class="fg-legend" x="{lx + 14}" y="{ly}">{html.escape(short_sub)}</text>'
        )
        lx += 16 + len(short_sub) * 6 + 18

    # Frames group
    out.append(f'<g id="fg-frames" data-padx="{pad_x}" data-plotw="{plot_w:.2f}">')
    for idx, rc in enumerate(rects):
        name = rc["name"]
        lv = rc["level"]
        x_px = pad_x + (rc["x_w"] / max(total_weight, 1)) * plot_w
        w_px = (rc["w"] / max(total_weight, 1)) * plot_w
        y_px = baseline_y - lv * frame_h
        pct_val = (rc["w"] / max(total_weight, 1)) * 100.0
        self_pct_val = (rc["self_w"] / max(total_weight, 1)) * 100.0
        fill = "#243356" if lv == 0 else frame_color(name, palette)
        text_fill = "#eaf0ff" if lv == 0 else "#0a0f1c"
        short = shorten_symbol(name, 110)
        max_chars = int((w_px - 6) / 6.3)
        visible_text = (short[: max_chars - 1] + "…" if len(short) > max_chars else short) if max_chars >= 4 else ""
        tip = (
            f"{name}\n"
            f"Inclusive: {fmt_weight(rc['w'], unit)} ({pct_val:.2f}%)\n"
            f"Self: {fmt_weight(rc['self_w'], unit)} ({self_pct_val:.2f}%)"
        )
        out.append(
            f'<g class="fg-frame" data-id="{idx}" data-lv="{lv}" '
            f'data-xw="{rc["x_w"]}" data-w="{rc["w"]}" data-sw="{rc["self_w"]}" '
            f'data-name="{html.escape(name, quote=True)}" '
            f'onclick="fgZoom(this)" onmouseenter="fgHover(this)" onmouseleave="fgLeave()">'
            f'<title>{html.escape(tip)}</title>'
            f'<rect x="{x_px:.2f}" y="{y_px:.2f}" width="{max(w_px, 0.5):.2f}" height="{frame_h - 1}" fill="{fill}"/>'
            f'<text class="fg-label" style="fill:{text_fill}" x="{x_px + 3:.2f}" y="{y_px + 12.5:.2f}">'
            f'{html.escape(visible_text)}</text></g>'
        )
    out.append("</g>")

    # Footer status bar
    status_y = svg_height - 12
    out.append(
        f'<rect x="{pad_x}" y="{svg_height - 28}" width="{svg_width - 2 * pad_x}" height="22" '
        f'rx="4" fill="#131c34" stroke="rgba(140,174,240,0.18)"/>'
    )
    out.append(
        f'<text class="fg-status" id="fg-status" x="{pad_x + 8}" y="{status_y}">'
        f'Hover a frame to inspect function, inclusive %, and self %. Click any frame to zoom.</text>'
    )

    # Interactive JS (zoom, reset, hover status, search highlight, postMessage API)
    out.extend([
        """<script><![CDATA[
(function () {
  var svg = document.documentElement;
  var total = Number(svg.getAttribute("data-total")) || 1;
  var unit = svg.getAttribute("data-unit") || "samples";
  var container = document.getElementById("fg-frames");
  var padX = Number(container.getAttribute("data-padx")) || 14;
  var plotW = Number(container.getAttribute("data-plotw")) || 1172;
  var statusEl = document.getElementById("fg-status");
  var frames = Array.prototype.slice.call(container.querySelectorAll("g.fg-frame"));
  var currentQuery = "";

  function fmtWeight(w) {
    if (unit === "bytes") {
      if (w >= 1073741824) return (w / 1073741824).toFixed(2) + " GiB";
      if (w >= 1048576) return (w / 1048576).toFixed(2) + " MiB";
      if (w >= 1024) return (w / 1024).toFixed(1) + " KiB";
      return w.toLocaleString() + " B";
    }
    return w.toLocaleString() + " samples";
  }

  function updateLabel(el, x, w) {
    var txt = el.querySelector("text");
    if (!txt) return;
    txt.setAttribute("x", (x + 3).toFixed(2));
    var maxChars = Math.floor((w - 6) / 6.3);
    if (maxChars < 4) {
      txt.textContent = "";
      return;
    }
    var name = el.getAttribute("data-name") || "";
    txt.textContent = name.length > maxChars ? name.slice(0, maxChars - 1) + "…" : name;
  }

  window.fgHover = function (el) {
    var name = el.getAttribute("data-name") || "";
    var w = Number(el.getAttribute("data-w")) || 0;
    var sw = Number(el.getAttribute("data-sw")) || 0;
    var pct = ((w / total) * 100).toFixed(2);
    var spct = ((sw / total) * 100).toFixed(2);
    var msg = name + "  |  incl: " + fmtWeight(w) + " (" + pct + "%)  |  self: " + fmtWeight(sw) + " (" + spct + "%)";
    statusEl.textContent = msg.length > 142 ? msg.slice(0, 141) + "…" : msg;
  };

  window.fgLeave = function () {
    if (currentQuery) {
      fgSearch(currentQuery);
    } else {
      statusEl.textContent = "Hover a frame to inspect function, inclusive %, and self %. Click any frame to zoom.";
    }
  };

  window.fgZoom = function (target) {
    var zx = Number(target.getAttribute("data-xw")) || 0;
    var zw = Number(target.getAttribute("data-w")) || total;
    var zlv = Number(target.getAttribute("data-lv")) || 0;
    var zend = zx + zw;
    if (zw <= 0) return;
    frames.forEach(function (el) {
      var x = Number(el.getAttribute("data-xw")) || 0;
      var w = Number(el.getAttribute("data-w")) || 0;
      var lv = Number(el.getAttribute("data-lv")) || 0;
      var end = x + w;
      var rect = el.querySelector("rect");
      if (lv < zlv) {
        if (x <= zx && end >= zend) {
          el.style.display = "";
          el.classList.add("fg-dim");
          rect.setAttribute("x", padX.toFixed(2));
          rect.setAttribute("width", plotW.toFixed(2));
          updateLabel(el, padX, plotW);
        } else {
          el.style.display = "none";
        }
        return;
      }
      el.classList.remove("fg-dim");
      if (end <= zx || x >= zend) {
        el.style.display = "none";
        return;
      }
      var nx = padX + ((Math.max(x, zx) - zx) / zw) * plotW;
      var nw = ((Math.min(end, zend) - Math.max(x, zx)) / zw) * plotW;
      if (nw < 0.4) {
        el.style.display = "none";
        return;
      }
      el.style.display = "";
      rect.setAttribute("x", nx.toFixed(2));
      rect.setAttribute("width", nw.toFixed(2));
      updateLabel(el, nx, nw);
    });
  };

  window.fgReset = function () {
    frames.forEach(function (el) {
      var x = Number(el.getAttribute("data-xw")) || 0;
      var w = Number(el.getAttribute("data-w")) || 0;
      var rect = el.querySelector("rect");
      var nx = padX + (x / total) * plotW;
      var nw = (w / total) * plotW;
      el.style.display = "";
      el.classList.remove("fg-dim");
      rect.setAttribute("x", nx.toFixed(2));
      rect.setAttribute("width", Math.max(nw, 0.5).toFixed(2));
      updateLabel(el, nx, nw);
    });
  };

  window.fgSearch = function (query) {
    currentQuery = (query || "").trim().toLowerCase();
    var matchedW = 0;
    var matchCount = 0;
    frames.forEach(function (el) {
      var name = (el.getAttribute("data-name") || "").toLowerCase();
      if (currentQuery && name.indexOf(currentQuery) !== -1) {
        el.classList.add("fg-match");
        matchedW += Number(el.getAttribute("data-sw")) || 0;
        matchCount += 1;
      } else {
        el.classList.remove("fg-match");
      }
    });
    if (currentQuery) {
      var pct = ((matchedW / total) * 100).toFixed(2);
      statusEl.textContent = "Search '" + query + "': " + matchCount + " frames matched (self: " + fmtWeight(matchedW) + ", " + pct + "%)";
    } else {
      statusEl.textContent = "Search cleared. Click any frame to zoom.";
    }
  };

  window.fgPromptSearch = function () {
    var q = window.prompt("Highlight frames containing (empty to clear):", currentQuery);
    if (q !== null) fgSearch(q);
  };

  window.addEventListener("message", function (ev) {
    if (!ev || !ev.data || typeof ev.data !== "object") return;
    if (ev.data.type === "fg-search") window.fgSearch(ev.data.query || "");
    if (ev.data.type === "fg-reset") window.fgReset();
  });
})();
]]></script>""",
        "</svg>",
    ])
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", required=True, help="Input Brendan-Gregg folded stack file")
    ap.add_argument("--svg", required=True, help="Output interactive SVG flamegraph path")
    ap.add_argument("--analysis-json", default="", help="Optional output structured hotspot JSON")
    ap.add_argument("--title", default="Flamegraph", help="SVG header title")
    ap.add_argument("--subtitle", default="", help="SVG subtitle")
    ap.add_argument("--unit", choices=("samples", "bytes"), default="samples")
    ap.add_argument("--palette", choices=("warm", "cool"), default="warm")
    ap.add_argument("--width", type=int, default=1200)
    ap.add_argument("--min-width", type=float, default=0.6)
    args = ap.parse_args()

    in_path = Path(args.input)
    if not in_path.is_file():
        print(f"flamegraph_svg.py: missing input file {in_path}", file=sys.stderr)
        return 2

    entries = parse_folded(in_path)
    if not entries:
        print(f"flamegraph_svg.py: no valid stack entries in {in_path}", file=sys.stderr)
        return 2

    analysis = analyze_folded(entries, args.unit)
    svg_text = render_svg(
        entries,
        title=args.title,
        subtitle=args.subtitle or f"{analysis['unique_stacks']} unique stacks · max depth {analysis['max_depth']}",
        unit=args.unit,
        palette=args.palette,
        svg_width=args.width,
        min_width_px=args.min_width,
    )

    svg_path = Path(args.svg)
    svg_path.parent.mkdir(parents=True, exist_ok=True)
    svg_path.write_text(svg_text, encoding="utf-8")

    if args.analysis_json:
        aj_path = Path(args.analysis_json)
        aj_path.parent.mkdir(parents=True, exist_ok=True)
        aj_path.write_text(json.dumps(analysis, indent=2) + "\n", encoding="utf-8")

    print(
        f"Rendered {svg_path} ({analysis['total_formatted']}, {analysis['unique_stacks']} unique stacks, "
        f"top self: {analysis['top_self'][0]['short_name']} @ {analysis['top_self'][0]['pct']}%)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
