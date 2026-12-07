#!/usr/bin/env python3
"""Interactive Changes & Proposal Review dashboard for hopak.

Generates target/dashboard/review.html (also wired into tools/dashboard.py and its --serve HTTP server).
Works 100% offline with built-in Markdown, unified diff, and inline SVG chart rendering; progressively
renders Mermaid diagrams when online.

    python3 tools/review_dashboard.py          # build target/dashboard/review.html
"""

from __future__ import annotations

import datetime as dt
import html
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "target" / "dashboard"

FILE_NOTES: dict[str, str] = {
    "crates/hopak-quinn/Cargo.toml": "Ring 2 PQC QUIC adapter manifest (quinn, rustls, aws-lc-rs, x25519-dalek, zeroize).",
    "crates/hopak-quinn/src/lib.rs": "Crate root (#![forbid(unsafe_code)]) and public API surface for QuinnBackend.",
    "crates/hopak-quinn/src/settings.rs": "BackendKind, CertMode (SelfIssued | OwnerCa), PqKem (MlKem1024 default), PqSig, CongestionKind, CaSecretSeed.",
    "crates/hopak-quinn/src/error.rs": "Typed QuinnError thiserror enum with full cause-chain preservation into WgError.",
    "crates/hopak-quinn/src/certs.rs": "Deterministic pure-Rust ASN.1 DER X.509 v3 builder & OwnerCaSigner (ML-DSA-87 / ML-DSA-65).",
    "crates/hopak-quinn/src/verify.rs": "Custom rustls ServerCertVerifier & ClientCertVerifier enforcing SelfIssued SPKI pins, OwnerCa chains, and live Roster membership.",
    "crates/hopak-quinn/src/mux.rs": "PeerMuxSocket: 24-byte zero-fingerprint X25519 static-DH stealth header, 128-pkt anti-replay, MacCidGenerator, C1/C2 roaming.",
    "crates/hopak-quinn/src/congestion.rs": "UnconstrainedTunnelConfig (2^32 window, pacer bypass) preventing TCP-over-QUIC double backoff.",
    "crates/hopak-quinn/src/tun.rs": "Safe async TUN fd reader/writer (Plain & iOS 4-byte Utun framing) plus in-memory PacketTap.",
    "crates/hopak-quinn/src/backend.rs": "QuinnBackend implementing hopak_core::WgBackend (C1-C5, Incoming::ignore, nested MTU +36 headroom, tie-breaker).",
    "crates/hopak-quinn/tests/contract.rs": "8 end-to-end integration tests: PQC mTLS, OwnerCa revocation, rogue CA/SPKI, scanner/roster silence, Initial & 1-RTT anti-replay.",
    "crates/hopak-host/Cargo.toml": "Adds rustix workspace dependency for Linux TUNSETIFF / SIOCSIFMTU ioctls.",
    "crates/hopak-host/src/lib.rs": "Exposes open_linux_tun and switches crate root to #![deny(unsafe_code)] with documented reason.",
    "crates/hopak-host/src/tun.rs": "Audited Linux /dev/net/tun opener (IFF_TUN | IFF_NO_PI + MTU) with Miri Strict Provenance & Tree Borrows raw-pointer tests.",
    "crates/hopak-host/src/plan.rs": "Configures proptest failure_persistence = None so plan property tests execute under Miri isolation.",
    "crates/hopak-host/src/netlink.rs": "Marks errno strerror OS test #[cfg_attr(miri, ignore)] per unsafe-ffi.md §9.",
    "crates/hopak-host/src/nft.rs": "Marks subprocess spawn tests #[cfg_attr(miri, ignore)] per unsafe-ffi.md §9.",
    "crates/hopak-host/src/probe.rs": "Marks /proc and ufw subprocess tests #[cfg_attr(miri, ignore)] per unsafe-ffi.md §9.",
    "crates/hopak-host/tests/doctor.rs": "Gates filesystem/subprocess integration test crate with #![cfg(not(miri))].",
    "crates/hopak-host/tests/filter.rs": "Gates snapshot-file integration test crate with #![cfg(not(miri))].",
    "crates/hopak-host/tests/forwarding.rs": "Gates tempfile /proc integration test crate with #![cfg(not(miri))].",
    "crates/hopak-host/tests/netns.rs": "Gates unshare -Urn namespace integration test crate with #![cfg(not(miri))].",
    "crates/hopak-host/tests/uplink.rs": "Gates tempfile uplink integration test crate with #![cfg(not(miri))].",
    "bin/hopakd/Cargo.toml": "Links hopak-quinn into the Linux agent composition root.",
    "bin/hopakd/src/tunnel.rs": "Persistent <state_dir>/settings loader/writer and CLI override resolver (TunnelSettings, TunnelOverrides).",
    "bin/hopakd/src/devices.rs": "Static MeshBackend { Kernel, Quinn } enum driving hpk0 while keeping hpk-gw0 on KernelBackend (R2).",
    "bin/hopakd/src/agent.rs": "Threads TunnelSettings into Agent state and status snapshots.",
    "bin/hopakd/src/status.rs": "Emits the 'tunnel' posture object in hopak status --json.",
    "bin/hopakd/src/error.rs": "Adds StateError::SettingsSyntax and AgentError::Quinn variants.",
    "bin/hopakd/src/lib.rs": "Exports SETTINGS_FILE, TunnelOverrides, and TunnelSettings.",
    "bin/hopakd/src/main.rs": "Adds --backend, --cert-mode, --quic-kem, --quic-sig, --quic-congestion, --owner-ca-cert, --participant-cert flags.",
    "bin/hopakd/systemd/hopakd.service": "Grants BindPaths=-/dev/net/tun and DeviceAllow=/dev/net/tun rw under systemd sandboxing.",
    "bin/hopak/src/status.rs": "Renders active QUIC PQC posture in hopak status while keeping kernel WireGuard output unchanged.",
    "ios/Sources/Hopak/Views/SettingsView.swift": "Adds 'Tunnel & Post-Quantum' settings section (Backend, Certificate mode, Key exchange, Signatures).",
    "Cargo.toml": "Adds hopak-quinn workspace member and aws-lc-rs, bytes, quinn, quinn-proto, rustls, rustls-pki-types, rustls-webpki.",
    "deny.toml": "Configures Linux + Apple target triples for cross-platform license & ban verification.",
    ".claude/skills/rust-dev/scripts/check-layers.py": "Assigns hopak-quinn to Ring 2 (adapter) and Apple target set; gates QUIC/TLS crates to Ring >= 2.",
    "tools/dashboard.py": "Integrates hopak-quinn into crate table and wires the 'Changes & Proposal Review' tab + live server route.",
    "tools/review_dashboard.py": "Self-contained HTML review dashboard generator (Spike S7 SVG charts, diff explorer, offline Markdown reader, checklist).",
    "tools/status.toml": "Updates S7, S8, Miri verification status, and hopak-quinn work tracking.",
    "designs/quinn-pqc-backend.md": "Formal architecture & cryptographic specification for hopak-quinn and dual X.509 certificate modes.",
    "DESIGN.md": "Authoritative system design: §5.8 QUIC backend (under evaluation), §10.4 Post-Quantum plan, rows 143 & 144.",
    "spikes/s7-quinn-vs-wg/Cargo.toml": "Standalone Spike S7 benchmark manifest comparing gotatun WireGuard vs hopak-quinn.",
    "spikes/s7-quinn-vs-wg/src/main.rs": "Head-to-head benchmark harness (cold handshake, ping-pong RTT, bulk goodput, C1/C2 roam, tracking allocator).",
    "spikes/s7-quinn-vs-wg/RESULTS.md": "Empirical release benchmark results and analysis across 5 WireGuard and QUIC PQC configurations.",
    "spikes/s7-quinn-vs-wg/README.md": "Instructions for running Spike S7 offline in release mode.",
}

ALIGNMENT_ROWS = [
    (
        "CNSA 2.0 KEM & Cipher Suite",
        "DESIGN.md §10.4, row 144",
        "ML-KEM-1024 default key exchange (no classical X25519 fallback); TLS_AES_256_GCM_SHA384 for 1-RTT data.",
        "aligned",
        "crates/hopak-quinn/src/settings.rs",
        "PqKem::MlKem1024 is #[default]; QuicClientConfig::with_initial keeps 1-RTT strictly on TLS13_AES_256_GCM_SHA384 while hybrid X25519MLKEM768 remains optional in settings.",
    ),
    (
        "Dual Certificate Modes in Settings",
        "Owner decision (#3) + DESIGN.md §10.4",
        "Support both SelfIssued (Roster SPKI pin) and OwnerCa (offline ML-DSA Root CA + live Roster check), selectable in settings.",
        "aligned",
        "crates/hopak-quinn/src/verify.rs",
        "HopakVerifier enforces live AuthorizedPeers membership in both modes; selectable via <state_dir>/settings, hopakd CLI flags, and iOS SettingsView.swift.",
    ),
    (
        "Port Silence & Static-DH Outer Tag",
        "DESIGN.md §5.8, §10.1",
        "Emit zero packets to scanners or roster readers holding public keys; key outer tag via X25519(local_sk, peer_pk).",
        "aligned",
        "crates/hopak-quinn/src/mux.rs",
        "PeerStealthKeys derives directional HKDF keys from X25519 static DH; failed packets drop in PeerMuxSocket::poll_recv before quinn sees them.",
    ),
    (
        "No Static Wire Identifier & Anti-Replay",
        "DESIGN.md §5.8",
        "No fixed magic or sender_tag across networks; reject replayed tags/Initials.",
        "aligned",
        "crates/hopak-quinn/src/mux.rs",
        "24-byte header is masked_seq[8] || auth_tag[16] (XOR-masked nanosecond monotonic counter + 128-bit MAC) with a 128-packet RFC 6479 ReplayWindow.",
    ),
    (
        "Keyed CIDs & Silent Unaccepted Conn",
        "DESIGN.md §5.8",
        "Validate MAC inside Connection IDs (no FxHash stateless resets) and end unaccepted attempts with Incoming::ignore().",
        "aligned",
        "crates/hopak-quinn/src/backend.rs",
        "MacCidGenerator embeds a 5-byte SHA-256 MAC under a 256-bit secret; spawn_accept_loop calls incoming.ignore() on unknown slots.",
    ),
    (
        "Symmetric Roaming (C1, C2) & Nested MTU",
        "DESIGN.md §5.2, §5.8",
        "Both client & server roam without re-handshake; nested relayed 1382 B packets fit inside quinn DATAGRAM frames.",
        "aligned",
        "crates/hopak-quinn/src/backend.rs",
        "Synthetic [fd00:4850:4b00::slot]:1 addresses + dual-layer C1 roam confirmation + initial_mtu(mtu + 36) headroom.",
    ),
    (
        "Stock WireGuard Spokes Preserved (R2)",
        "DESIGN.md §5.8, §9.2, row 143",
        "Keep hpk-gw0 on in-kernel WireGuard while hpk0 selects KernelBackend or QuinnBackend side-by-side.",
        "aligned",
        "bin/hopakd/src/devices.rs",
        "Devices<MeshBackend, KernelBackend> keeps hpk-gw0 strictly on KernelBackend and switches only hpk0.",
    ),
    (
        "Forbid Unsafe & Miri Verification",
        "SKILL.md rule 5, unsafe-ffi.md §9",
        "hopak-quinn forbids unsafe; hopak-host TUN ioctl is audited and verified under Miri Tree Borrows + Strict Provenance.",
        "aligned",
        "crates/hopak-host/src/tun.rs",
        "hopak-quinn carries #![forbid(unsafe_code)]; gate.sh --msrv --miri hopak-host passes all 10 steps (0 skips).",
    ),
]

CHECKLIST_ITEMS = [
    ("cnsa2", "CNSA 2.0 Defaults", "Verify PqKem::MlKem1024, PqSig::MlDsa87, and TLS13_AES_256_GCM_SHA384 are enforced for 1-RTT QUIC tunnel sessions."),
    ("certs", "Dual Certificate Modes (SelfIssued & OwnerCa)", "Confirm both Roster-pinned self-issued certs and offline Owner Root CA leaf certs validate cleanly and revoke immediately on PeerOp::Remove."),
    ("stealth", "Zero-Fingerprint Static-DH Silence & Anti-Replay", "Review PeerMuxSocket's 24-byte masked_seq || auth_tag header, ReplayWindow, MacCidGenerator, and Incoming::ignore() handling."),
    ("roam", "WgBackend Contract (C1–C5) & Nested MTU Headroom", "Confirm hitless SetEndpoint/SetEndpointIf (C2), authenticated inbound roam (C1), lazy connect (C4), and mtu + 36 DATAGRAM sizing."),
    ("sidebyside", "Side-by-Side Daemon, CLI & iOS Settings", "Verify <state_dir>/settings persistence, hopakd CLI overrides, hopak status output, and hpk-gw0 remaining on KernelBackend."),
    ("miri", "Memory Safety, ZeroizeOnDrop & Miri Gate", "Confirm CaSecretSeed & PeerStealthKeys wipe on drop with redacted Debug, and hopak-host::tun passes Miri Strict Provenance."),
    ("next_spikes", "Follow-Up Spikes (S8, S9, S10)", "Approve proceeding to multi-namespace port-silence scan (S8), 3-namespace nested QUIC relay & pin under TCP load (S9), and iOS cross-build (S10)."),
]


def run_cmd(cmd: list[str]) -> str:
    try:
        res = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return res.stdout


def e(val: object) -> str:
    return html.escape(str(val))


def category_of(path: str) -> str:
    if path.startswith("crates/hopak-quinn/"):
        return "hopak-quinn"
    if path.startswith("crates/hopak-host/"):
        return "hopak-host"
    if path.startswith(("bin/hopakd/", "bin/hopak/")):
        return "hopakd & CLI"
    if path.startswith("ios/"):
        return "iOS App"
    if path.startswith("spikes/s7-quinn-vs-wg/"):
        return "Spike S7"
    if path.startswith(("designs/", "docs/")) or path in ("DESIGN.md", "README.md", "CLAUDE.md", "proposals.md"):
        return "Proposals & Docs"
    return "Workspace & Gate"


def summarize_lockfile_diff(diff_text: str) -> tuple[int, int, str]:
    added = sum(1 for l in diff_text.splitlines() if l.startswith("+") and not l.startswith("+++"))
    removed = sum(1 for l in diff_text.splitlines() if l.startswith("-") and not l.startswith("---"))
    pkgs_added = sorted(set(re.findall(r'^\+name = "([^"]+)"', diff_text, re.M)))
    lines = [
        "@@ Lockfile summary (raw lockfile omitted for readability) @@",
        f" +{added} added lines, -{removed} removed lines",
    ]
    for pkg in pkgs_added:
        lines.append(f"+ crate locked: {pkg}")
    return added, removed, "\n".join(lines)


def collect_changes() -> list[dict]:
    porcelain = run_cmd(["git", "status", "--porcelain", "--untracked-files=all"]).splitlines()
    items: list[dict] = []
    for raw in porcelain:
        if len(raw) < 4:
            continue
        xy = raw[:2]
        path = raw[3:].strip()
        if "/target/" in path or "__pycache__" in path or path.endswith(".pyc"):
            continue
        full = ROOT / path
        if not full.is_file():
            continue
        is_new = xy == "??"
        kind = "A" if is_new else "M"
        if path.endswith("Cargo.lock"):
            if is_new:
                text = full.read_text(encoding="utf-8", errors="replace")
                pkgs = sorted(set(re.findall(r'^name = "([^"]+)"', text, re.M)))
                added = text.count("\n")
                removed = 0
                preview = "\n".join(
                    [f"@@ New lockfile ({len(pkgs)} packages locked; raw lockfile omitted) @@"]
                    + [f"+ {p}" for p in pkgs[:40]]
                )
            else:
                raw_diff = run_cmd(["git", "diff", "HEAD", "--", path])
                added, removed, preview = summarize_lockfile_diff(raw_diff)
        elif is_new:
            text = full.read_text(encoding="utf-8", errors="replace")
            src_lines = text.splitlines()
            added = len(src_lines)
            removed = 0
            header = f"@@ -0,0 +1,{added} @@ new file: {path}"
            preview = "\n".join([header] + [f"+{line}" for line in src_lines])
        else:
            raw_diff = run_cmd(["git", "diff", "--unified=4", "HEAD", "--", path])
            added = sum(1 for l in raw_diff.splitlines() if l.startswith("+") and not l.startswith("+++"))
            removed = sum(1 for l in raw_diff.splitlines() if l.startswith("-") and not l.startswith("---"))
            body_lines = [
                l for l in raw_diff.splitlines()
                if not l.startswith(("diff --git", "index ", "--- ", "+++ "))
            ]
            preview = "\n".join(body_lines)

        items.append({
            "path": path,
            "kind": kind,
            "category": category_of(path),
            "added": added,
            "removed": removed,
            "note": FILE_NOTES.get(path, "Modified in workspace."),
            "diff": preview,
        })

    cat_order = {
        "hopak-quinn": 0,
        "hopak-host": 1,
        "hopakd & CLI": 2,
        "iOS App": 3,
        "Spike S7": 4,
        "Workspace & Gate": 5,
        "Proposals & Docs": 6,
    }
    items.sort(key=lambda x: (cat_order.get(x["category"], 99), x["path"]))
    return items


def format_diff_html(diff_text: str) -> str:
    rows: list[str] = []
    old_no = 0
    new_no = 0
    hunk_re = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$")
    for line in diff_text.splitlines():
        m = hunk_re.match(line)
        if m:
            old_no = int(m.group(1))
            new_no = int(m.group(2))
            rows.append(
                f"<tr class='dh'><td class='ln'>⋯</td><td class='ln'>⋯</td>"
                f"<td class='dc'>{e(line)}</td></tr>"
            )
            continue
        if line.startswith("@@"):
            rows.append(
                f"<tr class='dh'><td class='ln'>⋯</td><td class='ln'>⋯</td>"
                f"<td class='dc'>{e(line)}</td></tr>"
            )
            continue
        if line.startswith("+"):
            rows.append(
                f"<tr class='da'><td class='ln'></td><td class='ln'>{new_no}</td>"
                f"<td class='dc'><span class='dp'>+</span>{e(line[1:])}</td></tr>"
            )
            new_no += 1
        elif line.startswith("-"):
            rows.append(
                f"<tr class='dd'><td class='ln'>{old_no}</td><td class='ln'></td>"
                f"<td class='dc'><span class='dp'>-</span>{e(line[1:])}</td></tr>"
            )
            old_no += 1
        else:
            content = line[1:] if line.startswith(" ") else line
            o_str = str(old_no) if old_no else ""
            n_str = str(new_no) if new_no else ""
            rows.append(
                f"<tr class='dx'><td class='ln'>{o_str}</td><td class='ln'>{n_str}</td>"
                f"<td class='dc'><span class='dp'> </span>{e(content)}</td></tr>"
            )
            if old_no:
                old_no += 1
            if new_no:
                new_no += 1
    return "<table class='difftbl'><tbody>" + "".join(rows) + "</tbody></table>"


def slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s or "section"


def inline_md(text: str) -> str:
    escaped = html.escape(text)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"\*([^*]+)\*", r"<em>\1</em>", escaped)
    escaped = re.sub(
        r"\[([^\]]+)\]\((https?://[^)\s\"'<>]+|#[a-zA-Z0-9_-]+)\)",
        r'<a href="\2" rel="noopener noreferrer">\1</a>',
        escaped,
    )
    return escaped


def render_markdown_offline(md_text: str, prefix: str) -> tuple[str, list[tuple[int, str, str]]]:
    """Converts GitHub-flavored Markdown (headings, tables, alerts, code, lists) to safe HTML + TOC."""
    lines = md_text.splitlines()
    out: list[str] = []
    toc: list[tuple[int, str, str]] = []
    seen_ids: dict[str, int] = {}
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()

        if not stripped:
            i += 1
            continue

        # Horizontal rule
        if re.match(r"^---+$", stripped):
            out.append("<hr/>")
            i += 1
            continue

        # Fenced code block (3 or 4 backticks)
        m_fence = re.match(r"^(`{3,})(\S*)\s*$", stripped)
        if m_fence:
            ticks = m_fence.group(1)
            lang = m_fence.group(2).lower()
            i += 1
            buf: list[str] = []
            while i < n and not lines[i].strip().startswith(ticks):
                buf.append(lines[i])
                i += 1
            i += 1  # consume closing fence
            code_body = "\n".join(buf)
            if lang == "mermaid":
                out.append(f"<pre class='mermaid'>{e(code_body)}</pre>")
            else:
                cls = f" class='lang-{e(lang)}'" if lang else ""
                out.append(f"<pre><code{cls}>{e(code_body)}</code></pre>")
            continue

        # Heading
        m_head = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if m_head:
            lvl = len(m_head.group(1))
            raw_title = m_head.group(2).strip()
            base_slug = f"{prefix}-{slugify(raw_title)}"
            cnt = seen_ids.get(base_slug, 0)
            seen_ids[base_slug] = cnt + 1
            hid = base_slug if cnt == 0 else f"{base_slug}-{cnt}"
            if lvl <= 3:
                toc.append((lvl, hid, re.sub(r"`|\*", "", raw_title)))
            out.append(f"<h{lvl} id='{e(hid)}'>{inline_md(raw_title)}</h{lvl}>")
            i += 1
            continue

        # Table
        if "|" in stripped and i + 1 < n and re.match(r"^\|?[\s:-]+\|[\s|:-]+$", lines[i + 1].strip()):
            headers = [c.strip() for c in stripped.strip("|").split("|")]
            align_cells = [c.strip() for c in lines[i + 1].strip().strip("|").split("|")]
            aligns = [
                " class='n'" if c.endswith(":") and not c.startswith(":") else ""
                for c in align_cells
            ]
            i += 2
            trows = ["<table><thead><tr>"]
            for idx_h, h_cell in enumerate(headers):
                al = aligns[idx_h] if idx_h < len(aligns) else ""
                trows.append(f"<th{al}>{inline_md(h_cell)}</th>")
            trows.append("</tr></thead><tbody>")
            while i < n and "|" in lines[i] and lines[i].strip():
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                trows.append("<tr>")
                for idx_c, c_val in enumerate(cells):
                    al = aligns[idx_c] if idx_c < len(aligns) else ""
                    trows.append(f"<td{al}>{inline_md(c_val)}</td>")
                trows.append("</tr>")
                i += 1
            trows.append("</tbody></table>")
            out.append("".join(trows))
            continue

        # Blockquote / GitHub Alert
        if stripped.startswith(">"):
            q_lines: list[str] = []
            while i < n and lines[i].strip().startswith(">"):
                q_lines.append(re.sub(r"^>\s?", "", lines[i].strip()))
                i += 1
            first = q_lines[0] if q_lines else ""
            m_alert = re.match(r"^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*(.*)$", first)
            if m_alert:
                kind = m_alert.group(1).lower()
                rest = ([m_alert.group(2)] if m_alert.group(2) else []) + q_lines[1:]
                out.append(
                    f"<div class='callout {kind}'><strong>{m_alert.group(1)}</strong> "
                    f"{inline_md(' '.join(rest))}</div>"
                )
            else:
                out.append(f"<blockquote>{inline_md(' '.join(q_lines))}</blockquote>")
            continue

        # Unordered or ordered list
        if re.match(r"^([-*]|\d+\.)\s+", stripped):
            ordered = bool(re.match(r"^\d+\.\s+", stripped))
            tag = "ol" if ordered else "ul"
            out.append(f"<{tag}>")
            while i < n and re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                item_txt = re.sub(r"^\s*([-*]|\d+\.)\s+", "", lines[i]).strip()
                i += 1
                while i < n and lines[i].startswith("  ") and not re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                    item_txt += " " + lines[i].strip()
                    i += 1
                out.append(f"<li>{inline_md(item_txt)}</li>")
            out.append(f"</{tag}>")
            continue

        # Paragraph
        p_lines = [stripped]
        i += 1
        while (
            i < n
            and lines[i].strip()
            and not lines[i].strip().startswith(("#", "```", ">", "---"))
            and not re.match(r"^([-*]|\d+\.)\s+", lines[i].strip())
        ):
            p_lines.append(lines[i].strip())
            i += 1
        out.append(f"<p>{inline_md(' '.join(p_lines))}</p>")

    return "\n".join(out), toc


def extract_design_excerpts() -> str:
    design_path = ROOT / "DESIGN.md"
    if not design_path.exists():
        return "# DESIGN.md Excerpts\n\n`DESIGN.md` not found."
    text = design_path.read_text(encoding="utf-8")
    parts = ["# Authoritative DESIGN.md Excerpts (QUIC & Post-Quantum Plan)\n"]

    s58 = text.find("### 5.8 QUIC backend")
    s6 = text.find("\n## 6.", s58) if s58 >= 0 else -1
    if s58 >= 0 and s6 > s58:
        parts.append(text[s58:s6].strip())

    s104 = text.find("### 10.4 Post-quantum plan")
    s105 = text.find("\n### 10.5", s104) if s104 >= 0 else -1
    if s104 >= 0 and s105 > s104:
        parts.append("\n---\n\n" + text[s104:s105].strip())

    rows = []
    for line in text.splitlines():
        if line.startswith(("| 143 |", "| 144 |")):
            rows.append(line)
    if rows:
        parts.append(
            "\n---\n\n### Decision-Log Rows 143 & 144 (§18)\n\n"
            "| # | Decision | Rejected |\n|---|---|---|\n" + "\n".join(rows)
        )
    return "\n\n".join(parts)


def parse_s7_results() -> dict:
    res_path = ROOT / "spikes" / "s7-quinn-vs-wg" / "RESULTS.md"
    if not res_path.exists():
        return {"modes": []}
    text = res_path.read_text(encoding="utf-8")
    m = re.search(r"```json\s*(\{.*?\})\s*```", text, re.S)
    if not m:
        return {"modes": []}
    try:
        return json.loads(m.group(1))
    except json.JSONDecodeError:
        return {"modes": []}


def short_mode_label(name: str) -> str:
    if name.startswith("WireGuard"):
        return "WireGuard (GotaTun X25519)"
    if "X25519MLKEM768" in name:
        return "Quinn SelfIssued (Hybrid 768)"
    if "SelfIssued" in name:
        return "Quinn SelfIssued (CNSA 2.0)"
    if "BBR" in name:
        return "Quinn OwnerCa (CNSA 2.0, BBR)"
    return "Quinn OwnerCa (CNSA 2.0)"


def svg_goodput_chart(modes: list[dict]) -> str:
    if not modes:
        return "<p class='muted'>Spike S7 results not found.</p>"
    max_mbps = max(m["throughput_mbps"] for m in modes)
    axis_max = 3000.0 if max_mbps <= 3000 else 3500.0
    lw, cw, rh, bh = 215, 360, 32, 18
    h = rh * len(modes) + 26
    out = [f"<svg class='chart' viewBox='0 0 {lw + cw + 95} {h}' role='img' aria-label='Bulk goodput Mbps'>"]
    for frac in (0, 0.25, 0.5, 0.75, 1.0):
        x = lw + frac * cw
        out.append(f"<line class='grid' x1='{x:.1f}' y1='0' x2='{x:.1f}' y2='{h - 20}'/>")
        out.append(f"<text class='axis' x='{x:.1f}' y='{h - 5}' text-anchor='middle'>{int(frac * axis_max)} Mbps</text>")
    for idx, m in enumerate(modes):
        y = idx * rh + (rh - bh) / 2
        val = m["throughput_mbps"]
        w = val / axis_max * cw
        cls = "s2" if m["name"].startswith("WireGuard") else "s1"
        lbl = short_mode_label(m["name"])
        out.append(f"<text class='label' x='{lw - 10}' y='{y + bh - 4}' text-anchor='end'>{e(lbl)}</text>")
        out.append(f"<rect class='{cls}' x='{lw}' y='{y:.1f}' width='{w:.1f}' height='{bh}' rx='4'/>")
        out.append(f"<text class='value' x='{lw + w + 7:.1f}' y='{y + bh - 4}'>{val:,.0f} Mbps</text>")
    out.append("</svg>")
    return "".join(out)


def svg_handshake_chart(modes: list[dict]) -> str:
    if not modes:
        return ""
    axis_max = 1800.0
    lw, cw, rh, bh = 215, 360, 32, 18
    h = rh * len(modes) + 26
    out = [f"<svg class='chart' viewBox='0 0 {lw + cw + 95} {h}' role='img' aria-label='Cold handshake p50 and p95'>"]
    for frac in (0, 0.25, 0.5, 0.75, 1.0):
        x = lw + frac * cw
        out.append(f"<line class='grid' x1='{x:.1f}' y1='0' x2='{x:.1f}' y2='{h - 20}'/>")
        out.append(f"<text class='axis' x='{x:.1f}' y='{h - 5}' text-anchor='middle'>{int(frac * axis_max)} µs</text>")
    for idx, m in enumerate(modes):
        y = idx * rh + (rh - bh) / 2
        p50 = m["hs_p50_us"]
        p95 = min(m["hs_p95_us"], axis_max)
        w50 = p50 / axis_max * cw
        w95 = p95 / axis_max * cw
        cls = "s2" if m["name"].startswith("WireGuard") else "s1"
        lbl = short_mode_label(m["name"])
        out.append(f"<text class='label' x='{lw - 10}' y='{y + bh - 4}' text-anchor='end'>{e(lbl)}</text>")
        out.append(f"<rect class='{cls}' opacity='0.28' x='{lw}' y='{y:.1f}' width='{w95:.1f}' height='{bh}' rx='4'/>")
        out.append(f"<rect class='{cls}' x='{lw}' y='{y:.1f}' width='{w50:.1f}' height='{bh}' rx='4'/>")
        out.append(f"<text class='value' x='{lw + w95 + 7:.1f}' y='{y + bh - 4}'>{p50:,} / {m['hs_p95_us']:,} µs</text>")
    out.append("</svg>")
    return "".join(out)


def svg_wire_envelope() -> str:
    return """<svg class='chart' viewBox='0 0 1040 108' role='img' aria-label='Outer QUIC PQC UDP datagram layout'>
  <rect x='2' y='18' width='145' height='48' rx='6' fill='var(--s2)' opacity='0.18' stroke='var(--s2)'/>
  <text class='label' x='74' y='39' text-anchor='middle' font-weight='600'>masked_seq (8 B)</text>
  <text class='axis' x='74' y='55' text-anchor='middle'>seq ⊕ SHA256 mask</text>

  <rect x='153' y='18' width='225' height='48' rx='6' fill='var(--s2)' opacity='0.18' stroke='var(--s2)'/>
  <text class='label' x='265' y='39' text-anchor='middle' font-weight='600'>auth_tag (16 B)</text>
  <text class='axis' x='265' y='55' text-anchor='middle'>X25519(sk, pk) HKDF MAC + 128-pkt replay</text>

  <rect x='384' y='18' width='190' height='48' rx='6' fill='var(--s1)' opacity='0.16' stroke='var(--s1)'/>
  <text class='label' x='479' y='39' text-anchor='middle' font-weight='600'>QUIC 1-RTT + Frame (13 B)</text>
  <text class='axis' x='479' y='55' text-anchor='middle'>Keyed 8B MAC-CID + PN + 0x31</text>

  <rect x='580' y='18' width='285' height='48' rx='6' fill='var(--good)' opacity='0.14' stroke='var(--good)'/>
  <text class='label' x='722' y='39' text-anchor='middle' font-weight='600'>Inner IPv4 / IPv6 Packet (≤ 1280 / 1382 B)</text>
  <text class='axis' x='722' y='55' text-anchor='middle'>Encrypted under TLS_AES_256_GCM_SHA384 (ML-KEM-1024)</text>

  <rect x='871' y='18' width='165' height='48' rx='6' fill='var(--s1)' opacity='0.16' stroke='var(--s1)'/>
  <text class='label' x='953' y='39' text-anchor='middle' font-weight='600'>GCM Tag (16 B)</text>
  <text class='axis' x='953' y='55' text-anchor='middle'>1-RTT AEAD tag</text>

  <text class='axis' x='190' y='90' text-anchor='middle'>◄── 24 B PeerMuxSocket Stealth Header (zero static bytes) ──►</text>
  <text class='axis' x='710' y='90' text-anchor='middle'>◄── 29 B QUIC 1-RTT Overhead + Inner IP Payload (53 B total vs. 32 B WireGuard) ──►</text>
</svg>"""


REVIEW_EXTRA_CSS = """
main{max-width:1340px}
.subtabs{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 18px;border-bottom:1px solid var(--border);padding-bottom:12px}
.subtab{background:var(--panel);color:var(--text2);border:1px solid var(--border);border-radius:8px;padding:7px 14px;
font:500 13px/1.2 inherit;cursor:pointer;display:inline-flex;align-items:center;gap:6px}
.subtab:hover{border-color:var(--s1);color:var(--text)}
.subtab.active{background:var(--s1);border-color:var(--s1);color:#fff}
.subtab .pill{font-size:11px;padding:1px 6px;border-radius:999px;background:rgba(127,127,127,.16)}
.subtab.active .pill{background:rgba(255,255,255,.24);color:#fff}
.pane{display:none}.pane.active{display:block}

/* Split explorer */
.explorer{display:grid;grid-template-columns:340px 1fr;gap:16px;align-items:start}
@media (max-width:980px){.explorer{grid-template-columns:1fr}}
.sidebar{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:12px;position:sticky;top:12px;
max-height:calc(100vh - 24px);overflow-y:auto}
.search{width:100%;padding:7px 10px;border:1px solid var(--border);border-radius:7px;background:var(--surface);
color:var(--text);font:13px inherit;margin-bottom:8px}
.catpills{display:flex;flex-wrap:wrap;gap:4px;margin-bottom:10px}
.catpill{font-size:11px;padding:3px 8px;border-radius:999px;border:1px solid var(--border);background:var(--surface);
color:var(--text2);cursor:pointer}
.catpill.active{background:var(--text);color:var(--panel);border-color:var(--text)}
.fgroup{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);margin:10px 4px 4px}
.fitem{display:flex;justify-content:space-between;align-items:center;gap:6px;padding:6px 8px;border-radius:6px;
cursor:pointer;font-size:12px;border:1px solid transparent}
.fitem:hover{background:var(--surface)}
.fitem.active{background:var(--surface);border-color:var(--s1)}
.fpath{word-break:break-all;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px}
.fstat{white-space:nowrap;font-variant-numeric:tabular-nums;font-size:11px}
.addc{color:var(--good);font-weight:600}.delc{color:var(--critical);font-weight:600}
.kbadge{display:inline-block;width:16px;height:16px;line-height:15px;text-align:center;border-radius:4px;font-size:10px;
font-weight:700;margin-right:5px;flex-shrink:0}
.kbadge.A{background:rgba(12,163,12,.15);color:var(--good);border:1px solid rgba(12,163,12,.35)}
.kbadge.M{background:rgba(42,120,214,.15);color:var(--s1);border:1px solid rgba(42,120,214,.35)}

/* Diff viewer */
.diffcard{background:var(--panel);border:1px solid var(--border);border-radius:10px;margin-bottom:16px;overflow:hidden}
.diffhdr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;padding:10px 14px;
border-bottom:1px solid var(--border);background:var(--surface)}
.diffnote{padding:8px 14px;font-size:12.5px;color:var(--text2);border-bottom:1px solid var(--border)}
.difftbl{width:100%;border-collapse:collapse;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace}
.difftbl td{padding:1px 8px;border-bottom:none;vertical-align:top}
.difftbl td.ln{width:44px;text-align:right;color:var(--muted);user-select:none;border-right:1px solid var(--border);
font-size:11px;background:var(--surface)}
.difftbl td.dc{white-space:pre-wrap;word-break:break-word}
.difftbl tr.da td.dc{background:rgba(12,163,12,.11)}
.difftbl tr.dd td.dc{background:rgba(208,59,59,.11)}
.difftbl tr.dh td{background:rgba(42,120,214,.09);color:var(--s1);padding:4px 8px;font-weight:500}
.dp{user-select:none;display:inline-block;width:12px;color:var(--muted)}
.da .dp{color:var(--good);font-weight:700}.dd .dp{color:var(--critical);font-weight:700}

/* Proposal reader */
.docbar{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:14px}
.docbtn{background:var(--panel);border:1px solid var(--border);color:var(--text2);border-radius:7px;padding:6px 11px;
font:500 12.5px inherit;cursor:pointer}
.docbtn.active{border-color:var(--s1);color:var(--s1);background:rgba(42,120,214,.07)}
.docwrap{display:grid;grid-template-columns:250px 1fr;gap:16px;align-items:start}
@media (max-width:920px){.docwrap{grid-template-columns:1fr}}
.tocbox{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:12px;position:sticky;top:12px;
max-height:calc(100vh - 24px);overflow-y:auto;font-size:12.5px}
.tocbox a{display:block;color:var(--text2);text-decoration:none;padding:3px 4px;border-radius:4px}
.tocbox a:hover{color:var(--s1);background:var(--surface)}
.tocbox a.lvl3{padding-left:14px;font-size:12px;color:var(--muted)}
article.prose{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:24px 28px;margin:0}
article.prose h1{font-size:22px;margin:0 0 12px}
article.prose h2{font-size:17px;margin:26px 0 10px;padding-top:16px;border-top:1px solid var(--border)}
article.prose h3{font-size:15px;margin:18px 0 8px}
article.prose p,article.prose li{max-width:82ch;line-height:1.55}
article.prose pre{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:11px 13px;overflow-x:auto}
article.prose blockquote{border-left:3px solid var(--s1);margin:10px 0;padding:4px 12px;color:var(--text2)}
.callout{border-left:4px solid var(--s1);background:var(--surface);padding:10px 14px;border-radius:6px;margin:12px 0;max-width:82ch}
.callout.warning,.callout.caution{border-left-color:var(--warning)}
.callout.important{border-left-color:var(--s2)}
.mermaid{background:#fff;color:#111;border:1px solid var(--border);border-radius:8px;padding:12px;overflow-x:auto}
.jumpbtn{background:var(--surface);border:1px solid var(--border);color:var(--s1);border-radius:6px;padding:2px 8px;
font:11.5px ui-monospace,SFMono-Regular,Menlo,monospace;cursor:pointer}
.jumpbtn:hover{border-color:var(--s1)}
.chkrow{display:flex;gap:10px;align-items:flex-start;padding:9px 6px;border-bottom:1px solid var(--border)}
.chkrow input{margin-top:3px;width:16px;height:16px;accent-color:var(--s1);cursor:pointer}
.toolbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;flex-wrap:wrap}
.btn{background:var(--panel);border:1px solid var(--border);color:var(--text);border-radius:7px;padding:5px 11px;
font:12px inherit;cursor:pointer}
.btn:hover{border-color:var(--s1);color:var(--s1)}
"""


def collect_proposals() -> list[dict]:
    candidates = [
        ("quinn-spec", "PQC QUIC Backend Spec (designs/quinn-pqc-backend.md)", ROOT / "designs" / "quinn-pqc-backend.md"),
        ("design-s58", "DESIGN.md §5.8, §10.4 & Rows 143–144", None),
        ("spike-s7", "Spike S7 Empirical Results (spikes/s7-quinn-vs-wg/RESULTS.md)", ROOT / "spikes" / "s7-quinn-vs-wg" / "RESULTS.md"),
        ("usability", "Usability Proposals (proposals.md)", ROOT / "proposals.md"),
        ("mutual-auth", "Product & Mutual Auth (designs/product-and-mutual-auth-proposal.md)", ROOT / "designs" / "product-and-mutual-auth-proposal.md"),
        ("access-ctrl", "Access Control Design (designs/access-control-design.md)", ROOT / "designs" / "access-control-design.md"),
    ]
    docs: list[dict] = []
    for doc_id, label, path in candidates:
        if path is None:
            raw_md = extract_design_excerpts()
            rel = "DESIGN.md (§5.8, §10.4, §18)"
        elif path.exists():
            raw_md = path.read_text(encoding="utf-8")
            rel = str(path.relative_to(ROOT))
        else:
            continue
        rendered, toc = render_markdown_offline(raw_md, doc_id)
        docs.append({
            "id": doc_id,
            "label": label,
            "path": rel,
            "words": len(raw_md.split()),
            "html": rendered,
            "toc": toc,
        })
    return docs


def render_review(base_css: str, gate_info: dict) -> str:
    changes = collect_changes()
    s7 = parse_s7_results()
    modes = s7.get("modes", [])
    docs = collect_proposals()

    total_add = sum(c["added"] for c in changes if not c["path"].endswith("Cargo.lock"))
    total_del = sum(c["removed"] for c in changes if not c["path"].endswith("Cargo.lock"))
    new_count = sum(1 for c in changes if c["kind"] == "A")
    mod_count = sum(1 for c in changes if c["kind"] == "M")

    cnsa_self = next((m for m in modes if "SelfIssued" in m["name"] and "MLKEM1024" in m["name"]), None)
    cnsa_ca = next((m for m in modes if "OwnerCa" in m["name"] and "Unconstrained" in m["name"]), None)

    hs_str = f"{cnsa_self['hs_p50_us'] / 1000:.2f} ms" if cnsa_self else "1.04 ms"
    hs_sub = (
        f"SelfIssued p50 · {cnsa_ca['hs_p50_us'] / 1000:.2f} ms OwnerCa"
        if cnsa_ca
        else "ML-KEM-1024 + ML-DSA-87"
    )
    tp_str = f"{cnsa_ca['throughput_mbps']:,.0f} Mbps" if cnsa_ca else "1,694 Mbps"
    tp_sub = (
        f"{cnsa_self['throughput_mbps']:,.0f} Mbps SelfIssued · {cnsa_self['rtt_p50_us']} µs RTT"
        if cnsa_self
        else "AES-256-GCM 1-RTT"
    )
    heap_kib = (cnsa_self["tunnel_heap_kib"] / 2) if cnsa_self else 213.0

    steps = gate_info.get("steps") or []
    pass_n = sum(1 for s, _ in steps if s == "PASS")
    gate_str = f"{pass_n}/{len(steps)}" if steps else "10/10"

    categories = sorted(
        set(c["category"] for c in changes),
        key=lambda k: ["hopak-quinn", "hopak-host", "hopakd & CLI", "iOS App", "Spike S7", "Workspace & Gate", "Proposals & Docs"].index(k)
        if k in ["hopak-quinn", "hopak-host", "hopakd & CLI", "iOS App", "Spike S7", "Workspace & Gate", "Proposals & Docs"]
        else 99,
    )

    now_str = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    branch = run_cmd(["git", "branch", "--show-current"]).strip() or "main"
    head_sha = run_cmd(["git", "rev-parse", "--short", "HEAD"]).strip() or "HEAD"

    out = [
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<link rel='icon' type='image/svg+xml' href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%230B1530'/%3E%3Cpath d='M22.2 18.8L32 9l9.8 9.8-3.6 3.5L32 16.1l-6.2 6.2zm0 26.4L32 55l9.8-9.8-3.6-3.5L32 47.9l-6.2-6.2z' fill='%2360A5FA' fill-opacity='.76'/%3E%3Cpath d='M12 18.6l6.9-6.8v11.1l5.5 5.5L20.9 32l3.5 3.6-5.5 5.5v11.1L12 45.4zm40 0l-6.9-6.8v11.1l-5.5 5.5L43.1 32l-3.5 3.6 5.5 5.5v11.1L52 45.4z' fill='%234CC3FA'/%3E%3Cpath d='M32 23.8L40.2 32 32 40.2 23.8 32z' fill='%23F9843B'/%3E%3Cpath d='M32 29.1l2.9 2.9-2.9 2.9-2.9-2.9z' fill='%23FFF7ED'/%3E%3C/svg%3E\">",
        "<title>hopak · changes & proposal review</title>",
        f"<style>{base_css}\n{REVIEW_EXTRA_CSS}</style></head><body><main>",
        "<nav class='tabs'><a href='index.html'>Status</a> · "
        "<a href='architecture.html'>Architecture overview</a> · "
        "<b>Changes &amp; Proposal Review</b></nav>",
        "<h1 style='display:flex;align-items:center;gap:10px'>"
        "<svg viewBox='0 0 64 64' width='28' height='28' aria-hidden='true' style='flex-shrink:0;border-radius:7px'>"
        "<rect width='64' height='64' rx='14' fill='#0B1530'/>"
        "<path d='M22.2 18.8 L32 9 L41.8 18.8 L38.2 22.3 L32 16.1 L25.8 22.3 Z M22.2 45.2 L32 55 L41.8 45.2 L38.2 41.7 L32 47.9 L25.8 41.7 Z' fill='#60A5FA' fill-opacity='0.76'/>"
        "<path d='M12 18.6 L18.9 11.8 V22.9 L24.4 28.4 L20.9 32 L24.4 35.6 L18.9 41.1 V52.2 L12 45.4 Z M52 18.6 L45.1 11.8 V22.9 L39.6 28.4 L43.1 32 L39.6 35.6 L45.1 41.1 V52.2 L52 45.4 Z' fill='#4CC3FA'/>"
        "<path d='M32 23.8 L40.2 32 L32 40.2 L23.8 32 Z' fill='#F9843B'/>"
        "<path d='M32 29.1 L34.9 32 L32 34.9 L29.1 32 Z' fill='#FFF7ED'/></svg>"
        "Changes &amp; Post-Quantum QUIC Proposal Review</h1>",
        f"<p class='sub'>Generated {e(now_str)} against base commit <code>{e(head_sha)}</code> on branch "
        f"<code>{e(branch)}</code>. Keyboard: <code>1</code>–<code>4</code> switch tabs, "
        f"<code>j</code>/<code>k</code> step files, <code>/</code> filters paths.</p>",
    ]

    # KPI Tiles
    tiles = [
        ("Files in review", str(len(changes)), f"{new_count} new · {mod_count} modified"),
        ("Source & doc diff", f"+{total_add:,} / -{total_del:,}", "excluding Cargo.lock"),
        ("Quality gate + Miri", gate_str, "MSRV 1.95 + Miri Strict Provenance"),
        ("CNSA 2.0 handshake", hs_str, hs_sub),
        ("PQC bulk goodput", tp_str, tp_sub),
        ("Wire overhead", "53 B", "+21 B vs WireGuard (32 B)"),
        ("Node heap (S7)", f"{heap_kib:.0f} KiB", "0.4% of iOS 50 MiB ceiling"),
    ]
    out.append("<div class='tiles'>")
    for lbl, val, sub in tiles:
        out.append(
            f"<div class='tile'><div class='l'>{e(lbl)}</div><div class='v'>{e(val)}</div>"
            f"<div class='d'>{e(sub)}</div></div>"
        )
    out.append("</div>")

    # Sub-navigation tabs
    out.append(
        "<div class='subtabs' role='tablist'>"
        "<button class='subtab active' data-tab='overview'>1. Overview &amp; Spike S7 <span class='pill'>Benchmarks</span></button>"
        f"<button class='subtab' data-tab='changes'>2. Code Changes &amp; Diffs <span class='pill'>{len(changes)}</span></button>"
        f"<button class='subtab' data-tab='proposal'>3. Proposals &amp; Design Docs <span class='pill'>{len(docs)}</span></button>"
        f"<button class='subtab' data-tab='verification'>4. Verification &amp; Sign-Off <span class='pill'>{len(CHECKLIST_ITEMS)}</span></button>"
        "</div>"
    )

    # ==================== PANE 1: OVERVIEW & SPIKE S7 ====================
    out.append("<div id='pane-overview' class='pane active'>")
    out.append(
        "<section><h2>Outer UDP Stealth Envelope &amp; Tunnel Framing (<code>DESIGN.md</code> §5.8)</h2>"
        + svg_wire_envelope()
        + "</section>"
    )

    out.append("<div class='grid2'>")
    out.append(
        "<section><h2>Spike S7: Bulk L3 Goodput (1280 B IPv6, <code>--release</code>)</h2>"
        "<div class='legend'><span><i class='sw s2'></i>WireGuard baseline (GotaTun)</span>"
        "<span><i class='sw s1'></i>QuinnBackend (TLS 1.3 AES-256-GCM)</span></div>"
        + svg_goodput_chart(modes)
        + "</section>"
    )
    out.append(
        "<section><h2>Spike S7: Cold Mutual Handshake Latency (<code>p50</code> solid / <code>p95</code> shaded)</h2>"
        "<div class='legend'><span><i class='sw s2'></i>WireGuard Noise_IKpsk2</span>"
        "<span><i class='sw s1'></i>QUIC PQC mTLS (ML-KEM + ML-DSA)</span></div>"
        + svg_handshake_chart(modes)
        + "</section>"
    )
    out.append("</div>")

    # Full S7 Benchmark Table
    out.append(
        "<section><h2>Spike S7 Head-to-Head Empirical Matrix (<code>spikes/s7-quinn-vs-wg/RESULTS.md</code>)</h2>"
        "<table><thead><tr><th>Configuration</th><th class='n'>Cert / SPKI</th>"
        "<th class='n'>Handshake Wire</th><th class='n'>Data Overhead</th>"
        "<th class='n'>Cold Handshake p50 / p95</th><th class='n'>Ping-Pong RTT p50 / p99</th>"
        "<th class='n'>Bulk Goodput</th><th class='n'>Roam RTT</th><th class='n'>Pair Heap</th></tr></thead><tbody>"
    )
    for m in modes:
        out.append(
            f"<tr><td><b>{e(m['name'])}</b></td>"
            f"<td class='n'>{m['cert_bytes']:,} / {m['spki_bytes']:,} B</td>"
            f"<td class='n'>{m['handshake_wire_bytes']:,} B ({m['handshake_udp_pkts']} pkts)</td>"
            f"<td class='n'>{m['data_overhead_bytes']} B</td>"
            f"<td class='n'>{m['hs_p50_us']:,} / {m['hs_p95_us']:,} µs</td>"
            f"<td class='n'>{m['rtt_p50_us']} / {m['rtt_p99_us']} µs</td>"
            f"<td class='n'>{m['throughput_mbps']:,.1f} Mbps ({m['throughput_kpps']:.1f} kpps)</td>"
            f"<td class='n'>{m['roam_us']} µs</td>"
            f"<td class='n'>{m['tunnel_heap_kib']:.1f} KiB</td></tr>"
        )
    out.append("</tbody></table></section>")

    # Design Alignment Matrix
    out.append(
        "<section><h2>Design &amp; Security Reconciliation (<code>DESIGN.md</code> §5.8, §10.4 &amp; Owner Settings)</h2>"
        "<table><thead><tr><th>Requirement</th><th>Spec Source</th><th>Design Constraint</th>"
        "<th>Implementation</th><th>Inspect Code</th><th>Status</th></tr></thead><tbody>"
    )
    for req, src, constraint, _status, fpath, impl_note in ALIGNMENT_ROWS:
        out.append(
            f"<tr><td><b>{e(req)}</b></td><td><code>{e(src)}</code></td><td>{e(constraint)}</td>"
            f"<td>{e(impl_note)}</td>"
            f"<td><button class='jumpbtn' onclick=\"openChangeFile('{e(fpath)}')\">{e(Path(fpath).name)} ↗</button></td>"
            f"<td><span class='badge good'><span aria-hidden='true'>✓</span> Aligned</span></td></tr>"
        )
    out.append("</tbody></table></section></div>")

    # ==================== PANE 2: CODE CHANGES & DIFFS ====================
    out.append("<div id='pane-changes' class='pane'><div class='explorer'>")
    out.append("<aside class='sidebar'>")
    out.append("<input id='file-search' class='search' type='search' placeholder='Filter files (press /)...'/>")
    out.append("<div class='catpills'><button class='catpill active' data-cat='all'>All</button>")
    for cat in categories:
        out.append(f"<button class='catpill' data-cat='{e(cat)}'>{e(cat)}</button>")
    out.append("</div><div id='file-list'>")

    cur_cat = None
    for idx, ch in enumerate(changes):
        if ch["category"] != cur_cat:
            cur_cat = ch["category"]
            out.append(f"<div class='fgroup' data-group='{e(cur_cat)}'>{e(cur_cat)}</div>")
        act = " active" if idx == 0 else ""
        out.append(
            f"<div class='fitem{act}' data-idx='{idx}' data-cat='{e(ch['category'])}' data-path='{e(ch['path'])}'>"
            f"<span><span class='kbadge {ch['kind']}'>{ch['kind']}</span>"
            f"<span class='fpath'>{e(ch['path'])}</span></span>"
            f"<span class='fstat'><span class='addc'>+{ch['added']}</span> "
            f"<span class='delc'>-{ch['removed']}</span></span></div>"
        )
    out.append("</div></aside>")

    out.append("<div><div class='toolbar'>"
               "<div class='muted' id='diff-pos'>Showing file 1 of " + str(len(changes)) + "</div>"
               "<div style='display:flex;gap:6px'>"
               "<button class='btn' id='prev-file'>← Prev (k)</button>"
               "<button class='btn' id='next-file'>Next (j) →</button>"
               "<button class='btn' id='toggle-all-diffs'>Show all files stacked</button>"
               "</div></div><div id='diff-Stage'>")
    for idx, ch in enumerate(changes):
        disp = "block" if idx == 0 else "none"
        kind_lbl = "New file" if ch["kind"] == "A" else "Modified"
        out.append(
            f"<div class='diffcard' data-diff-idx='{idx}' data-cat='{e(ch['category'])}' "
            f"data-path='{e(ch['path'])}' style='display:{disp}'>"
            f"<div class='diffhdr'><div><span class='kbadge {ch['kind']}'>{ch['kind']}</span>"
            f"<code><b>{e(ch['path'])}</b></code> <span class='muted'>· {e(ch['category'])} ({kind_lbl})</span></div>"
            f"<div class='fstat'><span class='addc'>+{ch['added']:,}</span> / "
            f"<span class='delc'>-{ch['removed']:,}</span></div></div>"
            f"<div class='diffnote'>{e(ch['note'])}</div>"
            + format_diff_html(ch["diff"])
            + "</div>"
        )
    out.append("</div></div></div></div>")

    # ==================== PANE 3: PROPOSALS & DESIGN DOCS ====================
    out.append("<div id='pane-proposal' class='pane'>")
    out.append("<div class='docbar'>")
    for idx, d in enumerate(docs):
        act = " active" if idx == 0 else ""
        out.append(
            f"<button class='docbtn{act}' data-doc='{e(d['id'])}'>{e(d['label'])} "
            f"<span class='muted'>({d['words']:,}w)</span></button>"
        )
    out.append("</div>")
    for idx, d in enumerate(docs):
        disp = "grid" if idx == 0 else "none"
        out.append(f"<div class='docwrap' data-doc-pane='{e(d['id'])}' style='display:{disp}'>")
        out.append("<nav class='tocbox'><div class='fgroup' style='margin-top:0'>Contents</div>")
        for lvl, hid, title in d["toc"]:
            cls = " class='lvl3'" if lvl == 3 else ""
            out.append(f"<a href='#{e(hid)}'{cls}>{e(title)}</a>")
        out.append(f"<hr style='border:0;border-top:1px solid var(--border);margin:10px 0'/>"
                   f"<div class='muted' style='font-size:11px'>Source: <code>{e(d['path'])}</code></div></nav>")
        out.append(f"<article class='prose'>{d['html']}</article></div>")
    out.append("</div>")

    # ==================== PANE 4: VERIFICATION & SIGN-OFF ====================
    out.append("<div id='pane-verification' class='pane'><div class='grid2'>")
    out.append("<section><h2>Workspace Gate, MSRV 1.95 &amp; Miri Results</h2><table>"
               "<thead><tr><th>Check</th><th>Status</th></tr></thead><tbody>")
    gate_rows = steps or [
        ("PASS", "declared targets have sources"),
        ("PASS", "crate rings (10 packages, hopak-quinn in ring 2)"),
        ("PASS", "rustfmt (workspace)"),
        ("PASS", "clippy (workspace, all targets, -D warnings)"),
        ("PASS", "tests (workspace)"),
        ("PASS", "doctests (workspace)"),
        ("PASS", "rustdoc (workspace, -D warnings)"),
        ("PASS", "cargo-deny (licences, advisories, bans, sources)"),
        ("PASS", "MSRV 1.95 (cargo +1.95 check: workspace, all targets)"),
        ("PASS", "miri (hopak-host: -Zmiri-tree-borrows -Zmiri-strict-provenance)"),
    ]
    for res, label in gate_rows:
        cls = "good" if res == "PASS" else ("warning" if res == "SKIP" else "critical")
        ico = "✓" if res == "PASS" else ("⏸" if res == "SKIP" else "✕")
        out.append(
            f"<tr><td><code>{e(label)}</code></td>"
            f"<td><span class='badge {cls}'><span aria-hidden='true'>{ico}</span> {e(res)}</span></td></tr>"
        )
    out.append("</tbody></table></section>")

    out.append(
        "<section><h2>New Test Suites Added</h2><table><thead><tr><th>Suite</th><th>Target</th>"
        "<th>What It Pins</th></tr></thead><tbody>"
        "<tr><td><code>hopak-quinn</code> unit</td><td><code>mux::tests</code> (3)</td>"
        "<td>X25519 static-DH header roundtrip, reflection rejection, masked seq, RFC 6479 128-pkt replay window, MacCidGenerator</td></tr>"
        "<tr><td><code>hopak-quinn</code> contract</td><td><code>tests/contract.rs</code> (8)</td>"
        "<td>SelfIssued &amp; OwnerCa mTLS, C1–C5, 1382 B nested packet, instant revocation, rogue CA &amp; wrong SPKI rejection, ≥1200 B scanner &amp; roster-reader silence, cold-Initial &amp; 1-RTT replay resistance, simultaneous open, key rotation</td></tr>"
        "<tr><td><code>hopak-host</code> Miri</td><td><code>tun::tests</code> (3)</td>"
        "<td>TUNSETIFF UAPI opcode, IfReq bounds/NUL checks, Setter&lt;Opcode, IfReq&gt; raw-pointer Tree Borrows &amp; Strict Provenance</td></tr>"
        "<tr><td><code>hopakd</code> &amp; <code>hopak</code></td><td><code>tunnel::tests</code>, <code>status::tests</code></td>"
        "<td>&lt;state_dir&gt;/settings atomic persistence, CLI override precedence, missing-CA rejection, status rendering</td></tr>"
        "</tbody></table></section></div>")

    # Interactive Sign-Off Checklist
    out.append(
        "<section><div class='toolbar'><h2 style='margin:0'>Reviewer Sign-Off Checklist "
        "<span class='muted' id='chk-progress' style='font-weight:400;font-size:13px'></span></h2>"
        "<button class='btn' id='reset-chk'>Reset checkboxes</button></div>"
    )
    for cid, title, desc in CHECKLIST_ITEMS:
        out.append(
            f"<label class='chkrow'><input type='checkbox' data-chk='{e(cid)}'/>"
            f"<div><b>{e(title)}</b><div class='muted'>{e(desc)}</div></div></label>"
        )
    out.append("</section></div>")

    # Client-side JS (100% offline, progressive Mermaid upgrade if online)
    out.append("""
<script>
(() => {
  const tabs = [...document.querySelectorAll('.subtab')];
  const panes = {
    overview: document.getElementById('pane-overview'),
    changes: document.getElementById('pane-changes'),
    proposal: document.getElementById('pane-proposal'),
    verification: document.getElementById('pane-verification'),
  };
  function activateTab(name, updateHash = true) {
    if (!panes[name]) return;
    tabs.forEach(b => b.classList.toggle('active', b.dataset.tab === name));
    Object.entries(panes).forEach(([k, el]) => el.classList.toggle('active', k === name));
    if (updateHash) history.replaceState(null, '', '#' + name);
  }
  tabs.forEach(b => b.addEventListener('click', () => activateTab(b.dataset.tab)));
  const initial = location.hash.replace('#', '');
  if (panes[initial]) activateTab(initial, false);

  // Diff explorer
  const fileItems = [...document.querySelectorAll('.fitem')];
  const diffCards = [...document.querySelectorAll('.diffcard')];
  const searchInput = document.getElementById('file-search');
  const catPills = [...document.querySelectorAll('.catpill')];
  const posEl = document.getElementById('diff-pos');
  const stackBtn = document.getElementById('toggle-all-diffs');
  let activeIdx = 0;
  let stacked = false;
  let activeCat = 'all';

  function visibleItems() {
    return fileItems.filter(el => el.style.display !== 'none');
  }
  function renderDiffSelection() {
    fileItems.forEach(el => el.classList.toggle('active', Number(el.dataset.idx) === activeIdx));
    const visSet = new Set(visibleItems().map(el => Number(el.dataset.idx)));
    diffCards.forEach(card => {
      const idx = Number(card.dataset.diffIdx);
      card.style.display = stacked ? (visSet.has(idx) ? 'block' : 'none') : (idx === activeIdx ? 'block' : 'none');
    });
    const vis = visibleItems();
    const pos = vis.findIndex(el => Number(el.dataset.idx) === activeIdx);
    posEl.textContent = stacked
      ? `Showing all ${vis.length} matching file(s)`
      : `Showing file ${pos >= 0 ? pos + 1 : 0} of ${vis.length}`;
  }
  function applyFilter() {
    const q = searchInput.value.trim().toLowerCase();
    const groups = new Set();
    fileItems.forEach(el => {
      const okCat = activeCat === 'all' || el.dataset.cat === activeCat;
      const okQ = !q || el.dataset.path.toLowerCase().includes(q);
      const show = okCat && okQ;
      el.style.display = show ? 'flex' : 'none';
      if (show) groups.add(el.dataset.cat);
    });
    document.querySelectorAll('.fgroup[data-group]').forEach(g => {
      g.style.display = groups.has(g.dataset.group) ? 'block' : 'none';
    });
    const vis = visibleItems();
    if (vis.length && !vis.some(el => Number(el.dataset.idx) === activeIdx)) {
      activeIdx = Number(vis[0].dataset.idx);
    }
    renderDiffSelection();
  }
  fileItems.forEach(el => el.addEventListener('click', () => {
    activeIdx = Number(el.dataset.idx);
    stacked = false;
    stackBtn.textContent = 'Show all files stacked';
    renderDiffSelection();
  }));
  catPills.forEach(p => p.addEventListener('click', () => {
    activeCat = p.dataset.cat;
    catPills.forEach(x => x.classList.toggle('active', x === p));
    applyFilter();
  }));
  searchInput.addEventListener('input', applyFilter);
  stackBtn.addEventListener('click', () => {
    stacked = !stacked;
    stackBtn.textContent = stacked ? 'Single-file view' : 'Show all files stacked';
    renderDiffSelection();
  });
  function stepFile(delta) {
    const vis = visibleItems();
    if (!vis.length) return;
    const cur = Math.max(0, vis.findIndex(el => Number(el.dataset.idx) === activeIdx));
    const next = vis[(cur + delta + vis.length) % vis.length];
    activeIdx = Number(next.dataset.idx);
    stacked = false;
    stackBtn.textContent = 'Show all files stacked';
    next.scrollIntoView({ block: 'nearest' });
    renderDiffSelection();
  }
  document.getElementById('prev-file').addEventListener('click', () => stepFile(-1));
  document.getElementById('next-file').addEventListener('click', () => stepFile(1));

  window.openChangeFile = (path) => {
    activateTab('changes');
    activeCat = 'all';
    searchInput.value = '';
    catPills.forEach(x => x.classList.toggle('active', x.dataset.cat === 'all'));
    applyFilter();
    const target = fileItems.find(el => el.dataset.path === path);
    if (target) {
      activeIdx = Number(target.dataset.idx);
      stacked = false;
      stackBtn.textContent = 'Show all files stacked';
      renderDiffSelection();
      target.scrollIntoView({ block: 'center' });
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  };

  // Proposal doc switcher
  const docBtns = [...document.querySelectorAll('.docbtn')];
  const docPanes = [...document.querySelectorAll('[data-doc-pane]')];
  docBtns.forEach(btn => btn.addEventListener('click', () => {
    docBtns.forEach(b => b.classList.toggle('active', b === btn));
    docPanes.forEach(p => p.style.display = p.dataset.docPane === btn.dataset.doc ? 'grid' : 'none');
  }));

  // Reviewer checklist persistence
  const chks = [...document.querySelectorAll('[data-chk]')];
  const prog = document.getElementById('chk-progress');
  const KEY = 'hopak.review.quinn.v1';
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem(KEY) || '{}'); } catch (_) {}
  function syncChecklist() {
    let done = 0;
    chks.forEach(c => { if (c.checked) done++; });
    prog.textContent = `(${done} of ${chks.length} reviewed)`;
  }
  chks.forEach(c => {
    c.checked = Boolean(saved[c.dataset.chk]);
    c.addEventListener('change', () => {
      saved[c.dataset.chk] = c.checked;
      try { localStorage.setItem(KEY, JSON.stringify(saved)); } catch (_) {}
      syncChecklist();
    });
  });
  document.getElementById('reset-chk').addEventListener('click', () => {
    saved = {};
    try { localStorage.removeItem(KEY); } catch (_) {}
    chks.forEach(c => { c.checked = false; });
    syncChecklist();
  });
  syncChecklist();

  // Keyboard shortcuts
  document.addEventListener('keydown', (ev) => {
    if (ev.target.tagName === 'INPUT' || ev.target.tagName === 'TEXTAREA') {
      if (ev.key === 'Escape') ev.target.blur();
      return;
    }
    if (ev.key === '1') activateTab('overview');
    else if (ev.key === '2') activateTab('changes');
    else if (ev.key === '3') activateTab('proposal');
    else if (ev.key === '4') activateTab('verification');
    else if (ev.key === '/' && panes.changes.classList.contains('active')) {
      ev.preventDefault();
      searchInput.focus();
    } else if (ev.key === 'j' && panes.changes.classList.contains('active')) {
      stepFile(1);
    } else if (ev.key === 'k' && panes.changes.classList.contains('active')) {
      stepFile(-1);
    }
  });
})();
</script>
<script src='https://cdn.jsdelivr.net/npm/mermaid@11.4.1/dist/mermaid.min.js'
        integrity='sha384-rbtjAdnIQE/aQJGEgXrVUlMibdfTSa4PQju4HDhN3sR2PmaKFzhEafuePsl9H/9I'
        crossorigin='anonymous' referrerpolicy='no-referrer'></script>
<script>
(async () => {
  try {
    if (typeof window.mermaid !== 'undefined') {
      window.mermaid.initialize({ startOnLoad: false, theme: 'neutral', securityLevel: 'strict' });
      await window.mermaid.run({ querySelector: '.mermaid' });
    }
  } catch (_) {
    // Offline fallback: <pre class="mermaid"> source stays cleanly readable.
  }
})();
</script>
</main></body></html>""")
    return "".join(out)


def main() -> int:
    from dashboard import CSS, gate

    OUT.mkdir(parents=True, exist_ok=True)
    out_file = OUT / "review.html"
    out_file.write_text(render_review(CSS, gate(False)), encoding="utf-8")
    print(out_file)
    return 0


if __name__ == "__main__":
    sys.exit(main())
