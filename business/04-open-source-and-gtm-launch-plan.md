# 04 — Open-Source & Go-To-Market Launch Plan

> **Document Purpose:** A brutally practical, 90-day open-source launch playbook and community-to-commercial funnel for Hopak. Designed for a solo founder with zero marketing budget who gets **one** genuine launch spike on Hacker News / Lobste.rs / Reddit — and cannot afford to waste it on an un-installable repo.
>
> **Related Docs:** [Executive Summary](./README.md) · [01 Product Audit & Positioning](./01-product-audit-and-positioning.md) · [02 Market & Competitive Analysis](./02-market-and-competitive-analysis.md) · [03 Monetization & Unit Economics](./03-monetization-and-unit-economics.md) · [05 Roadmap, Risks & Execution](./05-roadmap-risks-and-execution-plan.md)

---

## 1. The One-Shot Launch Rule

In developer infrastructure, you only get **one** "Show HN: I built a keyless, post-quantum mesh VPN in Rust" moment. If a skeptical systems engineer clicks the link, reads `README.md`, and sees:
- *"Nothing has run on the real hub... There is no iOS code yet, and no second node can join"* (which is still sitting on lines 8–10 of `README.md` despite M2–M5 being built!),
- No prebuilt binaries (forcing them to install Rust 1.95 + `protoc` and compile from source),
- No `SECURITY.md` or honest cryptographic disclaimer on custom signed-roster and stealth-header formats,
- Open test failures (`ISSUES.md` #101 and #102) or zero fuzzing run time (`ISSUES.md` #4),

the top comment on Hacker News will be *"Cool prototype, don't roll your own crypto, come back when there are binaries and an audit"* — and 95% of your audience will never look again.

**Rule:** Do **not** post to Hacker News, Lobste.rs, or r/netsec until every P0 item in the Pre-Launch Readiness Checklist below is green.

---

## 2. Pre-Launch Readiness Checklist (Must-Haves Before Public Launch)

### P0 — Hard Launch Blockers (Weeks 1–3)

| # | Item | Current Repo Reality (2026-12-05) | Required Launch Bar |
|---|---|---|---|
| 1 | **Clean green verification on all test suites** | `ISSUES.md` `#101` (`tests/m2-netns.sh` case 5 missing `--prune-policy`) and `#102` (`tests/docker/quic.sh` case 4b `owner-ca` `gw_backend` mismatch) open. | Fix `#101` and `#102`; re-run `gate.sh --workspace --msrv`, `tests/m1-netns.sh`, `tests/m2-netns.sh`, `tests/docker/quic.sh`, and `tests/docker/defense.sh` — 100% pass. |
| 2 | **Real-hardware M1/M2 verification** | `tools/status.toml`: M1 criteria 2 (reboot/unlock) & 5 (star cutover), M2 `resolvectl` (`#90`) & 10-min Wi-Fi drop, and split gateway on a real second host (`#100`) unverified on real hardware. | Complete M1/M2 real-hub checks on two real Linux machines + iPhone over cellular; update `tools/status.toml` and `README.md` honestly. |
| 3 | **Honest, up-to-date `README.md` + status badges** | Top of `README.md` (lines 6–10) contradicts lines 36–53 and `CLAUDE.md`. No CI status badge or clear platform matrix. | Rewrite `README.md` lead: 3-sentence value prop, explicit **"Linux + iOS (spoke mode; full-member WIP); no Windows/macOS/Android yet"** matrix, honest **"Alpha — not yet third-party audited"** banner, and verified benchmark summary linking to `docs/defense-report.html`. |
| 4 | **Automated CI & Signed Binary Releases** | Only `.github/workflows/pages.yml` exists in `.github/workflows/`. No automated test workflow, no release artifacts. | Add GitHub Actions CI (`gate.sh --workspace --msrv`) and a release workflow publishing static/glibc `x86_64` + `aarch64` Linux tarballs, `.deb` (`cargo-deb`), AUR `PKGBUILD` (`hopak-bin`), and a rootless `hopak-coord` / `hopakd` container image on GHCR with SHA-256 checksums + Sigstore cosign signatures. |
| 5 | **5-Minute Quickstart (Shape 1 & Docker Try-It)** | Install section in `README.md` requires manual `cargo build`, `install`, `sysusers.d`, and systemd drop-in editing. | Provide: (a) a **2-minute Docker Compose sandbox** (`docker compose up` spins up a 2-node mesh + `hopak dash` with zero host changes), and (b) a **5-minute Linux `.deb`/AUR quickstart** with `hopak admin init` + QR code scan into the stock WireGuard app. |
| 6 | **`SECURITY.md` & Cryptographic Status Disclaimer** | No `SECURITY.md` in repo root. | Publish `SECURITY.md` with private vulnerability disclosure channel (GitHub Private Vulnerability Reporting), supported versions, exact threat-model pointer (`DESIGN.md` §10.1), and a blunt **"Not Yet Externally Audited"** disclaimer stating which primitives come from published libraries (`ed25519-dalek`, `aws-lc-rs`, `rustls`, `quinn`, Linux kernel WireGuard) vs. custom protocol glue (`hopak-trust`, `PeerMuxSocket` stealth header, ASN.1 DER encoder). |
| 7 | **Baseline Fuzzing Smoke Run (`ISSUES.md` #4)** | **19 fuzz targets across 7 packages** exist (`crates/{hopak-proto,hopak-trust,hopak-policy,hopak-core,hopak-host,hopak-coord}/fuzz` + `bin/hopakd/fuzz`; `README.md` line 175 still says 10!) and type-check, but **0 seconds** have been executed. | Install `cargo-fuzz`, run at least 10M+ executions per target (or overnight campaign) on untrusted wire/file decoders (`frame`, `inband`, `signed`, `token`, `model`, `policy`, `control`, `dns`, `handshake`, `cache`, `join_file`, `sync_server`, `ufw_status`, `forward_chains`), fix any panic/OOM found, update `README.md`, and add a 60-second CI fuzz smoke check. |
| 8 | **Live GitHub Pages (`digitwolf.github.io/hopak/`)** | `docs/index.html`, `docs/defense-report.html`, and `.github/workflows/pages.yml` exist in repo. | Confirm `https://digitwolf.github.io/hopak/` and `/defense-report.html` are live, fast on mobile, contain zero personal data, and match current verified benchmarks and platform scope. |
| 9 | **Contribution & Governance Hygiene** | `LICENSE-MIT` and `LICENSE-APACHE` present; no `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, or issue templates. | Add concise `CONTRIBUTING.md` (mentioning `gate.sh --workspace --msrv`, four-ring architecture, `MIT OR Apache-2.0` inbound=outbound, no CLA required) and GitHub issue templates (Bug with `hopak bugreport`, Feature/Platform Request). |

### P1 — High-Leverage Polish (Week 4, Right Before HN)

- **60-second terminal screencast (Asciinema / crisp GIF in `README.md`):** Shows `hopak admin init`, `hopak admin device add phone` (QR code), `hopak dash` Graph tab (`6`), and `hopak defense status` blocking a live flood — visual proof beats 1,000 words of architecture prose.
- **Self-hosted Shape 2 VPS relay one-liner:** Document exact 5-step setup on a €5.50–€6.50/mo Hetzner/OVH Linux 6.17+ VPS (`hopak join` + `hopak admin node set vps --role relay,gateway`) so readers behind CGNAT aren't dead-ended on day 1.
- **Explicit "Comparison vs. Tailscale / Headscale / NetBird" table in `docs/`:** Fair, technically accurate, zero mudslinging. Acknowledge where Tailscale wins hands-down (every OS, App Store, 5-year battle testing, Funnel/MagicDNS polish, and native hybrid `ML-KEM-768` PSK in v1.106) and where Hopak takes a fundamentally different architectural bet (keyless coordinator covering membership *and* policy, blind nested kernel relays, full CNSA 2.0 `ML-KEM-1024 + ML-DSA-87` stealth QUIC, pre-conntrack UDP defense, `MIT OR Apache-2.0`).

---

## 3. Open-Source Launch Playbook (90-Day Plan)

### Positioning Anchor (Lead With Engineering Proof, Never Hype)

Do **not** pitch Hopak as *"the Tailscale killer"* (instant eye-roll when you lack Windows, macOS, and Android). Pitch Hopak as what it actually is:

> **"Hopak: A keyless, post-quantum-capable mesh VPN in Rust where the coordinator holds zero private keys, relays forward nested ciphertext blindly in-kernel, and outer UDP ports defend themselves pre-conntrack at 58 Mpps."**

Every sentence in that hook maps to a verifiable artifact already in the repository (`DESIGN.md`, `crates/hopak-coord`, `spikes/s2-nested/RESULTS.md`, `spikes/s7-quinn-vs-wg/RESULTS.md`, `docs/defense-report.html`).

### Channel-by-Channel Positioning Hooks

| Channel | Timing | Angle & Hook | What Kills a Post Here (Avoid) |
|---|---|---|---|
| **r/rust** | **Day 1** (Soft Launch) | *"How we built a 4-ring sans-IO mesh VPN in Rust (Edition 2024, `panic = "abort"`, Miri-clean FFI, 10,000-seed deterministic simulator)"* | Hype about business plans or "killing Tailscale". Lead with `check-layers.py`, per-crate sans-IO `clippy.toml`, and `hopak-sim`. |
| **Lobste.rs** | **Day 7** | Deep-dive technical article: *"Blind Nested WireGuard Relays & Pinned Direct Upgrades Without a Relay Protocol (Spike S2 + 10k-Seed Sim)"* | Marketing landing page links. Submit the engineering post with pcap/latency tables and honest caveats (`ISSUES.md`). |
| **Hacker News ("Show HN")** | **Day 14** (Main Launch — Tue–Thu, 13:00–15:00 UTC) | *"Show HN: Hopak – Keyless WireGuard & CNSA 2.0 PQC QUIC mesh VPN in Rust (MIT/Apache-2.0)"* + top-level founder comment covering architecture, real measurements, what's NOT done yet (no Win/macOS/Android, unaudited), and why it exists. | Defensive replies to skeptics. Own every limitation ("No Windows/Android yet — here is why we started Linux+iOS; no external audit yet — here is our threat model and fuzzing status"). |
| **r/selfhosted & r/homelab** | **Day 21** | *"Self-hosted WireGuard mesh where your VPS relay cannot read your traffic, no open TCP control port, and stock WireGuard iOS/Android apps work via QR code (`hopak dash` TUI included)"* | Heavy crypto jargon. Lead with the `hopak dash` Tokyo Night TUI screenshot, stock WireGuard QR onboarding, and zero-trust VPS relay for CGNAT homes. |
| **r/WireGuard** | **Day 28** | *"Nesting WireGuard inside WireGuard for blind kernel relays + solving the roaming race with sub-millisecond nftables `@pinned` sets"* | Claiming WireGuard is broken. Frame Hopak as a clean control plane for kernel WireGuard + optional sibling PQC QUIC backend. |
| **r/netsec & Infosec Mastodon/Bluesky** | **Day 45** | *"Pre-conntrack adaptive UDP port defense for WireGuard & PQC QUIC: solving spoofed-IP self-DoS and CGNAT collateral damage (58 Mpps `FastDropCache`, Docker attack lab)"* + interactive `docs/defense-report.html`. | Unsubstantiated security claims. Link directly to `designs/udp-port-defense-firewall.md`, the 5-scenario Docker attack lab (`tests/docker/defense.sh`), and `SECURITY.md`. |

### Technical Blog Series (4 Flagship Deep-Dives Across 90 Days)

These four engineering posts build durable organic search traffic and attract high-signal contributors and security-conscious enterprise buyers:

| # | Publish Window | Title & Proof Point (Verified from Repo) | Strategic Purpose |
|---|---|---|---|
| **Post 1** | Week 2 (Launch) | **Why Our VPN Coordinator Cannot Open an IP Socket (`RestrictAddressFamilies=AF_UNIX` + Signed Rosters)** — Explains how `hopakd` passes the TCP listener via `SCM_RIGHTS`, why `hopak-coord` holds zero keys, and how gossip + peer sync bypass a withholding coordinator in <1 s (`tests/m2-netns.sh`). | Establishes the **"cryptographically zero-trust control plane"** wedge vs. Tailscale/NetBird/ZeroTier. |
| **Post 2** | Week 4 | **CNSA 2.0 Post-Quantum QUIC at 2.84 Gbps: Closing an 83% Throughput Gap Against WireGuard** — Walks through `spikes/s7-quinn-vs-wg/RESULTS.md` (`1,552 Mbps → 2,842 Mbps` loopback, `2.55–2.58 Gbps` Docker TUN, `ML-KEM-1024 + ML-DSA-87`, hardware `AES-256-GMAC` zero-fingerprint stealth header, `0.94–1.13 ms` p50 handshake). | Captures **PQC / CNSA 2.0 / defense / EU sovereign** enterprise search traffic and inbound design-partner leads. |
| **Post 3** | Week 7 | **Pre-Conntrack UDP Port Defense Without Self-DoS: 58 Mpps Drops, CGNAT Immunity, and `raw_prerouting`** — Walks through `designs/udp-port-defense-firewall.md` and `docs/defense-report.html` (41/41 `netns`, 19/19 Docker attack lab, 99.4% CNSA 2.0 goodput under flood, 39 KiB mobile RAM). | Differentiates Hopak from every DIY WireGuard/Headscale setup exposed on a public UDP port. |
| **Post 4** | Week 10 | **Testing NAT Traversal Across 10,000 Deterministic Seeds Before Writing a Line of Socket I/O** — Explains Hopak's 4-ring sans-IO architecture (`step(now, Event) -> Vec<Action>`), `hopak-sim`, and how S2 pinned upgrades raised convergence from 0/20 to 20/20 under load. | Attracts senior Rust systems contributors (solving the solo-maintainer bus-factor risk) and signals engineering credibility to CISOs. |

### 90-Day Launch Cadence

```mermaid
flowchart LR
    W1["Weeks 1-3: Pre-Launch Hardening (Fix #101/#102, CI, .deb/AUR/Docker, SECURITY.md, fuzzing, live Pages)"] --> W4["Week 4: Soft Launch (r/rust + Post 1 + GitHub Discussions)"]
    W4 --> W5["Weeks 5-6: Main Launch (Lobste.rs + Show HN + r/selfhosted + Post 2)"]
    W5 --> W8["Weeks 7-9: Triage & Proof (Fix top 10 bugs, Post 3 UDP defense + r/netsec, 3 design partners)"]
    W8 --> W12["Weeks 10-12: Shape 2 & Gate 1 (VPS blind-relay one-liner, Post 4 simulator, Gate 1 review)"]
```

---

## 4. Community-to-Commercial Funnel

Hopak's three deployment shapes (`DESIGN.md` §1.5) are not just an engineering progression — they form a **natural, zero-friction product-led growth (PLG) funnel** where every upgrade step removes a real operational pain without forcing a license wall or migration rewrite.

```mermaid
flowchart TD
    S0["Discovery (Show HN, Tech Blogs, GitHub, r/selfhosted)"] --> S1["Shape 1: Free OSS Personal Hub (Home Linux box + stock WG phone, MIT/Apache-2.0, $0)"]
    S1 -- "Pain: CGNAT / home IP outage / unattended reboot" --> S2["Shape 2: Self-Hosted + VPS Blind Relay (Home hub + EUR 6/mo Hetzner/OVH VPS, 100% OSS, $0)"]
    S2 -- "Pain: Multi-region relays, App Store, zero ops" --> S3P["Shape 3A: Hopak Cloud Personal Pro ($4/mo annual: managed blind relays + hosted coordinator + App Store)"]
    S2 -- "Pain: 5-50 engineers, Win/macOS/Android, SSO, SLA" --> S3T["Shape 3B: Hopak Cloud Team ($6/seat/mo: OIDC/SSO, Policy v2, multi-region relays, PQ Owner CA)"]
    S3T -- "Pain: EU sovereignty, CNSA 2.0 audit, HSM Owner CA" --> S3E["Shape 3C: Sovereign Enterprise ($14/seat/mo, $1,500/mo min: dedicated EU relays, SLA)"]
    S1 -. "Direct jump for teams avoiding VPS ops" .-> S3T
```

### Why Each Transition Happens Organically

1. **Shape 1 → Shape 2 (Self-Qualification):** A homelabber or developer installs Hopak on a home Linux server (Shape 1). Immediately they hit one of two realities documented in `DESIGN.md` §10.2 & §16.2: ISP CGNAT, or their home hub goes offline during a power/router outage or reboot with disk encryption. Adding a €5.50–€6.50/mo blind VPS relay (Shape 2) proves Hopak's signature superpower: **the rented VPS forwards encrypted packets in-kernel and cannot decrypt mesh traffic or forge membership.**
2. **Shape 2 → Shape 3 Personal Pro ($4/mo annual):** Running one VPS is fun; patching it, maintaining kernel ≥ 6.17 (`DESIGN.md` §1.5), monitoring uptime across continents, and sideloading an iOS app via `xtool` is tedious. Paying **$4/mo** ($48/yr — cheaper than a single VPS!) gets global blind relays + hosted keyless coordinator + official App Store / TestFlight distribution while **still keeping the authority key on the user's own device**.
3. **Shape 2 / OSS → Shape 3 Team ($6/seat/mo) & Sovereign Enterprise ($14/seat/mo):** Security-conscious DevOps teams, EU SaaS companies, and defense/critical-infra contractors discover Hopak via its PQC/zero-trust blog posts. They do **not** want to operate a multi-region relay fleet or write OIDC/SCIM glue. They happily pay for a managed coordinator that cryptographically *cannot* backdoor their network, backed by an enterprise SLA and CNSA 2.0 compliance documentation.

### Design Partner Program (Months 3–9: Target 5–10 Early Teams)

Before writing a single line of Stripe billing or building a 20-region relay fleet, recruit **5–10 design partners** from the HN/Lobste.rs/blog launch wave:

- **Ideal Design Partner Profile:**
  - 5–30 person Linux-heavy engineering teams, security consultancies, EU fintech/health/industrial shops, or defense-adjacent R&D labs that *already* feel pain with Tailscale's trusted SaaS control plane, Headscale's operational fragility, or upcoming EU/CNSA 2.0 post-quantum requirements.
- **Offer (6-Month Design Partner Agreement):**
  - **Pricing:** **$250–$500/month** flat (or **$0 for 90 days** converting to **$5/seat/mo locked for 24 months** once Phase 2 milestones ship). Charging even a token $250/mo filters out tire-kickers from teams with real budget authority.
  - **What They Get:** Direct founder Slack/Matrix channel, priority input on Phase 2 features (Windows/macOS/Android order, OIDC provider priority, Policy v2 rules), early access to managed EU blind relays, and co-designed migration from Tailscale/WireGuard.
  - **What Hopak Gets:** Real-world NAT/relayed traffic telemetry (proving our 20% vs. 40% relay-ratio assumption!), 3+ public case studies, and concrete proof of willingness-to-pay before investing $55k+ in a third-party crypto audit.

### Revenue Bridge (Months 1–12: Funding Audits & Infrastructure Without Dilution)

A solo founder cannot rely on SaaS MRR in Months 1–9 (while Windows/Android and Shape-3 multi-tenancy are still being built). Three realistic, non-dilutive bridges fund hosting, Apple Org incorporation, and the security audit:

| Bridge Source | Realistic Target (Months 1–12) | Effort / Trade-off |
|---|---|---|
| **Public-Interest OSS Grants (NLnet NGI0 Entrust / Commons, Sovereign Tech Fund)** | **€35k–€100k** (non-dilutive; NLnet explicitly bundles independent security audits via Radically Open Security or equivalent) | High ROI. Hopak is a textbook fit: Rust memory safety + WireGuard/PQC + EU digital sovereignty + `MIT OR Apache-2.0`. Apply in Month 2 right after OSS launch traction. |
| **Paid Design Partners & Architecture/PQC Deployment Consulting** | **$1.5k–$4k/mo** (e.g., 2–3 retained support/deployment engagements at $1k–$2k/mo for custom Linux/PQC mesh deployments) | Cap strictly at **≤ 20% of founder time** (1 day/week max) so consulting never starves Phase 1–2 product shipping. |
| **GitHub Sponsors / Corporate Backers** | **$200–$800/mo** (realistic — do **not** budget higher!) | Useful to cover CI runners, Apple Developer Program ($99/yr), and test VPS hardware ($100–$200/mo), never a full salary. |

---

## 5. Community Metrics & Anti-Vanity Tracking

Track metrics that predict real retention and commercial pull — ignore raw Twitter impressions or one-day star spikes:

| Funnel Stage | Metric | Healthy 90-Day Signal | Warning Sign (Fix Product, Not Marketing) |
|---|---|---|---|
| **Awareness** | GitHub Stars + Docs unique visitors | 800–2,500 stars; ≥ 30% returning docs readers | High HN traffic but < 3% GitHub star conversion (messaging or README is unclear) |
| **Activation** | Binary/Docker downloads + successful quickstarts reported | ≥ 500 unique binary/Docker pulls; ≥ 50 people join Discussions/Matrix | Users stall on `nftables`/`ufw`/`systemd-resolved` setup (`hopak doctor` needs hardening) |
| **Engagement** | External GitHub issues/PRs + real multi-node meshes | ≥ 15 substantive external bug reports/PRs; ≥ 30 weekly active meshes (opt-in or community survey — **zero phone-home telemetry in OSS!**) | Only feature requests for Windows/Android and zero Linux users actually running it |
| **Commercial Pull** | Inbound team inquiries & Design Partner LOIs | ≥ 5 qualified team discovery calls; ≥ 2–3 signed Design Partners | Zero teams willing to pay even $250/mo for managed relays/SSO (re-evaluate SaaS vs. pure OSS) |

> **Privacy Commitment:** Never add opt-out phone-home analytics or telemetry pings to the open-source `hopakd` / `hopak-coord` binaries. Measuring OSS adoption relies on release download counts, GitHub Discussions/Issues, optional community surveys, and opt-in managed-cloud signups. One unannounced telemetry ping destroys years of security-community trust.
