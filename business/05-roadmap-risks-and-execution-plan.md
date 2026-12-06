# 05 — Product-Market-Fit Roadmap, Risk Register & Execution Plan

> **Document Purpose:** A ruthlessly prioritized engineering and business execution plan translating Hopak from its current state (Linux M1–M5 built + iOS spoke mode, 2026-12-05) into either a thriving OSS standard, a profitable bootstrapped micro-SaaS, or a venture-ready security company — governed by objective Go/No-Go gates rather than wishful thinking.
>
> **Related Docs:** [Executive Summary](./README.md) · [01 Product Audit & Positioning](./01-product-audit-and-positioning.md) · [02 Market & Competitive Analysis](./02-market-and-competitive-analysis.md) · [03 Monetization & Unit Economics](./03-monetization-and-unit-economics.md) · [04 Open-Source & GTM Launch Plan](./04-open-source-and-gtm-launch-plan.md)

---

## 1. Honest Starting Baseline (2026-12-05)

Before sequencing what comes next, strip away optimism and state exactly what exists vs. what blocks adoption today:

- **What is already unusually strong:**
  - Complete 4-ring sans-IO Rust workspace (`hopak-proto`, `hopak-trust`, `hopak-policy`, `hopak-core`) with `panic = "abort"`, MSRV 1.95, and `MIT OR Apache-2.0` licensing.
  - Real-kernel WireGuard + sibling **CNSA 2.0 PQC QUIC (`hopak-quinn`)** at **2.82–2.90 Gbps** loopback / **2.55–2.58 Gbps** Docker TUN goodput (`spikes/s7-quinn-vs-wg/RESULTS.md`), zero-fingerprint stealth mux (S8), and nested blind relays (S2/S9).
  - End-to-end **adaptive pre-conntrack UDP port defense** (`DESIGN.md` §5.9, `docs/defense-report.html`): 58.05 Mpps `FastDropCache`, 41/41 real-kernel `netns`, 19/19 Docker attack lab, 39.02 KiB mobile peak.
  - **10,000-seed deterministic simulator** (`hopak-sim`), `hopak-engine` + Miri-clean `hopak-ffi`, keyless `AF_UNIX`-only `hopak-coord`, and `hopak dash` TUI.
- **What strictly blocks broad adoption and revenue today:**
  1. **No Windows, macOS, or Android clients.** Almost zero commercial teams are 100% Linux + iOS; developers run macOS laptops, enterprises run Windows, and half of mobile fleets run Android.
  2. **No official Apple App Store / TestFlight distribution.** Current iOS builds rely on a locally patched Linux `xtool` (`CLAUDE.md`, `DESIGN.md` §17.1) and only run in spoke mode on hardware (S6/S10 on-device tests and full-member Swift UI wiring are open).
  3. **No third-party cryptographic/protocol audit** and **0 seconds of fuzzing run** (`ISSUES.md` #4). Enterprise CISOs will not sign off on unaudited custom signed-roster/stealth-header/DER-cert code.
  4. **No Shape-3 multi-tenant control plane:** No public control transport authenticating a hosted coordinator, no OIDC/SSO, no local-signing Web UI, no per-node roster views (`DESIGN.md` §15.6), and no TCP/443 fallback when UDP is blocked (`DESIGN.md` §16.4).
  5. **Solo maintainer** (bus factor = 1) with remaining real-hardware verification gaps (`ISSUES.md` #90, #100, #101, #102).

---

## 2. Product-Market-Fit Engineering Roadmap (Phase 0 → Phase 3)

Every phase is prioritized by **business and adoption leverage**, not engineering novelty. Do **not** build Phase 3 billing before Phase 2 platform coverage exists, and do **not** write custom eBPF/XDP optimizers while Windows/macOS users cannot even join a mesh.

```mermaid
flowchart LR
    P0["Phase 0: OSS Alpha Launch (Months 1-2) - #101/#102, .deb/AUR/Docker, SECURITY.md, 19 fuzz targets, HN launch"] --> G1{"Gate 1 (End M2)"}
    G1 -- "Pass" --> P1["Phase 1: Daily-Driver Personal Mesh (Months 3-6) - Apple Org + TestFlight iOS, macOS, Shape-2 VPS"]
    P1 --> G2{"Gate 2 (End M6)"}
    G2 -- "Pass" --> P2["Phase 2A: Commercial Team Beta MVP (Months 7-12) - Win + Android, Shape-3, OIDC/WASM Web UI, TCP/443"]
    P2 --> G3{"Gate 3 (End M12)"}
    G3 -- "Pass" --> P3["Phase 3 + 2B: Audited Cloud GA & Enterprise (Months 13-18) - Audit report, EU/US/APAC relays, Policy v2/WhoIs, SOC 2"]
```

### Phase 0 — OSS Alpha Launch (Months 1–2 / Weeks 1–8)
*Goal: Ship a rock-solid, installable Linux + stock-spoke alpha, execute the public OSS launch without wasting the launch spike, and evaluate Gate 1.*

| Priority | Workstream | Concrete Deliverable | Business Impact |
|---|---|---|---|
| **P0** | Close open rig/test bugs | Fix `ISSUES.md` `#101` (`tests/m2-netns.sh` `--prune-policy`) and `#102` (`tests/docker/quic.sh` `owner-ca` `gw_backend`). | 100% reproducible green CI and E2E proof on day 1. |
| **P0** | Release packaging & CI | GitHub Actions running `gate.sh --workspace --msrv`; signed GitHub Releases (`x86_64`/`aarch64` tarballs, `.deb`, AUR `PKGBUILD`, rootless GHCR Docker images) + 2-minute Docker Compose sandbox. | Drops time-to-first-mesh from 45 min (Rust+protoc compile) to < 5 min. |
| **P0** | Security & trust baseline | Add `SECURITY.md` with honest unaudited disclaimer; run overnight `cargo-fuzz` baseline across all **19 fuzz targets across 7 packages** (`crates/{hopak-proto,hopak-trust,hopak-policy,hopak-core,hopak-host,hopak-coord}/fuzz` + `bin/hopakd/fuzz`, `#4`; update stale "10 fuzz targets" in `README.md`); verify M1/M2 on real hub (`#90`, `#100`). | Survives r/netsec and HN scrutiny with credibility intact. |
| **P0** | Docs, launch & grant application | Update stale `README.md` top section; verify `digitwolf.github.io/hopak/` + `defense-report.html` live; execute r/rust → Lobste.rs → Show HN launch + Tech Blog Posts #1–#2; submit NLnet NGI0 grant application. | Converts launch spike into stars, contributors, and grant/design-partner pipeline. |

### Phase 1 — Daily-Driver Personal Mesh (Months 3–6, Post-Gate 1)
*Goal: Turn Hopak into a zero-friction daily driver for Linux + Apple power users (the #1 early-adopter persona), validate Shape-2 blind relays, and sign 5–10 paying design partners before Gate 2.*

| Priority | Workstream | Concrete Deliverable | Business Impact |
|---|---|---|---|
| **P0** | **Apple Organization Account + macOS CI** | Incorporate legal entity + D-U-N-S number + Apple Developer Organization Program ($99/yr, **mandatory under App Store Guideline 5.4 for VPN apps**); move release builds off patched Linux `xtool` onto GitHub Actions macOS runners / Xcode Cloud. | Removes the #1 distribution bottleneck for iOS and macOS users. |
| **P0** | **iOS Full Member (M4 complete) + TestFlight** | Wire Miri-clean `hopak-ffi` into the Swift app; execute on-device S6 (roaming, sleep/wake, 1-hr `< 30 MiB` `phys_footprint`) and S10 (`hopak-quinn` 64-peer memory on iOS); publish public TestFlight + App Store v1.0. | Proves true E2E mobile mesh (not just stock WireGuard spoke). |
| **P0** | **macOS Native Client** | Reuse `hopak-engine` + `hopak-ffi` inside a macOS `NEPacketTunnelProvider` System Extension + menu-bar UI (plus `brew install --cask hopak`). | **Highest ROI platform expansion:** ~60–70% of target DevOps/Rust/startup engineers work on macOS laptops connecting to Linux servers! |
| **P1** | **Shape-2 VPS Blind-Relay One-Liner & UX** | One-command setup script / Terraform module for a €5.50–€6.50/mo Hetzner/OVH blind relay (Ubuntu 25.04+ / Arch / Debian Sid with kernel ≥ 6.17, plus documented LTS fallback); implement path persistence across restart (`ISSUES.md` `#94`) and `/etc/hosts` DNS fallback for non-`systemd-resolved` Linux distros (`designs/product-identity-and-access-control.md` §4.3). | Eliminates CGNAT and single-home-hub fragility; validates real-world relayed vs. direct traffic splits. |

### Phase 2A — Commercial Team Beta MVP (Months 7–12, Post-Gate 2)
*Goal: Close the **minimum viable set** of commercial blockers for B2B team beta — scoped realistically for a founder assisted by 1 part-time platform contractor / OSS platform contributors (funded by grant + design-partner revenue). Everything non-essential to multi-OS Team Beta is explicitly deferred to Phase 2B.*

| Priority | Workstream | Concrete Deliverable | Business Impact |
|---|---|---|---|
| **P0** | **Windows Client** *(contractor / platform lead)* | `hopak-engine` + Wintun (or WireGuardNT) + Windows service + MSI/Winget installer. | Mandatory for enterprise IT, finance, healthcare, and mixed-OS SMB teams. |
| **P0** | **Android Client** *(contractor / platform lead)* | `hopak-engine` + JNI/UniFFI bindings + `VpnService` + Play Store / F-Droid release. | Completes the 5-OS matrix (Linux, iOS, macOS, Windows, Android); F-Droid release wins strong EU privacy/FOSS goodwill. |
| **P0** | **Shape-3 Multi-Tenant Control Plane (`DESIGN.md` §15.6)** | Public TLS/QUIC control transport authenticating the hosted coordinator (`PeerAuth` v2), v2 join tokens (URL + server key), one SQLite/PostgreSQL tenant store per mesh, per-node roster views (`directory_visibility = policy_peers`), incremental delta distribution. | Unlocks hosted multi-tenant "Hopak Cloud" Beta while keeping the coordinator **cryptographically keyless for membership & policy**. |
| **P0** | **OIDC/SSO + Local-Signing Admin Web UI** | Authenticate team admins via Okta / Entra ID / Google Workspace / Keycloak; sign rosters locally via **browser WASM `hopak-trust` decrypting a locally held sealed authority key** (optionally wrapped via WebAuthn-PRF / hardware key, or bridged to local `hopak admin`, since native WebAuthn signs `SHA-256(authenticatorData \|\| clientDataHash)` rather than raw Ed25519 Roster payloads unless `hopak-trust` adds a WebAuthn assertion verifier). | Solves the "CLI-only admin doesn't scale to teams" objection **without** sacrificing Hopak's core zero-trust differentiator. |
| **P1** | **TCP/443 Blind-Relay Carrier** | Optional TLS-over-TCP/443 encapsulation on Shape 2/3 relays carrying end-to-end encrypted datagrams (`DESIGN.md` §16.4, `designs/product-identity-and-access-control.md` §4.3). | Required for corporate offices, hotels, and airport Wi-Fi that block outbound UDP. |
| **P0** | **Book & Execute Third-Party Cryptographic Audit (Months 11–13)** | Engage Radically Open Security (via NLnet grant) or Quarkslab / Trail of Bits / Least Authority (**$35k–$100k**, base `$55k`; book 2–4 months ahead right after Gate 2 passes!) covering `hopak-trust`, `hopak-quinn`, `hopak-core::defense`, and `hopak-ffi`. | Ensures Hopak Cloud GA opens Month 13 with a published external audit report. |

### Phase 3 + Phase 2B — Audited Cloud GA, Identity Polish & Enterprise (Months 13–18, Post-Gate 3)
*Goal: Convert validated demand into high-margin recurring SaaS + Sovereign Enterprise revenue while layering in Phase 2B ergonomics.*

| Priority | Workstream | Concrete Deliverable | Business Impact |
|---|---|---|---|
| **P0** | **Publish Audit & Launch Managed Blind Relay Fleet GA (Month 13)** | Publish full audit report & remediations; operate 6–10 PoP blind relay fleet (Frankfurt, Helsinki, Amsterdam, Ashburn, Hillsboro, Singapore on Hetzner/OVH with automated WireGuard/QUIC health & Anycast/GeoDNS selection); integrate Paddle/Lemon Squeezy Merchant of Record (offloading EU VAT / US sales tax). | Launches GA **Personal Pro ($4/mo annual)** and **Team ($6/seat/mo)** at >81% gross margin. |
| **P1** | **Phase 2B — Policy v2, `WhoIs` & Zero-CA SSH/mTLS (Months 13–16)** | Ship `designs/product-identity-and-access-control.md` P1–P5: `/run/hopak/whois.sock`, `hopak ls`/`whois`/`diagnose`, `version = 2` path-aware ACLs (`[services]`, `owner:`, `paths`), subnet routers, and `hopak ssh-keys` / `hopak serve`. | Gives teams Tailscale-grade ergonomics (`WhoIs`, zero-TOFU SSH, subnet routing, path-aware policies) without delaying Team Beta launch. |
| **P1** | **Enterprise Compliance & Sovereign Pack (Months 14–18)** | HSM/KMS-backed Offline Owner CA (`ML-DSA-87`) tooling, SCIM directory sync, immutable SIEM audit log streaming, CNSA 2.0 compliance attestation kit, and SOC 2 Type II / ISO 27001 readiness (defer full SOC 2 audit cost ~$25k–$40k until ≥ $15k MRR or first signed $30k+ ACV enterprise contract!). | Unlocks **Sovereign Enterprise ($14/seat/mo, $1,500/mo min)** deals in EU regulated industries and defense/critical infra. |

---

## 3. Comprehensive Risk Register & Mitigations

### Technical Risks

| ID | Risk | Likelihood | Impact | Concrete Mitigation |
|---|---|---|---|---|
| **T1** | **iOS `xtool` fragility & App Store build breaks** (`DESIGN.md` §17.1) | High | High | Treat patched Linux `xtool` strictly as an internal developer convenience during Phase 0. Move to an Apple Organization account + macOS GitHub Actions / Xcode Cloud CI in Phase 1 before any external iOS users rely on it. Keep stock WireGuard spoke mode (R2) working as an evergreen fallback. |
| **T2** | **Solo-maintainer bus factor (= 1)** | High | Critical | Maintain Hopak's strict 4-ring modular architecture, `DESIGN.md`, and automated `gate.sh` so new contributors can land safe PRs quickly; recruit 2–3 core OSS maintainers during Months 1–6 (especially platform leads for Windows/Android); hire first part-time/full-time systems engineer once MRR crosses $10k–$15k or grant/seed closes. |
| **T3** | **Critical cryptographic or protocol vulnerability** (custom signed roster, `PeerMuxSocket` 24-byte stealth header, custom ~250-line ASN.1 DER encoder) | Medium | Critical | Never hide behind hype: label v0.x explicitly unaudited; run continuous OSS-Fuzz / `cargo-fuzz` on all **19 fuzz targets across 7 packages**; stick exclusively to standard audited primitives (`ed25519-dalek`, `aws-lc-rs`, `rustls-webpki`, Linux WG); prioritize independent external audit in Months 11–13 before Enterprise GA. |
| **T4** | **Kernel ≥ 6.17 requirement for Shape-2/3 relays & gateways** (`DESIGN.md` §1.5, §6.7) | Medium | Medium | Standard enterprise LTS distros (Ubuntu 24.04 LTS kernel 6.8, Debian 12 kernel 6.1, RHEL 9) lack per-interface IPv6 `force_forwarding` (≥ 6.17) — and Linux `hopak-quinn` relays still route nested packets through `hpk0` + `inet hopak` `forward` (`designs/quinn-pqc-backend.md` §4.5), so they do **not** bypass it. Mitigate via: (1) prebuilt kernel-≥6.17 Shape-2/3 relay images (Arch / Ubuntu 25.x / Debian Sid / backport kernel), (2) documented LTS fallback using global IPv6 forwarding (`net.ipv6.conf.all.forwarding=1` + `accept_ra=2`, per `DESIGN.md` §6.7) beside `inet hopak` default-drop `forward`, and (3) userspace relay forwarding in the Phase 2A TCP/443 carrier / S2 loopback-proxy fallback (`DESIGN.md` §16.1, §16.4). |
| **T5** | **Dependency churn (`gotatun`, `rust-netlink`, `aws-lc-rs`)** (`DESIGN.md` §17.1) | Medium | Medium | Pin versions in `Cargo.lock`, enforce `cargo deny check` in CI, keep the `WgBackend` port cleanly abstracted in Ring 1, and maintain the interoperability soak rig on every `gotatun` upgrade. |

### Market & Competitive Risks

| ID | Risk | Likelihood | Impact | Concrete Mitigation |
|---|---|---|---|---|
| **M1** | **Tailscale or NetBird expands PQC / zero-trust parity** | High | High | Tailscale v1.106 already ships native hybrid `ML-KEM-768` PSK free on all tiers (and Tailnet Lock signs node keys), while NetBird is migrating from Rosenpass (`v0.82.0`) to native hybrid `X25519 + ML-KEM-1024` PSK ([02 §1 & §4](./02-market-and-competitive-analysis.md)). **Why Hopak still has a defensible moat:** Tailscale's SaaS control plane is proprietary and trusted for ACLs; NetBird's server is AGPLv3 and trusted for membership/policy; neither ships full CNSA 2.0 (`ML-KEM-1024 + ML-DSA-87` mutual X.509 auth) + zero-fingerprint stealth QUIC + pre-conntrack UDP DDoS defense. Move fast on the **EU sovereign / keyless signed-roster / full CNSA 2.0** positioning before incumbents retrofit it. |
| **M2** | **Platform gap kills team trials (no Windows/macOS/Android)** | High (today) | Critical | Do **not** launch a paid Team SaaS tier until macOS + Windows + Android are live (Phase 2). During Months 1–6, focus GTM ruthlessly on **Linux server-to-server + Linux/iOS homelab + Linux/macOS DevOps** workloads where Hopak already fits. |
| **M3** | **Tailscale's generous Free Tier (6 users, unlimited devices) & distribution moat** | High | High | Never compete head-to-head on "easiest free personal VPN for non-technical users." Compete where Tailscale's free tier fails the user's requirement: (1) refusal to trust a US third-party SaaS coordinator with ACLs/keys, (2) desire for self-hosted `MIT OR Apache-2.0` without Headscale's reverse-engineering lag, (3) CNSA 2.0 PQC compliance, (4) built-in DDoS-resilient UDP port defense. |
| **M4** | **Managed relay abuse / unexpected high-relay traffic ratio** | Medium | Medium | Enforce fair-use relay bandwidth caps per tier (`10 GB` Free / `150 GB` Personal Pro / `50 GB/seat` Team; see [03 §3–§4](./03-monetization-and-unit-economics.md)), run relays exclusively on Hetzner/OVH EU+NA (`$0.002/GB` blended — never AWS/GCP `$0.090/GB`), and invest in Hopak's direct P2P upgrade engine (`PathManager` + TCP/443 fallback) so ≥ 75–80% of bytes travel peer-to-peer. |

### Legal, Regulatory & Compliance Risks

| ID | Risk | Likelihood | Impact | Concrete Mitigation |
|---|---|---|---|---|
| **L1** | **Apple App Store Guideline 5.4 & Encryption Export Controls (US BIS EAR / TSU)** | High | High | (1) App Store Guideline 5.4 **strictly prohibits** Individual accounts from publishing `NEPacketTunnelProvider` VPN apps — register a legal entity (LLC/GmbH/Ltd) + D-U-N-S + Organization Apple Developer Account ($99/yr) in Phase 1. (2) Set `ITSAppUsesNonExemptEncryption = YES` in `Info.plist`, file the public-source BIS EAR TSU notification (`740.13(e)` / `742.15(b)` self-classification / annual report as applicable once commercial binaries distribute), and include Guideline 5.4's mandatory in-app data-disclosure screen and strict no-data-sale privacy policy. Consult an export-control attorney ($1.5k–$3k fixed fee) before App Store commercial launch. |
| **L2** | **Trademark conflict on the name "Hopak"** | Low-Medium | Medium | Before incorporating or spending on branding/App Store listing, run a clearance search on USPTO (Class 9 / Class 42 software/networking), EUIPO, and WIPO Madrid databases for "Hopak". ("Hopak" is a cultural dance name — generally registrable as an arbitrary mark for networking software, like "Samba" or "Tango", provided no existing Class 9/42 registration conflicts.) Register domain(s) and trademark once Gate 2 passes. |
| **L3** | **Blind Relay vs. VPN Exit Node Legal Liability** | Medium | High | **Critical architectural and legal distinction:** A **Hopak Cloud Managed Blind Relay** forwards *encrypted peer-to-peer tunnel traffic between a customer's own devices* — it is **never** an internet exit node (`0.0.0.0/0` to the public internet) and never originates third-party web traffic from Hopak's IP addresses. Therefore, Hopak Cloud avoids DMCA notices, abuse complaints, law-enforcement attribution headaches, and telecom/consumer-VPN licensing regimes (e.g., China/India/Russia VPN mandates). **Hard Policy:** Hopak Cloud will **never** operate shared public internet exit nodes; customers who want internet exit route out through *their own* Shape-1/2 gateway nodes. State this explicitly in Terms of Service and Acceptable Use Policy. |
| **L4** | **Open-Source Licensing / Contributor Pitfalls** | Low | High | Keep core crates permanently `MIT OR Apache-2.0` (inbound = outbound, zero CLA friction, zero rug-pull). Keep commercial Shape-3 multi-tenant SaaS orchestration/billing/OIDC control-plane extensions cleanly separated in private repositories consuming the public OSS crates as libraries — never relicense community contributions. Maintain `cargo deny check` to keep GPL/LGPL/AGPL strictly out of the dependency graph (`MPL-2.0` restricted to `gotatun`/`cbindgen`). |
| **L5** | **EU VAT / Global Sales Tax & GDPR Compliance** | Medium | Medium | Use a **Merchant of Record** (Paddle or Lemon Squeezy, ~5% + $0.50/txn) or Stripe Tax from day 1 of billing so a solo founder never drowns in 27+ EU VAT registrations. For GDPR, Hopak's keyless architecture minimizes PII by design (no traffic plaintext, no browsing logs; redact IPs in logs/bugreports as already enforced in `hopak bugreport`!). Publish a standard DPA + EU-only data-residency option on Hetzner/OVH EU servers. |

---

## 4. Explicit Go / No-Go Decision Gates

A solo founder's biggest strategic mistake is drifting for 24 months in the "messy middle" — spending 18 months building enterprise SaaS billing for a product nobody uses, OR under-investing when real commercial pull is staring them in the face. Use these **three objective gates** to pick the right path with discipline.

### Gate 1 — End of Month 2 (Post-OSS Alpha Launch)
*Question: Does the developer/security community actually care about Hopak's core architecture?*

| Metric | Green (Proceed to Phase 1) | Yellow (Iterate 30 Days) | Red (Pivot Positioning / Stay Personal Tool) |
|---|---|---|---|
| **GitHub Stars (cumulative)** | ≥ 1,000 | 300–999 | < 300 after HN + Reddit + Lobste.rs |
| **Real external deployments (reported/verified)** | ≥ 30 active Linux/iOS meshes | 10–29 meshes | < 10 external users running it past day 1 |
| **Inbound security/team interest** | ≥ 5 qualified team conversations or 1+ grant shortlist | 1–4 conversations | 0 commercial/team inquiries |

- **If Red:** Do **not** incorporate or spend money on Apple Org / SaaS infrastructure. Keep Hopak as a lean, high-craft personal/OSS project you enjoy maintaining.

### Gate 2 — End of Month 6 (Post-macOS/iOS TestFlight + Design Partners)
*Question: Will people pay real money for managed convenience + team features, or do they only want free self-hosted OSS?*

| Metric | Green (Build Phase 2–3 SaaS) | Yellow (Stay OSS + Consulting) | Red (Stop Commercializing) |
|---|---|---|---|
| **Weekly Active Meshes (WAM)** | ≥ 200 (community + TestFlight) | 50–199 | < 50 |
| **iOS / macOS 30-day retention** | ≥ 40% of TestFlight installers active at Day 30 | 20–39% | < 20% (UX/stability not ready) |
| **Paying Design Partners** | ≥ 5 teams paying ≥ $250/mo (≥ $1,250–$2,500 MRR) | 2–4 teams paying | 0–1 paying teams after 15+ sales calls |
| **Measured Relay Ratio** | ≤ 25% of traffic relayed (proves high-margin unit economics) | 26–40% relayed | > 50% relayed (fix NAT traversal first!) |

- **Decision Fork at Gate 2:**
  - **Green:** Commit to Phase 2 (Windows/Android + Shape-3 OIDC/Web UI) and Phase 3 (Audit + Managed Cloud).
  - **Yellow:** Keep Hopak 100% open source (`MIT OR Apache-2.0`), fund maintenance via NLnet/STF grants + capped consulting, do **not** take on 24/7 managed SaaS SLA overhead.

### Gate 3 — End of Month 12–15 (Commercial Trajectory Fork: Bootstrapped Micro-SaaS vs. Seed Round)
*Question: Once Hopak Cloud is live and audited, should the founder stay bootstrapped or raise venture capital?*

| Path | Objective Trigger Criteria | Target Outcome |
|---|---|---|
| **Path 1: Thriving Pure OSS + Grants** | < $3k MRR by Month 15, strong OSS adoption (≥ 3k stars), weak willingness-to-pay for hosted relays | Zero burn, high reputation, funded by grants/sponsors/occasional enterprise support contracts. |
| **Path 2: Profitable Bootstrapped Micro-SaaS (Default Recommended)** | **$5k–$15k MRR** by Month 15–18, ≥ 80% gross margin, < 3% monthly net churn, steady organic inbound from OSS + PQC/EU niche | Solo founder + 1–2 senior Rust/platform contractors; **$10k–$25k+ MRR** ($120k–$300k ARR) with 100% ownership, zero investor pressure, sustainable 24/7 on-call rotation. |
| **Path 3: Institutional Seed Round ($1.5M–$3M)** | **≥ $15k–$25k MRR** growing **≥ 15–20% MoM**, ≥ 3 enterprise/sovereign LOIs ($25k–$100k ACV each) blocked solely by headcount (SOC 2, 24/7 SRE, enterprise sales, FIPS 140-3 validation) | Raise a focused security/infra seed round from EU/US deep-tech funds to hire a 6–8 person team (Windows/Android leads, SRE, security engineer, enterprise AE) and capture the PQC/sovereign zero-trust overlay category. |

---

## 5. Immediate Next 14-Day Founder Action Plan

If you start executing tomorrow, do these seven steps in exact order:

1. **Days 1–2:** Fix `ISSUES.md` `#101` (`tests/m2-netns.sh` case 5) and `#102` (`tests/docker/quic.sh` case 4b); verify 100% pass across `gate.sh --workspace --msrv` and all netns/Docker suites.
2. **Days 3–4:** Run real-hardware M1/M2 verification on your hub (`#90`, `#100`, reboot/cutover) and update `tools/status.toml` + `README.md` top paragraph so every public claim is strictly true.
3. **Days 5–6:** Add `SECURITY.md`, `CONTRIBUTING.md`, and `.github/workflows/ci.yml` + release workflow (`.deb`, AUR `PKGBUILD`, static/glibc Linux tarballs, GHCR Docker image, 2-minute Docker Compose sandbox).
4. **Days 7–8:** Install `cargo-fuzz`, run overnight fuzz campaigns across all **19 fuzz targets across 7 packages** (`#4`), and document fuzz coverage in `SECURITY.md` (and fix the stale "10 fuzz targets" line in `README.md`).
5. **Days 9–10:** Verify `https://digitwolf.github.io/hopak/` + `defense-report.html` are live; record a crisp 60-second `hopak dash` + QR-onboarding + UDP-defense demo clip for `README.md`.
6. **Days 11–12:** Draft Tech Blog Post #1 (*Keyless `AF_UNIX` Coordinator*) and Post #2 (*CNSA 2.0 QUIC at 2.84 Gbps*); draft your NLnet NGI0 Entrust/Commons grant application (referencing the verified repo and audit need).
7. **Days 13–14:** Soft-launch on `r/rust` with Post #1, collect the first 20 critical comments, fix every rough edge found, and schedule the main **Show HN** launch for the following Tuesday–Thursday at 13:30 UTC.
