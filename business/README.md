# Hopak — Business & Go-To-Market Plan (Executive Summary)

**Date:** 2026-12-05  
**Repository:** `digitwolf/hopak` · **License:** `MIT OR Apache-2.0`  
**Audience:** Founder / Technical Owner (solo-bootstrapped, pragmatic execution focus)

---

## TL;DR Strategic Recommendation

**Execute a Hybrid Phased Open-Source → Managed Service ("Hopak Cloud") Path — strictly gated by platform completion and paying design-partner proof, NOT premature SaaS billing.**

Hopak has built genuinely rare systems engineering depth in a 13-crate sans-IO Rust workspace: a **keyless `AF_UNIX`-only coordinator** where an owner-signed Roster governs both membership and policy, **CNSA 2.0 post-quantum stealth QUIC (`ML-KEM-1024 + ML-DSA-87`) at 2.82–2.90 Gbps** loopback (`2.55–2.58 Gbps` Docker TUN, `0 B` scanner reply), **blind nested kernel relaying** verified across a **10,000-seed simulator**, and a **pre-conntrack adaptive UDP port defense firewall (`58.05 Mpps` `FastDropCache`, `93.9%–99.4%` goodput under live flood)**.

However, **Hopak is NOT commercially ready today.** It runs only on Linux (built from source) and sideloaded iOS spoke mode (via locally patched `xtool` 1.24) — with **zero Windows, macOS, or Android clients, zero App Store distribution, zero TCP/443 fallback, zero fuzzing hours executed across its 19 fuzz targets (`#4`), and zero external security audit.** Launching paid SaaS today would burn credibility and months of founder time.

**The winning monotonic sequence:**
1. **Months 1–2 (Phase 0 — OSS Alpha Launch → Gate 1):** Close `#101`/`#102`, ship `.deb`/AUR/Docker binaries, `SECURITY.md` (with an honest unaudited disclaimer), and overnight fuzzing across all 19 targets (`#4`). Launch on `r/rust` → Lobste.rs → **Show HN**, and apply for an **NLnet NGI0 / Sovereign Tech Fund** grant to co-fund the cryptographic audit.
2. **Months 3–6 (Phase 1 — Daily Driver → Gate 2):** Incorporate + get an **Apple Organization Developer Account** (mandatory under App Store Guideline 5.4 for VPN apps), ship **iOS full-member TestFlight/App Store** + **macOS client** (reusing `hopak-engine` + `NEPacketTunnelProvider`), and launch a 1-command Shape-2 VPS blind-relay installer. Recruit **5–10 paying design partners** (`$250–$500/mo`).
3. **Months 7–12 (Phase 2A — Commercial Team Beta MVP → Gate 3):** With platform contractor/OSS contributor help, ship **Windows + Android**, Shape-3 public control transport (`DESIGN.md` §15.6), **OIDC/SSO + local-signing WASM Web UI** (preserving the keyless coordinator!), and **TCP/443 blind-relay fallback**; execute the external cryptographic audit in Months 11–13. *(Defer Policy v2 / `WhoIs` / zero-CA SSH-mTLS into **Phase 2B**, Months 13–16, so solo bandwidth stays realistic!)*
4. **Months 13–18 (Phase 3 — Audited Hopak Cloud GA & Enterprise):** Publish the independent audit report (`$35k–$100k`, grant-offset), launch the **Hetzner/OVH EU+NA blind relay fleet** (**81%–88% gross margin**), and scale self-serve **Personal Pro (`$4/mo`)**, **Team (`$6/seat/mo`)**, and **Sovereign Enterprise (`$14/seat/mo`, `$1,500/mo` min)**.

---

## Key Numbers at a Glance

| Dimension | Verified Figure / Target | Source Document |
|---|---|---|
| **Core License** | **`MIT OR Apache-2.0`** forever (zero rug-pull vs. Tailscale proprietary, NetBird AGPLv3, ZeroTier BSL 1.1) | [01](./01-product-audit-and-positioning.md) · [02](./02-market-and-competitive-analysis.md) · [03](./03-monetization-and-unit-economics.md) |
| **Verified Technical Proof Points** | **2.82–2.90 Gbps** S7 loopback / **2.55–2.58 Gbps** Docker TUN CNSA 2.0 QUIC (`0.94–1.13 ms` p50 handshake, `0 B` stealth reply); **58.05 Mpps** `FastDropCache` (`93.9%–99.4%` flood retention); **39.02 KiB** mobile defense peak; **10,000-seed** sim; Miri-clean `hopak-ffi` | [01 §2.1](./01-product-audit-and-positioning.md) |
| **Primary Wedge** | **Cryptographic sovereignty & zero-trust control plane** + full **CNSA 2.0** (`ML-KEM-1024 + ML-DSA-87`, Jan 2027 NSS mandate) + **EU NIS2** + **stealth/DDoS resilience** *(Note: Tailscale v1.106 already ships hybrid `ML-KEM-768` PSK free — PQC alone is not enough!)* | [01 §3–§5](./01-product-audit-and-positioning.md) · [02 §1–§2](./02-market-and-competitive-analysis.md) |
| **Pricing Architecture** | **OSS:** `$0` · **Cloud Free:** `$0` (1u/5d/10 GB relay) · **Personal Pro:** **`$4/mo`** annual (`$48/yr`) · **Team:** **`$6/seat/mo`** · **Sovereign Enterprise:** **`$14/seat/mo`** (`$1,500/mo` min) | [03 §3](./03-monetization-and-unit-economics.md) |
| **Relay Bandwidth Unit Economics (`1.15×` nested framing)** | **Hetzner/OVH blended (`$0.002/GB`):** **`$0.023/user/mo`** at 50 GB / 20% relayed (**84.7% Team CM**; stays **82.1%** even at 200 GB / 40% relayed!) vs. **AWS EC2 (`$0.090/GB`):** **`$8.28/user/mo` (-52.9% CM)** | [02 §3](./02-market-and-competitive-analysis.md) · [03 §4](./03-monetization-and-unit-economics.md) |
| **Break-Even & Solo Milestones** | **Infra+OpEx break-even (`$370/mo`):** 73 Team seats or 105 Personal Pro users · **`$5k MRR`:** `+$3.7k/mo` net · **`$10k MRR`:** `+$7.1k/mo` net · **`$25k MRR`:** `+$15.2k/mo` net *(pre-founder salary)* | [03 §5](./03-monetization-and-unit-economics.md) |
| **24-Month Projected SaaS MRR** | **Conservative:** `$5,080` (`$61k ARR`) · **Base:** **`$14,480`** (`$174k ARR`, `+$92.3k` 24m net w/ audit grant, `~$3.8k/mo` avg pre-salary) · **Upside:** `$33,420` (`$401k ARR`) | [03 §6](./03-monetization-and-unit-economics.md) |
| **Major Non-Recurring Cash Gates** | Legal/Org/Export/Trademark: **`$4,500`** (Phase 1) · Independent Crypto Audit: **`$35k–$100k`** (base `$55k`, target NLnet/STF grant co-funding in Months 11–13) | [03 §4.2](./03-monetization-and-unit-economics.md) · [05 §3](./05-roadmap-risks-and-execution-plan.md) |

---

## Navigation Index (Complete Business Plan)

| # | Document | What It Covers |
|---|---|---|
| **01** | [**01-product-audit-and-positioning.md**](./01-product-audit-and-positioning.md) | Unvarnished audit of Hopak's 13-crate codebase, verified benchmarks vs. missing commercial blockers, true technical moats vs. table stakes, 4 ranked ICPs, and strict messaging guardrails (what you can vs. cannot claim today). |
| **02** | [**02-market-and-competitive-analysis.md**](./02-market-and-competitive-analysis.md) | Live 2025–2026 competitive matrix (Tailscale, Headscale, NetBird, ZeroTier, Nebula, Twingate, Cloudflare ZT, OpenZiti, AmneziaWG/Rosenpass), regulatory tailwinds (CNSA 2.0 2027/2030, EU NIS2, DPI blocking), verified Hetzner/OVH/Vultr/Fly/AWS egress COGS (`1.15×` nested relay), and durability stress-tests. |
| **03** | [**03-monetization-and-unit-economics.md**](./03-monetization-and-unit-economics.md) | Strategic fork comparison, zero-rug-pull license boundary (`MIT OR Apache-2.0` core vs. commercial cloud plane), pricing tiers, per-seat COGS & gross margin math, relay-ratio sensitivity (10%–40% relayed; Hetzner vs. AWS), break-even milestones, 24-month P&L (Conservative / Base / Upside), and founder runway reality check. |
| **04** | [**04-open-source-and-gtm-launch-plan.md**](./04-open-source-and-gtm-launch-plan.md) | P0 pre-launch readiness checklist (so you don't waste your one HN spike), 90-day launch playbook across `r/rust`, Lobste.rs, Show HN, `r/selfhosted`, `r/WireGuard`, `r/netsec`, 4 flagship engineering blog posts, Shape 1→2→3 PLG funnel, Design Partner program, and non-dilutive NLnet/STF + consulting bridge. |
| **05** | [**05-roadmap-risks-and-execution-plan.md**](./05-roadmap-risks-and-execution-plan.md) | Strictly monotonic, business-prioritized Phase 0–3 roadmap (Linux Alpha → Apple Org/macOS/iOS → Win/Android/Shape-3/TCP-443 MVP → Audit/Managed Cloud + Phase 2B Identity), technical/market/legal risk register (incl. Apple Guideline 5.4, BIS EAR, blind-relay vs. VPN-exit liability, kernel ≥6.17), objective Gates 1–3, and immediate 14-day action plan. |

---

## Immediate Decision Required From Founder

Before writing new features, commit to **Phase 0 (Next 14 Days)**: fix `#101`/`#102`, run the first overnight `cargo-fuzz` pass across all 19 targets (`#4`), publish `.deb`/AUR/Docker releases + `SECURITY.md`, update the stale `README.md` intro, and run the **Gate 1 OSS launch test** before spending a single dollar on incorporation, Apple Org enrollment, or cloud SaaS billing.
