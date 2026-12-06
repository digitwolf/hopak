# 03 — Monetization Strategy, Licensing & Unit Economics

> **Document Purpose:** Founder-actionable monetization strategy, open-source license boundary, pricing architecture benchmarked against live 2025–2026 competitors ([02 Market & Competitive Analysis](./02-market-and-competitive-analysis.md)), and exact COGS, break-even, sensitivity, and 24-month financial modeling for **Hopak Cloud** (Shape 3).
>
> **Related Docs:** [Executive Summary](./README.md) · [01 Product Audit & Positioning](./01-product-audit-and-positioning.md) · [02 Market & Competitive Analysis](./02-market-and-competitive-analysis.md) · [04 Open-Source & GTM Launch Plan](./04-open-source-and-gtm-launch-plan.md) · [05 Roadmap, Risks & Execution Plan](./05-roadmap-risks-and-execution-plan.md)

---

## 1. Strategic Fork Analysis

Hopak was built under requirement **R4** (`DESIGN.md` §1.1): *"personal deployment first, buildable by one developer, able to grow into a multi-tenant managed service."* As Hopak approaches its first public release, there are three distinct business paths:

| Option | Description | Pros | Brutal Cons | Verdict |
|---|---|---|---|---|
| **Option A: Pure Open Source + Sponsorship / Consulting** | Keep Hopak 100% self-hosted (`MIT OR Apache-2.0`). Monetize only via GitHub Sponsors, NLnet/STF grants, and custom deployment/PQC consulting. | Zero 24/7 SRE on-call burden; zero Stripe/VAT/DPA overhead; pure engineering credibility. | GitHub Sponsors rarely exceed **$200–$800/mo** even for popular infra repos. Consulting caps out at billable hours and steals time from Windows/macOS/Android engineering. Difficult to fund a **$55k–$100k** external crypto audit repeatedly. | **Viable fallback** if Gate 2 shows weak SaaS pull — **not** a scalable business. |
| **Option B: Immediate Open-Core SaaS ("Hopak Cloud" First)** | Skip OSS momentum, build Shape-3 billing/OIDC/multi-region relays immediately, and launch directly as a paid Tailscale competitor. | Earlier shot at recurring SaaS revenue if demand exists. | **Fatal trap today.** Hopak lacks Windows, macOS, Android, App Store iOS, TCP/443 fallback, and an external security audit ([01 §2.3](./01-product-audit-and-positioning.md)). Launching paid SaaS before those exist burns 6–12 months building billing for a tiny Linux-only audience. | **Reject.** Guaranteed premature scaling failure. |
| **Option C: Hybrid Phased Path (OSS-First → Managed Service on Gates)** | Launch Shape 1/2 as a rock-solid `MIT OR Apache-2.0` OSS project first. Use grants + capped design-partner consulting as a Months 1–12 bridge while shipping macOS/iOS App Store → Windows/Android → Shape-3. Launch **Hopak Cloud** only after Gate 2 proves paying demand. | De-risks every major investment (Apple Org, Windows/Android, $55k audit, relay fleet) with objective evidence; builds an organic PLG funnel (Shape 1 → Shape 2 → Shape 3); preserves optionality to stay bootstrapped or raise seed. | Requires founder discipline to say **"no"** to premature SaaS billing in Months 1–6 and **"yes"** to boring platform work (macOS/Windows/Android) over novel protocol features. | **Recommended.** Only realistic path for a solo founder. |

---

## 2. License Strategy: Zero Rug-Pull as a Commercial Moat

Every major competitor has created friction around licensing or control-plane trust ([02 §1 & §2.4](./02-market-and-competitive-analysis.md)):
- **Tailscale:** BSD-3 client, **proprietary** SaaS control plane.
- **NetBird:** BSD-3 client, **AGPLv3** server (`management/`, `signal/`, `relay/`).
- **ZeroTier:** **BSL 1.1** (source-available, commercial license required).

### Hopak's Hard Boundary: Permissive Core Forever, Commercial Operations Plane

**Keep the entire 13-crate Hopak mesh stack permanently dual-licensed `MIT OR Apache-2.0`** (zero CLA friction, zero BSL/SSPL/AGPL rug-pull, `cargo deny` enforcing zero GPL/AGPL dependencies).

Why this *increases* commercial revenue rather than cannibalizing it:
1. **Trust Asset in Security Procurement:** CISOs, EU sovereign buyers, and Hacker News engineers adopt permissively licensed security software far faster than AGPL/BSL equivalents — creating a larger top-of-funnel for managed hosting.
2. **Nobody Wants to Run a Global Blind-Relay Fleet + SSO + HSM PKI:** Even when `hopakd` and `hopak-coord` are 100% free OSS, operating 6–12 globally distributed blind relays with 99.95% uptime, Anycast/GeoDNS failover, OIDC/SCIM directory sync, immutable SIEM log streaming, and App Store/MDM distribution costs far more in engineering time than **$6/seat/month**.

| Layer | License & Availability | Concrete Components |
|---|---|---|
| **Core Mesh (Free & Open Source Forever)** | **`MIT OR Apache-2.0`** (public GitHub repo) | All 13 core crates (`hopak-proto`, `hopak-trust`, `hopak-policy`, `hopak-core`, `hopak-kernel`, `hopak-quinn`, `hopak-host`, `hopak-engine`, `hopak-coord`, `hopak-ffi`, `hopak-sim`, `hopakd`, `hopak`), CNSA 2.0 PQC QUIC (`SelfIssued` + CLI `OwnerCa`), adaptive UDP port defense, Shape 1 & Shape 2 self-hosted blind relays, Policy v1/v2, `hopak dash`, and native OS clients. |
| **Hopak Cloud & Enterprise Plane (Commercial SaaS / Licensed Add-On)** | **Commercial Hosted Service / Enterprise License** (separate private repos consuming OSS crates as libraries) | (1) Multi-region managed **blind relay fleet** (EU/NA/APAC Hetzner/OVH PoPs + TCP/443 blind-relay carrier + automated failover);<br>(2) Managed multi-tenant **Shape-3 keyless coordinator** (per-mesh isolated stores, HA, automated backups, per-node roster views);<br>(3) **Local-signing Admin Web UI** — browser WASM `hopak-trust` decrypting a locally held sealed authority key (optionally wrapped via WebAuthn-PRF / hardware security key, or bridged to local `hopak admin`, since raw WebAuthn signs `SHA-256(authenticatorData \|\| clientDataHash)` rather than raw Ed25519 Roster payloads unless `hopak-trust` later adds a WebAuthn assertion verifier) — paired with **OIDC/SAML/SCIM** sync and **30–365 day immutable audit log / SIEM streaming**;<br>(4) **Enterprise Sovereignty Pack:** HSM/KMS-backed offline `ML-DSA-87` Owner CA workflows, dedicated EU/country-pinned relay clusters, CNSA 2.0 / NIS2 compliance documentation, SOC 2 / ISO 27001 reports, and contractual SLAs. |

> **Architectural Invariant Preserved Even in SaaS:** Unlike Tailscale or NetBird Cloud, **Hopak Cloud never holds a customer's authority private key and never decrypts mesh traffic.** Even if Hopak Cloud's servers were subpoenaed or compromised, the operator cannot forge a member, widen a firewall rule, or read peer-to-peer packets (`DESIGN.md` §1.2, §10.1).

---

## 3. Pricing & Packaging Architecture

Benchmarked directly against verified 2025–2026 competitor anchors ([02 §1](./02-market-and-competitive-analysis.md)): Tailscale (`$0` Personal / `$8` Standard / `$18` Premium / `~$1,750/mo` Enterprise), NetBird (`€0` Free / `€6` Team / `€12` Business), Cloudflare Zero Trust (`$0` up to 50 users / `$7` PAYG), Managed Nebula (`$1/host`), and ZeroTier (`$18/mo` for 10 devices).

| Tier | Price | Target ICP | Included Allowances | Key Capabilities |
|---|---|---|---|---|
| **Self-Hosted OSS** *(Shape 1 & 2)* | **$0 forever** (`MIT OR Apache-2.0`) | Homelabbers, Linux/Rust devs, air-gapped & DIY teams | Unlimited users, unlimited devices, unlimited self-hosted relays | Full core mesh, Kernel WG + CNSA 2.0 PQC QUIC, pre-conntrack UDP defense, `hopak dash`, stock WG spokes, self-hosted `hopak-coord` + VPS blind relays. |
| **Hopak Cloud Free** *(Shape 3 Starter)* | **$0 / mo** | Evaluating developers & solo testers | **1 user**, up to **5 devices**, **10 GB/mo** managed blind-relay fair-use cap | Hosted keyless coordinator, global blind relay access (EU/NA), official iOS/macOS/Win/Android apps, local-signing Web UI. *(Strictly non-commercial; capped to prevent relay abuse.)* |
| **Personal Pro** | **$4 / mo** *(billed annually at **$48/yr**)* or **$5 / mo** monthly | Power users, travelers, privacy/hostile-network individuals | **1 user** (up to 3 family/personal identities), **25 devices**, **150 GB/mo** managed blind-relay allowance (soft-throttled, never surprise-billed) | Global EU/NA/APAC blind relay fleet, **TCP/443 blind-relay carrier**, full CNSA 2.0 PQC QUIC + stealth mux, official App Store / TestFlight apps, hosted keyless coordinator HA. *(Cheaper than renting a €5.50–€6.50/mo VPS!)* |
| **Team** | **$6 / seat / mo** *(~$5.50/seat annual; minimum 3 seats)* | Security-conscious dev teams, EU SMBs, startups (5–100 seats) | **10 devices/seat** (+`$0.50`/extra server/headless node), **50 GB/seat/mo** pooled blind-relay allowance | Everything in Personal Pro + **OIDC/SSO** (Google/GitHub/Okta/Entra/Keycloak), **local-signing Web UI** (WASM `hopak-trust` + multi-authority ranks), **Policy v2** + `WhoIs` + zero-CA SSH/mTLS *(Phase 2B)*, **30-day audit logs**, EU-only relay pinning, email SLA (next business day). *(Undercuts Tailscale Standard $8/seat; matches NetBird Team €6/seat with permissive core + keyless trust.)* |
| **Sovereign Enterprise** | **$14 / seat / mo** *(annual contract, **$1,500/mo** / $18k ACV minimum — ≥108 seats or flat floor)* | EU regulated enterprises (NIS2/DORA), fintech, defense-adjacent & CNSA 2.0 adopters | **Unlimited devices**, **100 GB/seat/mo** pooled relay (or custom dedicated 1–10 Gbps unmetered EU relays) | Everything in Team + **SCIM** provisioning, **per-node roster views** (contractor isolation), **HSM/KMS Owner CA (`ML-DSA-87`)** workflows, **365-day SIEM log streaming**, **dedicated EU/country-pinned bare-metal relays**, custom MSA/DPA, CNSA 2.0 compliance attestation kit, **99.95% SLA** & priority support. *(Undercuts Tailscale Premium $18/seat while delivering cryptographic sovereignty.)* |

**Optional Add-Ons (Clean Margin Expansion):**
- **Dedicated Country-Pinned Bare-Metal Blind Relay (1 Gbps unmetered EU/NA):** **$99 / mo** (COGS: ~$45/mo Hetzner/OVH dedicated box -> **55% margin**, high enterprise perceived value).
- **Extra Headless Server Nodes (Team tier above 10 devices/seat):** **$0.50 / node / mo** (aligned with NetBird €0.50/extra machine and half of Managed Nebula's $1/host).
- **Self-Hosted Enterprise Support & Sovereignty Pack (no Hopak Cloud dependency):** **$2,400 / yr** starter (up to 50 seats) -> custom (mirrors NetBird's ~€2,000/yr self-hosted commercial anchor).

---

## 4. Unit Economics & COGS Model (Exact Arithmetic)

All infrastructure figures below align strictly with the verified 2025–2026 benchmarks in [02 §3](./02-market-and-competitive-analysis.md) and Hopak's measured nested-relay packet sizes:
- **Nested blind-relay egress accounting (`1.15×`):** Hopak relays carry **double-encapsulated** end-to-end tunnels. For a `1,280 B` inner payload, measured outer packets are **1,420–1,440 B** for nested WireGuard (`DESIGN.md` §16.1 S2: `+10.9%–12.5%`) and **1,458–1,478 B** for nested CNSA 2.0 PQC QUIC (`tools/status.toml` S9: `+13.9%–15.5%`). Ingress to the relay is free; exiting to the destination peer therefore bills a conservative **`1.15 ×` GB of relay egress** per GB of relayed user payload.
- **Sovereign EU/NA Relay Fleet COGS:** Hetzner EU/US overage is **€1.00/TB (~$1.08/TB)** after 20 TB/VM included in EU; OVHcloud EU/NA is **unmetered**; Hetzner SG is **€7.40/TB (~$8.00/TB)**; Vultr is **$10.24/TB**. Modeling a conservative blended marginal egress rate of **$0.002 / GB ($2.00 / TB)** for EU/NA-weighted fleets (vs. **$0.005 / GB** APAC-heavy, and AWS EC2 at **$0.090 / GB** decimal = `$90.00 / TB`, or `$92.16 / TiB` binary).
- **Payment Processing / Merchant of Record (MoR):** Using **Paddle / Lemon Squeezy** (`5% + $0.50` per invoice) for self-serve tiers to offload EU VAT and US state sales tax compliance from a solo founder; **1.5%** ACH/wire/invoicing overhead on annual Enterprise contracts.

> **Why Annual Billing Matters on Personal Pro:** On a **$5/mo monthly** invoice, a `5% + $0.50` MoR fee costs **$0.75/mo (15.0% of revenue!)**. Defaulting Personal Pro to **$48/yr ($4.00/mo)** cuts the MoR fee to `$2.90/yr` (**$0.24/mo = 6.0% of revenue**), lifting contribution margin from **80.5%** to **88.4%** while pulling cash forward!

### 4.1 Per-Unit Variable COGS & Contribution Margin by Tier

| Metric (Per Paid User / Seat / Month) | Personal Pro (Annual `$48/yr`) | Personal Pro (Monthly `$5/mo`) | Team (`$6/seat`, avg 8 seats) | Sovereign Enterprise (`$14/seat`, avg 125 seats) |
|---|---:|---:|---:|---:|
| **Monthly Price (ARPU)** | **$4.00** | **$5.00** | **$6.00** | **$14.00** |
| Assumed Total Mesh Traffic / User | 50 GB | 50 GB | 50 GB | 100 GB |
| Assumed Relayed Fraction (M3 P2P = 80% / 75% direct) | 20% | 20% | 20% | 25% |
| Billable Relay Egress (`Traffic × Relay% × 1.15`) | 11.50 GB | 11.50 GB | 11.50 GB | 28.75 GB |
| **1. Relay Bandwidth COGS (`@ $0.002/GB` Hetzner/OVH)** | **$0.023** | **$0.023** | **$0.023** | **$0.058** |
| *(Memo: Same Bandwidth on AWS EC2 `@ $0.090/GB`)* | *($1.035)* | *($1.035)* | *($1.035)* | *($2.588)* |
| **2. Coordinator Compute & SQLite/Log Storage** | $0.050 | $0.050 | $0.080 | $0.200 |
| **3. Support / Ticketing / Dedicated Infra Alloc.** | $0.150 | $0.150 | $0.450 | $1.800 |
| **4. Payment / MoR Fee** | $0.242 | $0.750 | $0.363 | $0.210 |
| **Total Variable COGS / Unit / Month** | **$0.465** | **$0.973** | **$0.916** | **$2.268** |
| **Contribution Margin ($ / Unit / Month)** | **$3.535** | **$4.027** | **$5.085** | **$11.732** |
| **Contribution Margin (%)** | **88.4%** | **80.5%** | **84.7%** | **83.8%** |

**Free Cloud Tier COGS Check (Anti-Leakage Audit):**
- A Free Cloud Starter user (capped at 10 GB/mo relay) averages ~2 GB/mo relayed traffic -> `2 × 1.15 × $0.002 = $0.0046/mo` bandwidth + `$0.02/mo` coordinator storage = **~$0.025 / free user / month**.
- Even at a 10:1 Free-to-Paid ratio (**2,000 Free Cloud users**), total free-tier variable load is **~$50/mo** (`4.6 TB/mo` egress) — absorbed entirely inside the >50 TB bundled egress of our fixed starter relay fleet!

### 4.2 Fixed Infrastructure COGS, Operating Overhead & Non-Recurring Investments

| Cost Category | Monthly / One-Time | Breakdown & Notes |
|---|---:|---|
| **Fixed Cloud Fleet COGS (Launch, 6 PoPs)** | **$150 / mo** | 6-region HA blind relay fleet (2× Hetzner EU, 2× Hetzner US, 1× OVH EU/NA, 1× Hetzner SG/Vultr APAC: **~$60/mo** w/ >50 TB bundled) + 2× HA `hopak-coord` VMs (**~$35/mo**) + monitoring, DNS, backups, email (**~$55/mo**). Scales to **$300–$600/mo** in Year 2 (10–12 PoPs + EU enterprise cluster). |
| **Baseline Solo-Founder OpEx** | **$220 / mo** | Apple Developer Organization Program (**$99/yr = $8.25/mo**), macOS GitHub Actions / Xcode Cloud CI (~$60/mo), domains/email/status page (~$30/mo), entity bookkeeping & software (~$122/mo). *(Excludes founder salary & contractors; contractors modeled separately as revenue scales.)* |
| **One-Time Legal, Entity & Compliance (Months 3–5)** | **$4,500** *(one-time)* | Entity incorporation + D-U-N-S (mandatory for Apple Guideline 5.4 VPN Org account), BIS EAR encryption export consultation, USPTO/EUIPO trademark check & filing. |
| **Third-Party Cryptographic & Protocol Audit (Months 11–13)** | **$35,000 – $100,000** *(base model: **$55,000**)* | Covers `hopak-trust`, `hopak-quinn` (stealth mux, `certs.rs`, `verify.rs`), `hopak-core::defense`, `hopak-ffi`. **Funding strategy:** Target **NLnet NGI0 / Sovereign Tech Fund** (€50k ≈ $54k non-dilutive grant + bundled ROS audit) so founder cash outlay drops from $55k to **~$0–$5k**. Both grant-offset and 100%-self-funded cash flows are shown in §6. |

### 4.3 Relay Ratio & Provider Sensitivity Analysis (Team Tier @ `$6.00/seat/mo`)

What happens if real-world NAT traversal performs worse than expected (**40% relayed** instead of **10%–20%**), or heavy engineering teams push **200 GB/user/month**? Non-bandwidth variable COGS on Team = `$0.08 (coord) + $0.45 (support) + $0.3625 (MoR) = $0.8925/seat`.

| Total Mesh Traffic / Seat | Relayed % | Billable Relay Egress (`×1.15`) | Hetzner/OVH EU+NA (`$0.002/GB`) | APAC-Heavy Mix (`$0.005/GB`) | AWS EC2 Trap (`$0.090/GB`) |
|---:|---:|---:|---:|---:|---:|
| **50 GB / mo** | **10%** | 5.75 GB | `$0.011` (**84.9%** CM) | `$0.029` (**84.6%** CM) | `$0.518` (**76.5%** CM) |
| **50 GB / mo** | **20%** *(Base)* | 11.50 GB | `$0.023` (**84.7%** CM) | `$0.058` (**84.2%** CM) | `$1.035` (**67.9%** CM) |
| **50 GB / mo** | **40%** *(Hard NAT)* | 23.00 GB | `$0.046` (**84.4%** CM) | `$0.115` (**83.2%** CM) | `$2.070` (**50.6%** CM) |
| **200 GB / mo** | **10%** | 23.00 GB | `$0.046` (**84.4%** CM) | `$0.115` (**83.2%** CM) | `$2.070` (**50.6%** CM) |
| **200 GB / mo** | **20%** | 46.00 GB | `$0.092` (**83.6%** CM) | `$0.230` (**81.3%** CM) | `$4.140` (**16.1%** CM) |
| **200 GB / mo** | **40%** *(Stress)* | 92.00 GB | `$0.184` (**82.1%** CM) | `$0.460` (**77.5%** CM) | **`$8.280` (-52.9% CM!)** |

**Key Economic Takeaway:** Even with full `1.15×` double-encapsulation overhead, running blind relays on Hetzner/OVH makes Hopak Cloud **almost immune to relay-ratio swings** (84.9% -> 82.1% contribution margin under a 16× jump in relayed egress!). Running the exact same fleet on AWS EC2 produces **-52.9% negative contribution margin** under heavy relayed load. **Rule:** Never run production blind relays on AWS/GCP egress.

---

## 5. Break-Even & Solo-Founder Milestone Math

### 5.1 Operating Break-Even (Covering `$370/mo` = `$150` Fixed Cloud COGS + `$220` Baseline OpEx)
- **Pure Personal Pro (`$4/mo`, `$3.535` CM):** **105 annual subscribers** (`$420 MRR`).
- **Pure Team (`$6/seat`, `$5.085` CM):** **73 seats** (~10 small teams of 8; `$438 MRR`).

### 5.2 Solo Bootstrapped Founder Revenue Milestones (`$5k` / `$10k` / `$25k` MRR)

| Milestone | Realistic Tier Mix | SaaS MRR / ARR | Total COGS (Fixed + Var) | Gross Margin | OpEx (Excl. Founder Salary) | Monthly Pre-Founder-Salary Net | Founder Support Load |
|---|---|---:|---:|---:|---:|---:|---|
| **$5k MRR** *(Ramen-Profitable Solo)* | 440 Personal Pro + 540 Team seats (~67 teams) + 0 Enterprise | **$5,000 / mo** (`$60k ARR`) | `$949` (`$250` fixed + `$699` var) | **81.0%** | `$350` | **$3,701 / mo** | ~5–8 hrs/wk (solo manageable) |
| **$10k MRR** *(Full-Time Solo + Reserve)* | 625 Personal Pro + 925 Team seats (~115 teams) + 140 Ent seats (1 org ≥ `$1.5k` floor) | **$10,010 / mo** (`$120k ARR`) | `$1,755` (`$300` fixed + `$1,455` var) | **82.5%** | `$1,200` *(incl. PT support/SRE contractor)* | **$7,055 / mo** | ~10–12 hrs/wk (needs PT contractor for EU/US on-call) |
| **$25k MRR** *(Micro-SaaS + 1 Engineer)* | 1,250 Personal Pro + 2,100 Team seats (~262 teams) + 530 Ent seats (~4 orgs) | **$25,020 / mo** (`$300k ARR`) | `$4,305` (`$600` fixed + `$3,705` var) | **82.8%** | `$5,500` *(1 PT/FT engineer + SRE tooling)* | **$15,215 / mo** | Sustainable 2-person team rotation |

*(For reference, hitting `$5k / $10k / $25k MRR` on pure Team seats alone requires `834 / 1,667 / 4,167` seats; on pure Personal Pro alone requires `1,250 / 2,500 / 6,250` annual subscribers.)*

---

## 6. 24-Month Financial Model (Conservative / Base / Upside)

**Monotonic Timeline Assumptions (Strictly Aligned with [05 Roadmap](./05-roadmap-risks-and-execution-plan.md)):**
- **Months 1–6 (Phase 0–1, Gates 1 & 2):** **$0 SaaS MRR** (no premature billing before macOS/iOS App Store exist!). Revenue comes solely from Design Partner / PQC deployment bridge contracts + small GitHub Sponsors.
- **Months 7–12 (Phase 2A, Gate 3):** Early Shape-3 Cloud Beta (Personal Pro + early Team conversions as Windows/Android/OIDC/TCP-443 roll out); **0 Enterprise seats prior to audit completion**; external cryptographic audit executed in **Months 11–13**.
- **Months 13–24 (Phase 3 + Phase 2B):** Audited **Hopak Cloud GA**, unlocking Sovereign Enterprise deals (`$14/seat`, strictly ≥ 110 seats / `$1,540/mo` per org respecting the `$1,500/mo` minimum!) in Base (starting M14) and Upside (starting M13) while consulting bridge winds down.

### 6.1 Base Case — Quarterly Snapshots (Disciplined Bootstrapped Path)

| Month | Personal Pro (`$4`) | Team Seats (`$6`) | Ent Seats (`$14`) | SaaS MRR | Bridge Rev | Total Monthly Rev | Total COGS | Gross Margin | OpEx *(Excl. Founder)* | Pre-Founder Monthly Net |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **M03** | 0 | 0 | 0 | `$0` | `$600` | `$600` | `$86` | 85.7% | `$232` | `+$282` |
| **M06** | 0 | 0 | 0 | `$0` | `$1,500` | `$1,500` | `$155` | 89.7% | `$250` | `+$1,095` |
| **M09** | 60 | 50 | 0 | `$540` | `$2,000` | `$2,540` | `$324` | 87.3% | `$300` | `+$1,916` |
| **M12** | 180 | 180 | 0 | `$1,800` | `$2,000` | `$3,800` | `$528` | 86.1% | `$350` | `+$2,922` |
| **M15** | 350 | 450 | 110 *(1 org)* | `$5,640` | `$1,500` | `$7,140` | `$1,149` | 83.9% | `$500` | `+$5,491` |
| **M18** | 550 | 800 | 150 *(1–2 orgs)* | `$9,100` | `$1,000` | `$10,100` | `$1,678` | 83.4% | `$1,200` | `+$7,222` |
| **M21** | 725 | 1,050 | 185 *(2 orgs)* | `$11,790` | `$750` | `$12,540` | `$2,105` | 83.2% | `$1,850` | `+$8,585` |
| **M24** | **900** | **1,300** | **220** *(2 orgs)* | **`$14,480`** | `$500` | **`$14,980`** | `$2,532` | **83.1%** | `$2,500` | **`+$9,948`** |

### 6.2 Scenario Comparison & 24-Month Cash Reality (Including Legal & `$55k` Audit!)

| Metric | Conservative *(Organic Micro-SaaS, 0 Enterprise)* | Base *(Audited GA + Sovereign Team/Ent)* | Upside *(Strong CNSA 2.0 / EU NIS2 Pull)* |
|---|---:|---:|---:|
| **Month 12 SaaS MRR** *(pre-Enterprise GA)* | `$740` | `$1,800` | `$3,920` |
| **Month 24 SaaS MRR (Paid Mix)** | **`$5,080`** *(400 P / 580 T / 0 E)* | **`$14,480`** *(900 P / 1,300 T / 220 E)* | **`$33,420`** *(1,600 P / 2,800 T / 730 E)* |
| **Month 24 Exit SaaS ARR** | **`$60,960`** | **`$173,760`** | **`$401,040`** |
| **Year 1 Total Revenue (SaaS + Bridge)** | `$9,200` (`$2,200` SaaS) | `$21,220` (`$5,220` SaaS) | `$35,440` (`$11,440` SaaS) |
| **Year 2 Total Revenue (SaaS + Bridge)** | `$41,580` (`$32,830` SaaS) | `$123,070` (`$110,370` SaaS) | `$245,913` (`$230,788` SaaS) |
| **24-Month Blended Gross Margin** | **80.9%** | **83.9%** | **83.9%** |
| **24-Month Cumulative Operating Net** *(Pre-Audit, Pre-Founder Salary)* | **`+$33,984`** | **`+$101,833`** | **`+$182,964`** |
| **Less: Legal/Entity/Export (`$4.5k`) + Grant-Offset Audit (`$5k` net)** | **`+$24,484`** | **`+$92,333`** | **`+$173,464`** |
| **Less: Legal (`$4.5k`) + 100% Self-Funded `$55k` Audit** | **`-$25,516` (Cash Negative!)** | **`+$42,333`** | **`+$123,464`** |

```mermaid
xychart-beta
    title "Hopak Cloud Projected SaaS MRR Across Scenarios (Months 6-24, USD)"
    x-axis ["M06", "M09", "M12", "M15", "M18", "M21", "M24"]
    y-axis "SaaS MRR (USD)" 0 --> 35000
    line [0, 240, 740, 1470, 2200, 3640, 5080]
    line [0, 540, 1800, 5640, 9100, 11790, 14480]
    line [0, 1200, 3920, 11040, 16900, 25160, 33420]
```
*(Lines from bottom to top: Conservative -> Base -> Upside.)*

### 6.3 The Brutal Cash-Flow & Founder Runway Reality Check

Look closely at §6.2 before quitting a day job or writing a $55k check:
1. **Founder Living Runway Is NOT Funded in Year 1:** Even in the **Base Case**, Year-1 pre-founder-salary net is only **`$15,192`** (~`$1,266/mo`), and the 24-month grant-offset net of **`$92,333`** averages **`~$3,847/mo` pre-tax before founder salary** (ramen-level until Month 15–18, when monthly net crosses `$5.5k–$7.2k/mo`). Solo execution in Months 1–12 **explicitly requires** personal savings runway, part-time day-job/contracting income during Phase 0–1, or non-dilutive NLnet/STF development grant funding.
2. **Do NOT Self-Fund a `$55k–$100k` Audit Out of Pocket Before Gate 2:** In the Conservative case, an un-offset `$55k` audit leaves 24-month cash at **`-$25,516`** before paying the founder a dime. Applying for **NLnet NGI0 Entrust / Commons or Sovereign Tech Fund** in Month 1–2 (co-funding the independent audit + Rust hardening) is the single highest-leverage financial move available.
3. **Never Touch AWS/GCP Egress for Relays:** Hetzner/OVH keeps contribution margins locked at **80.5%–88.4%** across every tier and relay ratio — allowing a solo founder to reach **$10k MRR** (`~$7.1k/mo` pre-salary net) on ~115 small teams + 625 personal users + 1 enterprise org, with zero venture dilution required unless Gate 3 justifies raising a seed round.
