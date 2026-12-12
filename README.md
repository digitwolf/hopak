<p align="left">
  <a href="https://digitwolf.github.io/hopak/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hopak-wordmark-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/hopak-wordmark-light.svg">
      <img alt="Hopak" src="docs/assets/hopak-wordmark-dark.svg" height="64">
    </picture>
  </a>
</p>

**[Project overview & landing page → digitwolf.github.io/hopak](https://digitwolf.github.io/hopak/)**

Hopak (гопак, say *HO-pak*) is a self-hosted post-quantum private mesh VPN in Rust (`MIT OR Apache-2.0`, `v0.7.0`) that connects your Linux servers, laptops, iPhones, and Android devices into one encrypted network using **CNSA 2.0 Post-Quantum QUIC + X.509 `ML-DSA` certificate-based mTLS by default** (with WireGuard built in as a selectable fallback)—**without handing your keys or firewall rules to a cloud vendor**.

### Why Hopak? (The Top 3 Problems It Solves)

1. **Zero-Trust Without a Cloud Middleman:** Cloud mesh VPNs rely on a vendor's server to distribute peer keys and ACLs. In Hopak, you hold a passphrase-sealed `authority.key`. Every member, phone/laptop device, and default-deny access rule lives in one signed **Roster** verified on every node *before* decoding—leaving **zero private keys** on `hopak-coord` or on blind relays.
2. **One-Command Mesh Instead of Manual Config Sprawl:** Create your hub once (`hopak admin init`), connect any phone or laptop by scanning a QR code (`hopak admin device add`—connects over **PQC QUIC + X.509 mTLS** in the Hopak app by default, with the stock WireGuard app supported as fallback), invite additional Linux nodes with a 15-minute `hpk1` token (`hopak admin invite` / `hopak join`), reach peers by name (`*.mesh.internal`), and manage everything from the CLI, `hopak dash` TUI, HTTPS Web Console (`hopak web`), or mobile app.
3. **Post-Quantum Cert Identities & Flood Hardening by Default:** Out of the box, Hopak runs **CNSA 2.0 Post-Quantum QUIC** (`ML-KEM-1024` + `ML-DSA-87` X.509 mTLS certificates at ~2.8–2.9 Gbps, with `self-issued` Roster-SPKI-pinned certs or 3-tier `owner-ca` PKI + automatic TCP/443 TLS 1.3 fallback), replies with **0 bytes** to unauthorized probes, drops UDP floods pre-conntrack at **52+ Mpps** (`DESIGN.md` §5.9), and blocks curated Threat-IP CIDRs via **Home Edge Shield** (§5.10).

### Who It's For
- **Home Lab & Personal Cloud Owners:** One always-on Linux box at home connecting your phone and laptop from anywhere over cellular or café Wi-Fi (with optional internet exit).
- **Sovereign Linux & Rust Engineers:** Linking home servers and cloud VPS nodes across NATs with `[[test]]`-verified TOML access rules, `<1 s` peer gossip revocation, and permissive `MIT OR Apache-2.0` licensing.
- **Hostile-Network & Post-Quantum Adopters:** Running full `ML-KEM-1024` + `ML-DSA-87` X.509 certificate-authenticated QUIC tunnels by default with `AES-256-GCM-SIV` stealth framing, automatic TCP/443 fallback, CGNAT-safe UDP flood defense, and selectable WireGuard fallback whenever needed.

> **Alpha Disclaimer (`v0.7.0`):** All 19 workspace crates (17 libraries, 2 binaries), a 56-finding internal security review (`review/README.md`), Miri (`hopak-host`, `hopak-ffi`), real-kernel `netns` / Docker labs (including TCP/443 fallback), and 19 libFuzzer targets pass. Hopak has not yet undergone an independent third-party cryptographic audit—do not rely on it for life-or-safety risk yet.

### Create Your Network in 3 Steps (Quick Start)

1. **Install & Create Your Hub** (on an always-on Linux machine—via [Ubuntu APT](#ubuntu-apt-repository-auto-updating) or [from source](#install-and-try-milestone-1-on-the-hub)):
   ```bash
   sudo hopak admin init --name hub --endpoint home.example.net
   sudo hopak doctor && sudo hopak setup --ufw --nm
   ```
2. **Connect Your Phone or Laptop via QR Code** (forward UDP `51823` for PQC QUIC gateway default, or UDP `51820` if using WireGuard fallback):
   ```bash
   sudo hopak admin device add my-phone --lan-endpoint 192.0.2.10
   ```
3. **Grow & Manage Your Mesh** (link a second Linux server, open the TUI dashboard, start the HTTPS Web Console, or switch to WireGuard fallback):
   ```bash
   sudo hopak admin invite box2        # then run `sudo hopak join` on box2, and `sudo hopak admin confirm box2` here
   sudo hopak dash                     # interactive terminal dashboard (press Space for all actions)
   sudo hopak web init && sudo hopak web serve --listen-mesh
   # Optional WireGuard fallback: sudo hopakd --backend kernel --gw-backend kernel --protocols both
   ```

## What is here

| Path | What it is |
|---|---|
| `DESIGN.md` | The design to build from (about 35,000 words), and the specification of the wire formats. |
| `designs/udp-port-defense-firewall.md` | Design specification and measured E2E/load results for the adaptive UDP port defense firewall (`DESIGN.md` §5.9). |
| `designs/home-edge-shield.md` | Design specification for Home Edge Shield (`DESIGN.md` §5.10), including curated Threat-IP CIDR blocklists and zero-lockout prefix subtraction. |
| `review/README.md` | Principal security engineering review index covering all 56 remediated findings (9 Critical, 22 High, 19 Medium, 6 Low). |
| `docs/defense-report.html` | Self-contained interactive HTML report generated from real `s8-defense-load`, `netns`, Docker E2E, and workspace gate runs (`tools/defense_report.py`). |
| `docs/perf-report.html` | Post-security dataplane performance & flamegraph report (`AES-256-GCM-SIV` stealth, SPKI pinning, lock-free RX mux, `-53.6%` S9 peak heap, `22.8×` faster Ring-1 `UdpDefense`). |
| `docs/release.md` | Release runbook: version bumps, PQC + GPG signing, GitHub Releases, signed GitHub Pages APT publishing, recovery, and key rotation. |
| `research/` | Five research reports, each fact-checked against primary sources on 2026-11-26. |
| `designs/` | The four competing proposals and three judge critiques the design was merged from. |
| `interim-star/` | Shell scripts for a plain kernel-WireGuard star (hub plus stock-app spokes) that carries the phone until the milestone 1 cutover. They need sudo. |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`, `deny.toml` | The Rust workspace, its lint wall and its licence policy. |
| `crates/` | The library crates: the four sans-IO crates, the Linux/QUIC/engine adapters, `hopak-ffi`, `hopak-sim`, and the coordinator. |
| `bin/` | The agent `hopakd` and the command line `hopak`. |
| `tests/m1-netns.sh` | Milestone 1's exit criteria 1 to 4, end to end inside `unshare -Urn`, without root. |
| `tests/docker/defense.sh` | Five-scenario rootless Docker E2E UDP attack simulation lab (WG/QUIC floods, CGNAT spoof immunity, Flood Mode, CLI/metrics/bugreport, non-destructive `nft` reloads). |
| `spikes/s8-defense-load/` | Sustained high-PPS UDP defense load benchmark (`100k` spray, `FastDropCache` Mpps, live CNSA 2.0 flood, spoof resilience, mobile `ShedMemory`). |
| `ISSUES.md` | Open cross-crate problems, numbered. It takes the place of to-do comments. |
| `.claude/` | The `rust-dev` agent and skill for Claude Code, with the gate scripts. |
| `CLAUDE.md` | Working rules for Claude Code in this repository. |

## What exists, as of 2026-12-06

| Crate | Holds | Still to come in it |
|---|---|---|
| `hopak-proto` | The shared types for ids, keys and times; the address plan; the protobuf schemas of DESIGN.md section 13 with bounded codecs for signed objects, control frames, in-band datagrams, the join token and the agent's local socket (including `Defense*` and `Edge*` RPCs); the validated model of roster, node record, redemption, freshness statement and join token; the error-chain helper. | Nothing the design names. |
| `hopak-trust` | The secret key types; signing and strict verification (`Signed<T>`, `Verified<T>`); the hello signature; the invite keys, `EnrolFingerprint`, the PSK commitment and the roster hash; sealed files; `TrustState`, which holds the roster, record, enrolment, spoke and freshness rules. | Nothing the design names. |
| `hopak-policy` | The policy parser, the compiler, the `[[test]]` runner and the reachability difference. | Nothing the design names. |
| `hopak-core` | The backend contract (`WgBackend` and its types), the netmap builder, the differ, `DeviceSync`, the candidate sanitiser, the control client and the peer-sync server (`control`), gossip (`gossip`, M2), the mesh's names with their DNS codec (`dns`, M2), the path manager (`path`, M3), the sans-IO adaptive UDP port defense state machine (`defense`, §5.9), and Home Edge Shield curated Threat-IP CIDR preset catalog, bounded parser, coalescer, and mandatory protected-prefix subtractor (`edge::threat_feed`, §5.10). | Path-state persistence across restart (ISSUES #94), per-peer route filtering (#93). |
| `hopak-kernel` | The kernel WireGuard backend over its own generic netlink socket, zero-secret-copying dump parser (ISSUES #39), and the link over route netlink. | Nothing the design names. |
| `hopak-quinn` | Sibling CNSA 2.0 post-quantum QUIC + rustls mTLS backend (`ML-KEM-1024` + `ML-DSA-87`, `SelfIssued` with QUIC SPKI pinning and `OwnerCa`), RFC 8452 `AES-256-GCM-SIV` nonce-misuse-resistant outer stealth mux with lock-free RX (S8), pre-GMAC `FastDropCache` & coalesced reject telemetry (§5.9), hitless dual-end roaming and `C6`/`C7` nested relay/MTU support (S9). | iOS cross-compile & 64-peer extension memory spike (S10). |
| `hopak-host` | Links up, addresses, routes under protocol 87, non-destructive `nft -f -` reloads of table `inet hopak` preserving `@pinned` and dynamic UDP defense sets (ISSUES #32, §5.9), Home Edge Shield `table inet hopak-edge` with static coalesced `flags interval` sets `@edge_threat_cidr_v4`/`@edge_threat_cidr_v6` (preserving dynamic `@edge_threat_v4`/`v6`, silent WAN inbound `edge_log_wan_drop`, LAN outbound `edge_log_threat_ip` honoring `@edge_bypass_v4`, §5.10), `raw_prerouting`/`raw_output` pre-conntrack UDP defense, `NETLINK_NETFILTER` `PinHandle`/`BanHandle`/`NFT_MSG_GETOBJ` counter polling & `NflogReader` group 88, `@relay_pairs`, exit `@exit_blocked_v4` and unconditional LAN mesh-source drops (#12, #82, #83), rtnetlink `LinkMonitor` (M3), bootstrap tunnel and withdrawal, forwarding flags, doctor checks, `setup --ufw --nm`, and `resolvectl` for mesh DNS (M2). | Nothing for M1–M3/M5. |
| `hopak-engine` | Userspace mesh engine for iOS (M4): zero-clone `PacketFilter` with exact `ula.transport` pin checks, in-engine mesh DNS responder, enrolment driver, status snapshot, memory backend, optional `hopak-quinn` wiring, and `DefenseConfig::mobile()` + `ShedMemory` (< 40 KiB peak heap). | On-device integration and S6/S10 measurements. |
| `hopak-ffi` | Hand-written C ABI (`include/hopak_ffi.h`) and Tokio runtime host for `hopak-engine` on iOS (M4), verified under Miri (`-Zmiri-tree-borrows -Zmiri-strict-provenance`). | SwiftUI full-member extension wiring. |
| `hopak-coord` | The coordinator: SQLite store with schema v3 (`crl` table, bounded deduplicated `audit` #28), atomic `VACUUM INTO` `backup` and `TrustState::restore`-verified `restore` (M5), lock-free Prometheus `CoordMetrics` (#80), admin and agent sockets, distribution, `Init`, control stream with enrolment and listener hand-over (M2), its daemon and unit. | Nothing for M1–M5. |
| `hopak-web` | Router-style HTTPS web administration UI (Argon2id sessions, CSRF, RBAC, idle-timed zeroized `AuthorityVault`, authenticated `/api/v1/status` Edge Threat Feeds KPI) and ECDSA P-256 mTLS iOS admin API with live RFC 5280 CRL enforcement (row 168, row 170). | Nothing the design names. |
| `hopak-mcp` | Local Model Context Protocol (MCP) server (`hopak mcp`, stdio & localhost-only Streamable HTTP) with read-only `viewer` default, scoped RBAC, `--passphrase-file` zeroized vault unlock, 41 tools, 7 `hopak://` resources, and 4 operational prompts. | Nothing the design names. |
| `hopak-update` | Sandboxed CNSA 2.0 post-quantum GitHub auto-updater (`hopak update`, `hopak-update.timer`, TLS 1.3 PQC, `ML-DSA-87` detached manifest signatures, streaming `SHA-384`, `.deb`/`.tar.gz` atomic install + rollback, row 169) and shared TLS 1.3 `FeedHttpClient` (per-preset exact host allowlist, `ETag`/`304`, 15 s timeout, 16 MiB cap) for Edge Threat-IP feeds. | Nothing the design names. |
| `hopakd` | The agent: core-dump disable (#50), keys, anchor, cache with previous generation, spoke keys, zeroized local socket decoder (#34), coordinator streams, newcomer join and bootstrap tunnel (M2), dual `kernel`/`quinn` device driver with gateway teardown (#55) and listener re-handover (#78), `DefenseRuntime` adaptive UDP port defense firewall (§5.9), sans-HTTP Home Edge Shield Threat-IP CIDR compilation against live protected prefixes with `O_NOFOLLOW` bounded reads & `> 7d` staleness warnings (§5.10), `PathManager` driving all in-band datagrams, `NetlinkPinDriver`, and `LinkMonitor` (M3, #97), witness `FreshnessStmt` signing/publishing (M5), gossip/peer sync, mesh DNS, `sd_notify`, and systemd unit. | Wake gap detection (`CLOCK_BOOTTIME`), path cache persistence (#94). |
| `hopak` | `admin init`, `admin invite`, `admin confirm`, `join`, `admin device add \| renew \| rm \| ls` (`spoke` alias), `device prepare` + `admin device add --gateway`, `admin revoke`, `admin node set` (roles, tags, static & device endpoints), `admin authority add \| rm \| ls`, `admin policy check \| plan \| apply` with pre-sign safety (#11), `admin backup \| restore`, `admin log`, `admin quic-ca`, `defense status \| bans \| ban \| unban` (§5.9), `edge feeds list \| enable \| disable \| update \| status \| reload` + `hopak-edge-feeds.{service,timer}` (§5.10), `status [--json]` (with `paths`, `freshness`, and aggregate `defense`), `metrics` (including closed-label `hopak_defense_*`), `doctor`, `netcheck`, `bugreport` (with `/24`/`/48` + salted-hash IP redaction), `setup --ufw --nm`, `dash`; stock-app config + QR; stale-base check. | `rekey` drill automation. |

`hopak-sim` is the deterministic simulator of section 14: a pair of path managers and a relay on model WireGuard devices and NATs, one seed per run (`HOPAK_SIM_SEEDS=10000 cargo test -p hopak-sim --release --test seeds -- many_seeds`). The join has an in-process simulation (`bin/hopak/tests/sim.rs`), the milestones' exit criteria run in unprivileged namespaces (`tests/m1-netns.sh`, `tests/m2-netns.sh`, `crates/hopak-host/netns-test.sh`) and in rootless Docker (`tests/docker/m2.sh`, `tests/docker/quic-s9.sh`, `tests/docker/defense.sh`), and sustained UDP defense load runs via `spikes/s8-defense-load` (`docs/defense-report.html`).
The interim star scripts still carry the phone until the cutover of section 15.1.

## Install and try milestone 1 on the hub

What is installed:

| What | Where |
|---|---|
| `hopakd`, `hopak`, `hopak-coord` | `/usr/bin` |
| `bin/hopakd/systemd/hopakd.service` | `/etc/systemd/system`: root, `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` only, `Type=notify`, `WatchdogSec=30s` |
| `crates/hopak-coord/systemd/hopak-coord.service` | `/etc/systemd/system`: user `hopak-coord`, no capabilities, Unix sockets only |
| user and group `hopak-coord`, group `hopak-admin` | sysusers.d; members of `hopak-admin` may use the coordinator's admin socket |
| `/var/lib/hopak` (agent), `/var/lib/hopak-coord` (coordinator) | created by the units' `StateDirectory=`, mode 0700 |
| `/var/lib/hopak-admin` | the sealed authority key, `last-signed` and the copy of that roster `last-signed.roster`, created by `hopak admin init`, mode 0700 |

The host needs nftables and a kernel with WireGuard (Arch's kernels have the module; the agent's unit sets
`ProtectKernelModules=`, so the module is loaded by the kernel's own autoload when the first WireGuard link is
created, which has not been tried under the unit). `protoc` is needed to build. On Arch:
`sudo pacman -S --needed nftables protobuf`. While the interim star still
holds UDP 51820, `hpk-gw0` listens on a development port (section 15.1); `51830` below is an example.

```
cargo build --release --locked -p hopakd -p hopak -p hopak-coord --bins
sudo install -m 0755 target/release/hopakd target/release/hopak target/release/hopak-coord /usr/bin/
sudo install -m 0644 bin/hopakd/systemd/hopakd.service crates/hopak-coord/systemd/hopak-coord.service \
    /etc/systemd/system/
printf 'u hopak-coord - "hopak coordinator" -\ng hopak-admin -\n' | sudo tee /etc/sysusers.d/hopak.conf
sudo systemd-sysusers
sudo mkdir -p /etc/systemd/system/hopakd.service.d
printf '[Service]\nExecStart=\nExecStart=/usr/bin/hopakd --gw-port 51830\n' \
    | sudo tee /etc/systemd/system/hopakd.service.d/dev-port.conf
sudo systemctl daemon-reload
sudo systemctl enable --now hopakd.service hopak-coord.service
sudo hopak admin init --name hub --endpoint home.example.net      # the port defaults to hpk-gw0's
sudo hopak doctor
sudo hopak setup --ufw --nm                                       # prints the commands, asks before running them
sudo hopak admin device add my-phone --lan-endpoint 192.0.2.10   # scan the QR code in the WireGuard app
sudo hopak status
sudo hopak dash                                                   # the same on one screen, with the admin commands
```

`hopak dash` is a terminal dashboard in Omarchy's Tokyo Night colours: the node, roster and coordinator, the
members and devices with their handshakes and traffic, and the doctor's checks, asked again every two seconds.
`space` opens a menu of every action; `a`, `r` and `x` add, renew and remove devices, `n` lets a device reach
the internet through the hub (or stops it), `i`, `c` and `x` invite, confirm and remove members, `?` lists the
keys and the words below. The Graph tab (`6`) draws the mesh as this computer sees it: the hub, its members and
devices, each with its addresses, what it sent (TX) and received (RX) and how fast; arrows or `hjkl` move,
`enter` shows the details and what you can do with that member or device. A tip line says what to do next, such
as renewing a device that expires soon. Each change runs `hopak admin …` on the terminal, which asks for the
passphrase as it does when typed, and the dashboard comes back when it is done. `sudo hopak admin` on its own
opens the dashboard with its menu up.

### Words, and tips for the first day

- A **member** is a computer that runs Hopak, such as the hub at home (using CNSA 2.0 Post-Quantum QUIC + X.509 mTLS certificates on UDP `51822` by default, with kernel WireGuard on UDP `51821` selectable as fallback). A **device** is a phone, tablet or laptop that connects through the hub with the Hopak app (QUIC PQC on UDP `51823` by default) or the stock WireGuard app (fallback on UDP `51820`), from a QR code; DESIGN.md calls it a spoke. The **roster** is the signed list of both, and every change makes a new version of it.
- Add your phone with `sudo hopak admin device add my-phone`, then in the Hopak app (or WireGuard fallback app) tap **+**, choose *Scan from QR code*, and scan. The command prints these steps too.
- Away from home the phone reaches the hub through your router: forward UDP port `51823` for the default PQC QUIC gateway (or UDP `51820` / `--gw-port` if you selected WireGuard fallback) to the hub. If the phone connects away but not at home, the router cannot loop back to its own public address: add the device with `--lan-endpoint` and use the second QR code at home.
- A device can connect through another member instead of the hub, one with the gateway role and its own address
  for devices (`sudo hopak admin node set box2 --device-endpoint …` on the hub). On that member run `sudo hopak
  device prepare my-tablet`: it prints one line to run on the hub, waits while you do, then shows the QR code.
  The device's preshared key stays on that member.
- A device expires after 180 days unless you say otherwise. `sudo hopak admin device renew my-phone` lets it
  connect for longer, and nothing changes on the phone. Lost a phone? `sudo hopak admin device rm my-phone`.
- Every change asks for the passphrase you chose at `admin init`. Keep it, and a copy of
  `/var/lib/hopak-admin/authority.key`, somewhere safe: without both, nothing can be changed again.
- Not sure what is wrong? `sudo hopak doctor` checks the firewall, forwarding and IPv6, and says how to fix
  what fails.
- How fast is it? The dashboard's Performance tab (`5`) shows how long the agent's work takes: an apply and
  its parts, saving the roster, the round trip to the coordinator. `sudo hopak metrics` prints the same in
  Prometheus' text format (including closed-label `hopak_defense_*` counters), for example every minute into a
  node exporter's textfile collector. Nothing listens for it and nothing leaves the computer.
- Adaptive UDP port defense (`DESIGN.md` §5.9) protects all outer UDP tunnel ports (`51820`–`51823`) pre-conntrack
  by default (`defense = enforce`, `defense_notrack = auto`). Inspect or manage active bans locally with
  `sudo hopak defense status`, `sudo hopak defense bans`, `sudo hopak defense ban <IP|CIDR> --ttl 5m`, and
  `sudo hopak defense unban <IP|CIDR>`. See [`docs/defense-report.html`](docs/defense-report.html) for full
  E2E and load verification metrics.
- **Home Edge Shield — Curated Threat-IP CIDR Blocklists (`DESIGN.md` §5.10):** Blocks known hijacked netblocks
  and botnet C2 hosts in kernel `nftables` `flags interval` sets (`@edge_threat_cidr_v4` and
  `@edge_threat_cidr_v6` in `table inet hopak-edge`, capped at `65,536` CIDRs/set, rejecting `< /8` IPv4 and
  `< /19` IPv6) with mandatory set subtraction of RFC 1918 / CGNAT / loopback / link-local / ULA / multicast /
  reserved plus live `lan_cidr`, `lan_gw_ip`, `mesh4`, `mesh6_ula`, WAN connected, Coordinator/Relay/Exit/ext-WG
  endpoints, `modem_ui_ip`, and `upstream_dns` so a poisoned upstream feed can never lock out the gateway.
  - **Tier 1 (default-safe, enabled via `tier1`):** `spamhaus-drop` (Spamhaus DROP IPv4), `spamhaus-dropv6`
    (Spamhaus DROPv6), `feodo-c2` (Abuse.ch Feodo Tracker Recommended C2).
  - **Tier 2 (opt-in stricter):** `firehol-l1` (FireHOL Level 1), `et-compromised` (Emerging Threats Compromised
    IPs), `cins-army` (CINS Army Badguys).
  - **Privilege-separated TLS 1.3 updates:** `hopakd` stays strictly sans-HTTP; `hopak edge feeds update` (run
    every 6h + 15m jitter by `hopak-edge-feeds.timer` / `hopak-edge-feeds.service` under `ProtectSystem=strict`,
    `CapabilityBoundingSet=`, `NoNewPrivileges=yes`) fetches each enabled preset over TLS 1.3 with a per-preset
    exact host allowlist + `ETag`/`304`, validates `>= 1` CIDR (`<= 16 MiB`), atomically swaps
    `/var/lib/hopak/feeds/<id>.netset` (`O_NOFOLLOW`), and reloads `hopakd` over `agent.sock`.
  ```bash
  sudo hopak edge feeds list
  sudo hopak edge feeds enable tier1                      # or a specific preset, or custom --path /abs/list.netset
  sudo hopak edge feeds update                            # TLS 1.3 fetch, validate, atomic swap + hopakd reload
  sudo hopak edge feeds status                            # compiled CIDR counts, staleness (> 7d warnings)
  sudo systemctl enable --now hopak-edge-feeds.timer      # automated 6h + 15m jitter refresh
  ```

If `admin init` reports that the coordinator did not record the mesh (it was not running), it prints the
`runuser -u hopak-coord -- hopak-coord init …` command that records it. Run that once the coordinator is
up, then `sudo systemctl restart hopakd` (the tunnels stay up): the agent gives a coordinator its rosters when
it connects or its state changes, not when another process records the mesh. Run `hopak-coord init` as that user, never as root, or the database is
root's and the service cannot write it.

The configuration and its QR code are shown once; nothing keeps the device's private key. `hopak admin device
rm my-phone` cuts the device off. Logs: `journalctl -u hopakd -u hopak-coord`. For the cutover from the interim
star and the cellular test, follow DESIGN.md section 15.1: drop the development port by removing the drop-in,
restart `hopakd`, and add the device again, since the QR code pins the port.

To run the namespace test of exit criteria 1 to 4 on any Linux machine with unprivileged user namespaces, as
an ordinary user: `tests/m1-netns.sh`.

## Reading order for DESIGN.md

1. Section 0: summary and the twelve key decisions.
2. Section 16: spikes and milestones (about 23 weeks for one developer).
3. Section 17: risks and open questions.
4. Section 19: what the adversarial review changed, and what is still open.
5. The rest as reference while building.

## How the design was produced

1. Research: five topics, each written and then fact-checked by a second agent.
2. Design panel: four proposals from different theses, scored by three judges, merged by a chief architect.
3. Review: six reviewers (kernel, connectivity, security, iOS, Rust, requirements); a skeptic challenged
   every finding. 85 findings survived, 22 of them major, none a blocker. The document was revised and
   then checked end to end for consistency.

## What is not verified

The code is checked by its own tests, the workspace gate (lints, docs, `cargo deny`, crate rings, MSRV 1.95),
real-kernel namespace suites (`tests/m1-netns.sh`, `tests/m2-netns.sh`, `crates/hopak-kernel/tests/run-netns.sh`,
`crates/hopak-host/netns-test.sh`), and rootless Docker labs (`tests/docker/{m2,quic,quic-s9,defense}.sh`) on
x86-64 Linux (kernel 7.2):

- On the real hub, M1 runs under systemd and the iPhone reaches it over cellular with SSH (M1 criterion 1). Still
  unverified on real hardware: M1 criteria 2 (reboot with disk unlock) and 5 (cutover from the interim star),
  `resolvectl query` on a real hub (`ISSUES #90`), M2 criterion 6 (10-minute hub Wi-Fi outage), real-hardware
  split-flow QR scan (`ISSUES #100`), and multi-node kernel NAT matrix for M3 criteria 1–5.
- Nightly + Miri and `cargo-fuzz` are installed and verified (`ISSUES #4` closed): Miri passes on `hopak-host`
  and `hopak-ffi` (`MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p hopak-ffi`),
  and all 19 fuzz targets across 7 `fuzz/` packages (`hopak-proto`, `hopak-trust`, `hopak-policy`, `hopak-core`,
  `hopak-host`, `hopak-coord`, `bin/hopakd`) passed initial libFuzzer + ASan runs (~14.95M executions, 0 crashes);
  longer continuous/soak fuzzing remains ongoing hygiene.
- The cryptographic and transport code (`hopak-trust`, `hopak-quinn`, `hopak-core`, `hopak-web`, `hopak-update`,
  `hopak-host`, `hopak-engine`, `ios/`) rests on published libraries, cross-checked test vectors, and a completed
  internal principal security review (`review/README.md`, all 56 findings remediated). An independent third-party
  external audit has not yet been performed.
- Where the design was silent, engineers recorded each choice in `DESIGN.md` section 18 (rows 32 to 170; rows
  89–91, 99, 136–137, 143, and row 166's fail-open default are the owner's, and rows 103–105 were announced as
  defaults). `ISSUES.md` tracks the remaining open edge cases and verification items.

Spikes S1–S4 and S7–S9 have passed (section 16.1, `tools/status.toml`). Three spikes remain open:

- **S5 (mesh engine):** spoke mode passed on Linux (`spikes/s5-gotatun/RESULTS.md`); the 64-peer memory gate and
  full C1–C7 contract checks for the multi-peer mesh engine remain.
- **S6 (iOS device behaviour):** utun descriptor, path changes, sleep/wake cadence, on-demand restart, and
  long-running memory footprint on the phone.
- **S10 (iOS PQC QUIC):** cross-compiling `aws-lc-rs`, `rustls`, and `quinn` for `aarch64-apple-ios` on Linux
  and measuring 64-peer memory inside the packet-tunnel extension.

## Decisions waiting for the owner

- **Hub disk passphrase at boot (section 10.2):** keep requiring a console passphrase at boot (meaning the home
  hub does not return from a reboot unattended, with shape 2 as mitigation) or switch to TPM-bound unlock.
- **Data plane and post-quantum branch (sections 5.8, 10.4, 17.2; rows 143–144):** once iOS spike S10 reports
  (S7–S9 passed), decide whether `hopak-quinn` (CNSA 2.0 QUIC) replaces kernel WireGuard on `hpk0` (branch a) or
  kernel WireGuard stays with exported PSKs (branch b).
- **Review of agent-made decision-log choices (section 18, rows 32–170):** notably the earlier core choices not
  yet explicitly ratified by the owner—stricter `infra` tag (row 40), four-roster cap per serial (row 49),
  unusable-policy deny-all fallback (row 57, now paired with pre-sign policy checks per `ISSUES #11`), and M1
  local-socket/cache choices (rows 92–95, amended by rows 96, 100, 108, and 170)—plus post-M1 additions:
  adaptive UDP port defense (rows 164–165), Home Edge Shield (rows 166–167), HTTPS/mTLS web UI (row 168), PQC
  auto-updater (row 169), and 90d/360d key rotation + dual CRLs (row 170). *(Row 51's clock-free acceptance was
  reaffirmed in `ISSUES #10`; the original 23-week schedule estimate of row 28 has been overtaken by `v0.3.0`.)*
- **Real-hardware and operational sign-offs (`tools/status.toml`):** hub reboot with disk unlock and interim-star
  cutover (M1 criteria 2 and 5), plugging in the iPhone for the redesigned app and S6/S10 testing, removing
  unused spokes (`hopak admin device ls` / `rm`), rotating the `name.com` API token, and triaging the remaining
  open edge-case/ops items in `ISSUES.md` (53 open of 102; all workspace crates are already built).

## Ubuntu APT Repository (Auto-Updating)

Tagged releases (`vX.Y.Z`) publish signed `.deb` packages (`amd64` and `arm64`) to the GitHub Pages APT repository at `https://digitwolf.github.io/hopak/apt`.

### Install on Ubuntu (24.04 / 26.04)

```bash
sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL https://digitwolf.github.io/hopak/apt/hopak-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/hopak-archive-keyring.gpg >/dev/null
curl -fsSL https://digitwolf.github.io/hopak/apt/hopak.sources \
  | sudo tee /etc/apt/sources.list.d/hopak.sources >/dev/null
sudo apt-get update
sudo apt-get install -y hopak
```

The `hopak` `.deb` installs `/etc/apt/apt.conf.d/52-hopak-unattended-upgrades` (a `dpkg` conffile) allowing `origin=Hopak,label=Hopak`, so Ubuntu's `unattended-upgrades` service automatically keeps Hopak up to date. Verify with:

```bash
sudo unattended-upgrade --dry-run --debug
```

> **Note:** Keep `hopak-update.timer` disabled (the default) when using APT + `unattended-upgrades` so the two updaters do not compete for `dpkg` locks.

### Maintainer One-Time Setup (GitHub Actions Secrets)

`.github/workflows/release.yml` signs the APT repository metadata using `tools/build-apt-repo.sh`, pushes only the lightweight signed metadata (~25 KiB, no `.deb` binaries) to the orphan `apt-repo` branch, and triggers `.github/workflows/pages.yml` to assemble `docs/` + `/apt/` (fetching and SHA-256-verifying the `.deb` assets from GitHub Releases).

1. Generate a dedicated Ed25519/RSA signing key (offline or for CI):
   ```bash
   gpg --quick-generate-key "Hopak APT Release Signing <noreply@users.noreply.github.com>" ed25519 sign 3y
   gpg --list-secret-keys --keyid-format LONG
   gpg --armor --export-secret-keys <KEY_ID>
   ```
2. Add the repository secrets in **Settings → Secrets and variables → Actions**:
   - `APT_GPG_PRIVATE_KEY`: armored (or base64-encoded) output of `gpg --armor --export-secret-keys <KEY_ID>`
   - `APT_GPG_PASSPHRASE`: passphrase for the key (omit if the dedicated CI key has no passphrase)
   - `HOPAK_RELEASE_MLDSA87_SEED`: PQC release signing seed from `hopak update keygen --out ./keys`
3. Tag and push a release (`git tag -a v0.3.0 -m "Hopak v0.3.0" && git push origin v0.3.0`) to publish the GitHub Release, update `apt-repo`, and deploy `https://digitwolf.github.io/hopak/apt`.

See [`docs/release.md`](docs/release.md) for the complete release runbook (pre-release gate, version bump, post-release verification, recovery, Ubuntu Appliance ISO builds, and ML-DSA-87 / GPG key rotation).

## Building and checking

```
.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv
```

The gate checks formatting, lints, tests, docs, licences, the crate layering and the minimum Rust version
(1.95). It needs `protoc`, and its licence step fetches the advisory database. It does not build the fuzz
packages under `crates/*/fuzz` and `bin/hopakd/fuzz`, which stand outside the workspace, and it does not run
the namespace tests. `CLAUDE.md` and `.claude/skills/rust-dev/SKILL.md` hold the working rules.

## Next verification steps

M0, spikes S1–S4 and S7–S9, Miri, and all 19 libFuzzer targets are complete. Remaining verification work is on
real hardware and the iPhone: complete M1's hub reboot and interim-star cutover (section 15.1), and run spikes
S6 and S10 on the USB-connected iPhone alongside the S5 64-peer mesh engine gate.

## Licence

Hopak is licensed under either the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT licence](LICENSE-MIT), at
your option. Unless you say otherwise, any contribution you submit for inclusion in Hopak is licensed the same way,
without any other terms or conditions.
