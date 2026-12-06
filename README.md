# Hopak

**[Project overview & landing page → digitwolf.github.io/hopak](https://digitwolf.github.io/hopak/)**

A managed WireGuard mesh VPN in Rust that connects Linux and iOS devices.
Milestone 1 is written (DESIGN.md section 16.2): a coordinator, a Linux agent that drives kernel WireGuard
and the host's addresses, routes and filter, and a command line that signs rosters, so that a home hub serves
stock WireGuard app spokes from signed state. Its exit criteria 1 to 4 pass end to end in unprivileged network
namespaces (`tests/m1-netns.sh`); nothing has run on the real hub, as root, under systemd or with the phone.
There is no iOS code yet, and no second node can join (M2).

**Why "Hopak"?** The hopak (гопак, say HO-pak) is the Ukrainian Cossack dance of squat-kicks and high leaps. Packets
in a mesh move the same way: in hops, from one device to the next, until they land where they should. Hopak keeps your
computers and phones in one private network, wherever they are.

## What is here

| Path | What it is |
|---|---|
| `DESIGN.md` | The design to build from (about 35,000 words), and the specification of the wire formats. |
| `designs/udp-port-defense-firewall.md` | Design specification and measured E2E/load results for the adaptive UDP port defense firewall (`DESIGN.md` §5.9). |
| `docs/defense-report.html` | Self-contained interactive HTML report generated from real `s8-defense-load`, `netns`, Docker E2E, and workspace gate runs (`tools/defense_report.py`). |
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

## What exists, as of 2026-12-05

| Crate | Holds | Still to come in it |
|---|---|---|
| `hopak-proto` | The shared types for ids, keys and times; the address plan; the protobuf schemas of DESIGN.md section 13 with bounded codecs for signed objects, control frames, in-band datagrams, the join token and the agent's local socket (including `Defense*` RPCs); the validated model of roster, node record, redemption, freshness statement and join token; the error-chain helper. | Nothing the design names. |
| `hopak-trust` | The secret key types; signing and strict verification (`Signed<T>`, `Verified<T>`); the hello signature; the invite keys, `EnrolFingerprint`, the PSK commitment and the roster hash; sealed files; `TrustState`, which holds the roster, record, enrolment, spoke and freshness rules. | Nothing the design names. |
| `hopak-policy` | The policy parser, the compiler, the `[[test]]` runner and the reachability difference. | Nothing the design names. |
| `hopak-core` | The backend contract (`WgBackend` and its types), the netmap builder, the differ, `DeviceSync`, the candidate sanitiser, the control client and the peer-sync server (`control`), gossip (`gossip`, M2), the mesh's names with their DNS codec (`dns`, M2), the path manager (`path`, M3), and the sans-IO adaptive UDP port defense state machine (`defense`, §5.9). | Path-state persistence across restart (ISSUES #94), per-peer route filtering (#93). |
| `hopak-kernel` | The kernel WireGuard backend over its own generic netlink socket, zero-secret-copying dump parser (ISSUES #39), and the link over route netlink. | Nothing the design names. |
| `hopak-quinn` | Sibling CNSA 2.0 post-quantum QUIC + rustls mTLS backend (`ML-KEM-1024` + `ML-DSA-87`, `SelfIssued` and `OwnerCa`), zero-fingerprint stealth mux (S8), pre-GMAC `FastDropCache` & coalesced reject telemetry (§5.9), hitless dual-end roaming and `C6`/`C7` nested relay/MTU support (S9). | iOS cross-compile & 64-peer extension memory spike (S10). |
| `hopak-host` | Links up, addresses, routes under protocol 87, non-destructive `nft -f -` reloads of table `inet hopak` preserving `@pinned` and dynamic UDP defense sets (ISSUES #32, §5.9), `raw_prerouting`/`raw_output` pre-conntrack UDP defense, `NETLINK_NETFILTER` `PinHandle`/`BanHandle`/`NFT_MSG_GETOBJ` counter polling & `NflogReader` group 88, `@relay_pairs`, exit `@exit_blocked_v4` and unconditional LAN mesh-source drops (#12, #82, #83), rtnetlink `LinkMonitor` (M3), bootstrap tunnel and withdrawal, forwarding flags, doctor checks, `setup --ufw --nm`, and `resolvectl` for mesh DNS (M2). | Nothing for M1–M3/M5. |
| `hopak-engine` | Userspace mesh engine for iOS (M4): zero-clone `PacketFilter` with exact `ula.transport` pin checks, in-engine mesh DNS responder, enrolment driver, status snapshot, memory backend, optional `hopak-quinn` wiring, and `DefenseConfig::mobile()` + `ShedMemory` (< 40 KiB peak heap). | On-device integration and S6/S10 measurements. |
| `hopak-ffi` | Hand-written C ABI (`include/hopak_ffi.h`) and Tokio runtime host for `hopak-engine` on iOS (M4), verified under Miri (`-Zmiri-tree-borrows -Zmiri-strict-provenance`). | SwiftUI full-member extension wiring. |
| `hopak-coord` | The coordinator: SQLite store with schema v2 bounded deduplicated `audit` (#28), atomic `VACUUM INTO` `backup` and `TrustState::restore`-verified `restore` (M5), lock-free Prometheus `CoordMetrics` (#80), admin and agent sockets, distribution, `Init`, control stream with enrolment and listener hand-over (M2), its daemon and unit. | Nothing for M1–M5. |
| `hopakd` | The agent: core-dump disable (#50), keys, anchor, cache with previous generation, spoke keys, zeroized local socket decoder (#34), coordinator streams, newcomer join and bootstrap tunnel (M2), dual `kernel`/`quinn` device driver with gateway teardown (#55) and listener re-handover (#78), `DefenseRuntime` adaptive UDP port defense firewall (§5.9), `PathManager` driving all in-band datagrams, `NetlinkPinDriver`, and `LinkMonitor` (M3, #97), witness `FreshnessStmt` signing/publishing (M5), gossip/peer sync, mesh DNS, `sd_notify`, and systemd unit. | Wake gap detection (`CLOCK_BOOTTIME`), path cache persistence (#94). |
| `hopak` | `admin init`, `admin invite`, `admin confirm`, `join`, `admin device add \| renew \| rm \| ls` (`spoke` alias), `device prepare` + `admin device add --gateway`, `admin revoke`, `admin node set` (roles, tags, static & device endpoints), `admin authority add \| rm \| ls`, `admin policy check \| plan \| apply` with pre-sign safety (#11), `admin backup \| restore`, `admin log`, `admin quic-ca`, `defense status \| bans \| ban \| unban` (§5.9), `status [--json]` (with `paths`, `freshness`, and aggregate `defense`), `metrics` (including closed-label `hopak_defense_*`), `doctor`, `netcheck`, `bugreport` (with `/24`/`/48` + salted-hash IP redaction), `setup --ufw --nm`, `dash`; stock-app config + QR; stale-base check. | `rekey` drill automation. |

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

- A **member** is a computer that runs Hopak, such as the hub at home. A **device** is a phone, tablet or laptop
  that connects through the hub with the WireGuard app, from a QR code; DESIGN.md calls it a spoke. The
  **roster** is the signed list of both, and every change makes a new version of it.
- Add your phone with `sudo hopak admin device add my-phone`, then in the WireGuard app tap **+**, choose
  *Create from QR code* (iOS) or *Scan from QR code* (Android), and scan. The command prints these steps too.
- Away from home the phone reaches the hub through your router: forward UDP port 51820 (or the `--gw-port` you
  chose) to the hub. If the phone connects away but not at home, the router cannot loop back to its own public
  address: add the device with `--lan-endpoint` and use the second QR code at home.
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

The code is checked by its own tests and by the gate on one x86-64 Linux machine (kernel 7.2), and by the
namespace tests:

- `tests/m1-netns.sh` runs exit criteria 1 to 4 inside unprivileged network namespaces with real kernel
  WireGuard devices, nftables and a stand-in for the phone; `crates/hopak-kernel/tests/run-netns.sh` pins
  the backend contract C1 to C5. Nothing has run as real root, under systemd (the units, their sandboxing,
  the watchdog), with ufw or NetworkManager, on the hub, from cellular, or with the stock app scanning a code.
- Nightly + Miri are installed and pass on `hopak-host` and `hopak-ffi` (`MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p hopak-ffi`). No fuzz target has been run yet (`cargo-fuzz` is not installed, ISSUES #4); ten fuzz targets exist and are type-checked.
- The cryptographic code of `hopak-trust` rests on published libraries and on test vectors that a second
  implementation computed. Nobody outside the project has reviewed it.
- Where the design was silent, the engineers chose: the decision-log rows from 32 on (section 18) record each
  choice; rows 89 to 91 are the owner's. `ISSUES.md` lists what is open across crates.

The design marks its own unproven points as spikes S1 to S10 (section 16.1; S7 to S10 weigh a QUIC backend
against kernel WireGuard, row 143), each with a pass criterion and a
worked-out fallback. The two that matter most:

- **S2:** WireGuard nested inside WireGuard through a kernel relay, and the pinned path-upgrade exchange
  under load. The relay and path-selection design rests on it.
- **S3 and S4:** a packet-tunnel extension built and signed with a patched xtool on Linux, with a Rust
  static library containing `ring` linked in. The custom iOS client rests on them.

## Decisions waiting for the owner

- The 23-week schedule (the first draft said 18; a bottom-up estimate gave 20 to 26).
- Whether the hub should keep needing a disk passphrase at boot (section 10.2): it means the home hub
  does not come back from a reboot unattended.
- The choices of decision-log rows 32 to 62, above all: the stricter `infra` tag (row 40), a roster with
  an unusable policy cutting every flow (row 57), acceptance rules that never read the clock (row 51), and
  the limit of four rosters for one serial (row 49).
- The choices of milestone 1's agent and command line, rows 92 to 95: the local socket's schema, the agent
  answering only after its devices and cache are updated, the cache format, and the home of the error-chain
  helper.
- The open items of `ISSUES.md`. Most need a sentence in the design before the next crates are built.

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
3. Tag and push a release (`git tag -a v0.2.0 -m "Hopak v0.2.0" && git push origin v0.2.0`) to publish the GitHub Release, update `apt-repo`, and deploy `https://digitwolf.github.io/hopak/apt`.

See [`docs/release.md`](docs/release.md) for the complete release runbook (pre-release gate, version bump, post-release verification, recovery, Ubuntu Appliance ISO builds, and ML-DSA-87 / GPG key rotation).

## Building and checking

```
.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv
```

The gate checks formatting, lints, tests, docs, licences, the crate layering and the minimum Rust version
(1.95). It needs `protoc`, and its licence step fetches the advisory database. It does not build the fuzz
packages under `crates/*/fuzz` and `bin/hopakd/fuzz`, which stand outside the workspace, and it does not run
the namespace tests. `CLAUDE.md` and `.claude/skills/rust-dev/SKILL.md` hold the working rules.

## First steps

Week 1 (M0): repair the Swift toolchain, then run S1 (is the forwarded UDP port reachable from
cellular?), S3 and S4. S1 uses the interim star scripts: `interim-star/setup-wg.sh`, then
`interim-star/add-peer.sh <name>` for each further device.

## Licence

Hopak is licensed under either the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT licence](LICENSE-MIT), at
your option. Unless you say otherwise, any contribution you submit for inclusion in Hopak is licensed the same way,
without any other terms or conditions.
