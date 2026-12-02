# wgmesh

A managed WireGuard mesh VPN in Rust that connects Linux and iOS devices.
Milestone 1 is written (DESIGN.md section 16.2): a coordinator, a Linux agent that drives kernel WireGuard
and the host's addresses, routes and filter, and a command line that signs rosters, so that a home hub serves
stock WireGuard app spokes from signed state. Its exit criteria 1 to 4 pass end to end in unprivileged network
namespaces (`tests/m1-netns.sh`); nothing has run on the real hub, as root, under systemd or with the phone.
There is no iOS code yet, and no second node can join (M2).

## What is here

| Path | What it is |
|---|---|
| `DESIGN.md` | The design to build from (about 35,000 words), and the specification of the wire formats. |
| `research/` | Five research reports, each fact-checked against primary sources on 2026-11-26. |
| `designs/` | The four competing proposals and three judge critiques the design was merged from. |
| `interim-star/` | Shell scripts for a plain kernel-WireGuard star (hub plus stock-app spokes) that carries the phone until the milestone 1 cutover. They need sudo. |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`, `deny.toml` | The Rust workspace, its lint wall and its licence policy. |
| `crates/` | The library crates: the four sans-IO crates, the two Linux adapters and the coordinator. |
| `bin/` | The agent `wgmeshd` and the command line `wgmesh`. |
| `tests/m1-netns.sh` | Milestone 1's exit criteria 1 to 4, end to end inside `unshare -Urn`, without root. |
| `ISSUES.md` | Open cross-crate problems, numbered. It takes the place of to-do comments. |
| `.claude/` | The `rust-dev` agent and skill for Claude Code, with the gate scripts. |
| `CLAUDE.md` | Working rules for Claude Code in this repository. |

## What exists, as of 2026-11-29

| Crate | Holds | Still to come in it |
|---|---|---|
| `wgmesh-proto` | The shared types for ids, keys and times; the address plan; the protobuf schemas of DESIGN.md section 13 with bounded codecs for signed objects, control frames, in-band datagrams, the join token and the agent's local socket; the validated model of roster, node record, redemption, freshness statement and join token; the error-chain helper. | Nothing the design names. |
| `wgmesh-trust` | The secret key types; signing and strict verification (`Signed<T>`, `Verified<T>`); the hello signature; the invite keys, the PSK commitment and the roster hash; sealed files; `TrustState`, which holds the roster, record, enrolment, spoke and freshness rules. | The fingerprint the owner compares at enrolment (ISSUES #13). |
| `wgmesh-policy` | The policy parser, the compiler, the `[[test]]` runner and the reachability difference. | Nothing the design names. |
| `wgmesh-core` | The backend contract (`WgBackend` and its types), the netmap builder, the differ, `DeviceSync`, the candidate sanitiser, the control client and the peer-sync server (`control`), and gossip (`gossip`, M2). | The path manager and the DNS codec. |
| `wgmesh-kernel` | The kernel WireGuard backend over its own generic netlink socket, the link over route netlink. | Nothing for M1. |
| `wgmesh-host` | Links up, addresses, routes under protocol 87, table `inet wgmesh` through `nft -f -`; a newcomer's bootstrap tunnel and its withdrawal; a gateway's forwarding flags on `wgm0` and `wgm-gw0`; the doctor's checks; the commands of `setup --ufw --nm`. | DNS (M2), pins (M3), the link monitor. |
| `wgmesh-coord` | The coordinator: SQLite store, admin and agent sockets, distribution, the `Init` of `wgmesh admin init`, the control stream with enrolment and the listener hand-over (M2), its daemon and unit. | Backup and restore (M5). |
| `wgmeshd` | The agent: keys, anchor, cache with its previous generation, spoke keys, its local socket, the stream to the coordinator on its own host or over the mesh, a newcomer's join and bootstrap tunnel (M2), the driver of both devices and the host, `sd_notify` and the watchdog, its unit; gossip of `Head`s on the in-band socket and peer sync on the sync port, with where each roster came from in `status` (M2). | `Probe` and `ProbeAck` with static and local candidates and static reselection (M2), DNS (M2), the path manager (M3). |
| `wgmesh` | `admin init`, `admin invite`, `admin confirm`, `join`, `admin spoke add \| renew \| rm \| ls`, `admin revoke`, `admin node set --spoke-endpoint`, `admin policy check \| plan \| apply`, `status [--json]`, `doctor`, `setup --ufw --nm`; the stock-app configuration as text and QR code; the stale-base check by the peers' `Head`s. | `node set` for roles, tags and static endpoints, `rekey`, `backup` and the rest of section 4.6. |

Not created yet: `wgmesh-engine`, the C ABI and the simulator of section 14 (`wgmesh-sim`). The join has an in-process simulation (`bin/wgmesh/tests/sim.rs`), and the milestones' exit criteria run in unprivileged namespaces (`tests/m1-netns.sh`, `tests/m2-netns.sh`) and in rootless Docker (`tests/docker/`).
The interim star scripts still carry the phone until the cutover of section 15.1.

## Install and try milestone 1 on the hub

What is installed:

| What | Where |
|---|---|
| `wgmeshd`, `wgmesh`, `wgmesh-coord` | `/usr/bin` |
| `bin/wgmeshd/systemd/wgmeshd.service` | `/etc/systemd/system`: root, `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` only, `Type=notify`, `WatchdogSec=30s` |
| `crates/wgmesh-coord/systemd/wgmesh-coord.service` | `/etc/systemd/system`: user `wgmesh-coord`, no capabilities, Unix sockets only |
| user and group `wgmesh-coord`, group `wgmesh-admin` | sysusers.d; members of `wgmesh-admin` may use the coordinator's admin socket |
| `/var/lib/wgmesh` (agent), `/var/lib/wgmesh-coord` (coordinator) | created by the units' `StateDirectory=`, mode 0700 |
| `/var/lib/wgmesh-admin` | the sealed authority key, `last-signed` and the copy of that roster `last-signed.roster`, created by `wgmesh admin init`, mode 0700 |

The host needs nftables and a kernel with WireGuard (Arch's kernels have the module; the agent's unit sets
`ProtectKernelModules=`, so the module is loaded by the kernel's own autoload when the first WireGuard link is
created, which has not been tried under the unit). `protoc` is needed to build. On Arch:
`sudo pacman -S --needed nftables protobuf`. While the interim star still
holds UDP 51820, `wgm-gw0` listens on a development port (section 15.1); `51830` below is an example.

```
cargo build --release --locked -p wgmeshd -p wgmesh -p wgmesh-coord --bins
sudo install -m 0755 target/release/wgmeshd target/release/wgmesh target/release/wgmesh-coord /usr/bin/
sudo install -m 0644 bin/wgmeshd/systemd/wgmeshd.service crates/wgmesh-coord/systemd/wgmesh-coord.service \
    /etc/systemd/system/
printf 'u wgmesh-coord - "wgmesh coordinator" -\ng wgmesh-admin -\n' | sudo tee /etc/sysusers.d/wgmesh.conf
sudo systemd-sysusers
sudo mkdir -p /etc/systemd/system/wgmeshd.service.d
printf '[Service]\nExecStart=\nExecStart=/usr/bin/wgmeshd --gw-port 51830\n' \
    | sudo tee /etc/systemd/system/wgmeshd.service.d/dev-port.conf
sudo systemctl daemon-reload
sudo systemctl enable --now wgmeshd.service wgmesh-coord.service
sudo wgmesh admin init --name hub --endpoint home.example.net     # the port defaults to wgm-gw0's
sudo wgmesh doctor
sudo wgmesh setup --ufw --nm                                      # prints the commands, asks before running them
sudo wgmesh admin spoke add phone-stock --lan-endpoint 192.0.2.10 # scan the QR code in the stock app
sudo wgmesh status
```

If `admin init` reports that the coordinator did not record the mesh (it was not running), it prints the
`runuser -u wgmesh-coord -- wgmesh-coord init …` command that records it. Run that once the coordinator is
up, then `sudo systemctl restart wgmeshd` (the tunnels stay up): the agent gives a coordinator its rosters when
it connects or its state changes, not when another process records the mesh. Run `wgmesh-coord init` as that user, never as root, or the database is
root's and the service cannot write it.

The configuration and its QR code are shown once; nothing keeps the spoke's private key. `wgmesh admin spoke
rm phone-stock` cuts the spoke. Logs: `journalctl -u wgmeshd -u wgmesh-coord`. For the cutover from the interim
star and the cellular test, follow DESIGN.md section 15.1: drop the development port by removing the drop-in,
restart `wgmeshd`, and issue a new spoke, since the QR code pins the port.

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
  WireGuard devices, nftables and a stand-in for the phone; `crates/wgmesh-kernel/tests/run-netns.sh` pins
  the backend contract C1 to C5. Nothing has run as real root, under systemd (the units, their sandboxing,
  the watchdog), with ufw or NetworkManager, on the hub, from cellular, or with the stock app scanning a code.
- No fuzz target has been run and Miri has not been run: nightly and cargo-fuzz are not installed
  (ISSUES #4). Ten fuzz targets exist and are type-checked.
- The cryptographic code of `wgmesh-trust` rests on published libraries and on test vectors that a second
  implementation computed. Nobody outside the project has reviewed it.
- Where the design was silent, the engineers chose: the decision-log rows from 32 on (section 18) record each
  choice; rows 89 to 91 are the owner's. `ISSUES.md` lists what is open across crates.

The design marks its own unproven points as spikes S1 to S6 (section 16.1), each with a pass criterion and a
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

## Building and checking

```
.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv
```

The gate checks formatting, lints, tests, docs, licences, the crate layering and the minimum Rust version
(1.95). It needs `protoc`, and its licence step fetches the advisory database. It does not build the fuzz
packages under `crates/*/fuzz` and `bin/wgmeshd/fuzz`, which stand outside the workspace, and it does not run
the namespace tests. `CLAUDE.md` and `.claude/skills/rust-dev/SKILL.md` hold the working rules.

## First steps

Week 1 (M0): repair the Swift toolchain, then run S1 (is the forwarded UDP port reachable from
cellular?), S3 and S4. S1 uses the interim star scripts: `interim-star/setup-wg.sh`, then
`interim-star/add-peer.sh <name>` for each further device.
