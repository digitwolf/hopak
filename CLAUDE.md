# CLAUDE.md

Guidance for Claude Code when working in this repository.

## What this is

wgmesh: a managed WireGuard mesh VPN in Rust that connects Linux and iOS devices.
The repository root is a Cargo workspace. Status on 2026-11-29: milestone 1 (DESIGN.md section 16.2) is written.
The four sans-IO crates (`wgmesh-proto`, `wgmesh-trust`, `wgmesh-policy`, the first part of `wgmesh-core`) hold the
wire formats, the trust rules, the policy compiler and the netmap with its differ. Around them: the Linux adapters
`wgmesh-kernel` (kernel WireGuard over netlink) and `wgmesh-host` (addresses, routes, nftables, doctor and setup
values), the coordinator `wgmesh-coord`, the agent `bin/wgmeshd` and the command line `bin/wgmesh`. Exit criteria
1 to 4 pass end to end in unprivileged network namespaces (`tests/m1-netns.sh`); nothing has run on the real hub,
as root or under systemd. Not built: the path manager, control client and DNS codec, peer sync and joining (M2 and
later), the userspace engine, the C ABI, the simulator and the iOS code. `README.md` has the status per crate and
the install steps, `ISSUES.md` the open problems. `DESIGN.md` is the source of truth.

## Layout

- `DESIGN.md`: the design to build from. Start with sections 0 (summary), 16 (spikes and milestones), 17 (risks) and 19 (review log).
- `README.md`: one-page index of this folder.
- `research/`: five fact-checked research reports the design cites as [R1] to [R5].
- `designs/`: the four proposals and three judge critiques the design was merged from. Historical; do not edit.
- `interim-star/`: shell scripts for a plain kernel-WireGuard star (hub plus stock-app spokes) that carries the phone until milestone 1.
- `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`, `deny.toml`: the workspace, its lint wall and its licence policy.
- `crates/`: the library crates: the four sans-IO crates, `wgmesh-kernel`, `wgmesh-host` and `wgmesh-coord`. `wgmesh-proto`, `wgmesh-trust` and `wgmesh-policy` each have a `fuzz/` package outside the workspace.
- `bin/`: the agent `wgmeshd` (with a `fuzz/` package and its unit file) and the command line `wgmesh`.
- `tests/m1-netns.sh`: milestone 1's exit criteria 1 to 4 inside `unshare -Urn`; not part of the gate.
- `ISSUES.md`: open cross-crate problems, numbered. It takes the place of TODO comments.
- `.claude/`: the `rust-dev` agent and skill, with the gate scripts.

The rest of the planned workspace (the other crates, `ios/`, `tests/netns`) is described in DESIGN.md section 12.1. Create its parts when a milestone needs them, not before.

## How to work here

- **Rust:** follow the `rust-dev` skill (`.claude/skills/rust-dev/`), even for a one-line change. Release builds abort on panic, the lints deny `unwrap`, `expect` and `panic!` outside tests, the minimum Rust version is 1.95, and the four inner crates are sans-IO.
- **Agents:** the `rust-dev` agent (`.claude/agents/rust-dev.md`) preloads that skill and takes Rust work. It does not commit; the main session reviews and commits.
- **Gate:** run it before reporting, and quote failures and SKIP lines verbatim. A SKIP is a step that did not run.
  `.claude/skills/rust-dev/scripts/gate.sh <crates>` (`--workspace` after API or manifest changes, `--msrv` on the final run)
- **Shell:** the working directory is not kept between Bash calls. Start each command with `cd` into this repository.
- **Shared tree:** several agents may work here at once. Stay inside the files your task names, and never "fix" a file another agent is halfway through. Create a Cargo target's file in the same change that declares it.

## Hard requirements

- R1: iOS and Linux devices in one mesh. Other platforms do not shape version one.
- R2: the stock WireGuard iOS app can connect for testing, as a spoke of a gateway node.
- R3: WireGuard data plane; Rust for coordinator, agent and shared core.
- R4: personal deployment first (one owner, a home Linux hub), buildable by one developer, able to grow into a managed service.

## Rules

- A design decision that changes is changed in `DESIGN.md`, with a row in its decision log (section 18).
- Points tagged `[assumption: Sn]` are unverified. Do not build on them as facts; run the spike (section 16.1) and record the result in the document.
- No personal data in this repository: no real names, e-mail addresses, public IP addresses, hostnames or device identifiers. Use the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).
- Dependencies: no GPL, LGPL or AGPL code. MPL-2.0 is allowed for `gotatun` and `cbindgen` only (section 12.3).
- Never commit keys, PSKs or join tokens. `.gitignore` covers the usual file names; check before staging.
- `interim-star/*.sh` need sudo and change this machine's network and firewall configuration. Run them only when asked.
- Agents never use `sudo` and never change this machine's network or firewall configuration. Tests that need root (the namespace rig, section 14) are not part of the gate.
- iOS builds on this machine go through xtool on Linux, with no Mac (section 11.2).

## Commands

```
.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv   # the Rust gate: targets, rings, fmt, clippy, tests, docs, cargo-deny, MSRV
.claude/skills/rust-dev/scripts/gate.sh <crate>...           # the same for the crates you touched
bash -n interim-star/setup-wg.sh interim-star/add-peer.sh    # syntax check after editing the scripts
tests/m1-netns.sh                                            # M1 exit criteria 1 to 4 in unprivileged namespaces
```
