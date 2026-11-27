# CLAUDE.md

Guidance for Claude Code when working in this repository.

## What this is

wgmesh: a managed WireGuard mesh VPN in Rust that connects Linux and iOS devices.
The project is at the design stage. There is no code, no Cargo workspace and nothing to build or test yet.
`DESIGN.md` is the source of truth.

## Layout

- `DESIGN.md`: the design to build from. Start with sections 0 (summary), 16 (spikes and milestones), 17 (risks) and 19 (review log).
- `README.md`: one-page index of this folder.
- `research/`: five fact-checked research reports the design cites as [R1] to [R5].
- `designs/`: the four proposals and three judge critiques the design was merged from. Historical; do not edit.
- `interim-star/`: shell scripts for a plain kernel-WireGuard star (hub plus stock-app spokes) that carries the phone until milestone 1.

The planned Rust workspace (`crates/`, `bin/`, `ios/`, `tests/netns`) is described in DESIGN.md section 12.1. Create its parts when a milestone needs them, not before.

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
- iOS builds on this machine go through xtool on Linux, with no Mac (section 11.2).

## Commands

```
bash -n interim-star/setup-wg.sh interim-star/add-peer.sh   # syntax check after editing the scripts
```

Build, lint and test commands will be added here when the workspace exists.
