# wgmesh

Design for a managed WireGuard mesh VPN in Rust that connects Linux and iOS devices.
Nothing is built yet; this folder holds the design and the material behind it.

## What is here

| Path | What it is |
|---|---|
| `DESIGN.md` | The design to build from (about 23,700 words). |
| `research/` | Five research reports, each fact-checked against primary sources on 2026-11-26. |
| `designs/` | The four competing proposals and three judge critiques the design was merged from. |
| `interim-star/` | Shell scripts for a plain kernel-WireGuard star (hub plus stock-app spokes) that carries the phone until milestone 1. They need sudo. |
| `CLAUDE.md` | Working rules for Claude Code in this repository. |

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

No code was written and nothing was run on a kernel or on the phone. The design marks its unproven
points as spikes S1 to S6 (section 16.1), each with a pass criterion and a worked-out fallback. The two
that matter most:

- **S2:** WireGuard nested inside WireGuard through a kernel relay, and the pinned path-upgrade exchange
  under load. The relay and path-selection design rests on it.
- **S3 and S4:** a packet-tunnel extension built and signed with a patched xtool on Linux, with a Rust
  static library containing `ring` linked in. The custom iOS client rests on them.

## Decisions waiting for the owner

- The 23-week schedule (the first draft said 18; a bottom-up estimate gave 20 to 26).
- Whether the hub should keep needing a disk passphrase at boot (section 10.2): it means the home hub
  does not come back from a reboot unattended.

## First steps

Week 1 (M0): repair the Swift toolchain, then run S1 (is the forwarded UDP port reachable from
cellular?), S3 and S4. S1 uses the interim star scripts: `interim-star/setup-wg.sh`, then
`interim-star/add-peer.sh <name>` for each further device.
