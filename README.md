# wgmesh

A managed WireGuard mesh VPN in Rust that connects Linux and iOS devices.
Implementation has begun from the inside: four library crates that do no I/O hold the wire formats, the
trust rules, the policy compiler and the netmap with its differ. Nothing runs yet. There is no agent, no
coordinator, no command line and no iOS code, and no line here has touched a WireGuard device.

## What is here

| Path | What it is |
|---|---|
| `DESIGN.md` | The design to build from (about 35,000 words), and the specification of the wire formats. |
| `research/` | Five research reports, each fact-checked against primary sources on 2026-11-26. |
| `designs/` | The four competing proposals and three judge critiques the design was merged from. |
| `interim-star/` | Shell scripts for a plain kernel-WireGuard star (hub plus stock-app spokes) that carries the phone until milestone 1. They need sudo. |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`, `deny.toml` | The Rust workspace, its lint wall and its licence policy. |
| `crates/` | The library crates. Today the four sans-IO crates of the next section: `wgmesh-proto`, `wgmesh-trust`, `wgmesh-policy`, `wgmesh-core`. |
| `ISSUES.md` | Open cross-crate problems, numbered. It takes the place of to-do comments. |
| `.claude/` | The `rust-dev` agent and skill for Claude Code, with the gate scripts. |
| `CLAUDE.md` | Working rules for Claude Code in this repository. |

## What exists, as of 2026-11-28

| Crate | Holds | Still to come in it |
|---|---|---|
| `wgmesh-proto` | The shared types for ids, keys and times; the address plan; the protobuf schemas of DESIGN.md section 13 with bounded codecs for signed objects, control frames, in-band datagrams and the join token; the validated model of roster, node record, redemption, freshness statement and join token. | Nothing the design names. |
| `wgmesh-trust` | The secret key types; signing and strict verification (`Signed<T>`, `Verified<T>`); the hello signature; the invite keys, the PSK commitment and the roster hash; sealed files; `TrustState`, which holds the roster, record, enrolment, spoke and freshness rules. | The fingerprint the owner compares at enrolment (ISSUES #13). |
| `wgmesh-policy` | The policy parser, the compiler, the `[[test]]` runner and the reachability difference. | Nothing the design names. |
| `wgmesh-core` | The backend contract (`WgBackend` and its types), the netmap builder, the differ, the record of a device that recovers it after a failed `apply` (`DeviceSync`) and the candidate sanitiser. | The path manager, the control client and the DNS codec. |

About 15,900 lines of Rust and 24,500 lines of tests: 785 tests, one of which is ignored by default
because it needs 2 GiB of memory. `crates/wgmesh-core/tests/end_to_end.rs` runs the four crates as one: the
hub of milestone 1 with a stock spoke, from signed rosters to the operations on its WireGuard devices,
against a model of a device.

Not created yet: the adapters (`wgmesh-kernel`, `wgmesh-host`, `wgmesh-engine`), the coordinator, the C ABI,
the simulator, the binaries, `ios/` and the namespace rig. So nothing can be installed or run: the
interim star scripts still carry the phone.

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

The code above is checked by its own tests and by the gate, on one x86-64 Linux machine, and by nothing
else:

- Nothing was run against a kernel, a WireGuard device or the phone, and nothing was run as root. The
  backend contract C1 to C7 (section 5.2) is documentation until a backend exists.
- No fuzz target has been run and Miri has not been run: nightly and cargo-fuzz are not installed
  (ISSUES #4). Nine fuzz targets exist and are type-checked.
- The cryptographic code of `wgmesh-trust` rests on published libraries and on test vectors that a second
  implementation computed. Nobody outside the project has reviewed it.
- Where the design was silent, the engineers chose: decision-log rows 32 to 62 (section 18) record each
  choice, and none has the owner's confirmation yet. `ISSUES.md` lists what is open across crates.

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
- The open items of `ISSUES.md`, #4 to #6 and #9 to #23. Most need a sentence in the design before the
  next crates are built.

## Building and checking

```
.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv
```

The gate checks formatting, lints, tests, docs, licences, the crate layering and the minimum Rust version
(1.95). It needs `protoc`, and its licence step fetches the advisory database. It does not build the fuzz
packages under `crates/*/fuzz`, which stand outside the workspace. `CLAUDE.md` and
`.claude/skills/rust-dev/SKILL.md` hold the working rules; their status notes still describe the workspace
before this code (ISSUES #5).

## First steps

Week 1 (M0): repair the Swift toolchain, then run S1 (is the forwarded UDP port reachable from
cellular?), S3 and S4. S1 uses the interim star scripts: `interim-star/setup-wg.sh`, then
`interim-star/add-peer.sh <name>` for each further device.
