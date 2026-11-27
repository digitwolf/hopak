# Judge report: requirement fit, operability and evolution

2026-11-26. Section numbers refer to each proposal. **[checked]** marks a source or local fact I verified today.

## Verdict

Ranking: **B, D, A, C.**

- **B** is the only proposal whose first milestone is sized for what the user asked for, and it keeps the stock-app path clear of the custom-app risk.
- **D** has the best operations and growth story, but the phone connects in week 7 and the "mesh" half comes last.
- **A** has the most complete connectivity design and the least evidence that one developer can build it.
- **C** is the most rigorous and the least forgiving to run at home.

## Scores

| Criterion | A | B | C | D |
|---|---|---|---|---|
| requirements_coverage | 6 | 8 | 6 | 6 |
| onboarding_experience | 7 | 9 | 5 | 6 |
| resilience_in_the_home_deployment | 6 | 8 | 5 | 6 |
| day_two_operations | 5 | 7 | 6 | 9 |
| path_to_managed_service | 5 | 4 | 6 | 8 |
| **Total** | **29** | **36** | **28** | **35** |

**A**

- Requirements 6: R2 is in M1 (§14), but on a new userspace engine over a pinned git commit of sanstun, whose unreleased changelog already lists two breaking changes [checked]. No milestone after M0 has an estimate. §15.3 concedes that a kernel design is cheaper if S0 fails.
- Onboarding 7: short token and QR flows (§3, §9); no forwarding, no nft (§11). Costs: two port forwards, a passphrase per signing command, nothing on hairpin.
- Resilience 6: cache, wake-gap and link-change handling (§6) are the best specified. Hub, relay, gateway and engine are one process, so every restart or upgrade drops every tunnel.
- Day two 5: no backup procedure (spoke PSKs and the authority key are single copies, §3, §9); spoke expiry defaults to 30 days and renewal needs the authority passphrase at home. Diagnostics are adequate (§11).
- Managed 5: a hub without authority is hostable (§4); tenancy, accounts and an admin API are one line in M5.

**B**

- Requirements 8: M1 in two weeks is the interim star under management, with S4 to S6 explicitly off its path (§14). Weak: direct paths only where handshake punching works (§6.2); growth is seams.
- Onboarding 9: one command per device (§3); same subnet, port and forward as the prepared scripts (§7, §9); `setup --ufw` applies three rules; no passphrases or recovery words. Only B handles a router without hairpin (§6.6, §9).
- Resilience 8: kernel sessions outlive agent and coordinator (§4, §14), the cached map is applied at boot, hub candidates include the LAN address. Gaps: no UDP means no mesh (§15.4); path switches drop packets (§6.3).
- Day two 7: revoke in 2 s, status with handshake age and counters, migrations with a file copy. Gaps: the backup omits the hub node key (§4), no expiry, rekey breaks sessions.
- Managed 4: decrypting relay, hub as trust root and in-tunnel-only control each need a second design (§15.10). It does avoid over-building, with named triggers (§14).

**C**

- Requirements 6: R2 is in M1 on a dedicated kernel interface (§9), behind the whole chain machinery in an optimistic four weeks; spokes are IPv4-only on a wrong premise.
- Onboarding 5: four forwarded ports and six ufw rules (§11, §15), 24 recovery words and a passphrase per change before the first ping.
- Resilience 5: 72-hour fail-closed freshness with the only witness on the same Wi-Fi laptop (§3); 30-day key rotation on a kernel interface that holds one private key.
- Day two 6: the best lost-phone procedure, a disposable coordinator database, the chain as audit log (§3, §4, §11). Against that: unknown op types halt chain application (§4), and after `retire` the phone is the only signer.
- Managed 6: an untrusted coordinator and `CoordinatorSet` suit hosting; client-side compilation and the absence of single sign-on cut against it (§15).

**D**

- Requirements 6: R2 arrives at about week 7, the iOS member third, NAT traversal in M5; until M4 the fallback is a plaintext gateway route (§6, §14, §15).
- Onboarding 6: bootstrap token, device-authorization flow and `doctor --fix` are good (§3, §11). The default spoke file carries `DNS = 10.8.0.1` (§9); see below.
- Resilience 6: the "coordinator down" list (§4) is the clearest of the four, and kernel tunnels survive. The path state machine (§6) mirrors to a relay that kernel nodes do not have before M4.
- Day two 9: backup with keys, a restore drill under 10 minutes, migration fixtures, `min_cap` notices, `netcheck --inbound`, `bugreport`, policy plan, apply and rollback (§4, §8, §14).
- Managed 8: a tenant is one file, actor and key; a signed redirect moves it; relay tickets (§4). Deduction for the class matrix, fwmark table and two filters before a second user exists (§15).

## The home deployment under faults

| Event | A | B | C | D |
|---|---|---|---|---|
| Hub reboots | from cache; sessions re-handshake | cached map applied at boot | tested in M1 | cached map, 7-day limit |
| Agent crash or upgrade on the hub | all tunnels drop | tunnels stay up | stay up | stay up |
| Public address changes | stock app must be toggled (stated) | says the DNS name absorbs it (wrong for a running tunnel) | spike S7 | marked unverified |
| Coordinator down | same process as the gateway | spokes and direct pairs continue | peers removed after 72 h | peers removed after 7 days |
| Phone moves to home Wi-Fi | hairpin not covered | LAN endpoint or second profile | not covered | not covered |

## Fatal flaws and smallest fixes

1. **A: R2 is hostage to the new engine, and R4 buildability is asserted, not shown.** The stock-app tunnel cannot ship before a userspace engine exists; M0 orders the custom-app spikes first. Fix: terminate stock spokes on kernel WireGuard behind `WgBackend` in M1, move S0, S1 and S3 off the M1 path, add estimates.
2. **B: the growth half of R4 needs a second design** (§15.10). Fix: make node records device-signed with a separate identity key in schema version 1, add a non-tunnel `PeerAuth` transport at M2, restrict `via` relays to the owner's custody. Not fatal at personal scale.
3. **C: fail-closed freshness with one witness.** A three-day home outage disconnects healthy agents and, as I read §3 with §4, a node that cannot parse a new op drops off the same way. Fix: a second witness on the second Linux host, `fresh_ttl` of at least 14 days at personal scale, and an admin tool that refuses to sign ops above the lowest capability in live node records.
4. **D: the M1 spoke file breaks the phone's DNS.** The stock app makes any `DNS =` server the resolver for all queries [checked], and D lists mesh DNS under M2 (§14). After M2 a home outage still takes the phone's name resolution with it. Fix: no `DNS =` line unless `--dns` is given.
5. **D: the fallback before M4 is not designed for the kernel backend.** "Mirror to the relay" cannot run on AllowedIPs routing, and no rule keeps both ends in the same mode. Fix: adopt B §6.3, or pull the TCP relay into M2.
6. **D: a six-week first milestone.** Fix: ship spoke, kernel agent and a recompute-everything map in two weeks; the rest follows.

## Factual errors

- **C §9:** "IPv6 forwarding is a global switch". Current kernels have a per-interface `force_forwarding` flag, present on this machine [checked]; B §6.4 has it right.
- **B §9:** "a DNS name as endpoint absorbs address changes". The stock iOS app resolves host names only when the tunnel starts; on a path change it re-resolves the already resolved address [checked]. A §9 states this correctly.
- **D §6:** "10% RTT hysteresis" among Tailscale's values. Research 03 §2 gives 1%.
- **A §10:** unsafe linker flags are "legal in a root package". Under the local xtool the user's package is a path dependency of a generated package [checked], as B §10 says.

B's kernel and local-machine claims (§6.2, §11) and the xtool file named by B, C and D checked out [checked].

## Grafts

- **B:** kernel gateway that reuses the interim star's subnet, port and forward; hairpin handling; bare-peer probe with atomic AllowedIPs move; the cut list with triggers; the xtool linking fallback (§10).
- **D:** exit criteria written as acceptance tests; backup that includes keys, with a restore drill; `netcheck --inbound`, `doctor --fix`, `bugreport`; policy plan, apply and rollback; `min_cap` notices; `authority = warn | enforce`; signed coordinator redirect.
- **A:** one TCP 443 stream for control, relay and signalling; lazy sessions with no idle keepalives; a coordinator database rebuildable from any node's signed cache.
- **C:** spokes on their own interface and key; a lost-phone recovery drill as an exit criterion; the signed log as audit trail.
- **A and C:** no `DNS =` in the spoke file by default.

## What the final design must resolve

1. Who updates the home DNS name when the public address changes, and what the stock-app user does then (toggle the tunnel).
2. A DHCP reservation for the Wi-Fi laptop, which no proposal mentions; the router forward depends on it.
3. The phone on home Wi-Fi without hairpin, for the stock app and for agents.
4. Which backend terminates the stock spoke in M1, in how many weeks, and that the interim star stays in service until M1 passes.
5. Spoke lifetime: default expiry, renewal without a new QR code, and what happens if it lapses while the owner is away.
6. Where the admin key lives at each milestone, and how a lost phone is revoked without the phone and away from home.
7. The cache age limit for a home outage, with the gateway's spokes exempt.
8. Upgrading the hub agent over the tunnel it serves: do tunnels survive, and what is the rollback.
9. The exact backup set (database, hub key, spoke PSKs, admin material) and a tested restore that re-issues no QR code.
10. Which pairs are readable at the hub before blind relays exist, and how `status` shows it.
11. The iOS plan if the xtool, `ring` or linking spike fails; the stock spoke then stays the iPhone path.
12. Key rotation on kernel WireGuard (one private key per interface): whether v1 rotates at all, and what happens during a coordinator outage.
13. Which managed-service seams exist in v1 and which wait for a second user.
