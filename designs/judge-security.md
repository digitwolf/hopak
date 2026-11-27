# Judge report: security and protocol correctness

2026-11-26. Section numbers refer to the proposals. Kernel claims were re-checked today in `drivers/net/wireguard/receive.c` and `Documentation/networking/ip-sysctl.rst` (Linux master).

## Verdict

C has the only trust model that survives a hostile coordinator on paper, and the safest spoke. A has the most coherent connectivity logic and a good trust skeleton with three holes. B is weak by design, but every claim it makes holds. D promises that the operator cannot add a device and specifies it so that the operator can switch that off. None is safe to build as written.

## Scores

| Criterion | A | B | C | D |
|---|---|---|---|---|
| crypto_and_trust_model | 6 | 4 | 8 | 5 |
| coordinator_compromise_resistance | 6 | 2 | 8 | 4 |
| connectivity_correctness | 7 | 6 | 6 | 4 |
| spoke_mode_safety | 7 | 6 | 8 | 6 |
| honesty_of_security_claims | 7 | 9 | 8 | 6 |
| **Total** | **33** | **27** | **38** | **25** |

Ranking: C, A, B, D.

## A, one engine

- **Trust model (§3, §4, §8).** Authority log, device-signed node records, pinned hub key, policy compiled on each node: sound. Three defects.
  1. One X25519 node key is the WireGuard static key, the Noise static key to the hub and the input to a static-static probe key (§3), against research 04 rec. 2.
  2. `name` lives in the node record, which the device signs for itself; `AdmitDevice` carries none (§3, §7). Any enrolled device can claim another's name; §12 omits this.
  3. Nothing signed attests freshness. §3 and §12 call withheld revocations "bounded by `netmap_max_age`"; that holds only when the hub is unreachable. A compromised hub that keeps answering can withhold a `Revoke` indefinitely and replay an old node record (records never expire). The log has no fork rule, although M4 adds a second authority key.
- **Connectivity (§6).** The best: one socket, sealed probes, `CallMeMaybe{epoch}`, relay-first lazy sessions, mirroring while untrusted, WireGuard as sole liveness authority, a sleep-counting clock fed into the state machine. Risks: cryptokey routing and endpoint updates become A's own code on an eight-week-old unaudited crate (§5, admitted in §15), and hard-NAT pairs ride one TCP relay until M4.
- **Spoke (§9).** Authority-signed `AdmitSpoke`, 30-day expiry, PSK, filtering both ways, no kernel forwarding. Unstated: the spoke pins the gateway's node key, so the automatic node-key rotation of §3 invalidates every QR code, and the internet-facing port is the unaudited engine.
- **Honesty.** §15 is candid. The `netmap_max_age` bound is an overclaim; "replay stale endpoint hints" understates, since unsigned hints can be forged.

## B, minimal kernel

- **Trust model (§2, §3, §12).** One key per device, no signatures, hub as root: the coordinator can add nodes and the relay decrypts, all stated up front (§1, §6.5). No new cryptography, one silent UDP port, kernel WireGuard facing the internet: the smallest attack surface.
- **Connectivity (§6.2, §6.3).** The mechanics check out: a keepalive on a peer without AllowedIPs still raises `rx_bytes` (the length-0 branch precedes `wg_allowedips_lookup_src`), and assigning a prefix moves it atomically. B alone states the consequence of cryptokey routing: both ends must hold the same owner for a prefix, so every switch drops packets for the skew. Limits: one observer, no path without UDP, 6.5 s detection; the iOS half assumes GotaTun copies these kernel behaviours, which S2 does not say it tests.
- **Spoke (§9).** Coordinator-generated key, PSK in the database, no expiry, same interface and key as the mesh.
- **Honesty.** Highest: §6.5 is labelled custody, not cryptography.

## C, zero trust

- **Trust model (§3, §4).** Separate identity, mesh and WireGuard keys; signatures bound to `net_id`; names, addresses, tags, routes, relay role, coordinator identity and minimum capability in the chain; record expiry, witness freshness, head gossip in probes. This answers withholding, rollback and downgrade, which A and D leave open. Defects:
  1. **Fork means halt** (§3): two valid entries with one `seq` stop chain application until the paper key signs a checkpoint. Invite-signed `DeviceAdd` is a chain entry, so a compromised coordinator that shows a pending invitee (or the second admin of M4) a stale head manufactures a fork; nodes that saw that branch first never apply a concurrent `DeviceRemove`. The "untrusted" coordinator gets a network-wide stop and a revocation delay up to `fresh_ttl`; §12 omits it.
  2. `--ttl 15m` is signed as `valid_until_seq`. A quiet personal chain may not advance for weeks; a leaked token stays redeemable.
  3. `CallMeMaybe{candidates}` has no epoch (§6); coordinator or relay can replay it.
  4. The witness key is a plain file on the coordinator's host (§2). Whoever takes that host signs freshness for a stale head; the 72 h bound then rests on gossip alone.
  5. The daily PSK swap (§5) has no two-phase commit; a lost `PskResp` leaves the ends with different PSKs.
- **Connectivity (§5, §6).** Complete on paper, self-described as least developed. "The kernel's roamed endpoint is authoritative" leaves agent and kernel fighting over the endpoint when a path is one-way dead. Which socket learns the reflexive address of the kernel's port is unspecified. Relay is UDP only until M5. The 30-day key rotation on a single-key kernel interface has no choreography.
- **Spoke (§9).** Best: own interface, long-lived key and port; signed and expiring; PSK only on the gateway; the coordinator cannot add one.
- **Honesty.** §15 admits the thesis is "a data model" until M4; the §12 table reads as unconditional.

## D, managed service

- **Trust model (§3, §12).** Good key separation and signed `DeviceCert`, `NodeBinding`, `SpokeCert`. Defects:
  1. `authority = warn | enforce` is a "tenant setting" (§3), not an authority-chain op. The distrusted operator can set it back to `warn`; thesis point 2 fails as specified.
  2. Addresses, names, routes, filters and `Peer.cap` are unsigned. Widening is called "detectable" (§12), but the admin device compares against what the coordinator shows it; a split view is invisible.
  3. The first signer is the agent's device key, unencrypted and online on the coordinator host (§3).
  4. The four-word check (§3) is a short string without a commitment (about 44 bits with a 2048-word list); a man in the middle can grind a matching key and controls the timeout the victim sees. D says it "closes" first use.
  5. Signatures carry no tenant binding (`NodeBinding`, `PolicyRev`), and "stale maps up to `max_age`" lacks a freshness proof, as in A.
- **Connectivity (§5, §6).** Until M4 the fallback is the gateway route, which moves AllowedIPs. The state machine decides per side and "mirrors to the relay"; kernel WireGuard can do neither, so any asymmetric decision blackholes the pair. Traversal arrives at M5. One Noise message per `Envelope` (§4) cannot carry a snapshot above 65,535 bytes.
- **Spoke (§9).** PSK sealed to the gateway is good. The default config sets `DNS = <gateway>`, so every lookup on the phone goes through a resolver fed by unsigned coordinator data. At M1 the mode is `warn`, so `SpokeCert` protects nothing yet.

## Fatal flaws and smallest fixes

- **A.** The revocation bound against a compromised hub is false; node records can be rolled back. Fix: C's signed freshness statement, head hash in `Ping`/`Pong`, `not_after` on node records.
- **A.** Device names are self-asserted. Fix: move `name` into `AdmitDevice`; reject a record that disagrees.
- **B.** Decrypting relay plus all-powerful coordinator; if S1 finds CGNAT the custody argument is gone on day one. Fix: owner-signed membership and device-signed records enforced in v1; blind loopback relay for agent pairs.
- **B.** The iOS path machine assumes kernel semantics in GotaTun. Fix: test the three behaviours in S2, or drive `noise::Tunn` directly.
- **C.** A fork halts the chain; the coordinator can trigger one and stall a revocation. Fix: deterministic fork choice (removal and admin-signed beat invite-signed, then lowest hash), or keep invite redemption out of the chain.
- **C.** Invite lifetime is not enforced in time. Fix: wall-clock `not_after` checked against witness freshness, or an auto-appended expiry entry.
- **D.** Enforcement mode is operator-controlled. Fix: a signed chain op plus a one-way ratchet on clients.
- **D.** Gateway-route fallback breaks cryptokey routing. Fix: B's coordinated switch, or the blind relay brought forward to M1.
- **D.** Policy widening is undetectable under a split view. Fix: compile on the node from signed policy and signed tags.

## Grafts

1. C: everything a node acts on is owner-signed, including coordinator identity and minimum capability.
2. C: freshness statements, head gossip in probes, record `not_after`, `min_record_seq`.
3. C: stock spokes on their own interface, key and port; PSK never at the coordinator.
4. A: time and RNG as engine inputs, sleep-counting clock, deterministic NAT simulator; signing only in the CLI process.
5. B: bare-peer handshake probe and atomic AllowedIPs move for kernel nodes; the both-ends rule; `status` marks hub-visible pairs; node bearer token against local impersonation.
6. D: PSK sealed to the gateway (Noise N); `plan` hash bound to what is signed; differential tests of the two filters.
7. A and C: policy compiled on the node, prevention instead of detection.

## Factual errors

- D §6 lists "10% RTT hysteresis" among Tailscale's values; research 03 §2 gives 1%. C uses 10% under the same heading without saying it deviates.
- C §9: "IPv6 forwarding is a global switch". `ip-sysctl.rst` documents per-interface `force_forwarding`; B §6.4 has it right, and C's IPv4-only spoke rule rests on the old premise.
- C §9 and D §9 conclude from per-interface IPv4 `forwarding` that the laptop "does not become a general router". The flag governs packets received on that interface towards any output (B §6.4 words it correctly); mesh or spoke traffic still reaches the LAN unless the forward chain drops it.

## Must resolve

1. How a node proves its membership view is fresh against a hostile coordinator, where the witness key lives, and what fails closed when the home machine stays off.
2. Fork choice with two or more signers; wall-clock expiry of join credentials without trusting the coordinator.
3. The list of signed fields: names, addresses, tags, routes, relay role, enforcement mode, minimum capability.
4. Key separation (WireGuard, control, probe) and rotation on a kernel interface with one private key, including the gateway key a QR code pins.
5. Blind or decrypting relay. If AllowedIPs ever move: the switch protocol and whom the relay can impersonate.
6. Kernel backend: roaming versus agent path choice, probe port sharing, source of the reflexive address; on iOS, which clock feeds WireGuard timers after sleep.
7. Candidate sanitisation: reject endpoints inside the mesh prefix, loopback and multicast, whoever sent them.
8. Spoke: `DNS` default, IPv6, expiry, which chain blocks mesh-to-LAN forwarding.
9. The v1 threat table while coordinator, gateway, relay and signing key share one laptop.
