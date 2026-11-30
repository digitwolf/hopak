# Spike S2: results (2026-11-29, Linux 7.2.15, nftables 1.1.7, iproute2 7.3.0)

Rig and rerun: `README.md`. Everything ran unprivileged in `unshare -rn` plus nested `unshare -n`; the
host's namespace, firewall and sysctls were not touched. Raw output: `results/` (JSON summaries, pcaps cut to
their first 5000 packets, 10 ms endpoint logs of every exchange run). The machine was shared with other work
(load average up to 18 during part of (b)); all timings are wall clock on that machine.

Topology: A (node 3), relay R (node 1), B (node 5), each with `wgm0` on 51821, MTU 1360, the addresses,
AllowedIPs and routes of DESIGN.md 7.1 to 7.3; R has `force_forwarding=1` on `wgm0` only and a forward chain
with policy drop plus the pair rule. A's peer B starts on the relay handle `[fd5e:1c2b:3a49:1001::5]:51821`;
B's peer A starts with **no endpoint**.

## Verdicts

| Question | Verdict |
|---|---|
| (a) C6 on the kernel: session through a kernel relay, IPv4 and IPv6 app traffic both ways | **verified** |
| (a) receiver learns `[A's transport address]:51821` by roaming | **verified** |
| (a) nested source is the sender's /128 transport address | **verified** |
| (a) R blind: only WireGuard messages between transport addresses on UDP 51821 | **verified** |
| (a) 1280-byte app packet = 1360-byte nested datagram, unfragmented; outer 1420 (IPv4) / 1440 (IPv6) | **verified** |
| (a) `advmss` 1160/1140 limits TCP both ways (1200-byte packets) | **verified** |
| (a)/(c) per-interface forwarding beside a default-drop forward policy | **verified**; a write of 0 to `all.forwarding` clears it even when `all.forwarding` is already 0 |
| 5.2: second `unshare -n` plus a veth gives a namespace per host without root | **verified** |
| (b) upgrade completes 20/20 per case | **verified** (8 cases, plus 6 behind NAT; see the NAT note) |
| (b) fallback completes 20/20 per case (dead candidate) | **verified** (8 cases, plus 6 behind NAT) |
| (b) loss per upgrade at most 2 x in flight through the relay | **verified with 5/25 ms netem** (loss 1.04 x in flight); **not met unshaped**: the loss is the peer's relayed traffic during `PIN_SETTLE`, not in-flight data |
| (b) a one-way path "costs one T_PIN" | **refuted**: it costs 2 x T_PIN of outage in both directions, and an idle responder can be left on the dead direct endpoint |
| (b) without the pin the upgrade does not converge under load | **verified** (the review's prediction) |
| (c) a pin over nf_tables netlink takes effect within 1 ms | **verified**: 0.19 to 0.51 ms from issue, never later than the ACK |
| (c) pin rule before `ct state established ct direction reply accept` | **verified necessary**: in the other order the pin is bypassed whenever the pinning side opened the nested flow |
| (c) output rule `meta skuid != 0` | **verified** inside a user namespace (uid 0 of the namespace passes, uid 1000 is dropped) |

## (a) Nesting, C6

Commands: `./run.sh test_a.py 4`, `./run.sh test_a.py 6` (underlay IPv4, IPv6). Captures with `lib/sniff.py`
on A's, R's and B's `wgm0` and on I's veth to R. Raw: `results/a-underlay4/summary.json`,
`results/a-underlay6/summary.json`.

Source selection, from A:
```
fd5e:1c2b:3a49:1001::5 from :: dev wgm0 proto 87 src fd5e:1c2b:3a49:1001::3 metric 1024 pref medium
```

Pings, both directions, both app families, both underlays (3 each; `-M do`):
```
A->B IPv4 56 B / 1280-byte packet: 3 transmitted, 3 received          (same for B->A, IPv6, both underlays)
A->B IPv4 1281-byte packet, DF:    ping: sendmsg: Message too long     (route mtu 1280, as intended)
```

Roaming: B's endpoint for A before any traffic `None`, after `('fd5e:1c2b:3a49:1001::3', 51821)`.
R's dump holds two peers, A and B, with their underlay endpoints; it never holds a key of the A-B session.

What R sees after its own decryption (`R-wgm0.pcap`, IPv4 underlay; 230,739 packets captured during pings, UDP
markers and 2 s of TCP bulk both ways; R's pair rule counted 1,858,010 forwarded packets, the capture sampled
part of them):
```
udp 51821 transport<->transport, WireGuard type 1: 2     (handshake initiation)
udp 51821 transport<->transport, WireGuard type 2: 2     (handshake response)
udp 51821 transport<->transport, WireGuard type 4: 230735 (data)
anything else: 0; fragments: 0; packets containing the cleartext marker "S2-PLAINTEXT-MARKER": 0
nested sources: fd5e:1c2b:3a49:1001::3, fd5e:1c2b:3a49:1001::5
largest nested datagram per direction: 1360
R forward chain: pair rule 1858010 packets accepted; policy-drop counter 0
```
The marker was sent in ping payloads and UDP datagrams, both ways, IPv4 and IPv6; it appears in the clear on
A's and B's `wgm0` only.

Sizes:

| | IPv4 underlay | IPv6 underlay |
|---|---|---|
| nested datagram for a 1280-byte app packet (at R) | 1360 | 1360 |
| nested datagram for TCP (at R, most common length) | 1280 (= 1200 inner) | 1280 |
| outer packet I<->R, largest | 1420 | 1440 |
| fragments (nested at R, outer at I) | 0, 0 | 0, 0 |
| IPv4 outer DF bit | never set (268,972 packets) | - |

TCP: SYN MSS seen in the clear on both ends: IPv4 1160 both directions, IPv6 1140 both directions. Throughput
through the nested path, one connection each way at once, 2 s: IPv4 594 MB / 489 MB, IPv6 459 MB / 515 MB.

Per-interface forwarding (`./run.sh test_fwd.py`, `results/fwd/output.txt`):
```
1 ff=1, policy drop, pair rule:      5 transmitted, 5 received;  pair rule 12 packets, drop counter 0
2 ff=0:                               5 transmitted, 0 received;  pair rule 0, drop 0; Ip6InAddrErrors +5
3 ff=1, policy drop, no pair rule:    5 transmitted, 0 received;  drop counter 5
4 policy accept, 10 datagrams from I into R's eth0 for B's transport address: forward hook never sees them
  (eth0 counter 0), Ip6InAddrErrors +10; wgm0->wgm0 still forwarded (5/5)
5 all.forwarding=1 -> wgm0.forwarding=1, eth0.forwarding=1 (global switch)
  all.forwarding=0 -> wgm0.force_forwarding=0; relay stops (0/5)
  force_forwarding=1, then all.forwarding=0 written while already 0 -> force_forwarding=0 again
  ip_forward 1 then 0, wgm0.forwarding=0, default.forwarding=0 -> force_forwarding stays 1
```
`all.forwarding` stays 0 and `net.ipv4.ip_forward` 0 on R throughout.

## (b) The upgrade exchange of section 6.4

Commands: `./run.sh test_b.py unshaped`, `./run.sh test_b.py netem`, and with `--nat` for A behind masquerade
(`--loads idle,udpbulk,tcpbulk --kinds upgrade,fallback`). Driver: `lib/agent.py`, one per side, both started
at the same instant T; step 1 of round 1, attempts at 0, 300, 700 and 1100 ms; `PIN_SETTLE` 2 ms, hold 4 to
20 ms polled every 2 ms, `T_PIN` 300 ms (max(300 ms, 2 x offer round trip) for these delays); pin element
timeout 2 s, deleted when T_PIN ends; endpoint writes over generic netlink, pins over an nf_tables batch.
netem: A and B links 2.5 ms each end, R link 22.5 ms each end, so 5 ms one-way direct and 25 ms per relay
leg. "In flight" = the rate x the measured one-way delay of relayed datagrams in the 250 ms before the run,
summed over both directions. Loss counts datagrams sent from T - 50 ms to the end of the run that never
arrived. Raw: `results/b/<case>.json` (every run: endpoint transitions of both sides, driver events, loss per
direction with the send offsets of the lost datagrams), `results/b/logs/` (10 ms logs), `results/b/table.md`.

Loads: idle; "ping10" = sequenced UDP at 10/s each way (a stand-in for ping that counts per-packet loss);
udpbulk = 2000 datagrams/s of 1000 bytes each way; tcpbulk = one TCP connection writing and reading at full
speed both ways (iperf3 is not installed).

Kinds: upgrade (direct open); fallback (direct dropped both ways in I); oneway (direct B->A dropped);
nopin (upgrade with the pin made a no-op).

| case | kind | pass | both Direct at ms (min/med/max) | loss per run, both ways (min/med/max) | in flight via relay, both ways | runs with loss <= 2 x in flight | longest TCP stall ms (A, B) | endpoint changes per run |
|---|---|---|---|---|---|---|---|---|
| unshaped-idle | upgrade | 20/20 | 6.8/7.1/7.5 | - | - | - | - | 2.0 |
| unshaped-idle | fallback | 20/20 | - | - | - | - | - | 3.5 |
| unshaped-idle | oneway | 0/20 | - | - | - | - | - | 4.1 |
| unshaped-idle | nopin | 20/20 | 6.8/7.1/8.2 | - | - | - | - | 2.0 |
| unshaped-ping10 | upgrade | 20/20 | 8.0/8.4/9.8 | 0/0/1 | 0.0 | 18 | - | 2.0 |
| unshaped-ping10 | fallback | 20/20 | - | 0/0/4 | 0.0 | 17 | - | 5.3 |
| unshaped-ping10 | oneway | 20/20 | - | 12/12/15 | 0.0 | 0 | - | 9.3 |
| unshaped-ping10 | nopin | 20/20 | 7.4/7.9/8.3 | 0/0/0 | 0.0 | 20 | - | 2.0 |
| unshaped-udpbulk | upgrade | 20/20 | 7.6/8.0/11.5 | 8/10/15 | 0.5 to 1.4 | 0 | - | 2.0 |
| unshaped-udpbulk | fallback | 20/20 | - | 116/127/141 | 0.7 to 0.9 | 0 | - | 6.6 |
| unshaped-udpbulk | oneway | 20/20 | - | 2416/2424/2436 | 0.7 to 0.9 | 0 | - | 8.8 |
| unshaped-udpbulk | nopin | 20/20 | 7.3/7.5/8.5 | 0/0/0 | 0.5 to 1.1 | 20 | - | 2.0 |
| unshaped-tcpbulk | upgrade | 20/20 | 7.4/8.0/10.9 | - | - | - | 10, 10 | 2.0 |
| unshaped-tcpbulk | fallback | 20/20 | - | - | - | - | 210, 220 | 5.7 |
| unshaped-tcpbulk | oneway | 20/20 | - | - | - | - | 630, 630 | 7.4 |
| unshaped-tcpbulk | nopin | **2/20** | 7.4/8.0/10.2 | - | - | - | 0, 0 | 0.8 |
| netem-idle | upgrade | 20/20 | 15.6/16.5/16.8 | - | - | - | - | 2.0 |
| netem-idle | fallback | 20/20 | - | - | - | - | - | 3.1 |
| netem-idle | oneway | 1/20 | - | - | - | - | - | 6.35 |
| netem-idle | nopin | 20/20 | 15.3/16.4/17.8 | - | - | - | - | 2.0 |
| netem-ping10 | upgrade | 20/20 | 16.5/17.7/19.1 | 0/1/2 | 1.0 | 20 | - | 2.0 |
| netem-ping10 | fallback | 20/20 | - | 0/0/4 | 1.0 | 15 | - | 7.5 |
| netem-ping10 | oneway | 20/20 | - | 12/13/16 | 1.0 | 0 | - | 8.9 |
| netem-ping10 | nopin | 20/20 | 16.2/16.8/17.1 | 0/0/0 | 1.0 | 20 | - | 4.2 |
| netem-udpbulk | upgrade | 20/20 | 15.8/16.6/19.3 | 208/210/212 | 200.6 to 201.3 | 20 | - | 2.0 |
| netem-udpbulk | fallback | 20/20 | - | 189/200/220 | 200.7 to 200.8 | 20 | - | 8.1 |
| netem-udpbulk | oneway | 20/20 | - | 1279/2461/2474 | 200.7 to 201.0 | 0 | - | 7.3 |
| netem-udpbulk | nopin | **0/20** | 15.6/23.1/67.9 | 0/0/0 | 200.7 to 201.2 | 20 | - | 1.0 |
| netem-tcpbulk | upgrade | 20/20 | 15.6/16.2/17.2 | - | - | - | 270, 350 | 2.0 |
| netem-tcpbulk | fallback | 20/20 | - | - | - | - | 160, 150 | 11.2 |
| netem-tcpbulk | oneway | 20/20 | - | - | - | - | 2420, 1240 | 7.0 |
| netem-tcpbulk | nopin | **9/20** | 15.5/21.2/68.9 | - | - | - | 90, 100 | 26.8 |

A behind NAT (nftables masquerade in a namespace between A and I; B's candidate for A is A's reflexive address
as R sees it):

| case | kind | pass | both Direct at ms | loss per run (min/med/max) | in flight | loss <= 2 x in flight | TCP stall ms |
|---|---|---|---|---|---|---|---|
| nat-unshaped-idle | upgrade / fallback | 20/20 / 20/20 | 7.9/8.1/8.9 | - | - | - | - |
| nat-unshaped-udpbulk | upgrade / fallback | 20/20 / 20/20 | 7.7/8.1/10.2 | 8/10/12 ; 117/128/140 | 0.6 to 1.2 | 0 ; 0 | - |
| nat-unshaped-tcpbulk | upgrade / fallback | 20/20 (see below) / 20/20 | 7.4/8.3/305.2 | - | - | - | 660, 630 ; 30, 20 |
| nat-netem-idle | upgrade / fallback | 20/20 / 20/20 | 16.8/17.4/18.2 | - | - | - | - |
| nat-netem-udpbulk | upgrade / fallback | 20/20 / 20/20 | 15.7/16.2/19.4 | 205/209/213 ; 185/201/220 | 200.7 to 201.0 | 20 ; 20 | - |
| nat-netem-tcpbulk | upgrade / fallback | 20/20 / 20/20 | 15.7/16.2/19.4 | - | - | - | 220, 260 ; 180, 180 |

"pass" for an upgrade requires both sides `Direct` with a real endpoint at the end and 300 ms later; the
harness first required the exact candidate, which counted nat-unshaped-tcpbulk 0/20, because there B ends on
`192.0.2.2:31221`, A's real mapping, which WireGuard roamed to and `SetEndpointIf` kept (below).

### What the logs show

A typical upgrade under netem and bulk (A's driver events, ms after T; then both endpoints from the 10 ms log):
```
0.1 attempt, 0.3 pin, 2.7 SetEndpoint direct, 2.8 send Probe, 7.3 hold end (no Commit yet: RTT 10 ms),
7.3 unpin, 7.6 SetEndpointIf wrote relay handle, 7.9 recv Probe (B's), 8.0 pin,
10.2 SetEndpointIf kept (WireGuard had roamed to B's direct source), 10.3 send Commit,
15.4 recv Commit, 15.5 pin, 15.8 SetEndpointIf kept, Direct, send CommitAck
A: -30 relay, -20 relay, -10 relay, 1 relay(pinned), 10 direct, 20 direct ... 70 direct; never back
B: -26 relay, -16 relay, -6 relay, 4 direct(pinned), 14 direct ... 74 direct
```
With 5 ms one-way the hold ends before the Commit returns, the prober restores, and the responder role carries
the upgrade, as section 6.4 says. Unshaped, the Commit returns inside the hold and the prober never restores.

Without the pin, same case: both drivers reach `Direct` (Commit and CommitAck pass direct), but the late relayed
datagrams move the endpoints back within one 10 ms log tick, and they stay there:
```
A: -24 relay, -14 relay, -4 relay, 6 relay, 16 relay, ... 76 relay      (driver state: Direct at 67.9 ms)
B: -28 relay, -18 relay, -8 relay, 2 relay, 12 relay, ... 72 relay
end state relay/relay in 20 of 20 runs
```
With TCP bulk the endpoints flap 26.8 times per run (netem) and the pair ends direct in 9 of 20 runs; unshaped
TCP bulk ends direct in 2 of 20. At 10 datagrams/s and at 2000/s unshaped (under one datagram in flight
through the relay) the unpinned upgrade still converges.

### Loss against the pass criterion

- netem: loss per upgrade 205 to 213 datagrams against 200.6 to 201.3 in flight (both ways), 1.04 x. Passes.
- unshaped: loss 8 to 15 against 0.5 to 1.4 in flight. The lost datagrams were sent between 0.3 and 2.5 ms
  after T in both directions (`lost seq offsets ms` in `results/b/unshaped-udpbulk.json`): the peer's relayed
  traffic that arrives while this side's pin is up and the peer has not yet switched, i.e. `PIN_SETTLE` plus
  one endpoint write (about 2.5 ms here, 5 datagrams per direction at 2000/s). With both sides attempting at
  once this cost exists whenever the relay delay is shorter than `PIN_SETTLE`. The criterion as written fails
  unshaped. "loss <= 2 x (in flight + rate x PIN_SETTLE), both directions summed" holds in every upgrade run
  of every case except 2 of 20 unshaped ping10 runs, which each lost the one datagram that happened to be sent
  inside the settle window (1.3 and 2.3 ms after T); "+ 1 datagram" covers them.
- A dead candidate (fallback) costs 116 to 141 datagrams unshaped and 185 to 220 with netem over the four
  attempts of a step, about 8 and 12 ms of traffic per attempt per direction, inside the 6 to 22 ms the design
  states.

### One-way path (refutes "costs one T_PIN")

B->A dropped, A->B open. Unshaped udpbulk, one run (B's events, ms after T):
```
0 attempt, pin, SetEndpoint direct, send Probe (lost), 4 recv Probe (A's), SetEndpointIf kept, send Commit (lost)
6 hold end: Commit sent, pin runs for T_PIN
302 recv Probe (A's second attempt), pin again for T_PIN, send Commit (lost)
602 pin ended without CommitAck: SetEndpoint relay handle, send Probe step 0
702 recv Probe (A's third attempt): B is unpinned and skipping, but WireGuard roams B to A's direct source
loss: A->B 1185 and B->A 1239 datagrams = 0.6 s of both directions
```
1. The prober's next attempt (here at 300 ms) renews the responder's pin, so the outage is 2 x T_PIN (600 ms
   with T_PIN = 300 ms and attempts 300 ms apart), and it hits both directions: B sends direct into the dead
   path, and B's pin drops A's relayed traffic. TCP stalls 630 ms unshaped and 2.4 s with netem (RTO backoff).
2. After the fallback, "skip this candidate pair" holds only on the responder. The prober keeps attempting,
   and each of its direct Probes roams the unpinned responder onto the dead direct endpoint. Under traffic the
   prober's next relayed datagram moves it back (12 to 16 lost datagrams per run at 10/s); idle, nothing does,
   and B ends the step on the dead endpoint (unshaped-idle 0/20, netem-idle 1/20). The path manager would
   reach `Suspect` only after the round and `SUSPECT_WAIT`.

### NAT: the mapping towards the peer need not be the reflexive address

`./run.sh test_natclash.py` (`results/b/natclash.txt`): when B's first direct datagram reaches the NAT before
A's first direct datagram leaves it, the NAT records B's datagram as an unreplied flow of its own, and A's flow
to B gets another source port:
```
B first | R sees A at ('192.0.2.2', 51821)
   B's endpoint for A after direct traffic: ('192.0.2.2', 1044)
   src=192.0.2.130 dst=192.0.2.2 sport=51821 dport=51821 [UNREPLIED] ...
   src=10.0.0.2 dst=192.0.2.130 sport=51821 dport=51821 src=192.0.2.130 dst=192.0.2.2 sport=51821 dport=1044
```
The simultaneous attempts produce exactly this race. In nat-unshaped-tcpbulk the first run hit it (port
31221), and from then on the candidate B computes for A is wrong; the upgrade still succeeds in 18 of 20 runs
in the first attempt because A's Probe roams B to the real mapping and the responder's
`SetEndpointIf{expect: relay handle}` keeps it. In 2 runs B's own prober write `SetEndpoint{cand}` landed after
A's Probe had roamed B, overwrote the good address with the candidate, B's Commit went to the dead port, and the
pair upgraded only at the second attempt (305 ms), with a 630 to 660 ms TCP stall.

## (c) Pins, the reply-direction rule, the output rule

Command: `./run.sh test_c.py` (20 trials per method). Raw: `results/c/output.txt`, `results/c/pin-latency.json`.

Pin latency. A streams 10,000 datagrams/s to B through R (one nested arrival every 0.1 ms); B inserts A's
transport address into `pinned`; a counter rule in front of the pin counts every arrival and matched the
kernel-timestamped capture in 60 of 60 trials; the pin rule's counter says how many were dropped, so the first
dropped arrival is known to 0.1 ms.

| method | call ms (min/med/max) | first dropped arrival after issue, ms (min/med/max) | last accepted arrival after the call returned |
|---|---|---|---|
| raw nf_tables netlink batch (`lib/nl.py`) | 0.219 / 0.296 / 0.475 | 0.194 / 0.340 / 0.510 | never (max -0.037 ms) |
| libnftables in-process (ctypes) | 0.352 / 0.515 / 0.625 | 0.350 / 0.520 / 0.628 | never (max -0.031 ms) |
| spawned `nft add element` | 1.633 / 2.002 / 5.524 | 1.558 / 1.862 / 4.647 | never |

The commit is synchronous: once the batch is acknowledged the element is in force. Netlink meets the 1 ms
criterion with margin; a spawned `nft` does not and is longer than `PIN_SETTLE`, as section 6.4 assumed.
`NFT_MSG_DESTROYSETELEM` (no error when the element is absent) followed by `NEWSETELEM` in one batch renews a
pin atomically; the agent uses it for "pin for T_PIN" on an existing pin.

Rule order and conntrack direction (B pins A, then writes A's direct endpoint, A streams 200/s through R):

| nested flow opened by | order at B | arrivals | dropped by pin | accepted by ct reply | B's endpoint after 0.5 s |
|---|---|---|---|---|---|
| A | pin first | 101 | 101 | 0 | 192.0.2.2:51821 (kept) |
| A | ct reply first | 101 | 101 | 0 | 192.0.2.2:51821 (kept) |
| B | pin first | 101 | 101 | 0 | 192.0.2.2:51821 (kept) |
| B | ct reply first | 101 | 0 | **101** | **fd5e:1c2b:3a49:1001::3:51821** (moved back) |

The nested datagrams between two transport addresses form an ordinary conntrack UDP flow
(`src=...1001::5 dst=...1001::3 sport=51821 dport=51821`), so with the stateful accept first a pinned peer's
datagrams pass as replies whenever this side sent first. Section 8.3's order (pin first) is required, and works.

Output rule, on A, `oifname wgm0 udp dport 8766 meta skuid != 0 drop` and the TCP 8765/8767 rule, inside a user
namespace that maps uid 0 to the caller and uids 1 to 65536 to subordinate ids:
```
uid 0:    udp 8766 sent, received by B; tcp 8767 connected (B accepted 1)
uid 1000: udp 8766 PermissionError(1, 'Operation not permitted'); tcp 8767 timed out
counters: udp8766 1 packet, tcp 1 packet, udp-from-8766 0
```
`meta skuid` compares the uid as seen from the namespace's own user namespace, so the rule means "root of this
host" in an unprivileged rig as well as on a real host.

## What the design must change

1. **Pass criterion and cost of an upgrade (6.4, 16.1).** A successful upgrade loses what was in flight through
   the relay plus the peer's relayed traffic during `PIN_SETTLE` and one endpoint write, per direction. State
   the S2 (b) criterion as "loss at most 2 x (in flight + rate x PIN_SETTLE) + 1 datagram"; measured 1.04 x
   in flight with netem, about 10 datagrams at 2000/s each way unshaped.
2. **One-way paths (6.4).** (i) A responder that has sent an unacknowledged `Commit` for this step does not
   renew its pin for a later `Probe` of the same step; it answers that `Probe` with nothing, or with `Commit`
   while the first pin runs, but `pin_until` stays where the first pin put it. That restores "costs one
   T_PIN". (ii) The fallback `Probe{step 0}` through the relay must stop the prober: carry the round and step,
   or add a flag, so that the prober also skips the pair for the rest of the round. Otherwise the prober's
   direct Probes roam the unpinned responder onto the dead direct endpoint. (iii) Until then, the responder
   rewrites the relay handle (`SetEndpointIf{expect: the prober's direct source}`) after every attempt instant
   of a skipped step.
3. **Prober write (6.4).** `attempt` should write `SetEndpointIf{expect: relay handle, endpoint: cand}`, not
   `SetEndpoint`, so that a real address WireGuard roamed to from the peer's simultaneous `Probe` is kept. Seen
   behind a Linux NAT whose mapping towards the peer differs from the reflexive address (2 of 20 runs; the
   other 18 already relied on the responder's `SetEndpointIf`). It narrows the window; it cannot close it,
   since `SetEndpointIf` is not atomic on the kernel.
4. **Simultaneous open through a Linux NAT (6.5).** The reflexive address learned through a relay is not the
   mapping towards a peer whose first datagram arrives first: masquerade then gives the flow another port. The
   plan's reflexive candidate is then wrong, roaming finds the right one, and 3 above keeps it.
5. **Forwarding flags (6.7).** Confirmed on 7.2 that any write of 0 to `net.ipv6.conf.all.forwarding`, even
   when it is already 0, clears `force_forwarding` on every interface; `net.ipv4.ip_forward`,
   `default.forwarding` and the interface's own `forwarding` do not. The agent's idle-tick check stands; a
   `sysctl --system` with a stock `all.forwarding = 0` line is enough to stop the relay.

No fallback of the S2 row is needed: nesting works on the kernel (no loopback proxy), forwarding is per
interface (no global switch), the exchange converges under bulk load with the pin (no "quiet upgrades"), and a
pin over netlink is in force in under 1 ms (no `nft -i` child).

## Not covered

- The engine side (GotaTun, S5), relays in shape 2 (two relays), a relay restart during a round, IPv6
  underlay for (b) (only (a) ran over IPv6), a real `iperf3`, netem jitter or loss, and path MTUs below 1440.
- Steps 2 and 3 of a round, and the path manager's `Suspect` handling after a round; the driver runs one step.
- The NAT variant uses one Linux masquerade; hardware NATs differ.
