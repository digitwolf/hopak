# Spike S5, spoke mode: results (2026-11-30, Linux 7.2.15, nftables 1.1.7, Python 3.14, rustc 1.100.1)

Rig and rerun: `README.md`. Everything ran unprivileged in `unshare -Urn` plus nested `unshare -n`; the host's
namespace, firewall and sysctls were not touched. The engine is `ios/spoke-engine`: GotaTun `=0.10.3` (default
features off, `device` and `ring`), our own UDP and TUN transports, one runtime with two workers. It ran
through its Linux harness (release profile) on a TUN, against a kernel `wgm-gw0` configured as the agent
configures a gateway for a spoke. The phone P sits behind a masquerading NAT. Raw output: `results/*/` (JSON
summaries); captures and per-run logs stay local. The machine was shared with other work, so throughput and
the flood numbers vary from run to run.

Scope: spoke mode only. One peer, so C6 and C7 (nesting and pins) do not apply. The 64-peer idle gate and load
(b) (16 peers that cannot shake hands) were not run (see "Not tested").

**Two builds.** The first round of this spike measured the engine as it was then, with GotaTun's pooled 4 KiB
packet buffers. A review of that round led to engine changes (section 8), the largest being exact-size packets
(section 7.4), and to fixes of the rig. Sections 1, 2, 3, 4, 6 and 7 were then run again on the changed engine
with the fixed rig; their numbers are from that build, called **exact-size** below. Of section 5, the restart
with traffic was run again; the idle restart (about 3 minutes a run) was not, and its numbers are from the first
build, called **pool**: the changes since do not touch WireGuard's timers.
The pool build's memory runs are kept in `results/7-memory/summary-pool-buffers.json`, and six of them were
repeated with the fixed rig (`summary-pool-buffers-recheck.json`).

## Verdicts

The memory gates of S5 (32 MiB peak, 20 MiB retained) are judged on the live heap of a counting allocator,
which is the metric DESIGN.md 11.2 names for its one heap gate (8 MiB idle). It does not say which metric the
32 and 20 MiB gates use; how the same runs fare by RSS is given beside each memory verdict.

| Question | Build | Verdict |
|---|---|---|
| (1) Handshake within 1 s of start | exact-size | **verified**: 11 to 12 ms after the harness was spawned (3 runs), started by the keepalive alone with no traffic |
| (1) Ping both ways over the IPv4 and IPv6 app addresses | exact-size | **verified**: 5 of 5 replies, counted from ping's summary, each way and family, 3 runs |
| (2) TCP bulk both directions at once, 10 s, no stall | exact-size | **verified**: 1.6 to 1.8 Gbit/s each way over IPv4, 1.4 to 1.7 Gbit/s over IPv6. Longest gap over the whole 10 s window: 0 ms. Engine drops 0 |
| (2) MTU: 1280-byte packets pass, larger DF packets get the right error | exact-size | **verified**: 1280 B pass both ways (IPv4 with DF). 1281 B are refused at the sender with EMSGSIZE (route MTU 1280). A LAN host behind the hub gets ICMP "frag needed, mtu 1280" and ICMPv6 "packet too big, mtu 1280" from the hub. Outer packets are 1340 B (IPv4), with 0 fragments |
| (3) Keepalive every 25 s, seen from the hub's side | exact-size | **verified**: 7 intervals of 25.100 to 25.114 s in a capture in I; the hub's rx goes up 32 B per keepalive |
| (4) Endpoint change at run time, with `net_changed` (+ `set_endpoint`) | exact-size | **verified**: hub-to-phone recovery 24 to 239 ms with only keepalives from the phone (bounded by one 250 ms timer tick), 6 to 16 ms with traffic both ways; 20 of 20 runs; session kept every time |
| (5) Hub restart (delete and recreate `wgm-gw0` with the same key) | exact-size (phone sends), pool (phone idle) | **recovers within WireGuard's timers**: 14.9 to 15.4 s when the phone sends; about 162 s when the phone is idle (at session age 165 s) |
| (6) `stop` within 2 s, TUN released | exact-size | **verified**: 11 to 18 ms, idle and under a two-way flood. The TUN interface is gone, no TUN descriptor and no UDP socket is left, and the process stays alive while this is checked |
| (7) Memory idle, gate 8 MiB (set for 64 peers) | exact-size | **met for one peer; the 64-peer gate was not run**: 0.25 MiB live heap, 0.4 MiB RssAnon |
| (7) Load (a) as DESIGN words it (one saturating flow, IP sink stalled 2 s): peak < 32 MiB, retained < 20 MiB | exact-size | **met on live heap, far below**: peak 1.6 to 5.9 MiB over 6 runs (3 with a sleep and wake in the middle of the stall), retained 0.27 MiB. By RSS too: VmHWM 4.6 to 14.9 MiB, RssAnon 5 s after the load 1.2 to 11.3 MiB. The engine's own socket overflowed in every run, so the flow saturated it |
| (7) Load (a), pool build | pool | met on live heap, not far below: peak 16.6 to 29.9 MiB, retained 16.0 MiB (GotaTun's pool). By RSS, 3 of its 6 runs kept over 20 MiB of RssAnon and 1 reached a VmHWM of 32.7 MiB |
| (7) One saturating flow from the phone (not in DESIGN's list) | exact-size | **met on live heap**: peak 15.4 to 15.5 MiB in 3 runs, retained 0.55 MiB. By RSS: VmHWM 21.9 to 32.4 MiB (1 of 3 at or over 32), RssAnon retained 16.1 to 27.8 MiB (2 of 3 over 20) |
| (7) One saturating flow from the phone, pool build | pool | **gate failed** in 4 of 4 runs: peak 34.7 to 35.7 MiB. Uploading at line rate is enough; it needs no flood the other way |
| (7) Floods both ways (not in DESIGN's list) | exact-size | **met on live heap**: peak 18.4 to 22.5 MiB with the sink stalled (3 runs), 21.7 MiB without (1 run); retained 0.56 MiB. By RSS: VmHWM 30.9 to 39.4 MiB (3 of 4 over 32), RssAnon retained 23.7 to 33.5 MiB (4 of 4 over 20) |
| (7) Floods both ways, pool build | pool | **gate failed**: peak 49 to 60 MiB (51 to 62 MiB with S4's 2.5 MiB device baseline), above 32 MiB and around the 50 MiB device limit |
| (7) No stall under load | exact-size | **verified**: `status` answered within 1 ms throughout. The other direction kept flowing during the stall (longest gap 2 ms), and inbound resumed 0.07 to 1.1 ms after the pump started again |
| Engine bug found and fixed in the first round | pool | the first datagram on a fresh UDP socket was dropped under load, so the handshake after a wake under a flood waited 5 s for its retry. Fixed, with a regression test (section 8) |
| Engine changes after the review | exact-size | exact-size packets and a filter of datagrams that cannot be WireGuard; a logger thread; one lifecycle at a time in the C ABI; a deferred socket swap; a failed device that is suspended; a failed resume that is retried; stricter `AllowedIPs`, MTU, keepalive and host parsing; secrets on the heap. Regression tests for all but two (section 8.2) |

Counted over all 17 memory runs of the exact-size build, by RSS: VmHWM at or over 32 MiB in 4, RssAnon
retained at or over 20 MiB in 6; all 17 pass on live heap. Over the 15 runs of the pool build: VmHWM at or over
32 MiB in 8, RssAnon retained at or over 20 MiB in 11.

## (1) Handshake and pings

`./run.sh test_basic.py 3`, raw `results/1-basic/summary.json`.

- **Handshake.** The harness's `Engine::start` returned in under 1 ms. The hub's kernel recorded the handshake
  0.011, 0.011 and 0.012 s after the harness process was spawned.
  - Measured as the kernel's `last_handshake` (wall clock) minus the spawn time, so the 250 ms status poll does
    not limit the resolution.
  - GotaTun's "keepalive due" flag starts set, so its first timer tick queues a keepalive and sends the
    initiation.
- **Source.** The hub sees the NAT's public address with the spoke's own port (masquerade kept it), for
  example `('192.0.2.66', 56472)` when the engine's `local_port` was 56472.
- **Pings.** 5 each, P to H and H to P, IPv4 `100.80.7.1` and `100.80.7.20`, IPv6 `fd5e:1c2b:3a49::1` and
  `::14`. A ping counts as passed only if ping's summary says 5 received (ping itself exits 0 on one reply). No
  loss in 3 runs, RTT 0.1 to 0.9 ms.

## (2) TCP bulk, MTU, outer sizes

**TCP bulk.** One connection, both sides writing and reading at full speed at once (S2's `traffic.py`), 10 s,
P to the hub's app address. The rate is what each side received over the 10 s window; gaps are empty 10 ms bins
counted over that whole window (less its first 100 ms, the connection's setup), not just between the first
and last bins that saw bytes (`results/2-bulk/summary.json`).

| run | IPv4, rx at hub | IPv4, rx at phone | IPv6, rx at hub | IPv6, rx at phone | longest gap |
|---|---|---|---|---|---|
| 0 | 1775 Mbit/s | 1687 | 1724 | 1423 | 0 ms |
| 1 | 1733 | 1687 | 1599 | 1511 | 0 ms |
| 2 | 1648 | 1776 | 1622 | 1443 | 0 ms |

- In every run the engine's `drops` and `errors` stayed 0, and both sides received bytes for 10.01 s.
- "No stall" was defined before the run: no direction may have 1 s or more without bytes, and each must have
  run for the whole 10 s.
- The pool build gave 0.9 to 1.7 Gbit/s on the same test (a first-round figure: its summary was replaced by
  this rerun); the exact-size build is not slower.

**MTU** (run 0, `results/1-basic/summary.json` → `mtu`):
```
P->H v4 1280 B, DF     3/3     H->P v4 1280 B, DF     3/3
P->H v6 1280 B         3/3     H->P v6 1280 B         3/3
P->H / H->P 1281 B (v4 DF, v6):  "ping: sendmsg: Message too long"       (local, route MTU 1280)
L->P v4 1328 B DF, forwarded by H:  "From 198.51.100.1 icmp_seq=1 Frag needed and DF set (mtu = 1280)"
L->P v6 1348 B, forwarded by H:     "From 2001:db8:5::1 icmp_seq=1 Packet too big: mtu=1280"
                                    then "Message too long" locally: L learnt the path MTU
```

Who produces which error:
- At the tunnel ends, an oversized packet never reaches the engine. The sender's own stack refuses it, because
  the route MTU is 1280.
- The ICMP comes from the hub's kernel when it forwards towards `wgm-gw0`.
- The engine plays no part in either. What matters for the engine is that 1280-byte packets pass in both
  directions.

**Outer sizes**, captured in I on the hub's link during the 1280-byte pings:
- The largest UDP payload is 1312 B (1280 + 32), and the largest outer IPv4 packet 1340 B.
- 0 fragments.
- The spoke's outer IPv4 packets carry DF (12 of 12), the hub kernel's do not (0 of 12). Linux's default for
  a UDP socket is `IP_PMTUDISC_WANT`. Darwin's default may differ; it is not checked here.

## (3) Keepalive

`./run.sh test_keepalive.py 210`, raw `results/3-keepalive/summary.json`.

- **Setup.** After the handshake nothing else is sent. A capture in I on the hub's link classifies every
  WireGuard message by type and size, and the hub's kernel counters are polled every 0.5 s.
- **Persistent keepalive.** Intervals, each from the previous persistent keepalive or data packet: 25.114,
  25.104, 25.107, 25.100, 25.103, 25.109 and 25.105 s.
  - The 0.1 s above 25 s is GotaTun's timer tick of 250 ms.
  - The hub's rx counter goes up by exactly 32 B at each keepalive, at 24.1, 49.3, 74.4, 99.5, 124.6, 149.7 and
    174.9 s.
- **Rekey.** One initiation from the spoke, at 199.82 s of the capture, which is a session age of about 201 s.
  The hub's response came back, and the hub's handshake timestamp changed then.
  - The spoke then sent two keepalives within 1 ms, and the hub's rx went up by 212 B = 148 + 32 + 32. The first
    is the initiator's confirmation of the new session; the second is the persistent keepalive that fell due
    on the same timer tick (174.7 + 25.1 s). GotaTun sends both; the classifier counts the first as the
    confirmation and the second as a persistent keepalive (the last interval above). In the first round both
    were filed as confirmations, which hid one persistent interval.
  - No rekey happened at 120 s. In GotaTun's timers (`noise/timers.rs`), REKEY_AFTER_TIME applies "on send" only
    after a data packet (`TimeLastDataPacketSent`), and keepalives are not data.
  - So an idle spoke lets its session expire at REJECT_AFTER_TIME (180 s) and shakes hands at the next
    keepalive slot, about 200 s.
  - Not measured here: as far as I know, the Linux kernel checks REKEY_AFTER_TIME on every send, keepalives
    included, which would give about 125 s. Either way the hub's handshake age reaches 180 to 200 s on an idle
    phone, which DESIGN.md 5.7 already allows for ("no handshake" is not a down signal).

## (4) Endpoint change

`./run.sh test_move.py 5`, raw `results/4-move/summary.json`.

- **Procedure.** P starts on home Wi-Fi behind NAT N1. A second link comes up (NAT N2 with metric 50, or
  IPv6-only cellular). After a random delay of 0 to 250 ms, P's Wi-Fi link is deleted, at time 0. The rig then
  does what the extension's path handler does:
  - `net-changed` (a fresh socket, the session kept, a keepalive nudge);
  - for cellular, also `endpoint [2001:db8:1::2]:51820`, which is what getaddrinfo gives there.
- **Measurement.** Sequenced UDP at 100 Hz over the tunnel. Recovery is the first arrival of a datagram sent
  after time 0. The hub's kernel endpoint is polled back to back; one poll (a fork and a netlink dump) took 1.4
  to 2.6 ms on average.
- **Why the random delay.** With an idle phone the nudged keepalive leaves at GotaTun's next 250 ms timer tick.
  In the first round the rig's schedule from spawn to the move was fixed, which pinned that tick's phase: idle
  recovery came out at 165 to 216 ms in every run, one point of the real range (first-round figures; their
  summary was replaced by this rerun).

| kind (5 runs each) | hub-to-phone recovery, min / median / max | hub roams to the new address, by | phone-to-hub recovery | lost at 100 Hz (max) | session kept |
|---|---|---|---|---|---|
| Wi-Fi to Wi-Fi, phone idle | 0.024 / 0.111 / 0.239 s | 0.022 / 0.108 / 0.233 s | (no traffic) | 24 | 5/5 |
| Wi-Fi to IPv6 cellular, phone idle | 0.067 / 0.171 / 0.203 s | 0.067 / 0.166 / 0.196 s | (no traffic) | 21 | 5/5 |
| Wi-Fi to Wi-Fi, 100 Hz both ways | 0.006 / 0.011 / 0.016 s | at the first poll, 5 of 5 (by 0.002 to 0.003 s) | 0.001 / 0.005 / 0.009 s | 2 / 0 | 5/5 |
| Wi-Fi to IPv6 cellular, 100 Hz both ways | 0.009 / 0.014 / 0.015 s | 0.004 / 0.010 / 0.013 s | 0.002 / 0.009 / 0.011 s | 3 / 3 | 5/5 |
| control: Wi-Fi to Wi-Fi, idle, no `net_changed` (1 run) | 7.248 s | 7.248 s | | 726 | yes |

- **Reading the roam column.** Each value is the end of the first poll that saw the new address, counted from
  the move: the hub roamed at or before it, and after the end of the previous poll (1.4 to 2.6 ms earlier).
  Where the first poll already saw the new address, all that is known is "by" that poll. In the first round's
  table such values (0.002 to 0.003 s, summary since replaced) read as roam times; they were the duration of one
  poll.
- **Phone idle.** The recovery is the nudge waiting for GotaTun's next timer tick, so it lies anywhere in 0 to
  250 ms plus the path's round trip. The keepalive it sends is the first authenticated packet from the new
  source.
- **Sources.** The hub ends on `192.0.2.130:<new port>` (NAT N2) or `[2001:db8:c::2]:<new port>`. The spoke's
  endpoint is `[2001:db8:1::2]:51820` after the cellular move.
- **Control run.** Without the nudge, the hub learnt the address only when GotaTun's passive keepalive answered
  the hub's data (KEEPALIVE_TIMEOUT 10 s). With the hub silent too, it would be the next persistent keepalive,
  up to 25 s.
- **Cellular errors.** In the cellular runs with traffic, `errors.udp` rose by 1 to 3: data sent to the old IPv4
  endpoint with no IPv4 route left, before `set_endpoint` took effect.
- **The swap waits for a fresh socket.** Every move here came at least 2.5 s after the socket was bound. A
  network change within 1 s of a bind defers the swap (section 8); this rig does not exercise that case, the
  engine's unit tests do.

## (5) Hub restart

`./run.sh test_hub_restart.py traffic 3` and `... idle 2`, raw `results/5-hub-restart/summary-*.json`.
`wgm-gw0` is deleted and created again at once with the same key, port, peer and routes, 3 s after the
handshake. The expected bounds were fixed before the run, from the protocol timers. The idle bound in the
script's description was wrong (it named REKEY_AFTER_TIME on the next keepalive, which GotaTun does not apply
to keepalives); it has been corrected to the rule below. The pass bound of 180 s was right.

| mode | expectation | new handshake after the restart | first hub-to-phone datagram | first phone-to-hub datagram |
|---|---|---|---|---|
| phone sends 10/s, hub sends 10/s (exact-size) | about 15 s (KEEPALIVE + REKEY_TIMEOUT, unanswered data) | 15.43, 15.13, 14.94 s | 15.49, 15.16, 14.98 s | 15.52, 15.22, 15.03 s |
| phone idle, hub sends 10/s, all refused: no endpoint (pool) | at most REJECT_AFTER_TIME (180 s) of session age | 162.12, 162.11 s (session age 165.2 s) | 162.14, 162.21 s | |

The pool build's runs with traffic gave 14.93 to 15.43 s; its summary was replaced by the rerun.

- **Idle bound.** 165 s is GotaTun's "REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT after data
  received" rule (the phone had received the hub's datagrams before the restart). Keepalives alone do not
  trigger a handshake (section 3).
- **For the product.** A hub that restarts can leave an idle phone unreachable for up to about 165 s (up to
  about 200 s if the phone had received nothing). The stock app behaves the same way in kind; its exact bound
  was not measured.
- **Possible mitigation (not built).** The spoke could notice "keepalives sent, nothing received for N x 25 s"
  and force a handshake.

## (6) Stop

`./run.sh test_stop.py 3`, raw `results/6-stop/summary.json`.

- **Procedure.** The rig sends `stop`. The harness lingers afterwards, so the checks run against a live
  process: its own report, then from outside `ip link` in P, `/proc/<pid>/fd` and P's UDP table.
- **Before stop.** TUN link present, 1 TUN descriptor, the engine's port bound.

| mode | `Engine::stop` | TUN interface | TUN fds | UDP sockets / port | exit code |
|---|---|---|---|---|---|
| idle | 15, 11, 18 ms | gone | 0 | 0 / unbound | 0 |
| flood both ways (323 to 335 MB received before the stop) | 15, 16, 17 ms | gone | 0 | 0 / unbound | 0 |

The pool build's runs gave 9 to 22 ms, with 348 to 370 MB received before the stop (first-round figures; their
summary was replaced by this rerun).

## (7) Memory

`./run.sh test_memory.py 3`, raw `results/7-memory/summary.json` (exact-size build, every run, with 100 ms
samples). The pool build: `summary-pool-buffers.json` (15 runs of the first round) and
`summary-pool-buffers-recheck.json` (3 runs each of `out-only` and `stall-in`, with the fixed rig). Also from
the pool build, `summary-stall-in-heavy.json`: three senders towards the phone instead of one offered no more
in total (425k to 448k packets/s), so the hub's side limits what this rig can offer.

The recheck ran the pool build's own harness, saved before the engine changed (the pool build cannot be rebuilt
from this tree: the patch no longer applies). That harness reports no stall timestamps, so the recheck's
`stall-in` runs show `no_stall: false` and no stall figures; only their memory and drop counts are used here.

**Method.**
- **Heap.** A counting global allocator in the harness, wrapped around the system allocator: live bytes, the
  high-water mark since `mem-reset` (at the start of the load), and the allocation count.
- **RSS.** `VmRSS`, `VmHWM` (reset with `clear_refs`) and `RssAnon` from `/proc/self/status`.
- **Load.** UDP floods of 1280-byte packets (1252-byte payload), as fast as one Python sender each can go, for
  10 s.
- **Stall.** With `--pump`, `stall 2000 out` at t = 3 s stops the system side from taking decrypted packets.
  The socket pair fills, and the engine's writes drop (`drops.tun_write` > 0 in every stall run, so the stall
  was real).
- **Retained** is the live heap 5 s after the load, before any suspend. It is followed by a sleep and wake as a
  reference, and the rig records how long the wake took to shake hands.
- **Drops per socket.** The engine's socket and each sink's, from the last column of `/proc/<pid>/net/udp` and
  `udp6`, sampled every 100 ms (a socket replaced by a resume is counted up to its last sample). The first round
  read only the namespace-wide `RcvbufErrors`, which counts the phone's sink as well.
- **Around the stall** the sinks note the exact time of every arrival, and the harness reports the wall-clock
  times at which its pump stopped and started again. The first round counted in 10 ms bins, so its "packets
  during the stall" were the bin that straddled the restart, and its "resumed 1 to 8 ms after" was the bin's
  phase.

### 7.1 Results, exact-size build

The peak is the allocator's high-water mark during the load.

| kind | runs | heap idle | heap peak | retained | after sleep+wake | VmHWM | RssAnon retained | delivered pkt/s (to phone / from phone) |
|---|---|---|---|---|---|---|---|---|
| **load (a)**: flood to the phone, sink stalled 2 s | 3 | 0.25 MiB | **1.6, 5.8, 5.9** | **0.27** | 0.25 | 4.6 to 13.8 MiB | 1.2 to 10.2 MiB | 227k to 325k / - |
| load (a) + sleep at t = 4 s (mid-stall), wake at once | 3 | 0.25 | 5.7, 5.9, 5.7 | 0.27 | 0.25 | 14.6 to 14.9 | 8.0 to 11.3 | 244k to 321k / - |
| floods both ways, sink stalled 2 s | 3 | 0.25 | **18.4, 19.8, 22.5** | 0.56 | 0.25 | 30.9 to 39.4 | 23.7 to 25.4 | 100k to 112k / 134k to 145k |
| floods both ways, no stall, no pump | 1 | 0.25 | 21.7 | 0.56 | 0.25 | 39.4 | 33.5 | 118k / 116k |
| flood to the phone only, no pump | 1 | 0.25 | 6.5 | 0.27 | 0.25 | 13.6 | 9.4 | 385k / - |
| flood from the phone only, no pump | 3 | 0.25 | **15.5, 15.4, 15.5** | 0.55 | 0.25 | 21.9 to 32.4 | 16.1 to 27.8 | - / 242k to 253k |
| floods both ways, 100-byte datagrams | 1 | 0.25 | 3.7 | 0.56 | 0.25 | 9.8 | 6.2 | 258k / 205k |
| flood from the phone only, 100-byte datagrams | 1 | 0.25 | 2.7 | 0.55 | 0.25 | 6.6 | 3.3 | - / 288k |
| paced, 20,000 packets/s each way | 1 | 0.25 | 0.31 | 0.26 | 0.25 | 3.9 | 0.5 | 20k / 20k (all) |

Offered rates were 270k to 440k packets/s towards the phone and 400k to 850k from it.
- **Flows towards the phone saturated the engine.** The engine's own socket dropped datagrams in every run
  with a flood towards the phone: 14k to 136k in load (a), 83k to 163k with the mid-stall sleep, 1.5M to 2.2M
  in the two-way runs. So the engine read more slowly than datagrams arrived.
- **The phone's sink dropped too** in 6 of the 7 load (a) and `in-only` runs (5k to 105k datagrams), so
  "delivered" there undercounts what the engine wrote to the TUN by up to about 10k packets/s. The hub's sink
  dropped nothing.
- **Flows from the phone** lose about two thirds of what is offered, but neither the engine's socket nor the
  hub's sink dropped anything, so the loss is before the engine's socket: presumably at P's TUN queue, whose
  drop counter was not read.
- **Wakes.** Every wake after the load shook hands 1 to 11 ms after the `wake` command (17 of 17; the status was
  polled every 10 ms), and every wake in the middle of the stall within 10 ms (3 of 3).

Threads: 5 without the pump (main, stdin reader, two runtime workers, the logger thread), 7 with it. GotaTun
spawns no threads of its own. The pool build had 4 and 6: it had no logger thread.

### 7.2 What the numbers say

- **The cost was buffers, not bytes.** With pooled buffers, 100-byte datagrams peaked at 47 and 31 MiB, close
  to the 60 and 36 MiB of 1252-byte ones. With exact-size packets they peak at 3.7 and 2.7 MiB, against 21.7
  and 15.5 MiB for 1252-byte ones. GotaTun's five queues of 4000 entries now hold packets of their real size.
- **What fills now** is inferred, not measured per queue. Flood from the phone (15.5 MiB): 4000 queued packets
  of about 1.3 KB in GotaTun's TUN-read queue account for about 5 MiB; the rest is presumably the ciphertext
  buffers GotaTun allocates per packet, queued for the UDP send, and the batch it drains while the queue refills.
  Flood to the phone (6 MiB): mostly the UDP-receive queue. Both ways: the two add up.
- **The stall does not drive the peak.** The engine's TUN writer drops when the descriptor would block, so
  GotaTun's IP-send queue never fills: the stalled two-way runs peak like the unstalled one (18 to 23 against
  22 MiB).
- **Nothing is retained.** Our transports no longer draw on GotaTun's pool, which is created lazily, so 5 s
  after the load the heap is at 0.26 to 0.56 MiB in every run. The pool build retained up to 4000 x 4 KiB =
  15.6 MiB until the next resume.
- **The device budget.** S4 measured 2.4 to 2.5 MiB of `phys_footprint` before any heap. On the phone, adding
  the Linux heap to the iOS baseline:
  - load (a) would be about 4 to 8.5 MiB, far below the 30 MiB test gate;
  - retained would be about 3 MiB, far below the 20 MiB target;
  - a two-way flood would be about 21 to 25 MiB, under the 30 MiB test gate and well under the 50 MiB jetsam
    limit, where the pool build would have reached 51 to 62 MiB.

  This projection adds a Linux heap to an iOS footprint. Only the device can say what iOS's allocator keeps.
- **RSS stays higher than the heap.** glibc keeps freed pages: after a two-way flood RssAnon stayed at 24 to 34
  MiB while the live heap was 0.56 MiB. By RSS, the two-way floods and one of the three uploads cross 32 MiB of
  VmHWM or 20 MiB of retained RssAnon (counts under "Verdicts"). Load (a) stays under both gates by RSS as well.
  Which metric the 32 and 20 MiB gates mean is for the owner to say (see 7.3).
- **"No stall"** (defined before the run):
  - `status` (which takes GotaTun's device lock and peer lock) answered within 0 to 1 ms in every 100 ms sample
    of every run, before, during and after the stall.
  - In the two-way runs, phone-to-hub kept flowing during the stall: 352k to 361k arrivals at the hub's sink in
    the 2 s, the longest stretch without one 0.8 to 1.9 ms. Load (a) itself has no reverse traffic.
  - Hub-to-phone stopped. The arrivals noted after the pump stopped (1 to 373 per run) all came within its first
    1 ms (the longest stretch without one is 1.9992 to 2.0002 s of the 2.0002 s): packets already on their way
    from the TUN to the sink's socket. The first arrival after the pump started again came 0.07 to 1.08 ms after
    it.
  - `sleep` in the middle of the stall returned in under 1 ms.

### 7.3 Decision input (DESIGN.md 11.2: accept, ask upstream, or `Tunn`)

- **With exact-size packets: accept.** Load (a) peaks at 6 MiB and retains nothing; a phone uploading, or
  uploading and downloading at line rate at once, stays at 15 to 23 MiB of heap.
- **Without them, the pool build failed the peak gate on one saturating flow from the phone** (34.7 to 35.7 MiB
  in 4 of 4 runs), not only on floods both ways. That is a phone uploading at line rate, which a phone will do.
  The cause is GotaTun's fixed queue depth with fixed-size pooled buffers.
- **Still worth asking upstream** for a capacity option: the queues stay 4000 deep (`MAX_PACKET_BUFS = 4000`,
  none configurable), so the peak still scales with packet size times 4000 per queue. Exact-size packets are a
  transport-side mitigation, not a bound.
- **The gate metric.** On live heap every exact-size run passes. By RSS on Linux, the floods do not (see 7.2).
  The owner should say whether the 32 and 20 MiB gates mean live heap, RSS or the device's `phys_footprint`.

### 7.4 Exact-size packets (applied)

First tried as `exact-size-packets.patch` (TUN reader and UDP receiver only), now in the engine:
- Read into one reusable 4 KiB buffer per transport, and hand GotaTun `Packet::copy_from(&buffer[..n])`
  instead of a pooled 4 KiB buffer.
- The queues then hold packets of their real size, and our transports never draw on the pool.
- The UDP receiver also drops datagrams that cannot be WireGuard (unknown type, non-zero reserved bytes, the
  wrong length for a handshake message, or a datagram that filled the buffer) before they enter GotaTun's
  queue, which fills before GotaTun authenticates anything. Counted as `drops.udp_recv_invalid`; it stayed 0 in
  every run here.

| kind | heap peak, pool | heap peak, exact-size | retained, pool / exact-size | delivered pkt/s, pool / exact-size |
|---|---|---|---|---|
| load (a) | 16.6 to 23.1 MiB (recheck 5.2 to 17.7) | **1.6 to 5.9 MiB** | 5.1 to 16.0 / **0.27** MiB | 167k to 280k / 227k to 325k |
| load (a) + sleep mid-stall | 16.5 to 29.9 | **5.7 to 5.9** | 5.2 to 16.0 / **0.27** | 166k to 326k / 244k to 321k |
| floods both ways, stalled | 48.9 to 56.2 | **18.4 to 22.5** | 16.3 / **0.56** | 97k to 133k + 52k to 152k / 100k to 112k + 134k to 145k |
| floods both ways, no pump | 59.9 | **21.7** | 16.3 / **0.56** | 145k + 143k / 118k + 116k |
| flood to the phone only | 26.3 | **6.5** | 16.0 / **0.27** | 430k / 385k |
| flood from the phone only | 34.7 to 35.7 (4 runs) | **15.4 to 15.5** | 16.3 / **0.55** | 266k to 273k / 242k to 253k |

- The first round's single experiment run per kind (`results/7-memory/experiment-exact-size.json`) gave 5.7 to
  23.0 MiB, in line with these.
- TCP bulk: 1.4 to 1.8 Gbit/s each way (section 2), within or above the spread of the pool build.
- **Cost:** one allocation and one copy per received packet, on both transports. That goes against keeping
  allocation off the packet path. GotaTun itself allocates a fresh ciphertext buffer for every packet it
  encrypts, though, and the throughput did not drop.
- The pool recheck of load (a) peaked lower than the first round (5.2 to 17.7 MiB): GotaTun's pool is created
  lazily, and how much of it a run fills depends on how far the receive queue backs up, which varies with the
  machine's load.

## 8. Engine changes

### 8.1 First round: the first datagram on a fresh UDP socket

- **Found** in `stall-suspend`: after a wake under a flood towards the phone, inbound traffic resumed only
  4.5 s after the stall in one run of three (`results/7-memory/summary-stall-suspend-before-udp-fix.json`).
- **Cause, from an instrumented build** (its logs were not saved; this is an unsaved observation). With
  GotaTun's debug log and a line per UDP drop reason, 4 of 6 runs showed:
  ```
  Resuming device
  DBG rebind port=47111 -> [::]:47111
  Sending handshake_initiation
  DBG udp drop: would block len=148
  ... 5.27 s ...
  HANDSHAKE(REKEY_TIMEOUT)
  Sending handshake_initiation
  Received handshake_response
  ```
  - `UdpTx::send_now` used tokio's `UdpSocket::try_send_to`. That call answers "would block" without trying
    the system call until tokio's reactor has seen the socket's first writable event.
  - On a socket bound a fraction of a millisecond earlier, with both workers busy, the reactor had not run yet.
  - The initiation was dropped as if the send buffer were full, and the handshake waited for REKEY_TIMEOUT.
  - The same race could drop the keepalive nudge after a `net_changed` swap under load.
- **Fix** (`src/udp.rs`): send with `socket2::SockRef::from(&socket).send_to(...)` on the non-blocking socket
  itself. Only a full send buffer now counts as "would block". The TUN writer already wrote to its descriptor
  directly.
- **Regression test** `udp::tests::a_fresh_socket_sends_before_the_reactor_has_run`: a current-thread runtime
  binds and sends at once, and again after a swap. That it failed before the fix was seen but not saved.
- **Since:** the memory runs of section 7 record the wake-to-handshake time. Every wake shook hands within 11
  ms of the `wake` command: 3 of 3 in the middle of a stall under a flood, 17 of 17 after a load, and 6 of 6 in
  the pool recheck. The first round's "8 of 8 wakes under a flood shook hands at once" was not saved.

### 8.2 After the review

Each change but the last two rows has a regression test. For the parser, the deferred swap, the failed device,
the failed resume, the cleared error and both transports, each fix was reverted in place, one at a time, and its
test failed (11 of 11); for the lifecycle lock, reverting the stop's lock made `tests/ffi.rs` fail. The logger
thread's tests were written against the new design and were not run against the old one (whose `set_sink`
would block for good in the first of them). Nothing tests that a start no longer blocks the status: that
follows from the status reading only the engine's slot, which the start no longer holds.

| change | why | test |
|---|---|---|
| Exact-size packets in the TUN reader and the UDP receiver; datagrams that cannot be WireGuard dropped before GotaTun's queue (`src/tun.rs`, `src/udp.rs`) | section 7: pooled 4 KiB buffers put an upload, or a flood both ways, over the gates and near the device limit; the receive queue fills before authentication | `tun::tests::*_framing_roundtrip` (buffer capacities), `udp::tests::received_datagrams_are_exact_size_and_wireguard_shaped` |
| One logger thread with a bounded queue; engine threads never call the log callback; `set_sink` waits at most 0.5 s and then abandons a callback that does not return (`src/logging.rs`) | a callback that waited for the queue calling `wgm_spoke_stop` deadlocked it for good; two runtime workers could be in the callback at once, on the packet path | `logging::tests::a_blocked_sink_is_abandoned_and_never_called_again`, `set_sink_delivers_what_is_queued_before_it_returns`, `a_full_queue_drops_lines_but_keeps_room_for_the_fatal_event` |
| `wgm_spoke_start` and `wgm_spoke_stop` hold one lifecycle lock (`src/ffi.rs`) | overlapping stops let `log` run after a stop had returned; a start that overlapped a stop lost its log callback (and its fatal event) | `tests/ffi.rs` (two stops at once, a start during a stop) |
| A socket younger than 1 s is swapped once it is 1 s old, not at once; a sleep cancels the deferred swap (`src/engine.rs`) | a path change just after a wake closed the socket the handshake initiation had left from; GotaTun sends no keepalive while a handshake runs, so the retry waited 5 s | `engine::tests::a_swap_of_a_fresh_socket_waits_and_a_sleep_cancels_it` |
| After a fatal error the device is suspended and the socket closed | GotaTun's timers kept sending keepalives and rekeys, so the hub saw a live session that carried nothing | `engine::tests::a_failed_device_is_suspended_and_holds_no_socket` |
| A failed resume is retried on the next network change; `last_error` is cleared when the engine runs again | the tunnel stayed down until the next system wake, and an old error stayed in the status | `engine::tests::a_failed_resume_is_retried_on_a_network_change_and_its_error_cleared` |
| `AllowedIPs` only inside `100.64.0.0/10` and `fc00::/7` (`src/config.rs`) | `0.0.0.0/1, 128.0.0.0/1` passed and made the spoke a full tunnel into a gateway that forwards only the mesh | `config::tests::allowed_ips_stay_inside_the_mesh_ranges` |
| MTU and keepalive digits only; a host whose last label is all digits is not a name | `+1280` passed; `1.2.3` passed as a name that getaddrinfo reads as `1.2.0.3` | `config::tests::values_out_of_range` |
| Secret keys on the heap, wiped on drop | stored inline, every move of a key left an unwiped copy | `config::tests::a_secret_key_is_a_pointer` |
| The engine's slot is locked only to read or swap it; the status says `starting` during a start (`src/ffi.rs`) | a start held the slot's lock and blocked the status, `net_changed` and `sleep` for up to 2.5 s | none |
| `build-ios.sh` tests the archive listing as a string | under `pipefail`, `! llvm-ar t \| grep -q` could pass exactly when LTO had not run | none (the script ran, section 8.3) |

### 8.3 Checks

On the exact-size build, saved in `results/8-checks/checks.txt`:
- `cargo fmt --check`;
- `cargo clippy --all-targets -- -D warnings` on the host, and `--lib --examples` for aarch64-apple-ios;
- `cargo test` (30 unit tests, 1 FFI, 5 loopback) and `cargo +1.95 test`;
- `RUSTDOCFLAGS=-D warnings cargo doc --no-deps`;
- `build-ios.sh`: 416 Mach-O arm64 members, the ten `wgm_` symbols, `libwgm_spoke.a` of 8,011,024 bytes;
- `./run.sh smoke_kernel.py`: 22 of 22.

Harness changes (`examples/spoke-smoke.rs`, measurement aids only):
- the counting allocator;
- `--pump` and `stall`, whose `unstalled` event carries the wall-clock times the pump stopped and started;
- `--linger` with the release report after `stop`;
- `--status-every`;
- the end of stdin stopping the engine. An earlier crashed rig run had left a harness running;
- the configuration read into a buffer sized for the longest text, so no reallocation leaves the keys behind.

Rig changes after the review: tools and the harness die with the rig (`PR_SET_PDEATHSIG`), and the memory test
puts every flood sender in its cleanup list at once. Checked by making a run fail half-way under load, and by
killing the rig with SIGKILL during the load: no flood tool and no harness was left either time. In the first
round a failed run left a flood sender running.

## Not tested

- **Anything on a device:**
  - utun framing and the header byte order, and the descriptor scan;
  - `phys_footprint`, jetsam, and what iOS's allocator gives back;
  - NAT64 and DNS64, and the sleep and wake cadence (S6);
  - Darwin's DF default on the outer packets.
- **The 64-peer idle gate and load (b)** (16 peers that cannot shake hands). Spoke mode has one peer; both need
  the M4 engine's peer API.
- **C1, C4 and C5 as formal checks against the kernel hub.**
  - C1: the engine roaming to a new hub source. The move test checks only the hub roaming to the phone.
  - C4: a queued first packet starting the handshake. Only `tests/loopback.rs` covers it.
  - C5: `rx_bytes` against the bytes sent.

  Sections 1 to 6 exercise them only indirectly.
- **C6 and C7** (nesting through another peer, the pin). They do not apply to a spoke, so S5 cannot be called
  "all green" from this rig.
- **Rekey on load across 120 s, a PSK mismatch against the kernel, and an IPv6 underlay for the whole run.** The
  move test reaches the hub over IPv6, and `smoke_kernel.py` sets an IPv6 endpoint. The loopback tests cover a
  wrong PSK.
- **The idle hub restart on the exact-size build** (that row of section 5 is from the pool build).
- **A network change within 1 s of a bind against the kernel hub.** The deferred swap is covered by the
  engine's unit tests only.
- **The `NetChange::SuspendResume` mode** of `net_changed`. Only the default socket swap was measured.
- **A one-hour soak**, repeated sleep and wake cycles, and the stock app itself as a comparison. The timer bounds
  of sections 3 and 5 are compared with GotaTun's source, not with wireguard-go.
- **TCP throughput through the pump.** The pump is used only for the memory runs.
