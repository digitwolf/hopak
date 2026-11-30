# Spike S5, reduced to spoke mode: GotaTun as a stock-app spoke of a kernel gateway

DESIGN.md section 16.1, row S5, narrowed to what spoke mode needs. The iOS extension runs GotaTun 0.10.3 through
the engine in `ios/spoke-engine` as a plain spoke of the hub's `wgm-gw0`, from the wg-quick text the hub prints
for the stock WireGuard app (DESIGN.md 9.1, 11.2). This spike runs that engine on Linux against a kernel
WireGuard hub. The findings, with the raw numbers, are in `RESULTS.md`. The summaries are in `results/*/`.

Everything runs as an ordinary user. `run.sh` starts a test inside a new user and network namespace (`unshare
-Urn`). That namespace is the "internet" I; the hosts are nested `unshare -n` namespaces joined to I by veth
pairs. Nothing touches the host's network namespace, firewall or sysctls, and `topo.refuse_outside_userns()`
refuses to run outside a user namespace. No sudo, and nothing is installed.

```
          I (internet, routes)  ------------------------------  H (hub)
          | 192.0.2.65/26          192.0.2.1/26  2001:db8:1::1      eth0 192.0.2.2  2001:db8:1::2
         N1 (home NAT, masquerade)                                   wgm-gw0 (kernel), port 51820, MTU 1280
          | 10.0.1.1/24                                              wgm0 (dummy): 100.80.7.1/32 fd5e:1c2b:3a49::1/128
          P (phone): TUN wgspoke0, the engine's harness              lan 198.51.100.1/24 -> L (a LAN host, MTU test)
            100.80.7.20/32 fd5e:1c2b:3a49::14/128, routes 100.80.7.0/24 and fd5e:1c2b:3a49::/64
```

The move test adds a second NAT N2 (192.0.2.130, P on 10.0.2.2) or an IPv6-only "cellular" link (P on
2001:db8:c::2), then deletes P's Wi-Fi link.

The hub is configured the way the agent configures a gateway for a spoke (DESIGN.md 5.7, 7.2, 9.2). It has its
own key, port 51820, MTU 1280, and one peer: the spoke, with its preshared key, AllowedIPs = its /32 and /128,
keepalive 0 and no endpoint. The hub's app addresses sit on a dummy `wgm0`, as they do on a real gateway, and
the spoke's addresses are routed `dev wgm-gw0 src <hub app address>` (proto 87). Keys and the PSK are generated
at run time, and the kernel computes the spoke's public key. The spoke's text is rendered line for line as
`bin/wgmesh/src/stock.rs` renders it, with `Endpoint = home.example.net:51820`. The rig passes the resolved
address separately, as Swift does after `getaddrinfo`. The text reaches the harness through an inherited pipe
(`--config /proc/self/fd/N`); it is never written to disk, passed in argv or printed.

What is reused and what is new:

- From `../s2-nested/lib`, imported from there and not copied:
  - `topo.NS`, `topo.sh` and `topo.refuse_outside_userns` (the namespaces);
  - `nl.WG` (kernel WireGuard over generic netlink; there is no `wg` tool);
  - `sniff.py` (an AF_PACKET capture into pcap);
  - `traffic.py` (the sequenced UDP sender and sink, and bidirectional TCP bulk).
- New in `lib/`:
  - `rig.py`: the topology, the hub, the spoke text, the harness wrapper and the helpers. Every tool it starts
    and the harness get SIGKILL when the rig exits (`PR_SET_PDEATHSIG`), so a run that fails half-way leaves
    no flood sender behind. UDP drops are read per socket from `/proc/<pid>/net/udp` and `udp6`;
  - `flood.py`: a UDP flood sender, and a sink that counts in 10 ms bins, because S2's sink keeps every packet,
    which is too much for a flood. Between SIGUSR1 and SIGUSR2 the sink also notes the exact time of every
    arrival; the memory test uses that around the stall.
- The harness is `ios/spoke-engine/examples/spoke-smoke.rs`. It creates the TUN, configures it as
  `setTunnelNetworkSettings` would, starts the engine with plain framing, and takes commands on stdin. For this
  spike it also has:
  - a counting global allocator (`mem`, `mem-reset`) that also reports `VmRSS`, `VmHWM` and `RssAnon`. It is the
    only `unsafe` code in the crate outside `ffi` and `tun`, and it lives in the harness only. The product uses
    the system allocator.
  - `--pump`: a datagram socket pair between the TUN and the engine, so that `stall MS` can stop the system side
    from taking packets. A Linux TUN never pushes back on a write; an iOS utun socket does. The `unstalled`
    event carries the wall-clock times at which the pump stopped and started again.
  - `--linger`: after `stop`, the process lives on and reports the TUN descriptors and UDP sockets it still
    holds, and whether the interface still exists.
  - The end of stdin stops the engine, so a rig that dies leaves no harness behind.

## Rerun

Needs Linux with unprivileged user namespaces, the `wireguard`, `tun` and `nf_tables` modules (the kernel loads
them on first use), `/dev/net/tun` open to the user, `ip`, `nft`, `nsenter`, `ping`, and Python 3.12 or later.
Build the harness first, outside the namespace:

```
(cd ../../ios/spoke-engine && cargo build -j 4 --release --example spoke-smoke)

./run.sh smoke_kernel.py            # 22 quick checks, two namespaces (the engine's first smoke)   -> stdout
./run.sh test_basic.py 3            # (1) handshake, pings, MTU/ICMP, outer sizes; (2) TCP bulk  -> results/1-basic, 2-bulk
./run.sh test_keepalive.py 210      # (3) keepalive intervals seen in I, hub counters            -> results/3-keepalive
./run.sh test_move.py 5             # (4) Wi-Fi -> Wi-Fi and Wi-Fi -> IPv6 cellular, 5 runs each  -> results/4-move
./run.sh test_hub_restart.py traffic 3   # (5) hub restart while the phone sends                 -> results/5-hub-restart
./run.sh test_hub_restart.py idle 2      # (5) hub restart while the phone is idle (about 3 min each)
./run.sh test_stop.py 3             # (6) stop idle and under flood, release of TUN and socket    -> results/6-stop
./run.sh test_memory.py 3           # (7) heap and RSS: load (a) and the attribution kinds       -> results/7-memory/summary.json
```

The long, idle tests (keepalive and the idle hub restart) can run in parallel with the others; each `run.sh`
has its own namespaces. The memory and bulk numbers depend on the machine's load, because the floods are
CPU-bound Python senders against a two-worker engine. Run those two tests alone.

`test_memory.py 3` runs the kinds in `KINDS` and writes `results/7-memory/summary.json`. `test_memory.py 1
KIND,KIND` runs selected kinds, `EXTRA_KINDS` among them (`stall-in-heavy`), into
`results/7-memory/summary-<kinds>.json`. `S5_HARNESS=PATH` runs another build of the harness, for example one
from before a change; the summary records the build's folder name, never its path.

`exact-size-packets.patch` is the experiment of RESULTS.md section 7.4, kept as its record. Since 2026-11-30 the
engine reads packets that way itself (`src/tun.rs`, `src/udp.rs`), so the patch no longer applies.
`results/7-memory/summary-pool-buffers.json` holds the memory runs of the engine before that change.

Captures and the per-run harness logs (`results/**/*.pcap`, `results/logs/`) stay local; see `.gitignore`. The
harness logs hold the run's public keys, never a private key or the PSK.
