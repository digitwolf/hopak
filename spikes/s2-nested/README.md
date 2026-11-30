# Spike S2: nested WireGuard through a kernel relay, pins, the upgrade exchange

DESIGN.md section 16.1, row S2. The findings, with the raw numbers, are in `RESULTS.md`; the raw output is in
`results/`.

Everything runs as an ordinary user. `run.sh` starts a test inside a new user namespace and network namespace
(`unshare -rn`, with a block of subordinate ids from `/etc/subuid` mapped to 1..65536 where `newuidmap` allows
it, otherwise plain `unshare -Urn`). That namespace is the "internet" I. Hosts A, R (the relay) and B are nested
`unshare -n` namespaces joined to I by veth pairs. Each host has one WireGuard interface `wgm0` on port 51821
with the addresses, AllowedIPs and routes of DESIGN.md sections 7.1 to 7.3: mesh4 100.80.7.0/24, ula
fd5e:1c2b:3a49::/48, R = node 1, A = node 3, B = node 5, transport prefix fd5e:1c2b:3a49:1001::/64. R forwards
with `net.ipv6.conf.wgm0.force_forwarding=1` only, beside a forward chain with policy drop and the relay pair
rule. Nothing touches the host's network namespace, firewall or sysctls; `lib/topo.py` refuses to run outside a
user namespace. No sudo and nothing installed.

There is no `wg`, `iperf3`, `tcpdump` or `conntrack` on this machine, so the spike carries small stand-ins, all
Python 3 standard library:

- `lib/nl.py`: WireGuard over generic netlink (set key, port, peers, endpoint; dump), and nf_tables set
  elements over a raw nfnetlink batch (`NEWSETELEM`, `DESTROYSETELEM`), which is what the agent's pin uses.
- `lib/topo.py`: the namespaces, veths, addresses, peers, routes, R's forward chain and the nodes' input chain.
  `Topo(nat_a=True)` puts A behind a NAT namespace with nftables masquerade.
- `lib/sniff.py`: AF_PACKET capture with kernel timestamps into pcap (LINUX_SLL; Wireshark reads it).
- `lib/traffic.py`: sequenced UDP sender and sink, bidirectional TCP bulk.
- `lib/agent.py`: one side of the upgrade exchange of DESIGN.md section 6.4 (pin, `SetEndpoint`,
  `SetEndpointIf`, Probe/Commit/CommitAck in the section 13.4 framing on UDP 8766, hold, T_PIN, fallback),
  logging its endpoint and counters for the peer every 10 ms.

## Rerun

Linux with unprivileged user namespaces, the `wireguard`, `nf_tables` and `sch_netem` modules (the kernel
loads them on first use), `ip`, `nft`, `tc`, `nsenter`, `setpriv`, Python 3.12 or later.

```
./run.sh test_a.py 4          # (a) nesting over an IPv4 underlay      -> results/a-underlay4/
./run.sh test_a.py 6          # (a) the same over an IPv6 underlay     -> results/a-underlay6/
./run.sh test_fwd.py          # (a)/(c) per-interface forwarding       -> results/fwd/
./run.sh test_c.py            # (c) pin latency, rule order, skuid     -> results/c/  (TRIALS=20 by default)
./run.sh test_b.py unshaped   # (b) the exchange, 4 loads x 4 kinds x 20 runs, about 25 min -> results/b/
./run.sh test_b.py netem      # (b) with 5 ms direct, 25 ms per relay leg
./run.sh test_b.py unshaped --nat --loads idle,udpbulk,tcpbulk --kinds upgrade,fallback   # A behind masquerade
./run.sh test_natclash.py     # (b) diagnostic: masquerade and a simultaneous open -> stdout
python3 summarize.py          # the (b) table of RESULTS.md from results/b/*.json
python3 trim_pcaps.py         # cut the pcaps to 5000 packets each (the summaries come from the full captures)
```

`test_b.py` options: `--loads idle,ping10,udpbulk,tcpbulk`, `--kinds upgrade,fallback,oneway,nopin`,
`--runs 20`. Its per-case file `results/b/<shaping>-<load>.json` holds the summary and every run (endpoint
transitions of both sides, the driver events with times relative to the common start T, loss per direction);
`results/b/logs/` holds the 10 ms endpoint logs of every run. A test that dies leaves no namespaces behind:
the holder processes die with their parent.
