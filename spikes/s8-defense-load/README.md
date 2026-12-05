# Spike S8: UDP Port Defense High-PPS Load & Flood Resilience Benchmark

Standalone benchmark harness (`designs/udp-port-defense-firewall.md` §4, §5.1) measuring:

1. **Ring-1 `UdpDefense` 100k random-IP spray** (`198.18.0.0/15` RFC 2544 + `2001:db8::/32` RFC 3849):
   `step()` ops/sec, p50/p95/p99 latency (ns), bounded table invariants (`<= 4096`), Flood Mode
   transition time, clean cooldown disarm, and zero OOM.
2. **`hopak-quinn` `FastDropCache` pre-GMAC rejection throughput**: Mpps and ns/packet across banned
   IPv4 `/32`, banned IPv6 `/128`, banned IPv6 `/64` (IID rotation), and non-banned pass-through.
3. **Live CNSA 2.0 (`ML-KEM-1024 + ML-DSA-87`) `QuinnBackend` flood resilience**: baseline vs.
   simultaneous high-rate UDP garbage flood from attacker sockets with `PeerMuxSocket` ->
   `DefenseTelemetry` -> `UdpDefense` -> `FastDropCache` active.
4. **Spoofed active-peer IP resilience & Mobile `ShedMemory` footprint**: verifies zero self-DoS
   when an attacker shares/spoofs a live peer's source IP, and measures exact live heap bytes under
   a 10,000-IP flood before and after `DefenseEvent::ShedMemory`.

## Usage

```sh
cd spikes/s8-defense-load
cargo build --release --offline

# Fast CI / smoke run:
./target/release/s8-defense-load --quick --json /tmp/defense-load-quick.json

# Full 100,000-source benchmark run:
./target/release/s8-defense-load --json /tmp/defense-load.json --markdown /tmp/defense-load.md
```
