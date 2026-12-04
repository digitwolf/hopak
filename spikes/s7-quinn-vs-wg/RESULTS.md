# Spike S7 Results: `hopak-quinn` (PQC mTLS over QUIC) vs. WireGuard

Measured on Linux (`x86_64-unknown-linux-gnu`, `rustc 1.100.1`, `--release` `opt-level = 3`, single current-thread Tokio runtime, real OS loopback UDP sockets, 1280-byte inner IPv6 packets, 25 cold handshakes + 1,500 ping-pong RTT rounds + 12,000-packet bulk window per mode), plus end-to-end rootless Docker container benchmarks over real `/dev/net/tun` and Linux kernel TCP (`tests/docker/quic.sh`).

## Head-to-Head Summary Table (Optimized `hopak-quinn` vs. WireGuard)

| Mode | Cert / SPKI (B) | Handshake Wire (B / pkts) | Data Overhead (B) | Cold Handshake p50 / p95 (µs) | Ping-Pong RTT p50 / p99 (µs) | Bulk Throughput (Mbps / kpps) | Roam RTT (µs) | Tunnel Pair Heap (KiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| WireGuard (`gotatun` `X25519` + `ChaCha20-Poly1305`) | 0 / 32 | 272 / 3 | 32 | 266 / 315 | 6 / 8 | **2,953.5 / 288.4** | 40 | 7.4 |
| `QuinnBackend` (`SelfIssued`, `X25519MLKEM768` + `ML-DSA-65`, `Unconstrained`) | 5,637 / 1,974 | 36,737 / 30 | 53 | 804 / 906 | 8 / 13 | **2,904.8 / 283.7** (98.4%) | 25 | 385.2 |
| `QuinnBackend` (`SelfIssued`, CNSA 2.0 `MLKEM1024` + `ML-DSA-87`, `Unconstrained` — default) | 7,595 / 2,614 | 44,942 / 35 | 53 | 936 / 1,128 | 8 / 12 | **2,842.2 / 277.6** (96.2%) | 25 | 438.2 |
| `QuinnBackend` (`OwnerCa`, CNSA 2.0 `MLKEM1024` + `ML-DSA-87`, `Unconstrained`) | 7,586 / 2,614 | 44,925 / 35 | 53 | 1,128 / 1,295 | 9 / 14 | **2,817.9 / 275.2** (95.4%) | 48 | 479.4 |
| `QuinnBackend` (`OwnerCa`, CNSA 2.0 `MLKEM1024` + `ML-DSA-87`, `BBR`) | 7,586 / 2,614 | 44,885 / 35 | 53 | 1,135 / 1,281 | 8 / 12 | **2,824.5 / 275.8** (95.6%) | 29 | 480.1 |

## Rootless Docker Lab End-to-End Measurements (`tests/docker/quic.sh`, Real `/dev/net/tun` + Linux TCP, 128 MiB)

| Configuration (Real Containers on `192.0.2.0/24` veth, `hpk0` MTU 1360) | UDP Port | TCP 128 MiB Goodput | Ping RTT (avg) | `hopakd` CPU ticks (`hub` / `box2`) |
|---|---:|---:|---:|---:|
| Kernel WireGuard (`hopak-kernel`) | `51821` | 1.42–4.00 Gbps (median ~3.5 Gbps) | 0.546–0.609 ms | 0 / 0 (in-kernel) |
| `QuinnBackend` `SelfIssued` CNSA 2.0 (`MLKEM1024` + `ML-DSA-87`) | `51822` | **2,548.5 Mbps** | **0.209 ms** | 39 / 32 |
| `QuinnBackend` `OwnerCa` CNSA 2.0 (`MLKEM1024` + `ML-DSA-87`, `hopak admin quic-ca`) | `51822` | **2,581.6 Mbps** | **0.284 ms** | 40 / 31 |

## Performance Gap Root-Cause Analysis & Fixes (`1,552 Mbps -> 2,842 Mbps`, +83%)

Initial Spike S7 measurements showed `QuinnBackend` CNSA 2.0 at **1,552–1,694 Mbps** (~54–59% of userspace WireGuard) and **12–14 µs** RTT. Profiling identified seven concrete bottlenecks, all eliminated without weakening any CNSA 2.0 or stealth guarantee:

1. **Pure-Rust software `sha2` outer stealth MAC on full 1,350-byte ciphertext (`+~40%` CPU):** Replaced with hardware-accelerated CNSA 2.0 `AES-256-GMAC` (`aws-lc-rs`, AES-NI + PCLMULQDQ) pre-expanded once per peer. Long-Header `Initial`/`Handshake` packets authenticate every byte; Short-Header 1-RTT packets authenticate a 50-byte commitment (`len[2] || header+DCID+PN[32] || QUIC-AEAD-tag[16]`) cryptographically bound to the entire packet in 4 GHASH blocks.
2. **Per-packet TX `Vec` allocation, `getsockname()`, `SystemTime::now()`, and 1,360-byte `memcpy`:** Cached `is_v6` + `local_port` at socket creation, seeded monotonic `tx_seq` once per peer, and switched TX/RX to zero-copy scatter-gather `rustix::net::{sendmsg_addr, sendmmsg, recvmsg}` (with `quinn` `max_transmit_segments = 16` batching up to 16 packets per `sendmmsg` syscall on Linux).
3. **Single-packet `poll_recv` (`Ok(1)`) and per-packet `PeerMuxState` lock:** Switched `PeerMuxSocket::poll_recv` to drain up to 32 ready UDP packets into a stack array with zero heap allocation and authenticate the entire batch under one short mutex acquisition (`O(log n)` `by_addr` lookup).
4. **Per-packet `peers` and `mux` mutex locks on egress and ingress:** Added a generation-invalidated destination IP route cache + 32-packet burst draining in `spawn_egress_loop`, an `AtomicBool` `has_pending_roam` fast path (zero `mux` locks in steady-state RX), and a generation-cached `Arc<[IpNet]>` `allowed_ips` snapshot (zero `peers` locks in steady-state RX).
5. **16× excessive reverse QUIC ACKs on unreliable L3 tunnel datagrams:** Configured `AckFrequencyConfig` (`ack_eliciting_threshold = 31` for `Unconstrained`), cutting reverse ACK packets from 1-per-2 to 1-per-32 datagrams.
6. **Extra OS TUN reader task hop and `BytesMut::zeroed` memset:** Merged Linux TUN `PipeReceiver` directly into `spawn_egress_loop` using a non-zeroed 64 KiB `BytesMut::with_capacity` slab and raised UDP `SO_RCVBUF`/`SO_SNDBUF` to 4 MiB.
7. **Harness fairness:** Added `PacketTap::try_recv_ip` so Spike S7 drains `QuinnBackend` bursts identically to `gotatun`.

Empirical note on Tokio threading in Docker: testing 2-worker `new_multi_thread` for `hopakd` increased `hopakd` CPU ticks by +77% (`hub=78 / box2=52`) with slightly lower throughput (`2,063–2,251 Mbps`) due to cross-thread contention on `quinn` connection state, whereas `new_current_thread` achieved **2,549–2,582 Mbps** at half the CPU (`hub=39 / box2=31`). `hopakd` therefore stays on `new_current_thread` for both backends.

## Key Findings

1. **CNSA 2.0 Mutual-TLS Handshake Completes in ~0.94–1.14 ms (`p50`):**
   - Full CNSA 2.0 mutual-TLS QUIC (`ML-KEM-1024` + mutual `ML-DSA-87` X.509 + `TLS_AES_256_GCM_SHA384`) completes in **0.94 ms (`SelfIssued`)** and **1.13 ms (`OwnerCa` with `webpki` chain verification)** on a single CPU thread.
   - Selecting `X25519MLKEM768` + `ML-DSA-65` completes in **0.80 ms (`p50`)**.
2. **Zero-Fingerprint Static-DH Outer Envelope & 53-Byte Steady-State Overhead:**
   - WireGuard adds **32 B**; `QuinnBackend` adds **53 B** (`24 B` `masked_seq[8] || gmac_tag[16]` + `29 B` QUIC 1-RTT + RFC 9221 `DATAGRAM` + AES-256-GCM tag), verified silent against unauthorized UDP probes on port `51822` in Docker (`case 2c`).
3. **95.4–98.4% of Userspace WireGuard Goodput & 2.55–2.58 Gbps Real Linux TUN TCP:**
   - Loopback goodput reaches **2.82–2.90 Gbps (275–284 kpps)** vs. `gotatun`'s **2.95 Gbps (288 kpps)**, with **8–9 µs** ping-pong RTT (`+2–3 µs` over WireGuard) and **25–48 µs** hitless roam RTT (`C1`/`C2`).
   - Real Docker container TCP goodput over `/dev/net/tun` reaches **2.55–2.58 Gbps** with **0.21–0.28 ms** average RTT.
4. **iOS Network Extension Memory Budget (`< 50 MiB`):**
   - A live two-endpoint `QuinnBackend` pair allocates **385–480 KiB** total (**~193–240 KiB per node**), under 0.5% of iOS's 50 MiB packet-tunnel ceiling.

## Raw JSON Output (Optimized Spike S7)

```json
{
  "bulk_packets": 12000,
  "handshake_runs": 25,
  "inner_ip_bytes": 1280,
  "modes": [
    {
      "cert_bytes": 0,
      "data_overhead_bytes": 32,
      "handshake_udp_pkts": 3,
      "handshake_wire_bytes": 272,
      "hs_p50_us": 266,
      "hs_p95_us": 315,
      "name": "WireGuard (GotaTun X25519 + ChaCha20-Poly1305)",
      "roam_us": 40,
      "rtt_p50_us": 6,
      "rtt_p99_us": 8,
      "spki_bytes": 32,
      "throughput_kpps": 288.4246603180713,
      "throughput_mbps": 2953.4685216570506,
      "tunnel_heap_kib": 7.4140625
    },
    {
      "cert_bytes": 5637,
      "data_overhead_bytes": 53,
      "handshake_udp_pkts": 30,
      "handshake_wire_bytes": 36737,
      "hs_p50_us": 804,
      "hs_p95_us": 906,
      "name": "Quinn (SelfIssued, X25519MLKEM768 + ML-DSA-65, Unconstrained)",
      "roam_us": 25,
      "rtt_p50_us": 8,
      "rtt_p99_us": 13,
      "spki_bytes": 1974,
      "throughput_kpps": 283.6704334869543,
      "throughput_mbps": 2904.785238906412,
      "tunnel_heap_kib": 385.1708984375
    },
    {
      "cert_bytes": 7595,
      "data_overhead_bytes": 53,
      "handshake_udp_pkts": 35,
      "handshake_wire_bytes": 44942,
      "hs_p50_us": 936,
      "hs_p95_us": 1128,
      "name": "Quinn (SelfIssued, CNSA 2.0 MLKEM1024 + ML-DSA-87, Unconstrained)",
      "roam_us": 25,
      "rtt_p50_us": 8,
      "rtt_p99_us": 12,
      "spki_bytes": 2614,
      "throughput_kpps": 277.5543272697196,
      "throughput_mbps": 2842.1563112419285,
      "tunnel_heap_kib": 438.158203125
    },
    {
      "cert_bytes": 7586,
      "data_overhead_bytes": 53,
      "handshake_udp_pkts": 35,
      "handshake_wire_bytes": 44925,
      "hs_p50_us": 1128,
      "hs_p95_us": 1295,
      "name": "Quinn (OwnerCa, CNSA 2.0 MLKEM1024 + ML-DSA-87, Unconstrained)",
      "roam_us": 48,
      "rtt_p50_us": 9,
      "rtt_p99_us": 14,
      "spki_bytes": 2614,
      "throughput_kpps": 275.18406603537,
      "throughput_mbps": 2817.8848362021886,
      "tunnel_heap_kib": 479.3720703125
    },
    {
      "cert_bytes": 7586,
      "data_overhead_bytes": 53,
      "handshake_udp_pkts": 35,
      "handshake_wire_bytes": 44885,
      "hs_p50_us": 1135,
      "hs_p95_us": 1281,
      "name": "Quinn (OwnerCa, CNSA 2.0 MLKEM1024 + ML-DSA-87, BBR)",
      "roam_us": 29,
      "rtt_p50_us": 8,
      "rtt_p99_us": 12,
      "spki_bytes": 2614,
      "throughput_kpps": 275.8287792852587,
      "throughput_mbps": 2824.4866998810485,
      "tunnel_heap_kib": 480.14453125
    }
  ],
  "peak_process_heap_mib": 32.11497402191162,
  "rtt_rounds": 1500
}
```
