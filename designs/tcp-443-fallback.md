# Hopak TCP/443 Fallback Transport Design (`hopak-quinn` Dual-Carrier)

Date: 2026-12-05
Status: Implemented & Verified (Linux `hopakd` + `hopak-quinn` + rootless Docker UDP-blocked lab)
Scope: Automatic UDP-to-TCP/443 TLS 1.3 fallback and hitless UDP recovery inside `hopak-quinn`'s `PeerMuxSocket` (Linux `hopakd` + iOS `hopak-engine`), using HTTP/1.1 Upgrade with an active-probe `404 Not Found` decoy and zero new workspace dependencies.

---

## 0. Executive Summary

Hopak's primary data plane runs over UDP (`51821` WireGuard, `51822` PQC QUIC). Strict corporate firewalls, hotel/airport captive Wi-Fi, and certain mobile networks drop or throttle non-DNS UDP while permitting outbound TCP/443 (HTTPS).

Because `hopak-quinn` isolates `quinn::Endpoint` behind `PeerMuxSocket` (`impl quinn::AsyncUdpSocket`) using synthetic per-peer virtual addresses (`[fd00:4850:4b00::slot]:1`), Hopak adds **TCP/443 fallback directly beneath `PeerMuxSocket`** without adding a second encryption/handshake state machine:

1. **Zero-downtime hitless UDP <-> TCP/443 failover & recovery:** Switching a peer between UDP and TCP/443 happens strictly below `quinn::Endpoint`. The inner CNSA 2.0 `ML-KEM-1024 + ML-DSA-87` QUIC connection (`TLS_AES_256_GCM_SHA384`) stays alive with zero re-handshake and zero broken inner TCP flows.
2. **Standard HTTPS camouflage + `404 Not Found` active-probe decoy:** Outer TCP/443 runs standard TLS 1.3 (`tokio-rustls` + `aws-lc-rs`, `X25519MLKEM768` + `X25519`, `ALPN: http/1.1`, compact ECDSA P-256 cover certificate) followed by an HTTP/1.1 WebSocket Upgrade request carrying a replay-protected static-DH AES-256-GMAC token. Any scanner, browser, or active prober without a valid peer token receives a plain `HTTP/1.1 404 Not Found` response and a clean close.
3. **Zero trust boundary weakening:** Outer TLS 1.3 is camouflage/framing only. Peer identity, `Roster` membership / `OwnerCa` validation, anti-replay, and CNSA 2.0 post-quantum confidentiality remain enforced end-to-end by `PeerStealthKeys` and the inner `quinn` mTLS session. Even an outer TLS MITM cannot spoof a peer or decrypt traffic.
4. **Blind nested relays preserved:** A UDP-blocked client connects to its relay/hub over TCP/443; end-to-end peer tunnels nested inside `hpk0` traverse the TCP/443 hop automatically while remaining unreadable to the relay.
5. **Zero UDP fast-path overhead & zero new workspace crates:** When UDP works, `PeerMuxSocket` takes a single relaxed atomic check and runs the unchanged `sendmmsg`/`recvmmsg` hot path. Reuses `tokio-rustls`, `rustls`, `aws-lc-rs`, `base64`, and `bytes` already in `Cargo.toml`.

---

## 1. Crate Boundaries & Settings (Ring 1 -> Ring 3)

### Ring 1 (`hopak-core::tunnel`, sans-IO)
- `pub const DEFAULT_TCP_FALLBACK_PORT: u16 = 443;`
- `pub enum TcpFallbackMode { Auto, Off, Force }`:
  - `Auto`: Always try UDP first. If outbound UDP to a peer goes unanswered for `failover_timeout` (`2 s` default), automatically dial TCP/443. While on TCP/443, periodically dual-send a single UDP probe (`30 s` default) and hitlessly recover back to UDP as soon as authenticated UDP replies arrive.
  - `Off`: Pure UDP; neither dials nor accepts TCP fallback.
  - `Force`: Immediately routes outbound peer traffic over TCP/443 without waiting for UDP timeout (useful for hostile UDP networks and deterministic testing).

### Ring 2 (`hopak-quinn`)
- `QuinnSettings::tcp_fallback: TcpFallbackSettings`:
  - `mode: TcpFallbackMode` (default `Off` in `QuinnSettings::default()` so pure-UDP unit tests never touch TCP; `Auto` in `hopakd` `TunnelSettings`).
  - `port: u16` (default `443`; target port when dialing peers' TCP fallback).
  - `listen_port: Option<u16>` (`None` on client-only nodes/iOS; `Some(443)` on hubs/relays or when `--tcp-fallback-listen` is set; `Some(0)` selects an ephemeral port for tests).
  - `sni: String` (default `"relay.hopak.internal"`, configurable via `--tcp-fallback-sni` / `tcp_fallback_sni`).
  - `failover_timeout: Duration` (default `2 s`).
  - `udp_probe_interval: Duration` (default `30 s`).
- `QuinnBackend::local_tcp_addr(&self) -> Option<SocketAddr>`: returns the bound TCP fallback listener address when active.
- `QuinnBackend::tcp_fallback_stats(&self) -> TcpFallbackStats`: live observability snapshot (`active_peers`, `failover_switches`, `udp_recoveries`, `decoy_responses`, `rejected_upgrades`).

### Ring 3 (`bin/hopakd`, `bin/hopak`)
- Persistent `<state_dir>/settings` keys & CLI flags on `hopakd`:
  - `--tcp-fallback <auto|off|force>` / `tcp_fallback = auto`
  - `--tcp-fallback-port <1..=65535>` / `tcp_fallback_port = 443`
  - `--tcp-fallback-listen[=<true|false>]` / `tcp_fallback_listen = true|false` (auto-enabled on hubs/relays when `backend == quinn` and `tcp_fallback != off` unless explicitly disabled; explicit enable fails fast on bind error, implicit enable warns on `EADDRINUSE`/`EACCES` without breaking UDP).
  - `--tcp-fallback-sni <HOST>` / `tcp_fallback_sni = ...`
- `hopak status --json` exposes `tunnel.tcp_fallback`, `tunnel.tcp_fallback_port`, `tunnel.tcp_fallback_listen`, `tunnel.tcp_fallback_active_peers`, and per-peer carrier (`"udp"` or `"tcp"`).

---

## 2. Wire Protocol Specification

### 2.1 Outer TLS 1.3 Carrier
- **Server cover certificate:** Generated deterministically on startup (using `aws-lc-rs` ECDSA P-256 + `hopak-quinn`'s compact ASN.1 DER encoder in `certs.rs`) with `CN = <sni>` and `SAN DNS = <sni>`.
- **TLS profile:** TLS 1.3 only, `ALPN = ["http/1.1"]`, `X25519MLKEM768` + `X25519` key exchange (matching modern browser fingerprints on port 443).
- **Client outer verification:** Outer TLS is transport camouflage only (no trust decision is derived from the outer cover certificate); inner `PeerStealthKeys` static-DH GMAC + inner `quinn` CNSA 2.0 mTLS enforce full cryptographic peer authentication.

### 2.2 HTTP/1.1 Upgrade & `404 Not Found` Decoy
After outer TLS 1.3 completes (bounded by `TCP_HANDSHAKE_TIMEOUT = 5 s` and `MAX_HTTP_UPGRADE_BYTES = 4096`):

1. **Client request:**
   ```http
   GET /ws HTTP/1.1\r\n
   Host: <sni>\r\n
   Connection: Upgrade\r\n
   Upgrade: websocket\r\n
   Sec-WebSocket-Version: 13\r\n
   Sec-WebSocket-Key: <base64(16 random bytes)>\r\n
   Authorization: Bearer <base64url_nopad(24-byte stealth header)>\r\n
   \r\n
   ```
   where the 24-byte stealth header is `PeerStealthCipher::seal_header(seq, b"hopak/v1/tcp-upgrade" || ws_key_16_bytes)` using the peer's directional X25519 static-DH `tx` cipher and a fresh monotonic `seq`.

2. **Server verification:**
   - Parses request line + headers (bounded `4096 B`, strict CRLF line endings).
   - Verifies `GET`, `Upgrade: websocket`, `Connection` containing `upgrade`, `Sec-WebSocket-Version: 13`, 16-byte `Sec-WebSocket-Key`, and `Authorization: Bearer <24B>`.
   - Authenticates the 24-byte header against authorized peers in `PeerMuxState` (`unmask_seq` + `ReplayWindow` + constant-time AES-256-GMAC over `b"hopak/v1/tcp-upgrade" || ws_key_16_bytes`).
   - **On ANY parse failure, unknown peer, bad tag, or replay:** writes a plain decoy response and closes the TLS stream:
     ```http
     HTTP/1.1 404 Not Found\r\n
     Content-Type: text/plain; charset=utf-8\r\n
     Content-Length: 10\r\n
     Connection: close\r\n
     \r\n
     Not Found\n
     ```
     Increments `decoy_responses` and emits `DefenseTelemetry` rejection if attached.
   - **On valid peer authentication:** computes RFC 6455 `Sec-WebSocket-Accept = base64(SHA-1(ws_key_b64 || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))` via `aws-lc-rs`, writes:
     ```http
     HTTP/1.1 101 Switching Protocols\r\n
     Upgrade: websocket\r\n
     Connection: Upgrade\r\n
     Sec-WebSocket-Accept: <accept>\r\n
     \r\n
     ```
     and binds the session to peer slot `K` in `PeerMuxState`.

### 2.3 Post-Upgrade Binary Framing
Inside the upgraded TLS 1.3 byte stream:
- **Data frame:** `[len: u16 big-endian][wire_header: 24B][quic_payload: len - 24 bytes]`
  - Bounds check: `len > WIRE_HEADER_LEN && len <= MAX_UDP_DATAGRAM (2048)`. Any out-of-range length immediately closes the stream.
  - Every data frame passes through `PeerMuxState::authenticate_inbound` identically to UDP datagrams before entering `quinn`.
- **Heartbeat frame:** `[0x00, 0x00]` (`len == 0`) sent every `15 s` of TX idle time and ignored on receipt; read timeout `45 s` tears down silently blackholed TCP connections.

---

## 3. Failover & Hitless UDP Recovery State Machine

For each configured peer `K` in `PeerMuxState`:

- **Physical vs. Nested Relay Guard:** TCP/443 fallback only dials **physical** peer endpoints. Endpoints routed through an existing peer's `allowed_ips` (i.e., Hopak's ULA nested relay handles `[ula:(0x1000+R)::N]:port`) always stay on `hpk0` UDP because the outer hop to relay `R` already handles TCP/443 fallback.
- **`Udp` -> `Tcp` (Auto Failover):**
  - Sending an outbound UDP packet while no UDP RX has been received since the last unanswered TX sets `udp_unanswered_since = Some(now)`.
  - Any authenticated inbound **UDP** packet clears `udp_unanswered_since` and updates `last_udp_rx`.
  - The supervisor task ticks every `250 ms` (`MissedTickBehavior::Skip`). When `now - udp_unanswered_since >= failover_timeout` (or immediately in `Force` mode), if peer `K` has a physical endpoint and backoff permits (`1 s -> 2 s -> 4 s -> 8 s -> 15 s`), it spawns a TCP/443 dial task to `SocketAddr::new(endpoint.ip(), tcp_fallback.port)`.
  - Once TCP/443 completes `101 Switching Protocols`, `PeerMuxState` installs the bounded `mpsc::Sender<Bytes>` (`cap = 128`) and switches `peer.carrier = PeerCarrier::Tcp`. Subsequent `PeerMuxSocket::try_send` calls enqueue directly onto the TCP writer (drop-tail on full, `TCP_NODELAY = true`).
- **Server-side symmetric reply:**
  - When a server accepts an authenticated TCP/443 session for peer `K`, it installs the session's `mpsc::Sender<Bytes>` and sets `peer.carrier = PeerCarrier::Tcp` so `quinn`'s `ServerHello` and 1-RTT traffic return over the exact same TCP/443 connection.
- **`Tcp` -> `Udp` (Hitless Recovery, `Auto` mode only):**
  - While `peer.carrier == PeerCarrier::Tcp`, every `udp_probe_interval` (`30 s` default), the initiator sets `udp_probe_pending = true`.
  - On the next outbound QUIC packet for peer `K`, `PeerMuxSocket::try_send` seals two independent sequence numbers: sends one copy over TCP (preserving zero loss if UDP is still blocked) and one copy over UDP to `peer.endpoint`.
  - If UDP is now open, the remote peer authenticates the UDP datagram, immediately promotes `peer.carrier = PeerCarrier::Udp`, and sends subsequent QUIC packets over UDP.
  - When the initiator authenticates an inbound UDP datagram while on `PeerCarrier::Tcp`, it immediately promotes `peer.carrier = PeerCarrier::Udp`, increments `udp_recoveries`, and gracefully closes the superseded TCP session.

---

## 4. DoS Hardening & Resource Bounds

| Bound | Value | Purpose |
|---|---|---|
| `MAX_CONCURRENT_TCP_HANDSHAKES` | `32` | Bounds in-flight TLS + HTTP Upgrade tasks via `tokio::sync::Semaphore` |
| `MAX_ACTIVE_TCP_SESSIONS` | `128` | Caps total concurrent peer TCP sessions |
| `TCP_HANDSHAKE_TIMEOUT` | `5 s` | Kills slowloris / stalled TLS or HTTP clients |
| `MAX_HTTP_UPGRADE_BYTES` | `4096 B` | Caps HTTP request header buffering before parse |
| `TCP_FRAME_TX_QUEUE` | `128` frames | Per-peer drop-tail TX queue (prevents TCP-over-TCP bufferbloat) |
| `TCP_RX_QUEUE_CAP` | `256` frames | Shared bounded inbound TCP-to-`PeerMuxSocket` ring buffer |
| `TCP_KEEPALIVE_INTERVAL` | `15 s` | Prevents stateful NAT/firewall TCP idle eviction |
| `TCP_IDLE_READ_TIMEOUT` | `45 s` | Detects half-open dead TCP connections |
| `FastDropCache` check | Before TLS | Drops actively UDP-banned flood sources immediately on `accept()` |
| `TCP_NODELAY` | `true` | Eliminates 40 ms Nagle latency on QUIC frames |
