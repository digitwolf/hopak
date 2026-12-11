# Hopak PQC QUIC Backend & Dual-Mode Certificate Design (`hopak-quinn`)

Date: 2026-12-04
Status: Implemented (Linux `hopakd` + `hopak` CLI + iOS `spoke-engine` / Swift app + Docker lab verified)
Scope: Side-by-side `QuinnBackend` (`quinn` + `rustls` + `aws-lc-rs`) alongside `KernelBackend` (`hopak-kernel`) on Linux and `gotatun` on iOS, compile-time feature-gated (`backend-kernel` / `backend-gotatun` / `backend-quinn`), selectable in settings with dedicated QUIC UDP sockets (`51822` mesh, `51823` spoke gateway) and both **Self-Issued Roster-Anchored** and **Offline Owner-CA** CNSA 2.0 certificate modes.

---

## 0. Executive Summary

To address NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) post-quantum guidance—**ML-KEM-1024** / hybrid `X25519MLKEM768` for key establishment, **ML-DSA-87** (FIPS 204) for mutual authentication, and **AES-256-GCM + SHA-384** for transport encryption—without discarding Hopak's working WireGuard data plane, Hopak introduces a modular Ring 2 adapter crate: **`crates/hopak-quinn`**.

Because `hopak-core` (Ring 1) isolates data-plane operations behind the `WgBackend` port (`configure`, `apply(&[PeerOp])`, `snapshot`, guarantees `C1`–`C7`) and `hopak-host` (Ring 2) configures `hpk0` strictly by interface name (`rtnetlink` addresses/routes and `table inet hopak`), `KernelBackend` and `QuinnBackend` run **side-by-side** behind a zero-cost static enum in `hopakd`:

1. **Selectable in settings (`BackendKind` & `CertMode`):** Operators and test harnesses select both the tunnel backend (`wireguard` vs. `quinn`) and the participant certificate mode (`self-issued` vs. `owner-ca`) via settings (`hopakd` configuration/flags, mesh `Roster.Params.pq_mode`, `hopak dash`, and iOS `Settings`).
2. **Both certificate modes supported (`CertMode`):**
   - **`SelfIssued` (Roster-Anchored SPKI Commitment):** Each node deterministically derives its `ML-DSA-87` keypair from a 32-byte secret seed (`quic.key`), builds a deterministic X.509 v3 certificate, and publishes a 32-byte SHA-384 SPKI commitment. Peers verify `ML-DSA-87` `CertificateVerify` signatures directly against the `Roster`-derived peer table—zero online CA, autonomous 7-day rotation, 2-second revocation.
   - **`OwnerCa` (Offline Owner Root CA + Roster Enforcement):** An offline `ML-DSA-87` Mesh Root CA key held by `hopak admin` signs X.509 v3 participant leaf certificates (`BasicConstraints: CA=TRUE, pathLen=0` -> `EndEntityCert`), verified both by `rustls-webpki` X.509 chain validation (`webpki::aws_lc_rs::ML_DSA_87`) **and** live `Roster` membership so revocation never waits for CRLs or cert expiry.
3. **Stock WireGuard spokes preserved (R2):** Even when `hpk0` (mesh) runs `QuinnBackend`, `hpk-gw0` (spokes) continues running `KernelBackend` on gateways, forwarding seamlessly through `inet hopak`.

---

## 1. Crate & Ring Architecture

`hopak-quinn` sits in **Ring 2 (Adapters)** alongside `hopak-kernel` and `hopak-host`, adhering strictly to `.claude/skills/rust-dev/scripts/check-layers.py`:

```mermaid
flowchart BT
    subgraph r0["Ring 0: pure kernel"]
        proto["hopak-proto"]
        trust["hopak-trust"]
        policy["hopak-policy"]
    end
    subgraph r1["Ring 1: sans-IO core"]
        core["hopak-core<br/>(WgBackend port, Netmap, diff, DeviceSync)"]
    end
    subgraph r2["Ring 2: adapters"]
        kernel["hopak-kernel<br/>(Linux netlink WG)"]
        quinn["hopak-quinn<br/>(QUIC + rustls/aws-lc-rs + ML-DSA X.509 + TUN)"]
        host["hopak-host<br/>(links, proto-87 routes, inet hopak nft)"]
    end
    subgraph r3["Ring 3: composition"]
        agent["hopakd<br/>(MeshBackend: Kernel | Quinn)"]
        cli["hopak"]
        ffi["hopak-ffi (iOS)"]
    end
    trust --> proto
    policy --> proto
    core --> trust
    core --> policy
    kernel --> core
    quinn --> core
    host --> core
    agent --> kernel
    agent --> quinn
    agent --> host
    cli --> agent
    ffi -.-> quinn
```

### Dependency & License Footprint (`deny.toml` Compliant)

| Crate | Version | License | Purpose |
|---|---|---|---|
| `quinn` | `0.11` | `MIT OR Apache-2.0` | Async QUIC endpoint, streams, and RFC 9221 unreliable datagrams |
| `quinn-proto` | `0.11` | `MIT OR Apache-2.0` | Sans-IO QUIC state machine and pluggable congestion control (`Bbr`, tunnel CC) |
| `quinn-udp` | `0.5` | `MIT OR Apache-2.0` | Dual-stack UDP socket I/O with ECN/GRO/GSO support |
| `rustls` | `0.23` | `Apache-2.0 OR ISC OR MIT` | TLS 1.3 handshake engine with `aws-lc-rs` crypto provider |
| `rustls-pki-types` | `1.15` | `MIT OR Apache-2.0` | X.509 DER, PKCS#8 DER, `alg_id::ML_DSA_87`, and `TrustAnchor` types |
| `rustls-webpki` | `0.103` | `ISC` | Strict X.509 v3 chain & `ML-DSA-87` signature verification (`OwnerCa` mode) |
| `aws-lc-rs` | `1.18` | `ISC AND (Apache-2.0 OR ISC)` | FIPS 203 (`ML-KEM-768/1024`) and FIPS 204 (`ML-DSA-44/65/87`) primitives |
| `bytes` | `1` | `MIT` | Zero-copy slices for RFC 9221 datagram payloads |
| `rustix` | `1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | Non-blocking fd flags (`hopak-quinn`) and Linux `TUNSETIFF` ioctl (`hopak-host`) |
| `x25519-dalek` | `3` | `BSD-3-Clause` | Per-peer static Diffie-Hellman outer stealth keys (`PeerMuxSocket`) |

> [!NOTE]
> Rather than pulling in `rcgen` / `yasna` / `x509-parser` (dozens of transitive ASN.1 crates), `hopak-quinn` includes a compact, deterministic ~250-line ASN.1 DER X.509 v3 codec (`certs.rs`) matching Hopak's minimal-dependency rule (`DESIGN.md` rows 27 and 35). Every emitted certificate is validated directly by `rustls_webpki::EndEntityCert` and full `quinn` TLS 1.3 handshakes in unit tests.

---

## 2. Settings & Configuration Surface

Operators select the tunnel backend, PQC suite, certificate mode, and congestion controller through a unified `TunnelSettings` structure:

| Setting | Values | Default | Effect |
|---|---|---|---|
| `backend` | `kernel` \| `quinn` (`wireguard` \| `quinn` on iOS) | compiled default | Selects `KernelBackend` / `gotatun` (WireGuard) or `QuinnBackend` (userspace QUIC + PQC mTLS) for `hpk0` / iOS spoke |
| `gw_backend` | `kernel` \| `quinn` | compiled default | Selects `KernelBackend` (stock WireGuard spokes, UDP `51820`) or `QuinnBackend` (PQC QUIC iOS spokes, UDP `51823`) for `hpk-gw0` |
| `protocols` | `wireguard` \| `quinn` \| `both` | compiled backends | Declares which tunnel protocols the hub or device supports |
| `quic_port` / `gw_quic_port` | `1..=65535` | `51822` / `51823` | Dedicated UDP sockets for mesh and spoke-gateway PQC QUIC, separate from WireGuard `51821` / `51820` |
| `cert_mode` | `self-issued` \| `owner-ca` | `self-issued` | Selects Roster-anchored self-issued X.509 certs or Offline Owner-CA-signed X.509 participant certs |
| `pq_kem` | `mlkem1024` \| `x25519-mlkem768` | `mlkem1024` | Selects pure CNSA 2.0 `MLKEM1024` (default, `DESIGN.md` row 144) or hybrid `X25519MLKEM768` key exchange (with `TLS_AES_256_GCM_SHA384`) |
| `pq_sig` | `mldsa87` \| `mldsa65` | `mldsa87` | Selects CNSA 2.0 `ML-DSA-87` (NIST Level 5) or compact `ML-DSA-65` (NIST Level 3) X.509 signatures |
| `congestion` | `bbr` \| `unconstrained` | `unconstrained` | Selects `quinn` BBR pacing or unconstrained L3 tunnel window (avoids TCP-over-QUIC double backoff) |

### Where Settings Live

1. **Daemon CLI & `<state_dir>/settings` (`hopakd`):**
   - CLI flags on `hopakd`: `--backend <kernel|quinn>`, `--cert-mode <self-issued|owner-ca>`, `--quic-kem <mlkem1024|x25519-mlkem768>`, `--quic-sig <mldsa87|mldsa65>`, `--quic-congestion <unconstrained|bbr>`, `--owner-ca-cert <PATH>`, and `--participant-cert <PATH>` (in `owner-ca` mode).
   - Reported in `hopak status --json` (`"tunnel": { "backend": "kernel" | "quinn", "cert_mode": ..., "pq_kem": ..., "pq_sig": ..., "congestion": ... }`) so `hopak status` surfaces the active cryptographic posture.
2. **Signed Mesh Roster (`Params.pq_mode`, `DESIGN.md` §10.4):**
   - Remains `0` until spikes `S7`–`S10` conclude; once assigned, `pq_mode` inside the owner-signed `Roster` prevents a compromised coordinator from downgrading a mesh.
3. **iOS App (`SettingsView.swift`, M4 engine integration):**
   - Displays active `Tunnel Protocol` (`WireGuard` vs. `QUIC (PQC mTLS)`) and `Certificate Mode` (`Self-Issued` vs. `Owner CA`) in the Configuration section, honoring the signed `Roster`'s `pq_mode` (with a local developer override in test builds).

---

## 3. Cryptographic & X.509 Certificate Design (Both Modes)

### 3.1 Key Derivation & Strict Domain Separation

Following `DESIGN.md` §3.1 (*signing keys never do Diffie-Hellman; one secret never serves two algorithms*):

```text
32-byte Node Tunnel Secret (quic.key, or domain-separated derivation in side-by-side mode)
   │
   ├── HKDF-SHA256(salt = mesh_id, info = "hopak/v1/quic-mldsa87-seed" || node_id)
   │     └── 32-byte FIPS 204 ξ seed ──► PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, ξ)
   │                                         ├── Public SPKI DER (2,614 bytes for ML-DSA-87)
   │                                         └── PKCS#8 v1 Seed DER (handed to rustls)
   │
   └── QuicSpkiCommit = SHA-256("hopak/v1/quic-spki" || spki_der)  (32 bytes)
```

- **Deterministic & simulator-friendly:** Given the same 32-byte secret and parameters, `certs.rs` produces the **exact same X.509 v3 DER bytes** on every run and platform.
- **Side-by-side zero-re-enrolment bridge:** When testing `QuinnBackend` on an existing M1/M2 WireGuard roster (before `NodeRecord.quic_spki_commit` is populated), `QuinnBackend` maps peers by their existing `WgPublicKey` (`PeerOp::key()`) while authenticating the peer's `ML-DSA-87` certificate via either:
  - `OwnerCa` mode: cryptographic signature by the pinned `ML-DSA-87` Mesh Root CA + SAN `PeerKey` binding (`urn:hopak:peer:<wg_pub_hex>`), **no pre-shared peer cert needed!**
  - `SelfIssued` mode: explicit `QuicSpkiCommit` registered for that `Peer` (or deterministic mesh-scoped SPKI binding).

### 3.2 Deterministic X.509 v3 Certificate Profile (`certs.rs`)

Both modes emit strict RFC 5280 / draft-ietf-lamps-dilithium-certificates X.509 v3 DER certificates:

| Field | Mesh Root CA (`OwnerCa` Root) | Participant Leaf (`SelfIssued` & `OwnerCa`) |
|---|---|---|
| `version` | `v3 (2)` | `v3 (2)` |
| `serialNumber` | 16 bytes from `SHA-256("hopak/v1/ca-serial" \|\| spki)[0..16]` (MSB cleared, non-zero) | 16 bytes from `SHA-256("hopak/v1/leaf-serial" \|\| peer_key \|\| spki)[0..16]` |
| `signature` | `id-ml-dsa-87` (`2.16.840.1.101.3.4.3.19`) or `id-ml-dsa-65` | Matches issuer algorithm (`ML-DSA-87` or `ML-DSA-65`) |
| `issuer` | `CN = hopak-mesh-ca` | `SelfIssued`: `CN = hopak-peer-<key_fp>`<br>`OwnerCa`: `CN = hopak-mesh-ca` |
| `validity` | `GeneralizedTime` `20250101000000Z` .. `20350101000000Z` (or roster-bounded) | `NodeRecord.issued_at` .. `NodeRecord.not_after` (default bounded window) |
| `subject` | `CN = hopak-mesh-ca` | `CN = hopak-peer-<key_fp>` |
| `subjectPublicKeyInfo` | `AlgorithmIdentifier(id-ml-dsa-87)` + `BIT STRING(2592 B)` | `AlgorithmIdentifier(id-ml-dsa-87)` + `BIT STRING(2592 B)` |
| `basicConstraints` (critical) | `CA = TRUE, pathLenConstraint = 0` | `CA = FALSE` |
| `keyUsage` (critical) | `keyCertSign (5), cRLSign (6)` | `digitalSignature (0)` |
| `extKeyUsage` | omitted | `serverAuth`, `clientAuth` |
| `subjectAltName` | omitted | `DNS: peer.hopak.internal`, `URI: urn:hopak:peer:<wg_pub_hex>`, plus configured mesh `IP`s |

### 3.3 Mutual TLS Verification Rules (`verify.rs`)

```mermaid
sequenceDiagram
    participant A as Peer A (Initiator)
    participant B as Peer B (Responder)
    A->>B: QUIC Initial [HMAC-SHA256 stealth tag + ClientHello (X25519MLKEM768 / MLKEM1024 share)]
    opt Cold start without validated source token (3x amplification guard)
        B->>A: QUIC Retry [stateless address-validation token]
        A->>B: QUIC Initial [token + ClientHello]
    end
    B->>A: ServerHello (ML-KEM ciphertext) + EncryptedExtensions + CertificateRequest + Certificate (ML-DSA-87) + CertificateVerify + Finished
    Note over A: 1. Extract peer_key from SAN URI<br/>2. Confirm peer_key ∈ active PeerTable<br/>3. SelfIssued: SHA-256(SPKI) == expected commit<br/>   OwnerCa: webpki::EndEntityCert::verify_for_usage(RootCA)<br/>4. Verify TLS 1.3 ML-DSA-87 CertificateVerify
    A->>B: Certificate (ML-DSA-87) + CertificateVerify + Finished
    Note over B: Identical 4-step verification against B's PeerTable!
    A<<->>B: 1-RTT AES-256-GCM Encrypted RFC 9221 Datagrams (L3 IP packets)
```

---

## 4. Satisfying the `WgBackend` Contract (`C1`–`C7`) via `PeerMuxSocket`

Standard QUIC (`RFC 9000 §9`) has an inherent client/server asymmetry: **a QUIC server is forbidden from initiating connection migration**. In a peer-to-peer mesh, half of all tunnels on a node were accepted as server, yet `PathManager` requires symmetric `SetEndpoint` (`C2`) and symmetric inbound roaming (`C1`) on *every* peer.

`hopak-quinn` resolves this cleanly with **`PeerMuxSocket` (`impl quinn::AsyncUdpSocket`)**:

1. **Synthetic internal addresses & zero-fingerprint static-DH stealth (`DESIGN.md` §5.8):**
   - Inside `quinn::Endpoint`, every configured peer slot $k$ has a stable synthetic IPv6 address `[fd00:4850:4b00::k]:1`. `quinn` never sees physical IP changes, so neither side triggers asymmetric RFC 9000 server-migration errors or unwanted `PATH_CHALLENGE` stalls during S2's 20 ms direct-upgrade hold.
   - Outside `quinn`, `PeerMuxSocket` wraps every UDP datagram in a 24-byte stealth header (`masked_seq[8] || auth_tag[16]`, zero fixed magic or static device identifier) keyed by directional HKDF keys derived from `X25519(local_secret, peer_public)` and protected by a 128-packet RFC 6479 sliding anti-replay window. Neither port scanners nor roster readers holding public keys can elicit any reply, passive observers see no cross-network device correlation tag, `MacCidGenerator` validates SHA-256 MACs on local Connection IDs to suppress stateless resets, and unaccepted connections end via `Incoming::ignore()`.
2. **Spoof-proof authenticated roaming (`C1`):**
   - When a UDP datagram from a *new* `SocketAddr` passes both the peer's static-DH 128-bit MAC and the RFC 6479 anti-replay window, `PeerMuxSocket` records `pending_roam = Some((src_addr, frames_at_arrival))` **without** immediately overwriting `peer.endpoint`.
   - Only after `quinn` also decrypts and authenticates an inner `TLS_AES_256_GCM_SHA384` frame (`authenticated_rx_frames > frames_at_arrival`) does `PeerMuxState` promote `peer.endpoint = src_addr`. Forged, roster-derived, and replayed packets are dropped before `quinn` sees them and never move an endpoint.
3. **Hitless `SetEndpoint` & `SetEndpointIf` (`C2`):**
   - Updates `peer.endpoint` atomically in `PeerMuxSocket`'s peer table. The existing 1-RTT `quinn::Connection` continues uninterrupted on the next packet with zero re-handshake.
4. **Snapshots, Lazy Handshakes & Counters (`C3`, `C4`, `C5`):**
   - `C3`: `snapshot()` reads `peer.endpoint`, elapsed time since handshake completion, and `rx_bytes` / `tx_bytes`.
   - `C4`: When no `quinn::Connection` is active for a destination matching `peer.allowed_ips`, `dataplane.rs` queues up to 32 IP packets per peer and triggers `endpoint.connect(...)` (deduplicating simultaneous dials deterministically by `local_key < remote_key`), flushing all queued packets as RFC 9221 datagrams once connected.
   - `C5`: Inbound RFC 9221 datagrams are checked against `peer.allowed_ips` (cryptokey source validation), counted in `rx_bytes`, and written to `hpk0` TUN.
5. **Blind Nested Relaying & Pins (`C6`, `C7`):**
   - **Linux kernel path (default, 100% compatible with `LinuxHost` & `hub.nft`):** `PeerMuxSocket` sends outer UDP packets on the host's dual-stack UDP socket. When `peer.endpoint` is a relay handle `[ula:(0x1000+R)::N]:51821`, the kernel routes it into `hpk0` TUN, where `QuinnBackend` encrypts it a second time into Relay `R`'s QUIC tunnel! On Relay `R`, `inet hopak` `forward` forwards the inner UDP ciphertext blindly, and on Receiver `B`, `inet hopak` `@pinned` drops nested datagrams during an S2 pinned direct upgrade!
6. **MTU & Congestion Control Isolation:**
   - `TransportConfig::initial_mtu(mtu + 48)` and `min_mtu(mtu + 48)` add QUIC 1-RTT framing headroom above `DeviceSpec::mtu`, ensuring both direct 1280-byte packets and nested relayed QUIC packets (`1382` bytes inside `hpk0`) fit in a single unfragmented RFC 9221 `DATAGRAM` frame (`53` bytes total outer UDP payload overhead vs. `32` bytes for WireGuard).
   - `UnconstrainedTunnelConfig` (`16 MiB` bounded in-flight window on Linux/servers, `4 MiB` on Apple/Android, disabling loss-based cwnd halving while keeping `quinn-proto`'s token-bucket pacer active and bounding `PacketSpace::sent_packets` during silent blackholes) plus bounded per-connection datagram queues (`256 KiB` send / `1 MiB` receive on servers; `128 KiB` send / `512 KiB` receive on mobile) lets inner TCP flows run their own congestion control without TCP-over-QUIC throughput collapse or multi-second bufferbloat, while `Bbr` remains selectable via settings for side-by-side comparison.

---

## 5. Side-by-Side Verification & Spike S7 Benchmark Matrix

1. **Unit & mTLS Cryptography Tests (`crates/hopak-quinn`):**
   - Deterministic `ML-DSA-87` and `ML-DSA-65` X.509 v3 certificate generation in both `SelfIssued` and `OwnerCa` modes, validated against `rustls-webpki`.
   - Rejection tests: wrong `OwnerCa` root, tampered SPKI commit, unconfigured/revoked peer, spoofed source IP inside tunnel (cryptokey routing drop), and unauthenticated UDP source roam attempt (`C1` spoof resistance).
   - Full `C1`–`C5` loopback contract tests over in-memory/socketpair TUN (`Framing::Plain` and iOS `Framing::Utun`) with real `X25519MLKEM768` and `MLKEM1024` + `ML-DSA-87` QUIC tunnels.
2. **Spike S7 (`spikes/s7-quinn-vs-wg`):**
   - Head-to-head benchmark comparing classical WireGuard (`x25519` + `ChaCha20-Poly1305` / `KernelBackend` where namespaces are available) vs. `QuinnBackend` across:
     - `SelfIssued` (`X25519MLKEM768` + `ML-DSA-65` and CNSA 2.0 `MLKEM1024` + `ML-DSA-87`),
     - `OwnerCa` (`MLKEM1024` + `ML-DSA-87` X.509 CA chain),
     - Measuring cold handshake latency, TLS 1.3 resumed handshake latency, handshake wire bytes, RFC 9221 L3 packet throughput (MiB/s & pps), roaming latency (`SetEndpoint` + inbound roam), and per-peer memory footprint.

## 11. Implemented Build Flags, Protocol Settings, Separate QUIC Socket & Lab Results

1. **Compile-time Cargo backend selection (`bin/hopakd` & `bin/hopak`):**
   - `default = ["backend-kernel", "backend-quinn"]` (both sibling `WgBackend` adapters compiled at the same level).
   - Kernel WireGuard only: `--no-default-features --features backend-kernel` (excludes `hopak-quinn`, `quinn`, `rustls`, and `aws-lc-rs`).
   - Post-quantum QUIC only: `--no-default-features --features backend-quinn` (excludes `hopak-kernel`; `hpk-gw0` reports cleanly unavailable).
   - Neither feature enabled: explicit `compile_error!`.
   - Shared pure setting enums (`BackendKind`, `SupportedProtocols`, `CertMode`, `PqKem`, `PqSig`, `CongestionKind`, `DEFAULT_QUIC_PORT = 51_822`) live in Ring 1 (`hopak-core::tunnel`), keeping inner crates strictly sans-IO.
2. **Dedicated QUIC UDP socket & hub/device protocol settings:**
   - WireGuard remains on `--wg-port` (`51821`) and spoke gateway on `--gw-port` (`51820`), while PQC QUIC binds its own separate UDP socket `--quic-port` (`51822`, or `quic_port = 51822` in `<state_dir>/settings`).
   - Hubs and devices declare supported communication protocols via `--protocols <wireguard|quinn|both>` (or `protocols = ...` in `<state_dir>/settings`), validated against both the active `backend` and the compiled feature set.
   - `hopak-host::FilterParams::with_quic_port(51_822)` extends `inet hopak` nested-tunnel UDP rules to `{ 51821, 51822 }` without changing WireGuard-only golden output when omitted.
   - `hopak admin quic-ca {init, export-spki, issue}` provisions offline Owner `ML-DSA-87`/`ML-DSA-65` Root CAs and participant X.509 DER certificates for `CertMode::OwnerCa`.
3. **Verified Performance (`spikes/s7-quinn-vs-wg/RESULTS.md` & `tests/docker/quic.sh`):**
   - Spike S7 loopback bulk goodput improved from **1.55–1.69 Gbps** to **2.82–2.90 Gbps** (**95.4–98.4% of GotaTun WireGuard's 2.95 Gbps**) via hardware AES-256-GMAC outer stealth, `sendmmsg`/`recvmsg` zero-copy scatter-gather, single-lock 32-packet batch `poll_recv`, lock-free steady-state routing/ingress caches, `AckFrequencyConfig` (`threshold = 31`), and direct TUN-to-egress reading.
   - Rootless Docker lab (`tests/docker/quic.sh`) passed all 9 checks: Kernel WG baseline (`51821`), `QuinnBackend` `SelfIssued` CNSA 2.0 (`51822`, **2.55 Gbps** TCP / **0.21 ms** RTT, zero scanner reply), dual-protocol hub (`hpk0` PQC QUIC `51822` + `hpk-gw0` stock WG `51820` simultaneously), and `OwnerCa` CNSA 2.0 via `hopak admin quic-ca` + `<state_dir>/settings` (**2.58 Gbps** TCP / **0.28 ms** RTT + instant Roster revocation).
