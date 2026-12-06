# 01 — Cryptography, Trust Kernel, Policy, & PQC QUIC Transport

**Audited Crates & Schemas:**
- **Ring 0 (Pure Kernel):** `crates/hopak-proto` (`proto/hopak/v1/*.proto`), `crates/hopak-trust`, `crates/hopak-policy`
- **Ring 2 (PQC QUIC Adapter):** `crates/hopak-quinn` (cross-referenced with `crates/hopak-engine/src/quinn.rs`)

---

## 1. Subsystem Security Summary

Hopak's Ring 0 crates (`hopak-proto`, `hopak-trust`, `hopak-policy`) demonstrate disciplined security engineering:
- **Sans-IO purity & `#![forbid(unsafe_code)]`** enforced across all four crates (`lib.rs`), with Clippy bans on clocks, RNGs, filesystem/network I/O, and panicking primitives.
- **Canonical Ed25519 verification (`crates/hopak-trust/src/sig.rs:105-195`):** Uses `ed25519_dalek::VerifyingKey::verify_strict` combined with explicit small-order point rejection (`is_weak()`) and canonical re-encoding checks (`usable_ed25519`) on both signature verification and key admission.
- **Prefix-free signing transcripts & raw-bytes verification (`crates/hopak-trust/src/sig.rs:15, 197-225`, `signed.rs:47-169`):** Signatures cover `"hopak/v1/sig" || kind_u8 || mesh_id[16] || raw_payload` and are verified *before* `prost` decodes `raw_payload`, eliminating Protobuf re-serialization malleability.
- **Strong `hpkseal` & `HelloAuth` primitives (`crates/hopak-trust/src/seal.rs:91-148, 250-380`, `hello.rs:77-165`):** Enforces Argon2id parameter floors (`>= 64 MiB`, `>= 3` passes, `4` lanes) and ceilings (`<= 4 GiB`), header-as-AAD XChaCha20-Poly1305, and mutual control-stream channel binding over `SHA256(coordinator_wg_pub || client_wg_pub)`.

However, **15 vulnerabilities and gaps (`3 Critical, 2 High, 8 Medium, 2 Low`)** and **3 architectural divergences from `DESIGN.md`** were confirmed—led by three critical cryptographic and authentication flaws in `hopak-quinn` (`CRYPTO-01`..`CRYPTO-03`) and two high-severity revocation/session flaws (`CRYPTO-04`, `CRYPTO-05`).

---

## 2. Detailed Findings & Proposed Solutions

### [CRYPTO-01] CRITICAL — Post-Quantum Key Derivation Collapse: `ML-DSA-87` Signing Key Deterministically Derived from Publicly Exposed `X25519` `WgSecretKey`

- **Severity:** Critical | **CWE:** CWE-325 / CWE-327 (Cryptographic Strength Reduction across Classical/PQ Boundary)
- **Locations:**
  - `crates/hopak-quinn/src/certs.rs:350-362` (`derive_participant_spki`), `369-385` (`build_node_cert`)
  - `crates/hopak-trust/src/keys.rs:213-230` (`WgSecretKey::from_bytes`, `public_key`)

#### Root Cause
Both `derive_participant_spki` and `build_node_cert` deterministically derive a node's post-quantum `ML-DSA-87` (or `ML-DSA-65`) signing seed from the raw 32-byte `WgSecretKey`:

```rust
let peer_key = secret.public_key(); // X25519(*secret, 9) — published in NodeRecord / Roster!
let seed = derive_seed(secret.expose_bytes(), NODE_PQDSA_LABEL, peer_key.as_bytes())?;
let key_pair = PqdsaKeyPair::from_seed(signing_alg(settings.pq_sig), seed.as_slice())?;
```

Meanwhile, `secret.public_key()` (`X25519(*secret, 9)`) is broadcast in plaintext in every `NodeRecord`, `Spoke`, and `Invite` entry across the mesh.

#### Security Impact
`hopak-quinn` adopts CNSA 2.0 (`ML-KEM-1024` + `ML-DSA-87`, NIST Security Category 5) specifically to authenticate and protect mesh tunnels against a **Cryptographically Relevant Quantum Computer (CRQC)**. Yet under that exact adversary model:
1. A quantum adversary applies Shor's elliptic-curve discrete logarithm algorithm to the public Curve25519 point `peer_key`, recovering $n \bmod \ell$ where $\ell = 2^{252} + 27742317777372353535851937790883648493$.
2. RFC 7748 clamping fixes $2^{254} \le n < 2^{255}$ and $n \equiv 0 \pmod 8$. Because $8\ell > 2^{255}$, there are at most $2$ valid clamped scalars $n = (n \bmod \ell) + k\ell$ in $[2^{254}, 2^{255})$, and clamping masks only **5 bits** (`secret[0] & 0b0000_0111`, `secret[31] & 0b1100_0000`).
3. That leaves at most $2 \times 2^5 = 64$ candidate 32-byte `secret` preimages. Evaluating `derive_seed` + `PqdsaKeyPair::from_seed` across 64 candidates against the target certificate's SPKI takes **under 5 milliseconds** on a single CPU core.
4. Consequently, **both `CertMode::SelfIssued` and `CertMode::OwnerCa` collapse from 256-bit post-quantum security to classical Curve25519 security**: an attacker who breaks `WgPublicKey` automatically recovers the node's `ML-DSA-87` private key, even when signed by an offline post-quantum Owner CA.

#### Proposed Solution
1. **Separate classical and post-quantum root secrets:** Persist an independent 32-byte CSPRNG `QuicIdentitySeed` (`ZeroizeOnDrop`, mode `0600` alongside `identity.key` / `wg.key`, or sealed inside a v2 master seed that *never* exposes an elliptic-curve public point over the raw master seed).
2. If deriving multiple subkeys from one node root secret, derive *both* subkeys one-way from a never-exposed root seed `master_seed`:
   - `wg_secret = HKDF-SHA384(master_seed, "hopak/v2/x25519-wg")` -> `wg_pub = X25519(wg_secret, 9)`
   - `mldsa_seed = HKDF-SHA384(master_seed, "hopak/v2/mldsa87-quic")`
   Because `HKDF-SHA384` is preimage-resistant against Grover's algorithm ($2^{192}$ quantum queries), inverting `X25519` to recover `wg_secret` reveals **zero information** about `master_seed` or `mldsa_seed`.

---

### [CRYPTO-02] CRITICAL — Missing Inbound Outer-to-Inner Peer Channel Binding + Default Unpinned TOFU (`BindOnFirstSession`) Enables Cross-Peer Impersonation

- **Severity:** Critical | **CWE:** CWE-290 (Authentication Bypass by Spoofing) / CWE-295 (Improper Certificate Validation)
- **Locations:**
  - `crates/hopak-quinn/src/backend/dataplane.rs:205-256` (`spawn_accept_loop`), `508` (`ensure_connecting`), `536-612` (`install_connection`)
  - `crates/hopak-quinn/src/verify.rs:21-25, 34-64` (`SpkiPolicy::BindOnFirstSession`), `180-191, 223-231` (`HopakVerifier`)
  - `crates/hopak-quinn/src/backend/mod.rs:246-255, 870-875` (`pin_peer_spki`, `upsert_peer`)
  - `crates/hopak-engine/src/quinn.rs:48-65` (`open_quinn_engine`)
  - `crates/hopak-proto/proto/hopak/v1/objects.proto:133-155` (`NodeRecord`)

#### Root Cause
Two independent peer-identity binding omissions combine into a full impersonation chain across authorized mesh peers (including untrusted `infra` relays):
1. **No outer-slot to inner-TLS peer binding on inbound QUIC handshakes:** `PeerMuxSocket` authenticates outer packets under peer `C`'s static X25519 key (`SLOT_C`) and translates `incoming.remote_address()` to `virtual_addr = [fd00:4850:4b00::SLOT_C]:1`. While outbound `ensure_connecting` (`dataplane.rs:508`) checks `verified_peer_key_of(&conn) != Some(peer_key)`, inbound `spawn_accept_loop` (`dataplane.rs:206-256`) checks only `mux_guard.is_known_virtual_addr(virtual_addr)` (`SLOT_C` exists) and **never verifies that `verified_peer_key_of(&conn)` matches the `WgPublicKey` assigned to `virtual_addr`**. Likewise, `HopakVerifier::verify_server_cert` (`verify.rs:181-191`) discards `_server_name` and `let _peer = self.verify_peer_cert(...)`.
2. **Unauthenticated TOFU (`BindOnFirstSession(None)`) in `CertMode::SelfIssued`:** `upsert_peer` (`backend/mod.rs:870-875`) registers peers with `SpkiPolicy::BindOnFirstSession(None)`. Because `NodeRecord` in `hopak-proto` does not yet carry `quic_spki_commit` and `open_quinn_engine` (`hopak-engine/src/quinn.rs:48-65`) wires zero SPKI pins, `HopakVerifier` accepts *any* self-signed ML-DSA certificate claiming `SAN = urn:hopak:peer:<HEX(KEY_B)>` on first connection and permanently pins that SPKI onto `KEY_B` (`verify.rs:59-62`).

#### Security Impact
`DESIGN.md` §§1.1 and 3.2 treat `infra` relays as untrusted forwarders. In `CertMode::SelfIssued`, any configured peer `C` (such as an untrusted relay or compromised low-privilege spoke/member) can wrap an inbound QUIC handshake in `SLOT_C`'s outer header while presenting a self-signed ML-DSA certificate claiming `urn:hopak:peer:<HEX(KEY_B)>` (e.g., Coordinator or Gateway `B`):
- `HopakVerifier` pins `C`'s SPKI onto `KEY_B` (locking out the legitimate `Peer B`), and `spawn_accept_loop` calls `install_connection(&inner_pipe, KEY_B, conn, false)` while `conn.remote_address()` inside `quinn` still points to `SLOT_C` (`Peer C`).
- If `KEY_B < KEY_A`, the simultaneous-open tie-breaker (`dataplane.rs:556`) even terminates `Peer B`'s existing session. All egress traffic destined for `Peer B` is routed to `Peer C`, and inbound packets from `Peer C` bearing `Peer B`'s `allowed_ips` pass `validate_ingress_datagram` (`dataplane.rs:662`).

#### Proposed Solution
1. **Enforce strict channel binding on both inbound and outbound handshakes:**
   - Expose `PeerMuxState::peer_key_for_virtual(&self, virtual_addr: SocketAddr) -> Option<WgPublicKey>` and verify `Some(peer_key) == expected_slot_key` in `spawn_accept_loop` (`dataplane.rs:247-255`) before calling `install_connection`.
   - On `InboundCarrier::Tcp`, attach the Upgrade-authenticated `peer_key` to `TcpRxFrame` (`mux/tcp.rs:93-100`) and restrict `authenticate_inbound` to that exact peer slot.
   - Encode the target `WgPublicKey` hex into `ServerName` on `endpoint.connect(...)` and assert `verified_peer == parsed_server_name_key` inside `HopakVerifier::verify_server_cert`.
2. **Eliminate unpinned TOFU (`BindOnFirstSession`) in production (`DESIGN.md` §10.4):**
   - Add `bytes quic_spki_commit = 12` (32-byte `SHA256("hopak/v1/quic-spki" || spki_der)`) to `NodeRecord` in `crates/hopak-proto/proto/hopak/v1/objects.proto` (and `Spoke` in `Roster` for QUIC spokes), propagate it through `Netmap` / `DeviceSync` (`PeerOp::Upsert`), and require `SpkiPolicy::Pinned(QuicSpkiCommit)` whenever `CertMode::SelfIssued` is used.

```rust
// Defensive channel-binding check in crates/hopak-quinn/src/backend/dataplane.rs:
let expected_peer = inner_pipe
    .mux
    .lock()
    .unwrap_or_else(std::sync::PoisonError::into_inner)
    .peer_key_for_virtual(virtual_addr);

if expected_peer != Some(peer_key) {
    tracing::warn!("inbound QUIC peer identity mismatched outer mux slot");
    conn.close(VarInt::from_u32(1), b"channel binding mismatch");
    if let Some(addr) = phys_addr {
        inner_pipe.emit_reject(addr, RejectReason::UnknownPeer);
    }
    return;
}
```

---

### [CRYPTO-03] CRITICAL — Static-DH `AES-256-GMAC` Wall-Clock Nonce Reuse ("Forbidden Attack") & Permanent Replay-Window Lockout

- **Severity:** Critical | **CWE:** CWE-323 (Reusing a Nonce, Key Pair in Encryption) / CWE-294
- **Locations:**
  - `crates/hopak-quinn/src/mux/stealth.rs:32-35, 70-131` (`compute_pkt_tag`, `Nonce::assume_unique_for_key`, `compute_seq_mask`), `199-279` (`PeerStealthKeys::derive`, `ReplayWindow`)
  - `crates/hopak-quinn/src/mux/state.rs:137-141` (`initial_epoch_seq`), `437-480`, `828-872`

#### Root Cause
`PeerStealthKeys::derive` (`stealth.rs:199-234`) derives **static, long-lived** directional `AES-256-GCM` keys (`tx_mac_key`, `tx_mask_key`) purely from static `X25519(local_secret, peer_public)` with fixed HKDF labels (`"hopak/v1/quic-dh-stealth"`) and zero session randomness. Each packet tag is computed as empty-plaintext `AES-256-GCM` (`GMAC`) with deterministic 96-bit nonce `"HPK\x01" || seq.to_be_bytes()` via `Nonce::assume_unique_for_key` (`stealth.rs:70-76`), while `tx_seq` is initialized from wall-clock nanoseconds (`SystemTime::now().duration_since(UNIX_EPOCH)`, falling back to `1` on pre-1970 clocks, `state.rs:137-141`) and incremented by `+1` per packet.

#### Security Impact
1. **GHASH Authentication Key Recovery ("Forbidden Attack"):** If a router/appliance boots without an RTC battery (`1970-01-01` before NTP sync, where `tx_seq` starts near `1` on every boot), experiences a backward NTP step across a service restart or peer re-upsert, or restores from a VM snapshot, `(tx_mac_key, nonce)` repeats on distinct packet headers. One AES-GCM nonce collision reveals the GHASH subkey $H = \text{AES}_{K_{\text{mac}}}(0^{128})$ via $\text{Tag}_1 \oplus \text{Tag}_2$ in $\text{GF}(2^{128})$. Worse, because `compute_seq_mask` (`stealth.rs:118-131`) derives the `seq` mask solely from `AES_mask(tag)`, an attacker knowing $H$ can craft a modified packet with a single 16-byte $\text{GF}(2^{128})$ compensation block yielding the **exact same `tag`**, which unmasks to the **exact same `seq`** and passes `verify_tag` deterministically.
2. **Permanent Replay-Window Lockout & Dual-Carrier Desync:** Remote peers never reset `MuxPeer.replay` (`REPLAY_WINDOW_BITS = 128`). After even a `-1 s` wall-clock step across a daemon restart, the restarted node's `tx_seq` is $10^9$ below the peer's `replay.highest`; because `tx_seq` advances by `+1` per packet rather than tracking wall-clock nanoseconds, the peer drops 100% of reconnect packets as `RejectReason::Replay` indefinitely (and feeds false replay strikes into `UdpDefense`). Sharing the same 128-packet `ReplayWindow` across `Udp` and higher-latency `Tcp` fallback frames (`state.rs:437-452`) also causes self-inflicted replay drops during carrier transitions (`128` packets is only two 64-segment GSO/GRO batches).

#### Proposed Solution
1. **Replace static-key `AES-256-GMAC` with nonce-misuse-resistant `HMAC-SHA256-128` (`aws_lc_rs::hmac::HMAC_SHA256`):**
   - `tag = Trunc_128(HMAC-SHA256(tx_mac_key, seq_be || full_quic_payload))`
   - Hardware SHA-NI evaluates `HMAC-SHA256` at multi-Gbps line rate, satisfies CNSA 2.0 / FIPS 198-1, and leaks **zero key material** even if `seq` ever repeats on a battery-less embedded router.
2. **Decouple Initial vs. 1-RTT replay state and separate `Udp` / `Tcp` sequence spaces:**
   - Include an 8-byte random boot/session salt (`boot_id`) in Long-Header outer envelopes (or re-key `ReplayWindow` per QUIC session establishment while bounding Long-Header Initial acceptance with a coarse window + `quinn` stateless Retry cookie), widen `REPLAY_WINDOW_BITS` from `128` to `2048` (`[u64; 32]`), and maintain independent `(tx_seq, ReplayWindow)` pairs for `InboundCarrier::Udp` and `InboundCarrier::Tcp`.

---

### [CRYPTO-04] HIGH — Live CRL Hot-Reload Leaves Established QUIC Sessions Open & Default `rustls` TLS 1.3 Session Resumption Bypasses `HopakVerifier`

- **Severity:** High | **CWE:** CWE-299 (Improper Check for Certificate Revocation) / CWE-613 (Insufficient Session Expiration)
- **Locations:**
  - `crates/hopak-quinn/src/backend/mod.rs:246-268` (`pin_peer_spki`, `update_crls`)
  - `crates/hopak-quinn/src/backend/config.rs:68-95` (`build_quic_configs`)
  - `crates/hopak-proto/src/crl.rs:42-48` (`RevocationTarget::CertSerial`)
  - `crates/hopak-trust/src/state/record.rs:299-305` (`peer_standing`)

#### Root Cause
1. `QuinnBackend::update_crls` (`backend/mod.rs:259-268`) updates `*active.crls.write() = crl_ders` (and `pin_peer_spki` updates `active.authorized`), **without re-verifying or closing already-established `PeerRuntime.connection` sessions**. Keepalives (`25 s`) prevent `SESSION_IDLE_TIMEOUT` (`180 s`) from firing, keeping revoked sessions alive indefinitely.
2. `build_quic_configs` (`config.rs:68-95`) leaves `rustls 0.23`'s default stateful TLS 1.3 PSK resumption enabled (`ServerSessionMemoryCache::new(256)`, `send_tls13_tickets: 2`, `Resumption::in_memory_sessions(256)`). On a TLS 1.3 PSK resumption handshake, `rustls` skips `ServerCertVerifier` / `ClientCertVerifier` (`HopakVerifier`) entirely, restores cached `peer_certificates`, and mints 2 fresh 24-hour tickets—allowing a revoked peer to reconnect and roll session tickets indefinitely across network drops.
3. Protobuf `RevocationTarget::CertSerial` (`hopak-proto/src/crl.rs:47`) is stored in `TrustState` (`state/crl.rs:116`) but never checked by `peer_standing` (`state/record.rs:299-305`) or wired into `hopak-quinn`.

#### Proposed Solution
1. **Disable TLS 1.3 tickets and session resumption in `crates/hopak-quinn/src/backend/config.rs`:**
   ```rust
   let mut rustls_client = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
       .with_protocol_versions(&[&TLS13])
       .map_err(|source| QuinnError::Tls { source: Box::new(source) })?
       .dangerous()
       .with_custom_certificate_verifier(Arc::<HopakVerifier>::clone(&verifier))
       .with_client_auth_cert(
           vec![bundle.cert_der.clone()],
           PrivateKeyDer::Pkcs8(bundle.pkcs8_der.clone_key()),
       )
       .map_err(|source| QuinnError::Tls { source: Box::new(source) })?;
   rustls_client.resumption = rustls::client::Resumption::disabled();

   let mut rustls_server = rustls::ServerConfig::builder_with_provider(provider)
       .with_protocol_versions(&[&TLS13])
       .map_err(|source| QuinnError::Tls { source: Box::new(source) })?
       .with_client_cert_verifier(verifier)
       .with_single_cert(
           vec![bundle.cert_der.clone()],
           PrivateKeyDer::Pkcs8(bundle.pkcs8_der.clone_key()),
       )
       .map_err(|source| QuinnError::Tls { source: Box::new(source) })?;
   rustls_server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
   rustls_server.send_tls13_tickets = 0;
   ```
2. **Evict revoked active connections immediately inside `update_crls` and `pin_peer_spki`:** Iterate `active.pipeline.peers`, inspect each active connection's `peer_identity()` leaf `CertificateDer`, re-run `HopakVerifier` against the updated CRLs/pins (plus `TrustState::is_cert_serial_revoked`), and invoke `peer.close_session(b"certificate revoked")` + `pipe.bump_route_gen()` on any invalidated session.

---

### [CRYPTO-05] HIGH — Compromised Rank-1 Authority Can Permanently Brick Mesh CRL State (`u64::MAX`), Survive Own Removal, & Break `TrustState::restore`

- **Severity:** High | **CWE:** CWE-269 (Improper Privilege Management) / CWE-400
- **Locations:**
  - `crates/hopak-trust/src/state/crl.rs:28-74` (`TrustState::apply_crl`)
  - `crates/hopak-trust/src/state.rs:671-725` (`TrustState::reconcile`), `739-808` (`save` / `restore`)
  - `crates/hopak-proto/src/ids.rs:181` (`Serial::MAX_STEP`), `251-284` (`CrlNumber`)

#### Root Cause
`DESIGN.md` §3.6 separates `rank 0` (offline owner recovery key) from `rank 1` (online working key) so a compromised working key can always be revoked and superseded by `rank 0`. While `Roster` succession enforces `rank != 0` checks on authority-list changes (`state/roster.rs:229, 294`) and `Serial::MAX_STEP = 1 << 32` (`ids.rs:181`), `TrustState` CRL handling omits all three safeguards:
1. `CrlNumber` has **no `MAX_STEP` bound**, and `apply_crl` (`state/crl.rs:46-65`) refuses any CRL with `number <= held_number` regardless of signer rank. A compromised `rank 1` key signing a CRL at `CrlNumber(u64::MAX)` revoking all member keys **permanently bricks the mesh** because `rank 0` can never sign a higher `crl_number`.
2. `TrustState::reconcile()` (`state.rs:671-725`) never re-validates `self.crl` when a new `Roster` removes a retired/compromised authority from `head.view.authorities`—leaving the removed key's CRL active in memory.
3. **Broken `save()`/`restore()` zero-refusal invariant (`state.rs:756-808`):** `save()` persists `self.crl` alongside the roster chain. After an authority key that previously signed `self.crl` is rotated out by `rank 0`, `restore()` replays rosters first (setting `head.view.authorities` to the new key set) and then calls `apply_crl(saved_crl)` (`state.rs:758`), which **fails with `CrlRejection::UnknownSigner`**, breaking `DESIGN.md` §4.4's restart invariant.

#### Proposed Solution
1. Enforce `CrlNumber::MAX_STEP` (`1 << 16` or `1 << 32`) in `Mode::Live` inside `apply_crl`.
2. In `TrustState::reconcile()` (`state.rs:671-725`), evict `self.crl` whenever `!head.view.authorities.contains(&crl.signer())`, so removing a compromised `rank 1` key in Roster `S+1` atomically purges its CRL and preserves `save()`/`restore()` round-trip consistency.
3. Track signer rank on `self.crl`: allow a strictly higher-ranked authority (`rank < held_crl_rank`, e.g., `rank 0` overriding `rank 1`) to replace `self.crl` even if `held_number == u64::MAX` (resetting the CRL sequence floor to the `rank 0` CRL's number), and resolve equal-rank, equal-number ties deterministically by `ObjectHash` rather than arrival order.

---

### [CRYPTO-06] MEDIUM — Partial Short-Header Outer Tag Mutates `ReplayWindow` & Tears Down Active TCP/443 Sessions Before Inner QUIC AEAD Verification

- **Severity:** Medium | **CWE:** CWE-345 (Insufficient Verification of Data Authenticity)
- **Locations:**
  - `crates/hopak-quinn/src/mux/stealth.rs:83-103` (`compute_pkt_tag`)
  - `crates/hopak-quinn/src/mux/state.rs:828-886` (`try_verify_and_record`)

#### Root Cause & Impact
For Short-Header packets `>= 48` bytes, `compute_pkt_tag` authenticates only `pkt_len || quic_payload[..32] || quic_payload[len - 16..]`, leaving middle ciphertext bytes `32 .. len - 16` unchecked at `PeerMuxSocket`. Yet `try_verify_and_record` (`state.rs:841-886`) immediately records `seq` in `ReplayWindow` (`line 841`), resets `udp_unanswered_since = None` (`line 850`), and **switches `peer.carrier` from `Tcp` to `Udp` while closing/draining the active TCP/443 session** (`lines 851-872`) *before* `quinn` checks the inner 1-RTT AEAD tag. An on-path attacker or corrupting middlebox modifying byte `32` poisons `ReplayWindow` (causing the genuine datagram to drop as `Replay`) and kills active `TcpFallbackMode::Auto` sessions whenever a UDP probe goes out.

#### Proposed Solution
Authenticate the entire `quic_payload` in `compute_pkt_tag` (eliminating partial-authentication replay poisoning), and gate `PeerCarrier::Tcp -> Udp` recovery and `udp_unanswered_since = None` on `confirm_authenticated_rx` (`authenticated_rx_frames(&conn.stats()) > baseline`, matching `pending_roam` at `state.rs:741-767`).

---

### [CRYPTO-07] MEDIUM — Mandatory 360-Day Static Key / Certificate Lifetime (`KEY_MAX_LIFETIME_SECS`) Bypassable Across `NodeRecord` Succession & X.509 Verification

- **Severity:** Medium | **CWE:** CWE-324 (Use of a Key Past its Expiration Date)
- **Locations:**
  - `crates/hopak-proto/src/record.rs:175-186, 314-332` (`NodeRecord::from_payload`, `key_lifecycle`)
  - `crates/hopak-trust/src/state/record.rs:181-203` (`apply_record_in`)
  - `crates/hopak-quinn/src/certs.rs:67-70, 170, 394` (`CERT_NOT_BEFORE_UTC`..`CERT_NOT_AFTER_UTC`)
  - `crates/hopak-quinn/src/verify.rs:124-137` (`HopakVerifier::verify_peer_cert`)

#### Root Cause & Impact
1. `NodeRecord::from_payload` maps `wire.key_issued_at == 0` to `None` even when `cap >= 4`, and `key_lifecycle()` treats `None` as perpetually `KeyLifecycle::Current`. Nor is `key_issued_at <= issued_at` checked.
2. `TrustState::apply_record_in` does not verify `key_issued_at` continuity when a successor `NodeRecord` (`seq + 1`) keeps the **same `wg_pub`**, allowing a compromised node to roll `key_issued_at` forward forever without rotating its key.
3. `OwnerCaSigner::issue_participant_cert` (`certs.rs:170`) mints 25-year certificates (`2025..2049`), and `HopakVerifier` (`verify.rs:124-137`) never checks `notAfter - notBefore <= CERT_MAX_LIFETIME_SECS` (`360d`) on `OwnerCa` leaf certificates.

#### Proposed Solution
Require `key_issued_at.is_some()` (and `<= issued_at`) for `cap >= 4` records (treating `None` on legacy `cap < 4` records as `issued_at` rather than immortal); reject successor records in `apply_record_in` that keep `wg_pub` unchanged while altering `key_issued_at`; remove the 25-year `issue_participant_cert` helper; and enforce `notAfter - notBefore <= CERT_MAX_LIFETIME_SECS` inside `HopakVerifier` for both `SelfIssued` and `OwnerCa` modes.

---

### [CRYPTO-08] MEDIUM — `GroCoalescer` Launders Unverified TCP/IPv4 Checksums into Kernel-Trusted `VIRTIO_NET_HDR_F_NEEDS_CSUM` Super-Packets & Miscomputes IPv6 Routing-Header Pseudo-Headers

- **Severity:** Medium | **CWE:** CWE-354 (Improper Validation of Integrity Check Value)
- **Locations:**
  - `crates/hopak-quinn/src/tun/gro.rs:59-142` (`parse_tcp_for_gro`), `303-365` (`finalize_gso_headers`)
  - `crates/hopak-quinn/src/tun/virtio.rs:143, 315` (`find_ipv6_proto_offset`, `parse_tcp_gso_v6`)

#### Root Cause & Impact
When `VirtioNetV1` TUN framing is enabled, `GroCoalescer` merges `>= 2` inbound TCP segments without verifying their incoming IPv4 header checksum or TCP L4 checksum, then sets `VIRTIO_NET_HDR_F_NEEDS_CSUM` (`skb->ip_summed = CHECKSUM_PARTIAL`), recomputes a fresh IPv4 header checksum (`gro.rs:338-340`), and seeds a fresh pseudo-header checksum (`gro.rs:362-364`). The Linux kernel therefore skips inbound TCP checksum validation on local sockets and—on a gateway forwarding to a spoke/LAN/exit—instructs GSO/NIC offload to stamp valid TCP checksums onto corrupted payloads. Additionally, `find_ipv6_proto_offset` (`virtio.rs:143`) traverses IPv6 Routing Headers (`43`) while computing the TCP pseudo-header from `ip_pkt[8..40]` rather than the final Routing Header destination (RFC 8200 §8.1).

#### Proposed Solution
Verify the incoming IPv4 header checksum and full RFC 1071 TCP checksum in `parse_tcp_for_gro` before allowing GRO coalescing (falling back to single-packet `GSO_NONE`, `flags = 0` on mismatch), and drop `43` (Routing Header) from `find_ipv6_proto_offset` so Routing-Header packets bypass GSO/GRO cleanly.

---

### [CRYPTO-09] MEDIUM — Unbounded `Bound.unions` Memoization Cache Enables Multi-GiB RAM / ~1B-Step CPU Amplification on Valid `< 128 KiB` Rosters

- **Severity:** Medium | **CWE:** CWE-770 (Allocation of Resources Without Limits or Throttling)
- **Locations:**
  - `crates/hopak-policy/src/resolve.rs:218, 318-342` (`Bound::ports`)
  - `crates/hopak-policy/src/cost.rs:14-60`

#### Root Cause & Impact
`Bound::ports` memoizes merged `Ports` sets in an unbounded `RefCell<BTreeMap<Vec<usize>, Ports>>` keyed by the exact slice of matching rule indices. A valid `< 85 KiB` Roster with one `4,000`-range rule (`16 KiB` per `Arc<[PortRange]>`) plus 18 tag bit-plane rules causes every `(src, dst)` pair across `500` ends (`250,000` pairs) to hit a unique rule-index combination—achieving a 0% cache hit rate and allocating `250,000 × 16 KiB ≈ 4 GiB` of duplicated `Arc<[PortRange]>` buffers (exceeding `DESIGN.md` §8.2's `< 60 MiB` bound and iOS `NEPacketTunnelProvider`'s `50 MiB` ceiling).

#### Proposed Solution
Cap `Bound.unions` to `const MAX_UNION_CACHE_ENTRIES: usize = 4_096`, intern deduplicated `Ports` values through a bounded `BTreeSet<Ports>` so identical port unions share a single `Arc<[PortRange]>`, and charge `Ports::union_of` merge steps to a hard ceiling in `cost.rs` that aborts compilation cleanly with `PolicyError::TooComplex` before exceeding 32 MiB.

---

### [CRYPTO-10] MEDIUM — Unauthenticated 32-Slot TCP/443 Handshake Starvation Evades `DefenseTelemetry` & Simultaneous Dials Clobber Sessions

- **Severity:** Medium | **CWE:** CWE-400 (Uncontrolled Resource Consumption)
- **Locations:**
  - `crates/hopak-quinn/src/mux/tcp.rs:51-55, 582-637` (`spawn_tcp_listener`, `handle_inbound_tcp`, `reject_with_decoy`)
  - `crates/hopak-quinn/src/mux/state.rs:522-546` (`install_tcp_session`)

#### Root Cause & Impact
`spawn_tcp_listener` gates all unauthenticated TCP connections behind a global 32-permit semaphore (`MAX_CONCURRENT_TCP_HANDSHAKES = 32`), holds permits for up to `11 s` (`5s` TLS + `5s` HTTP header + `1s` decoy write), and **emits zero `DefenseTelemetry` events** on TLS timeout (`tcp.rs:620-625`) or HTTP-header timeout (`reject_with_decoy(..., None)` at `tcp.rs:634`). A single host opening ~3–6 idle connections/s starves TCP/443 fallback for all legitimate peers without ever triggering `UdpDefense` / `FastDropCache`. Separately, `install_tcp_session` (`state.rs:522-546`) lacks the `local_key < peer_key` tie-breaker used in `dataplane.rs:556`, causing simultaneous failover dials to overwrite each other's active `ActiveTcpSession`.

#### Proposed Solution
Enforce a per-source-IP (`/32` v4, `/64` v6) concurrent TCP handshake cap of `2`, emit `RejectReason::MalformedInitial` to `ctx.telemetry` on TLS/HTTP read timeouts, reduce `TCP_HANDSHAKE_TIMEOUT` to `3 s`, and apply the `local_key < peer_key` simultaneous-open tie-breaker in `install_tcp_session`.

---

### [CRYPTO-11] MEDIUM — Incomplete CRL Enforcement Scope & Missing CRL Gossip / Witness Freshness Binding

- **Severity:** Medium | **CWE:** CWE-299 (Improper Check for Certificate Revocation)
- **Locations:**
  - `crates/hopak-trust/src/state/enrol.rs:71-159` (`open_invites`, `verify_redemption`, `verify_enrolment`)
  - `crates/hopak-trust/src/state/roster.rs:178-209` (`Head::take`)
  - `crates/hopak-trust/src/state/record.rs:299-305` (`peer_standing`)
  - `crates/hopak-proto/proto/hopak/v1/inband.proto:76-83` (`Head`), `objects.proto:180-189` (`FreshnessStmt`)

#### Root Cause & Impact
`TrustState` consults `self.crl` only for member `wg_pub` / `identity_pub` (`peer_standing`) and spoke `wg_pub` (`spoke_standing`). It does **not** check `self.crl` against open `Invite` `cred_pub`/`wg_pub` during enrolment (`enrol.rs`), gateway `gw_pub` (`record.rs:299-305`), or lower-rank `Roster` signers (`roster.rs:188-208`). Furthermore, neither `InBand::Head` nor `FreshnessStmt` binds `crl_number`, allowing a compromised coordinator to withhold emergency CRLs indefinitely without tripping peer gossip or witness freshness alarms.

#### Proposed Solution
Check `self.crl` in `open_invites`, `verify_redemption`, `verify_enrolment`, `peer_standing` (`gw_pub`), and `Head::take` (for non-rank-0 signers); and include `crl_number` + `crl_hash` in `InBand::Head` and `FreshnessStmt` (enforcing `RevocationList::is_stale(now)` when CRL freshness is enabled).

---

### [CRYPTO-12] MEDIUM — Unbounded Future-Dated `FreshnessStmt` Permanently Satisfies Witness Quorum Slot & Poisons Monotonicity

- **Severity:** Medium | **CWE:** CWE-295 / CWE-347 (Improper Timestamp Bounds Verification)
- **Locations:**
  - `crates/hopak-trust/src/state/fresh.rs:126-182` (`apply_freshness_in`, `TrustState::freshness`)
  - `crates/hopak-proto/src/record.rs:434` (`FreshnessStmt::from_payload`)

#### Root Cause & Impact
`apply_freshness_in` accepts any `time > held.time` up to `u64::MAX` with no future-skew check, and `TrustState::freshness(now)` computes `now.secs_since(as_of).unwrap_or(0)`—clamping future timestamps to age `0`. A single witness statement signed with a jumped clock or compromised witness key at `time = u64::MAX` permanently satisfies one quorum slot for Roster `S` forever and blocks all subsequent honest statements from that witness via `FreshnessRejection::NotNewer`.

#### Proposed Solution
Reject `FreshnessStmt`s where `stmt.time().as_secs() > now.as_secs().saturating_add(MAX_FRESHNESS_FUTURE_SKEW_SECS)` (`300 s`) during live `apply_freshness` and exclude future-skewed statements in `TrustState::freshness(now)`.

---

### [CRYPTO-13] MEDIUM — Equal-Serial Rival Roster Hash-Grinding Overrides `policy_toml` & `FreshnessMode`, and Rank-1 `MAX_STEP` Jumps Evict Sync Bridges

- **Severity:** Medium | **CWE:** CWE-436 (Interpretation Conflict on Equivocated State)
- **Locations:**
  - `crates/hopak-trust/src/state/roster.rs:85, 111-141, 263-269, 321-331` (`MAX_BRIDGES`, `View::of`, `add_rival`, `drop_old_bridges`)
  - `crates/hopak-trust/src/state.rs:479` (`TrustState::roster`)

#### Root Cause & Impact
1. When two same-rank rival Rosters arrive at equal `Serial` (`RosterStep::Contested`), `View::of` intersects `members`, `spokes`, `invites`, and `authorities`, **but `TrustState::roster()` returns `&head.base`—whichever rival has the smaller `SHA-256` hash (`roster.rs:264`)**. A compromised `rank 1` key racing an honest `rank 1` update at serial `S` can grind `Roster.writer` in microseconds so `SHA256(R_evil) < SHA256(R_honest)`, forcing all nodes to compile `R_evil`'s `policy_toml` (e.g., allow-all) and `FreshnessMode::Off`/`Warn`.
2. A compromised `rank 1` key stepping `Serial` by `Serial::MAX_STEP` (`2^32`) 9 times (`roster.rs:321-331`) evicts older sync bridges past `MAX_BRIDGES = 8`, preventing offline nodes below the gap from verifying the roster chain via peer sync.

#### Proposed Solution
Expose `TrustState::is_contested(&self) -> bool`: when `!head.rivals.is_empty()` and rival `policy_toml` or `params` differ, fail closed in `hopak-core` (`Compiled::without_rules`, preserving only control/sync/emergency plane) and enforce the strictest `FreshnessMode` across all held rivals. Lower `Serial::MAX_STEP` for `rank > 0` signers (e.g., `1_024` for working keys vs. `1 << 32` for `rank 0` recovery).

---

### [CRYPTO-14] LOW — Missing `Zeroize` on `wire::SpokePsk`, Unzeroized `FrameDecoder` Slice, & `Clone`/`PartialEq` Derives on Secret Protobuf Carriers

- **Severity:** Low | **CWE:** CWE-226 (Sensitive Information in Resource Not Removed Before Reuse)
- **Locations:**
  - `crates/hopak-proto/src/wire.rs:186-234` (`SpokePsk`, `SpokePrepare`, `LocalJoin`)
  - `crates/hopak-proto/build.rs:24-28`
  - `crates/hopak-proto/src/frame.rs:155-162` (`FrameDecoder::next_frame`)

#### Root Cause & Proposed Solution
`wire::SpokePsk` (`wire.rs:186-194`) lacks `impl Drop` to `.zeroize()` its 32-byte `psk: Vec<u8>` (unlike `Token`, `LocalJoin`, and `SpokePrepare`), `prost_build` still derives `Clone, PartialEq, Eq` on `SpokePsk`/`SpokePrepare`/`LocalJoin` (`build.rs:24-28`), and `FrameDecoder::next_frame` leaves consumed secret IPC bytes unzeroized in `self.buf`. Add `impl Drop for SpokePsk`, wrap secret IPC messages without `Clone`/`PartialEq`, and zeroize `self.buf[4..4 + len]` on `next_frame` extraction (`Zeroizing<Vec<u8>>`).

---

### [CRYPTO-15] LOW — Non-Canonical DER Length Parsing, 3-Way Cert Serial Mismatch, Policy `check()` Member Reserved-Port Gap, `BytesSlabPool` Overflow, & `MacCidGenerator` 24-Bit Nonce

- **Severity:** Low | **CWE:** CWE-436 / CWE-770
- **Locations:**
  - `crates/hopak-quinn/src/certs.rs:612-615, 828, 865-894`
  - `crates/hopak-proto/src/crl.rs:123-125, 170-182`
  - `crates/hopak-policy/src/check.rs:28-35, 97-103`
  - `crates/hopak-quinn/src/slab.rs:112-119`, `crates/hopak-quinn/src/mux/cid.rs:19-57`

#### Root Cause & Proposed Solution
1. **DER & Serial canonicalization:** `read_der_tlv` (`certs.rs:865-894`) accepts non-minimal BER lengths (`0x81 0x05`), and serial leading-zero stripping differs across `encode_der_positive_int_bytes`, `extract_cert_serial`, and `hopak-proto`'s `CertSerial`. Enforce strict ITU-T X.690 §10.1 minimal DER lengths, normalize `CertSerial` to minimal positive big-endian bytes in both crates, and pre-scan `RevocationList` field 1 (`format`) before full Protobuf decode (`crl.rs:123`).
2. **Policy `check()` fidelity (`check.rs:28-35, 97-103`):** `closed()` masks reserved ports (`53`, `control_port`, `8766`, `sync_port`) only for `spoke -> member`, even though `inet hopak` drops TCP/UDP `53` between members too; mask mesh-wide port `53` (and unpermitted agent ports) in `check.rs`.
3. **`BytesSlabPool` & `MacCidGenerator`:** Fall back to exact-sized `Bytes::copy_from_slice` when all `max_slabs` in `BytesSlabPool::reserve` (`slab.rs:112-119`) have `refcount > 1` (preventing `256 KiB` slab-per-packet heap blowup when unreachable peers hold staged packets), and upgrade `MacCidGenerator` (`cid.rs:19-57`) from raw `SHA256` + 24-bit nonce to `HMAC-SHA256` over a 12-byte CID (`6B nonce + 6B MAC`).

---

## 3. Architectural Divergences vs. `DESIGN.md`

| ID | `DESIGN.md` Requirement | Current Implementation | Recommendation |
|---|---|---|---|
| **ARCH-01** | **Port Silence & Zero Member TCP Surface** (§5.8, §16.4, Row 144): Nothing leaves a tunnel port for unauthenticated probes; no listening HTTP/TCP surface on members. | `hopak-quinn/src/mux/tcp.rs:80-88, 554-610` & `certs.rs:67-70, 465`: Speaks TLS 1.3 with a self-signed P-256 cover cert (`2025-01-01..2049-12-31`, `Issuer == Subject`) and static `HTTP/1.1 404 Not Found`. | Keep TCP/443 listener strictly opt-in (`Disabled` by default on non-relay nodes), require real ACME/reverse-proxy cover TLS termination when facing active censors, or randomize/proxy cover responses rather than serving a static self-signed 25-year cert. |
| **ARCH-02** | **Pure CNSA 2.0 Suite** (§10.1, Row 143): `ML-KEM-1024` + `ML-DSA-87` + `TLS_AES_256_GCM_SHA384` only. | `hopak-quinn/src/settings.rs:64-121` & `mux/tcp.rs:464-505` permit `X25519MLKEM768`, `ML-DSA-65`, ECDSA P-256 cover TLS, and RFC 6455 `SHA-1` WebSocket accept digest. | Restrict production `QuinnSettings` to `MlKem1024` + `MlDsa87` (gating NIST Level 3 behind test-only helpers) and document outer cover-TLS as obfuscation-only rather than cryptographic protection. |
| **ARCH-03** | **Roster-Pinned `quic_spki_commit` over Parallel X.509 PKI** (§3.1, §10.4, Row 143). | `hopak-proto` `NodeRecord` omits `quic_spki_commit`, leaving `SelfIssued` on TOFU (`CRYPTO-02`) and introducing a parallel X.509 `OwnerCa` + DER CRL stack (`CRYPTO-04`). | Add `quic_spki_commit` to `NodeRecord` & `Spoke` so `SelfIssued` achieves full cryptographic binding via the existing Ed25519/PQC mesh trust root without X.509 CA operational complexity. |
