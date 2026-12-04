# Spike S7: Side-by-Side Post-Quantum `QuinnBackend` vs. Classical WireGuard

Head-to-head empirical benchmark comparing Hopak's classical WireGuard dataplane (`gotatun` 0.10.3 `Noise_IKpsk2`, `X25519` + `ChaCha20-Poly1305`) against [`hopak-quinn`](../../crates/hopak-quinn) (`quinn` 0.11 + `rustls` 0.23 + `aws-lc-rs` 1.18 over real OS UDP sockets) across all supported certificate and post-quantum modes (`designs/quinn-pqc-backend.md` section 10).

## Configurations Compared

1. **WireGuard (`gotatun` 0.10.3):** `Noise_IKpsk2` (`X25519` + 256-bit PSK + `ChaCha20-Poly1305`).
2. **`QuinnBackend` (`SelfIssued` Hybrid):** Deterministic node-issued X.509 v3 cert (`ML-DSA-65`) + `X25519MLKEM768` + `TLS_AES_256_GCM_SHA384`, `Unconstrained` tunnel congestion controller.
3. **`QuinnBackend` (`SelfIssued` CNSA 2.0):** Deterministic node-issued X.509 v3 cert (`ML-DSA-87`) + pure `MLKEM1024` + `TLS_AES_256_GCM_SHA384`, `Unconstrained` tunnel congestion controller.
4. **`QuinnBackend` (`OwnerCa` CNSA 2.0, `Unconstrained`):** Offline Owner `ML-DSA-87` Root CA signing participant X.509 v3 leaf certs (`webpki` chain validation + live `PeerTable` membership) + pure `MLKEM1024` + `TLS_AES_256_GCM_SHA384`, `Unconstrained` controller.
5. **`QuinnBackend` (`OwnerCa` CNSA 2.0, `BBR`):** Same CNSA 2.0 `OwnerCa` mTLS stack with `quinn-proto`'s `Bbr` congestion controller.

## Running

Runs as an unprivileged user without `sudo`, `/dev/net/tun`, or host firewall changes:

```sh
cargo run --offline --release --manifest-path spikes/s7-quinn-vs-wg/Cargo.toml
```

Findings and raw JSON output are recorded in [`RESULTS.md`](RESULTS.md).
