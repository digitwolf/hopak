# Control plane, identity, policy and security model

Research date: 2026-11-26. Tags: `[verified: URL]` = primary source fetched today; `[memory]` = training knowledge, not re-checked; `[unverified]` = could not be confirmed by the fact-check pass (see the log at the end); "inference" = my reasoning from verified facts. Assumed starting point: self-hosted, a handful of devices behind consumer NAT, one always-on Linux box plus optional VPS, later growth into a multi-tenant service. Scale-dependent findings say so.

Source shorthand used below: **TAILCFG** = https://raw.githubusercontent.com/tailscale/tailscale/main/tailcfg/tailcfg.go, **HS-CL** = https://raw.githubusercontent.com/juanfont/headscale/main/CHANGELOG.md, **HS-FAQ** = https://raw.githubusercontent.com/juanfont/headscale/main/docs/about/faq.md, **NB-PROTO** = https://raw.githubusercontent.com/netbirdio/netbird/main/shared/management/proto/management.proto, **CRATES** = https://crates.io/api/v1/crates/NAME (queried per crate).

## 0. Reference systems today

| Project | Latest release | Licence | Control-plane facts |
|---|---|---|---|
| Tailscale client | v1.104.7 (2026-11-12) with `CurrentCapabilityVersion = 148`; `main` is at 152 (capabilities 149-152 are unreleased) | BSD-3-Clause; coordination server closed | ts2021 protocol, Tailnet Lock |
| Headscale | v0.29.8 (2026-11-26) | BSD-3-Clause | Go; one tailnet per instance |
| NetBird | v0.83.2 (2026-11-20) | client BSD-3; `management/`, `signal/`, `relay/`, `combined/` AGPLv3 | Go, gRPC |
| innernet | v2.0.0 (2026-07-02) | MIT | Rust; `hyper 0.14`, `rusqlite 0.29` |
| Nebula | v1.12.0 (2026-10-29) | MIT | CA-signed host certificates, lighthouses |
| Rosenpass | v0.2.3 (2026-08-03) | MIT OR Apache-2.0 | Rust, liboqs |
| tailscale-rs | 0.7.1 (2026-11-06) | BSD-3-Clause | "work-in-progress" Rust client library, "no compatibility guarantees"; Linux, macOS (ARM64), Windows only; iOS, Android, Tailnet Lock and automatic key rotation listed as unsupported; MSRV 1.97 |
| defguard | v2.2.0 (2026-11-06) | AGPL-3.0 open core; `crates/defguard_core/src/enterprise` under a separate enterprise licence | Rust control plane: `axum` 0.8, `sqlx` 0.8 (PostgreSQL only), `tonic` 0.14, `openidconnect` 4; built-in OIDC provider and MFA. Gateway (hub) topology, not a mesh |
| Firezone | gateway-1.6.5 (2026-11-10) | Apache-2.0 (as detected by GitHub; per-directory terms not checked) | control plane in Elixir (`elixir/`), gateway, relay and clients in Rust (`rust/gateway`, `rust/relay`, `rust/headless-client`) |

Releases [verified: https://api.github.com/repos/juanfont/headscale/releases/latest] (same endpoint per repository); capability version on `main` [verified: TAILCFG] and in the release tag [verified: https://raw.githubusercontent.com/tailscale/tailscale/v1.104.7/tailcfg/tailcfg.go]; NetBird licence split [verified: https://raw.githubusercontent.com/netbirdio/netbird/main/LICENSE]; innernet dependencies [verified: https://raw.githubusercontent.com/tonarino/innernet/main/server/Cargo.toml]; tailscale-rs wording and platform list [verified: https://raw.githubusercontent.com/tailscale/tailscale-rs/main/README.md]; defguard [verified: https://raw.githubusercontent.com/DefGuard/defguard/main/LICENSE.md], [verified: https://raw.githubusercontent.com/DefGuard/defguard/main/Cargo.toml]; Firezone [verified: https://api.github.com/repos/firezone/firezone]. NetBird also has a v0.84.0-rc.1 pre-release (2026-11-23). NetBird's server code and defguard are AGPL, so neither can be borrowed for a permissive or closed service; defguard is still the closest existing Rust server to read for the `axum` + `sqlx` + `openidconnect` + `webauthn-rs` stack of section 7.

## 1. What a coordination server must do

- **Node registry and enrollment**: device keys, owner (user or tag), hostname, OS, last-seen, approval state.
- **Key distribution**: each node's WireGuard and discovery public keys, only to peers allowed to know them.
- **IPAM**: Tailscale clients accept only `100.64.0.0/10` and `fd7a:115c:a1e0::/48` or subnets; changing prefixes later is a stop-edit-restart procedure [verified: HS-FAQ]. innernet never reuses an address, so peers are disabled, not deleted [verified: https://raw.githubusercontent.com/tonarino/innernet/main/README.md].
- **Netmap computation and push**: Tailscale's `MapResponse` carries `Node`, `Peers`, `PeersChanged`, `PeersRemoved`, `PeersChangedPatch`, `OnlineChange`, `DNSConfig`, `DERPMap`, `PacketFilter(s)`, `SSHPolicy`, `TKAInfo`, `ControlTime` [verified: TAILCFG].
- **Policy compilation**, with tests gating each policy write.
- **Route approval**: `autoApprovers.routes` / `exitNode` apply only when a route is first advertised [verified: https://tailscale.com/kb/1337/policy-syntax].
- **Key expiry, device removal, audit log, admin API/UI**. NetBird separates activity events (`events.db`) from state (`store.db`) and the embedded IdP (`idp.db`) [verified: https://docs.netbird.io/selfhosted/troubleshooting/database].

Hard part: every item feeds the netmap, so each admin action is a fan-out event; Tailscale calls its server "a message bus" [verified: https://tailscale.com/blog/hypergrowth-isnt-always-easy].

## 2. Enrollment and identity

| Mechanism | Tailscale | Headscale | NetBird | innernet |
|---|---|---|---|---|
| Interactive login | IdP web login; `RegisterRequest.Followup` "waits until AuthURL is visited" (URL-based, not RFC 8628) | web auth approved with `headscale auth register --auth-id`, or OIDC (optional PKCE S256, `allowed_domains`, `allowed_groups`) | `GetDeviceAuthorizationFlow` (OAuth 2 device grant) and `GetPKCEAuthorizationFlow`; JWT in `LoginRequest.jwtToken` | none |
| Pre-auth keys | one-off, reusable, ephemeral, pre-approved, tagged; 1-90 days | pre-auth keys; 0.30 (unreleased) adds OAuth client secrets | setup keys: one-off/reusable, usage limit, expiry, auto-groups, ephemeral (removed after 10 min offline) | single-use invitation file with a temporary WireGuard keypair, replaced by the invitee's own key |
| Admin approval | device approval; pre-approved keys bypass it | default for web auth | "peer approval": Cloud Business plan or self-hosted Enterprise Commercial License only, not in the Community Edition | admin creates each peer |
| Hardware binding | P-256 attestation key (Secure Enclave, TPM, Android keystore) signs `"$UNIX_TIMESTAMP\|$NODE_KEY"`, since capability 130 | none found | "Certificate" posture check (0.81+); always fails on iOS/Android | none |
| SSO groups | SCIM (Google Workspace, Entra ID, Okta; Standard plan and above) | "OIDC groups cannot be used in ACLs" | IdP-Sync (SCIM push or API pull) needs cloud Team plan or Enterprise licence | n/a |

[verified: TAILCFG], [verified: https://tailscale.com/kb/1290/user-group-provisioning], [verified: https://docs.netbird.io/manage/peers/approve-peers], [verified: https://tailscale.com/kb/1085/auth-keys], [verified: https://tailscale.com/kb/1099/device-approval], [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/types/key/hardware_attestation.go], [verified: https://raw.githubusercontent.com/juanfont/headscale/main/docs/ref/registration.md], [verified: https://raw.githubusercontent.com/juanfont/headscale/main/docs/ref/oidc.md], [verified: https://raw.githubusercontent.com/juanfont/headscale/main/docs/about/features.md], [verified: NB-PROTO], [verified: https://docs.netbird.io/manage/peers/register-machines-using-setup-keys], [verified: https://docs.netbird.io/manage/access-control/posture-checks], [verified: https://docs.netbird.io/manage/team/idp-sync], [verified: https://blog.tonari.no/introducing-innernet].

Worth copying:

- Tagging removes user identity and disables key expiry by default [verified: https://tailscale.com/kb/1068/tags]: the server-versus-laptop split.
- Revoking or expiring an enrollment key does not disconnect devices enrolled with it, in NetBird and Tailscale alike [verified: setup-keys and auth-keys URLs above].
- Headscale 0.30 stores all credentials as SHA-256 digests of 256-bit server-generated secrets with typed prefixes (`hskey-api-`, `hskey-auth-`), replacing bcrypt [verified: HS-CL].
- NetBird's quickstart now embeds Dex instead of requiring an external IdP [verified: https://docs.netbird.io/selfhosted/selfhosted-quickstart]; its older Zitadel quickstart produced long-running issues (#1247, #2834) [verified: https://api.github.com/search/issues?q=repo:netbirdio/netbird].
- QR codes are established for carrying the login URL from a headless device to a phone: `tailscale up --qr` ("show QR code for login URLs", plus `--qr-format`) [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/cmd/tailscale/cli/up.go]; `netbird up --qr` / `netbird login --qr` ("show QR code for the SSO login URL (useful for headless machines without browser access)") [verified: https://raw.githubusercontent.com/netbirdio/netbird/main/client/cmd/root.go]; the Tailscale tvOS client against Headscale ("Scan the QR code and follow the login procedure") [verified: https://raw.githubusercontent.com/juanfont/headscale/main/docs/usage/connect/apple.md]. Tailnet Lock's "sign node" QR is iOS-only [verified: https://tailscale.com/kb/1226/tailnet-lock]. In all of these the QR holds a URL; none was found that carries a server key pin or a join secret, and none in innernet.

| Crate | Version (released) | Licence | Note |
|---|---|---|---|
| `openidconnect` | 4.1.0 (2026-10-31) | MIT | `Client::exchange_device_code`, `exchange_device_access_token` exist [verified: https://docs.rs/openidconnect/latest/openidconnect/struct.Client.html] |
| `oauth2` | 5.0.0 (2025-01-21) | MIT OR Apache-2.0 | no release in 22 months |
| `jsonwebtoken` | 12.0.0 (2026-11-13) | MIT | backend by feature `aws_lc_rs` or `rust_crypto` |
| `webauthn-rs` | 0.6.2 (2026-10-31) | MPL-2.0 | passkeys for admin login, not machine attestation |
| `tss-esapi` | 7.7.0 (2026-04-24); 8.0.0-alpha.4 (2026-10-09) is a pre-release | Apache-2.0 | TPM 2.0; links the C tpm2-tss libraries via pkg-config, or builds them with the `bundled` feature [verified: https://raw.githubusercontent.com/parallaxsecond/rust-tss-esapi/main/tss-esapi/README.md] |
| `appattest` | 0.1.1 (2026-03-11) | MIT | Apple App Attest verification; small, unvetted |

Versions [verified: CRATES].

What is hard: attestation proves a key is hardware-bound, not that the device is yours. WireGuard needs its X25519 private key in process memory while Secure Enclave/TPM keys are P-256, so hardware binding means a second key vouching for the node key. TPM-sealed state fails closed: after a TPM reset the client cannot start and must re-register. Tailscale turned state encryption on by default in 1.90.2 and made it opt-in again on Windows and Linux from 1.92.5 (`tailscaled --encrypt-state`, `EncryptState` policy); it stays default on Apple platforms (Keychain) and Android (EncryptedSharedPreferences) [verified: https://tailscale.com/kb/1596/secure-node-state-storage]. Inference: default-on TPM sealing was withdrawn on Linux and Windows after two minor release lines (reasons not researched), so plan it as opt-in there.

## 3. Key hierarchy and rotation

| Key (Tailscale) | Type | Purpose | Lifetime |
|---|---|---|---|
| Machine key | X25519 | Noise static key towards control | per install |
| Node key | X25519 | "WireGuard tunnels and communication with DERP servers" | until expiry/re-auth; default 180 days, configurable 1-180 |
| Disco key | X25519 | "peer-to-peer path discovery" | regenerated on each start |
| Tailnet Lock key (`NLKey`) | Ed25519 | signs node keys | long-lived |
| Hardware attestation key | ECDSA P-256 | binds node key to hardware | per device |

[verified: https://raw.githubusercontent.com/tailscale/tailscale/main/types/key/node.go] (and sibling `machine.go`, `disco.go`), [verified: https://tailscale.com/kb/1028/key-expiry], [verified: https://tailscale.com/blog/netmap-caching].

NetBird authenticates to management with the WireGuard key itself (`EncryptedMessage.wgPubKey`) [verified: NB-PROTO]; inference: rotating the tunnel key changes the identity. innernet treats `(IP, public key)` as immutable and peer-pinned [verified: innernet blog above]. Nebula's identity is a CA-signed certificate with `notBefore`/`notAfter` [verified: https://raw.githubusercontent.com/slackhq/nebula/master/cert/cert_v2.asn1].

**Rotation without dropping connectivity** is not solved by WireGuard: a peer is its static public key, so every peer must install the new key first. Tailscale sends `RegisterRequest{NodeKey, OldNodeKey}` and peers receive `PeersChangedPatch.Key` [verified: TAILCFG]; the gap is netmap propagation plus one handshake. Since capability 126 (2025-09-17) the "client uses seamless key renewal unless disabled by control" [verified: TAILCFG]; how it keeps tunnels up was not traced in the source. `private-key` is a per-interface setting in `wg set` [verified: https://git.zx2c4.com/wireguard-tools/plain/src/man/wg.8], so with kernel WireGuard make-before-break needs a second interface or userspace WireGuard. Forward secrecy already comes from WireGuard's ephemeral rekey [verified: https://www.wireguard.com/protocol/]; static rotation only bounds a stolen key's lifetime.

**Revocation latency**: connected peers learn through one stream message (`PeersRemoved`); offline peers keep the revoked key until they reconnect. Nebula is the worst case: `pki.blocklist` is not distributed by lighthouses and must reach every host through config management, with certificate expiry as backstop [verified: https://nebula.defined.net/docs/config/pki/].

**Coordinator down**: Tailscale says established connections keep working; node and ACL changes are blocked; a restarted client forgets its netmap and drops off; regional relay failover still needs control [verified: hypergrowth blog above]. The remedy is on-disk netmap caching (node attribute `cache-network-maps`). The blog of 2026-11-17 calls it opt-in ("requires an optional flag to activate as of this writing"), absent on iOS and Android, and states no maximum age [verified: netmap-caching blog above]. The source on `main` points beyond opt-in: capability 149 (2026-10-07, not yet in a release; v1.104.7 is at 148) is a "sentinel version to request the server send back [NodeAttrCacheNetworkMaps] set to enabled", and a `disable-cache-network-maps` attribute exists "to allow the policy document to override the default" [verified: TAILCFG], [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/tailcfg/nodecap/nodecap.go]; inference: default-on is being rolled out. The hard bound is key expiry: on expiry "connections to/from the given endpoint will stop working" [verified: https://tailscale.com/kb/1028/key-expiry]. With a home-hosted coordinator the cache is a requirement, and it needs a staleness limit because it also caches authorization.

## 4. Control protocol options

**ts2021 as built** [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/control/controlbase/handshake.go], [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/control/controlhttp/client.go], [verified: TAILCFG]:

- `Noise_IK_25519_ChaChaPoly_BLAKE2s`, prologue `"Tailscale Control Protocol v<N>"`, client static = machine key; frames up to 4096 bytes.
- HTTP upgrade at `/ts2021` carrying the first handshake message. Cleartext port 80 first, the same inside TLS on 443 as fallback, plus a server-pushed `ControlDialPlan`.
- HTTP/2 inside Noise: the client forces HTTP/2-only on the Noise connection (`tr.Protocols.SetUnencryptedHTTP2(true)`) [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/control/ts2021/client.go]; JSON bodies, optional zstd.
- `MapRequest.Stream=true`; resume with `MapSessionHandle` + `MapSessionSeq`; deltas via `PeersChangedPatch`; keep-alives.
- One integer capability version with 150+ documented steps; capability 147 adds `Retry-After` handling for 429/503.
- **Weak spot**: the server Noise key comes from `/key?v=` over ordinary TLS, which the source says "can be intercepted/MITM'ed by enterprise/corp proxies"; not pinned at enrollment. Nor is it stored: `persist.Persist` holds the node key, old node key, Tailnet Lock key and attestation key but no server key, and `direct.go` calls `loadServerPubKeys` whenever its in-memory `serverNoiseKey` is zero [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/types/persist/persist.go], [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/control/controlclient/direct.go]; inference: every process start trusts TLS again.

| Option | Server pinning | Client auth by device key | Proxies / captive networks | Resume, deltas, backpressure | Rust status |
|---|---|---|---|---|---|
| ts2021-compatible | TOFU via TLS | yes | good | yes; a moving target owned by Tailscale | `ts_control`, `ts_control_noise` 0.7.1, client side only [verified: https://raw.githubusercontent.com/tailscale/tailscale-rs/main/Cargo.toml] |
| gRPC + mTLS (`tonic` 0.14.9) | CA pin | client certificate: needs a CA and issuance | breaks under TLS interception and HTTP/1.1-only proxies | HTTP/2 flow control; resume is ours | repo moved to `grpc/grpc-rust`; master "preparing breaking changes" [verified: https://raw.githubusercontent.com/hyperium/tonic/master/README.md] |
| gRPC + message encryption (NetBird) | `GetServerKey` RPC, TOFU | WireGuard key; NaCl `box` with a random 24-byte nonce [verified: https://raw.githubusercontent.com/netbirdio/netbird/main/encryption/encryption.go] | needs HTTP/2 end to end | `NetworkMap.Serial`; `NetworkMapComponentsDelta` is all `reserved`, so no deltas yet [verified: NB-PROTO] | n/a (Go) |
| HTTPS + SSE or WebSocket (`axum` 0.8.9, `ws`) | TLS only | signed requests or bound tokens | best | SSE `Last-Event-ID` [verified: https://html.spec.whatwg.org/multipage/server-sent-events.html]; WebSocket lacks per-stream flow control | mature |
| Noise over TCP/WebSocket (`snow` 0.10.0) | key in join token | yes | good on 443 | all ours | "has not received any formal audit"; last release 2025-07-19, last repository commit 2026-03-25 [verified: https://raw.githubusercontent.com/mcginty/snow/main/README.md]. Has an `hfs` (hybrid forward secrecy) feature, but its only built-in KEM is round-3 Kyber-1024 (`pqclean_kyber1024`), not ML-KEM [verified: https://crates.io/api/v1/crates/snow/0.10.0]. `clatter` 2.3.0 (2026-08-30, MIT) is a Noise crate with post-quantum and hybrid handshakes over ML-KEM, also "has not received any formal audit" [verified: https://raw.githubusercontent.com/jmlepisto/clatter/main/README.md] |
| QUIC (`quinn` 0.11.12) | TLS | as TLS | UDP often blocked; TCP path still needed | best | `h3` 0.0.8, last release 2025-05-06 |

tailscale-rs avoids `snow`: `ts_noise` sits directly on `x25519-dalek`, `chacha20poly1305`, `blake2`, `hkdf` [verified: https://raw.githubusercontent.com/tailscale/tailscale-rs/main/crates/net/protocol/ts_noise/Cargo.toml].

**Schema**: `prost` 0.14.6 gives numbered fields and unknown-field tolerance. Headscale 0.30 removes its protobuf/gRPC/grpc-gateway stack for a plain HTTP API with OpenAPI 3.1 [verified: HS-CL]: evidence against gRPC on the admin side. Signed objects need canonical bytes; Tailscale's TKA uses CBOR with strict decoding (no duplicate keys, indefinite lengths or tags) [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/tka/tka.go]. `ciborium` 0.2.2 (Apache-2.0) has had no release since 2024-01-24; `minicbor` 2.3.1 (2026-10-18) is current but licensed BlueOak-1.0.0, not MIT/Apache, so a licence allow-list (`cargo-deny`) must name it explicitly [verified: CRATES].

## 5. The coordinator trust problem

A coordinator that hands out peer keys can insert a peer and read traffic; Tailscale's whitepaper says so of its own service [verified: https://tailscale.com/kb/1230/tailnet-lock-whitepaper].

**Tailnet Lock** [verified: whitepaper], [verified: https://tailscale.com/kb/1226/tailnet-lock], [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/tka/sig.go], [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/tka/aum.go]:

- Each node holds a Tailnet Key Authority: a hash chain of Authority Update Messages (`AUMAddKey`, `AUMRemoveKey`, `AUMUpdateKey`, `AUMCheckpoint`, `AUMNoOp`), each signed by a trusted Ed25519 key, hashed with BLAKE2s.
- Node keys carry a `NodeKeySignature`: `SigDirect` (trusted key signs node key), `SigRotation` (node re-signs its own new key via a nested signature and `WrappingPubkey`, so rotation needs no human), `SigCredential` (delegation to a throwaway keypair; `TailnetLockWrapPreauthKey` appends it and the throwaway private key to a pre-auth key) [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/ipn/ipnlocal/tailnet-lock.go]. Peers refuse unsigned keys.
- Forks resolve by summed key weight (`Votes`), then a branch with a removal, then lowest hash; `revoke-keys` forks deliberately.
- Ten disablement secrets, one suffices; nodes store an Argon2 derivative.
- **Costs**: at least two signing nodes, at most 20; Android cannot sign; incompatible with device approval; each new device needs a signature from a signing device; losing all secrets is unrecoverable; initial state is trust-on-first-use; denial of service is out of scope.
- **Chain growth is bounded by compaction, not unbounded**: clients run `Authority.Compact` with `tka.CompactionDefaults` (`MinChain: 24` AUMs, `MinAge` 14 days) "on every sync so that clients compact consistently", purging older AUMs behind an `AUMCheckpoint`; hard limits are 512 keys, 32 disablement values and 512 bytes of metadata per key [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/tka/limits.go], [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/tka/tailchonk.go], [verified: tailnet-lock.go URL above]. A signed chain therefore needs a checkpoint-and-purge rule that every client applies identically.

**Not covered (inference from the message layout)**: `PacketFilter`, `DNSConfig`, `DERPMap`, `SSHPolicy` and route approvals arrive as ordinary `MapResponse` fields, not TKA-signed objects. A compromised coordinator cannot add a machine but can widen access between legitimate ones, repoint DNS, or change SSH policy. None of the four systems has admin devices co-sign policy. Nebula is the structural alternative: groups sit in the CA-signed certificate and firewall rules in local config, so lighthouses can alter neither [verified: https://nebula.defined.net/docs/config/firewall/], at the price of no central policy and manual revocation.

**Adoption**: Headscale lacks it (issue #1307, open since 2023-04-02) [verified: https://api.github.com/repos/juanfont/headscale/issues/1307]; tailscale-rs lists it as unsupported [verified: https://raw.githubusercontent.com/tailscale/tailscale-rs/main/README.md]; `ts_tka` exists only as a crates.io name reservation (0.0.0-alpha0, 2026-01-06, description "placeholder") and is not in the workspace [verified: https://crates.io/api/v1/crates/ts_tka], [verified: tailscale-rs Cargo.toml]. NetBird: no equivalent found; its docs make no claim about a compromised management server [verified: https://docs.netbird.io/about-netbird/how-netbird-works].

**Other mitigations**: transparency logs make split views detectable (`akd` 0.13.0, `sigsum` 0.4.0, `ct-merkle` 0.3.0 [verified: CRATES]) and matter once we host other people's networks. Out-of-band verification (QR between trusted and new device) can double as the signing ceremony.

**Post-quantum**:

- WireGuard's only hook is the optional 32-byte pre-shared key in `Noise_IKpsk2` [verified: https://www.wireguard.com/protocol/].
- Tailscale's docs (last validated 2025-05-02) say: not post-quantum secure, no PSKs, automatic PSK provisioning intended [verified: https://tailscale.com/docs/concepts/post-quantum-cryptography]. The source has moved on, and not through PSKs: capability 152 (2026-11-17) is "Client supports hybrid post-quantum handshakes", from a commit referencing a private issue [verified: TAILCFG], [verified: https://api.github.com/repos/tailscale/tailscale/commits/f4336907aa]. This is on `main` only: the latest release v1.104.7 is at capability 148 and its `wgengine/wgcfg/config.go` has no hybrid setting [verified: https://raw.githubusercontent.com/tailscale/tailscale/v1.104.7/tailcfg/tailcfg.go], [verified: https://raw.githubusercontent.com/tailscale/tailscale/v1.104.7/wgengine/wgcfg/config.go].
- **The mechanism is public** in Tailscale's wireguard-go fork (default branch `tailscale`): a second handshake, `HybridNoiseConstruction = "Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s"`, next to the standard `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`. It is the Noise hybrid-forward-secrecy (`hfs`) extension with an ephemeral ML-KEM-768 key (Go `crypto/mlkem`) sent encrypted inside the handshake: initiation grows from 148 to 148 + 1184 + 16 = 1348 bytes, response from 92 to 92 + 1088 + 16 = 1196 bytes. Added 2026-10-15 for "hybrid forward secrecy, protecting past traffic from a future quantum computer able to break X25519" [verified: https://raw.githubusercontent.com/tailscale/wireguard-go/tailscale/device/noise-protocol.go], [verified: https://api.github.com/repos/tailscale/wireguard-go/commits/9d8961514f].
- It is selected per peer: `peer.Cap() >= 152 && !peer.HasCap(nodecap.DisableHybridHandshakes)`, carried as `wgcfg.PeerConfig.Hybrid`. `disable-hybrid-handshakes` is "a temporary panic disable attribute" that "will eventually be deleted to remove the control server's ability to downgrade hybrid handshakes" [verified: commit f4336907aa above], [verified: nodecap.go URL above]. The fork also sets a retry bit (bit 31 of the cleartext type field, hybrid handshakes only) so that "clients can use this to route retried handshake packets over more reliable but costlier data paths" [verified: https://api.github.com/repos/tailscale/wireguard-go/commits/370747cf80].
- Inference: this design needs no KEM key in the node record and no PSK distribution, only a per-peer capability. Static authentication stays X25519, so it answers harvest-now-decrypt-later, not an attacker with a quantum computer at handshake time. It cannot run on kernel WireGuard or an unmodified userspace implementation, and a 1348-byte initiation plus UDP/IP headers exceeds the 1280-byte IPv6 minimum MTU, which is presumably why retries can be steered to a relay.
- Rosenpass: Classic McEliece 460896 static keys (public key 524,160 bytes, exchanged out of band), Kyber-512 ephemeral, new PSK every two minutes [verified: https://raw.githubusercontent.com/rosenpass/rosenpass/main/papers/whitepaper.md].
- NetBird deprecated its Rosenpass integration on 2026-10-27, without public rationale [verified: https://github.com/netbirdio/netbird/pull/8372].
- Mullvad exchanges a PSK via Classic McEliece plus ML-KEM, default on desktop, not mobile, as of January 2025 [verified: https://mullvad.net/en/blog/quantum-resistant-tunnels-are-now-the-default-on-desktop].
- Inference: a coordinator-generated PSK gives nothing against a compromised coordinator and is quantum-safe only if the control channel is (`rustls` 0.23.46 enables `prefer-post-quantum` by default [verified: https://crates.io/api/v1/crates/rustls/0.23.46]). Pairwise KEM between peers, with KEM public keys in device-signed node records, avoids both; so does Tailscale's ephemeral KEM inside the handshake. Rust building blocks: `ml-kem` 0.3.4 and `x-wing` 0.1.1 (RustCrypto; both READMEs say the implementation "has never been independently audited", and `x-wing` tracks draft 06 of an unfinished RFC) [verified: CRATES], [verified: https://raw.githubusercontent.com/RustCrypto/KEMs/master/ml-kem/README.md], [verified: https://raw.githubusercontent.com/RustCrypto/KEMs/master/x-wing/README.md]; `aws-lc-rs` 1.19.0, already the default `rustls` backend, exposes `kem::ML_KEM_512/768/1024` [verified: https://docs.rs/aws-lc-rs/latest/aws_lc_rs/kem/index.html]; `libcrux-ml-kem` 0.0.12 (2026-11-19, Apache-2.0) [verified: CRATES].
- Harvest-now-decrypt-later: recorded WireGuard traffic falls to a future X25519 break. Modest risk for a home network, but adding fields later costs a protocol step on every client.

## 6. Policy model and enforcement

| System | Subjects | Rule form | Enforcement |
|---|---|---|---|
| Tailscale | users, `group:`, `tag:`, autogroups (`self`, `member`, `tagged`, `internet`, `admin`, `danger-all` …), `hosts`, `ipsets` | HuJSON; `grants` {`src`,`dst`,`ip`,`app`,`via`,`srcPosture`} preferred over "legacy ACLs"; `ssh`, `nodeAttrs`, `postures`, `autoApprovers`, `tests`, `sshTests` | netmap trimming plus `FilterRule{SrcIPs,DstPorts,IPProto,CapGrant}` per node |
| Headscale | same file; grants and `tests` since 0.29.0 (tests beta) | same | same clients |
| NetBird | peers in groups (built-in `All`) | allow-only policies, source group to destination group, protocol/ports, uni- or bidirectional, optional posture checks; default allow-all until deleted | `NetworkMap.FirewallRules`; client backends `nftables`, `iptables`, `uspfilter` |
| innernet | CIDR tree; one CIDR per peer | CIDR "associations" | distribution only; finer control is the operator's firewall |
| Nebula | name, groups, CIDR, CA | local allow-only rules, default deny | per-host firewall with conntrack |

[verified: https://tailscale.com/kb/1324/grants], [verified: policy-syntax URL above], [verified: HS-CL], [verified: https://docs.netbird.io/manage/access-control/manage-network-access], [verified: https://api.github.com/repos/netbirdio/netbird/contents/client/firewall], [verified: innernet README], [verified: Nebula firewall URL above].

**Why two enforcement points.** Netmap filtering gives least knowledge and small maps, but a WireGuard peer entry only says "this key may source these IPs": no ports, protocol or direction. A one-way rule still needs both ends as peers of each other [verified: HS-FAQ], [verified: https://tailscale.com/docs/concepts/device-visibility]. Port and direction therefore live in a packet filter on the destination, the only place a compromised source cannot bypass. Tailscale's is in-process (`wgengine/filter`, "a stateful packet filter") [verified: https://raw.githubusercontent.com/tailscale/tailscale/main/wgengine/filter/filter.go]. With kernel WireGuard it must be nftables: `nftables` 0.6.3 (drives `nft` JSON, last release 2025-08-15), `nftnl` 0.9.4 (MIT/Apache), `rustables` 0.9.0 (**GPL-3.0-or-later**) [verified: CRATES]. Hard parts: coexisting with Docker/firewalld/ufw rulesets and atomic replacement. Elsewhere only an in-process filter exists, so it is the common denominator; `ts_packetfilter` is a Rust example [verified: tailscale-rs Cargo.toml].

**Posture**: Tailscale checks `srcPosture` on the source only; NetBird re-evaluates when peers report changed metadata [verified: grants and posture-checks URLs above]. Self-reported posture is only advisory.

**Testing and dry-run**: Tailscale runs `tests` on every change and rejects failures. Headscale adds `headscale policy check`; an invalid stored policy prevents startup and needs `--bypass-server-and-access-database-directly` to repair, whereas a stored policy whose `tests` merely fail at boot (for example after a user was deleted) "logs a warning and the server keeps running" [verified: HS-CL], [verified: HS-FAQ]. Headscale matched semantics by generating cases against the Tailscale service (#3036) and flags `autogroup:self` as very expensive to compile.

**Rust policy engines** (the five systems above each define their own rule format): `cedar-policy` 4.15.0 (2026-11-16, Apache-2.0) and `regorus` 0.15.0 (2026-11-09, a Rego interpreter; MIT AND Apache-2.0 AND BSD-3-Clause) [verified: CRATES]. Inference: both answer "may A do X to B" per request, while a mesh needs the inverse, an enumerated peer set and filter rules per node, so they fit admin-API authorization better than netmap compilation.

## 7. Server implementation in Rust

| Concern | Candidates (version, release date) | Notes |
|---|---|---|
| HTTP | `axum` 0.8.9 (2026-04-14), `hyper` 1.13.0, `tower` 0.5.3, `tower-http` 0.7.1 | `ws` feature; SSE built in (`axum::response::sse`) [verified: https://docs.rs/axum/latest/axum/response/sse/index.html] |
| gRPC | `tonic` 0.14.9, `prost` 0.14.6 | upstream breaking changes announced |
| SQL | `sqlx` 0.9.1 (MSRV 1.94; `migrate`, `PgListener`), `diesel` 2.4.0, `sea-orm` 2.0.4, `rusqlite` 0.43.0, `refinery` 0.10.0 | innernet uses plain `rusqlite` |
| Rate limiting | `governor` 0.10.4, `tower_governor` 0.8.0 | |
| Observability | `metrics` 0.24.6, `opentelemetry` 0.33.1 | |
| Admin API docs | `utoipa` 6.0.0 | OpenAPI |
| Secrets | `secrecy` 0.10.3, `zeroize` 1.9.2, `argon2` 0.6.0 | |
| Supply chain | `cargo-deny` 0.22.1, `cargo-vet` 0.10.3, `cargo-auditable` 0.7.8, `tough` 0.24.0 (TUF) | |

All [verified: CRATES].

**SQLite or Postgres.** Headscale recommends SQLite and calls PostgreSQL "maintenance mode" [verified: HS-FAQ]. NetBird removed MySQL in v0.82.0 and migrates those users to PostgreSQL [verified: https://docs.netbird.io/selfhosted/migration/mysql-to-postgresql]. Tailscale's control plane went JSON file, etcd, then SQLite replicated with Litestream to S3, rejecting MySQL/PostgreSQL to avoid running live replication; two attached databases deadlocked until writes used `BEGIN IMMEDIATE` [verified: https://tailscale.com/blog/database-for-2022]. Litestream is at v0.5.18 (2026-11-03) and maintained [verified: https://api.github.com/repos/benbjohnson/litestream/releases/latest]; it is "asynchronous replication" for disaster recovery to "a single replica destination", and the page describes no failover [verified: https://litestream.io/how-it-works/]; inference: the last commits before a crash can be lost. For our starting point SQLite has the precedent.

**Scaling shape.** Tailscale ran one server past a million connected nodes before sharding; each tailnet lives on one coordination server at a time and can live-migrate [verified: hypergrowth blog]: shard-per-tenant, not stateless servers over one database. Headscale is one tailnet per instance [verified: HS-FAQ]. No public per-connection memory figures found.

**Netmap fan-out is where naive servers fail.** In Headscale any change recomputes the "world map" for every node; with many moving nodes the queue "will grow to a point where Headscale never will be able to catch up" [verified: HS-FAQ]. It added an in-memory `NodeStore` in 0.27.0. Issue #1656 is historical evidence, not current behaviour: filed 2023-12-16 against 0.23-alpha2, closed as completed 2024-05-24; a ~550-node instance stopped accepting connections near 500 nodes, while 0.22.3 served the same fleet at about 30 cores of CPU [verified: https://api.github.com/repos/juanfont/headscale/issues/1656]. NetBird is moving computation to the client: `NetworkMapEnvelope` ships peers, groups and policies and "the client runs Calculate() locally" [verified: NB-PROTO]; inference: less server CPU, but policy data reaches clients and policy semantics join the client compatibility contract.

**HA.** Tunnels survive a coordinator outage, so small deployments need restore-in-minutes, not failover. The server's own keys must be backed up or every device re-enrolls (inference).

**Admin API, limits, UI.** Headscale 0.30 adds OAuth client-credentials with scopes while "admin API keys remain all-access", and mirrors Tailscale's API so the Terraform provider and Kubernetes operator work unchanged [verified: HS-CL]. It caps pending registrations (default 1024) and answers 503 with `Retry-After` beyond that [verified: registration.md URL above]. NetBird ships its dashboard as a separate container [verified: quickstart URL above]; Headscale "doesn't provide a built-in web interface" and lists community ones [verified: https://raw.githubusercontent.com/juanfont/headscale/main/docs/ref/integration/web-ui.md].

## 8. Threat model

| Adversary | Best existing guarantee | Residual |
|---|---|---|
| Network attacker | WireGuard end to end; Noise control channel | metadata; blocking |
| Malicious peer | netmap trimming plus destination filter | everything policy allows; relayed-path DoS |
| Stolen device | key expiry, removal pushed to online peers, TPM/Keychain-sealed state (opt-in on Linux and Windows, section 2), hardware attestation | window until removal; offline peers; no expiry on tagged nodes |
| Compromised relay | payload stays WireGuard-encrypted | traffic analysis, drop |
| Compromised coordinator | Tailnet Lock: cannot add nodes. Nebula: cannot forge identity or groups | policy, DNS, routes, SSH policy, DoS (section 5) |
| Malicious admin | audit log; SSH `check` re-authentication | the admin is the policy authority everywhere |
| Supply chain | Headscale 0.29.7 was a security release for scanner findings, paired with Tailscale SSH fixes that required client upgrades [verified: HS-CL] | auto-update channels are an attack path too |

## 9. Operational lessons

**Headscale** [verified: https://raw.githubusercontent.com/juanfont/headscale/main/docs/setup/upgrade.md], [verified: HS-CL], [verified: https://api.github.com/search/issues?q=repo:juanfont/headscale]:

- Upgrades go one minor version at a time; migrations run at startup. 0.27.0 repaired schemas damaged by unenforced SQLite foreign keys and inconsistent GORM AutoMigrate.
- #2373: an auto-updated container hit "Migration failed: foreign key constraints violated" and crash-looped.
- Reverse proxies: #56 and #3346 (`/machine/map: unexpected EOF` after an upgrade); maintainers "don't use reverse proxies".
- Client compatibility: last 10 client releases; minimum v1.80.0 in 0.29, v1.84.0 in 0.30.
- Key surprises: #2830 "unsolicited node logout" after an upgrade; 0.32 will drop bcrypt and legacy key formats, so unused keys die silently.
- OIDC is the most-commented bug class (#1916 Authentik, #2333 usernames, #2475 Google).

**NetBird**:

- Documented failures: failed schema migration, skipped intermediate versions, SQLite corruption after power loss [verified: database troubleshooting URL above].
- SSO peers expire after 24 hours by default; setup-key peers never do [verified: https://docs.netbird.io/manage/settings/enforce-periodic-user-authentication].
- DNS is the long tail: #4364 "DNS not working on iOS", open since 2025-08, 56 comments.
- The peer-network-range posture check needs the real client IP, so reverse proxies must forward it [verified: posture-checks URL above].

**Clock skew**: Tailscale sends `ControlTime` in map responses and timestamps registration and attestation signatures against replay [verified: TAILCFG]. WireGuard's first message relies on a timestamp, and an initiator whose clock is tampered with can be locked out of handshakes [verified: Rosenpass whitepaper above]; inference: devices without a battery-backed clock are exposed.

## Recommendations for our design

1. **Decide Tailscale wire compatibility first.** It buys official iOS/Android/macOS/Windows clients (Headscale proves it) but means chasing a protocol that changes monthly, with Tailnet Lock implemented by no third party. With capability 152 (on `main`, not yet in a stable release) the chase reaches the data plane: clients will use a non-standard `IKhfs` WireGuard handshake with peers that advertise it, so a compatible node on kernel WireGuard or an unmodified userspace implementation must advertise a lower capability and stays classical. tailscale-rs does not shorten the road: no iOS or Android, "no compatibility guarantees", and no hybrid-handshake code found in it. An own protocol means own mobile clients.
2. **Separate device identity key, WireGuard node key and discovery key from the first schema.** Rotation, hardware binding and signed node records depend on it; NetBird's single key shows what is lost.
3. **Put a signed authority chain in the data model from v1, even if enforcement starts optional.** Headscale has not retrofitted Tailnet Lock in three years. For a single owner the ceremony is small: always-on box and phone as signers, printed recovery secrets. Consider signing policy too. Specify checkpoints and compaction with the chain format, not later: Tailscale's clients all apply the same rule (keep 24 AUMs and 14 days) so that their stores stay bounded and consistent.
4. **Pin the coordinator's static key in the join token or QR code**, and run an inner Noise IK handshake keyed by the device identity key over 443. This meets pinning, device-key auth and proxy traversal together; mTLS fails the last, QUIC is an optimisation. Store the pinned key with the node state: Tailscale neither pins nor stores its control key and re-fetches it over TLS at every start. A QR code is already the accepted way to move a login URL to a phone (`tailscale up --qr`, `netbird up --qr`); carrying a key pin in it has no precedent in the systems studied, so the token format is ours to define and review.
5. **Copy ts2021's stream semantics, not its encoding**: integer capability version, snapshot plus typed deltas, session handle plus sequence for resume, server time, `Retry-After`. Keep one latest-wins slot per node, never a queue.
6. **Enforce policy twice** (peer visibility and a default-deny destination filter), in-process filter as portable baseline, nftables for kernel WireGuard. Compile policy as a pure function with in-file tests and a reachability diff before apply.
7. **SQLite plus in-memory state plus Litestream-style backup, a tenant key on every row, a storage trait.** Grow by shard-per-tenant. Explicit SQL migrations, automatic pre-migration backup, tested multi-version jumps.
8. **Persist the last verified netmap on every client with an explicit maximum age.** A home-hosted coordinator will be down regularly. Tailscale's cache is opt-in in released clients, its `main` branch prepares default-on, and no maximum age is documented, so the staleness bound has no reference value to copy.
9. **Enrollment**: OIDC device flow (`openidconnect`) for headless machines; single-use, short-lived, tag-scoped join tokens stored as hashes; built-in local accounts with passkeys so no external IdP is required.
10. **Post-quantum: pick between two shapes before freezing the node record, ship classical first.** (a) Tailscale's shape: an ephemeral ML-KEM-768 inside a modified WireGuard handshake (`IKhfs`). It needs only a per-peer handshake capability in the node record, but requires a userspace WireGuard we control on every platform (no kernel WireGuard) and tolerating 1348-byte handshake packets. (b) A per-pair PSK that the two peers derive from KEM public keys in device-signed node records, which keeps stock and kernel WireGuard. Reserving a per-peer handshake-suite capability, an optional KEM public key and a PSK slot covers both. Never let the coordinator generate PSKs, and never leave it a permanent downgrade switch (Tailscale plans to delete its own). Rosenpass as-is fits poorly: 524 KB static keys, an extra UDP flow per peer, and NetBird is deprecating it. Treat `ml-kem`, `x-wing` and `clatter` as unaudited; `aws-lc-rs` ML-KEM is already in the tree through `rustls`.

## Open questions / risks

- Tailscale's hybrid post-quantum handshake exists as code in its wireguard-go fork but has no public specification or user documentation. It does alter the WireGuard handshake, it is about six weeks old, it has not shipped in a stable client (v1.104.7 is at capability 148), and its control-side kill switch is slated for removal, so compatible implementations face a moving target in the data plane and the wire format may still change before release. A code search of tailscale-rs for `mlkem` and "hybrid handshake" found nothing outside `Cargo.lock` [verified: GitHub code search, 2026-11-26]. Not analysed: the security of the `IKhfs+psk2` construction itself. Why NetBird deprecated Rosenpass is not public (the PR says "agreed in the internal engineering sync on 2026-10-26; no public issue").
- No public numbers for memory per long-lived control connection; must be measured.
- Settled by the fact-check: Tailscale does not persist the control Noise key (section 4), and on key expiry "connections to/from the given endpoint will stop working" (section 3). Still not measured: how quickly peers enforce an expiry, and how seamless key renewal (capability 126) keeps tunnels up.
- Android Key Attestation and Apple App Attest verification in Rust rest on small or missing crates.
- `snow` is unaudited; a hand-rolled Noise IK needs its own review. The post-quantum crates are no better: `ml-kem`, `x-wing` and `clatter` all state that they have had no independent audit. `oauth2` and `ciborium` have long release gaps; `secrecy` 0.10.3 dates from 2024-10-09 [verified: CRATES]; `minicbor` is BlueOak-1.0.0.
- Admin-device signing of policy has no prior art among the systems studied.
- A netmap cache trades availability against revocation latency; the maximum age is a product decision.
- Headscale calls running the coordinator on a machine that is also in the tailnet "not supported" (subnet router, relay and DNS conflicts) [verified: HS-FAQ], yet our starting point puts it on the always-on home box.
- Multi-tenant address space: overlapping per-tenant CGNAT ranges are simple but block cross-tenant sharing; Tailscale's choice was not verified.
- NetBird self-hosted HA: not checked. NetBird's admin approval of peers exists but only in paid editions (section 2), so the open-source code is no reference for it.
- Default-on hardware-sealed state has been rolled back once already: Tailscale enabled TPM state encryption by default in 1.90.2 and returned it to opt-in on Linux and Windows in 1.92.5 (section 2). The reasons were not researched.

## Fact-check log (2026-11-26)

Independent re-verification against primary sources fetched on 2026-11-26. About 100 individual facts were re-checked (roughly 45 of them crate versions); every crate version, release date and licence in sections 0, 2, 4, 5, 6 and 7 was re-queried on crates.io or the GitHub releases API and matched except where listed.

Corrections:

1. **Tailscale hybrid post-quantum handshake**: "Mechanism: not public" was wrong. The implementation is public in `tailscale/wireguard-go` (branch `tailscale`): `Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s`, ephemeral ML-KEM-768, 1348/1196-byte handshake messages, per-peer selection at capability 152, temporary `disable-hybrid-handshakes` attribute. Section 5, recommendations 1 and 10 and the first open question were rewritten.
2. **Capability version of the released client**: the table gave v1.104.7 `CurrentCapabilityVersion = 152`. The v1.104.7 tag is at 148; 152 is `main`. Capabilities 149 (netmap-cache sentinel) to 152 (hybrid handshakes) are therefore unreleased. Section 0, sections 3 and 5 and recommendations 1 and 8 now say so.
3. **Tailnet Lock chain growth**: "the chain grows without bound" was wrong. Clients compact on every sync (`tka.CompactionDefaults`: 24 AUMs, 14 days). Section 5 corrected, recommendation 3 extended.
4. **QR codes**: "the only verified use is Tailnet Lock's sign-node QR" and "no documented QR join flow found in Headscale, NetBird" were wrong. `tailscale up --qr`, `netbird up --qr` / `netbird login --qr` and the tvOS login flow against Headscale all show the login URL as a QR code. Section 2 corrected, recommendation 4 extended.
5. **tailscale-rs**: the quoted status "preview, experimental" is not in the README; it says "work-in-progress" with "no compatibility guarantees", supports Linux, macOS and Windows only, and lists iOS, Android, Tailnet Lock and automatic key rotation as unsupported. `ts_tka` is a crates.io name reservation, not a workspace crate, and is not mentioned in the README.
6. **`tss-esapi`**: 7.7.0 was released 2026-04-24, not 2026-10-09; the later date belongs to the pre-release 8.0.0-alpha.4.
7. **NetBird admin approval**: was "not checked". Peer approval exists, limited to the Cloud Business plan and the self-hosted Enterprise Commercial License.
8. **Netmap caching**: "opt-in" matches the blog of 2026-11-17 and released clients, but `main` prepares default-on (capability 149 sentinel; `disable-cache-network-maps` "to override the default").
9. **Headscale #1656**: was cited as present-day scaling evidence; it is a closed 2023 report against 0.23-alpha2. Dated and qualified.
10. **Open question closed**: Tailscale does not persist the control Noise key; key expiry stops connections according to the key-expiry page.
11. **TPM-sealed state**: added that Tailscale made it opt-in again on Linux and Windows from 1.92.5; threat-model row qualified.
12. **Litestream**: the v0.5.18 claim was cited to litestream.io, which only shows "v0.5.x"; re-cited to the releases API.

`[memory]` tags upgraded to `[verified]` after checking: Tailscale SCIM, `tss-esapi` linking tpm2-tss, HTTP/2 inside Noise, one private key per kernel WireGuard interface, NetBird's NaCl `box`, `SigCredential` for pre-signed auth keys, SSE `Last-Event-ID`, axum SSE, Litestream being asynchronous, Headscale having no built-in UI.

Omissions added:

- **defguard** (Rust, AGPL-3.0 open core, v2.2.0): a shipping Rust control plane on the `axum`/`sqlx`/`openidconnect`/`webauthn-rs` stack that the report recommends but had no Rust precedent for; and **Firezone** (Elixir control plane, Rust gateway/relay/clients) as a further reference system (section 0). Neither was studied beyond licence, release and dependency manifest.
- **Unaudited post-quantum crates**: `ml-kem` and `x-wing` carry "never been independently audited" warnings; alternatives `aws-lc-rs` (ML-KEM-512/768/1024) and `libcrux-ml-kem` added (section 5).
- **Noise with hybrid forward secrecy in Rust**: `snow`'s `hfs` feature (Kyber-1024 only) and `clatter` 2.3.0 (section 4).
- **Rust policy engines**: `cedar-policy` 4.15.0, `regorus` 0.15.0 (section 6).
- **`minicbor` licence** is BlueOak-1.0.0 (section 4).
- **Seamless key renewal** (capability 126) in the rotation discussion (section 3).

Checked and left unchanged (confirmed): all release versions and dates in section 0; `CurrentCapabilityVersion = 152` on `main`; capability log entries 126, 130, 147, 149 and 152; ts2021 constants (`Noise_IK_25519_ChaChaPoly_BLAKE2s`, 4096-byte frames, port 80 then 443, `/key?v=` MITM comment); key types; AUM and signature kinds; Tailnet Lock limits (ten disablement secrets, 2 to 20 signing nodes, no Android signing, exclusive with device approval); Headscale 0.30 changelog items; Headscale FAQ quotes; NetBird licence split, `management.proto` messages, Rosenpass deprecation (PR #8372, merged 2026-10-27), MySQL removal in v0.82.0, 24-hour SSO expiry, 10-minute ephemeral removal; Rosenpass parameters; Mullvad post; `rustls` 0.23.46 `prefer-post-quantum` default; tonic repository move and README note; `snow` audit warning; innernet dependencies; Tailscale key expiry (180 days, 1-180) and auth-key expiry (1-90 days); the hypergrowth and database blog statements; Nebula blocklist distribution.

Not re-checked: NetBird `events.db`/`store.db`/`idp.db` layout, NetBird default allow-all policy, Tailscale device-visibility page, Nebula firewall page, the Headscale and NetBird issue-search aggregates ("most-commented bug class"), `opentelemetry`/`metrics`/`governor` beyond version numbers. Treat those as [unverified] by this pass.
