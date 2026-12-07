# Hopak: architecture overview

For a principal engineer reviewing the design. Written 2026-11-29 from `DESIGN.md` (the source of truth; "§6.4" means its section 6.4), `README.md`, `ISSUES.md`, `tools/status.toml` and the code. Claims are marked **verified** (with how) or **assumed** (with the spike that settles them). Where code and design differ, the text says so. Addresses are the design's examples or documentation ranges.

## 1. What it is, and the requirements

Hopak is a self-hosted post-quantum mesh VPN for a few devices of one owner, built so that it can later become a hosted service. Since `DESIGN.md` row 173, the primary default data plane across Linux (`hopakd`), iOS, and Android is **CNSA 2.0 Post-Quantum QUIC + X.509 `ML-DSA-87` certificate-based mTLS** (`hopak-quinn`, UDP `51822` mesh / `51823` gateway, with automatic TCP/443 TLS 1.3 fallback). **WireGuard** (`hopak-kernel` on Linux, `gotatun` on mobile, UDP `51821`/`51820`) remains compiled in by default (`protocols = both`) as the selectable fallback and stock WireGuard app compatibility path (R2). A coordinator, `hopak-coord`, stores and forwards signed objects and holds no authority. The owner's authority key signs one small document, the roster; every node compiles its own peers and filter from it.

Requirements, in the owner's priority order (§1.1):

- **R1.** iOS, Android, and Linux devices in one mesh.
- **R2.** The stock WireGuard iOS app can connect for testing, before and independently of a custom app, as a plain spoke of a reachable gateway (using the WireGuard fallback backend on `hpk-gw0`).
- **R3.** Coordinator, agent and shared core are Rust. Post-quantum QUIC with CNSA 2.0 (`ML-KEM-1024` + `ML-DSA-87`) and X.509 certificate-based mTLS (`hopak-quinn`) is the primary default data plane (§5.8, §10.4, row 173); WireGuard remains compiled in as the selectable fallback and for stock-app spoke compatibility (R2).
- **R4.** Personal first: one owner, a few devices, an always-on home Linux laptop behind a consumer router; buildable by one developer; able to grow into a multi-tenant service.

Goals (§1.2): direct where possible, otherwise a relay that cannot read traffic; no hand-edited WireGuard configuration; a compromised coordinator can deny and delay but not forge; kernel tunnels survive agent and coordinator outages. Out of scope (§1.3): exit nodes, subnet routes, UDP-blocked networks, hard-NAT techniques, accounts, web UI, App Store.

## 2. The five decisions that shape everything

**D1. Post-quantum QUIC + X.509 mTLS primary default; Kernel WireGuard / GotaTun selectable fallback** (§5.1, §5.8; log rows 2, 19, 143, 173). By default, `hopakd` and the mobile spoke/mesh engines run `hopak-quinn` (`ML-KEM-1024` + `ML-DSA-87` X.509 mTLS over `/dev/net/tun` with RFC 8452 `AES-256-GCM-SIV` stealth and automatic TCP/443 fallback). Both kernel WireGuard (`hopak-kernel` on Linux) and `gotatun` 0.10.3 (iOS/Android) stay compiled in (`protocols = both`) and selectable in settings, CLI, and UI for kernel-only environments or stock WireGuard app spokes (R2).

**D2. An owner-signed roster is the root of trust** (§3.2; rows 7, 8, 12). The roster is state with a serial, not a log; a successor is accepted when signed by an authority of the previous one. Every node verifies it and compiles its own netmap and filter. *Rejected:* the coordinator as root (proposal B); a hash chain (A, C, D), which needs a fork rule and compaction and can be stalled. *Risk:* complexity and key placement. Equal serials, rank, rival intersection and "contested hosts" fill much of log rows 48 to 75, and in shape 1 the sealed key sits on the hub (§10.2).

**D3. Control inside WireGuard; no TLS, no Noise, no public TCP port** (§4.2; row 13). Framed protobuf over TCP 8765 on the coordinator's mesh address. WireGuard authenticates the server; the client signs a hello with its identity key and a binding over both WireGuard keys. The coordinator cannot create IP sockets (`RestrictAddressFamilies=AF_UNIX`); the agent binds the listener and passes it over. *Rejected:* Noise IK on a public port; systemd socket units. *Risk:* control depends on a working data path, hence the §3.2 exceptions that keep relays and the coordinator host reachable on stale keys; shape 3 needs a new transport and token version (§15.6).

**D4. A path is a WireGuard endpoint; the relay is nested WireGuard; upgrades commit under a pin** (§§5.4, 6.1, 6.4; rows 3 to 5). A relayed pair runs its own end-to-end session, carried inside each end's session with the relay, which forwards ciphertext in its kernel with no protocol, daemon or port. Probes and candidates are datagrams inside the end-to-end session: no STUN, no raw sockets. Roaming would pull an upgraded pair back onto the slower relay path, so each side briefly pins the other while three datagrams that can only travel direct are exchanged. *Rejected:* B's decrypting relay; custom UDP or TCP relay protocols; sealed disco frames. *Risk:* the combination is new; nesting at relay and receiver, and the pin, are **assumed** (S2).

**D5. The stock app attaches to a separate gateway interface with its own key** (§9; rows 15, 16). `hpk-gw0` on UDP 51820 has a long-lived gateway key that every QR code pins, so the mesh key can rotate freely. The spoke PSK never leaves the gateway host. *Rejected:* the mesh key for spokes (rotation breaks every code); moving PSKs between hosts. *Risk:* the gateway reads and can impersonate its spokes; a spoke gets no updates; the stock app has had no commits since 2023-02 (§17.1).

## 3. System context

```mermaid
flowchart LR
    owner(["Owner"])
    subgraph home["Home LAN"]
        hub["Hub laptop<br/>coordinator, relay, gateway, witness<br/>+ authority key"]
        box2["Second Linux node<br/>(M2)"]
        router["Consumer router<br/>forwards UDP 51820, 51821"]
    end
    stock["iPhone: stock WireGuard app<br/>(spoke, from M1)"]
    app["iPhone: hopak app + extension<br/>(member, M4)"]
    vps["Optional VPS<br/>relay + gateway (shape 2)"]
    owner -->|"hopak admin (on the hub)"| hub
    stock -->|"WireGuard to hpk-gw0, UDP 51820"| router
    router --> hub
    app -->|"WireGuard to hpk0, UDP 51821"| router
    box2 <-->|"hpk0, direct on the LAN"| hub
    app -.->|"relayed or direct"| box2
    vps <-->|"hpk0, static endpoint"| hub
    stock -.->|"CGNAT case: spoke of the VPS"| vps
```

*Caption: in shape 1 the hub is the single point for enrolment, relay and spokes; the router is untrusted and only forwards; the VPS becomes mandatory if S1 finds carrier-grade NAT.*

Deployment shapes (§1.5): **Shape 1**, home only: the hub holds every role and the authority key. **Shape 2**, home plus VPS: the VPS takes relay and gateway roles with a static endpoint; coordinator and key stay home; agent pairs stay end to end through it, and only stock spokes are readable there. A dial-out invite lets a hub behind CGNAT enrol the VPS (§3.3). **Shape 3**, managed service, later: hosted coordinator, relay fleet, a key per customer; version one keeps only the seams (§15.6).

```mermaid
flowchart LR
    subgraph s1["Shape 1: home only"]
        h1["Hub: coordinator, relay,<br/>gateway, witness, authority key"]
        n1["Nodes and stock spokes"]
    end
    subgraph s2["Shape 2: home plus VPS"]
        h2["Hub: coordinator, witness,<br/>authority key"]
        v2["VPS: relay, gateway,<br/>static endpoint"]
        n2["Nodes and stock spokes"]
    end
    subgraph s3["Shape 3: managed service, later"]
        k3["Authority key per customer"]
        c3["Hosted coordinator"]
        r3["Relay fleet"]
        n3["Customer nodes"]
    end
    n1 --> h1
    n2 -->|"relay, spokes"| v2
    v2 <--> h2
    n2 -.->|"control, direct paths"| h2
    k3 -->|"signed rosters"| c3
    n3 --> c3
    n3 --> r3
```

*Caption: what moves between shapes is roles, which are roster data; the authority key always stays with its owner.*

## 4. Components and trust

| Component | Runs as | Holds | Trusted for |
|---|---|---|---|
| `hopakd` | root, `CAP_NET_ADMIN CAP_NET_BIND_SERVICE` only | identity key (Ed25519), mesh and gateway keys (X25519), spoke PSKs, cache | its own addresses within policy; its own record |
| `hopak-coord` | unprivileged user, `AF_UNIX` only | signed objects in SQLite, no private key | availability only |
| `hopak admin` | the owner via sudo | authority key, sealed (Argon2id, XChaCha20-Poly1305), loaded only in this process | it is the root |
| iOS extension (M4) | iOS | identity and mesh key in its Keychain | as any node |
| Stock app | iOS | spoke key and PSK from the QR code | nothing; its gateway vouches for it |

Signing keys are distinct Rust types per role, so a daemon signing a roster does not compile (row 71; **verified** by the type system).

```mermaid
flowchart TB
    subgraph hubhost["Hub host (root boundary)"]
        cli["hopak admin<br/>authority key (sealed)"]
        agent["hopakd (root, 2 caps)<br/>identity, mesh, gateway keys, PSKs"]
        coord["hopak-coord (unprivileged)<br/>no keys, AF_UNIX only"]
        hpk0["hpk0<br/>mesh key, UDP 51821"]
        gw0["hpk-gw0<br/>gateway key, UDP 51820"]
        nft["nftables table inet hopak"]
    end
    subgraph phone["iPhone"]
        ext["hopak extension (M4)<br/>identity + mesh key in Keychain"]
        stockapp["Stock app<br/>spoke key + PSK"]
    end
    cli -->|"agent.sock 0600, uid 0"| agent
    cli -->|"admin.sock 0660, group hopak-admin"| coord
    agent -->|"agent.sock, uid 0 only"| coord
    agent -->|"netlink"| hpk0
    agent -->|"netlink"| gw0
    agent -->|"nft -f -"| nft
    ext <-->|"nested or direct WireGuard"| hpk0
    stockapp <-->|"WireGuard + PSK"| gw0
```

*Caption: the authority key never enters a daemon and the coordinator holds no key; for root on the hub, all of this is one boundary (§10.2).*

## 5. Identity and the signed roster

Every signed object is `Signed{kind, payload, key_id, alg, sig}`; the signing input binds kind, algorithm, key and `mesh_id`, and payload bytes travel as signed. Verification is strict Ed25519 (canonical points only, row 47) and runs before decoding. The code makes this a type distinction: *decoded* (prost), *validated* (`hopak-proto`, built only from payload bytes), *verified* (`Verified<T>`, built only by `hopak-trust`) (§12.1). Objects: `Roster` (authority), `NodeRecord` (member identity key; WireGuard keys, ports, `cap`, at most 90 days), `Redemption` (invite credential key), `FreshnessStmt` (witness).

Roster rules (§3.2), condensed:

- **Succession:** higher serial (by at most 2^32), signed by a key in the previous `authorities`; lower serials are refused.
- **Rank** is list order; only the first key may change the authority set.
- **Equal serial:** higher rank wins. Rivals from one signer (up to four kept) are intersected, an `equivocation` alarm is raised, and updates never stop. The coordinator prevents honest races by compare-and-swap.
- **No acceptance rule reads the clock** (row 51); expiry and freshness are questions asked with a time, so a months-old cache rebuilds exactly what was written.
- **Anchor:** the one unsigned belief, the initial authority key or the token's pinned roster.

The CLI signs on the local agent's verified roster, never the coordinator's, and never signs two rosters for one serial (`last-signed`, row 99). Addresses derive from `node_id` (§7.1): a random /24 inside 100.64.0.0/10 (example 100.80.7.0/24) plus a ULA /48 from SHA-256(`mesh_id`); transport addresses `ula:(0x1000+R)::N` per relay R. Names are `<name>.mesh.internal` from the roster.

**Enrolment of a headless Linux node** (§3.3, §3.4; M2, not built). The token (`hpk1.`, about 375 characters, 15 minutes) pins mesh, authority key and the invite roster's serial and hash, names introducer and coordinator by WireGuard key, and carries an `invite_seed` for the credential and invite keys. It is never read from the command line.

```mermaid
sequenceDiagram
    participant O as Owner
    participant CLI as hopak admin (hub)
    participant HA as Hub agent
    participant CO as Coordinator
    participant N as New node
    O->>CLI: invite box2 --tag server
    Note over CLI: sign roster n+1 with Invite entry, print token
    CLI->>HA: roster n+1
    Note over HA: add invite peer, control port only
    O->>N: sudo hopak join, token from prompt or file
    Note over N: generate identity and mesh keys, print fingerprint
    N->>CO: handshake on invite key, Auth by credential key
    CO-->>N: rosters, checked against the token's key and hash
    N->>CO: Enrol (Redemption, first NodeRecord)
    CO-->>CLI: first valid redemption
    CLI->>O: show fingerprint
    O->>CLI: confirm, fingerprints match
    Note over CLI: sign roster n+2 with Member entry
    CLI->>HA: roster n+2
    CLI->>CO: SubmitRoster n+2
    CO-->>N: roster n+2
    Note over N: switch hpk0 to mesh key and reconnect
```

*Caption: the owner's fingerprint check, not the redemption, makes a member; a stolen token reaches only the control port, and the coordinator, which never sees the seed, can refuse a join but not perform one.*

## 6. Control plane

The coordinator stores and forwards rosters, records and freshness statements, keeps redemptions, tracks presence, and checks signatures before storing; it never allocates addresses, compiles policy, sees endpoints or chooses paths (§4.1). Its SQLite store believes nothing it reads back: state is rebuilt by verifying every row, and a forged row is audited, never served (§4.5). **Verified:** M1 criterion 4 in `tests/m1-netns.sh` forges a spoke row into `coord.db`.

Distribution is two-way reconciliation of heads (serial, hash, record sequence numbers), with one latest-wins slot per node (§4.3). Frames are at most 256 KiB, with at most 1,024 objects counted before decoding (row 33). The coordinator is not the only path: agents serve **peer sync** on TCP 8767 and gossip `Head` every 60 s on in-band UDP 8766, so a coordinator that swallows a revocation is bypassed (§10.3). Freshness statements from witnesses bound the rest, but default to `warn`.

```mermaid
sequenceDiagram
    autonumber
    participant CLI as hopak admin (hub)
    participant HA as Hub agent
    participant CO as Coordinator
    participant B as Agent B
    participant C as Agent C
    CLI->>HA: fetch base roster (agent.sock)
    HA-->>CLI: verified roster N
    Note over CLI: check base, sign N+1 in-process
    CLI->>HA: roster N+1
    Note over HA: verify, apply to devices, write cache
    HA->>CO: Hello with heads, then Update
    HA-->>CLI: Ack (agent holds N+1)
    HA->>B: Head N+1 (in-band UDP 8766, M2)
    CLI->>CO: SubmitRoster N+1
    CO-->>CLI: Ack, or Conflict with the roster in force
    CO->>B: Update over control stream (M2)
    B->>HA: peer sync on TCP 8767 if Head differs
    B->>C: Head N+1 (gossip)
    C->>B: peer sync, roster and records
```

*Caption: the signer's agent holds the roster before the coordinator does, so withholding changes nothing for peers the hub reaches; steps 6 and 9 to 12 need a second agent and are M2.*

The agent acknowledges only after applying to devices and writing its cache (row 93), which is why "`spoke rm` cuts within 2 s" holds when the CLI reports (**verified** in namespaces). **Code differs:** the listener hand-over is not written (ISSUES #26); M1 uses Unix sockets only. **Open gaps for M2:** freshness statements have no head (#6); a node holding rival rosters announces one hash, so peers may never learn of the rival (#15).

## 7. Data plane and connectivity

**Direct:** B's app address routes to `hpk0`; AllowedIPs picks B, whose endpoint is a real address. **Relayed through R** (§5.4): B's endpoint on A is the relay handle `[B's transport address in R's prefix]:51821`. A's `hpk0` encrypts for B, the transport address routes back into `hpk0` to peer R (which owns that /64), and the datagram is encrypted again. R decrypts the outer layer, forwards UDP between two transport addresses in its kernel under one nftables rule per allowed pair, and encrypts to B. B's WireGuard socket receives the inner datagram and roams A's endpoint to A's transport address. Sender-side nesting is a kernel selftest; relay and receiver are **assumed** (S2, contract row C6).

```mermaid
flowchart LR
    A["Node A hpk0"]
    B["Node B hpk0"]
    R["Relay R hpk0<br/>kernel forward, 1 rule per pair"]
    Rsees["R sees: transport addresses,<br/>sizes, timing, real endpoints<br/>R cannot: read, alter or forge inner"]
    P["Stock app spoke"]
    G1["Gateway hpk-gw0"]
    G2["Gateway hpk0"]
    Gsees["Gateway sees spoke plaintext"]
    A -->|"direct: WG A-B to B's real endpoint"| B
    A -->|"outer WG A-R carrying inner WG A-B"| R
    R -->|"outer WG R-B, inner untouched"| B
    R --- Rsees
    P -->|"WG spoke-gateway with PSK, UDP 51820"| G1
    G1 -->|"forward chain, compiled spoke rules"| G2
    G2 -->|"WG gateway-B, as local traffic"| B
    G1 --- Gsees
```

*Caption: agent pairs stay end to end through a relay; a stock spoke terminates at its gateway, which decrypts and re-encrypts.*

**MTU** (§5.6): route MTU 1280, `hpk0` device MTU 1360 so a nested 1280-byte packet fits, TCP clamped to 1200-byte packets. Relayed non-TCP packets of 1201 to 1280 bytes need up to 1440 bytes on IPv6 and depend on Packet Too Big.

**Path selection** (§6):

- *Relay first;* direct is an upgrade. The agent writes the endpoint in six listed cases only and never treats a read endpoint as proof (its own write and a roam look identical).
- *Candidates:* `Local` (on-link only), `Static`, `Portmapped` (M5), `Global`, and `Reflexive` from `ProbeAck.observed`, believed from relays only. One `sanitise` function is the only loop protection.
- *Round:* `PathOffer`/`PathAnswer`, then three steps of 1.5 s with simultaneous attempts at 0, 300, 700 and 1100 ms.
- *Commit:* prober pins (Linux: an nftables set dropping the peer's nested datagrams, 2 s timeout), writes the candidate, sends `Probe{step}`; responder pins, writes, answers `Commit`; prober sends `CommitAck`. These are sent only while pinned and on a real endpoint, so **receipt proves the direct path**.
- *No latency ranking, no heartbeat:* a `TRUST` lapse (6.5 s sending without receiving) costs one probe.
- *Static peers* (relays, gateways, coordinator host) never run rounds; on a network change they are reselected by probe at 1.5 s per candidate, not by waiting minutes for a missing handshake.

```mermaid
stateDiagram-v2
    [*] --> Static: peer has static endpoints
    [*] --> Passive: this node is the relay
    [*] --> Relayed: a relay is live
    [*] --> Unreachable: no live relay
    Relayed --> Probing: round starts
    Probing --> Direct: Commit or CommitAck received
    Probing --> Relayed: plan exhausted or network change
    Direct --> Suspect: TRUST lapsed
    Relayed --> Suspect: real endpoint outside a round
    Suspect --> Direct: ProbeAck, endpoint still real
    Suspect --> Relayed: SUSPECT_WAIT over, handle written
    Direct --> Relayed: snapshot shows a relay handle
    Relayed --> Unreachable: no live relay
    Unreachable --> Relayed: a relay is live
    Static --> Static: reselection
```

*Caption: simplified from §6.6; state follows the endpoint WireGuard reports, and `Suspect` is a question answered by one probe. Relay failover and no-relay rotation are omitted.*

**Code status:** no path manager yet (M3). The filter replacement empties the `pinned` set (ISSUES #32), which must be fixed before pins exist.

## 8. Policy and enforcement

Policy is TOML inside the roster, so it is owner-signed: default deny, allow-only, stateful. Selectors are `*`, a name, `tag:x`, `kind:node`, `kind:spoke`; ports are `*`, `icmp`, `tcp/N`, `udp/N` and ranges. `policy check` runs `[[test]]` cases offline; `policy apply --plan <hash>` signs only the roster that `plan` showed. The language is closed: anything unknown is an error on every node (row 41). A roster with an unusable policy still applies for membership, and the node then enforces "no rule" (row 57).

`compile(roster, me)` is pure and runs on every node; the coordinator never produces a filter, so it cannot widen one. Output (§8.2, §8.3): **visibility** (peer entries only where a flow exists, plus relays, coordinator host and gateways); the authoritative **destination filter** (`inet hopak` via `nft -f -`; on iOS an engine filter), where only reply-direction packets take the stateful shortcut, so narrowing stops open flows; **gateway forward and output chains** for spokes; and the **relay forward rule** for `relay_pairs`. Ports 8765, 8766, 8767 and 53 are implicit rules closed to spokes, and an output rule keeps non-root processes off them.

**Verified:** reply-direction, destination, mesh-source, pre-conntrack UDP defense, and Edge Shield Threat-IP CIDR rules with packets in namespace pairs (`crates/hopak-host/tests/netns.rs`, 43/43 PASS); compiler covered by unit, property and differential tests; a maximal roster compiles in about 40 ms. Outer UDP port defense (`DESIGN.md` §5.9, `designs/udp-port-defense-firewall.md`) adds `raw_prerouting`/`raw_output` hooks (`priority raw`, ahead of `nf_conntrack`) with non-destructive reloads, `NETLINK_NETFILTER` `BanHandle` / `NFT_MSG_GETOBJ` counter polling, `NflogReader` group 88, pre-GMAC `FastDropCache`, two-tier CGNAT-safe peer immunity, per-port Flood Mode, and `hopak defense` CLI — verified in `tests/docker/defense.sh` (19/19) and `spikes/s8-defense-load` (`docs/defense-report.html`). The price of local compilation: every member sees the whole roster, policy and records, and `relay_pairs` grows as n(n-1)/2 (ISSUES #12).

### Home Edge Shield & Curated Threat-IP CIDR Blocklists (§5.10)

When Home Edge Shield (`designs/home-edge-shield.md`) is enabled on the home gateway, Hopak maintains kernel-enforced Threat-IP CIDR blocklists across Rings 1–3 without ever adding HTTP client code to `hopakd`:

- **Ring 1 (`crates/hopak-core/src/edge/threat_feed.rs`, pure sans-IO):** Defines the 6 curated presets in `THREAT_FEED_PRESETS` — **Tier 1** default-safe (`spamhaus-drop`, `spamhaus-dropv6`, `feodo-c2`) and **Tier 2** opt-in stricter (`firehol-l1`, `et-compromised`, `cins-army`). `parse_threat_ip_list` parses `#`/`;` comments and `/32`/`/128` entries while rejecting `< /8` (IPv4) and `< /19` (IPv6) prefixes and capping sets at `65,536` CIDRs (`MAX_THREAT_CIDR_ENTRIES`). `compile_threat_cidrs` performs O(N log N) coalescing and exact mandatory set subtraction of RFC 1918, CGNAT, loopback, link-local, ULA, multicast, and reserved ranges plus caller-supplied protected prefixes (`proptest!`-verified).
- **Ring 2 (`crates/hopak-host/src/filter_edge.rs`):** `table inet hopak-edge` adds static coalesced `flags interval` sets `@edge_threat_cidr_v4` and `@edge_threat_cidr_v6`, flushed and repopulated atomically in 256-entry chunks while preserving dynamic `@edge_threat_v4`/`v6` runtime blocks. WAN inbound matches in `edge_input` and `edge_forward` route to `counter name edge_threat_ip_drop goto edge_log_wan_drop` (silent `drop` in `Enforce`, `accept` in `Monitor`, auditing as `WanInboundProbe` with zero ICMP backscatter and zero `ThreatMonitor` poisoning); LAN outbound matches honor `@edge_bypass_v4` and route to `goto edge_log_threat_ip`.
- **Ring 3 privilege separation (`hopakd`, `hopak`, `hopak-update`, `hopak-web`):** `hopakd` stays strictly sans-HTTP — it reads local `/var/lib/hopak/feeds/<id>.netset` files via `O_NOFOLLOW` bounded regular-file reads (`<= 16 MiB`), subtracts live protected prefixes (`lan_cidr`, `lan_gw_ip`, `mesh4`, `mesh6_ula`, `wan_connected_v4`, Coordinator/Relay/Exit/ext-WG endpoints, `modem_ui_ip`, `upstream_dns`), emits `> 7d` staleness warnings, and surfaces `cidr_v4`/`cidr_v6`/`stale_count` to `hopak edge feeds status` and the authenticated `hopak-web` `/api/v1/status` KPI card. Fetching is isolated to `hopak edge feeds update` (scheduled every 6h + 15m jitter by `bin/hopak/systemd/hopak-edge-feeds.{service,timer}` under `ProtectSystem=strict`, `ReadWritePaths=/var/lib/hopak -/run/hopak`, `CapabilityBoundingSet=`, `NoNewPrivileges=yes`, `PrivateDevices=yes`, `ProtectProc=invisible`, `MemoryDenyWriteExecute=yes`), which uses `hopak-update::FeedHttpClient` (TLS 1.3 only with Linux system CA roots, per-preset exact host allowlist on requests and redirects, RFC 9110 userinfo rejection, `ETag`/`If-None-Match` `304`, `15 s` timeout, `<= 16 MiB` cap), validates `>= 1` CIDR, atomically swaps `0644` `.netset` + `.meta.json` (`O_NOFOLLOW`), and notifies `hopakd` over `agent.sock`.

## 9. Stock app spoke (R2)

`sudo hopak admin spoke add phone-stock` (§9.1) generates the spoke key and PSK in the CLI (or takes `--pubkey`), signs a roster with a `Spoke` entry holding the public key, gateway, `not_after` (180 days, renewable) and `psk_commit`, hands the PSK to the local agent (stored only if it matches a verified commitment), prints a QR code and wipes the private key. The config routes only the two mesh prefixes, sets `MTU = 1280` and `PersistentKeepalive = 25`, and has no `DNS =` line, which would capture every query.

```mermaid
sequenceDiagram
    participant O as Owner
    participant CLI as hopak admin
    participant HA as Hub agent
    participant CO as Coordinator
    participant P as Stock app
    O->>CLI: spoke add phone-stock
    Note over CLI: generate key pair and PSK, sign roster with Spoke entry and psk_commit
    CLI->>HA: roster, then PSK (agent.sock)
    Note over HA: store PSK only if it matches psk_commit, install peer on hpk-gw0
    CLI->>CO: SubmitRoster (no PSK)
    CLI-->>O: QR code shown once, private key wiped
    O->>P: scan QR code
    P->>HA: handshake to hpk-gw0 with PSK
```

*Caption: the PSK never leaves the gateway host, so the coordinator cannot add a spoke; in shape 2 the flow splits into `device prepare` on the gateway, which keeps the PSK in its agent's memory until the signed entry arrives, and `admin device add --gateway --psk-commit` at home, where the commitment is bound to the device's public key (§9.1, rows 160 to 163).*

A spoke cannot (§9.4): go direct to anything but its gateway, receive updates, follow a changed home address while up, move with the gateway role, resolve names, or work on home Wi-Fi without router hairpin (a second `--lan-endpoint` profile, switched by hand). Its cost (§9.5): the gateway reads and can impersonate it, and under the default policy it reaches everything.

**Status:** M1 criteria 1 and 3 pass in namespaces against a kernel WireGuard device standing in for the phone. **The real stock app has not connected yet;** the cellular test (S1) and the cutover from the interim star (§15.1) are outstanding.

## 10. iOS client (M4; spikes S3 and S4 passed on the iPhone)

A SwiftPM package with the SwiftUI app `Hopak` (without the `State` macro, which the SDK cannot expand on Linux), the `NEPacketTunnelProvider` extension `HopakTunnel` (a thin shim), and `CHopak` wrapping `libhopak_ffi.a` behind a hand-written C ABI (§11.2). `hopak-engine` is GotaTun `Device` with our transports, the same sans-IO core, `smoltcp` sockets for control and sync (no reliance on unverified iOS sockets), and filter, TCP clamp and DNS on decrypted packets; for a relay handle the engine wraps the datagram itself and feeds it back into GotaTun. Constraints: about 50 MiB of memory (undocumented; target 20, gate 30), while GotaTun's queues block and its pool retains up to 15.6 MiB, so all our hand-offs drop when full; xtool gives each bundle its own Keychain group, so keys and enrolment live in the extension; builds use a patched xtool on Linux, no Mac. **Verified on the phone (S3, S4):** install with the Network Extension entitlement, `startTunnel`, settings, the App Group, the per-bundle Keychain group, app messages, logs over USB, ring's AEAD, and an idle tokio runtime at 2.5 MiB of a measured 50 MiB limit (`spikes/s3-s4-ios/RESULTS.md`). The engine and on-device behaviour remain **assumed** until S5 and S6.

## 11. Code structure

**Crate rings** (row 29; checked by `.claude/skills/rust-dev/scripts/check-layers.py`): dependencies point inward or within a ring; in ring 0, `trust` and `policy` depend on `proto` only. Rings 0 and 1 are sans-IO (no runtime, clock, socket, file or thread; per-crate `clippy.toml`). Release builds abort on panic and lints deny `unwrap`, `expect` and `panic!` outside tests.

```mermaid
flowchart BT
    subgraph r0["Ring 0: pure kernel"]
        proto["hopak-proto"]
        trust["hopak-trust"]
        policy["hopak-policy"]
    end
    subgraph r1["Ring 1: sans-IO core"]
        core["hopak-core"]
    end
    subgraph r2["Ring 2: adapters"]
        kernel["hopak-kernel"]
        host["hopak-host"]
        engine["hopak-engine (planned)"]
    end
    subgraph r3["Ring 3: composition"]
        coordc["hopak-coord"]
        agentb["hopakd"]
        clib["hopak"]
        ffi["hopak-ffi (planned)"]
        sim["hopak-sim (planned)"]
    end
    trust --> proto
    policy --> proto
    core --> trust
    core --> policy
    kernel --> core
    host --> core
    engine -.-> core
    coordc --> trust
    agentb --> kernel
    agentb --> host
    clib --> agentb
    ffi -.-> engine
    sim -.-> core
    classDef planned stroke-dasharray: 5 5
    class engine,ffi,sim planned
```

*Caption: arrows point from a crate to its dependencies, always inward; dashed crates do not exist; only main edges are drawn (`hopak-coord` uses `proto` and `trust`, not `core`).*

**Sans-IO core** (§12.2): `PathManager::step(now, Event) -> Vec<Action>` and `ControlClient::step` take time and seed as inputs; `build_netmap(state, me, psks, wall_now)` returns the netmap and the next instant it changes by clock alone; `diff` emits removals, shrinking `Upsert`s, then the rest, so no address is ever on two peers; `DeviceSync` rebuilds a device from a snapshot after any failed apply. The payoff is a deterministic simulator (M3 criterion 6: 10,000 seeds).

**Backend contract** (§5.2): `WgBackend { configure, apply(&[PeerOp]), snapshot }`, used through generics. Both backends must meet C1 to C7:

| Row | Guarantee | Kernel | GotaTun |
|---|---|---|---|
| C1 to C3 | roaming moves the endpoint; `SetEndpoint` keeps the session; `snapshot` shows the endpoint | verified (netns) | from source reading |
| C4, C5 | queued packet starts a handshake; `rx_bytes` counts data | verified (netns) | S5 |
| C6 | an endpoint in another peer's prefix nests | verified (S2, three namespaces) | S5 |
| C7 | a pinned peer's nested datagrams cannot move its endpoint | verified (S2) | S5 |

Kernel rows run in `crates/hopak-kernel/tests/run-netns.sh` (unprivileged, Linux 7.2). The backend uses its own netlink socket and zeroes buffers, rejecting `nl-wireguard` for logging keys (row 82); **code differs:** the upstream dump parser still leaves key copies in freed memory (ISSUES #39).

**Exists versus §12.1:** `hopak-proto`, `-trust`, `-policy`, `-core` (with the control client, the DNS codec and the path manager, which the agent does not drive yet), `hopak-sim`, `-kernel`, `-host`, `-coord`, `bin/hopakd`, `bin/hopak`. `ios/` holds the app and packet-tunnel extension skeleton with a Rust probe library (S3, S4). Not created: `hopak-engine`, `-ffi`, `-sim`, `tests/netns`.

## 12. Security model

Condensed from §10.1:

| Adversary | Gets | Does not get |
|---|---|---|
| Network attacker | addresses, timing, volume; can block UDP | content; any reply without a key; any TCP or TLS surface |
| Malicious member | what policy allows; the whole roster, policy and records | other source addresses; membership changes |
| Compromised relay | real addresses of NAT-ed nodes, who talks to whom, drop, delay, keeping a pair relayed | plaintext or injection for agent pairs |
| Compromised gateway | its spokes' plaintext; injection as them (default policy: everything) | agent traffic |
| Compromised coordinator | metadata; denial; delay towards nodes that reach no other peer | forging, adding a spoke, connecting as the hub, PSKs |
| Stolen node | its keys until revoked; its cache; on a gateway, spoke PSKs | other keys; past traffic |
| Stolen authority key | everything, including locking the owner out | past traffic; recovery is a new mesh unless an offline first-rank key exists (M5) |
| Root on the hub (shape 1) | all of the above at once, and the authority key at the next passphrase entry | (§10.2) |

Two properties to check in review. **Confirmation gates membership:** a photographed token reaches only the control port until the owner compares a 16-byte fingerprint (§3.4). **Withholding is bounded by gossip, not by the coordinator:** in default `warn` mode a revocation that gossip cannot deliver is flagged, not enforced (§10.3). Token, roster and in-band formats are the project's own and unreviewed until M5; the cryptographic code has had no outside review.

## 13. Status

As of 2026-11-29, evening:

```mermaid
flowchart LR
    S1["S1 cellular reach, CGNAT<br/>answered: public IPv4, double NAT"]
    S3["S3 xtool extension<br/>passed on the iPhone"]
    S4["S4 ring and tokio in extension<br/>passed, 2.5 of 50 MiB"]
    S2["S2 nesting and pin<br/>passed"]
    S5["S5 GotaTun contract<br/>not started"]
    S6["S6 device behaviour<br/>not started"]
    M0["M0 wk 1: toolchain, spikes<br/>done"]
    M1["M1 wk 2-4: managed star<br/>phone reaches the hub from outside"]
    M2["M2 wk 5-11: second node<br/>control client in progress"]
    M3["M3 wk 12-15: relay, direct paths<br/>not started"]
    M4["M4 wk 16-21: iPhone member<br/>extension runs, app redesign"]
    M5["M5 wk 22-23: hardening<br/>not started"]
    S1 --> M0
    S3 --> M0
    S4 --> M0
    M0 --> M1 --> M2 --> M3 --> M4 --> M5
    S2 --> M2
    S5 --> M2
    S6 --> M4
    classDef done fill:#d4edda,stroke:#2e7d32
    classDef prog fill:#fff3cd,stroke:#b8860b
    classDef wait fill:#f8d7da,stroke:#a33
    class S1,S2,S3,S4,M0 done
    class M1,M2,M4 prog
```

*Caption: S2 passed, so the relay design stands; S3 and S4 passed on the iPhone, so the iOS toolchain risk is retired; M1's stock iPhone app reaches the hub from outside (two forwards through double NAT, a DDNS name) with SSH over the tunnel, leaving the reboot and cutover criteria; S5 decides the iOS engine.*

**Exists:** M1 scope in seven crates and two binaries, about 66,000 lines of Rust with tests: coordinator and store, `admin init`, sealed authority key, hub agent with kernel backend, cache and both devices, `device add | renew | rm | ls` (spokes, called devices where a user reads them, row 136), `revoke`, input filter, `status`, `doctor`, `setup --ufw --nm`, the terminal dashboard `dash` (DESIGN.md row 134) with tips, and the agent's timings in `status --json`, `metrics` and the dashboard (row 137). The interim star still carries the phone.

**Verified:** unit, property and vector tests in every crate, under a gate covering lints, docs, `cargo deny`, rings and MSRV; `crates/hopak-core/tests/end_to_end.rs` (M1 hub with a spoke through the four inner crates, no I/O); real kernel WireGuard in unprivileged namespaces for C1 to C5, nftables with packets, and M1 criteria 1 to 4 end to end (`tests/m1-netns.sh`: `kill -9` of both daemons, restart from cache with the coordinator stopped, `spoke rm` within 2 s, forged database row). On the real hub, M1 is installed and running; log rows 98 to 100 came from that run. The stock iPhone app reaches the hub from outside and SSH runs over the tunnel (criterion 1, owner-confirmed); criteria 2 (reboot with disk unlock) and 5 (cutover) are open.

**Not verified:** no fuzz or Miri run (ten fuzz targets type-check; ISSUES #4); no external review; on the iPhone only the spike extension has run (no engine, no traffic), so S6 (first unlock, on-demand restart, sleep, path changes, jetsam) is open.

**S2 passed** on Linux 7.2 (`spikes/s2-nested/RESULTS.md`, decision-log row 101): nesting works at sender, relay and receiver; the relay saw only ciphertext between transport addresses; the pinned upgrade and the fallback completed 20 of 20 in every load, also behind masquerade; without the pin, busy pairs fell back to the relay within 10 ms. It also found three defects in §6.4 (a loss bound that ignored traffic dropped during `PIN_SETTLE`, a one-way path costing two `T_PIN`, and `SetEndpoint` where `SetEndpointIf` is needed), recorded for the path manager. **S3 and S4 passed** on the iPhone (`spikes/s3-s4-ios/RESULTS.md`). **S1 answered** by that phone test: a public IPv4 without CGNAT, behind double NAT. **Assumed:** S5 and S6.

**Documents and code disagree:**

- `README.md` lists the enrolment fingerprint as to come; ISSUES #13 is closed and `EnrolFingerprint` exists.
- §12.1 and §14 describe a root-built `tests/netns` rig; what exists is unprivileged per-crate namespace tests and `tests/m1-netns.sh`.
- §3.4's 60 s invite-peer grace cannot be expressed by the netmap (ISSUES #19); §5.2's handshake detection by stamp change meets a `PeerStats` that carries only an age (#31); every record carries a gateway key whatever its roles (#37); plus #26, #32 and #39 above.

## 14. Where to push back

1. **S2 carries the connectivity design.** It passed in namespaces, but only behind Linux masquerade, with one relay and without jitter or loss. *Evidence:* the §6.4 rewrite of row 101 before the path manager, then a run across a real consumer NAT and a phone on cellular.
2. **The authority key on the hub.** Root on the hub gets it at the next passphrase; the separation holds only against network attackers and a compromised coordinator process (§10.2). *Evidence:* the owner's explicit acceptance, or `authority add --offline` moved from M5 to M2; it is small and changes what theft means.
3. **The equal-serial machinery is large for a one-owner mesh.** Rank, four-way intersection, bridges, contested hosts and held records serve only key theft or a restored backup, and ISSUES #15 shows gossip cannot yet carry a rival. *Evidence:* a comparison with "refuse, alarm, await the first-rank key", and property tests that drive rivals through gossip and the coordinator, not only `TrustState`.
4. **Control inside WireGuard.** No public port, but a node with stale keys reaches nothing, hence the §3.2 exceptions; shape 3 needs a new transport and token (§15.6). *Evidence:* a sketch of shape-3 server authentication against the `PeerAuth` seam and reserved channel binding.
5. **GotaTun on iOS (S5):** blocking queues, retained memory, frequent releases, an audit that predates the code, inside about 50 MiB. *Evidence:* S5's two load tests against the 32 MiB peak and 20 MiB retained limits; decide whether the `Tunn` fallback (+2 weeks) should be the plan.
6. **The iOS toolchain without a Mac (S3, S4)** was risk 1 in §17.1; both spikes passed on the iPhone. It works only through a locally patched xtool 1.24 (Network Extension entitlement, per-bundle signing entitlements in a zsign fork) that links host libraries and depends on a third-party anisette server for Apple ID login. *Evidence:* a plan for keeping the patch alive across xtool releases (upstreaming the entitlement and per-bundle signing), and a second Apple-ID login path if the anisette server goes away.
7. **Policy compiled on every node** prevents coordinator widening but gives every member the full roster and records, with quadratic `relay_pairs` (#12). *Evidence:* decide whether per-node signed views (§16.4) fit the format that freezes at the end of M3.
8. **Freshness defaults to `warn` and the only shape-1 witness is the hub** (§10.3). *Evidence:* the second Linux node as a default witness, and M2 criterion 7 (revocation by gossip within 60 s) tested across a relayed path, not only the LAN.
9. **One home hub with a boot passphrase** does not return from a reboot unattended (§10.2, §17.1). *Evidence:* the owner's choice between TPM unlock and shape 2 as the default; S1, since CGNAT makes shape 2 mandatory anyway.
10. **The stock spoke's cost:** reaches everything by default, private key shown on a terminal, impersonable by the gateway for up to 180 days, revocation requires reaching the authority machine (§3.6, §9.5). *Evidence:* a narrower default spoke policy from `init`; the lost-phone drill (M5 criterion 3) moved to M2.
11. **Protocol gaps M2 will build on:** freshness heads (#6), heads under rival rosters (#15), the invite grace (#19), whether the path manager gets the netmap or the state (#23), the listener hand-over (#26). *Evidence:* each closed with a sentence in `DESIGN.md` before M2 code, as `ISSUES.md` asks.
12. **Schedule and pending decisions:** 23 weeks for one developer, the middle of 20 to 26, with no slack beyond §16.3; log rows 32 onward await the owner, among them clock-free acceptance (row 51) and an unusable policy cutting every flow (row 57). *Evidence:* M1's actual effort against its three-week budget; the owner's review of those rows.

## 15. Pointers into DESIGN.md

| Topic | Sections |
|---|---|
| One-page summary | §0 |
| Roster, records, rivals, anchors; token and enrolment | §3.2 to §3.4, §13.1 |
| Coordinator, sync, cache, store, admin sequence | §4 |
| Backend contract, packet flow, MTU, timers, UDP port defense, Home Edge Shield | §5 (§5.9, §5.10), `designs/home-edge-shield.md` |
| Security audit & 56-finding remediation | `review/README.md`, `docs/perf-report.html` |
| Candidates, pins, upgrade exchange, state machine | §6 |
| Addresses, routes, DNS | §7 |
| Policy language, compiler, nftables outline | §8 |
| Stock spoke | §9 |
| Threat model, shape 1, withheld state | §10 |
| Linux units and privileges; iOS layout, memory, build | §11 |
| Workspace, types, sans-IO interfaces | §12.1, §12.2 |
| Tests, spikes, milestones, cuts, risks | §14, §16, §17 |
| Decisions with rejected alternatives; review findings | §18, §19 |
