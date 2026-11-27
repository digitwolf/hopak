# wgmesh: design

Date: 2026-11-26. This is the design to build from; it supersedes the four proposals in `designs/`. It was revised the same day after an adversarial review; section 19 lists what changed.

Tags: `[R1]`..`[R5]` research reports; `[J-sec]`, `[J-del]`, `[J-fit]` a judge's fact or point; `[checked]` a primary source fetched while writing or revising (appendix); `[review]` a primary source fetched by a reviewer and confirmed by the finding's verifier; `[local]` read from the user's machine today; `[assumption: Sn]` unverified, settled by spike Sn (section 16.1).

## 0. Summary

wgmesh is a managed WireGuard mesh for a few devices of one owner, built so that it can later become a service. Linux nodes run in-kernel WireGuard; an agent (`wgmeshd`) only edits peers, routes and firewall rules. The iPhone runs a userspace WireGuard engine in a packet-tunnel extension. A coordinator (`wgmesh-coord`) stores and forwards signed objects and holds no authority.

The design starts from proposal B (kernel WireGuard, nothing on the wire but WireGuard, control inside the tunnel, a short first milestone) and replaces two weak points:

- B's relay decrypted traffic. Here a relayed pair runs its own end-to-end WireGuard session through the relay, WireGuard inside WireGuard. The relay forwards ciphertext in its kernel and needs no relay protocol, daemon or extra port.
- B's coordinator was the root of trust. Here an owner-held authority key signs one small document, the roster (members, tags, roles, spokes, policy). Every node verifies it and compiles its own peer set and filter.

A path between two nodes is the endpoint address in the WireGuard peer entry: a real address (direct) or the peer's transport address behind a relay. WireGuard's roaming moves the endpoint to the source of the last authenticated packet and prefers no path. An upgrade from relayed to direct is therefore committed explicitly: each end briefly stops listening to the other through the relay (a pin) while three datagrams that can only travel direct are exchanged. Probes and candidate exchange are small datagrams inside the end-to-end session; they need no cryptography of ours, no STUN and no raw sockets.

The stock WireGuard iOS app (R2) attaches to a gateway on a separate kernel interface with its own long-lived key. It works at milestone 1, project week 4, if the home address is reachable from outside (spike S1); behind carrier-grade NAT it works through a VPS gateway at milestone 2, with the interim star on the VPS until then. Neither case depends on an iOS toolchain result.

| # | Decision | Chosen |
|---|---|---|
| 1 | Linux data plane | Kernel WireGuard through netlink |
| 2 | iOS data plane | `gotatun` 0.10.3 `Device` with our UDP and IP traits; `noise::Tunn` as fallback; go or no-go after S5 |
| 3 | Gateway interfaces | `wgm0` (mesh, UDP 51821) and `wgm-gw0` (stock spokes, UDP 51820, own key) |
| 4 | Trust root | Owner-signed roster, state-based with a serial number; device-signed node records; no chain |
| 5 | Policy | Text inside the roster, compiled on every node |
| 6 | Control channel | Framed protobuf over TCP inside WireGuard; no TLS, no Noise, no public TCP port |
| 7 | Relay | Blind: nested WireGuard through the relay's transport prefix, forwarded by the relay's kernel |
| 8 | Path selection | Path = WireGuard endpoint; roaming moves it; the agent writes it in six listed cases; an upgrade is committed under a pin |
| 9 | Probing and signalling | In-band datagrams inside the end-to-end session |
| 10 | Addresses and MTU | /24 inside 100.64.0.0/10 plus a ULA /48; route MTU 1280, device MTU 1360, TCP limited to 1200-byte packets |
| 11 | Stock spoke | Signed roster entry, 180-day renewable expiry, PSK only on the gateway, no `DNS =` line |
| 12 | Engineering | Sans-IO core with time and seed as inputs; a namespace rig pins one backend contract; six milestones in about 23 weeks |

## 1. Requirements, goals, assumptions

### 1.1 Requirements (user's priority order)

- **R1.** iOS and Linux devices in one mesh. Other platforms do not shape version one.
- **R2.** The stock WireGuard iOS app can connect for testing, before and independently of a custom iOS app, as a plain spoke of a reachable gateway node.
- **R3.** WireGuard is the data-plane protocol. Rust is the language of coordinator, agent and shared core.
- **R4.** The first deployment is personal: a few devices, one owner, an always-on home Linux laptop behind a consumer router. It must be buildable by one developer and able to grow into a multi-tenant managed service.

### 1.2 Goals

1. Devices reach each other directly when a direct path exists, and otherwise through a relay that cannot read the traffic.
2. No node's WireGuard configuration is ever edited by hand.
3. A compromised coordinator can deny service, see metadata and delay updates. It cannot forge or alter anything, nor suppress a roster once the signing host's agent or any reachable peer holds it (section 10.3).
4. Kernel tunnels keep working while agent, coordinator or both are down or being upgraded.

### 1.3 Non-goals for version one

Exit nodes, subnet routes and full-tunnel spokes; a path where UDP is blocked; hard-NAT techniques such as birthday probing [R3 §1]; accounts, single sign-on, web UI, remote admin API; App Store distribution [R5 §2]; a dynamic-DNS client (the router or a standard updater maintains the home name).

### 1.4 Assumptions

The unverified points (reachability from cellular, nested sessions and the pin in the kernel, the patched xtool, linking `ring`, GotaTun's fit, the phone's runtime behaviour) are the spikes of section 16.1, each with a pass criterion and a worked-out fallback.

### 1.5 Deployment shapes

**Shape 1, home only.** The laptop holds the roles coordinator, relay, gateway and witness, and the authority key. The router forwards UDP 51820 (spokes) and, once a node lives outside the LAN, UDP 51821 (mesh) to the laptop's LAN address, which needs a DHCP reservation; `wgmesh doctor` checks it. The laptop does not return from a reboot unattended (section 10.2).

**Shape 2, home plus a small VPS.** The VPS is a member with the roles relay and gateway and a static endpoint, listed before the hub so that it is the preferred relay; coordinator and authority key stay at home. Moving the relay or coordinator role is a roster change; a spoke, however, is bound to its gateway (section 9.4). Both roles need Linux 6.17 or later (section 6.7). Mandatory if S1 finds CGNAT (section 16.2). Agent pairs stay end to end; only stock spokes are readable on the VPS.

**Shape 3, managed service (later).** A hosted coordinator, a relay fleet, authority keys with each customer. Version one keeps the seams (section 15.6) and builds none of it.

## 2. Architecture

### 2.1 Components

| Component | Runs on | Job |
|---|---|---|
| `wgmeshd` (agent) | every Linux node, root with two capabilities | verifies roster and records, compiles the netmap, drives kernel WireGuard, routes, nftables, DNS and paths; syncs signed objects with peers |
| `wgmesh-coord` | the node with role `coordinator`; unprivileged, unable to create an IP socket | stores and forwards signed objects; enrolment rendezvous; presence |
| `wgmesh` (CLI) | Linux nodes | node commands over the agent socket; `wgmesh admin` builds and signs roster changes in its own process |
| iOS app and `WGMeshTunnel.appex` | iPhone, from M4 | the same core with the userspace engine |
| Stock WireGuard app | iPhone, from M1 | spoke of one gateway |

Roles are bits on a roster member: `coordinator`, `relay`, `gateway`, `witness`. "Hub" is the home laptop holding all four.

### 2.2 Trust boundaries

- **Authority key(s)**, held by the owner, are the root. Only they change membership, names, tags, roles, spokes, policy, the coordinator's identity, the minimum capability and the freshness mode.
- **A node** is trusted for traffic from its own addresses within policy, and for its own node record. WireGuard authenticates the host, not the agent; section 8.3 keeps other local processes out of the agents' channel.
- **A gateway** is trusted by its spokes with their plaintext, and by other nodes for the source addresses of its spokes.
- **Coordinator and relays** are trusted for availability only. **Router, ISP, carrier** are untrusted. **Local sockets** are authorised by file mode and peer credentials.

### 2.3 Terminology

- **Node**: a device running `wgmeshd` or the iOS engine. **Spoke**: a stock WireGuard client attached to one gateway.
- **Roster**: the owner-signed state of the mesh. **Node record**: a device-signed statement of a node's WireGuard keys, **live** while unexpired and its node is a member. **Netmap**: what a node computes from roster, records and the wall clock.
- **`mesh_id`**: 32 random bytes chosen at `init`. **`key_id`**: the first 8 bytes of SHA-256 of a public key. **Roster hash**: SHA-256 of the roster payload.
- **App address**: a node's mesh address. **Transport address**: its address inside a relay's transport prefix, used only as a WireGuard endpoint. **Relay handle**: the endpoint `[peer's transport address]:<peer's wg_port>`. **Path**: the current endpoint of a peer entry, a real address (direct) or a relay handle.
- **Pin**: a short-lived filter that keeps a peer's relayed datagrams from moving the endpoint (section 6.4).
- **Active peer**: its counters moved by more than 512 bytes in the last 45 s beyond the agents' own datagrams; keepalives and rekeys stay below that.
- **Static peer**: a member with `static_endpoints` (relays, gateways, the coordinator host); **stale** when a `Probe` to it goes unanswered for 1.5 s.
- **Site key**: a local memo key, the hash of `mesh_id`, default-gateway address and on-link prefix.

## 3. Identity, keys and enrolment

### 3.1 Keys

| Key | Type | Private part lives | Purpose |
|---|---|---|---|
| Authority | Ed25519 | `/var/lib/wgmesh-admin/authority.key`, sealed under a passphrase (section 13.1); loaded only by `wgmesh admin` | signs rosters |
| Identity | Ed25519 | Linux `/var/lib/wgmesh/identity.key` (0600 root); iOS: the extension's Keychain, after first unlock, this device only | signs node records and the control hello |
| Mesh key | X25519 | `/var/lib/wgmesh/mesh.key`; the extension's Keychain | WireGuard static key on `wgm0` or in the engine |
| Gateway key | X25519 | `/var/lib/wgmesh/gateway.key` on gateways | WireGuard static key on `wgm-gw0`; pinned by every spoke QR code |
| Spoke key | X25519 | the stock app; generated in the CLI and shown once, or supplied as `--pubkey` | spoke's WireGuard key |
| Spoke PSK | 32 bytes | the spoke config and `/var/lib/wgmesh/spokes/<node_id>.psk` on the gateway | never leaves the gateway host |

Signing keys never do Diffie-Hellman, and the WireGuard key authenticates nothing but WireGuard [R4 rec. 2]. Public keys in the roster carry a type byte (1 = Ed25519), so a P-256 key in the Secure Enclave [R5 §9] can be added later and the algorithm always comes from the key. Beside the authority key the CLI keeps `last-signed`, the serial and hash of the last roster it signed.

### 3.2 Signed objects

Every signed object is `Signed{kind, payload, key_id, alg, sig}`. The signing input (section 13.1) binds kind, algorithm, key and `mesh_id`. Payload bytes travel and are stored exactly as signed. Verification is strict Ed25519 and comes before decoding.

| Object | Signer | Content |
|---|---|---|
| `Roster` | an authority listed in the previous roster | section 13.2 |
| `NodeRecord` | the identity key of the roster member with that `node_id`, no other | WireGuard keys, ports, capability, validity |
| `Redemption` | the invite credential key | `node_id, identity_pub, time` |
| `FreshnessStmt` | a witness member's identity key | `serial, roster_hash, time` |

**Roster rules.** The roster is state, not a log.

- A node replaces roster S by S' when S' is signed by a key in S's `authorities` and its serial is higher by at most 2^32. A lower serial is rejected (rollback protection); the bound stops a roster at the maximum serial from freezing the mesh.
- The order of `authorities` is their rank. Only the first key may sign a roster that changes `authorities`.
- A node that fell behind across a change of the authority set asks for the path: the coordinator keeps every roster that changed `authorities`, every node caches those it applied, and either serves them.
- Two different rosters with one serial come from racing signers, a restored backup or a stolen key. If the signers differ in rank, the roster of the higher-ranked key wins. Otherwise the node intersects members, spokes, invites and authorities, takes policy and parameters from the roster with the lower hash, and raises an `equivocation` alarm. The next serial settles it. A node never stops applying updates.
- The coordinator prevents honest races by compare-and-swap on the serial; the loser gets `Conflict`.
- A node that receives an unknown `format` keeps its last roster and tunnels and reports `upgrade required`. `wgmesh admin` refuses to sign what needs a capability above the lowest `cap` among live records.

**What the admin CLI signs on.** The base of every change is the local agent's verified roster, never the coordinator's answer (section 4.6). The CLI signs base + 1 and refuses to sign at or below the `last-signed` serial with different content. Before editing it re-encodes the decoded roster and refuses unless the bytes equal the stored payload: prost drops unknown fields [review], so an older CLI would silently strip what a newer one wrote.

**Node record rules.**

- `seq` is the larger of the issue time in seconds and the last `seq` plus one, so it also rises after a restore from an old backup. A lower `seq` is rejected. On equal `seq` with different content, or a second record claiming a WireGuard key already held, the node keeps what it has and raises an alarm.
- `not_after` is 90 days after issue; the agent re-signs every 7 days. A member's `min_record_seq` kills a copied WireGuard key at once; a roster that raises it is applied together with the new record when both arrive in one `Update`.
- When a record expires, nodes drop the peer. Exception, in both directions between a node and its relays and coordinator host: the entry stays with the last known key, restricted to the control and sync ports, so a node returning after months can still fetch and publish records.

### 3.3 Join token

`wgm1.<base64url(protobuf)>`, about 280 bytes before encoding and about 375 characters as text or as a terminal QR code:

`mesh_id, authority_pub, roster_serial, roster_hash, introducer{node_id, wg_pub, endpoints[]}, coordinator{node_id, wg_pub}, node_id, invite_seed, not_after` (default 15 minutes).

- The introducer is a member with a static endpoint and the relay role; in shape 1 it is also the coordinator. `endpoints[]` holds its static and local endpoints, each with its class, so a newcomer on the introducer's LAN needs neither hairpin nor a router forward.
- `roster_hash` pins the roster that contains the invite. The joiner starts from that roster, which the coordinator keeps, applies the successor rules forward and never accepts a lower serial.
- From `invite_seed` both sides derive an Ed25519 credential key and an X25519 WireGuard key (section 13.1).
- **Dial-out invite.** When no member has a reachable endpoint (the hub behind carrier-grade NAT, before a VPS has joined), the roles are turned around: `wgmesh admin invite vps --dial vps.example.net:51821` records the newcomer's endpoint in the `Invite` entry and sets `dial_out` in the token. The hub's agent adds the invite peer with that endpoint and a 25 s keepalive and starts the handshake; the newcomer configures the invite key on its WireGuard port and waits for it. WireGuard does not care which side initiates, so everything after the handshake is unchanged.
- **Introducer other than the coordinator host** (a VPS relay, from M3). Both hosts add the invite peer from the `Invite` entry: the introducer for relay forwarding between the newcomer's transport address and the coordinator host's, the coordinator host for its control port. The newcomer writes the coordinator host's relay handle as that peer's endpoint, so enrolment travels the same nested path as any relayed pair and the introducer sees only ciphertext. The newcomer's addresses follow from the `node_id` in the token.

### 3.4 Joining a headless Linux node

1. On the hub, `wgmesh admin invite box2 --tag server` asks for the passphrase once, signs roster n+1 with an `Invite` entry, prints the token and waits. The hub agent adds the invite key as a peer that reaches the control port only.
2. On the new machine, `sudo wgmesh join` reads the token from a prompt, standard input or `--token-file`, never from the argument list, where the sudo log and `/proc` would expose it [review]. It generates identity and mesh keys and prints the identity fingerprint.
3. The node handshakes with the invite key, authenticates to the coordinator with the invite credential (section 4.2), verifies the rosters it receives and sends `Enrol{Redemption, NodeRecord}`.
4. The coordinator keeps the first valid redemption per invite and rejects later ones. The waiting CLI verifies it with the invite's credential key and shows the fingerprint; the owner compares it with the one `join` printed and confirms. The CLI signs roster n+2 with a `Member` entry in place of the invite. `wgmesh admin confirm box2` does this later.
5. The node receives roster n+2, switches `wgm0` to its mesh key and reconnects.

**Confirmation is the gate.** Until a roster lists it as a `Member`, the redeemer has only what the invite peer has: the control port on the coordinator host. Other nodes add a newcomer only from a `Member` entry; redemptions are neither distributed to nodes nor cached, and the invite's tags and roles take effect only through the `Member` entry. The hub removes the invite peer at `not_after`, or 60 s after the member roster; a newcomer whose invite session ends tries its mesh key. The coordinator drops a redemption still unconfirmed after 24 hours. `status` lists open invites and redemptions.

Private keys never leave the new node, and the coordinator never sees the invite seed: it can refuse a join and cannot perform one.

### 3.5 Joining the iPhone with the wgmesh app (M4)

`wgmesh admin invite phone --qr` prints the token as a QR code. The app scans it and starts the extension with it; the Rust core runs the same exchange and hands the new keys to Swift for the extension's Keychain. First-run order: apply tunnel settings with the IPv6 app address, which follows from `mesh_id` and `node_id` in the token; enrol; re-apply with the IPv4 address once the roster is verified. The stock app does not join; it gets a spoke configuration (section 9).

### 3.6 Revocation and rotation

- **Revoke.** `wgmesh admin revoke <name>...` takes members and spokes and signs one roster without them, with tombstones, so their `node_id`s are never reused. Online nodes remove the peer and its session keys within one round trip; offline nodes at their next sync with the coordinator or any peer (section 10.3). Revocation and expiry act on a node only while its agent runs; kernel peers have no expiry of their own.
- **Lost phone.** Every credential on the device must be named: `wgmesh admin revoke phone phone-stock` removes the member and the stock profile's spoke. It runs on the authority machine, reached over the mesh from another enrolled device; away from home that needs a second enrolled device or a person at the hub, and until then the default policy does not limit the phone. The design opens no public sshd; an owner-made forward of TCP 22 would be a surface outside section 10.1.
- **Rekey an ordinary node.** `wgmesh rekey`: new key, new record published over the old session, then the key on `wgm0` is replaced. A key change expires every session [review], so this is break-before-make: a second or two for online members, and offline members fetch the record at their next sync. Manual, and refused while the coordinator is unreachable.
- **Rekey a static peer** (M5). A node that was offline during a plain rekey of the hub would hold only the old key, its only way to the coordinator. So `wgmesh rekey --announce` publishes a record with `next_wg_pub`, and `wgmesh rekey --commit` swaps once every member has reported that record, which the coordinator tracks; `--strand <names>` commits anyway and names who must re-join. A node whose handshakes to a static peer keep failing tries the announced key. A plain `wgmesh rekey` on a relay, a gateway or the coordinator host refuses and points to these options; before M5, when announce and commit do not exist, it runs only with `--strand` naming every member that is offline.
- **Gateway key.** Never rotated automatically: it invalidates every QR code. `wgmesh admin gateway rekey` exists and says so.
- **Authority keys.** A stolen authority key gives full control of the mesh, including replacing the authority set; recovery is a new mesh. Every further key is another root. From M5, `wgmesh admin authority add --offline` creates a second key, prints it for paper storage and places it first in rank. The working key on the hub becomes second and can no longer change the authority set, so a stolen working key can be retired; theft of the first key remains total.
- **Authority lost.** Without the key or its passphrase nothing can be signed and spokes lapse at their `not_after`; the only recovery is a new mesh (`init`, re-join every node, re-issue every QR code). Until `backup` exists (M5), `init` tells the owner to copy the sealed key file off the machine and to write the passphrase down.

## 4. Control plane

### 4.1 What the coordinator does

- Stores rosters, node records, redemptions and freshness statements and forwards all but redemptions to nodes. It checks signatures before storing; nodes check again.
- Tracks presence and which objects each session holds.
- Accepts a higher roster or a newer record from the admin socket or from any member: the signature is the authorisation. A coordinator restored from an old backup catches up this way (section 4.3).

It does not allocate addresses (they follow from `node_id`), compile policy, generate keys or PSKs, see dynamic endpoints or choose paths. No message reports paths to it.

### 4.2 Transport and authentication

TCP `control_port` (8765) on the coordinator node's app IPv6 address, reachable only through `wgm0`. The coordinator cannot create that socket: its unit sets `RestrictAddressFamilies=AF_UNIX`, which blocks `socket()` and leaves passed descriptors alone [checked]. The host's agent binds the listener once `wgm0` has its address and passes it over `/run/wgmesh-coord/agent.sock`; the coordinator keeps it across agent restarts. A compromised coordinator process therefore cannot open connections as the hub, no local user can take its port, and the start order of the two daemons does not matter.

WireGuard gives confidentiality and authenticates the server: the coordinator is a roster member, its mesh key comes from its node record, and the join token pinned both. Inside the stream the client proves its identity key:

```
client: Hello{cap, mesh_id, node_id, heads, nonce_c}      heads = roster_serial, roster_hash, record_seqs[]
server: Challenge{nonce_s, server_time, heads}
client: Auth{sig_identity over (coordinator node_id, client node_id, nonce_s, nonce_c, binding)}
both:   Update{...}                                       then the server pushes on change
```

Nonces are 32 bytes; the signature is kind 5 of section 13.1. `binding` is SHA-256 of the two WireGuard public keys in version one and is reserved for a transport's channel exporter. The TCP source address must belong to `node_id`. **Enrolment form:** a connection from the address of an `Invite` entry signs `Auth` with the invite credential key and may only receive rosters and send `Enrol`.

The hello is the `PeerAuth` seam. A public transport must still authenticate the server, and first contact and the token change with it (section 15.6).

Framing: a 4-byte big-endian length and one protobuf `Envelope` (section 13.3) of at most 256 KiB. A large difference is sent as several `Update` frames; `wgmesh admin` refuses to sign a roster above 128 KiB. `Ping` every 55 s; reconnect back-off from 1 to 60 s with jitter.

The client is a sans-IO state machine over a byte stream (section 12.2): a kernel TCP socket on Linux, a `smoltcp` socket injected into the engine's IP side on iOS, so the control path rests on no unverified iOS socket behaviour [J-del].

### 4.3 Distribution and sync

The server keeps, per session, what the client holds and sends the difference in `Update` frames: one latest-wins slot per node, never a queue [R4 rec. 5]. Version-one servers recompute the difference on every change; the recompute stays as the test oracle for a later incremental engine.

**Reconciliation runs both ways.** `Hello` and `Challenge` both carry heads; whichever side holds a newer roster or record sends it, and the receiver verifies and stores.

**Peer sync.** Every Linux agent listens on TCP `sync_port` (8767) on its own app address and speaks the same exchange without `Auth`: heads both ways, then `Update` both ways. WireGuard authenticates the source and only signed objects are served or accepted. The port is the agent's own; the coordinator never serves or proxies it, so on the hub a peer fetches a newer roster from the hub's agent, not from the process that may be withholding it. A node syncs with a peer when a `Head` differs (section 10.3), when handshakes to a static peer keep failing, and with one active peer every 10 minutes. Records travel with every sync, so re-signed records spread without the coordinator. The iOS engine does not listen; it connects as a client.

### 4.4 Offline cache

After every verified change the agent writes `/var/lib/wgmesh/cache.bin`: roster, the authority-changing rosters it applied, records, freshness statements, last good endpoint per peer, the winner per site key. The file has a format version and a checksum; it is written to a temporary name, synced, renamed, and the directory synced; the previous generation is kept. At boot the agent applies the cache before contacting anyone. If the newest generation is unreadable it uses the previous one; if both are, it keeps the kernel state, accepts nothing, says so in `status` and needs a restore or a new join.

Kernel sessions outlive the agent, so its crash or upgrade drops nothing. The cache has no age limit unless the freshness mode is `enforce`, but cached records expire: a node that can sync with nobody loses its ordinary peers 83 to 90 days after the last sync and keeps relays and the coordinator host (section 3.2).

### 4.5 Storage

`/var/lib/wgmesh-coord/coord.db`: SQLite in WAL mode through `rusqlite`, writes in `BEGIN IMMEDIATE` [R4 §7]. Tables `mesh`, `roster`, `record`, `redemption`, `freshness`, `audit`; every row carries `mesh_id`. Before numbered migrations run, the open database is copied with `VACUUM INTO`; a plain file copy of a WAL database can miss committed transactions [review]. When the store cannot be written the coordinator answers `Notice`, never `Ack`.

`wgmesh-coord restore --from-cache <file>` rebuilds the current state from any node's cache. Roster history comes only from a backup.

### 4.6 Admin interface

`wgmesh admin` talks to the local agent (`/run/wgmesh/agent.sock`) and to the coordinator (`/run/wgmesh-coord/admin.sock`, or the control stream from another member). Commands: `init`, `invite` (with `--dial` for a dial-out invite, section 3.3), `confirm`, `revoke`, `node set` (roles, tags, static endpoints, spoke endpoint), `spoke add | renew | rm | ls`, `policy check | plan | apply`, `authority add | rm`, `gateway rekey`, `log`, `backup create | restore`.

Signing happens in the CLI process; the daemons never load the authority key [J-sec graft 4]. Every change follows one sequence:

1. Read the base roster from the local agent and apply the checks of section 3.2.
2. Sign base + 1 and hand it to the local agent first. The agent verifies, applies and caches it, and sends `Head` at once to every peer with a live session.
3. Submit it to the coordinator.
4. Report separately: the local agent holds the serial; the coordinator accepted it, or is behind or refusing; how many online peers already answer with that serial.

A coordinator answer older than the agent's roster is reported as "coordinator is behind or withholding", with an offer to submit again. If the roster lists other agent nodes and the local agent has exchanged no `Head` with any of them since it started, or the coordinator was just restored, the CLI says so and wants `--force`: the base may be stale.

`wgmesh admin log` lists the coordinator's roster history; it is a convenience, not evidence, since nodes keep no history.

## 5. Data plane

### 5.1 Engines

**Linux: in-kernel WireGuard**, configured with `netlink-packet-wireguard` and `nl-wireguard`; links, addresses and routes with `rtnetlink` (all MIT [R2 §1.2]). `wireguard-tools` is not needed. `nl-wireguard` is young and has one maintainer [review]; it stays behind the kernel backend module, with `netlink-packet-wireguard` over generic netlink as the fallback. Kernel costs: reads are whole-device dumps, there are no notifications, and the endpoint follows every authenticated packet [R2 §1.1].

**iOS: `gotatun` 0.10.3** (MPL-2.0, unmodified, the current release [checked]) with `default-features = false, features = ["device", "ring"]`; `Device` exists only with the `device` feature and tokio is mandatory [J-del]. 0.10.3 is the minimum because of the TAI64N fix needed beside kernel peers [R2 §2]. The engine supplies its own `UdpTransportFactory` and `IpSend`/`IpRecv` [checked]; nesting, pins, the control stream, the filter and DNS attach there. The audit predates this code [R5 §11], so the version is pinned and the interoperability rig runs on every bump.

### 5.2 Backend contract

```rust
// in wgmesh-core; backends are used through generics, never as trait objects
pub trait WgBackend: Send {
    fn caps(&self) -> BackendCaps;                    // survives_agent_restart, poll_only
    fn configure(&mut self, dev: &DeviceSpec) -> impl Future<Output = Result<(), WgError>> + Send;
    fn apply(&mut self, ops: &[PeerOp]) -> impl Future<Output = Result<(), WgError>> + Send;   // ordered
    fn snapshot(&mut self) -> impl Future<Output = Result<Vec<PeerStats>, WgError>> + Send;
}
pub enum PeerOp {
    // declarative; psk None clears; initial_endpoint applies only when the peer is created
    Upsert { key: WgPub, psk: Option<Psk>, allowed_ips: Vec<IpNet>, keepalive_s: u16, initial_endpoint: Option<SocketAddr> },
    SetKeepalive { key: WgPub, keepalive_s: u16 },
    SetEndpoint { key: WgPub, endpoint: SocketAddr },
    SetEndpointIf { key: WgPub, expect: SocketAddr, endpoint: SocketAddr },  // read back, compare, write
    Remove { key: WgPub },
}
pub struct PeerStats { pub key: WgPub, pub endpoint: Option<SocketAddr>, pub handshake_age: Option<Duration>, pub rx_bytes: u64, pub tx_bytes: u64 }
pub enum WgError { NoDevice, Permission, Busy, Other(String) }
```

What both backends must guarantee. The namespace rig (section 14) pins each row on both, and the simulator's model backend asserts the same list:

| # | Guarantee | Kernel | GotaTun `Device` |
|---|---|---|---|
| C1 | Any authenticated packet moves the endpoint to its source | yes [checked] | yes [checked] |
| C2 | `SetEndpoint` keeps the session | yes [checked] | yes [checked] |
| C3 | `snapshot` returns the current endpoint | netlink dump | `peers()` [checked] |
| C4 | A queued data packet with no session starts a handshake to the current endpoint | yes [R2 §6] | read from source [review]; run in S5 |
| C5 | `rx_bytes` rises for data packets | yes | yes |
| C6 | An endpoint inside a prefix owned by another peer nests the session | sender side is a kernel selftest [checked]; relay and receiver [assumption: S2] | built by our transports [assumption: S5] |
| C7 | A pinned peer's nested datagrams cannot move its endpoint to a relay handle | filter drop before the WireGuard socket [assumption: S2] | our transport rewrites their source [assumption: S5] |

Where the backends differ, and what follows:

- **Counters.** The kernel counts handshake messages and keepalives in both counters; GotaTun counts keepalives in `tx_bytes` only [review]. The liveness rules of section 6.6 see keepalives; they are written so that this costs at most a spare `Probe`, and the simulator runs both flavours.
- **Handshake time.** The kernel reports a wall-clock stamp. The agent turns it into an age at read time, detects a new handshake by a change of the stamp, and treats a negative or implausible age as unknown.
- **AllowedIPs.** The kernel backend applies `Upsert` as a difference against the peer's current state: a keepalive-only change carries no AllowedIPs, additions go without the replace flag, and removals use `WGALLOWEDIP_F_REMOVE_ME` [checked] (from Linux 6.16 [review]) or, where the kernel rejects it, the replace flag. A wholesale replace would leave a live peer without prefixes for a moment. GotaTun's `modify_peer` does not take a prefix from its previous holder, so the netmap differ emits the shrinking `Upsert` first.
- **Creation.** A kernel peer created with a keepalive and no endpoint builds a handshake initiation, drops it, and is rate-limited for 5 s [review]. Hence `initial_endpoint` in the creating message; at boot, peers and endpoints are configured before the link goes up.
- **Restart.** An agent that starts beside a live device configures it, removes peers absent from the netmap, upserts the rest and never writes the endpoint of an existing peer.
- **`SetEndpointIf`** is not atomic on the kernel, and an agent-written endpoint looks exactly like a roamed one in the dump [checked]. Section 6.4 therefore takes no proof from the endpoint.

### 5.3 Socket ownership

The kernel owns UDP 51821, and 51820 on gateways. The agent never touches those sockets, opens no raw socket and needs no `CAP_NET_RAW`. On iOS the engine owns one dual-stack UDP socket and gives GotaTun a transport that maps destinations to that socket or to the nesting path; it converts IPv4-mapped addresses to plain IPv4 before sanitisation and before any endpoint comparison.

### 5.4 Packet flow on Linux

**Direct**, A to B: B's app address is routed to `wgm0`; AllowedIPs picks peer B; the encrypted datagram goes to B's endpoint, a real address.

**Relayed** through R: B's endpoint on A is the relay handle `[B's transport address in R's prefix]:51821`.

1. `wgm0` encrypts for B and addresses the datagram to B's transport address.
2. That address is routed to `wgm0` again. AllowedIPs gives R, whose entry owns R's transport prefix; `wgm0` encrypts a second time and sends to R's real endpoint. The kernel picks A's own transport address as source of the nested datagram (section 7.1).
3. R decrypts the outer layer, sees UDP between two transport addresses, forwards it in the kernel and encrypts it to B. R cannot read or alter the inner datagram.
4. B decrypts the outer layer. The inner datagram is addressed to B's own transport address, port 51821, so the kernel hands it to the WireGuard socket, which authenticates it as A's and, by roaming, records `[A's transport address]:51821` as A's endpoint.

Routing an encrypted WireGuard packet back into the same interface through another peer is tested upstream as "onion routing" [checked]. Relays and gateways have static endpoints and are always direct: a relay never uses a relay handle through itself, and a gateway is never reached through one.

**Spoke to node:** the packet arrives on `wgm-gw0`, passes the gateway's forward chain and leaves through `wgm0` like local traffic.

### 5.5 Packet flow on iOS

Outbound: utun descriptor, TCP limit, GotaTun encrypts, `UdpSend::send_to(packet, endpoint)`. A real endpoint goes out on the UDP socket. For a relay handle the engine wraps the datagram in IPv6 and UDP and feeds it back into GotaTun's IP input, where it is encrypted for the relay. The wrapper sets hop limit 64, its own transport address in that relay's prefix as source, both UDP ports to the WireGuard port, and a computed UDP checksum: kernel WireGuard drops IPv6 UDP with checksum 0 [review].

Inbound mirrors this: a decrypted packet for the engine's own transport address is unwrapped and returned through `UdpRecv` with the peer's transport address as source, so GotaTun roams as the kernel does; while the peer is pinned the source is its direct endpoint instead (section 6.4). Other decrypted packets pass the filter and go to utun, unless the engine consumes them (in-band port, control and sync streams, DNS).

**Our transports never wait.** GotaTun's five internal queues block instead of dropping, and its receive loop holds the device lock while it waits [review]. An `await` on a full queue in our `UdpSend`, `IpSend` or re-injection path could close a cycle of bounded queues and would stall `SetEndpoint` and `suspend`. Every such hand-off is a try-send that drops when full.

### 5.6 MTU

| Quantity | Value |
|---|---|
| Mesh MTU: route MTU on app prefixes, utun MTU, spoke `MTU =` | 1280 [R2 rec. 6] |
| Device MTU of `wgm0` and of the engine's IP side | 1360: a nested datagram for a 1280-byte packet is 1280 + 32 + 8 + 40 |
| Device MTU of `wgm-gw0` | 1280 |
| TCP limit on app routes | `advmss` 1160 (IPv4) and 1140 (IPv6) on Linux, SYN rewriting in the iOS engine |

| On the wire | IPv4 underlay | IPv6 underlay |
|---|---|---|
| Direct, 1280-byte packet | 1340 | 1360 |
| Relayed, TCP (at most 1200 bytes) | 1340 | 1360 |
| Relayed, 1280-byte non-TCP packet | 1420 | 1440 |

`advmss` sets only what a node advertises, the size of segments it receives. TCP between two nodes stays within 1200-byte packets because both ends clamp. Stock spokes do not; that is harmless because a gateway is never reached through a relay. Only non-TCP packets of 1201 to 1280 bytes on a relayed path exceed the direct size:

- IPv4 underlay: kernel WireGuard sends outer packets without the DF bit [checked], so a smaller path fragments them.
- IPv6 underlay: the sending kernel fragments once it knows the smaller path MTU, at once if its own link is smaller, otherwise after a Packet Too Big returns. A path below 1440 that filters that message black-holes exactly these packets [review].

`netcheck` probes 1420 bytes over IPv4 and 1440 over IPv6 to each relay.

### 5.7 WireGuard timers the design relies on

Rekey after 120 s, reject after 180 s, handshake retry every 5 s plus up to a third of a second of jitter for about 95 s; a session is created only when something is sent [R2 §6] [checked]. Two consequences shape section 6:

- A new handshake starts only 15 s after data went unanswered, and keepalives do not arm that timer [checked]. A healthy idle session shows handshake ages up to 180 s. "No handshake" is never a prompt signal; the path manager uses `Probe` round trips.
- A keepalive is not answered, and any received packet re-arms the receiver's own keepalive timer [checked]. Of two idle peers with the same interval often only one ever sends.

Persistent keepalive, set with `SetKeepalive` as the path changes (a change from 0 makes the kernel send one at once [review]):

| Peer entry | Keepalive |
|---|---|
| A relay or other static peer, from a node behind NAT | 25 s, in WireGuard, so the mapping survives an agent restart |
| Direct path between two NAT-ed Linux nodes | 25 s |
| Direct path where either end is a phone (`features` bit `mobile`) | 0; the pair returns to the relay after 45 s idle |
| Any peer reached through a relay handle | 0; the relay leg already has one |

## 6. Connectivity

### 6.1 Principles

1. **Relay first.** A pair without a static endpoint starts on the relay handle and has a working end-to-end session after one handshake. Direct paths are an upgrade [R1 lesson 3].
2. **WireGuard is the only authenticator, and only WireGuard ends a session.** A failed probe never removes a peer [R3 §8].
3. **The endpoint is where traffic goes, and WireGuard may move it at any time** (C1). The agent reads it to follow the path and never takes it as proof, because its own write and a roam to the same address look identical [checked]. It writes the endpoint in six cases only:
   - (a) creation: the first static candidate, a relay handle or the cached endpoint;
   - (b) a probe attempt: the candidate, then the relay handle again;
   - (c) commit: the candidate, when an upgrade succeeds while the endpoint shows a relay handle;
   - (d) fallback to a relay handle: failed commit, `Suspect` timing out, idle phone, path affected by a network change, relay failover;
   - (e) static reselection: the next candidate of a static peer, whatever the session state (C2 keeps the session);
   - (f) no-relay rotation: cached candidates for a peer with no session while no relay is live.
4. **Agents talk inside the end-to-end session**, as UDP between app IPv6 addresses, port 8766 on both sides. Cryptokey routing authenticates the sending host and the filter keeps the port to the agents (section 8.3), so these messages need no signature or sealing of ours.

### 6.2 Candidates

| Class | Source | Tried |
|---|---|---|
| `Local` | private interface addresses, sent in `PathOffer`; relays and gateways also publish their interface addresses in their node record | step 1, if on-link for one of our own interfaces |
| `Static` | `static_endpoints` of the roster member (`host:port`); names re-resolved on a network change and when the peer is stale | step 2 |
| `Portmapped` | UPnP, NAT-PMP or PCP mapping for the WireGuard port (`portmapper`); Linux, M5 | step 2 |
| `Global` | interface addresses that are not private, ULA, link-local or CGNAT space (in practice global IPv6), without deprecated temporary ones | step 2, at any site |
| `Reflexive` | `observed` in a `ProbeAck` from a member with the relay role: STUN inside the tunnel [R3 §7] | step 3 |

- **On-link, not a site hint.** iOS cannot read the gateway's MAC address [review], so no shared hint exists. Both platforms read their own prefixes with `getifaddrs`; a peer's `Local` candidate is tried when it lies inside one of them. Bridge and container interfaces are not offered; a candidate equal to one of our own addresses is skipped.
- **Global** addresses allow a simultaneous open between two IPv6 hosts; home gateways filter IPv6 statefully, so both sides still send [R3 §1].
- **Reflexive** addresses are valid for the WireGuard socket itself: the observer reports what its own WireGuard saw. Only relays are believed. The value is refreshed by a `Probe` to a relay when older than 30 s at the start of a round, after a local network change and after a `Suspect` fallback. A node on a relay's own LAN gets none from it: `observed` is private, or a hairpin mapping that is discarded when the relay's local endpoint is on-link.
- Two relays that report different ports reveal a mapping that varies by destination; `netcheck` and `status` show it, and if both sides of a pair have one, its back-off starts at 10 minutes. The reflexive step still runs.
- **iOS and NAT64.** The engine resolves static endpoints with `getaddrinfo` (flags 0, literals included) at start and on every network change, as the stock client does [review]. Other IPv4 candidates are not synthesized in version one (S6).

**Sanitisation.** A candidate from any source, the roster included, is dropped if it is loopback, unspecified, multicast, broadcast, link-local, has port 0, or lies inside the mesh IPv4 prefix or ULA /48; this is also the only loop protection. Private addresses are accepted only as `Local`. At most eight candidates per peer. Addresses travel unmapped, 4 or 16 bytes. Relay handles are never accepted from the network.

### 6.3 In-band messages (formats in section 13.4)

- `Probe{txid, round, step}`. Step 0: "answer me on whatever path you use". With a step: the first datagram of an upgrade exchange.
- `ProbeAck{txid, observed}` answers a step-0 `Probe`, and a `Probe` with a step from an unknown round (section 6.4); `observed` is the sender's current endpoint for the prober if that is a real address.
- `PathOffer{offer_id, epoch, candidates[]}` and `PathAnswer{offer_id, epoch, candidates[], declined}` exchange candidates and start a round.
- `Commit{txid}` and `CommitAck{txid}` complete an upgrade.
- `Head{serial, roster_hash, fresh_time}`: roster gossip (section 10.3).

`epoch` is the generation of the sender's candidate set: it starts at the wall-clock second of agent start and rises with every change, so also across restarts; an offer with a lower epoch than the last one seen from that peer is ignored. `offer_id` is random and names the round. A node accepts one new `PathOffer` per peer per 10 s; retries carry the same `offer_id`.

### 6.4 Pins and the upgrade exchange

**Why roaming alone is not enough.** The kernel sets the endpoint from every authenticated packet in arrival order [checked]. During an upgrade both paths deliver and the relay path is slower, so packets still in flight through the relay move the endpoint back, and that side's traffic then pulls the other side back. Under a bulk TCP flow an unassisted upgrade almost never converges [review]; NetBird pauses its relay proxy for the same reason [checked].

**Pin.** `pin(peer)` hides the relayed path from WireGuard for one peer, so that its endpoint can only be what the agent wrote or a direct source (C7).

- Linux: the peer's transport addresses go into the nftables set `pinned`, and the input chain drops nested datagrams from that set before the WireGuard socket. Elements carry a 2 s timeout as a dead-man limit, are deleted when the pin ends, and are written over the nf_tables netlink API, since spawning `nft` would outlast the pin.
- Engine: the nesting transport hands a pinned peer's nested datagrams to GotaTun with the peer's direct endpoint as source (NetBird's `RedirectAs`), so nothing is dropped once that endpoint is set. The kernel filter cannot rewrite across address families.

A pin is installed `PIN_SETTLE` (2 ms) before the write it protects, so that datagrams already past the filter drain, and is removed before any relay-handle write.

**Invariant.** A `Probe` with a step, a `Commit` and a `CommitAck` are sent only while the sender has the receiver pinned and its endpoint for the receiver is a real address. They travel direct or not at all, so **receiving one proves the direct path from sender to receiver**. No proof is read from a snapshot.

```
attempt(peer, cand, round, step):                  # prober; peer is not Direct
    pin(peer); wait PIN_SETTLE
    apply(SetEndpoint{peer, cand})
    send Probe{txid, round, step}
    hold: every 2 ms read the in-band socket, then the counters;
          end when tx_bytes has advanced and 4 ms have passed, or at 20 ms
    if Commit{txid} arrived: go to "committed"
    if this side sent a Commit meanwhile: stop; its pin now runs for T_PIN
    unpin(peer); apply(SetEndpointIf{peer, expect: cand, endpoint: relay handle})

on Probe{txid, round, step > 0} of the current round:            # responder
    pin(peer) for T_PIN; wait PIN_SETTLE if the pin is new
    apply(SetEndpointIf{peer, expect: relay handle, endpoint: the step's candidate for the prober})
    if the endpoint is still a relay handle (no such candidate): unpin; stop
    send Commit{txid}

committed, on Commit{txid} for an own Probe of this round:        # prober, also after its hold
    pin(peer) for T_PIN; wait PIN_SETTLE if the pin is new
    apply(SetEndpointIf{peer, expect: relay handle, endpoint: cand})
    state = Direct; send CommitAck{txid}

on CommitAck{txid} while pinned:  state = Direct                  # responder

pin ends without CommitAck:                                       # responder
    unpin; apply(SetEndpoint{peer, relay handle})
    send Probe{step 0} through the relay now and once more after T_PIN
    skip this candidate pair for the rest of the round
```

- `SetEndpointIf{expect: relay handle}` keeps an address WireGuard already roamed to; it may differ from the candidate (a prober behind a hard NAT) and is the better one.
- Both sides attempt at the same instants, so each is prober and responder at once; a side that has sent a `Commit` keeps its endpoint until its pin ends.
- A `Probe` with a step from an unknown round is answered with `ProbeAck` and proves nothing.
- `T_PIN` covers the exchange and the draining of the relay path; when both pins end, both endpoints are real and nothing is in flight through the relay.
- On a wired LAN or an unshaped veth pair the `Commit` returns inside the hold, and the prober never restores.

**Cost.** A dead candidate costs, per attempt, the data sent to the peer during the hold and, on Linux, the relayed data arriving during settle and hold: 6 to 22 ms, which TCP repairs. A successful upgrade under load loses, on Linux, about what was in flight through the relay, once. A path that works one way only costs one `T_PIN`, once per round. Under heavy load a responder whose endpoint was already moved back writes the plan's candidate, which is wrong for a peer behind a hard NAT; that pair tries again next round.

The exchange is new: [assumption: S2] on the kernel, S5 on the engine. Section 16.1 has the test, the pass criterion and the fallback.

### 6.5 Probe round

1. A side sends `PathOffer` when a `Relayed` peer becomes active, when its own candidates change, or when the back-off timer fires for an active pair; the other replies with `PathAnswer`. If both offer at once, the offer of the lower `node_id` stands. An answer with `declined` (the phone, for an idle peer or beyond its four direct peers) starts no round; the offerer waits for the other side to offer.
2. The round starts on each side when the `PathAnswer` is sent, respectively received; the attempt spacing absorbs the offset of one relay delay.
3. Both compute the same plan. Step 1: `Local` with `Local` where on-link. Step 2: `Static`, `Portmapped` and `Global`, paired by address family; a side with nothing in these classes is represented by its reflexive address, or by nothing. Step 3: `Reflexive` with `Reflexive`.
4. Each step lasts 1.5 s with attempts at 0, 300, 700 and 1100 ms from both sides: the simultaneous open that port-restricted NATs need [R3 §1].
5. The first success ends the round. After the last step without one the pair stays `Relayed` and the back-off timer runs.

This reaches pairs where one side has a static, port-mapped or openly reachable endpoint, pairs on one LAN, pairs with global IPv6, and pairs of NATs with endpoint-independent mapping. A hard NAT facing port-dependent filtering stays relayed [R3 §1].

**No relay.** With no live relay there is no session to carry a round. The agent writes static, global or on-link local candidates from cached records (case f), 5.5 s each, because WireGuard sends at most one initiation per 5 s plus jitter, and lets the handshake retries do the punching: innernet's slow method [R3 §7]. A completed handshake makes the pair `Direct`.

### 6.6 Path state machine, per peer

```mermaid
stateDiagram-v2
  [*] --> Static: peer has static endpoints
  [*] --> Passive: this node is a relay and the peer has none
  [*] --> Relayed: otherwise, a relay is live
  [*] --> Unreachable: otherwise
  Relayed --> Probing: round starts
  Probing --> Direct: Commit or CommitAck (6.4)
  Probing --> Relayed: plan exhausted, network change, newer offer
  Relayed --> Suspect: snapshot shows a real address outside a round
  Direct --> Suspect: TRUST lapsed
  Suspect --> Direct: ProbeAck, endpoint still real
  Suspect --> Relayed: SUSPECT_WAIT over, relay handle written
  Suspect --> Unreachable: SUSPECT_WAIT over, no live relay, endpoint kept
  Direct --> Relayed: snapshot shows a relay handle
  Relayed --> Relayed: failover to the next live relay
  Relayed --> Unreachable: no live relay
  Unreachable --> Relayed: a relay is live
  Unreachable --> Direct: handshake completes on a cached candidate
  Static --> Static: reselection
```

- **State follows the endpoint.** A real address outside a round (a late direct packet from a peer that still believes the path direct, or an agent restart beside live sessions) puts the peer in `Suspect`, which confirms it or writes the handle back. An endpoint inside a relay prefix that is not the peer's handle is rewritten to the handle.
- **`Suspect` is a question, not a verdict.** `TRUST` lapses routinely on healthy paths: a receiver with nothing to send answers data with a keepalive only after 10 s, and on an idle pair only one side sends keepalives [checked]. Each lapse costs one `Probe` and `ProbeAck`; no periodic heartbeat is sent.
- **`Passive`** is the relay's view of a NAT-ed peer: the endpoint is learned by roaming, or from the cache at boot, and the relay never probes or writes it.
- A `PathOffer` received in `Direct` is answered; a round starts only if the candidate lists changed or this side has left `Direct`.
- A round that has started runs to its end even if the relay is lost meanwhile: its datagrams travel direct. If it fails, the `Relayed` rules apply as usual, failover to the next live relay or `Unreachable`.
- A direct path that dies in one direction resolves itself: the side that sends without receiving becomes `Suspect`, writes the relay handle and sends through the relay; the direct path has drained by then, so that packet moves the other side as well. At most 9.5 s under traffic, plus the relay round trip.

**Static peers** (relays, gateways and, in shape 1, the coordinator host) are always direct and never run rounds. They are a node's way to everything else, so they get a prompt rule, case (e). On a network change, after a wake whose gap reaches `WAKE_GAP`, and when a static peer is stale (a shorter wake only sends the `Probe` of section 6.8, and an unanswered one makes the peer stale):

1. Order its candidates: the winner remembered for the current site key, on-link `Local`, `Static` (names re-resolved), `Global`, remaining `Local`.
2. Write the first, whatever the session state, and send `Probe{step 0}`; the session survives the write, so no handshake is needed.
3. A `ProbeAck` within `PROBE_WAIT` settles it and the winner is remembered. Otherwise write the next candidate and probe again.
4. After one unanswered pass, or with no valid session (handshake age absent or at least 180 s), dwell `HUB_ROTATE` per candidate, so that WireGuard's own initiations reach each one.

A static peer is checked for staleness when `TRUST` lapses on it. Leaving home Wi-Fi with the hub's LAN address in place is repaired in `NET_DEBOUNCE` plus 1.5 s per wrong candidate, not in the minutes a missing handshake takes to show [review].

| Timer | Value | Effect |
|---|---|---|
| `STATS_TICK` | 1 s with traffic, 5 s idle | snapshot interval; during a round the driver also ticks at every deadline |
| `PIN_SETTLE`, hold | 2 ms; 4 to 20 ms | section 6.4 |
| `T_PIN` | max(300 ms, 2 x offer round trip), at most 1 s | commit window |
| `OFFER_TIMEOUT` | 3 s, three tries | then back-off |
| `ROUND_BACKOFF` | 30 s, 2 min, 10 min, then 1 h | next round for an active `Relayed` pair; reset by a local network change; a peer's new candidates shorten it once per step at most |
| `TRUST` | 6.5 s without `rx` while `tx` advanced by more than a keepalive (32 bytes) per tick | `Direct` to `Suspect`; stale check of a static peer |
| `SUSPECT_WAIT` | 1.5 s; `Probe` at 0 and 500 ms | then relay handle, one `Probe` through the relay, next round after 5 s |
| `PROBE_WAIT` | 1.5 s | static reselection per candidate, with a session |
| `HUB_ROTATE` | 5.5 s | static reselection and no-relay rotation per candidate, without a session |
| `RELAY_LIVE` | 60 s | a relay is live while `rx` from it advanced or a `ProbeAck` arrived within this time. A relay in use, meaning it carries an active `Relayed` pair or the signalling of a round, gets a `Probe` when silent for 30 s; a relay that is needed and not live gets one first, and its `ProbeAck` makes it live. Idle relayed pairs cause no probes |
| `RELAY_FAILOVER` | `TRUST` plus `SUSPECT_WAIT`, or 5.5 s without a first handshake | a `Relayed` pair moves to the next live relay |
| `IDLE` (phone) | 45 s without traffic | direct peer returns to the relay handle; one `Probe` through the relay tells the peer |
| `NET_DEBOUNCE` | 1 s | address and route events |
| `WAKE_GAP` | 10 s jump of the sleep-counting clock | treated as a network change |

Trust and idle values start from Tailscale's constants [R3 §2]. Direct paths are not ranked by latency: the first committed candidate in class order wins, and only a failure moves a pair back to the relay.

### 6.7 Relay

- **Protocol:** none. The relayed session is stock WireGuard between the two ends, carried as UDP between transport addresses inside each end's session with the relay.
- **Who can relay:** a Linux member with a static endpoint, the roster role `relay` and a `node_id` of at most 4095 (section 7.1). The coordinator cannot appoint one.
- **Forwarding.** `net.ipv6.conf.wgm0.force_forwarding = 1`, per interface, and one forward rule: UDP on the WireGuard port between transport addresses of pairs that policy connects. The kernel forwards, also while the relay's agent restarts. The sysctl exists from Linux 6.17 [review]; on an older kernel the agent refuses the relay and gateway roles. The manual alternative is global IPv6 forwarding, with `accept_ra = 2` on uplinks configured by router advertisements and our forward chain as the boundary.
- **Flags can be reset behind the agent**: a write of 0 to `net.ipv6.conf.all.forwarding` clears `force_forwarding` everywhere without notification, and a change of `net.ipv4.ip_forward` overwrites every interface's IPv4 flag [review]. The agent reads its flags on the idle tick, rewrites them and reports it in `doctor`.
- **Authentication:** WireGuard. The relay accepts a transport source address only from the peer that owns it; a receiver accepts nested datagrams only from a relay's transport prefix.
- **What a relay can do** beyond metadata, drop and delay: keep a pair on itself, by dropping the candidate exchange, by a false `observed`, or by replaying a withheld authentic packet, which moves the receiver's endpoint back within the replay window. It cannot forge or alter a nested datagram.
- **Liveness and choice** (shape 2 has two relays, one transport prefix each). Where relay and coordinator are one host the control `Ping` keeps the relay live. The handle written for a pair is on the relay WireGuard last roamed to for that peer, if live, otherwise on the first live relay in roster order. A sender's session with a relay says nothing about the receiver's, so a `Relayed` pair that sends without receiving for `RELAY_FAILOVER` moves to the next live relay. Without a live relay, relayed pairs become `Unreachable` and direct pairs continue.
- **If S2 fails on nested sessions:** each relayed peer gets a loopback endpoint served by a UDP socket in the agent, which carries the ciphertext between transport addresses itself (NetBird's unprivileged variant [R2 §5]) and pauses and redirects like NetBird's proxy, which replaces the pin. Relay forwarding stays in the kernel.

### 6.8 Network change, sleep and wake

Triggers: rtnetlink address and route events on Linux, `NWPathMonitor` on iOS, a `WAKE_GAP`. The clock fed into the core counts sleep (`CLOCK_BOOTTIME`, `mach_continuous_time`).

**Only real changes count.** The kernel reports an address event at every router advertisement that refreshes an address [review], and the agent's own routes are events too. After the debounce the agent ignores events on `wgm*` and routes with its own protocol number, then compares with the previous state: local candidates, site key, default route and, per direct peer, the source address and interface the kernel would use for its endpoint (one route lookup). If nothing differs, nothing happens. Otherwise:

1. Static peers: reselection, at once.
2. A direct peer whose source address or interface changed is affected. If a relay is live, write the relay handle and send one `Probe` through it; with no live relay never write a handle and run the `Suspect` probe on the current path.
3. Refresh the reflexive address. Send `PathOffer` to active peers if the candidate list changed; other direct peers are left alone.

On iOS no route lookup is available, so a change of the primary interface or its addresses marks all peers affected.

**iOS sleep and wake.** The engine suspends the GotaTun device on every `sleep` and resumes it on every `wake`; resume rebinds the socket and clears sessions [checked]. On every wake it sends one `Probe` to each static peer and to each peer that was active before the sleep, which starts the handshakes and lets the peers' kernels replace their half of the old session. The full network-change reaction runs only when the gap reaches `WAKE_GAP` or the path changed. S6 decides whether the engine, on a path change while awake, keeps socket and sessions or suspends and resumes as Mullvad does.

### 6.9 Mobile power budget

- Awake and idle: one 25 s keepalive to the hub and one control ping per 55 s; nothing towards idle peers.
- Rounds start only for active peers and back-off rounds run only for active pairs, on both platforms; in-band datagrams do not make a peer active. At most four direct peers are kept; further offers are declined.
- After `IDLE` the phone writes the relay handle and sends one `Probe` through the relay, so the peer follows instead of keeping a direct endpoint whose NAT mapping is about to expire.
- Asleep: nothing of ours runs; a sleeping phone is not promised reachable.

## 7. Addressing, DNS and routes

### 7.1 Addresses

At `init` the admin CLI picks:

- **`mesh4`**: a random /24 inside 100.64.0.0/10, for example `100.80.7.0/24`. `--cidr4` accepts a shorter prefix, down to /16, for a mesh that expects churn; the price is a higher chance of colliding with a carrier's CGNAT address, about 1 in 64 for a /16 against 1 in 16,000 for a /24.
- **`ula`**: a /48 derived from the first 40 bits of SHA-256(`mesh_id`), for example `fd5e:1c2b:3a49::/48`.

`node_id` is a 16-bit number assigned in the roster to members, spokes and invites and never reused. A mesh therefore holds as many ids over its lifetime as `mesh4` has host numbers, 254 for a /24; `invite` and `spoke add` refuse to issue an id without an IPv4 address and say why. Relays need a `node_id` of at most 4095, which keeps transport subnets clear of the sentinel subnet. With N = `node_id` and R = a relay's `node_id`:

| Address | Form | Example (node 3, relay 1) |
|---|---|---|
| App IPv4 | `mesh4` base + N | `100.80.7.3` |
| App IPv6 | `ula::N` in subnet 0 | `fd5e:1c2b:3a49::3` |
| Transport, per relay | `ula:(0x1000+R)::N` | `fd5e:1c2b:3a49:1001::3` |
| Engine DNS sentinel (iOS) | `ula:ffff::53` | `fd5e:1c2b:3a49:ffff::53` |

**On the interfaces.** `wgm0` carries the app IPv4 as /32, the app IPv6 as /128 and one transport address per relay as /128. `wgm-gw0` carries none, and every spoke route names the gateway's app address as `src`. Wider prefixes would make the kernel add prefix routes without `mtu` and `advmss`. A /128 transport address wins IPv6 source selection for transport destinations, which nesting needs. Without `src` the gateway would send IPv4 to a spoke from its LAN address, which the stock app drops [review].

Spokes get app addresses only. Agents talk over IPv6 app addresses, so the agent enables IPv6 on `wgm0` whatever the host default is.

### 7.2 AllowedIPs

- Ordinary node N: N's two app addresses.
- Relay R, on other nodes: R's app addresses and R's transport /64.
- Node N, on relay R: N's app addresses and N's transport address in R's prefix.
- Gateway G, on other nodes: G's app addresses and those of G's unexpired spokes.
- Spoke, on `wgm-gw0`: its two app addresses.

No prefix ever moves between peers because of a path change.

### 7.3 Routes

Main table, with a private protocol number so that the agent removes only its own:

```
100.80.7.0/24            dev wgm0  mtu 1280 advmss 1160
fd5e:1c2b:3a49::/64      dev wgm0  mtu 1280 advmss 1140
fd5e:1c2b:3a49:1001::/64 dev wgm0                                 # transport prefix of relay 1
100.80.7.20/32           dev wgm-gw0  src 100.80.7.1              # on the gateway, one pair per spoke
fd5e:1c2b:3a49::14/128   dev wgm-gw0  src fd5e:1c2b:3a49::1
```

No fwmark and no policy routing: real endpoints are never inside a mesh prefix. One route per spoke on `wgm-gw0` also satisfies the strict reverse-path filter set on this machine [local].

### 7.4 DNS

Names are `<name>.mesh.internal`, taken only from the signed roster. The suffix is a roster parameter; ICANN reserved `.internal` for private use (board resolution 2024.07.29.06) [checked].

- **Responder.** One small codec in `wgmesh-core` serves both platforms: one question; A, AAAA, PTR or NXDOMAIN; answers of at most 512 bytes; tolerant of the EDNS OPT record systemd-resolved adds. The decoder is a fuzz target.
- **Linux.** The agent answers on its own app addresses, port 53, for the local resolver only; the filter admits that port from loopback alone. It runs `resolvectl dns wgm0 <own address>` and `resolvectl domain wgm0` with routing-only domains [R5 §1]: `~mesh.internal` and the reverse zones of `mesh4` and the ULA, because systemd-resolved routes reverse lookups by domain too [review]. `resolvectl revert wgm0` on stop. Names resolve with the hub down. A host without systemd-resolved gets no mesh names in version one.
- **iOS app.** `NEDNSSettings` with `matchDomains = ["mesh.internal"]` and the sentinel as server; the engine answers [R5 §7].
- **Stock spoke.** No `DNS =` line: the stock app makes any DNS server the resolver for all queries [J-fit]. Spokes use addresses.

## 8. Access policy and enforcement

### 8.1 Model

Policy is a TOML text inside the roster, hence owner-signed: default deny, allow-only, stateful.

```toml
version = 1

[[allow]]                # written by init: nodes reach everything
src   = ["kind:node"]
dst   = ["*"]
ports = ["*"]

[[allow]]                # written by init: what spokes reach; narrow it here
src   = ["kind:spoke"]
dst   = ["*"]
ports = ["*"]

[[test]]
src   = "phone-stock"
allow = ["box2:tcp/22"]
```

Selectors: `*`, a node or spoke name, `tag:x`, `kind:spoke`, `kind:node`. Tags live in the roster entry, so a device cannot tag itself. Ports: `*`, `icmp`, `tcp/N`, `udp/N`, ranges. `spoke add` prints what the new spoke can reach under the current policy.

Infrastructure rules are implicit. Every node accepts, from nodes only: the in-band port 8766 (from source port 8766), the sync port, nested WireGuard from relay transport prefixes, and echo requests from visible peers. The coordinator host also accepts the control port, from nodes and from the address of an open invite. These ports are closed to spokes and everyone else before the compiled rules run. A member tagged `infra` (a rented relay) matches `*` in no rule and so reaches nothing but the infrastructure ports; `wgmesh admin` suggests the tag when the relay role goes to a member other than the admin host.

**A narrowed policy also stops open flows.** Only packets in the reply direction of a tracked flow take the stateful shortcut; packets in the original direction pass the rules every time. A flow whose rule is removed stops at its next packet after the table swap, within 2 s of `apply`. `revoke` remains the complete cut.

### 8.2 Compilation

```rust
pub fn compile(roster: &Roster, me: NodeId) -> Result<Compiled, PolicyError>;
pub struct Compiled {
    pub visible: BTreeSet<NodeId>,                // peers that get an entry
    pub ingress: Vec<Rule>,                       // source prefixes, protocol, ports
    pub forward: Vec<FwdRule>,                    // gateway only: spoke-to-mesh tuples, both directions
    pub relay_pairs: Vec<(Ipv6Addr, Ipv6Addr)>,   // relay only
}
```

A pure function, run on every node over the verified roster. `build_netmap` (section 12.2) first removes spokes past their `not_after` and expired records, with the wall clock it is given, so every node drops an expired spoke, not only its gateway. The coordinator never produces a filter, so it cannot widen one [J-sec graft 7]. The price: every member sees the whole roster, the policy text and all records; per-node signed views are the later answer.

Admin pipeline: `policy check` runs the `[[test]]` cases offline. `policy plan` prints the reachability difference and the hash of the resulting roster. `policy apply --plan <hash>` signs only if the roster still has that hash [J-sec graft 6]; a failing test refuses the apply. Rollback is an older text under a new serial.

### 8.3 Enforcement points

1. **Visibility.** A peer entry exists only for nodes with an allowed flow in either direction, plus relays, the coordinator host and gateways. No entry means no peer and no route; it does not hide the node's record.
2. **Destination filter, the authoritative one** [R4 rec. 6]. Linux: table `inet wgmesh`, replaced atomically through `nft -f -`. iOS: a stateful filter in the engine with a 2048-flow table, applied to decrypted packets before utun. Both come from the same `Compiled` value, use the same reply-direction rule and are tested differentially.
3. **Gateway forward chain** for spokes, in both directions, since a spoke cannot filter.
4. **Relay forward rule**: only pairs in `relay_pairs`.

The Linux table in outline (base chains at priority `filter - 10`; port numbers are the defaults of the record and parameter fields):

```
set pinned { ipv6 addresses, element timeout }                 # section 6.4
input
    accept  iif lo
    drop    mesh source address on any interface other than lo, wgm0, wgm-gw0
    (the rest applies to packets from wgm0 or wgm-gw0)
    drop    wgm0: udp 51821 from @pinned
    drop    destination is not one of this node's app addresses (wgm0: or transport addresses, udp 51821 only)
    accept  ct state related;  ct state established ct direction reply
    accept  wgm0: udp 51821 from relay transport prefixes
    accept  wgm0, source a node: udp 8766 from port 8766; tcp 8767
    accept  wgm0, coordinator host, source a node or an open invite: tcp 8765
    drop    anything else to 8765, 8766, 8767 or port 53
    accept  echo-request from visible peers; compiled ingress rules
    drop    everything else
forward, entering or leaving wgm0 or wgm-gw0
    wgm0 to wgm0: accept udp 51821 between transport addresses of a pair in relay_pairs; drop the rest
    accept  ct state related;  ct state established ct direction reply
    accept  wgm-gw0 to wgm0 and back: compiled spoke rules
    drop    everything else
output, leaving wgm0
    drop    udp to or from port 8766 unless the sending socket belongs to root
    drop    tcp to port 8765 or 8767 unless the sending socket belongs to root
```

- Loopback comes first: a node's traffic to its own mesh address, including systemd-resolved's queries to the responder, arrives on `lo` with a mesh source [review].
- The pin rule precedes the stateful shortcut, which would otherwise pass a pinned peer's nested datagrams as replies.
- The destination rule keeps a member from reaching, through `wgm0`, services bound only to the node's LAN or bridge addresses.
- The output rules keep unprivileged local processes out of the agents' channel and away from other nodes' control and sync ports, which serve the roster and records without further authentication; the coordinator's replies leave from port 8765 and are not affected. The iOS engine drops packets read from utun whose destination port is 8765, 8766 or 8767. A local process can still open ordinary connections into the mesh as its host, within policy.
- The final `drop` in `forward`, not the forwarding sysctl, keeps mesh and spoke traffic out of the LAN and the LAN out of the mesh: the sysctl only decides whether packets received on an interface may be forwarded at all [checked] [J-sec]. A drop in any base chain is final and an accept is not [R5 §1], so ufw must accept what we accept (section 11.1).
- The reply-direction rule is checked in the namespace rig. If it misbehaves, the fallback is the plain `established` accept with the documented meaning "new flows only"; deleting conntrack entries is no fallback, since loose TCP pickup re-creates the flow [review].

## 9. Stock WireGuard app as a spoke (R2)

### 9.1 Creating one

Where gateway and authority key share a host (shape 1): `sudo wgmesh admin spoke add phone-stock [--pubkey K] [--expires 180d] [--lan-endpoint 192.0.2.10]`.

1. Picks the next free `node_id`; generates an X25519 key pair and a 32-byte PSK in the CLI process, or takes `--pubkey` for a key created in the app.
2. Signs a roster with `Spoke{node_id, name, wg_pub, gateway, tags: ["spoke"], psk_commit, not_after}`; `psk_commit` is SHA-256 over a label, `mesh_id`, `node_id` and the PSK.
3. Hands the PSK to the local agent over its socket. The agent stores it only if it matches the `psk_commit` of a verified roster entry. The coordinator never sees it.
4. Prints a terminal QR code (`qrcode`) and the text, then wipes the private key:

```
[Interface]
PrivateKey = <shown once, never stored>
Address = 100.80.7.20/32, fd5e:1c2b:3a49::14/128
MTU = 1280

[Peer]
PublicKey = <gateway key of wgm-gw0>
PresharedKey = <psk>
Endpoint = home.example.net:51820
AllowedIPs = 100.80.7.0/24, fd5e:1c2b:3a49::/64
PersistentKeepalive = 25
```

Only the mesh prefixes are routed. `Endpoint` is the gateway member's owner-signed `spoke_endpoint` (`init --endpoint host[:port]` sets it for the hub); the port the gateway listens on is `gw_port` in its node record, 51820 by default. Because the private key is not kept, `--lan-endpoint` must be given now; adding it later means `spoke rm` and `spoke add`.

**Gateway on another host (shape 2).** The command splits, and the PSK still never leaves the gateway:

1. On the gateway, with no authority key: `wgmesh spoke prepare phone-stock` generates the PSK (and the key pair unless `--pubkey` is given), keeps the PSK pending, prints the public key and `psk_commit`, and waits.
2. On the authority machine: `wgmesh admin spoke add phone-stock --gateway vps --pubkey K --psk-commit C` signs the roster.
3. The gateway's agent installs the spoke when a verified entry matches the pending PSK; the waiting command then prints the QR code and wipes the private key.

### 9.2 On the gateway

- `wgm-gw0` is a second kernel interface with its own long-lived key on UDP 51820, the port the interim star already forwards. The mesh key can rotate without touching a QR code [J-sec graft 3] [J-del graft 9].
- The agent installs a spoke peer only from a verified, unexpired roster entry whose PSK it holds.
- M1 needs no forwarding: the spoke reaches the gateway's own addresses through the input chain. From M2 the agent sets `net.ipv4.conf.<if>.forwarding` and IPv6 `force_forwarding` on `wgm-gw0` and `wgm0` (section 6.7) and compiles the spoke's rules into the forward chain. Other nodes route the spoke's addresses to the gateway because the signed roster says so, filter on the spoke's source address again, and drop the spoke at its `not_after` themselves.

### 9.3 Lifetime

- Default expiry is 180 days; `--expires never` is allowed and flagged in `status`.
- `wgmesh admin spoke renew phone-stock --expires 180d` signs a new roster. Keys and PSK are unchanged, so the phone needs no new QR code; it can be run over the spoke's own tunnel before the entry lapses. `status` shows how often a spoke was renewed.
- `status` and `doctor` show the days left from 30 days before expiry. A spoke that lapses while the owner is away is cut off until the owner reaches the authority machine another way.

### 9.4 What a spoke cannot do

- Use a direct path to anything but its gateway, or a relay.
- Receive key, endpoint, peer, policy or DNS updates. A changed gateway key or address plan means a new QR code.
- Move with the gateway role. A spoke is bound to one gateway's key, PSK store and endpoint; if the role moves, existing spokes stay on the old gateway or are re-issued (`spoke rm`, `spoke add`, new QR code).
- Follow a changed home address while the tunnel is up: the app resolves `Endpoint` only when the tunnel starts [J-fit] [review], so the user toggles the tunnel.
- Work on the home Wi-Fi if the router has no hairpin (S1). Remedy: `--lan-endpoint` prints a second QR code with the gateway's LAN address, a second profile switched by hand. iOS keeps one VPN configuration enabled and the stock app arms on-demand rules only for that one [review], so two profiles cannot hand over by Wi-Fi name. Alternatively the main profile gets an on-demand rule that excludes the home network, and at home the hub is reached by its LAN address.
- Resolve mesh names.

### 9.5 Security cost

- The gateway decrypts and re-encrypts spoke traffic; `status` marks spoke flows as gateway-visible. The gateway can impersonate its unexpired spokes, and only them.
- The private key crossed a terminal and a camera unless `--pubkey` was used. It is static, and expiry bounds it. The PSK sits in the same QR code, so it does not limit a leaked code; it protects recorded traffic between spoke and gateway against a later break of X25519 [R4 §5].
- The coordinator cannot add a spoke: gateways take spokes only from the signed roster, and the PSK never leaves the gateway.

## 10. Security

### 10.1 Threat model

| Adversary | Gets | Does not get |
|---|---|---|
| Network attacker | addresses, timing, volume; can block UDP and with it the mesh | content; any reply from the two UDP ports without a valid key; any listening TCP, TLS or HTTP surface. From M5 the agent, as a client, parses port-mapping replies from LAN devices |
| Malicious member | what policy allows; the roster, policy text and all node records; the agents' in-band and sync ports on nodes that hold it as a peer; false statements about its own endpoints, which make those peers probe addresses it names | other source addresses (a relay owns its transport prefix, a gateway its spokes); flows the destination filter denies; any change of membership; a say in another node's reflexive address, unless it is a relay |
| Local unprivileged process on a node | connections into the mesh as that node, within policy | the agents' in-band channel; the control and sync ports of other nodes; the coordinator's listener; keys |
| Stolen node | its keys until revoked (Linux keys are root-only files); its cache, that is the roster and the last endpoints of all peers; on a gateway the spoke PSKs | other nodes' keys; past traffic (forward secrecy); authority, unless it is the authority machine |
| Stolen backup or snapshot | an offline target for passphrase guessing and, with the passphrase, a clone of the hub. Root-readable filesystem snapshots keep old key files and PSKs after a rekey or spoke removal | anything, without the passphrase |
| Compromised relay | every NAT-ed node's real address and online time; who talks to whom and how much; handshake timing; drop and delay; the power to keep a pair relayed (section 6.7) | plaintext of agent pairs; injection; membership |
| Compromised gateway | plaintext of its spokes; injection as its unexpired spokes, which under the default policy reach everything | traffic between agents; other source addresses |
| Compromised coordinator process | roster, records, presence; refusal of service; delay of updates towards a node that reaches no other peer (section 10.3) | adding or altering a member, spoke, name, tag, role or policy; a say in what the owner signs; swallowing a roster; connections as the hub; dynamic endpoints; PSKs; traffic |
| Stolen authority key | full control of the mesh: membership, policy, future traffic, and replacing the authority set so that the owner is locked out | past traffic. Recovery is a new mesh, unless the stolen key is second in rank and an offline first key exists (section 3.6) |

### 10.2 Shape 1, said plainly

Until a role moves off the laptop, coordinator, relay, gateway, witness and the sealed authority key share one host. Root on that host reads spoke traffic at once, sees all metadata, can stop the mesh, and obtains the authority key the next time the owner types the passphrase. The separation is real in three cases: against a network attacker; when only the unprivileged coordinator process is compromised; and once a role moves to a VPS, which then holds nothing beyond availability and metadata.

Disk encryption and the passphrase protect the powered-off machine and backups. The price is availability: the hub's root filesystem needs a passphrase at the console [local], so the hub does not return from a reboot unattended. Never reboot it over the tunnel; a kernel update or a power loss longer than the battery takes shape 1 down until someone is home. The ways out are the owner's choice: TPM-bound unlock, which weakens exactly this powered-off protection, or acceptance with shape 2 as the mitigation. `doctor` warns about it.

### 10.3 Withheld and stale state

A hostile coordinator cannot forge; it can try to withhold a new roster, for example one that revokes a device.

1. **The signer's agent has it first** (section 4.6) and sends `Head` at once to every peer with a live session. A coordinator that acknowledges a roster and forwards it to nobody changes nothing for peers the signing host reaches.
2. **Gossip.** Agents exchange `Head{serial, roster_hash, fresh_time}` with every active peer at session start and every 60 s. A node that learns of a higher serial syncs with that peer's sync port, never with the coordinator's port. Records travel in the same exchange.
3. **Where gossip ends.** `Head` has a fixed size and period, so a relay can drop it for a pair that has only a relayed path. For such a pair, and for a node that reaches nobody but a hostile coordinator host, the bound is the freshness statement.
4. **Freshness statements.** A member with the `witness` role signs `FreshnessStmt{serial, roster_hash, time}` hourly, and at once when it applies a new roster. Mode, limit and quorum are in the roster, owner-signed, so no server can switch them. A node is fresh when `freshness_quorum` distinct witnesses have statements for its roster within the limit; a roster's age counts from the later of its `issued_at` and its newest statement.
   - `warn` (default, 14 days, quorum 1): a stale node shows `STALE` in `status` and keeps working. A withheld revocation that gossip cannot deliver is flagged, not enforced.
   - `enforce` (quorum at least 2, or the coordinator host's statement excluded): a stale node removes all peers except relays and the coordinator host and keeps trying to sync; a gateway keeps its spokes until their `not_after`. This is the only hard bound, meant for a coordinator outside the owner's custody [J-fit].
5. **Witnesses** are nodes the owner names with `node set`. In shape 1 the hub is one, which proves nothing against a compromised hub; the second Linux host is the witness that counts.
6. **Rollback.** A lower roster serial and a lower record `seq` are rejected; an old record dies at `not_after`, or at once through `min_record_seq`.

With the home machine off, direct pairs keep working from cache and keep each other's records fresh through peer sync; `status` flags the stale roster.

### 10.4 Post-quantum plan

WireGuard's hook is the 32-byte PSK [R4 §5]; version one sets one only for spokes, where it covers the leg between spoke and gateway and nothing beyond it (section 9.5). For agent pairs the schema reserves a capability bit in the node record and an owner-signed `pq_mode` in the roster; the later mechanism is an ML-KEM-768 exchange inside the authenticated session that sets the PSK on the peer entry [R4 rec. 10]. Not built in version one.

### 10.5 Audit and review

Every change of membership or policy is a signed roster; the coordinator stores them and `wgmesh admin log` lists them, as a convenience and not as evidence. The coordinator keeps an `audit` table of enrolments and rejected objects; agents log every rejected roster, record and candidate with the reason. Token, roster and in-band formats are ours. M5 reviews them against a written checklist; a request for outside comment goes out when the formats freeze at the end of M3 and does not gate a milestone.

## 11. Platform designs

### 11.1 Linux agent

**Units.**

- `wgmeshd.service`: `Type=notify`, root, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX`, `StateDirectory=wgmesh` (0700), `RuntimeDirectory=wgmesh` (under `strict`, `/run` is otherwise read-only), `Restart=on-failure`, `WatchdogSec`. Stopping it leaves the interfaces up; `wgmesh down` removes them. With no roster it creates its keys, listens on its socket and reports ready at once.
- `wgmesh-coord.service`: user `wgmesh-coord`, no capabilities, `RestrictAddressFamilies=AF_UNIX`, `RuntimeDirectory=wgmesh-coord`, `SupplementaryGroups=wgmesh-admin`, ordered `After=` and `Wants=` the agent, never `Requires=`. It needs only its unix sockets to start; the TCP listener arrives from the agent (section 4.2).
- Socket permissions. Root with a two-capability bounding set cannot override file modes, so the coordinator's `agent.sock` has mode 0666 and accepts only uid 0 by `SO_PEERCRED`. `admin.sock` has group `wgmesh-admin` and mode 0660; the kernel enforces it, since `SO_PEERCRED` does not show supplementary groups [review].
- State, runtime and configuration directories are settable, so the rig can run several agents on one filesystem.

**One privilege table.**

| Action | Done by | Needs |
|---|---|---|
| Interfaces, peers, addresses, routes, pin elements | `wgmeshd` over netlink | `CAP_NET_ADMIN` |
| Forwarding sysctls (gateway and relay roles only) | `wgmeshd` | `CAP_NET_ADMIN`, uid 0 |
| Table `inet wgmesh` | `wgmeshd` spawning `nft -f -` (nftables 1.1.7 [local]) | `CAP_NET_ADMIN` |
| DNS responder, control and sync listeners | `wgmeshd` | `CAP_NET_BIND_SERVICE` for port 53 |
| `resolvectl dns`, `domain`, `revert` | `wgmeshd` | uid 0, so no polkit rule |
| ufw rules, NetworkManager drop-in | the user, through `sudo wgmesh setup` | explicit confirmation |
| Router forward, DHCP reservation, dynamic DNS | the user, in the router | outside wgmesh |
| Signing | the `wgmesh admin` process | read access to the authority key file |

**ufw.** The daemon never edits ufw. `wgmesh doctor` prints what the node's roles still need; `sudo wgmesh setup --ufw` applies it after confirmation, and `--nm` writes a NetworkManager drop-in that marks `wgm*` unmanaged.

| Role | Rules |
|---|---|
| Any node | `ufw allow in on wgm0`; `ufw allow 51821/udp` if it should accept inbound direct paths |
| Gateway, M1 | `ufw allow 51820/udp`; `ufw allow in on wgm-gw0` |
| Gateway, from M2 | `ufw route allow in on wgm-gw0 out on wgm0`; `ufw route allow in on wgm0 out on wgm-gw0` |
| Relay | `ufw route allow in on wgm0 out on wgm0` |

The broad `allow in on` rules delegate to our table, which runs first and whose drops are final. The default forward policy stays DROP.

**CLI** over `/run/wgmesh/agent.sock`: `join`, `status [--json]`, `peers` (one line per peer: state, path, endpoint, age), `ping <peer>`, `netcheck`, `doctor`, `setup`, `spoke prepare`, `rekey`, `bugreport`, `down`, `leave` (removes interfaces and local state; the owner still revokes the member).

**Packaging and versions.** The Arch package depends on `nftables`, creates user `wgmesh-coord` and group `wgmesh-admin` through sysusers.d, owns `/var/lib/wgmesh-admin` and marks `agent.toml` as a backup file. `rust-toolchain.toml` pins 1.95 or later (the floor of `gotatun` and `cargo-deny`); builds use `--locked`; `prost-build` needs `protoc`. `sd_notify` and the watchdog ping are a few lines written by hand; logs go to standard error for journald. `wgmesh --version` relates the package version to `cap`, roster format, cache format and database schema number. A VPS on another distribution gets the binaries and unit files copied by hand; a static build and third-party notices wait for the first use outside the owner's devices.

**Upgrading the hub over the tunnel it serves.** Install the new package and restart the unit. Kernel sessions, spoke tunnels and relay forwarding stay up. Before a remote restart, arm a transient timer (`systemd-run --on-active=2min`) that reinstalls the previous package from the package cache and restarts the unit, and cancel it once the tunnel is confirmed. That covers an agent that starts and then cuts the tunnel.

### 11.2 iOS app and extension

**Layout.** One SwiftPM package with two `.library` products and three targets:

- `WGMesh`: a UIKit app with the scene life cycle (SwiftUI's `State` macro is unavailable in this toolchain): QR scan, enrolment, status, diagnostics export, `NETunnelProviderManager` set-up.
- `WGMeshTunnel`: an `NEPacketTunnelProvider` app extension; a thin Swift shim around the Rust engine.
- `CWgmesh`: a binary target wrapping `libwgmesh_ffi.a`.

`xtool.yml` names the app's product and, under `extensions`, the extension's product with its `infoPath` and `entitlementsPath`. xtool merges Info.plist files verbatim [local], so the keys are written out: for the extension `NSExtensionPointIdentifier` (`com.apple.networkextension.packet-tunnel`) and `NSExtensionPrincipalClass` as the literal `WGMeshTunnel.PacketTunnelProvider`; for the app `UIApplicationSceneManifest` with a scene delegate, without which an app built with this SDK (27.0) does not launch [review], and `NSCameraUsageDescription`.

**What xtool does to identifiers** [local source]:

- Bundle IDs become `XTL-<id>.<bundle id>` and App Groups `group.XTL-<id>.<name>`, where `<id>` is the team ID under Apple-ID login and the key's issuer ID under App Store Connect login. Identifiers are therefore read from the bundle at run time, never written as literals, and the login kind is Apple-ID, chosen before S3 and kept: only it creates App Groups, and changing it changes the app's identity and orphans its keys.
- xtool replaces `keychain-access-groups` in every bundle with a per-bundle group, so app and extension cannot share Keychain items. The keys live in the extension's Keychain only, and the extension runs enrolment. The App Group container holds the cache and the log ring; the app reads status with `sendProviderMessage`, and `handleAppMessage` returns `wgm_status()`.

**Engine** (`wgmesh-engine`, also runnable on Linux with `tun-rs` for tests):

- GotaTun `Device` with our transports (section 5.5); one tokio runtime with two worker threads; the system allocator, as Firezone chose for its extension [R5 §2].
- The sans-IO core: verification, netmap, path manager, control client.
- Two `smoltcp` TCP sockets, control and sync (Mullvad's iOS crate uses smoltcp the same way [R5 §2]); their segments are matched by full 4-tuple and consumed by the engine, not written to utun.
- Filter, TCP limit and DNS responder on decrypted packets.

**C ABI**, hand-written, header by `cbindgen`; UniFFI waits for a second mobile platform [R5 §2]:

```c
int32_t wgm_start(const char *cfg_json, int32_t tun_fd, const wgm_callbacks *cb, void *ctx);
void    wgm_stop(void);   void wgm_sleep(void);   /* return when stopped or suspended, 2 s at most */
void    wgm_wake(void);   void wgm_net_changed(const char *path_json);
char   *wgm_status(void);              /* JSON, free with wgm_free */
int32_t wgm_enrol(const char *token);  /* keys arrive through cb->keys_store */
void    wgm_free(char *p);
/* callbacks: int32_t apply_settings(json), which blocks until the system's completion handler ran;
   keys_load, keys_store, log(level, line) */
```

Swift calls the system completion handlers of `sleep` and `stopTunnel` after the calls return. The `packetFlow` fallback would need a `wgm_ip_in` entry and an `ip_out` callback; they are not added now.

**Lifecycle.**

- `startTunnel` reads the keys and completes with an error when they cannot be read (before the first unlock) or when there is neither a cache nor a token, so that on-demand tries again later. It applies settings with `setTunnelNetworkSettings` (addresses, the mesh /24 and ULA /48 as routes, MTU 1280, DNS), then finds the utun descriptor with the scan every shipping client uses, then calls `wgm_start`: the stock client's order, kept until S6 shows another works.
- **Restart.** The extension can be killed at any time; only the cache is durable. After a successful enrolment the app saves the manager with `isOnDemandEnabled = true` and one `NEOnDemandRuleConnect` for any interface, so the system starts the tunnel again after a kill or reboot; the app's off switch clears on-demand before it stops the tunnel.
- iOS keeps one VPN configuration enabled. Enabling ours disables the stock profile; the fallback is a manual switch in the WireGuard app.
- `NWPathMonitor`, `sleep` and `wake` map to the calls above (section 6.8).

**Memory.** The limit is 50 MiB as measured by Apple DTS, undocumented [R5 §2]. Target 20 MiB steady `phys_footprint`, test gate 30 MiB. No TLS, HTTP, QUIC or SQLite in the extension; at most 64 peers and 2048 flows. Our queues drop when full. GotaTun's do not: five internal queues of 4000 buffers of 4 KiB that block, a pool that retains up to 15.6 MiB until the next resume, and 256 queued packets per peer without a session, none of it configurable [review]. So S5 and CI measure under load: (a) a saturating flow with the IP sink stalled for 2 s, (b) traffic to 16 peers that cannot handshake. The one heap gate is 8 MiB idle with 64 configured peers, on Linux under a counting allocator [J-del graft 2]; the loaded numbers decide between accepting GotaTun as it is, asking upstream for a capacity option, and the `Tunn` fallback.

**Observing it from Linux, without Xcode.** Logs go to `os_log` and to a ring of two 512 KiB files in the App Group container; `idevicesyslog` shows the live stream over USB (extension logs: [assumption: S3]) and the app exports the ring. The Swift shim logs `phys_footprint` and `os_proc_available_memory()` every 10 s and calls a shed hook below 8 MiB of headroom. Crash and jetsam reports are pulled with `idevicecrashreport` [assumption: S6].

**Build and sign on this Linux machine.**

1. **Toolchain.** The Swift driver does not start on this host today, for want of a shared library [review]. Half a day before S3 goes to making `swift build` and `xtool dev` run again and rebuilding one existing app.
2. **Patch xtool** (S3). In `Sources/XKit/Model/Entitlements/EntitlementTypes.swift` re-enable the Network Extension entitlement, change its value from `Bool` to `[String]` and give it the single-value codec the other array entitlements have; without the codec entitlement parsing throws [review]. xtool is built from source for the first time here: the earlier local patch was never built.
3. **Build Rust** (S4) with the environment already proven on this machine for another app: `SDKROOT=<iPhoneOS SDK>`, `CC_aarch64_apple_ios=clang`, `AR_aarch64_apple_ios=llvm-ar`, `CFLAGS_aarch64_apple_ios="-target arm64-apple-ios17.0 -isysroot <SDK>"`, `IPHONEOS_DEPLOYMENT_TARGET=17.0`, then `cargo rustc -p wgmesh-ffi --release --target aarch64-apple-ios --crate-type staticlib`. Without `SDKROOT` the `cc` crate calls `xcrun`, which does not exist here [review].
4. **Link** (S4). A hand-made XCFramework consumed as `.binaryTarget`, which already links a Rust static library under xtool on this machine [local]. Fallbacks: copying the archive into the build directory with `.linkedLibrary`, or `unsafeFlags`.
5. **Sign.** Both bundles carry the Network Extension entitlement and the App Group. App and extension are provisioned concurrently and both create the group; if the first `xtool dev` fails on the group, run it again before debugging.
6. **Install** with `xtool dev` over USB through `ios/scripts/deploy.sh` and the `swift` shim that forces the native build system [local]. A paid individual membership suffices for the owner's devices [R5 §2]. S3 records the lifetime of the development profile; when it ends the app is rebuilt and reinstalled.

## 12. Rust implementation

### 12.1 Workspace

```
crates/
  wgmesh-proto     prost messages, token and in-band codecs
  wgmesh-trust     Signed<T>, roster and record rules, freshness
  wgmesh-policy    parse, compile, tests, reachability diff
  wgmesh-core      sans-IO: backend trait and types, netmap and differ, PathManager, control client, DNS codec
  wgmesh-kernel    kernel backend (netlink); a Linux-only dependency
  wgmesh-host      Linux: links, routes, sysctls, nft text and pin elements, resolvectl, link monitor
  wgmesh-engine    userspace node: GotaTun backend, transports, nesting, pins, filter, smoltcp
  wgmesh-ffi       staticlib with the C ABI
  wgmesh-coord     coordinator
  wgmesh-sim       deterministic simulator
bin/   wgmeshd, wgmesh-coord, wgmesh
ios/   SwiftPM package, xtool.yml, scripts/deploy.sh, the swift shim
tests/netns        namespace rig for both backends
```

The trait and its types live in `wgmesh-core`, so the engine never depends on the netlink crates, which do not build for Apple targets [review].

### 12.2 Core interfaces

`WgBackend` is in section 5.2 and `compile` in section 8.2. `Signed<T>::verify(mesh, key)` checks the signature first and decodes second. No core or trust code reads a clock; monotonic time, wall time and randomness come in.

```rust
pub enum Event  { Tick(Vec<PeerStats>), Netmap(Arc<Netmap>), InBand { from: NodeId, msg: InBand },
                  NetChanged(LocalNet), Wake { slept: Duration }, Resolved { name: String, addrs: Vec<IpAddr> } }
pub enum Action { Wg(PeerOp), Pin { peer: NodeId }, Unpin { peer: NodeId },
                  SendInBand { to: NodeId, msg: InBand }, Host(HostOp), Persist }
impl PathManager {
    pub fn new(seed: [u8; 32], now: Mono) -> Self;
    pub fn step(&mut self, now: Mono, ev: Event) -> Vec<Action>;
    pub fn next_deadline(&self) -> Option<Mono>;
}
// drops expired spokes and records; the second value is the earliest coming expiry
pub fn build_netmap(roster: &Roster, records: &Records, fresh: &[FreshnessStmt], me: NodeId, wall_now: SystemTime) -> (Netmap, Option<SystemTime>);
pub fn diff(dev: DeviceId, old: Option<&Netmap>, new: &Netmap) -> Vec<PeerOp>;    // one per device; shrinking Upserts first
impl ControlClient {   // the control and sync streams
    pub fn step(&mut self, now: Mono, wall: SystemTime, input: ControlIn) -> Vec<ControlOut>;
    pub fn next_deadline(&self) -> Option<Mono>;
}
```

Driver rules, the same for agent, engine and simulator:

- The actions of one step are executed in order before the next event is fed in.
- At every `next_deadline` the driver delivers a `Tick` with a fresh snapshot. During a hold that is every 2 ms, so the attempt of section 6.4 is ordinary core logic and runs unchanged in the simulator.
- The netmap is rebuilt at the earliest expiry, at least every 60 s, and on wake; an expiry needs no roster change to take effect.
- A failed backend op or in-band send is not reported: the next snapshot and the probe timeout show it.

`LocalNet` carries addresses, on-link prefixes, default gateways, the site key and a port-mapping result. `HostOp` includes `Resolve`; addresses, routes, sysctls, filter and DNS go through `HostNet::apply(&HostState)`, which on iOS is the `apply_settings` callback.

### 12.3 Dependencies

Major versions only; `Cargo.lock` holds the rest. The review checked every crate against crates.io today.

| Crates | Licence | Purpose and risk |
|---|---|---|
| `netlink-packet-wireguard` 0.5, `nl-wireguard` 0.3, `rtnetlink` 0.24 | MIT | kernel backend, links, routes; `nl-wireguard` is young and a 1.0 break of the family is ahead [R2 §1.2] |
| `gotatun` 0.10 (from 0.10.3), `ring` 0.17 | MPL-2.0; Apache-2.0 AND ISC | iOS engine and its AEAD backend; frequent releases, blocking queues, iOS cross-build (S4) |
| `tokio` 1, `prost` 0.14, `smoltcp` 0.14 | MIT; Apache-2.0; 0BSD | runtimes, wire schemas, engine TCP streams |
| `ed25519-dalek` 3, `x25519-dalek` 3, `sha2`, `hkdf`, `chacha20poly1305`, `argon2`, `zeroize` | BSD-3-Clause; MIT OR Apache-2.0 | signatures, keys, hashes, sealing |
| `rusqlite` 0.43 (bundled) | MIT | coordinator store |
| `portmapper` 0.20, a cargo feature that stays off until M5 | MIT OR Apache-2.0 | port mapping; brings an HTTP client and a second copy of the netlink crates [review] |
| `clap`, `toml`, `serde`, `serde_json`, `qrcode`, `socket2`, `tracing`, `thiserror`, `anyhow`; `tun-rs` for tests | MIT, Apache-2.0 or both | CLI, policy, status, QR, sockets, logs, errors |
| `cbindgen`, `proptest`, `libfuzzer-sys`, `cargo-deny` | MPL-2.0; MIT OR Apache-2.0, with NCSA for `libfuzzer-sys` | build and test tools, not shipped |

- **Two crypto generations.** `gotatun` 0.10 depends on `x25519-dalek` 2 and `chacha20poly1305` 0.10, so the extension links two curve implementations [review]. That is accepted; inside `wgmesh-engine` key types come from gotatun's re-export, and CI runs `cargo deny check advisories` over both.
- **Licences.** No GPL, LGPL or AGPL code is linked. `cargo-deny` enforces the allow-list: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD, Zlib, Unicode-3.0, NCSA, and MPL-2.0 for `gotatun` and `cbindgen` only. When the iOS binary is distributed beyond the owner's devices, the app must name the gotatun version and where its source is; if gotatun is ever patched, the patched files live in a public fork under the MPL and section 5.1 no longer says "unmodified".
- Dropped from the first draft: `hickory-proto` (section 7.4) and `patchbay` (section 14). Not used at all: TLS, Noise libraries, HTTP servers, STUN.

### 12.4 Threads, errors, configuration, logging

- **Agent:** one current-thread tokio runtime for netlink, control and sync streams, in-band socket, timers and DNS; never on the packet path.
- **Coordinator:** tokio, one task per session, SQLite on `spawn_blocking`.
- **Engine:** one runtime with two workers shared by GotaTun and the core. FFI calls enqueue commands, except `wgm_sleep` and `wgm_stop`, which wait. Our transports never await (section 5.5).
- **Errors:** a `thiserror` enum per crate, `anyhow` only in binaries. Nothing received from the network makes a daemon exit; rejected objects are counted and logged.
- **Configuration:** the roster. `/etc/wgmesh/agent.toml` holds local overrides only: log level, whether to publish local addresses, a development gateway port.
- **Logging:** `tracing` with key-value fields. Keys, PSKs and tokens are newtypes whose `Debug` prints a fingerprint, so they cannot be logged by accident.

## 13. Wire formats

### 13.1 Signed envelope and encodings

```protobuf
message Signed { uint32 kind = 1; bytes payload = 2; bytes key_id = 3; uint32 alg = 4; bytes sig = 5; }
// kind: 1 roster, 2 node-record, 3 redemption, 4 freshness, 5 hello. alg: 1 Ed25519.
```

Every item below has a test vector:

- **Signing input:** the ASCII string `wgmesh/v1/sig`, then `kind` (1 byte), `alg` (1 byte), `key_id` (8 bytes), `mesh_id` (32 bytes), then the payload. All widths are fixed, so the input is unambiguous. The hello is kind 5 of the same construction.
- **Verification:** `verify_strict`; small-order keys are rejected at enrolment and in `authority add`.
- **Roster hash:** SHA-256 of the payload, so the same roster signed by two authorities is one roster.
- **Sealed files** (authority key, backup): a versioned header with salt and Argon2id parameters, bound as associated data of XChaCha20-Poly1305. Parameters are never below RFC 9106's second recommended option (3 passes, 4 lanes, 64 MiB), and are its first option where memory allows; the crate's defaults are too low for a key that can be attacked offline [review].
- **`psk_commit`:** SHA-256 of `wgmesh/v1/psk`, `mesh_id`, `node_id` and the PSK.
- **Invite keys:** HKDF-SHA256 over the 32-byte seed, salt `mesh_id`, info = label and `node_id`; labels `wgmesh/v1/invite-cred` and `wgmesh/v1/invite-wg`.
- **`not_after = 0`** means "never" for a `Spoke` and is invalid everywhere else.

### 13.2 Roster, node record and the small objects

```protobuf
message Roster {
  uint32 format = 1;  bytes mesh_id = 2;  uint64 serial = 3;  uint64 issued_at = 4;
  repeated bytes authorities = 5;           // type byte + key, in rank order
  Params params = 6;
  repeated Member members = 7;  repeated Spoke spokes = 8;  repeated Invite invites = 9;
  repeated uint32 tombstones = 10;          // node_ids never to be reused
  string policy_toml = 11;  string writer = 12;   // CLI version that wrote it
}
message Params { string mesh4 = 1; uint32 mtu = 2; string dns_suffix = 3; uint32 min_cap = 4;
                 uint32 freshness_mode = 5; uint32 freshness_ttl_s = 6; uint32 freshness_quorum = 7;
                 uint32 pq_mode = 8; uint32 control_port = 9; uint32 sync_port = 10; }
message Member {
  uint32 node_id = 1;  string name = 2;  bytes identity_pub = 3;  repeated string tags = 4;
  uint32 roles = 5;                         // 1 coordinator, 2 relay, 4 gateway, 8 witness
  repeated string static_endpoints = 6;  uint64 min_record_seq = 7;
  string spoke_endpoint = 8;                // gateways: host:port printed into spoke configs
}
message Spoke  { uint32 node_id = 1; string name = 2; bytes wg_pub = 3; uint32 gateway = 4;
                 repeated string tags = 5; bytes psk_commit = 6; uint64 not_after = 7; uint32 renewals = 8; }
message Invite { uint32 node_id = 1; string name = 2; bytes cred_pub = 3; bytes invite_wg_pub = 4;
                 repeated string tags = 5; uint32 roles = 6; uint64 not_after = 7;
                 string dial_endpoint = 8; }   // dial-out invite: the introducer initiates to this host:port
message NodeRecord {
  bytes mesh_id = 1;  uint32 node_id = 2;  uint64 seq = 3;  bytes wg_pub = 4;  bytes gw_pub = 5;
  uint32 wg_port = 6;  uint32 gw_port = 7;  uint32 cap = 8;  uint32 features = 9;   // bit 1: mobile
  repeated string local_endpoints = 10;  uint64 issued_at = 11;  uint64 not_after = 12;
  bytes next_wg_pub = 13;                   // announced key, section 3.6
}
message Redemption    { bytes mesh_id = 1; uint32 node_id = 2; bytes identity_pub = 3; uint64 time = 4; }
message FreshnessStmt { bytes mesh_id = 1; uint64 serial = 2; bytes roster_hash = 3; uint64 time = 4; }
message Token { bytes mesh_id = 1; bytes authority_pub = 2; uint64 roster_serial = 3; bytes roster_hash = 4;
                Introducer introducer = 5; Coordinator coordinator = 6; uint32 node_id = 7;
                bytes invite_seed = 8; uint64 not_after = 9; bool dial_out = 10; }
                // Introducer.endpoints carry a class; dial_out: wait for the introducer's handshake
```

Addresses follow from `node_id`, `mesh4` and `mesh_id`. Unknown fields survive storage and forwarding, because payload bytes are never re-encoded there; the one re-encoder, `wgmesh admin`, guards itself (section 3.2). `cap` is one integer, 1 in version one, with a dated changelog [R5 §10]; `min_cap` is owner-signed, so the coordinator can neither lock a client out nor force a downgrade.

### 13.3 Control and sync streams

One `Envelope` per frame, a `oneof` of:

- `Hello`, `Challenge`, `Auth`: section 4.2. A sync server answers `Hello` with its own `Hello`.
- `Update`: `roster_path`, `records` and `freshness` as lists of `Signed`, in either direction; from the coordinator also presence and server time.
- `Enrol`: redemption and first node record, on an invite session only.
- `PublishRecord`: a node's new record. `SubmitRoster`: a signed roster from an admin CLI.
- `Ack`: the object named by serial or seq is stored. `Conflict`: the compare-and-swap was lost; carries the winning roster.
- `Ping`, `Pong`. `Notice{code, retry_after_s, text}`: overload, a store that cannot be written, a required upgrade.

### 13.4 In-band datagram (UDP 8766 between app IPv6 addresses)

```
byte 0     version = 1
byte 1     type: 1 Probe, 2 ProbeAck, 3 PathOffer, 4 PathAnswer, 5 Head, 6 Commit, 7 CommitAck
bytes 2-3  reserved, zero
bytes 4-   protobuf body
Probe      { fixed64 txid; fixed64 round; uint32 step }
ProbeAck   { fixed64 txid; bytes observed_ip; uint32 observed_port }
PathOffer  { fixed64 offer_id; uint64 epoch; repeated Candidate candidates }
PathAnswer { fixed64 offer_id; uint64 epoch; repeated Candidate candidates; bool declined }
Candidate  { uint32 class; bytes ip; uint32 port }        // ip is 4 or 16 bytes, never IPv4-mapped
Commit     { fixed64 txid }
CommitAck  { fixed64 txid }
Head       { uint64 serial; bytes roster_hash; uint64 fresh_time }
```

At most 512 bytes. The source address, authenticated by WireGuard, identifies the sender; datagrams that do not come from a visible node's app address and port 8766 are ignored.

### 13.5 Relay frames

None. A relayed packet on the wire is `IP | UDP | WireGuard data to the relay [ IPv6 | UDP | WireGuard message between the two ends ]`; section 5.5 fixes the inner header fields.

## 14. Testing and verification

- **Unit and property tests** (`proptest`): roster acceptance (rollback, serial jump, equal serial with and without rank, authority change, unknown format), invite and spoke expiry with wall time as an input, record rules, the admin CLI's re-encoding guard, policy compilation, the netmap differ (never an address on two peers at once), the test vectors of section 13.1.
- **Simulator** (`wgmesh-sim`): N path managers, modelled NATs (endpoint-independent, port-restricted, hard) with mapping timeouts, one virtual clock, one seed; every connectivity bug is a reproducible seed [J-sec graft 4]. The model backend is specified, and asserted in the simulator's own tests against the same list as the rig:
  - every authenticated packet moves the endpoint, in arrival order, over two paths with different delays and background traffic;
  - `tx` counts handshake, keepalive and data; `rx` counts keepalives in the kernel flavour and not in the engine flavour;
  - any authenticated packet in either direction re-arms the persistent-keepalive timer; the 10 s reply keepalive follows data only;
  - at most one handshake initiation per 5 s; the staged queue; nesting through the relay session; pins.
- **Namespace rig** (`tests/netns`): built by hand under root from `ip netns`, veth pairs, nftables NAT and `tc netem`; every connectivity case runs unshaped and with delay. Cases: contract C1 to C7 against kernel and engine; the NAT matrix; upgrade and fallback idle, at 10 Hz and under bidirectional `iperf3`; a same-LAN pair whose round trip is shorter than the hold; `kill -9` of the agent; restart of the relay's agent; the gateway pinging a spoke over IPv4; the source address of a nested datagram; a DNS query to the node's own app address; a flow cut by a narrowed policy; the hub's uplink down for 10 minutes; the hub's public address and name changing.
- **Interoperability rig:** the engine against kernel WireGuard: handshake both ways, rekey across 120 s, PSK, a nested session through a kernel relay, roaming, pins, a one-hour soak; run on every `gotatun` bump [R2 rec. 8].
- **Differential filter tests:** the same compiled rules and packet vectors through nftables and the engine filter, including "flow opened, rule removed, next packet dropped".
- **Adversarial tests:** a spoke or member row written into the coordinator database is rejected and logged by every agent; a replayed lower serial is rejected; a coordinator that acknowledges a revocation and forwards it to nobody is bypassed by gossip; the CLI refuses a stale base; candidates inside the mesh prefix are dropped.
- **Fuzzing** of the token, `Signed`, roster, control, in-band and DNS decoders. **Memory:** the Linux heap gate and the loaded measurements of section 11.2; the one-hour footprint gate of M4 on the device.
- **Where it runs.** Hosted CI runs unit, property and simulator tests, fuzz smoke runs, `cargo deny` and the heap gate. The rig needs root, the WireGuard module, `nft`, `tc` and a capture tool (`tcpdump` is not yet installed here), so it runs on the development machine before every tag.

## 15. Operations

### 15.1 Deployment

**First install**, in this order:

1. The package installs the binaries and enables both units.
2. `wgmeshd` starts without a roster, creates identity, mesh and gateway keys and listens on its socket. `wgmesh-coord` starts with its unix sockets only.
3. `sudo wgmesh admin init --name home --endpoint home.example.net[:port]` asks the agent for its identity key and a signed node record, creates the authority key, signs roster 1 and gives it to the agent and the coordinator.
4. The agent configures `wgm0` and `wgm-gw0`, binds the control listener and hands it to the coordinator.
5. `sudo wgmesh setup --ufw --nm`; router forward and DHCP reservation by hand. The first enrolment from outside the LAN also needs the UDP 51821 forward.

**Cutover from the interim star.** The star's set-up script installs `wireguard-tools`, enables `wg-quick@wg0` on UDP 51820, sets `ip_forward = 1` persistently and adds three ufw rules [local]. It and `wgm-gw0` cannot both bind 51820.

1. During M1 development `wgm-gw0` listens on a development port and is tested from the LAN; a cellular test before cutover needs a temporary second router forward.
2. Cutover: `systemctl stop wg-quick@wg0`, leave it installed, move `wgm-gw0` to 51820 and issue a fresh spoke QR code, because the development one pins the other port.
3. Run M1 exit criterion 1 from cellular.
4. If it fails: take `wgm-gw0` down and start `wg-quick@wg0`; the phone's old profile works again.
5. If it passes, decommission the star: disable the unit, delete its sysctl file and set `ip_forward` back to 0, delete its two `wg0` ufw rules (`51820/udp` stays), remove `wireguard-tools`, archive and delete `/etc/wireguard`. Only then are exit criteria 2 and 5 evaluated.

### 15.2 Backup and restore

`wgmesh admin backup create --out <file>` (M5) writes one archive sealed with its own passphrase (section 13.1): the coordinator database (`VACUUM INTO`), the sealed authority key and `last-signed`, the hub's identity, mesh and gateway keys, the spoke PSKs and `agent.toml`. Until M5 the owner copies exactly these files by hand; the authority key file is already sealed.

`backup restore` on another machine brings the mesh back once the home name points at it, within these limits:

- A backup is almost always older than the last change. Restore prints the serial and date of the restored roster and warns that later changes, revocations included, exist only on other nodes. The coordinator and the hub's agent catch up from the first member that connects (section 4.3), and until then `wgmesh admin` wants `--force` (section 4.6). The hub's next record gets a `seq` above any old one by construction (section 3.2).
- A backup older than the last `rekey` of the hub or the last `gateway rekey` cannot bring the mesh back without re-enrolment or new QR codes. Both commands end by asking for a new backup.
- `status` and `doctor` warn when the newest backup is older than the roster head or the hub's current record, and when the state directories lie inside a snapshotted subvolume, as they do on this machine [local]: booting an older root snapshot is a restore from a stale backup. A separate subvolume for the three state directories is recommended.

### 15.3 Upgrades and version skew

Order: coordinator, relays and gateways, other nodes, phone. Kernel tunnels survive every step (section 11.1). A node below `min_cap` receives `Notice{upgrade required}` and is flagged in `status`; it is never dropped silently. Rolling back means reinstalling the previous package; an older binary refuses a cache or database with a newer format number.

### 15.4 Home address changes

The router or a standard updater maintains the home name. Agents re-resolve it when the hub is stale (section 6.6). The stock app must be toggled (section 9.4). `wgmesh doctor` on the hub compares the name with the address remote static members report in `ProbeAck.observed`. That needs a static member outside the home network, the VPS of shape 2; without a report in the last hour, and always before M3, it prints "home name resolves to X; cannot verify" as information.

### 15.5 Observability and diagnostics

- `wgmesh status [--json]`: per peer the state, path, relay, endpoint, handshake age, counters, gateway-visible mark; roster serial, freshness, equivocation and record alarms, open invites, spoke expiry and renewals, backup age.
- `wgmesh doctor`: kernel version for the node's roles, forwarding flags and whether they were reset, ufw rules, `nft`, resolved state, IPv6 on `wgm0`, clock skew, LAN address, home name, boot passphrase, snapshot placement.
- `wgmesh netcheck`: reachability and path MTU to each relay, reflexive addresses and whether they agree, port-mapping availability (M5).
- `wgmesh bugreport`: version, redacted configuration, logs, path states, rule and route dumps, the roster.

### 15.6 Seams for the managed service, and what waits

In version one: `mesh_id` on every row and in every signature; the capability integer; signed roster and records; an identity-signed hello with a reserved channel binding; roles as roster data; a database whose current state is rebuildable from clients; relays and coordinator without authority.

Waiting for a second user: a public control transport that authenticates the server; a second token version (URL and server key in place of WireGuard keys) with enrolment and record recovery outside the tunnel; one database file per mesh; accounts and single sign-on; per-mesh enrolment and an interface, key and port plan for fleet relays; per-node roster views; incremental distribution; an organization Apple account.

## 16. Roadmap

One developer; durations in working weeks, about 23 in all. The earlier figure of 18 did not survive a bottom-up estimate; with the work this revision added, the estimate runs from 20 to 26 weeks and 23 is its middle. The interim star runs from day one and carries the phone until the cutover at the M1 exit test.

### 16.1 Spikes

| Spike | Question | Pass | If it fails |
|---|---|---|---|
| S1, 0.5 d | Is forwarded UDP 51820 reachable from cellular? Does the router hairpin, and does it offer a dynamic-DNS client? Does the stock app import PSK, MTU and two addresses by QR? Has the cellular interface an IPv4 address? With two stock profiles, what happens to one when on-demand is turned on for the other? | handshake from cellular within 5 s | CGNAT: the branch in section 16.2. No hairpin: a `--lan-endpoint` profile, switched by hand |
| S2, 3 d, week 5 | (a) Nesting: a session through a kernel relay on one interface at all three hosts, 1360-byte nested packets, `advmss`, per-interface forwarding beside a default-drop forward policy. (b) The exchange of section 6.4 in three namespaces (A, relay, B), unshaped and with `netem` at 5 ms direct and 25 ms per relay leg; idle, with a 10 Hz ping and with bidirectional `iperf3` through the nested path; both endpoints logged every 10 ms. (c) Pin elements over netlink, the reply-direction rule, the output rule | (a) green on kernel 7.2. (b) upgrade and fallback complete in 20 of 20 runs in every case, and an upgrade loses no more than twice what was in flight through the relay. (c) a pin takes effect within 1 ms | (a) nesting: loopback proxy per relayed peer (+1 week in M3); forwarding: global switch plus our forward chain. (b) quiet upgrades: a round starts only while the pair is below 20 packets/s and is confirmed by a `Probe` round trip 300 ms later; busy pairs upgrade when traffic pauses. (c) a long-lived `nft -i` child; the plain `established` rule |
| S3, 2 d | Does patched xtool, built from source, install and start an empty packet-tunnel extension with an App Group? Does the appex binary contain the provider class? Which identifiers exist at run time? Extension logs over USB? Profile lifetime? | `startTunnel` logs on the phone; app and extension both open the group container; the extension stores and reads back a Keychain item | the iPhone stays a stock spoke; M4 waits |
| S4, 2 d | Does a static library with `ring` cross-compile and link, first into the plain app, then into the extension? Idle footprint with a tokio runtime? | a Rust call returns a correct AEAD test vector on the device; idle under 15 MiB | macOS CI builds the archive; linking alternatives of section 11.2 |
| S5, 3 d, weeks 5 and 6 | Does GotaTun `Device` with our transports pass C1 to C7 against kernel peers, on Linux? What do the two loads of section 11.2 cost? | all green; 8 MiB idle with 64 peers; under load no stall, peak below 32 MiB, retained below 20 MiB | `noise::Tunn` with our own loop (+2 weeks in M4) |
| S6, 2 d, start of M4 | Device probes that need no engine: the utun descriptor before and after `setTunnelNetworkSettings`; a UDP echo to the hub across a path change; one UDP datagram to an IPv4 literal on cellular; what `NWPath` gateways and `getifaddrs` return; sleep and wake cadence; crash-report retrieval; restart through on-demand after an abort | the echo survives a path change or resumes within 5 s; one hour awake under 30 MiB with the S4 library | `packetFlow` with two more ABI entries; lower caps; `getaddrinfo` synthesis for all IPv4 candidates |

### 16.2 Milestones

**M0, week 1: toolchain repair (half a day), S1, S3, S4.** The results that can change the plan for the phone come first.

**M1, weeks 2 to 4: managed star with the stock iPhone app (R2).** Coordinator with roster store; `init`; authority key; hub agent with the kernel backend, the cache, `wgm0` and `wgm-gw0`; `spoke add`, `renew`, `rm`; `revoke`; input filter; `doctor`, `setup --ufw --nm`; the cutover of section 15.1. Exit criteria:

1. The stock app on cellular scans the QR code, pings the hub's mesh address and opens SSH to it.
2. `kill -9` of agent and coordinator does not interrupt that session; after a reboot and disk unlock the tunnel returns from cache with the coordinator stopped.
3. `spoke rm` cuts the spoke within 2 s.
4. A spoke entry written into the coordinator's store without an authority signature is rejected and logged: a database row, or the roster file if the M1 cut of section 16.3 is taken.
5. After the star is removed: `doctor` is green with ufw active, `wireguard-tools` is not installed and `ip_forward` is 0. wgmesh never sets it; Docker would.

Not yet: other nodes, forwarding, relay, DNS, port rules, the iOS app.

**M2, weeks 5 to 11: second Linux node, signed mesh.** S2 and S5 take the first six days; the go or no-go on GotaTun's `Device` is the last of them. Then invite, join and confirm; node records; control stream with two-way reconciliation; the in-band socket with `Probe`, `ProbeAck` and `Head` only, and peer sync, because static reselection and the admin sequence of section 4.6 need them as soon as a second agent exists; static and local candidates with static reselection; gateway forwarding for spokes; compiled policy with port rules; mesh DNS on Linux. Exit criteria:

1. One command on each side joins the second host, and the two hosts talk over the LAN, by mesh name; on the hub `resolvectl query` of its own mesh name answers. Before confirmation the redeemer reaches nothing but the control port.
2. The stock iPhone reaches the second host through the gateway.
3. A member row forged in the database is rejected by both agents.
4. A policy change that denies the spoke port 22 on the second host is shown by `plan`. Within 2 s of `apply` an SSH session opened beforehand stalls and a new one is refused; its `[[test]]` passes.
5. With coordinator and hub agent stopped, tunnels stay up and the second host restarts from cache.
6. With the hub's Wi-Fi off for 10 minutes and on again, the second host and the stock spoke recover unaided.
7. A revocation that the coordinator acknowledges and forwards to nobody reaches the second host by gossip and peer sync within 60 s.

Not yet: relay, probing beyond static and local candidates, the upgrade messages, freshness statements, the iOS app.

**If S1 finds CGNAT.** On day one the interim star's scripts run on a VPS and the laptop joins it as an ordinary outbound peer, so the stock app connects at once. M1 is built at home as planned; its first exit criterion is run from the home Wi-Fi against the hub's LAN address, and there is no cutover at home. In M2 the VPS joins with a dial-out invite (section 3.3), since the hub cannot be reached from outside, and takes the gateway role (relay from M3). The phone's spoke is created on it with the split flow of section 9.1, the star on the VPS is then stopped as in section 15.1, and two criteria move to the M2 exit, about week 11: "the stock app on cellular reaches the hub through wgmesh", and M1's criterion 5, evaluated on both machines once the star is gone. Until M3 a further node joins on the home LAN through the hub's local endpoint, or by dial-out if it is reachable itself; from M3 it joins through the VPS as introducer. The authority key never leaves home.

**M3, weeks 12 to 15: blind relay and direct paths.** Transport prefixes, relay role, the upgrade messages (`PathOffer`, `PathAnswer`, `Commit`, `CommitAck`), pins, probe rounds, path state machine, network-change handling, enrolment through a relay, simulator, `netcheck`. Exit criteria:

1. Namespace matrix, unshaped and with delay: easy NAT pairs go direct, hard pairs stay relayed, same-LAN pairs use local candidates.
2. A capture on the relay shows only WireGuard ciphertext between transport addresses for an agent pair.
3. Cutting a direct path under traffic recovers through the relay within 10 s. A relayed pair upgrades without losing more than three packets of a 10 Hz ping, and a relayed pair carrying a TCP bulk flow is direct at both ends within one round.
4. Restarting the relay's agent does not interrupt relayed traffic.
5. In the rig, after the hub's public address and name change, agents recover within 60 s of the name resolving again; after the hub's uplink was down for 10 minutes, all nodes recover unaided.
6. The simulator passes 10,000 seeds. That shows the state machine converges under the stated model; kernel behaviour is what criteria 1 to 5 cover.

Not yet: the iOS app, port mapping, a path without UDP.

**M4, weeks 16 to 21: the iPhone as a mesh member (R1 complete).** S6 first; then FFI, extension and app around the engine that S5 and M3 produced, with QR enrolment and status. The first internal checkpoint is the control stream connecting from the phone. Enrolling the phone away from home needs the UDP 51821 forward. Exit criteria:

1. The app works beside the stock profile: enabling its configuration disables the stock one, which remains a manual fallback.
2. On cellular the phone reaches the hub directly and the second host through the blind relay; on the home LAN it reaches both directly within 10 s.
3. A change between Wi-Fi and cellular with the phone awake, in either direction, recovers within 10 s without user action.
4. After 10 minutes locked on cellular, unlock: SSH from the phone to the second host works within 5 s, and a ping from that host to the phone answers within 5 s.
5. A debug hook aborts the extension; SSH over the mesh works again within 15 s without opening the app.
6. `phys_footprint` stays under 30 MiB for an hour.
7. `revoke` cuts the phone within 5 s.

Not yet: reachability while the phone sleeps, App Store distribution, Android.

**M5, weeks 22 to 23: hardening and operations.** Backup and restore, `rekey` with announce and commit, freshness statements and the witness role, the offline authority key, port mapping, `bugreport`, the format self-review. Exit criteria:

1. A backup that is one roster change, one new member and one record re-sign old is restored on another machine in under 10 minutes; no node re-enrols, no QR code is re-issued, and the later changes return from the other nodes.
2. With the freshness limit shortened for the test and a node cut off from every witness, that node shows `STALE` in mode `warn`, and in mode `enforce` keeps only its relays and the coordinator host.
3. Lost-phone drill: with the phone switched off, `revoke phone phone-stock` is issued from the second host over SSH; switched on again, neither the app nor the stock profile connects.
4. An agent upgrade on the hub, done over the tunnel with the rollback timer armed, loses at most three packets of a 10 Hz ping.

### 16.3 A 50% overrun

Cut first, per milestone; M4 is where cuts apply first. M1: the coordinator shrinks to a signed roster file read by the agent, and SQLite and the admin socket move to M2. M2: mesh DNS and port rules move to M5, with exit criterion 4 and the name checks of criterion 1; allow-all stays. M3: reflexive probing; relay plus static, local and global candidates already cover the user's deployment. M4: engine DNS, filter rules beyond the default, the four-peer limit. M5: port mapping; freshness statements, the witness role and `enforce` mode. Head gossip and peer sync are M2 scope and are never cut.

### 16.4 Cut from version one, with triggers

| Cut | Trigger for adding it |
|---|---|
| TCP 443 carrier | the first network the owner uses that blocks UDP |
| Hard-NAT techniques, NAT classification, a second reflexive observer in shape 1, a relay list in `PathOffer` | measured relayed pairs that they would fix; a relay fleet |
| Automatic key rotation; post-quantum PSK exchange for agent pairs | shared or hosted use |
| A re-pin token for a stranded node; a static peer reached through another relay | a compromised hub key; a planned hub outage beyond 12 weeks |
| Rosters split over several frames | a roster near the 128 KiB signing limit |
| Spoke `--dns` with a forwarding resolver | the owner wants names on a stock spoke |
| Exit node, subnet routes | a LAN device that cannot run the agent |
| Public control transport, accounts, web UI; per-node roster views | a second human user |

## 17. Risks and open questions

### 17.1 Risks, ranked

1. **The iOS toolchain.** Static linking of a Rust library under xtool is proven on this machine. Untried: the entitlement patch and the first build of xtool from source, `ring`'s C and assembly, linking into an extension target, the rewritten identifiers. Mitigation: S3 and S4 in week 1; the stock spoke keeps the phone connected regardless.
2. **Nested sessions and the pinned upgrade** are new as a combination, though each part is kernel behaviour. Mitigation: S2 with a loaded test before any connectivity code; the quiet-upgrade and loopback-proxy fallbacks.
3. **GotaTun fit and churn.** Re-entrant transports are unprototyped, its queues block and retain memory, releases are frequent, the audit predates the code. Mitigation: S5 under load, a pinned version, the interoperability rig, the `Tunn` fallback.
4. **One home hub.** A Wi-Fi laptop behind a consumer router, with a dynamic address and a boot passphrase, is the single point for enrolment, relay and spokes. The cache and peer sync keep direct pairs alive; shape 2 removes it.
5. **Own formats, and an authority key on the hub.** Token, roster and in-band messages are unreviewed until M5; section 10.2 states the co-location.
6. **Relayed packet size.** Relayed non-TCP packets above 1200 bytes need up to 1440 bytes on the wire and depend on Packet Too Big over IPv6.
7. **No UDP, no mesh** in version one.
8. **The stock iOS app is unmaintained** (no commits since 2023-02 [R2 §7]); R2 is a test path, not the destination.
9. **Dependency churn:** rust-netlink 1.0, a young `nl-wireguard`, gotatun and its second crypto generation.
10. **Schedule.** Twenty-three weeks is the middle of an estimate that runs from 20 to 26; there is no slack beyond section 16.3.

### 17.2 Open questions

- Is the Apple account individual or organization? It matters only for App Store listing, which is out of scope.
- Does the home router hairpin and offer a dynamic-DNS client (S1)? Is the carrier IPv6-only (S1, S6)?
- How often does iOS put an awake, idle extension to sleep for a few seconds (S6), and what does one 25 s keepalive cost the battery (M4)?

## 18. Decision log

A to D are the proposals. Rows marked * were changed or added by the review; their rejected alternatives include the first draft's.

| # | Decision | Rejected, and why |
|---|---|---|
| 1 | Base the design on B | A: R2 hangs on an unreleased crate. C: chain, recovery words, four ports before the first packet. D: six-week M1 |
| 2 | Kernel WireGuard on Linux | One userspace engine everywhere (A): new data-plane code under the first milestone |
| 3 | Blind relay as nested WireGuard | B's decrypting relay; C's UDP and A's TCP relay: new protocol, authentication and port |
| 4* | Roaming moves the endpoint; six write cases; upgrades committed under a pin | Roaming as the selector (first draft): late relay packets undo the upgrade, and a restore undoes a fast success |
| 5* | Receiving an upgrade datagram is the proof | Proof from an endpoint snapshot: ambiguous. A responder that pins on any marked probe: false starts under load. Sealed disco frames (A, C, D): own cipher, raw socket |
| 6* | Reflexive address from `ProbeAck.observed`, relays only | STUN and a classifier (A, D); reports through the coordinator (B); skipping the reflexive step when ports differ: loses pairs that work |
| 7* | Roster as signed state with a serial; the CLI builds on the agent's copy and keeps `last-signed` | Hash chain (A, C, D): fork rule, compaction, stallable. Unsigned map (B). A `prev_hash` link: not needed |
| 8* | Equal serial: rank, then intersection, lowest hash, alarm | Halt until a recovery key signs (C). Lowest hash alone: the second signer picks the authority set |
| 9* | Confirmation gates membership | Membership on redemption (first draft): a photographed token is a member until noticed |
| 10 | Signatures always enforced | D's tenant switch for enforcement |
| 11* | Freshness `warn` by default, owner-signed quorum | C's 72-hour fail-closed; a default cache age limit: both cut a healthy home mesh while the hub is off |
| 12 | Policy compiled on every node | Coordinator-compiled filters (B, D): widening is at best detectable |
| 13* | Control inside WireGuard; hello with a channel binding; the agent hands the listener to a coordinator without IP sockets | Noise IK on a public port (A, C, D). Socket units or a late bind: need the mesh address in a unit file, or leave the process able to connect out. A server signature: gives the coordinator the identity key |
| 14 | Engine TCP through smoltcp | A utun-bound socket or a Swift connection: unverified iOS behaviour |
| 15* | Spokes on `wgm-gw0` with their own key; PSK never off the gateway; `spoke prepare` for a remote gateway | The mesh key for spokes (A, B, D): rotation breaks QR codes. Sending the PSK between hosts |
| 16 | No `DNS =` line; dual-stack spokes; 180-day renewable expiry | `DNS = gateway` (D); IPv4-only (C); 30 days (A), none (B) |
| 17* | /24 by default, wider on request; ids bounded by the prefix | 10.8.0.0/24 (B, C); a /16 default: 1 in 64 CGNAT collision; id reuse after a quarantine |
| 18 | Root agent with two capabilities | Service user (A, C, D): polkit rule, sysctl exceptions |
| 19 | GotaTun `Device` on iOS, decided by S5 | `sanstun` (A): unreleased. `boringtun`: protocol gaps [R2 §2]. `Tunn` first: more code of ours |
| 20 | Ed25519 software keys with a type byte | P-256 everywhere for the Secure Enclave (C) |
| 21* | Sans-IO core, a specified simulator model, a hand-built root rig | Real kernels only (B). `patchbay`: unproven with kernel WireGuard, second netlink stack |
| 22* | Manual rotation; announce and commit for static peers | Automatic rotation (C). Break-before-make on the hub: strands offline nodes. Shorter record validity: strands them sooner |
| 23 | TCP limited to 1200-byte packets | Fragmented relayed TCP; a mesh MTU below 1280 is impossible with IPv6 |
| 24* | No latency ranking, no heartbeat on direct paths | Tailscale-style ranking; a 3 s probe heartbeat, paid by the phone |
| 25* | Stateful shortcut for the reply direction only | Plain `established` (the fallback): open flows survive a narrowing. Conntrack deletion or marks: unreliable |
| 26* | Peer sync on the agent's own port, both ways | Agents on the control port: collides with the coordinator on the hub, or lets it answer for the hub's agent |
| 27* | A DNS codec of our own | `hickory-proto`: 51 crates for three record types |
| 28* | About 23 weeks | 18 weeks with M2 scope moved to M5: those cuts stay the contingency |

Judge points not adopted as proposed: J-sec graft 5 (bare-peer probe, prefix move, node token) is replaced by the pin and the output rule; J-fit's TCP 443 stream is on the cut list; J-del's handshake-as-probe survives as the no-relay mode.

## 19. Review log (2026-11-26)

Six reviewers (kernel, connectivity, security, iOS, Rust, requirements) raised findings and a skeptic challenged each; 85 survived. All are applied unless listed below. Ids are the reviewers'.

**Mechanisms replaced.**

- Path upgrade (kernel-1, kernel-2, connectivity-1, -2, -3): pins, receipt as proof, `Commit` and `CommitAck`; sections 6.3 to 6.6, 8.3, 13.4, S2, M3.
- Static-peer recovery (kernel-3, connectivity-4, ios-5): reselection by `Probe`, not by missing handshakes; section 6.6.
- Site hint (connectivity-8, ios-4): on-link test and a local site key.
- Enrolment (security-4): confirmation is the gate; the token never appears on a command line.
- Admin signing and roster delivery (security-1, -2; requirements-6): local agent first, `last-signed`, two-way reconciliation, peer sync on its own port (also kernel-11, security-12, rust-9, requirements-9).
- Hub rekey and record expiry (security-6, requirements-7): announce and commit; static peers survive record expiry.
- Policy on open flows (security-5, kernel-10): reply-direction rule.

**Other changes, by area.** State machine, timers, relays, candidates, network change, sleep (connectivity-5 to -7, -9 to -13; kernel-9; ios-7, ios-12). Addresses, DNS, forwarding, MTU, backend contract (kernel-4 to -8, -12, -13; rust-5, -6, -15). Threat table, filter, crypto encodings, authority rank, freshness (security-3, -7 to -11, -13, -14). Spokes and operations (requirements-1 to -5, -8, -10 to -15). iOS build, memory, lifecycle, ABI (ios-1 to -3, -6, -8 to -11, -13). Interfaces, formats, dependencies, units, durability, rig, packaging, schedule (rust-1 to -4, -7, -8, -10 to -14; requirements-16, -17).

**Conflicts between findings, and how they were settled.**

- kernel-10 asked only to document that open flows survive a narrowed policy; security-5 asked to stop them. The reply-direction rule is adopted; kernel-10's wording is the fallback if the rig disagrees.
- The three static-peer fixes named waits of 1, 1.5 and 2 s; one constant, 1.5 s.
- security-6 wanted two-step rekey and record gossip in M5, requirements-7 a refusal with `--strand` and the rest deferred. Both are adopted: announce and commit in M5, record exchange with peer sync in M2; only the re-pin token is deferred.
- security-13 defined the roster hash over the signing input, rust-4 over the payload. The payload, so that it does not depend on the signer.
- rust-14 removed the kept previous binary, requirements-5 used it for rollback. The rollback timer reinstalls the previous package.
- connectivity-1's verifier had the responder pin on any marked probe. Here the prober pins for its hold, so a marked probe cannot travel through the relay and a dead candidate causes no false start.

**Not applied, with reasons.**

- security-8, rust-9, requirements-4: listeners through systemd socket units or a late bind. The agent hands the coordinator its listener instead (section 4.2), and an output rule protects the in-band port.
- Parts of fixes that their own verifiers struck, among them: agent probes in place of the relay keepalive, shorter record validity, a default cache age limit, conntrack marks, a server signature in the hello, S5 after M3, a 15 s `Suspect`.
- security-4: no temporary peer for an unconfirmed redeemer; it stays on the invite key. connectivity-6: a relay counts as live by traffic received within 60 s, not by handshake age, which a keepalive-only session cannot keep that low.
- connectivity-13: a second observer in shape 1; stays cut (section 16.4).
- requirements-16: removing the equal-serial rule, the M1 coordinator or `policy plan`; they stay, with an M1 cut added to section 16.3.
- requirements-14: runbooks with expected output; numbered steps exist only for the order-sensitive journeys.

**Settled after the final consistency check.** That check left nine points needing a decision; they were decided as follows.

- Enrolment when no member is reachable from outside (the CGNAT branch): a dial-out invite, in which the hub initiates the handshake to the newcomer, and from M3 enrolment through a relay other than the coordinator host (section 3.3, section 16.2).
- Staging: the in-band socket with `Probe`, `ProbeAck` and `Head`, and peer sync, moved from M3 and M5 into M2, where static reselection and the admin sequence first need them. M2 grew by a week and M5 shrank by one; the total stays about 23. The withheld-revocation test moved to the M2 exit and M5 tests freshness instead.
- Static reselection runs after a wake of at least `WAKE_GAP`; a shorter wake only probes (sections 6.6, 6.8).
- connectivity-9's transition from `Probing` on relay loss is not added: a started round needs no relay and runs to its end (section 6.6).
- A plain `rekey` on a static peer refuses (section 3.6). M1 exit criterion 4 also covers the roster-file cut. "Relay in use" is defined (section 6.6). The output rule also covers the control and sync ports (section 8.3). The schedule estimate is given as one range, 20 to 26 weeks.

**Open.** The pinned exchange under load and nesting on the kernel (S2); GotaTun under load (S5); xtool identifiers, the extension's Keychain and on-demand restart (S3, S6); NAT64 on the owner's carrier (S1, S6); whether two stock profiles interfere (S1). The 23-week schedule is the architect's choice between the two options of rust-1 and awaits the owner's confirmation.

**Length.** The document grew to about 23,700 words against a target of about 17,000. The findings asked for specification the first draft lacked (encodings, state machine and timers, runbooks, spike criteria); the decision log, dependency table and appendix were shortened to make room, and nothing was cut that a finding required.

## Appendix: sources

Research reports, in `research/` beside this file: `01-prior-art.md` [R1], `02-rust-dataplane.md` [R2], `03-nat-traversal-relay.md` [R3], `04-control-plane-security.md` [R4], `05-platforms-os-integration.md` [R5].

Proposals and critiques, in `designs/`: `A-one-engine.md`, `B-minimal-kernel.md`, `C-zero-trust.md`, `D-managed-service.md`, `judge-security.md`, `judge-deliverability.md`, `judge-product-fit.md`.

Fetched while writing or revising, the `[checked]` tags:

- Linux `drivers/net/wireguard`: `receive.c` (every authenticated message sets the endpoint; keepalives are counted), `netlink.c` (an endpoint write changes only the address, and the dump returns only the address), `socket.c` (`df = 0`; `tx_bytes` counts every message), `timers.c`, `send.c`, `messages.h` (timer constants; only data arms the retry timer; any authenticated packet re-arms the persistent keepalive).
- Linux `include/uapi/linux/wireguard.h` (`WGALLOWEDIP_F_REMOVE_ME`); `tools/testing/selftests/wireguard/netns.sh` ("onion routing"); `Documentation/networking/ip-sysctl.rst` (per-interface `forwarding` and `force_forwarding`); `net/netfilter/nft_meta.c` and `nf_tables_api.c` (socket-owner match, element timeouts).
- systemd `man/systemd.exec.xml`: `RestrictAddressFamilies=` restricts `socket()` only; passed sockets are unaffected.
- NetBird `client/internal/peer/conn.go` and `client/iface/wgproxy/proxy.go`: `Pause` and `RedirectAs` when a pair leaves the relay.
- GotaTun 0.10.3: `Cargo.toml` features; the `udp` and `tun` traits; `device/peer_state.rs`, `configure.rs`, `mod.rs` (endpoint update, `modify_peer`, `peers()`, `suspend`, `resume`); crates.io lists 0.10.3 as current.
- ICANN board resolution 2024.07.29.06 reserving `.internal`.

The `[review]` tags rest on sources the reviewers fetched the same day: further kernel files, the xtool, cc-rs, GotaTun, wireguard-apple and prost sources, Apple documentation and forums, sqlite.org, RustSec, crates.io.

Read from the machine, the `[local]` tags: kernel 7.2, nftables 1.1.7, `force_forwarding` present, `rp_filter` 1, `ip_forward` 0, an encrypted root unlocked by passphrase, a snapshotted root subvolume, the interim star's set-up script, the xtool source checkout (entitlement types, identifier rewriting, Info.plist merging), the iOS SDK 27.0, the build, deploy and `swift` shim scripts of an existing xtool app that links a Rust static library through a hand-made XCFramework, `idevicesyslog` and `idevicecrashreport`.

