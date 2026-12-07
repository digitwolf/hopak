//! The sans-IO core of hopak.
//!
//! This crate turns the verified state of a mesh into what one node configures, and holds the port through
//! which that configuration reaches a WireGuard device (DESIGN.md sections 5.2, 7 and 12.2). The Linux
//! agent, the iOS engine and the simulator drive the same code: a driver feeds in events and times and
//! executes what comes back. It depends on `hopak-proto`, `hopak-trust` and `hopak-policy`, and on
//! nothing that does I/O.
//!
//! What exists today: the backend contract, the netmap and its differ, the control client of the control and
//! sync streams and the sync server ([`control`]), roster gossip ([`gossip`]), the mesh's names with their
//! DNS codec ([`dns`]), the path manager ([`path`]), and the adaptive UDP port defense state machine
//! ([`defense`]).
//!
//! | Need | Use |
//! |---|---|
//! | Drive a WireGuard device | [`WgBackend`], with [`DeviceSpec`], [`PeerOp`], [`PeerStats`], [`WgError`] |
//! | Learn what a backend can do | [`BackendCaps`] |
//! | Compute what a node must configure | [`build_netmap`], or a [`NetmapBuilder`] that is kept |
//! | Read the result | [`Netmap`], [`Device`], [`Peer`], [`Route`], [`Relay`], [`NetmapPolicy`] |
//! | Tell which spokes use this gateway as their internet exit | [`Netmap::exits`], [`ExitSpoke`] |
//! | Tell what a peer entry stands for | [`PeerKind`], [`MemberPeer`], [`SpokePeer`], [`Access`] |
//! | Bring a device from one netmap to the next | [`diff`] |
//! | Start beside a device that outlived the agent | [`prune`], then [`diff`] without an old netmap |
//! | Keep a device in step when an `apply` fails | [`DeviceSync`] |
//! | Judge a candidate address before it is used | [`sanitise`] |
//! | Judge a destination of the internet exit, or a resolver | [`exit_forwards_to`], [`EXIT_BLOCKED_V4`] |
//! | Carry a prefix | [`IpNet`] |
//! | Pass time and randomness in | [`Mono`], [`Seed`]; wall-clock time is `WallTime` of `hopak-proto` |
//! | Speak a control, enrolment or sync stream | [`control::ControlClient`], with [`control::ClientConfig`] |
//! | Answer a peer's sync stream | [`control::SyncServer`], with [`control::ServerConfig`] |
//! | Send `Head`s, and know when one makes the node sync | [`gossip::Gossip`], with [`gossip::head`] |
//! | Choose and keep the path of each peer | [`path::PathManager`], with [`path::PathConfig`] |
//! | Pause before a stream is opened again | [`control::Backoff`], [`control::backoff_delay`] |
//! | Answer DNS queries for the mesh's names | [`dns::Zone`], with [`dns::decode`] and [`dns::Answer`] |
//! | Defend outer UDP tunnel ports from floods | [`defense::UdpDefense`], with [`defense::DefenseConfig`] |
//!
//! # From the state to the device
//!
//! 1. `hopak-trust` holds what the node has verified: the roster, the node records and the freshness
//!    statements, in a `TrustState`.
//! 2. [`build_netmap`] reads that state at a wall-clock time and gives a [`Netmap`]: the peers of each
//!    device with their keys and allowed addresses, the node's addresses and routes, and the compiled
//!    policy, with everything that has lapsed left out. It also gives the next time at which the netmap
//!    changes by the clock alone.
//! 3. [`diff`] compares the netmap with the one before and gives the [`PeerOp`]s for one device, ordered
//!    so that no address is ever allowed to two peers.
//! 4. A [`WgBackend`] applies them. The host's addresses, routes and filter are set from the same netmap
//!    by the host adapter. A [`DeviceSync`] per device hands out the lists and, after an `apply` that
//!    failed, brings the device back as at a restart.
//!
//! # What the netmap leaves to later parts
//!
//! The netmap is a function of signed state and the wall clock. It knows nothing of the network a node
//! is on, and it does not guess what the parts that do will decide. The seams are typed:
//!
//! - **The path of a peer** is the endpoint of its entry on the live device (DESIGN.md section 6.1). The
//!   netmap never names one, and [`diff`] never writes the endpoint of an existing peer.
//! - **Creation** needs an endpoint in the creating operation (section 5.2). [`diff`] supplies the first
//!   static candidate that is an address ([`Peer::initial_endpoint`]). A relay handle, a resolved name
//!   and a cached endpoint belong to the path manager, through which the operations pass: it fills
//!   `initial_endpoint` where the differ left `None`.
//! - **Relay handles** are not in the netmap. It lists the relays with their transport prefixes
//!   ([`Netmap::relays`]), gives each member's WireGuard port ([`MemberPeer::wg_port`]) and the address
//!   plan ([`Netmap::address_plan`]); which relay is live and which handle is written is decided
//!   elsewhere.
//! - **Keepalives** are fixed here only where the signed state fixes them ([`Keepalive::Fixed`]). Where
//!   the interval follows the path ([`Keepalive::ByPath`]) the differ writes 0 and the path manager sets
//!   it with [`PeerOp::SetKeepalive`].
//! - **Candidates** from the roster and the records are in the netmap, sanitised: a member's static
//!   endpoints ([`Peer::static_endpoints`]) and the local endpoints of its record
//!   ([`MemberPeer::local_endpoints`]). Names among them are unresolved.
//! - **The filter** gets the compiled policy ([`Netmap::policy`]) and what each peer entry stands for.
//!   The implicit infrastructure rules of section 8.1 and the pins of section 6.4 are added by the filter
//!   generator.
//! - **The internet exit** (row 138): the netmap lists the exit spokes ([`Netmap::exits`]) and never an
//!   interface. Which interface is the uplink is a question about the host, which its adapter answers.
//! - **A newcomer before its first roster** has no netmap from here: its one or two peers come from its
//!   join token, in the join flow.
//!
//! # Guarantees
//!
//! - **Sans-IO.** The crate never opens a socket or a file, reads a clock, spawns a thread or task, or
//!   draws randomness, and it does not depend on tokio. Monotonic time, wall-clock time and seeds are
//!   function inputs, so the same inputs give the same outputs on every platform and in the simulator.
//! - **Deterministic.** Peers are in the order of their keys, allowed addresses in rising order, relays
//!   and routes in the order of the roster, exit spokes in the order of their node ids. No output depends
//!   on a hasher's seed.
//! - **Panic-free and unsafe-free.** Every function returns a value or a typed error.
//! - **No authority of its own.** Who is a member, whose record is live, whether a spoke may be installed
//!   and whether the roster is fresh are asked of `hopak-trust`; who may talk to whom is asked of
//!   `hopak-policy`. Nothing here takes a claim from the network.
//! - **Secrets stay typed.** A preshared key travels as the `Psk` of `hopak-trust`, from the caller's
//!   store through the netmap into a [`PeerOp`]. Netmaps and operations that hold one cannot be copied,
//!   print its fingerprint only, and are never compared by its bytes.
//!
//! # Example
//!
//! ```
//! use std::collections::BTreeMap;
//!
//! use hopak_core::{DeviceId, PeerOp, build_netmap, diff};
//! use hopak_policy::Policy;
//! use hopak_proto::signed::encode_payload;
//! use hopak_proto::{MeshId, NodeId, NodeRecord, Roles, Roster, WallTime, wire};
//! use hopak_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, TrustState, WgSecretKey};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // A hub with every role and one ordinary node. Every key is made up for the example.
//! let mesh = MeshId::from_bytes([7; 32]);
//! let authority = AuthoritySecretKey::from_bytes(&[0xA1; 32]);
//! let identity = |node: u8| IdentitySecretKey::from_bytes(&[0xB0 + node; 32]);
//! let mesh_key = |node: u8| WgSecretKey::from_bytes(&[0x50 + node; 32]).public_key();
//! let member = |node: u8, name: &str, roles: Roles, endpoint: Option<&str>| wire::Member {
//!     node_id: node.into(),
//!     name: name.into(),
//!     identity_pub: identity(node).public_key().to_wire(),
//!     roles: roles.bits(),
//!     static_endpoints: endpoint.map(String::from).into_iter().collect(),
//!     ..Default::default()
//! };
//! let roster = wire::Roster {
//!     format: 1,
//!     mesh_id: mesh.into(),
//!     serial: 1,
//!     issued_at: 1_800_000_000,
//!     authorities: vec![authority.public_key().to_wire()],
//!     params: Some(wire::Params {
//!         mesh4: "100.80.7.0/24".into(),
//!         mtu: 1280,
//!         dns_suffix: "mesh.internal".into(),
//!         min_cap: 1,
//!         freshness_mode: 1,
//!         freshness_ttl_s: 14 * 24 * 3600,
//!         freshness_quorum: 1,
//!         pq_mode: 0,
//!         control_port: 8765,
//!         sync_port: 8767,
//!     }),
//!     members: vec![
//!         member(1, "hub", Roles::ALL, Some("192.0.2.1:51821")),
//!         member(3, "box", Roles::NONE, None),
//!     ],
//!     policy_toml: Policy::INIT.into(),
//!     ..Default::default()
//! };
//! let key = authority.public_key();
//! let mut state = TrustState::new(mesh, Anchor::AuthorityKey { key });
//! state.apply_roster(authority.sign(&Roster::from_payload(encode_payload(&roster)?)?))?;
//! for node in [1, 3] {
//!     let record = wire::NodeRecord {
//!         mesh_id: mesh.into(),
//!         node_id: node.into(),
//!         seq: 1,
//!         wg_pub: mesh_key(node).into(),
//!         wg_port: 51_821,
//!         cap: 1,
//!         issued_at: 1_800_000_000,
//!         not_after: 1_807_776_000,
//!         ..Default::default()
//!     };
//!     let record = NodeRecord::from_payload(encode_payload(&record)?)?;
//!     state.apply_record(identity(node).sign(&record))?;
//! }
//!
//! // What node 3 configures: one peer, the hub, which is also the one relay and the one gateway.
//! let me = NodeId::try_from(3_u32)?;
//! let (netmap, next) = build_netmap(&state, me, &BTreeMap::new(), WallTime::from(1_800_000_100))?;
//! let hub = netmap.mesh().peer(&mesh_key(1)).ok_or("the hub is a peer")?;
//! let allowed: Vec<String> = hub.allowed_ips().iter().map(ToString::to_string).collect();
//! assert_eq!(allowed.first().map(String::as_str), Some("100.80.7.1/32"));
//! assert_eq!(allowed.len(), 3, "two app addresses and the relay's transport /64");
//! assert_eq!(netmap.mesh().addresses().first().map(ToString::to_string).as_deref(), Some("100.80.7.3/32"));
//! // The netmap changes next when the hub's record expires.
//! assert_eq!(next, Some(WallTime::from(1_807_776_000)));
//!
//! // Nothing is known of the device yet, so the peer is created, with its static endpoint.
//! let ops = diff(DeviceId::Mesh, None, &netmap);
//! let [PeerOp::Upsert { key, initial_endpoint, keepalive_s, .. }] = ops.as_slice() else {
//!     return Err("one peer is created".into());
//! };
//! assert_eq!(*key, mesh_key(1));
//! assert_eq!(*initial_endpoint, Some("192.0.2.1:51821".parse()?));
//! assert_eq!(*keepalive_s, 25);
//! // Once the device holds the netmap, nothing is left to do.
//! assert!(diff(DeviceId::Mesh, Some(&netmap), &netmap).is_empty());
//! # Ok(())
//! # }
//! ```
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "unit tests may panic to pinpoint assertion failures"
    )
)]

pub mod control;
pub mod defense;
pub mod dns;
pub mod edge;
pub mod edge_dns;
pub mod gossip;
pub mod path;
pub mod threat;

mod backend;
mod candidate;
mod diff;
mod error;
mod exit;
mod net;
mod netmap;
mod sync;
mod time;
mod tunnel;

pub use backend::{BackendCaps, DeviceId, DeviceSpec, PeerOp, PeerStats, WgBackend};
pub use candidate::sanitise;
pub use diff::{diff, prune};
pub use error::{CandidateError, IpNetError, NetmapError, WgError};
pub use exit::{EXIT_BLOCKED_V4, EXIT_BLOCKED_V6, exit_forwards_to, exit_forwards_to_v6};
pub use net::IpNet;
pub use netmap::{
    Access, Device, ExitMember, ExitSpoke, KEEPALIVE_S, Keepalive, MemberPeer, Netmap, NetmapBuilder,
    NetmapPolicy, Peer, PeerKind, Relay, Route, SpokePeer, build_netmap,
};
pub use sync::DeviceSync;
pub use time::{Mono, Seed};
pub use tunnel::{
    BackendKind, CertMode, CongestionKind, DEFAULT_GW_QUIC_PORT, DEFAULT_QUIC_PORT,
    DEFAULT_TCP_FALLBACK_PORT, DEFAULT_TCP_FALLBACK_SNI, PqKem, PqSig, SupportedProtocols, TcpFallbackMode,
    TunnelSettingError,
};
