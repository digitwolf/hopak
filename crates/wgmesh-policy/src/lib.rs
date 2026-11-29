//! Access policy for wgmesh.
//!
//! The policy of a mesh is a TOML text inside the roster, hence owner-signed: default deny, allow-only
//! (DESIGN.md section 8.1). This crate reads the text, compiles it into what one node enforces (sections
//! 8.2 and 8.3), runs the policy's own tests and computes the reachability difference between two rosters
//! for the admin pipeline (section 8.2). Among the wgmesh crates it depends on `wgmesh-proto` only.
//!
//! | Need | Use |
//! |---|---|
//! | What a node enforces under a roster | [`compile`], which gives a [`Compiled`] |
//! | Read the filter rules and the relayed pairs | [`IngressRule`], [`ForwardRule`], [`RelayPair`] |
//! | Drop lapsed spokes from a compiled policy | [`Compiled::without`] |
//! | What a node enforces when the text cannot be used | [`Compiled::without_rules`] |
//! | Which roles make a member a peer of every node | [`peers_with_everyone`] |
//! | `policy check`: run the `[[test]]` cases | [`check`], which lists each [`TestFailure`] |
//! | `policy plan`: what a new roster opens and closes | [`Reachability::diff`], giving a [`ReachDiff`] |
//! | What one node or spoke may reach | [`Reachability::flows`], [`Reachability::ports`] |
//! | Check a policy text before it goes into a roster | [`Policy::parse`] |
//! | The policy that `init` writes | [`Policy::INIT`] |
//! | Read what a rule allows | [`Ports`], [`PortSpec`], [`PortRange`], [`IcmpMessage`] |
//! | Learn why a policy was refused | [`PolicyError`] with its [`Place`] and [`Fault`] |
//!
//! # The language
//!
//! ```toml
//! version = 1
//!
//! [[allow]]
//! src   = ["kind:node"]
//! dst   = ["*"]
//! ports = ["*"]
//!
//! [[allow]]
//! src   = ["phone-stock", "tag:laptop"]
//! dst   = ["box2"]
//! ports = ["icmp", "tcp/22", "udp/60000-61000"]
//!
//! [[test]]
//! src   = "phone-stock"
//! allow = ["box2:tcp/22"]
//! deny  = ["box2:tcp/5432"]
//! ```
//!
//! A flow from A to B on a port is allowed when one `[[allow]]` table lists a selector that matches A in
//! `src`, one that matches B in `dst`, and the port in `ports`. Everything else is denied, and nothing is a
//! flow from an end to itself.
//!
//! | Selector | Matches |
//! |---|---|
//! | `*` | every spoke, and every node that is not tagged `infra` |
//! | `kind:node` | every node that is not tagged `infra` |
//! | `kind:spoke` | every spoke |
//! | `tag:x` | every node and every spoke whose roster entry has the tag `x` |
//! | a name | the node or the spoke with that name |
//!
//! | Ports | Allows |
//! |---|---|
//! | `*` | ICMP, every TCP port and every UDP port |
//! | `icmp` | ICMP echo requests, on IPv4 and on IPv6, and their replies |
//! | `tcp/N`, `udp/N` | the destination port N, 1 to 65535 |
//! | `tcp/N-M`, `udp/N-M` | the destination ports N to M |
//!
//! - **The `infra` tag** marks a member the owner does not trust with the mesh, a rented relay. `*` and
//!   `kind:node` leave it out as a source and as a destination, so under the policy that `init` writes it
//!   reaches nothing and nothing reaches it. Its own name and `tag:` selectors still select it.
//! - **A name must stand in the roster**, as a member, a spoke or an open invite. An invite is no end of a
//!   flow yet, so its name selects nobody until the invite has become a member. Any other name is an error.
//! - **ICMP starts a flow with an echo request alone**, ICMP type 8 and `ICMPv6` type 128 ([`IcmpMessage`]).
//!   The reply and the errors about a flow pass with the flow.
//! - **No other IP protocol** has a form, so none is ever allowed.
//! - **A `[[test]]`** names one source and lists `name:ports` entries: under `allow` every port named must
//!   be allowed, under `deny` none may be. At least one of the two keys is given. A test is judged as the
//!   filter judges the flow: a node's DNS port and its agents' ports are closed to spokes by an implicit
//!   rule before any `[[allow]]` table is asked (DESIGN.md section 8.1).
//! - **Every key is required** except `allow` or `deny` of a test, every list holds at least one entry, and
//!   `version` is judged before anything else.
//! - **The text is TOML 1.1**, at most 128 KiB long. The TOML version is part of the language: a parser
//!   that read more forms or fewer would make two releases read one text differently.
//!
//! # Guarantees
//!
//! - **Sans-IO and pure.** The crate never opens a socket or a file, reads a clock, spawns a thread or
//!   task, or draws randomness. Every function is a function of its arguments.
//! - **Deterministic.** The same roster gives the same [`Compiled`] value on every node and every run:
//!   lists follow the node ids, sets are ordered, port sets have one form, and no hasher is involved.
//! - **No clock, so no expiry.** A spoke past its `not_after` is compiled like any other. Dropping lapsed
//!   spokes is the netmap builder's task, which has the wall clock (DESIGN.md section 8.2).
//! - **No authority.** [`compile`] takes a bare [`Roster`](wgmesh_proto::Roster), which proves no
//!   signature. The caller verifies the roster first and passes the value on (DESIGN.md section 12.1).
//! - **Panic-free and unsafe-free.** A policy text reaches a node only inside a roster whose signature was
//!   verified, and its length is checked before it is parsed. Whatever the text holds, the result is a
//!   value or a [`PolicyError`].
//! - **Strict.** An unknown key, selector, ports form or name is an error, never a rule that is skipped: a
//!   policy that reads differently on two versions would be two policies.
//!
//! # Example
//!
//! ```
//! use wgmesh_policy::{Policy, PortSpec, compile};
//! use wgmesh_proto::signed::encode_payload;
//! use wgmesh_proto::{NodeId, Roles, Roster, wire};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // A hub and a second node, with made-up keys, under the policy that `init` writes.
//! let member = |node_id, name: &str, key: u8, roles: Roles| wire::Member {
//!     node_id,
//!     name: name.into(),
//!     identity_pub: [vec![1], vec![key; 32]].concat(),
//!     roles: roles.bits(),
//!     ..Default::default()
//! };
//! let roster = wire::Roster {
//!     format: 1,
//!     mesh_id: vec![7; 32],
//!     serial: 1,
//!     authorities: vec![[vec![1], vec![0xA1; 32]].concat()],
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
//!     members: vec![member(1, "hub", 0xB1, Roles::ALL), member(3, "box2", 0xB3, Roles::NONE)],
//!     policy_toml: Policy::INIT.into(),
//!     ..Default::default()
//! };
//! let roster = Roster::from_payload(encode_payload(&roster)?)?;
//!
//! let hub = NodeId::try_from(1_u32)?;
//! let compiled = compile(&roster, NodeId::try_from(3_u32)?)?;
//! assert!(compiled.visible().contains(&hub));
//! let from_hub = compiled.ingress().first().ok_or("the hub may reach box2")?;
//! assert_eq!(from_hub.src().node(), hub);
//! assert_eq!(from_hub.src().v4().to_string(), "100.80.7.1");
//! assert!(from_hub.ports().covers(PortSpec::Any));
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
        clippy::indexing_slicing
    )
)]

mod check;
mod compile;
mod cost;
mod error;
mod ports;
mod reach;
mod resolve;
mod text;

pub use check::{Cause, Expectation, TestFailure, check};
pub use compile::{
    Compiled, ForwardDirection, ForwardRule, IngressRule, Party, RelayPair, compile, peers_with_everyone,
};
pub use error::{
    Fault, Place, PolicyError, PortError, Position, SelectorError, TargetError, TomlError, ValueKind,
    WithoutRulesError,
};
pub use ports::{IcmpMessage, PortRange, PortSpec, Ports};
pub use reach::{Flow, ReachDiff, Reachability};
pub use text::{AllowRule, Kind, Policy, Selector, TestCase, TestTarget};
