//! Userspace mesh member engine for hopak (DESIGN.md sections 11.2, 12.1, 12.2, and 16.2 M4).
//!
//! `hopak-engine` is a Ring 2 adapter crate that composes the sans-IO core (`hopak-core` and `hopak-trust`)
//! over a generic [`hopak_core::WgBackend`]:
//!
//! - **Enrolment bootstrap ([`EnrolmentState`], [`JoinTokenSummary`]):** validates a join token, derives
//!   invite credentials and temporary WireGuard key, computes [`hopak_trust::EnrolFingerprint`], builds
//!   bootstrap peer entries, and switches seamlessly to the member's long-lived WireGuard key once a
//!   verified roster confirms membership.
//! - **Live signed state reconciliation ([`MeshEngine`]):** applies rosters, node records, freshness
//!   statements, and full `Update` batches through `TrustState`, rebuilds `Netmap` via `NetmapBuilder`,
//!   reconciles backend peers via `DeviceSync`, and drives `PathManager` and `Gossip`. Revocation cuts
//!   every peer immediately.
//! - **Userspace packet filter ([`PacketFilter`]):** default-deny L3/L4 filter compiled from
//!   `hopak_policy::Compiled`, enforcing reply-only stateful shortcuts (up to 2048 bounded flows), pin
//!   precedence, and infrastructure port isolation.
//! - **In-tunnel Mesh DNS responder ([`MeshDns`]):** intercepts UDP port 53 queries addressed to the DNS
//!   sentinel (`ula:ffff::53`) or own app addresses and returns complete IP+UDP answers from
//!   `hopak_core::dns::Zone`.
//! - **Lifecycle & bounded status ([`StatusSnapshot`]):** handles network change, sleep, wake, and stop
//!   transitions and emits bounded JSON status snapshots without leaking any secret material.
//!
//! # Guarantees
//!
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - Zero production panics (`unwrap`, `expect`, `panic!`, and unchecked indexing denied by workspace lints).
//! - Apple-compatible (Ring 2): never depends on Linux-only netlink crates or builds a Tokio runtime.
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "unit tests assert invariants by panicking"
    )
)]

mod defense;
mod dns;
mod engine;
mod enrol;
mod error;
mod filter;
mod memory_backend;
mod packet;
#[cfg(feature = "backend-quinn")]
pub mod quinn;
mod status;

pub use defense::FastDropCache;
pub use dns::{DnsPacketOutcome, DnsStats, MeshDns};
pub use engine::{DEFAULT_WG_PORT, EngineConfig, MeshEngine, OutboundDecision, StepEffects};
pub use enrol::{BOOTSTRAP_MTU, EnrolPhase, EnrolmentState, JoinTokenSummary, MemberKeys};
pub use error::EngineError;
pub use filter::{DropReason, FilterDecision, FilterStats, MAX_FLOWS, OutboundFilterDecision, PacketFilter};
pub use memory_backend::{MAX_PEERS, MemoryBackend, MemoryPeer};
pub use status::{DefenseStatusSummary, EngineState, MAX_STATUS_PEERS, PeerStatus, StatusSnapshot};
