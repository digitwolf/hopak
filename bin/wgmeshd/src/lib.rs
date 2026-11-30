//! `wgmeshd`, the wgmesh agent for Linux (DESIGN.md sections 4.4, 4.6, 9, 11.1 and 12.2): the library behind
//! the daemon, which the daemon's `main`, the command line `wgmesh` and the tests share.
//!
//! The agent runs as root on one current-thread Tokio runtime (section 12.4). It holds the node's keys and
//! its verified state, builds the netmap from that state with `wgmesh-core`, and drives the two kernel
//! WireGuard devices through `wgmesh-kernel` and the host's addresses, routes and filter through
//! `wgmesh-host`. It is the composition root of those adapters: [`Agent`] owns them in one task.
//!
//! This is the milestone 1 agent (section 16.2): the hub of a managed star with stock spokes. It talks to
//! the coordinator on its own host only, over the coordinator's agent socket; the control stream to other
//! nodes, peer sync, the in-band socket, the path manager, DNS and forwarding are milestone 2 and later.
//!
//! | Need | Use |
//! |---|---|
//! | Read the state directory at start | [`AgentFiles::load`], with a [`StateDir`] |
//! | Run the driver | [`Agent::new`], then [`Agent::run`] |
//! | Open the kernel devices and the host adapter | [`Devices::open`] |
//! | Serve the local socket | [`listen::bind`], [`listen::serve`], which hand [`LocalCall`]s to the driver |
//! | Talk to the agent from the command line | [`LocalClient`] |
//! | Read or write the cache | [`cache::read`], [`cache::write`], [`cache::encode`], [`cache::decode`] |
//! | Keep the spokes' preshared keys | [`PskStore`] |
//! | Sign the node's own record | [`record::sign`] |
//! | Tell systemd the agent is ready, and ping its watchdog | [`Notifier`], [`notify::watchdog_interval`] |
//!
//! # Guarantees
//!
//! - **Nothing from outside ends it.** A refused object, a malformed frame or a bad request is answered,
//!   counted and logged (section 12.4); the driver returns only when it is told to stop.
//! - **Verified before used, from the disk too.** The cache is read back through `TrustState::restore`,
//!   which checks every signature again from the anchor on; a spoke key is stored only when it matches a
//!   verified commitment and installed only when the netmap builder admits it again.
//! - **Crash-consistent files.** Keys, the anchor, spoke keys and every cache generation are written to a
//!   temporary name with mode 0600, synced and renamed, and the directory synced; the previous cache
//!   generation is kept (section 4.4). Kernel sessions outlive the agent, and a restart reconciles against
//!   the live devices without writing the endpoint of a peer that exists (section 5.2).
//! - **No authority.** The agent signs its own node record with its identity key and nothing else; it
//!   never sees the authority key (section 4.6).
//! - **Secrets stay typed.** Keys and preshared keys are the secret types of `wgmesh-trust`; the status
//!   shows public keys only, and no log line names a secret, not even by its fingerprint.
//! - **Panic-free and unsafe-free.**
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

mod agent;
mod coord;
mod devices;
mod error;
mod files;
mod psk;
mod state;
mod status;

pub mod cache;
pub mod listen;
pub mod local;
pub mod notify;
pub mod record;
pub mod text;

pub use agent::{Agent, AgentConfig, AgentFiles, CacheStatus, wall_now};
pub use coord::LinkError;
pub use devices::{Applied, Devices};
pub use error::{AgentError, CacheError, LocalError, PskError, StateError};
pub use files::{DIR_MODE, FILE_MODE};
pub use listen::LocalCall;
pub use local::LocalClient;
pub use notify::Notifier;
pub use psk::PskStore;
pub use state::{LocalAnchor, NodeKeys, StateDir, random};
pub use status::EXPIRY_WARNING_DAYS;
