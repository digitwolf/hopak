//! The wgmesh coordinator: its store, its sockets and the distribution of signed state (DESIGN.md section 4).
//!
//! The coordinator stores rosters, node records and freshness statements and forwards them; it checks
//! every signature before it stores an object, and nodes check again (section 4.1). It is trusted for
//! availability and for nothing else (section 2.2): what it serves is only what `wgmesh-trust` verified,
//! and a row of its own database counts for nothing until it verifies again.
//!
//! This is the milestone 1 coordinator (section 16.2): the store of section 4.5, the admin socket and the
//! agent socket of section 11.1, and the distribution of section 4.3 to the clients of those sockets. The
//! TCP control stream to other nodes, with the listener the agent hands over, is milestone 2; `backup` and
//! `restore --from-cache` are milestone 5.
//!
//! | Need | Use |
//! |---|---|
//! | Open the database, migrating it if it is older | [`Store::open`] |
//! | Record the mesh and the key its first roster is judged by | [`Store::init_mesh`] |
//! | Judge and store a roster | [`Store::submit_roster`] |
//! | Judge and store a node record | [`Store::publish_record`] |
//! | Judge and store a freshness statement | [`Store::publish_freshness`] |
//! | Learn what became of it | [`RosterVerdict`], [`RecordVerdict`], [`FreshnessVerdict`] |
//! | Run the store on its own task and reach it from others | [`StoreService`], [`StoreOwner`] |
//! | Know what is served, and what a client lacks | [`Snapshot`], [`Held`], [`Difference`] |
//! | Serve one client of a socket | [`session::serve`] |
//! | Bind a socket with its mode and group, and accept on it | [`listen::bind`], [`listen::serve`] |
//! | Tell systemd the daemon is ready | [`Notifier`] |
//! | Read the command line | [`config::parse`] |
//! | Run the whole daemon | [`daemon::run`] |
//!
//! # Guarantees
//!
//! - **Verified before stored, and again before served.** An object reaches the database only if the
//!   rules of `wgmesh-trust` take it, and the database is read back only through [`TrustState::restore`]:
//!   a row without a valid signature is logged, counted and audited, and never served.
//! - **Bytes as received.** Payloads are stored and forwarded as the bytes that were signed; nothing on
//!   that path decodes and re-encodes them (section 3.2).
//! - **Compare-and-swap on the roster serial.** Of two rosters submitted for one serial, one is stored and
//!   the other is answered with `Conflict` and the winner, also across processes ([`Store`]).
//! - **Nothing received ends the daemon** (section 12.4). A client that misbehaves loses its session; a
//!   rejected object is a log line, a counter and an audit row.
//! - **No IP socket.** The coordinator opens Unix sockets only, so its unit can set
//!   `RestrictAddressFamilies=AF_UNIX` (section 4.2).
//! - **Bounded.** Frames are read with the limits of `wgmesh-proto`, the request queue and the number of
//!   sessions are bounded, every wait has a time-out, and distribution is one latest-wins slot, never a
//!   queue (section 4.3).
//! - **Panic-free and unsafe-free.**
//!
//! [`TrustState::restore`]: wgmesh_trust::TrustState::restore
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

mod error;
mod notify;
mod service;
mod snapshot;
mod store;

pub mod config;
pub mod daemon;
pub mod listen;
pub mod session;

pub use error::{
    ListenError, NotifyError, RunError, ServiceError, SessionError, StoreError, UsageError, chain,
};
pub use notify::{Notifier, READY, STOPPING};
pub use service::{Clock, REQUEST_QUEUE, StoreOwner, StoreService, system_clock};
pub use snapshot::{Difference, Held, Snapshot};
pub use store::{FreshnessVerdict, Origin, RecordVerdict, Rejected, RosterVerdict, SCHEMA_VERSION, Store};
