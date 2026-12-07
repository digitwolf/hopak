//! The hopak coordinator: its store, its sockets and the distribution of signed state (DESIGN.md section 4).
//!
//! The coordinator stores rosters, node records and freshness statements and forwards them; it checks
//! every signature before it stores an object, and nodes check again (section 4.1). It is trusted for
//! availability and for nothing else (section 2.2): what it serves is only what `hopak-trust` verified,
//! and a row of its own database counts for nothing until it verifies again.
//!
//! This is the coordinator of milestones 1, 2, and 5 (section 16.2): the store of section 4.5, the admin
//! socket and the agent socket of section 11.1, the distribution of section 4.3 to their clients, the TCP
//! control stream of section 4.2 to members and newcomers on the listener the agent hands over with the
//! redemptions of section 3.4, atomic `VACUUM INTO` backups and verified restores from cache or backup
//! (sections 4.5 and 15.2), bounded deduplicated audit retention (ISSUES #28), and lock-free Prometheus
//! metrics (section 15.5, ISSUES #80).
//!
//! | Need | Use |
//! |---|---|
//! | Open the database, migrating it if it is older | [`Store::open`] |
//! | Record the mesh and the key its first roster is judged by | [`Store::init_mesh`] |
//! | Back up or restore the database | [`backup::backup_file`], [`backup::restore_from_cache`] |
//! | Restore from a SQLite backup | [`backup::restore_from_backup`] |
//! | Observe timings, sessions and rejections | [`CoordMetrics`], [`metrics::StoreOp`] |
//! | Judge and store a roster | [`Store::submit_roster`] |
//! | Judge and store a node record | [`Store::publish_record`] |
//! | Judge and store a freshness statement | [`Store::publish_freshness`] |
//! | Learn what became of it | [`RosterVerdict`], [`RecordVerdict`], [`FreshnessVerdict`] |
//! | Run the store on its own task and reach it from others | [`StoreService`], [`StoreOwner`] |
//! | Know what is served, and what a client lacks | [`Snapshot`], [`Held`], [`Difference`] |
//! | Judge and keep a newcomer's redemption, and settle it later | [`Store::enrol`], [`Store::sweep`] |
//! | Serve one client of a socket | [`session::serve_unix`], or [`session::serve`] over any stream |
//! | Bind a socket with its mode and group, and accept on it | [`listen::bind`], [`listen::serve`] |
//! | Take the control listener the agent hands over | [`handover::ListenerSlot`], [`handover::judge`] |
//! | Judge a control stream's `Hello` | [`control::admit`] |
//! | Serve one control stream over any byte stream, as a simulation does | [`control::serve`] |
//! | Accept control streams on the listener | [`control::serve_handed_over`], [`control::accept`] |
//! | Tell systemd the daemon is ready | [`Notifier`] |
//! | Read the command line | [`config::parse`] |
//! | Run the whole daemon | [`daemon::run`] |
//!
//! # Guarantees
//!
//! - **Verified before stored, and again before served.** An object reaches the database only if the
//!   rules of `hopak-trust` take it, and the database is read back only through [`TrustState::restore`]:
//!   a row without a valid signature is logged, counted and audited, and never served.
//! - **Bytes as received.** Payloads are stored and forwarded as the bytes that were signed; nothing on
//!   that path decodes and re-encodes them (section 3.2).
//! - **Compare-and-swap on the roster serial.** Of two rosters submitted for one serial, one is stored and
//!   the other is answered with `Conflict` and the winner, also across processes ([`Store`]).
//! - **Nothing received ends the daemon** (section 12.4). A client that misbehaves loses its session; a
//!   rejected object is a log line and a counter, and an audit row when a local socket sent it. A control
//!   stream writes no audit row for what it sends, and is closed after 16 refusals (ISSUES #28).
//! - **No IP socket of its own.** The coordinator opens Unix sockets only, so its unit can set
//!   `RestrictAddressFamilies=AF_UNIX` (section 4.2); it accepts control streams on the listener the agent
//!   hands over, and opens no connection.
//! - **No redemption leaves but on the admin socket.** Nodes are never sent one (section 3.4).
//! - **Bounded.** Frames are read with the limits of `hopak-proto`, the request queue and the number of
//!   sessions are bounded, control streams in their handshake have a budget of their own and two per
//!   source address, every wait has a time-out, and distribution is one latest-wins slot, never a queue
//!   (section 4.3).
//! - **Panic-free and unsafe-free.**
//!
//! [`TrustState::restore`]: hopak_trust::TrustState::restore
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

mod error;
mod notify;
mod service;
mod sha256;
mod snapshot;
mod store;

pub mod backup;
pub mod config;
pub mod control;
pub mod daemon;
pub mod handover;
pub mod listen;
pub mod metrics;
pub mod session;

pub use backup::{BackupReport, BackupVerification, RestoreOptions, RestoreReport};
pub use error::{
    BackupError, ListenError, ListenerRefusal, NotifyError, Refusal, RestoreError, RunError, ServiceError,
    SessionError, StoreError, UsageError, chain,
};
pub use metrics::CoordMetrics;
pub use notify::{Notifier, READY, STOPPING};
pub use service::{Clock, REQUEST_QUEUE, SWEEP_INTERVAL, StoreOwner, StoreService, system_clock};
pub use snapshot::{Difference, Held, Snapshot};
pub use store::{
    CrlVerdict, EnrolVerdict, FreshnessVerdict, HeldRedemption, MAX_AUDIT_ROWS, Origin, RECENT_ROSTER_TAIL,
    RECORD_RATE_BURST, RECORD_RATE_REFILL_SECS, REDEMPTION_HOLD, RecordFate, RecordVerdict, Rejected,
    RosterVerdict, SCHEMA_VERSION, Settlement, Store, UpdateOutcome,
};
