//! Common sans-IO administration domain shared across Hopak Web, TUI (`hopak dash`), CLI, MCP,
//! iOS, and Android (Ring 1, DESIGN.md sections 12.1 and 15.5).
//!
//! # Purpose
//!
//! Every administration surface — browser router console, terminal dashboard, local MCP server,
//! iOS `SwiftUI` app, and Android Jetpack Compose app — speaks the exact same permission model,
//! wire DTOs, normalized mesh snapshot, topology graph, custody rules, validation checks, and
//! operation catalog defined in this crate.
//!
//! # Guarantees
//!
//! - **Sans-IO & deterministic:** never reads system clocks, opens sockets or files, spawns
//!   threads, or draws OS randomness. Time is always passed as an explicit parameter and maps use
//!   `BTreeMap` so outputs are deterministic across Linux, iOS, Android, and tests.
//! - **Panic-free on untrusted input:** every parser and validator returns `Result` or normalized
//!   data with printable-escaped strings.
//! - **Secret hygiene:** secret-bearing DTOs wrap passphrases, join tokens, WireGuard configs, and
//!   QR payloads in `Zeroizing<String>` and redact `Debug` output.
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

pub mod error;
pub mod graph;
pub mod hub_types;
pub mod ops;
pub mod perms;
pub mod snapshot;
pub mod types;
