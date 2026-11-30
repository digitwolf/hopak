//! `wgmesh`, the command line of wgmesh (DESIGN.md sections 4.6, 9, 11.1 and 15): the library behind the
//! binary, so that the tests run the commands against an agent and a coordinator of their own.
//!
//! The admin commands sign rosters with the authority key, in this process and nowhere else (section 4.6),
//! and follow one sequence: the base from the local agent, verified again here; base + 1 signed and handed
//! to the agent first; then to the coordinator; each step reported. The other commands read the agent's
//! status and the host.
//!
//! | Need | Use |
//! |---|---|
//! | Read the command line | [`args::Cli`] |
//! | Create the mesh | [`admin::init`] |
//! | Add, renew or remove a stock spoke | [`admin::spoke_add`], [`admin::spoke_renew`], [`admin::spoke_rm`] |
//! | Revoke members and spokes | [`admin::revoke`] |
//! | Print a stock spoke's configuration | [`stock::render`], [`stock::qr`] |
//! | Keep the authority key and `last-signed` | [`authority::AdminDir`] |
//! | Read the agent's status | [`status::fetch`], [`status::render`] |
//! | Check the host and apply what it lacks | [`doctor`] |
//!
//! # Guarantees
//!
//! - **Secrets never come from the argument list** (section 3.4). The passphrase is read from the terminal
//!   without echo, or from a file for tests; keys and preshared keys are made here from the operating
//!   system's random source, held in types that wipe themselves, and printed once.
//! - **Nothing signed on a base that did not verify** under this CLI's own authority key, or that would lose
//!   fields this version does not know (section 3.2).
//! - **The host is changed only after a yes**: `setup` prints the exact commands first.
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

pub mod admin;
pub mod args;
pub mod authority;
pub mod coord;
pub mod doctor;
pub mod roster;
pub mod status;
pub mod stock;
