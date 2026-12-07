//! `hopak`, the command line of hopak (DESIGN.md sections 4.6, 9, 11.1 and 15): the library behind the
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
//! | Invite a node, confirm its redemption | [`enrol::invite`], [`enrol::confirm`] |
//! | Join a mesh with a token | [`join::join`] |
//! | Run a command on a clock, a standard input and a random source of the caller's | [`runner::Runner`] |
//! | Add, renew or remove a stock spoke | [`admin::spoke_add`], [`admin::spoke_renew`], [`admin::spoke_rm`] |
//! | Prepare a device on a gateway without the authority key, `device prepare` | [`device::prepare`] |
//! | Sign a device prepared on another gateway, `device add --gateway` | [`admin::spoke_add`] |
//! | Add a device with the internet exit, `--exit` | [`admin::spoke_add`], [`args::SpokeAddArgs::exit`] |
//! | Grant or end a device's internet exit, `device exit NAME on \| off` | [`admin::spoke_exit`] |
//! | Revoke members, spokes and invites | [`admin::revoke`] |
//! | Test a policy, plan a new text, sign it | [`policy::check`], [`policy::plan`], [`policy::apply`] |
//! | Change a member's entry: roles, tags, static endpoints, device endpoint | [`admin::node_set`] |
//! | Manage roster authority keys (`authority add \| rm \| ls`) | [`authority_ops`] |
//! | Fetch and display verified roster history (`admin log`) | [`log::run`] |
//! | Create or restore an encrypted backup (`admin backup`) | [`backup::create`], [`backup::restore`] |
//! | Collect a redacted diagnostic bundle (`bugreport`) | [`bugreport::run`] |
//! | Probe interfaces, IPv4/IPv6 reachability and UDP endpoints (`netcheck`) | [`netcheck::run`] |
//! | Inspect and manage adaptive UDP port defense (`defense`) | [`defense::run`] |
//! | Print a stock spoke's configuration | [`stock::render`], [`stock::qr`] |
//! | Keep the authority key and `last-signed` | [`authority::AdminDir`] |
//! | Read the agent's status | [`status::fetch`], [`status::render`] |
//! | Print the agent's timings and counts for Prometheus | [`metrics::prometheus`] |
//! | Check the host and apply what it lacks | [`doctor`] |
//! | A dashboard on the terminal, with the admin commands one key away | [`dash`] |
//! | Local MCP server for AI-assisted hub administration (stdio & localhost HTTP) | [`mcp`] |
//! | Check for, PQC-verify (`ML-DSA-87` + `SHA-384`), install, and roll back GitHub releases | [`update`] |
//! | Print text another process wrote | [`untrusted::printable`] |
//!
//! # Guarantees
//!
//! - **Secrets never come from the argument list** (section 3.4). The passphrase is read from the terminal
//!   without echo, or from a file for tests; a join token from a file, standard input or a prompt without
//!   echo. Keys, preshared keys and invite seeds are made here from the operating system's random source,
//!   held in types that wipe themselves, and printed once; a join token only on a line of its own. The
//!   commands that take a [`runner::Runner`] (`init`'s authority key, mesh id and prefix, and invite seeds)
//!   draw from the source it carries, which the binary sets to the operating system's and only code can set
//!   to another; the authority key's sealing salt and nonce, and spoke keys and preshared keys, come from
//!   the operating system always. The binary keeps a command that holds one out of core dumps
//!   ([`runner::no_core_dumps`]).
//! - **Nothing signed on a base that did not verify** under this CLI's own authority key, or that would lose
//!   fields this version does not know (section 3.2).
//! - **Text another process wrote is printed escaped** ([`untrusted::printable`]): a coordinator's notice,
//!   the agent's status and the errors they carry add no line and move no cursor, so that no line of them
//!   passes for a join token or a fingerprint.
//! - **The host is changed only after a yes**: `setup` prints the exact commands first.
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

pub mod admin;
pub mod args;
pub mod authority;
pub mod authority_custody;
pub mod authority_ops;
pub mod backup;
pub mod bugreport;
pub mod coord;
pub mod crl;
pub mod dash;
pub mod defense;
pub mod device;
pub mod doctor;
pub mod edge;
pub mod edge_feeds;
pub mod enrol;
pub mod join;
pub mod log;
pub mod mcp;
pub mod metrics;
pub mod netcheck;
pub mod policy;
#[cfg(feature = "backend-quinn")]
pub mod quic_ca;
pub mod rekey;
pub mod roster;
pub mod runner;
pub mod secret_file;
pub mod signerd;
pub mod status;
pub mod stock;
pub mod untrusted;
pub mod update;
pub mod web;
pub mod web_backend;
pub(crate) mod web_edge;
pub(crate) mod web_hub;
