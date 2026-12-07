//! `hopak-mcp`: local Model Context Protocol (MCP) server for Hopak hub administration (Ring 3).
//!
//! Enables a local AI assistant (such as Claude running on the same hub) to inspect, diagnose,
//! and administer a Hopak mesh network over two MCP transports:
//!
//! 1. **Stdio (default, `hopak mcp`):** newline-delimited JSON-RPC 2.0 on stdin/stdout with all
//!    diagnostics routed to stderr. Designed for `claude mcp add hopak -- hopak mcp`.
//! 2. **Localhost Streamable HTTP (`hopak mcp --http 127.0.0.1:PORT`):** MCP Streamable HTTP
//!    endpoint at `/mcp` that strictly refuses non-loopback bind addresses, validates `Origin`
//!    headers against DNS rebinding, manages bounded `Mcp-Session-Id` state, and supports an
//!    optional file-backed bearer token (`--token-file`).
//!
//! # Security Guarantees
//!
//! - **Read-only by default:** callers default to [`hopak_web::perms::PermissionSet::VIEWER`]
//!   unless explicitly granted broader permissions (`operator`, `full`, or a comma list).
//!   Unpermitted tools are omitted from `tools/list` and rejected again at `tools/call`.
//! - **Authority key protection:** roster-signing mutations require an unlocked key in the
//!   zeroized [`hopak_web::session::AuthorityVault`]. Operators should unlock at startup via
//!   `--passphrase-file` so the passphrase never enters model context; the `hopak_authority_unlock`
//!   tool is disabled by default unless `--allow-vault-unlock-tool` is explicitly set.
//! - **Bounded framing:** every stdio line and HTTP body is capped at [`protocol::MAX_MCP_MESSAGE_BYTES`]
//!   (256 KiB) before parsing.
//! - **Panic-free and unsafe-free:** `#![forbid(unsafe_code)]`, zero panics on malformed input.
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

pub mod backend;
pub mod error;
pub mod http;
pub mod prompts;
pub mod protocol;
pub mod resources;
pub mod server;
pub mod stdio;
mod tool_defs;
pub mod tools;

pub use backend::{
    EdgeBypassRequest, EdgeDnsRequest, EdgeFailModeRequest, EdgeQuarantineRequest, EdgeThreatsRequest,
    McpBackend, NetcheckRequest,
};
pub use error::McpError;
pub use server::{McpConfig, McpServer};
