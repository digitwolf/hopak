//! `hopak-web`: router-style HTTPS web administration UI and mTLS iOS admin API (Ring 3).
//!
//! # Architecture
//!
//! One HTTPS listener serves two authentication flows simultaneously using `rustls` optional client
//! certificate verification:
//!
//! 1. **Router-style Web UI (LAN / mesh browser):** authenticates with a username and Argon2id-hashed
//!    password, issues an `HttpOnly; Secure; SameSite=Strict` session cookie with per-session CSRF
//!    protection, and embeds a self-contained single-page router management UI.
//! 2. **iOS Admin App (mutual TLS):** authenticates an iOS spoke device using a Hub-Admin-CA-signed
//!    ECDSA P-256 X.509 v3 client certificate stored in the iOS Keychain (`SecIdentity`). Each
//!    certificate carries explicit scoped [`perms::PermissionSet`] privileges enforced on every API
//!    endpoint and checked against the hub's live revocation store on every request.
//!
//! # Authority Key Protection
//!
//! Read-only dashboards and non-signing operational actions (such as UDP port defense bans) work
//! immediately after login or mTLS handshake. Roster-signing mutations require unlocking Hopak's
//! sealed authority key into zeroized memory with a bounded idle timeout (`AuthorityVault`).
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

pub mod acme;
pub mod api;
mod api_hub;
pub mod backend;
pub mod error;
pub mod hub_types;
pub mod perms;
pub mod pki;
pub mod session;
pub mod store;
pub mod tls;
pub mod ui;
