//! Error types for `hopak-web`.
//!
//! Errors carry structured context and preserve underlying causes without echoing secret material
//! (passwords, session cookies, private keys, or authority passphrases).

use std::fmt;
use std::path::PathBuf;

use thiserror::Error;

use crate::perms::Permission;

/// Boxed cause for dependency errors that stay private to `hopak-web`.
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Category of rate limit or concurrency cap that rejected a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitKind {
    /// Login password brute-force limiter (`/api/v1/auth/login`).
    Login,
    /// Authority vault passphrase backoff limiter (`/api/v1/authority/unlock`).
    AuthorityUnlock,
    /// Bounded Argon2id concurrency semaphore (`MAX_CONCURRENT_ARGON2`).
    KeyDerivationBusy,
}

impl fmt::Display for RateLimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Login => f.write_str("too many login attempts"),
            Self::AuthorityUnlock => f.write_str("too many authority unlock attempts"),
            Self::KeyDerivationBusy => f.write_str("key derivation is busy"),
        }
    }
}

/// Errors returned by `hopak-web` subsystems (PKI, persistence, authentication, and server setup).
#[derive(Debug, Error)]
pub enum WebError {
    /// Reading or writing state files failed.
    #[error("i/o error at {path}")]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// SQLite persistence operation failed.
    #[error("web admin store error during {op}")]
    Store {
        /// Store operation description.
        op: &'static str,
        /// Underlying SQLite error.
        #[source]
        source: rusqlite::Error,
    },

    /// Cryptographic key generation, hashing, signing, or certificate verification failed.
    #[error("cryptographic failure during {what}")]
    Crypto {
        /// Short operation label without secret bytes.
        what: &'static str,
    },

    /// Client-supplied input failed validation.
    #[error("invalid input: {message}")]
    InvalidInput {
        /// Safe validation reason.
        message: String,
    },

    /// Requested user or certificate was not found.
    #[error("{kind} not found: {id}")]
    NotFound {
        /// Resource category (`user`, `certificate`).
        kind: &'static str,
        /// Identifier that was queried.
        id: String,
    },

    /// Resource already exists.
    #[error("{kind} already exists: {id}")]
    Conflict {
        /// Resource category (`user`, `certificate`).
        kind: &'static str,
        /// Conflicting identifier.
        id: String,
    },

    /// Authentication failed (missing/invalid credentials, expired session, or revoked certificate).
    #[error("authentication failed: {reason}")]
    Unauthorized {
        /// Safe rejection message.
        reason: &'static str,
    },

    /// Authenticated principal lacks the required permission.
    #[error("permission denied: {actor} lacks `{required}`")]
    Forbidden {
        /// Actor label (e.g. `web:viewer` or `cert:iphone`).
        actor: String,
        /// Permission needed for the operation.
        required: Permission,
    },

    /// Request rejected by brute-force rate limiting or Argon2id concurrency cap.
    #[error("{kind}; retry in {retry_after_secs}s")]
    RateLimited {
        /// Rate-limited operation category.
        kind: RateLimitKind,
        /// Seconds remaining until retries are allowed.
        retry_after_secs: u64,
    },

    /// TLS configuration or listener binding failed.
    #[error("tls/network setup failed during {what}")]
    Tls {
        /// Setup stage label.
        what: &'static str,
        /// Underlying TLS or network error.
        #[source]
        source: BoxError,
    },
}

/// Errors returned by an [`crate::backend::AdminBackend`] implementation.
#[derive(Debug, Error)]
pub enum BackendError {
    /// The sealed authority key has not been unlocked in the current session vault.
    #[error("authority key is locked; unlock with the authority passphrase first")]
    AuthorityLocked,

    /// Passphrase failed to unseal the authority key.
    #[error("invalid authority key passphrase")]
    InvalidPassphrase,

    /// Input parameters rejected by the Hopak domain or policy validator.
    #[error("invalid request: {message}")]
    InvalidRequest {
        /// Safe explanation for the caller.
        message: String,
    },

    /// Target member, spoke, or invite was not found.
    #[error("not found: {message}")]
    NotFound {
        /// Safe explanation for the caller.
        message: String,
    },

    /// Concurrent roster conflict or duplicate entry.
    #[error("conflict: {message}")]
    Conflict {
        /// Safe explanation for the caller.
        message: String,
    },

    /// Local agent (`hopakd`) or coordinator (`hopak-coord`) is unreachable or returned an error.
    #[error("backend unavailable: {message}")]
    Unavailable {
        /// Safe explanation for the caller.
        message: String,
    },

    /// Other internal backend failure.
    #[error("backend error: {message}")]
    Internal {
        /// Safe error chain summary.
        message: String,
    },
}

const _: () = {
    const fn assert_send_sync<T: std::error::Error + Send + Sync + 'static>() {}
    assert_send_sync::<WebError>();
    assert_send_sync::<BackendError>();
};

/// Formats an entire error source chain as `top: cause: root` for structured logging.
pub fn format_chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut current = err.source();
    while let Some(source) = current {
        out.push_str(": ");
        out.push_str(&source.to_string());
        current = source.source();
    }
    out
}

/// Safe wrapper that formats an error chain with [`fmt::Display`].
pub struct ErrorChain<'a>(pub &'a dyn std::error::Error);

impl fmt::Display for ErrorChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format_chain(self.0))
    }
}

impl fmt::Debug for ErrorChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format_chain(self.0))
    }
}
