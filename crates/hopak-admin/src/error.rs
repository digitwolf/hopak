//! Structured error types shared by the common administration domain and backend port.

use thiserror::Error;

use crate::perms::Permission;

/// Validation, parsing, and authorization errors produced by `hopak-admin` pure domain logic.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AdminError {
    /// Caller supplied an invalid identifier, permission specification, or request parameter.
    #[error("invalid input: {message}")]
    InvalidInput {
        /// Safe human-readable explanation without echoing secret material.
        message: String,
    },

    /// Authenticated principal lacks the required administrative permission.
    #[error("permission denied: {actor} lacks `{required}`")]
    Forbidden {
        /// Actor label (e.g. `web:viewer` or `cert:iphone`).
        actor: String,
        /// Permission needed for the operation.
        required: Permission,
    },
}

/// Errors returned by an administration backend implementation (`hopak-web`, `hopak-mcp`, `hopak`).
#[derive(Debug, Error)]
pub enum BackendError {
    /// The sealed authority key has not been unlocked in the current session vault.
    #[error("authority key is locked; unlock with the authority passphrase first")]
    AuthorityLocked,

    /// Passphrase or TPM PIN failed to unseal the authority key.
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
    assert_send_sync::<AdminError>();
    assert_send_sync::<BackendError>();
};
