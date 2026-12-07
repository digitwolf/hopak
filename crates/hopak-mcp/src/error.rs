//! Error types for `hopak-mcp`.
//!
//! Errors carry structured context and preserve underlying causes without echoing secrets
//! (passphrases, bearer tokens, private keys, or join tokens).

use std::net::SocketAddr;

use hopak_web::error::BackendError;
use thiserror::Error;

/// Errors returned by `hopak-mcp` transports, configuration validation, and startup setup.
#[derive(Debug, Error)]
pub enum McpError {
    /// Reading from or writing to a transport stream or socket failed.
    #[error("i/o error during {context}")]
    Io {
        /// Operation label.
        context: &'static str,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Refused to bind the Streamable HTTP transport on a non-loopback address.
    #[error("refusing to bind hopak-mcp HTTP server on non-loopback address {addr}")]
    NonLoopbackBind {
        /// Rejected socket address.
        addr: SocketAddr,
    },

    /// An incoming JSON-RPC message exceeded the bounded frame size limit.
    #[error("MCP message exceeded the {limit}-byte limit")]
    FrameTooLarge {
        /// Maximum allowed byte length.
        limit: usize,
    },

    /// Invalid configuration or runtime setup argument.
    #[error("invalid MCP configuration: {message}")]
    InvalidConfig {
        /// Safe description of what was invalid.
        message: String,
    },

    /// Serialization of a JSON-RPC response failed.
    #[error("JSON serialization failed during {context}")]
    Json {
        /// Serialization stage.
        context: &'static str,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },

    /// Underlying Hopak backend operation failed.
    #[error(transparent)]
    Backend(#[from] BackendError),
}

const _: () = {
    const fn assert_send_sync<T: std::error::Error + Send + Sync + 'static>() {}
    assert_send_sync::<McpError>();
    assert!(size_of::<McpError>() <= 128, "keep McpError compact");
};
