//! Exhaustive C ABI error code table matching `include/hopak_ffi.h`.

use hopak_engine::EngineError;

/// Result codes returned by `hopak-ffi` C ABI functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum HpkCode {
    /// Operation succeeded (`HPK_OK`).
    Ok = 0,
    /// A required pointer argument was NULL (`HPK_ERR_NULL_ARGUMENT`).
    NullArgument = -1,
    /// An input string was not valid UTF-8 (`HPK_ERR_INVALID_UTF8`).
    InvalidUtf8 = -2,
    /// An input string exceeded its maximum byte limit (`HPK_ERR_INPUT_TOO_LONG`).
    InputTooLong = -3,
    /// `config_json` or `path_json` failed to parse or validate (`HPK_ERR_INVALID_CONFIG`).
    InvalidConfig = -4,
    /// Join token failed decoding or structural validation (`HPK_ERR_INVALID_TOKEN`).
    InvalidToken = -5,
    /// Join token has expired at the current wall-clock time (`HPK_ERR_TOKEN_EXPIRED`).
    TokenExpired = -6,
    /// Lifecycle transition is invalid for the current engine state (`HPK_ERR_INVALID_STATE`).
    InvalidState = -7,
    /// Tunnel backend operation failed (`HPK_ERR_BACKEND`).
    Backend = -8,
    /// Signed trust state operation failed (`HPK_ERR_TRUST`).
    Trust = -9,
    /// Netmap computation failed (`HPK_ERR_NETMAP`).
    Netmap = -10,
    /// Defensive unwind guard caught an unexpected panic (`HPK_ERR_INTERNAL_PANIC`).
    InternalPanic = -11,
    /// C string allocation or NUL-byte check failed (`HPK_ERR_ALLOCATION`).
    Allocation = -12,
}

impl HpkCode {
    /// Maps an [`EngineError`] exhaustively by variant (never by parsing text).
    pub const fn from_engine(err: &EngineError) -> Self {
        match err {
            EngineError::InvalidToken { .. } => Self::InvalidToken,
            EngineError::TokenExpired { .. } => Self::TokenExpired,
            EngineError::KeyDerivation { .. }
            | EngineError::EnrolObject { .. }
            | EngineError::EnrolValidation { .. }
            | EngineError::InBand { .. } => Self::Trust,
            EngineError::InvalidState { .. } => Self::InvalidState,
            EngineError::Backend { .. } => Self::Backend,
            EngineError::Netmap { .. } => Self::Netmap,
            EngineError::InvalidConfig { .. } => Self::InvalidConfig,
        }
    }
}
