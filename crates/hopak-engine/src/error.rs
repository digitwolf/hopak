//! Typed errors for `hopak-engine` (DESIGN.md section 12.4).

use hopak_core::{NetmapError, WgError};
use hopak_proto::{InBandError, ObjectError, TokenError, ValidationError, WallTime};
use hopak_trust::KeyError;
use thiserror::Error;

/// Why an operation of [`crate::MeshEngine`] or its enrolment bootstrap failed.
///
/// The enum is exhaustive across the workspace so `hopak-ffi` maps every variant to an explicit C ABI
/// status code without a catch-all arm.
#[derive(Debug, Error)]
pub enum EngineError {
    /// A join token string could not be decoded or failed structural validation.
    #[error("invalid join token")]
    InvalidToken {
        /// The underlying token decoder error.
        #[source]
        source: TokenError,
    },
    /// The join token's `not_after` timestamp has passed at the supplied wall-clock time.
    #[error("join token expired at {not_after} (now {now})")]
    TokenExpired {
        /// The token's expiry time.
        not_after: WallTime,
        /// The wall-clock time when the check ran.
        now: WallTime,
    },
    /// Deriving invite credentials or WireGuard keys from the join token seed failed.
    #[error("deriving enrolment keys")]
    KeyDerivation {
        /// The underlying key derivation error.
        #[source]
        source: KeyError,
    },
    /// Encoding or validating a signed enrolment object (`Redemption` or `NodeRecord`) failed.
    #[error("encoding enrolment {what}")]
    EnrolObject {
        /// Which object was being constructed.
        what: &'static str,
        /// The underlying wire encoding error.
        #[source]
        source: ObjectError,
    },
    /// Validating a constructed enrolment object failed.
    #[error("validating enrolment {what}")]
    EnrolValidation {
        /// Which object failed validation.
        what: &'static str,
        /// The underlying validation error.
        #[source]
        source: ValidationError,
    },
    /// The requested lifecycle transition is not valid in the engine's current state.
    #[error("invalid engine state for {action}: currently {state}")]
    InvalidState {
        /// The attempted operation.
        action: &'static str,
        /// The engine's current state label.
        state: &'static str,
    },
    /// The tunnel backend rejected a device configuration, peer update, or snapshot request.
    #[error("tunnel backend {action} failed")]
    Backend {
        /// Which backend method failed.
        action: &'static str,
        /// The backend error.
        #[source]
        source: WgError,
    },
    /// Building a netmap from the current `TrustState` failed for a reason other than missing roster.
    #[error("building netmap")]
    Netmap {
        /// The netmap builder error.
        #[source]
        source: NetmapError,
    },
    /// An incoming in-band datagram could not be decoded.
    #[error("decoding in-band datagram")]
    InBand {
        /// The decoder error.
        #[source]
        source: InBandError,
    },
    /// The requested engine configuration violates a protocol or resource bound.
    #[error("invalid engine configuration: {what}")]
    InvalidConfig {
        /// Which configuration invariant was violated.
        what: &'static str,
    },
}

const _: () = {
    const fn is_std_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_std_error::<EngineError>();
    assert!(size_of::<EngineError>() <= 128, "keep EngineError compact");
};
