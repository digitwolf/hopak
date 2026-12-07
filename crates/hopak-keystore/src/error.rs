//! Error types for authority key custody, Shamir recovery shares, and TPM 2.0 operations (DESIGN.md
//! sections 3.1, 10.4, 12.4 and row 171).

use hopak_proto::SigAlg;
use hopak_trust::{KeyError, SealError, SignedError};

/// An external cause kept behind a pointer so [`KeystoreError`] stays small (`<= 128` bytes).
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Why an authority keystore, Shamir recovery, or TPM 2.0 operation failed.
#[derive(Debug, thiserror::Error)]
pub enum KeystoreError {
    /// Sealing or opening an `hpkseal` v1/v2 container failed.
    #[error("authority key file could not be sealed or opened")]
    Seal(#[from] SealError),
    /// Public key validation failed.
    #[error("authority public key failed validation")]
    Key(#[from] KeyError),
    /// Transcript preparation or post-sign fault verification failed.
    #[error("authority signature failed transcript or post-sign fault check")]
    Signed {
        /// Underlying verification failure.
        #[source]
        source: Box<SignedError>,
    },
    /// A hardware-bound `SigAlg` was requested from the software keystore.
    #[error("algorithm {alg} requires a hardware TPM signer rather than a software key")]
    UnsupportedSoftwareAlg {
        /// Requested signature algorithm.
        alg: SigAlg,
    },
    /// Decrypted software key payload did not match any known tagged or legacy layout.
    #[error("decrypted authority key payload is malformed (length {len} bytes)")]
    CorruptKeyPayload {
        /// Decrypted payload byte length.
        len: usize,
    },
    /// Underlying cryptographic primitive rejected deterministic seed expansion or signing.
    #[error("cryptographic primitive failed while {what}")]
    CryptoPrimitive {
        /// Short static description of the operation.
        what: &'static str,
    },
    /// Shamir threshold/share count violated `2 <= k <= n <= 16`.
    #[error("invalid Shamir threshold {threshold} of {shares} shares (expected 2 <= k <= n <= 16)")]
    InvalidShamirParams {
        /// Requested threshold `k`.
        threshold: u8,
        /// Requested total share count `n`.
        shares: u8,
    },
    /// Secret length for Shamir splitting was empty or exceeded `256` bytes.
    #[error("Shamir secret length {len} is invalid (expected 1..=256 bytes)")]
    InvalidShamirSecretLen {
        /// Secret length in bytes.
        len: usize,
    },
    /// Entropy buffer supplied to `split_secret` did not match `(k - 1) * secret.len()`.
    #[error("Shamir entropy buffer length {got} does not match required {expected} bytes")]
    InvalidShamirEntropyLen {
        /// Required random byte count.
        expected: usize,
        /// Provided byte count.
        got: usize,
    },
    /// Armored recovery share text failed syntax or hex decoding.
    #[error("malformed Shamir recovery share: {reason}")]
    MalformedShare {
        /// Static description of what failed to parse.
        reason: &'static str,
    },
    /// Fewer than `k` shares were presented for reconstruction.
    #[error("need at least {needed} distinct recovery shares, got {got}")]
    InsufficientShares {
        /// Threshold `k` encoded in the shares.
        needed: u8,
        /// Number of shares provided.
        got: usize,
    },
    /// Two shares carried the same 1-based X coordinate.
    #[error("duplicate recovery share index {index}")]
    DuplicateShareIndex {
        /// Duplicated 1-based share index.
        index: u8,
    },
    /// Shares belonged to incompatible splits (`threshold`, `total`, length, or commitment differed).
    #[error("recovery shares do not belong to the same split: {reason}")]
    MismatchedShares {
        /// Static reason describing the mismatch.
        reason: &'static str,
    },
    /// A share's per-share `SHA-384` integrity tag did not match its body.
    #[error("recovery share {index} failed SHA-384 integrity check")]
    ShareIntegrityFailed {
        /// 1-based index of the corrupted share.
        index: u8,
    },
    /// Reconstructed secret did not match the split's `SHA-384` commitment.
    #[error("reconstructed secret does not match the split's SHA-384 commitment")]
    ReconstructionCommitMismatch,
    /// TPM dictionary-attack protection is in lockout after repeated bad PIN attempts.
    #[error("TPM dictionary-attack lockout active ({failures}/{max_tries} failed attempts)")]
    TpmLockedOut {
        /// Recorded failed attempts.
        failures: u8,
        /// Lockout threshold.
        max_tries: u8,
    },
    /// TPM PIN authorization failed.
    #[error("TPM PIN authorization failed")]
    TpmAuthFailed,
    /// Current PCR `[0, 2, 7]` digests did not match the policy sealed at provisioning time.
    #[error("TPM PCR measurement policy did not match current boot state")]
    TpmPcrMismatch,
    /// Serialized `TpmAuthorityBundle` failed magic, version, bounds, or public-key checks.
    #[error("malformed TPM authority bundle: {reason}")]
    TpmBundleMalformed {
        /// Static description of the format violation.
        reason: &'static str,
    },
    /// TPM 2.0 device or TCTI environment is unavailable on this host.
    #[error("TPM 2.0 backend unavailable: {reason}")]
    TpmUnavailable {
        /// Static reason.
        reason: &'static str,
    },
    /// Low-level TPM 2.0 command failed.
    #[error("TPM 2.0 operation `{op}` failed")]
    TpmOperation {
        /// Command name (`create_primary`, `create`, `load`, `sign`, `unseal`, `pcr_read`, etc.).
        op: &'static str,
        /// Underlying TSS error.
        #[source]
        source: BoxError,
    },
}

const _: () = {
    const fn check_bounds<E: std::error::Error + Send + Sync + 'static>() {}
    check_bounds::<KeystoreError>();
    assert!(std::mem::size_of::<KeystoreError>() <= 128);
};
