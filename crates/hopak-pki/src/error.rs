//! Typed error definitions for X.509 v3 certificates, PKCS#10 CSRs, CRLs, and root trust stores.

use std::io;
use std::path::PathBuf;

use hopak_proto::PostureViolation;
use hopak_trust::SealError;
use thiserror::Error;

/// Errors raised while generating, signing, parsing, or verifying X.509 PKI artifacts.
#[derive(Debug, Error)]
pub enum PkiError {
    /// Underlying cryptographic key generation, derivation, or signature operation failed.
    #[error("PKI cryptographic operation failed: {what}")]
    Crypto {
        /// Human-readable operation label.
        what: &'static str,
    },

    /// ASN.1 DER or PEM structure failed canonical parsing or RFC 5280 validation.
    #[error("invalid X.509 / ASN.1 structure: {what}")]
    Certificate {
        /// Human-readable validation failure reason.
        what: &'static str,
    },

    /// A leaf certificate's validity window failed bounds or wall-clock checks.
    #[error("certificate validity error: {reason}")]
    Validity {
        /// Why the certificate validity window was rejected.
        reason: CertValidityError,
    },

    /// PKCS#10 CSR parsing or Proof-of-Possession signature verification failed.
    #[error("invalid PKCS#10 certificate signing request: {what}")]
    Csr {
        /// Specific CSR validation failure.
        what: &'static str,
    },

    /// X.509 chain or CRL verification failed against the active [`crate::TrustStore`].
    #[error("X.509 chain verification failed: {kind}")]
    Chain {
        /// Classified chain or revocation failure kind.
        kind: ChainVerifyError,
    },

    /// Peer's verified certificate failed local Security Posture Verification (SPV) or `AuthZ` policy.
    #[error("certificate security posture or AuthZ rejected")]
    Posture {
        /// Specific SPV or certificate-role policy violation.
        #[source]
        violation: Box<PostureViolation>,
    },

    /// Caller-supplied parameter (lifetime, SAN, serial, or trust directory) is invalid.
    #[error("invalid PKI input: {message}")]
    InvalidInput {
        /// Validation failure detail.
        message: String,
    },

    /// Opening or sealing a protected CA private key with `hpkseal` failed.
    #[error("sealing or opening CA key material")]
    Seal {
        /// Underlying `hopak-trust` seal error.
        #[source]
        source: Box<SealError>,
    },

    /// Guarded custom root trust directory or certificate file violated security policy.
    #[error("custom trust root policy violation at {path}: {reason}")]
    UntrustedRootFile {
        /// Offending filesystem path.
        path: PathBuf,
        /// Security policy reason (`uid != 0`, writable mode, symlink, or oversized file).
        reason: &'static str,
    },

    /// Filesystem I/O failed while reading or writing a PKI file.
    #[error("PKI file I/O failed at {path}")]
    Io {
        /// Target filesystem path.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: Box<io::Error>,
    },
}

/// Reason a certificate's `notBefore`/`notAfter` validity window failed checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertValidityError {
    /// ASN.1 `Validity` sequence or timestamp syntax is malformed.
    Malformed,
    /// Leaf certificate lifetime exceeds the mandatory 360-day ceiling.
    ExceedsMaxLifetime,
    /// Current verification time is strictly before `notBefore`.
    NotValidYet,
    /// Current verification time is at or past `notAfter`.
    Expired,
}

impl std::fmt::Display for CertValidityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed X.509 Validity sequence"),
            Self::ExceedsMaxLifetime => f.write_str("certificate lifetime exceeds 360-day maximum"),
            Self::NotValidYet => f.write_str("certificate is not valid yet"),
            Self::Expired => f.write_str("certificate has expired"),
        }
    }
}

/// Classified X.509 chain and CRL verification failure mapped from `rustls-webpki`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainVerifyError {
    /// Certificate or intermediate CA was explicitly revoked by an authoritative CRL.
    Revoked,
    /// Certificate has expired.
    CertExpired,
    /// Certificate `notBefore` lies in the future.
    CertNotValidYet,
    /// Authoritative CRL `nextUpdate` has passed (`ExpirationPolicy::Enforce`).
    CrlExpired,
    /// Provided CRLs were forged, malformed, or did not cover any issuer in the chain.
    InvalidOrMissingCrl,
    /// Leaf or intermediate violated an issuer's critical X.509 `NameConstraints`.
    NameConstraintViolation,
    /// No trusted Root CA in the active `TrustStore` anchored the chain.
    UnknownIssuer,
    /// Leaf certificate was not valid for the expected DNS or URI name.
    NotValidForName,
    /// Chain attempted a direct `Root -> Leaf` shortcut without a Tier-1 Issuing CA.
    MissingIssuingCa,
    /// A CA certificate (`BasicConstraints.cA == true`) was presented directly as an operational leaf.
    CaCertUsedAsLeaf,
    /// Chain did not anchor to a software-embedded official Root CA (`G1`, `G2`, or `E1`).
    UnembeddedRoot,
    /// Peer certificate failed Security Posture Verification (SPV) or certificate-bound `AuthZ`.
    PostureRejected,
    /// Malformed DER or unsupported extension in the presented chain.
    BadEncoding,
}

impl std::fmt::Display for ChainVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Revoked => f.write_str("certificate or issuing CA is revoked"),
            Self::CertExpired => f.write_str("certificate has expired"),
            Self::CertNotValidYet => f.write_str("certificate is not valid yet"),
            Self::CrlExpired => f.write_str("certificate revocation list has expired"),
            Self::InvalidOrMissingCrl => f.write_str("CRL signature invalid or no matching issuer CRL"),
            Self::NameConstraintViolation => f.write_str("X.509 NameConstraints violation"),
            Self::UnknownIssuer => f.write_str("unknown or untrusted issuing CA"),
            Self::NotValidForName => f.write_str("certificate not valid for target name"),
            Self::MissingIssuingCa => {
                f.write_str("leaf certificate must be issued by a Tier-1 Issuing CA (no Root->Leaf shortcut)")
            }
            Self::CaCertUsedAsLeaf => {
                f.write_str("CA certificate (cA=true) cannot be used directly for operational tasks")
            }
            Self::UnembeddedRoot => {
                f.write_str("certificate chain does not terminate at a software-embedded Root CA")
            }
            Self::PostureRejected => {
                f.write_str("certificate failed Security Posture Verification (SPV) or AuthZ policy")
            }
            Self::BadEncoding => f.write_str("malformed X.509 DER encoding"),
        }
    }
}

impl From<SealError> for PkiError {
    fn from(source: SealError) -> Self {
        Self::Seal {
            source: Box::new(source),
        }
    }
}

const _: () = {
    const fn assert_error_bounds<E: std::error::Error + Send + Sync + 'static>() {}
    assert_error_bounds::<PkiError>();
    assert!(
        std::mem::size_of::<PkiError>() <= 128,
        "PkiError must remain compact for result_large_err"
    );
};
