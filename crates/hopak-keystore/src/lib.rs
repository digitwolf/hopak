//! Hardware-backed (TPM 2.0 via `tss-esapi`), Shamir-split (`Rank 0` offline recovery), and
//! `hpkseal` v2 authority keystore adapters (DESIGN.md sections 3.1, 3.6, 10.4, 12.1 and row 171).
//!
//! This crate lives in Ring 2 (adapter): it owns platform key-custody side effects while delegating
//! all transcript formatting, post-sign fault verification, and `hpkseal` cryptographic primitives
//! to Ring 0 (`hopak-proto` and `hopak-trust`).
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "unit tests"
    )
)]

mod error;
pub mod posture;
pub mod shamir;
mod signer;
pub mod tpm;
#[cfg(target_os = "linux")]
mod tpm_tss;

pub use error::{BoxError, KeystoreError};
pub use posture::{
    CertBoundAuthoritySigner, detect_host_tpm_capability, detect_local_hardware_rot,
    detect_local_security_posture, detect_local_software_key_posture,
};
pub use shamir::{RecoveryShare, combine_shares, required_split_entropy_len, split_secret};
pub use signer::{AuthoritySigner, SoftwareAuthoritySigner};
pub use tpm::{
    DEFAULT_PCR_SLOTS, MockTpmBackend, ProvisionedTpmObjects, TpmAuthMode, TpmAuthorityBundle, TpmBackend,
    TpmHybridAuthoritySigner, TpmProvisionEntropy,
};
#[cfg(target_os = "linux")]
pub use tpm_tss::TssTpmBackend;

/// Returns `true` when a hardware TPM 2.0 resource manager (`/dev/tpmrm0` or `TPM2TOOLS_TCTI`) is
/// accessible on this host.
pub fn tpm_hardware_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        TssTpmBackend::is_available()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}
