//! Settings for the side-by-side backend selector and `hopak-quinn`'s PQC & X.509 modes.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

pub use hopak_core::{
    BackendKind, CertMode, CongestionKind, DEFAULT_QUIC_PORT, PqKem, PqSig, SupportedProtocols,
};
use sha2::{Digest as _, Sha256};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// The length of a secret seed or SPKI commitment in bytes.
pub const SECRET_LEN: usize = 32;

/// Domain-separation label for `QuicSpkiCommit`.
const SPKI_COMMIT_LABEL: &[u8] = b"hopak/v1/quic-spki";
/// Domain-separation label for `CaSecretSeed` log fingerprints.
const FP_LABEL: &[u8] = b"hopak/v1/quic-ca-fp";

/// A 32-byte SHA-256 commitment over a participant's DER-encoded X.509 `SubjectPublicKeyInfo`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QuicSpkiCommit([u8; SECRET_LEN]);

impl QuicSpkiCommit {
    /// Computes the commitment over `spki_der`.
    pub fn compute(spki_der: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(SPKI_COMMIT_LABEL);
        hasher.update(spki_der);
        let digest: [u8; SECRET_LEN] = hasher.finalize().into();
        Self(digest)
    }

    /// Wraps raw 32-byte commitment bytes.
    pub const fn from_bytes(bytes: [u8; SECRET_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the 32 commitment bytes.
    pub const fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl fmt::Display for QuicSpkiCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0 {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for QuicSpkiCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "QuicSpkiCommit({self})")
    }
}

/// Secret 32-byte seed of an offline Owner Root CA (`ML-DSA`).
///
/// Wipes itself on drop and never formats its secret bytes in `Debug`.
pub struct CaSecretSeed(Zeroizing<[u8; SECRET_LEN]>);

impl CaSecretSeed {
    /// Wraps a 32-byte random seed.
    pub fn from_bytes(bytes: &[u8; SECRET_LEN]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// Exposes the raw seed bytes exclusively for `ML-DSA` keypair derivation.
    pub(crate) fn expose_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for CaSecretSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut hasher = Sha256::new();
        hasher.update(FP_LABEL);
        hasher.update(self.0.as_slice());
        let digest = hasher.finalize();
        write!(f, "CaSecretSeed(#")?;
        for byte in digest.iter().take(4) {
            write!(f, "{byte:02X}")?;
        }
        write!(f, ")")
    }
}

const _: () = {
    const fn wipes<T: ZeroizeOnDrop>() {}
    wipes::<Zeroizing<[u8; SECRET_LEN]>>();
    assert!(
        std::mem::needs_drop::<CaSecretSeed>(),
        "CaSecretSeed must wipe itself on drop"
    );
};

/// Public X.509 DER material configured on a mesh node when [`CertMode::OwnerCa`] is active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerCaMaterial {
    /// DER-encoded X.509 v3 Root CA certificate trusted for this mesh.
    pub root_ca_cert_der: Vec<u8>,
    /// DER-encoded X.509 v3 participant leaf certificate signed by the Owner Root CA for this node.
    pub participant_cert_der: Vec<u8>,
}

/// Complete configuration of a [`crate::QuinnBackend`] instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuinnSettings {
    /// Participant certificate issuance and verification mode (`self-issued` or `owner-ca`).
    pub cert_mode: CertMode,
    /// Post-quantum TLS 1.3 key-exchange group.
    pub pq_kem: PqKem,
    /// Post-quantum X.509 & TLS 1.3 signature algorithm.
    pub pq_sig: PqSig,
    /// Outer QUIC congestion controller.
    pub congestion: CongestionKind,
    /// Required certificate chain material when `cert_mode` is [`CertMode::OwnerCa`].
    pub owner_ca: Option<OwnerCaMaterial>,
    /// Local IP address on which the backend binds its UDP socket (`::` dual-stack by default, or
    /// `127.0.0.1` in isolated loopback tests).
    pub bind_ip: IpAddr,
}

impl Default for QuinnSettings {
    fn default() -> Self {
        Self {
            cert_mode: CertMode::SelfIssued,
            pq_kem: PqKem::MlKem1024,
            pq_sig: PqSig::MlDsa87,
            congestion: CongestionKind::Unconstrained,
            owner_ca: None,
            bind_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }
    }
}
