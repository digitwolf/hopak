//! Typed errors for `hopak-quinn`.

use std::io;
use std::net::SocketAddr;

use hopak_core::{DeviceId, WgError};
use hopak_proto::{WgPublicKey, chain};
use thiserror::Error;

/// A boxed lower-layer error whose size would otherwise inflate `Result` on the packet path.
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Why an operation of [`crate::QuinnBackend`] or its certificate builder failed.
#[derive(Debug, Error)]
pub enum QuinnError {
    /// A socket or asynchronous descriptor was opened outside a Tokio runtime.
    #[error("no Tokio runtime is active on this thread")]
    NoRuntime,
    /// A [`hopak_core::DeviceSpec`] named another device than the one this backend opened.
    #[error("backend opened for {backend}, configured with {spec}")]
    WrongDevice {
        /// The device the backend owns.
        backend: DeviceId,
        /// The device the specification named.
        spec: DeviceId,
    },
    /// The requested MTU is below the IPv6 minimum of 1280 bytes.
    #[error("device MTU {got} is below the minimum {min}")]
    Mtu {
        /// The rejected MTU in bytes.
        got: u16,
        /// The smallest accepted MTU in bytes.
        min: u16,
    },
    /// `CertMode::OwnerCa` was selected without providing [`crate::OwnerCaMaterial`].
    #[error("owner-CA mode requires root CA and participant certificate material")]
    MissingOwnerCaMaterial,
    /// `CertMode::OwnerCa` was selected without providing an independent [`crate::QuicIdentitySeed`].
    #[error("owner-CA mode requires an independent QuicIdentitySeed")]
    MissingIdentitySeed,
    /// Cryptographic key derivation or `ML-DSA` keypair construction failed.
    #[error("deriving or encoding {what}")]
    Crypto {
        /// What cryptographic step failed.
        what: &'static str,
    },
    /// An X.509 certificate in `OwnerCa` mode failed validation or did not match the node's key.
    #[error("invalid X.509 certificate ({what})")]
    Certificate {
        /// Which certificate check failed.
        what: &'static str,
    },
    /// Building the `rustls` or `quinn` TLS 1.3 configuration failed.
    #[error("configuring TLS 1.3 for QUIC")]
    Tls {
        /// The underlying `rustls` or `quinn` failure.
        #[source]
        source: BoxError,
    },
    /// Binding or configuring the UDP transport socket failed.
    #[error("binding UDP socket at {addr}")]
    Socket {
        /// The address being bound.
        addr: SocketAddr,
        /// The OS error.
        #[source]
        source: Box<io::Error>,
    },
    /// Binding or configuring the TCP/443 fallback listener socket failed.
    #[error("binding TCP fallback socket at {addr}")]
    TcpSocket {
        /// The address being bound.
        addr: SocketAddr,
        /// The OS error.
        #[source]
        source: Box<io::Error>,
    },
    /// Opening or registering the TUN packet interface failed.
    #[error("opening TUN interface {ifname}")]
    Tun {
        /// The interface name.
        ifname: &'static str,
        /// The OS error.
        #[source]
        source: Box<io::Error>,
    },
    /// A peer string or setting value could not be parsed.
    #[error("unknown {what} setting `{got}`")]
    UnknownSetting {
        /// Which setting was being parsed.
        what: &'static str,
        /// The rejected text.
        got: String,
    },
    /// A certificate's peer URI did not match the expected peer key.
    #[error("certificate peer key {found} does not match expected {expected}")]
    PeerKeyMismatch {
        /// Expected peer public key.
        expected: WgPublicKey,
        /// Presented peer public key.
        found: WgPublicKey,
    },
}

impl From<QuinnError> for WgError {
    fn from(error: QuinnError) -> Self {
        match &error {
            QuinnError::Socket { source, .. }
            | QuinnError::TcpSocket { source, .. }
            | QuinnError::Tun { source, .. } => match source.kind() {
                io::ErrorKind::PermissionDenied => return Self::Permission,
                io::ErrorKind::NotFound => return Self::NoDevice,
                io::ErrorKind::AddrInUse | io::ErrorKind::WouldBlock => return Self::Busy,
                _ => {}
            },
            QuinnError::NoRuntime
            | QuinnError::WrongDevice { .. }
            | QuinnError::Mtu { .. }
            | QuinnError::MissingOwnerCaMaterial
            | QuinnError::MissingIdentitySeed
            | QuinnError::Crypto { .. }
            | QuinnError::Certificate { .. }
            | QuinnError::Tls { .. }
            | QuinnError::UnknownSetting { .. }
            | QuinnError::PeerKeyMismatch { .. } => {}
        }
        Self::Other(chain(&error).to_string())
    }
}

const _: () = {
    const fn is_std_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_std_error::<QuinnError>();
    assert!(size_of::<QuinnError>() <= 80, "keep QuinnError small");
};
