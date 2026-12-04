//! Pure sans-IO tunnel backend, protocol-support, and post-quantum QUIC setting types.
//!
//! Keeping these value types in Ring 1 (`hopak-core`) lets the Linux daemon (`hopakd`), the CLI (`hopak`),
//! and the QUIC adapter (`hopak-quinn`) share one canonical parser and display format even when `hopakd` is
//! compiled with only one tunnel backend (`backend-kernel` or `backend-quinn`).

use std::fmt;
use std::str::FromStr;

use thiserror::Error;

/// Default dedicated UDP port for the post-quantum QUIC mesh tunnel (`hpk0`), kept separate from the
/// WireGuard mesh port (`51821`) and spoke gateway port (`51820`) to avoid protocol ambiguity on dual-stack
/// hosts.
pub const DEFAULT_QUIC_PORT: u16 = 51_822;

/// Default dedicated UDP port for the post-quantum QUIC spoke gateway (`hpk-gw0`), kept separate from the
/// WireGuard gateway port (`51820`), WireGuard mesh port (`51821`), and QUIC mesh port (`51822`).
pub const DEFAULT_GW_QUIC_PORT: u16 = 51_823;

/// An unrecognized text value while parsing a tunnel backend or protocol setting.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown {what} setting `{got}`")]
pub struct TunnelSettingError {
    /// Which setting was being parsed.
    pub what: &'static str,
    /// The rejected text.
    pub got: String,
}

const _: () = {
    const fn is_std_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_std_error::<TunnelSettingError>();
};

/// Which tunnel backend drives the mesh interface (`hpk0`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackendKind {
    /// In-kernel WireGuard over netlink (`hopak-kernel`).
    #[default]
    Kernel,
    /// Userspace QUIC over UDP with `rustls` + `aws-lc-rs` PQC mTLS (`hopak-quinn`).
    Quinn,
}

impl BackendKind {
    /// Canonical lowercase setting name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Quinn => "quinn",
        }
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BackendKind {
    type Err = TunnelSettingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "kernel" | "wireguard" => Ok(Self::Kernel),
            "quinn" | "quic" => Ok(Self::Quinn),
            other => Err(TunnelSettingError {
                what: "backend",
                got: other.to_owned(),
            }),
        }
    }
}

/// Which mesh transport protocols a hub or device declares it supports in settings (or was compiled with).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SupportedProtocols {
    /// Classical kernel WireGuard (`hopak-kernel`) only.
    WireGuard,
    /// Post-quantum QUIC + `rustls` mTLS (`hopak-quinn`) only.
    Quinn,
    /// Both WireGuard (on `wg_port`) and post-quantum QUIC (on `quic_port`).
    #[default]
    Both,
}

impl SupportedProtocols {
    /// Canonical lowercase setting name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WireGuard => "wireguard",
            Self::Quinn => "quinn",
            Self::Both => "both",
        }
    }

    /// Returns `true` if WireGuard (`BackendKind::Kernel`) is supported.
    pub const fn supports_kernel(self) -> bool {
        matches!(self, Self::WireGuard | Self::Both)
    }

    /// Returns `true` if PQC QUIC (`BackendKind::Quinn`) is supported.
    pub const fn supports_quinn(self) -> bool {
        matches!(self, Self::Quinn | Self::Both)
    }

    /// Returns `true` if `backend` is permitted by `self`.
    pub const fn supports(self, backend: BackendKind) -> bool {
        match backend {
            BackendKind::Kernel => self.supports_kernel(),
            BackendKind::Quinn => self.supports_quinn(),
        }
    }

    /// Returns `true` if every protocol enabled in `requested` is also enabled in `self`.
    pub const fn contains_all(self, requested: Self) -> bool {
        (!requested.supports_kernel() || self.supports_kernel())
            && (!requested.supports_quinn() || self.supports_quinn())
    }
}

impl fmt::Display for SupportedProtocols {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SupportedProtocols {
    type Err = TunnelSettingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "wireguard" | "kernel" => Ok(Self::WireGuard),
            "quinn" | "quic" => Ok(Self::Quinn),
            "both" | "wireguard,quinn" | "quinn,wireguard" | "kernel,quinn" | "quinn,kernel" => {
                Ok(Self::Both)
            }
            other => Err(TunnelSettingError {
                what: "supported protocols",
                got: other.to_owned(),
            }),
        }
    }
}

/// How participant X.509 certificates are issued and verified on the QUIC mTLS tunnel.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertMode {
    /// Deterministic node-issued `ML-DSA` X.509 v3 certificates anchored to the `Roster` peer table.
    #[default]
    SelfIssued,
    /// X.509 v3 participant certificates signed by an offline Owner `ML-DSA` Root CA, verified by
    /// `rustls-webpki` chain validation **and** live `Roster` peer-table membership.
    OwnerCa,
}

impl CertMode {
    /// Canonical lowercase setting name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelfIssued => "self-issued",
            Self::OwnerCa => "owner-ca",
        }
    }
}

impl fmt::Display for CertMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CertMode {
    type Err = TunnelSettingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "self-issued" | "self" => Ok(Self::SelfIssued),
            "owner-ca" | "ca" => Ok(Self::OwnerCa),
            other => Err(TunnelSettingError {
                what: "certificate mode",
                got: other.to_owned(),
            }),
        }
    }
}

/// The post-quantum key-encapsulation group negotiated in TLS 1.3 (`TLS_AES_256_GCM_SHA384`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PqKem {
    /// Pure `ML-KEM-1024` (NIST FIPS 203 Security Category 5, NSA CNSA 2.0; `DESIGN.md` row 144).
    #[default]
    MlKem1024,
    /// Hybrid `X25519` + `ML-KEM-768` (IETF hybrid TLS 1.3 key exchange, selectable in settings).
    X25519MlKem768,
}

impl PqKem {
    /// Canonical lowercase setting name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "x25519-mlkem768",
            Self::MlKem1024 => "mlkem1024",
        }
    }
}

impl fmt::Display for PqKem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PqKem {
    type Err = TunnelSettingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "x25519-mlkem768" | "hybrid" => Ok(Self::X25519MlKem768),
            "mlkem1024" | "cnsa2" => Ok(Self::MlKem1024),
            other => Err(TunnelSettingError {
                what: "PQC KEM group",
                got: other.to_owned(),
            }),
        }
    }
}

/// The post-quantum digital signature algorithm used in X.509 certificates and TLS 1.3 `CertificateVerify`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PqSig {
    /// `ML-DSA-87` (NIST FIPS 204 Security Category 5, NSA CNSA 2.0).
    #[default]
    MlDsa87,
    /// `ML-DSA-65` (NIST FIPS 204 Security Category 3, smaller handshake flight).
    MlDsa65,
}

impl PqSig {
    /// Canonical lowercase setting name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa87 => "mldsa87",
            Self::MlDsa65 => "mldsa65",
        }
    }
}

impl fmt::Display for PqSig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PqSig {
    type Err = TunnelSettingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "mldsa87" | "cnsa2" => Ok(Self::MlDsa87),
            "mldsa65" => Ok(Self::MlDsa65),
            other => Err(TunnelSettingError {
                what: "PQC signature algorithm",
                got: other.to_owned(),
            }),
        }
    }
}

/// Outer QUIC congestion controller policy for RFC 9221 tunnel datagrams.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CongestionKind {
    /// High fixed window without loss-triggered halving, matching WireGuard's L3 tunnel semantics so
    /// inner TCP streams run their own congestion control without double backoff.
    #[default]
    Unconstrained,
    /// Delay-based `BBR` pacing from `quinn-proto`.
    Bbr,
}

impl CongestionKind {
    /// Canonical lowercase setting name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unconstrained => "unconstrained",
            Self::Bbr => "bbr",
        }
    }
}

impl fmt::Display for CongestionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CongestionKind {
    type Err = TunnelSettingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "unconstrained" | "tunnel" => Ok(Self::Unconstrained),
            "bbr" => Ok(Self::Bbr),
            other => Err(TunnelSettingError {
                what: "QUIC congestion controller",
                got: other.to_owned(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_protocols_subset_and_parsing_rules() {
        assert_eq!(
            "wireguard".parse::<SupportedProtocols>(),
            Ok(SupportedProtocols::WireGuard)
        );
        assert_eq!(
            "quic".parse::<SupportedProtocols>(),
            Ok(SupportedProtocols::Quinn)
        );
        assert_eq!("both".parse::<SupportedProtocols>(), Ok(SupportedProtocols::Both));
        assert_eq!(
            "wireguard,quinn".parse::<SupportedProtocols>(),
            Ok(SupportedProtocols::Both)
        );
        let _err = "invalid".parse::<SupportedProtocols>().unwrap_err();

        assert!(SupportedProtocols::Both.contains_all(SupportedProtocols::WireGuard));
        assert!(SupportedProtocols::Both.contains_all(SupportedProtocols::Quinn));
        assert!(SupportedProtocols::Both.contains_all(SupportedProtocols::Both));
        assert!(!SupportedProtocols::WireGuard.contains_all(SupportedProtocols::Quinn));
        assert!(!SupportedProtocols::WireGuard.contains_all(SupportedProtocols::Both));
        assert!(!SupportedProtocols::Quinn.contains_all(SupportedProtocols::WireGuard));
        assert!(SupportedProtocols::Quinn.supports(BackendKind::Quinn));
        assert!(!SupportedProtocols::Quinn.supports(BackendKind::Kernel));
    }
}
