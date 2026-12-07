//! Pure sans-IO tunnel backend, protocol-support, and post-quantum QUIC setting types.
//!
//! Keeping these value types in Ring 1 (`hopak-core`) lets the Linux daemon (`hopakd`), the CLI (`hopak`),
//! and the QUIC adapter (`hopak-quinn`) share one canonical parser and display format even when `hopakd` is
//! compiled with only one tunnel backend (`backend-kernel` or `backend-quinn`).

use std::fmt;
use std::str::FromStr;

use thiserror::Error;

use crate::error::truncate_error_got;

/// Default dedicated UDP port for the post-quantum QUIC mesh tunnel (`hpk0`), kept separate from the
/// WireGuard mesh port (`51821`) and spoke gateway port (`51820`) to avoid protocol ambiguity on dual-stack
/// hosts.
pub const DEFAULT_QUIC_PORT: u16 = 51_822;

/// Default dedicated UDP port for the post-quantum QUIC spoke gateway (`hpk-gw0`), kept separate from the
/// WireGuard gateway port (`51820`), WireGuard mesh port (`51821`), and QUIC mesh port (`51822`).
pub const DEFAULT_GW_QUIC_PORT: u16 = 51_823;

/// Default TCP port used for TLS 1.3 + HTTP/1.1 Upgrade fallback when UDP is blocked
/// (`designs/tcp-443-fallback.md`).
pub const DEFAULT_TCP_FALLBACK_PORT: u16 = 443;

/// Default TLS Server Name Indication (SNI) and HTTP `Host` header presented on TCP/443 fallback
/// connections when the operator has not configured a custom domain.
pub const DEFAULT_TCP_FALLBACK_SNI: &str = "relay.hopak.internal";

/// An unrecognized text value while parsing a tunnel backend or protocol setting.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown {what} setting `{got}`")]
pub struct TunnelSettingError {
    /// Which setting was being parsed.
    pub what: &'static str,
    /// The rejected text (truncated to at most 64 characters).
    pub got: String,
}

const _: () = {
    const fn is_std_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_std_error::<TunnelSettingError>();
    assert!(size_of::<TunnelSettingError>() <= 64, "keep the Err side small");
};

/// Which tunnel backend drives a tunnel interface (`hpk0` or `hpk-gw0`).
///
/// Post-quantum QUIC + X.509 mTLS (`Quinn`) is the primary default transport; in-kernel WireGuard
/// (`Kernel`) remains selectable as a classical fallback and stock-app compatibility path.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackendKind {
    /// Userspace QUIC over UDP with `rustls` + `aws-lc-rs` PQC mTLS (`hopak-quinn`, primary default).
    #[default]
    Quinn,
    /// In-kernel WireGuard over netlink (`hopak-kernel`, selectable fallback).
    Kernel,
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
                got: truncate_error_got(other),
            }),
        }
    }
}

/// Which mesh transport protocols a hub or device declares it supports in settings (or was compiled with).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SupportedProtocols {
    /// Post-quantum QUIC + `rustls` mTLS (`hopak-quinn`) only.
    Quinn,
    /// Classical kernel WireGuard (`hopak-kernel`) fallback only.
    WireGuard,
    /// Both post-quantum QUIC (primary, on `quic_port`) and WireGuard (fallback, on `wg_port`).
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
                got: truncate_error_got(other),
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
                got: truncate_error_got(other),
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
                got: truncate_error_got(other),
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
                got: truncate_error_got(other),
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
                got: truncate_error_got(other),
            }),
        }
    }
}

/// Policy governing automatic UDP-to-TCP/443 TLS 1.3 fallback (`designs/tcp-443-fallback.md`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcpFallbackMode {
    /// Try UDP first, fail over hitlessly to TCP/443 if UDP is unanswered, and probe UDP periodically
    /// to recover back to UDP automatically.
    #[default]
    Auto,
    /// Disable TCP/443 fallback dialing and listening completely (pure UDP).
    Off,
    /// Route outbound peer traffic over TCP/443 immediately without waiting for UDP timeout.
    Force,
}

impl TcpFallbackMode {
    /// Canonical lowercase setting name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Off => "off",
            Self::Force => "force",
        }
    }

    /// Returns `true` when TCP/443 fallback is enabled (`Auto` or `Force`).
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

impl fmt::Display for TcpFallbackMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TcpFallbackMode {
    type Err = TunnelSettingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "off" | "disabled" | "none" => Ok(Self::Off),
            "force" | "tcp" | "always" => Ok(Self::Force),
            other => Err(TunnelSettingError {
                what: "TCP fallback mode",
                got: truncate_error_got(other),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_fallback_mode_roundtrips_and_rejects_unknown() {
        assert_eq!("auto".parse::<TcpFallbackMode>(), Ok(TcpFallbackMode::Auto));
        assert_eq!("off".parse::<TcpFallbackMode>(), Ok(TcpFallbackMode::Off));
        assert_eq!("force".parse::<TcpFallbackMode>(), Ok(TcpFallbackMode::Force));
        assert_eq!(TcpFallbackMode::Auto.as_str(), "auto");
        assert_eq!(TcpFallbackMode::Off.as_str(), "off");
        assert_eq!(TcpFallbackMode::Force.as_str(), "force");
        assert!(TcpFallbackMode::Auto.is_enabled());
        assert!(TcpFallbackMode::Force.is_enabled());
        assert!(!TcpFallbackMode::Off.is_enabled());
        let _err = "invalid".parse::<TcpFallbackMode>().unwrap_err();
        let huge = "x".repeat(1024);
        let truncated = huge.parse::<TcpFallbackMode>().unwrap_err();
        assert_eq!(truncated.got.len(), 64);
    }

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

    #[test]
    fn defaults_prefer_quic_pqc_cert_identity_with_wg_fallback_enabled() {
        assert_eq!(BackendKind::default(), BackendKind::Quinn);
        assert_eq!(SupportedProtocols::default(), SupportedProtocols::Both);
        assert_eq!(CertMode::default(), CertMode::SelfIssued);
        assert_eq!(PqKem::default(), PqKem::MlKem1024);
        assert_eq!(PqSig::default(), PqSig::MlDsa87);
        assert_eq!(CongestionKind::default(), CongestionKind::Unconstrained);
        assert_eq!(TcpFallbackMode::default(), TcpFallbackMode::Auto);
    }
}
