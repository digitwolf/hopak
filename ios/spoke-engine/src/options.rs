//! Runtime tunnel protocol and post-quantum options passed from Swift into [`crate::Engine`].
//!
//! Compile-time Cargo features (`backend-gotatun` and `backend-quinn`) determine which sibling
//! backends are linked into `libhpk_spoke.a`. At runtime, [`TunnelOptions`] selects the active
//! backend, protocol-support declaration, dedicated QUIC UDP port, certificate mode (`self-issued`
//! or `owner-ca`), post-quantum KEM/signature algorithms, congestion controller, and optional
//! `OwnerCa` DER certificates (standard base64 in JSON).

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
pub use hopak_core::{
    BackendKind, CertMode, CongestionKind, DEFAULT_QUIC_PORT, PqKem, PqSig, SupportedProtocols,
    TunnelSettingError,
};
use serde_json::Value;
use zeroize::{Zeroize as _, Zeroizing};

/// Maximum length of the JSON options payload accepted across the C ABI (two base64-encoded 32 KiB
/// `ML-DSA-87` X.509 DER certificates plus metadata fit easily under 128 KiB).
pub const MAX_OPTIONS_JSON_LEN: usize = 128 * 1024;
/// Maximum decoded byte length of one DER X.509 certificate (`ML-DSA-87` certs are ~7.5 KiB).
const MAX_CERT_DER_LEN: usize = 32 * 1024;

/// Which tunnel backend runs on the iOS/Android spoke engine.
///
/// Post-quantum QUIC + X.509 mTLS (`Quinn`) is the primary default; WireGuard (`WireGuard`) remains
/// selectable as a classical fallback and stock-app compatibility path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpokeBackend {
    /// Post-quantum QUIC + `rustls` mTLS (`hopak-quinn`, CNSA 2.0 `SelfIssued` + `OwnerCa`, primary default).
    Quinn,
    /// Userspace WireGuard (`gotatun`, selectable fallback compatible with stock WireGuard gateways).
    WireGuard,
}

impl SpokeBackend {
    /// Canonical wire/JSON label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WireGuard => "wireguard",
            Self::Quinn => "quinn",
        }
    }

    /// Maps to [`BackendKind`] for checking against [`SupportedProtocols`].
    pub const fn as_core_kind(self) -> BackendKind {
        match self {
            Self::WireGuard => BackendKind::Kernel,
            Self::Quinn => BackendKind::Quinn,
        }
    }
}

impl fmt::Display for SpokeBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SpokeBackend {
    type Err = OptionsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "wireguard" | "gotatun" | "kernel" | "wg" => Ok(Self::WireGuard),
            "quinn" | "quic" | "pqc" => Ok(Self::Quinn),
            other => Err(OptionsError::InvalidField {
                field: "backend",
                detail: format!("unknown backend `{other}` (expected `wireguard` or `quinn`)"),
            }),
        }
    }
}

/// Returns the set of tunnel protocols compiled into this library via Cargo features
/// (`backend-gotatun` and/or `backend-quinn`).
pub const fn compiled_protocols() -> SupportedProtocols {
    match (cfg!(feature = "backend-gotatun"), cfg!(feature = "backend-quinn")) {
        (true, false) => SupportedProtocols::WireGuard,
        (false, true) => SupportedProtocols::Quinn,
        // `(false, false)` is rejected at compile time in `lib.rs`.
        (true, true) | (false, false) => SupportedProtocols::Both,
    }
}

/// Returns the default active spoke backend for the compiled feature set.
///
/// Post-quantum QUIC + X.509 mTLS (`SpokeBackend::Quinn`) is the primary default whenever
/// `backend-quinn` is compiled in; WireGuard (`SpokeBackend::WireGuard`) is the fallback.
pub const fn default_backend() -> SpokeBackend {
    if cfg!(feature = "backend-quinn") {
        SpokeBackend::Quinn
    } else {
        SpokeBackend::WireGuard
    }
}

/// Errors produced when parsing or validating [`TunnelOptions`].
#[derive(Debug, Clone, thiserror::Error)]
pub enum OptionsError {
    /// JSON syntax failed to parse (`serde_json::Error` reports only reason, line, and column).
    #[error("invalid tunnel options JSON")]
    JsonSyntax(#[source] Arc<serde_json::Error>),
    /// Parsed JSON value was not an object.
    #[error("invalid tunnel options JSON: expected a JSON object")]
    NotAnObject,
    /// A field had an invalid type or value.
    #[error("invalid tunnel option `{field}`: {detail}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Reason without leaking secret material.
        detail: String,
    },
    /// The requested backend or protocol set is not compiled into this binary.
    #[error("requested backend `{requested}` is not compiled into this library (compiled: `{compiled}`)")]
    BackendUnavailable {
        /// Requested backend or protocol set.
        requested: String,
        /// Compiled protocol set.
        compiled: SupportedProtocols,
    },
}

/// Guard wrapping a parsed `serde_json::Value` that wipes every owned `String` leaf on drop (both
/// on `Ok` and `Err` paths) so secret options (`quic_identity_seed_base64`) never linger in freed
/// heap memory.
struct ZeroizingJson(Value);

impl ZeroizingJson {
    fn wipe_value(val: &mut Value) {
        match val {
            Value::String(s) => s.zeroize(),
            Value::Array(items) => {
                for item in items {
                    Self::wipe_value(item);
                }
            }
            Value::Object(map) => {
                for (_, item) in map.iter_mut() {
                    Self::wipe_value(item);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

impl Drop for ZeroizingJson {
    fn drop(&mut self) {
        Self::wipe_value(&mut self.0);
    }
}

/// Runtime tunnel backend and post-quantum options for [`crate::Engine::start_with_options`].
#[derive(Clone, PartialEq, Eq)]
pub struct TunnelOptions {
    /// Active tunnel backend (`wireguard` or `quinn`).
    pub backend: SpokeBackend,
    /// Declared supported protocols (`wireguard`, `quinn`, or `both`).
    pub protocols: SupportedProtocols,
    /// Dedicated QUIC UDP port (default `51822`, separate from WireGuard `51820`).
    pub quic_port: u16,
    /// X.509 certificate mode (`self-issued` or `owner-ca`).
    pub cert_mode: CertMode,
    /// Post-quantum TLS 1.3 key-exchange group (`mlkem1024` or `x25519-mlkem768`).
    pub pq_kem: PqKem,
    /// Post-quantum X.509 and TLS 1.3 signature algorithm (`mldsa87` or `mldsa65`).
    pub pq_sig: PqSig,
    /// Outer QUIC congestion controller (`unconstrained` or `bbr`).
    pub congestion: CongestionKind,
    /// Optional DER-encoded Owner Root CA certificate (`owner-ca` mode).
    pub owner_ca_cert_der: Option<Vec<u8>>,
    /// Optional DER-encoded participant certificate signed by the Owner Root CA (`owner-ca` mode).
    pub participant_cert_der: Option<Vec<u8>>,
    /// Optional independent 32-byte post-quantum QUIC identity seed (`CRYPTO-01`). Required in
    /// `owner-ca` mode; wipes on drop and is redacted in [`fmt::Debug`].
    pub quic_identity_seed: Option<Zeroizing<[u8; 32]>>,
    /// Optional 32-byte `ML-DSA` SPKI commitment pinning the peer's certificate (`CRYPTO-02`).
    pub peer_spki_commit: Option<[u8; 32]>,
}

impl fmt::Debug for TunnelOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelOptions")
            .field("backend", &self.backend)
            .field("protocols", &self.protocols)
            .field("quic_port", &self.quic_port)
            .field("cert_mode", &self.cert_mode)
            .field("pq_kem", &self.pq_kem)
            .field("pq_sig", &self.pq_sig)
            .field("congestion", &self.congestion)
            .field("has_owner_ca_cert", &self.owner_ca_cert_der.is_some())
            .field("has_participant_cert", &self.participant_cert_der.is_some())
            .field(
                "quic_identity_seed",
                &self.quic_identity_seed.as_ref().map(|_| "<redacted>"),
            )
            .field("has_peer_spki_commit", &self.peer_spki_commit.is_some())
            .finish()
    }
}

impl Default for TunnelOptions {
    fn default() -> Self {
        Self {
            backend: default_backend(),
            protocols: compiled_protocols(),
            quic_port: DEFAULT_QUIC_PORT,
            cert_mode: CertMode::SelfIssued,
            pq_kem: PqKem::MlKem1024,
            pq_sig: PqSig::MlDsa87,
            congestion: CongestionKind::Unconstrained,
            owner_ca_cert_der: None,
            participant_cert_der: None,
            quic_identity_seed: None,
            peer_spki_commit: None,
        }
    }
}

impl TunnelOptions {
    /// Parses a JSON object into validated [`TunnelOptions`], filling omitted keys with defaults.
    pub fn from_json(text: &str) -> Result<Self, OptionsError> {
        if text.trim().is_empty() {
            let defaults = Self::default();
            defaults.validate()?;
            return Ok(defaults);
        }
        let value = ZeroizingJson(
            serde_json::from_str(text).map_err(|source| OptionsError::JsonSyntax(Arc::new(source)))?,
        );
        let Some(obj) = value.0.as_object() else {
            return Err(OptionsError::NotAnObject);
        };

        let mut opts = Self::default();

        if let Some(raw) = str_field(obj, "backend")? {
            opts.backend = raw.parse()?;
        }
        if let Some(raw) = str_field(obj, "protocols")? {
            opts.protocols = raw
                .parse()
                .map_err(|err: TunnelSettingError| OptionsError::InvalidField {
                    field: "protocols",
                    detail: err.to_string(),
                })?;
        }
        if let Some(port_val) = obj.get("quic_port").filter(|v| !v.is_null()) {
            let Some(n) = port_val.as_u64() else {
                return Err(OptionsError::InvalidField {
                    field: "quic_port",
                    detail: "must be an integer between 1 and 65535".to_owned(),
                });
            };
            let port =
                u16::try_from(n)
                    .ok()
                    .filter(|&p| p != 0)
                    .ok_or_else(|| OptionsError::InvalidField {
                        field: "quic_port",
                        detail: "must be between 1 and 65535".to_owned(),
                    })?;
            opts.quic_port = port;
        }
        if let Some(raw) = str_field(obj, "cert_mode")? {
            opts.cert_mode = raw
                .parse()
                .map_err(|err: TunnelSettingError| OptionsError::InvalidField {
                    field: "cert_mode",
                    detail: err.to_string(),
                })?;
        }
        if let Some(raw) = str_field(obj, "pq_kem")? {
            opts.pq_kem = raw
                .parse()
                .map_err(|err: TunnelSettingError| OptionsError::InvalidField {
                    field: "pq_kem",
                    detail: err.to_string(),
                })?;
        }
        if let Some(raw) = str_field(obj, "pq_sig")? {
            opts.pq_sig = raw
                .parse()
                .map_err(|err: TunnelSettingError| OptionsError::InvalidField {
                    field: "pq_sig",
                    detail: err.to_string(),
                })?;
        }
        if let Some(raw) = str_field(obj, "congestion")? {
            opts.congestion = raw
                .parse()
                .map_err(|err: TunnelSettingError| OptionsError::InvalidField {
                    field: "congestion",
                    detail: err.to_string(),
                })?;
        }
        if let Some(raw) = str_field(obj, "owner_ca_cert_base64")? {
            opts.owner_ca_cert_der = Some(decode_cert_der("owner_ca_cert_base64", raw)?);
        }
        if let Some(raw) = str_field(obj, "participant_cert_base64")? {
            opts.participant_cert_der = Some(decode_cert_der("participant_cert_base64", raw)?);
        }
        if let Some(raw) = str_field(obj, "quic_identity_seed_base64")? {
            opts.quic_identity_seed = Some(decode_secret_32("quic_identity_seed_base64", raw)?);
        }
        if let Some(raw) = str_field(obj, "peer_spki_commit_base64")? {
            opts.peer_spki_commit = Some(*decode_secret_32("peer_spki_commit_base64", raw)?);
        }

        opts.validate()?;
        Ok(opts)
    }

    /// Validates `self` against the compiled Cargo feature set, protocol compatibility, and
    /// `OwnerCa` certificate requirements.
    pub fn validate(&self) -> Result<(), OptionsError> {
        if self.quic_port == 0 {
            return Err(OptionsError::InvalidField {
                field: "quic_port",
                detail: "must be between 1 and 65535".to_owned(),
            });
        }
        let compiled = compiled_protocols();
        if !compiled.supports(self.backend.as_core_kind()) {
            return Err(OptionsError::BackendUnavailable {
                requested: self.backend.to_string(),
                compiled,
            });
        }
        if !compiled.contains_all(self.protocols) {
            return Err(OptionsError::BackendUnavailable {
                requested: self.protocols.to_string(),
                compiled,
            });
        }
        if !self.protocols.supports(self.backend.as_core_kind()) {
            return Err(OptionsError::InvalidField {
                field: "protocols",
                detail: format!(
                    "active backend `{}` is excluded by `protocols = {}`",
                    self.backend, self.protocols
                ),
            });
        }
        if self.owner_ca_cert_der.is_some() != self.participant_cert_der.is_some() {
            return Err(OptionsError::InvalidField {
                field: "owner_ca_cert_base64",
                detail: "owner_ca_cert_base64 and participant_cert_base64 must both be provided".to_owned(),
            });
        }
        if self.backend == SpokeBackend::Quinn
            && self.cert_mode == CertMode::OwnerCa
            && (self.owner_ca_cert_der.is_none() || self.participant_cert_der.is_none())
        {
            return Err(OptionsError::InvalidField {
                field: "cert_mode",
                detail: "owner-ca mode requires owner_ca_cert_base64 and participant_cert_base64".to_owned(),
            });
        }
        Ok(())
    }

    /// Converts into [`hopak_quinn::QuinnSettings`] when compiled with `backend-quinn`.
    #[cfg(feature = "backend-quinn")]
    pub fn to_quinn_settings(&self) -> hopak_quinn::QuinnSettings {
        let owner_ca = match (&self.owner_ca_cert_der, &self.participant_cert_der) {
            (Some(root), Some(leaf)) => Some(hopak_quinn::OwnerCaMaterial {
                root_ca_cert_der: root.clone(),
                participant_cert_der: leaf.clone(),
            }),
            _ => None,
        };
        hopak_quinn::QuinnSettings {
            cert_mode: self.cert_mode,
            pq_kem: self.pq_kem,
            pq_sig: self.pq_sig,
            congestion: self.congestion,
            owner_ca,
            ..hopak_quinn::QuinnSettings::default()
        }
    }
}

fn str_field<'a>(
    obj: &'a serde_json::Map<String, Value>,
    field: &'static str,
) -> Result<Option<&'a str>, OptionsError> {
    let Some(val) = obj.get(field) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_str().map(Some).ok_or_else(|| OptionsError::InvalidField {
        field,
        detail: "expected a string".to_owned(),
    })
}

fn decode_cert_der(field: &'static str, raw: &str) -> Result<Vec<u8>, OptionsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OptionsError::InvalidField {
            field,
            detail: "certificate DER base64 cannot be empty".to_owned(),
        });
    }
    let decoded = STANDARD
        .decode(trimmed.as_bytes())
        .map_err(|_err| OptionsError::InvalidField {
            field,
            detail: "invalid standard base64 certificate DER".to_owned(),
        })?;
    if decoded.is_empty() || decoded.len() > MAX_CERT_DER_LEN {
        return Err(OptionsError::InvalidField {
            field,
            detail: "certificate DER must be 1 to 32768 bytes".to_owned(),
        });
    }
    Ok(decoded)
}

fn decode_secret_32(field: &'static str, raw: &str) -> Result<Zeroizing<[u8; 32]>, OptionsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OptionsError::InvalidField {
            field,
            detail: "32-byte base64 value cannot be empty".to_owned(),
        });
    }
    let decoded =
        Zeroizing::new(
            STANDARD
                .decode(trimmed.as_bytes())
                .map_err(|_err| OptionsError::InvalidField {
                    field,
                    detail: "invalid standard base64 value".to_owned(),
                })?,
        );
    let array: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_err| OptionsError::InvalidField {
            field,
            detail: "decoded value must be exactly 32 bytes".to_owned(),
        })?;
    Ok(Zeroizing::new(array))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_json_roundtrip() {
        let def = TunnelOptions::from_json("").unwrap();
        assert_eq!(def.backend, default_backend());
        #[cfg(feature = "backend-quinn")]
        assert_eq!(def.backend, SpokeBackend::Quinn);
        assert_eq!(def.protocols, compiled_protocols());
        assert_eq!(def.quic_port, DEFAULT_QUIC_PORT);
        assert_eq!(def.cert_mode, CertMode::SelfIssued);
        assert_eq!(def.pq_kem, PqKem::MlKem1024);
        assert_eq!(def.pq_sig, PqSig::MlDsa87);

        let empty_obj = TunnelOptions::from_json("{}").unwrap();
        assert_eq!(empty_obj, def);
    }

    #[test]
    fn rejects_invalid_port_and_mismatched_protocols() {
        assert!(TunnelOptions::from_json(r#"{"quic_port": 0}"#).is_err());
        assert!(TunnelOptions::from_json(r#"{"backend": "unknown"}"#).is_err());
        #[cfg(all(feature = "backend-gotatun", feature = "backend-quinn"))]
        {
            assert!(TunnelOptions::from_json(r#"{"backend": "quinn", "protocols": "wireguard"}"#).is_err());
            let parsed = TunnelOptions::from_json(
                r#"{
                    "backend": "quinn",
                    "protocols": "both",
                    "quic_port": 51822,
                    "cert_mode": "self-issued",
                    "pq_kem": "mlkem1024",
                    "pq_sig": "mldsa87",
                    "congestion": "bbr"
                }"#,
            )
            .unwrap();
            assert_eq!(parsed.backend, SpokeBackend::Quinn);
            assert_eq!(parsed.congestion, CongestionKind::Bbr);
        }
    }

    #[cfg(feature = "backend-quinn")]
    #[test]
    fn owner_ca_requires_both_certs_and_decodes_base64() {
        assert!(TunnelOptions::from_json(r#"{"backend": "quinn", "cert_mode": "owner-ca"}"#).is_err());
        let ok = TunnelOptions::from_json(
            r#"{
                "backend": "quinn",
                "cert_mode": "owner-ca",
                "owner_ca_cert_base64": "AQID",
                "participant_cert_base64": "BAUG"
            }"#,
        )
        .unwrap();
        assert_eq!(ok.owner_ca_cert_der.as_deref(), Some(&[1, 2, 3][..]));
        assert_eq!(ok.participant_cert_der.as_deref(), Some(&[4, 5, 6][..]));
    }

    #[test]
    fn quic_identity_seed_and_spki_commit_decode_32_bytes_and_redact_debug() {
        let seed = [0xAB_u8; 32];
        let commit = [0xCD_u8; 32];
        let json = serde_json::json!({
            "quic_identity_seed_base64": STANDARD.encode(seed),
            "peer_spki_commit_base64": STANDARD.encode(commit),
        })
        .to_string();
        let parsed = TunnelOptions::from_json(&json).unwrap();
        assert_eq!(parsed.quic_identity_seed.as_deref(), Some(&seed));
        assert_eq!(parsed.peer_spki_commit, Some(commit));
        let dbg = format!("{parsed:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("171"), "seed bytes must not appear in Debug: {dbg}");
        assert!(TunnelOptions::from_json(r#"{"quic_identity_seed_base64": "AQID"}"#).is_err());
        assert!(TunnelOptions::from_json(r#"{"peer_spki_commit_base64": "AQID"}"#).is_err());
    }

    #[test]
    fn zeroizing_json_wipes_strings_and_parse_errors_never_echo_secrets() {
        let secret_b64 = STANDARD.encode([0x5A_u8; 32]);
        let mut tree = serde_json::json!({
            "quic_identity_seed_base64": secret_b64,
            "nested": ["nested-secret", {"inner": "leaf-secret"}],
            "port": 51822,
            "flag": true,
        });
        ZeroizingJson::wipe_value(&mut tree);
        assert_eq!(tree["quic_identity_seed_base64"].as_str(), Some(""));
        assert_eq!(tree["nested"][0].as_str(), Some(""));
        assert_eq!(tree["nested"][1]["inner"].as_str(), Some(""));

        let malformed = format!(r#"{{"quic_identity_seed_base64": "{secret_b64}", broken}}"#);
        let err = TunnelOptions::from_json(&malformed).unwrap_err();
        let rendered = crate::engine::chain(&err);
        let debug_str = format!("{err:?}");
        assert!(!rendered.contains(&secret_b64), "{rendered}");
        assert!(!rendered.contains(&secret_b64[..12]), "{rendered}");
        assert!(!debug_str.contains(&secret_b64), "{debug_str}");
        assert!(!debug_str.contains(&secret_b64[..12]), "{debug_str}");

        let non_object = format!(r#"["{secret_b64}"]"#);
        let non_obj_err = TunnelOptions::from_json(&non_object).unwrap_err();
        assert!(
            matches!(non_obj_err, OptionsError::NotAnObject),
            "{non_obj_err:?}"
        );
    }
}
