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
use hopak_proto::{
    AttestationLevel, HardwareRot, MeshId, OsPosture, PosturePolicy, SecurityPosture, parse_min_os_specs,
    parse_rot_list,
};
use serde_json::Value;
use zeroize::{Zeroize as _, Zeroizing};

/// Maximum length of the JSON options payload accepted across the C ABI (two base64-encoded 32 KiB
/// `ML-DSA-87` X.509 DER certificates plus metadata fit easily under 128 KiB).
pub const MAX_OPTIONS_JSON_LEN: usize = 128 * 1024;
/// Maximum decoded byte length of one DER X.509 certificate (`ML-DSA-87` certs are ~7.5 KiB).
const MAX_CERT_DER_LEN: usize = 32 * 1024;
/// Maximum number of certificates allowed in `participant_chain_base64` (leaf + intermediates).
const MAX_CERT_CHAIN_LEN: usize = 8;
/// Maximum number of DER CRLs allowed in `owner_ca_crls_base64`.
const MAX_CRLS: usize = 16;
/// Maximum decoded byte length of one DER RFC 5280 CRL (fits well within `MAX_OPTIONS_JSON_LEN`).
const MAX_CRL_DER_LEN: usize = 64 * 1024;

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
    /// Optional ordered 3-tier DER chain `[leaf_der, issuing_ca_der, ...]` (`owner-ca` mode).
    pub participant_chain_der: Vec<Vec<u8>>,
    /// Optional DER-encoded RFC 5280 X.509 v2 CRLs enforced in `owner-ca` mode.
    pub owner_ca_crls: Vec<Vec<u8>>,
    /// Optional 256-bit mesh identifier enforced on `owner-ca` peer certificates.
    pub mesh_id: Option<MeshId>,
    /// Optional independent 32-byte post-quantum QUIC identity seed (`CRYPTO-01`). Required in
    /// `owner-ca` mode; wipes on drop and is redacted in [`fmt::Debug`].
    pub quic_identity_seed: Option<Zeroizing<[u8; 32]>>,
    /// Optional 32-byte `ML-DSA` SPKI commitment pinning the peer's certificate (`CRYPTO-02`).
    pub peer_spki_commit: Option<[u8; 32]>,
    /// Per-device Security Posture Verification (SPV) preferences enforced on the hub gateway.
    pub posture_policy: PosturePolicy,
    /// Local device's reported [`SecurityPosture`] (OS version + Secure Enclave / `StrongBox` `RoT`).
    pub local_posture: Option<SecurityPosture>,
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
            .field("participant_chain_len", &self.participant_chain_der.len())
            .field("owner_ca_crls_len", &self.owner_ca_crls.len())
            .field("has_mesh_id", &self.mesh_id.is_some())
            .field(
                "quic_identity_seed",
                &self.quic_identity_seed.as_ref().map(|_| "<redacted>"),
            )
            .field("has_peer_spki_commit", &self.peer_spki_commit.is_some())
            .field("posture_policy", &self.posture_policy)
            .field("local_posture", &self.local_posture)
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
            participant_chain_der: Vec::new(),
            owner_ca_crls: Vec::new(),
            mesh_id: None,
            quic_identity_seed: None,
            peer_spki_commit: None,
            posture_policy: PosturePolicy::permissive(),
            local_posture: None,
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
        parse_pki_json_fields(obj, &mut opts)?;
        parse_spv_json_fields(obj, &mut opts)?;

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
        let has_participant = self.participant_cert_der.is_some() || !self.participant_chain_der.is_empty();
        let has_three_tier_chain = self.participant_chain_der.len() >= 2;
        if self.owner_ca_cert_der.is_some() && !has_participant {
            return Err(OptionsError::InvalidField {
                field: "owner_ca_cert_base64",
                detail: "owner_ca_cert_base64 and participant_cert_base64 must both be provided".to_owned(),
            });
        }
        if self.owner_ca_cert_der.is_none() && self.participant_cert_der.is_some() && !has_three_tier_chain {
            return Err(OptionsError::InvalidField {
                field: "owner_ca_cert_base64",
                detail: "owner_ca_cert_base64 and participant_cert_base64 must both be provided".to_owned(),
            });
        }
        if self.backend == SpokeBackend::Quinn
            && self.cert_mode == CertMode::OwnerCa
            && !has_three_tier_chain
            && (self.owner_ca_cert_der.is_none() || !has_participant)
        {
            return Err(OptionsError::InvalidField {
                field: "cert_mode",
                detail: "owner-ca mode requires owner_ca_cert_base64 and participant_cert_base64".to_owned(),
            });
        }
        Ok(())
    }

    /// The mesh scope enforced on peer certificates: the explicit `mesh_id_hex` when given, otherwise the
    /// `urn:hopak:mesh:` claim of the local participant leaf (the same fallback `hopakd` uses), so a
    /// profile that ships a mesh-bound leaf never silently runs without the cross-mesh check.
    #[cfg(feature = "backend-quinn")]
    pub fn effective_mesh_id(&self) -> Option<MeshId> {
        self.mesh_id.or_else(|| {
            let leaf = self
                .participant_chain_der
                .first()
                .or(self.participant_cert_der.as_ref())?;
            hopak_pki::extract_leaf_claims(leaf).ok()?.mesh_id
        })
    }

    /// Converts into [`hopak_quinn::QuinnSettings`] when compiled with `backend-quinn`.
    #[cfg(feature = "backend-quinn")]
    pub fn to_quinn_settings(&self) -> hopak_quinn::QuinnSettings {
        let participant_leaf = self
            .participant_cert_der
            .as_ref()
            .or_else(|| self.participant_chain_der.first());
        let owner_ca = match (&self.owner_ca_cert_der, participant_leaf) {
            (Some(root), Some(leaf)) => Some(hopak_quinn::OwnerCaMaterial {
                root_ca_cert_der: root.clone(),
                participant_cert_der: leaf.clone(),
            }),
            _ => None,
        };
        let require_three_tier = !self.participant_chain_der.is_empty() || self.owner_ca_cert_der.is_none();
        hopak_quinn::QuinnSettings {
            cert_mode: self.cert_mode,
            pq_kem: self.pq_kem,
            pq_sig: self.pq_sig,
            congestion: self.congestion,
            owner_ca,
            participant_chain_der: self.participant_chain_der.clone(),
            mesh_id: self.effective_mesh_id(),
            owner_ca_crls: self.owner_ca_crls.clone(),
            require_three_tier,
            posture_policy: self.posture_policy.clone(),
            local_posture: self.local_posture.clone(),
            ..hopak_quinn::QuinnSettings::default()
        }
    }
}

fn parse_pki_json_fields(
    obj: &serde_json::Map<String, Value>,
    opts: &mut TunnelOptions,
) -> Result<(), OptionsError> {
    if let Some(raw) = str_field(obj, "owner_ca_cert_base64")? {
        opts.owner_ca_cert_der = Some(decode_cert_der("owner_ca_cert_base64", raw)?);
    }
    if let Some(raw) = str_field(obj, "participant_cert_base64")? {
        opts.participant_cert_der = Some(decode_cert_der("participant_cert_base64", raw)?);
    }
    if let Some(chain) = decode_der_array(
        obj,
        "participant_chain_base64",
        1,
        MAX_CERT_CHAIN_LEN,
        MAX_CERT_DER_LEN,
    )? {
        opts.participant_chain_der = chain;
    }
    if let Some(crls) = decode_der_array(obj, "owner_ca_crls_base64", 0, MAX_CRLS, MAX_CRL_DER_LEN)? {
        opts.owner_ca_crls = crls;
    }
    if let Some(raw) = str_field(obj, "mesh_id_hex")? {
        opts.mesh_id = Some(decode_mesh_id_hex(raw)?);
    }
    if let Some(raw) = str_field(obj, "quic_identity_seed_base64")? {
        opts.quic_identity_seed = Some(decode_secret_32("quic_identity_seed_base64", raw)?);
    }
    if let Some(raw) = str_field(obj, "peer_spki_commit_base64")? {
        opts.peer_spki_commit = Some(*decode_secret_32("peer_spki_commit_base64", raw)?);
    }
    Ok(())
}

fn parse_spv_json_fields(
    obj: &serde_json::Map<String, Value>,
    opts: &mut TunnelOptions,
) -> Result<(), OptionsError> {
    if let Some(val) = obj.get("spv_require_hardware_rot").filter(|v| !v.is_null()) {
        let req = val.as_bool().ok_or_else(|| OptionsError::InvalidField {
            field: "spv_require_hardware_rot",
            detail: "expected boolean".to_owned(),
        })?;
        opts.posture_policy.require_hardware_rot = req;
        if req {
            opts.posture_policy.require_posture_claims = true;
        }
    }
    if let Some(val) = obj.get("spv_require_attestation").filter(|v| !v.is_null()) {
        let req = val.as_bool().ok_or_else(|| OptionsError::InvalidField {
            field: "spv_require_attestation",
            detail: "expected boolean".to_owned(),
        })?;
        opts.posture_policy.require_hardware_attestation = req;
        if req {
            opts.posture_policy.require_posture_claims = true;
        }
    }
    if let Some(raw) = str_field(obj, "spv_allowed_rots")? {
        opts.posture_policy.allowed_rots =
            Some(parse_rot_list(raw).map_err(|err| OptionsError::InvalidField {
                field: "spv_allowed_rots",
                detail: err.to_string(),
            })?);
        opts.posture_policy.require_posture_claims = true;
    }
    if let Some(raw) = str_field(obj, "spv_min_os")? {
        opts.posture_policy.min_os_versions =
            parse_min_os_specs(raw).map_err(|err| OptionsError::InvalidField {
                field: "spv_min_os",
                detail: err.to_string(),
            })?;
        if !opts.posture_policy.min_os_versions.is_empty() {
            opts.posture_policy.require_posture_claims = true;
        }
    }
    if let (Some(raw_os), Some(raw_rot)) = (str_field(obj, "local_os")?, str_field(obj, "local_rot")?) {
        let os: OsPosture =
            raw_os
                .parse()
                .map_err(|err: hopak_proto::PostureParseError| OptionsError::InvalidField {
                    field: "local_os",
                    detail: err.to_string(),
                })?;
        let rot: HardwareRot =
            raw_rot
                .parse()
                .map_err(|err: hopak_proto::PostureParseError| OptionsError::InvalidField {
                    field: "local_rot",
                    detail: err.to_string(),
                })?;
        let attestation = match str_field(obj, "local_attestation")? {
            Some(raw) => {
                raw.parse()
                    .map_err(|err: hopak_proto::PostureParseError| OptionsError::InvalidField {
                        field: "local_attestation",
                        detail: err.to_string(),
                    })?
            }
            // Never auto-upgrade unverified JSON strings to HardwareAttested when keys are software-backed.
            None => AttestationLevel::SelfReported,
        };
        opts.local_posture = Some(SecurityPosture::new(os, rot, attestation, 1));
    }
    Ok(())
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
    decode_bounded_der(field, raw, MAX_CERT_DER_LEN)
}

fn decode_bounded_der(field: &'static str, raw: &str, max_len: usize) -> Result<Vec<u8>, OptionsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OptionsError::InvalidField {
            field,
            detail: "DER base64 cannot be empty".to_owned(),
        });
    }
    let decoded = STANDARD
        .decode(trimmed.as_bytes())
        .map_err(|_err| OptionsError::InvalidField {
            field,
            detail: "invalid standard base64 DER".to_owned(),
        })?;
    if decoded.is_empty() || decoded.len() > max_len {
        return Err(OptionsError::InvalidField {
            field,
            detail: format!("DER payload must be 1 to {max_len} bytes"),
        });
    }
    Ok(decoded)
}

fn decode_der_array(
    obj: &serde_json::Map<String, Value>,
    field: &'static str,
    min_len: usize,
    max_len: usize,
    max_item_bytes: usize,
) -> Result<Option<Vec<Vec<u8>>>, OptionsError> {
    let Some(val) = obj.get(field) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(items) = val.as_array() else {
        return Err(OptionsError::InvalidField {
            field,
            detail: "expected a JSON array of base64 DER strings".to_owned(),
        });
    };
    if items.len() < min_len || items.len() > max_len {
        return Err(OptionsError::InvalidField {
            field,
            detail: format!("array length must be between {min_len} and {max_len}"),
        });
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(raw) = item.as_str() else {
            return Err(OptionsError::InvalidField {
                field,
                detail: "every array entry must be a base64 DER string".to_owned(),
            });
        };
        out.push(decode_bounded_der(field, raw, max_item_bytes)?);
    }
    Ok(Some(out))
}

fn decode_mesh_id_hex(raw: &str) -> Result<MeshId, OptionsError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(OptionsError::InvalidField {
            field: "mesh_id_hex",
            detail: "expected 64 hexadecimal characters".to_owned(),
        });
    }
    let (pairs, rem) = trimmed.as_bytes().as_chunks::<2>();
    if !rem.is_empty() || pairs.len() != 32 {
        return Err(OptionsError::InvalidField {
            field: "mesh_id_hex",
            detail: "expected 64 hexadecimal characters".to_owned(),
        });
    }
    let mut bytes = [0_u8; 32];
    for (dst, &[hi_b, lo_b]) in bytes.iter_mut().zip(pairs) {
        let (Some(hi), Some(lo)) = (hex_nibble(hi_b), hex_nibble(lo_b)) else {
            return Err(OptionsError::InvalidField {
                field: "mesh_id_hex",
                detail: "contains non-hexadecimal characters".to_owned(),
            });
        };
        *dst = (hi << 4) | lo;
    }
    Ok(MeshId::from_bytes(bytes))
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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

    #[test]
    fn spv_json_fields_parse_into_posture_policy_and_local_posture() {
        use std::collections::{BTreeMap, BTreeSet};

        use hopak_proto::{OsFamily, OsVersion};

        let parsed = TunnelOptions::from_json(
            r#"{
                "spv_require_hardware_rot": true,
                "spv_require_attestation": true,
                "spv_allowed_rots": "tpm2,secure-enclave,strongbox",
                "spv_min_os": "ios>=18.2,android>=14,linux>=6.6",
                "local_os": "ios:18.4.0",
                "local_rot": "secure-enclave"
            }"#,
        )
        .unwrap();

        assert!(parsed.posture_policy.require_hardware_rot);
        assert!(parsed.posture_policy.require_hardware_attestation);
        assert!(parsed.posture_policy.require_posture_claims);
        let expected_rots: BTreeSet<HardwareRot> = [
            HardwareRot::Tpm2,
            HardwareRot::SecureEnclave,
            HardwareRot::StrongBox,
        ]
        .into_iter()
        .collect();
        assert_eq!(parsed.posture_policy.allowed_rots, Some(expected_rots));
        let expected_min_os: BTreeMap<OsFamily, OsVersion> = [
            (OsFamily::Ios, OsVersion::new(18, 2, 0)),
            (OsFamily::Android, OsVersion::new(14, 0, 0)),
            (OsFamily::Linux, OsVersion::new(6, 6, 0)),
        ]
        .into_iter()
        .collect();
        assert_eq!(parsed.posture_policy.min_os_versions, expected_min_os);
        assert_eq!(
            parsed.local_posture,
            Some(SecurityPosture::new(
                OsPosture::new(OsFamily::Ios, OsVersion::new(18, 4, 0)),
                HardwareRot::SecureEnclave,
                // Omitted local_attestation stays SelfReported even for hardware RoT labels (P0-2).
                AttestationLevel::SelfReported,
                1,
            ))
        );

        let sw_local = TunnelOptions::from_json(
            r#"{
                "local_os": "android:15.0",
                "local_rot": "software"
            }"#,
        )
        .unwrap();
        assert_eq!(
            sw_local.local_posture,
            Some(SecurityPosture::new(
                OsPosture::new(OsFamily::Android, OsVersion::new(15, 0, 0)),
                HardwareRot::Software,
                AttestationLevel::SelfReported,
                1,
            ))
        );

        let explicit_attest = TunnelOptions::from_json(
            r#"{
                "local_os": "linux:6.12.4",
                "local_rot": "tpm2",
                "local_attestation": "measured-boot"
            }"#,
        )
        .unwrap();
        assert_eq!(
            explicit_attest.local_posture.as_ref().map(|p| p.attestation),
            Some(AttestationLevel::MeasuredBoot)
        );

        #[cfg(feature = "backend-quinn")]
        {
            let quinn = parsed.to_quinn_settings();
            assert_eq!(quinn.posture_policy, parsed.posture_policy);
            assert_eq!(quinn.local_posture, parsed.local_posture);
            assert!(quinn.require_three_tier);
        }
    }

    #[test]
    fn spv_json_fields_reject_invalid_values() {
        let cases = [
            (
                r#"{"spv_require_hardware_rot": "yes"}"#,
                "spv_require_hardware_rot",
            ),
            (r#"{"spv_require_attestation": 1}"#, "spv_require_attestation"),
            (r#"{"spv_allowed_rots": "not-a-rot"}"#, "spv_allowed_rots"),
            (r#"{"spv_allowed_rots": ""}"#, "spv_allowed_rots"),
            (r#"{"spv_min_os": "ios"}"#, "spv_min_os"),
            (r#"{"local_os": "invalid-os", "local_rot": "tpm2"}"#, "local_os"),
            (
                r#"{"local_os": "ios:18.2", "local_rot": "unknown-rot"}"#,
                "local_rot",
            ),
            (
                r#"{"local_os": "ios:18.2", "local_rot": "tpm2", "local_attestation": "bogus"}"#,
                "local_attestation",
            ),
        ];
        for (raw, expected_field) in cases {
            let err = TunnelOptions::from_json(raw).unwrap_err();
            assert!(
                matches!(err, OptionsError::InvalidField { field, .. } if field == expected_field),
                "case {raw}: expected InvalidField({expected_field}), got {err:?}"
            );
        }
    }

    #[cfg(feature = "backend-quinn")]
    #[test]
    fn three_tier_chain_crls_and_mesh_id_parse_and_wire_into_quinn_settings() {
        let leaf = [0x30_u8, 0x01, 0x02];
        let issuing = [0x30_u8, 0x03, 0x04];
        let crl_a = [0x30_u8, 0x05, 0x06];
        let crl_b = [0x30_u8, 0x07, 0x08];
        let mesh_bytes = [0xAB_u8; 32];
        let mesh_hex = "AB".repeat(32);

        // 3-tier chain without explicit owner_ca_cert_base64 (embedded Official Root CAs).
        let json = serde_json::json!({
            "backend": "quinn",
            "cert_mode": "owner-ca",
            "participant_chain_base64": [STANDARD.encode(leaf), STANDARD.encode(issuing)],
            "owner_ca_crls_base64": [STANDARD.encode(crl_a), STANDARD.encode(crl_b)],
            "mesh_id_hex": mesh_hex,
        })
        .to_string();
        let parsed = TunnelOptions::from_json(&json).unwrap();
        assert_eq!(
            parsed.participant_chain_der,
            vec![leaf.to_vec(), issuing.to_vec()]
        );
        assert_eq!(parsed.owner_ca_crls, vec![crl_a.to_vec(), crl_b.to_vec()]);
        assert_eq!(parsed.mesh_id, Some(MeshId::from_bytes(mesh_bytes)));

        let quinn = parsed.to_quinn_settings();
        assert!(quinn.require_three_tier);
        assert_eq!(quinn.participant_chain_der, parsed.participant_chain_der);
        assert_eq!(quinn.owner_ca_crls, parsed.owner_ca_crls);
        assert_eq!(quinn.mesh_id, Some(MeshId::from_bytes(mesh_bytes)));

        // Using participant_chain_base64 keeps require_three_tier = true even alongside owner_ca_cert_base64.
        let one_cert_with_root = serde_json::json!({
            "backend": "quinn",
            "cert_mode": "owner-ca",
            "owner_ca_cert_base64": STANDARD.encode([0x30_u8, 0x09]),
            "participant_chain_base64": [STANDARD.encode(leaf)],
            "mesh_id_hex": "cd".repeat(32),
        })
        .to_string();
        let with_chain = TunnelOptions::from_json(&one_cert_with_root).unwrap();
        assert_eq!(with_chain.mesh_id, Some(MeshId::from_bytes([0xCD; 32])));
        assert!(with_chain.to_quinn_settings().require_three_tier);

        // Legacy 2-tier owner_ca_cert_base64 + participant_cert_base64 without chain keeps compat.
        let legacy = serde_json::json!({
            "backend": "quinn",
            "cert_mode": "owner-ca",
            "owner_ca_cert_base64": STANDARD.encode([0x30_u8, 0x09]),
            "participant_cert_base64": STANDARD.encode(leaf),
        })
        .to_string();
        let legacy_parsed = TunnelOptions::from_json(&legacy).unwrap();
        assert!(!legacy_parsed.to_quinn_settings().require_three_tier);
    }

    #[test]
    fn three_tier_chain_crls_and_mesh_id_reject_invalid_json() {
        let too_many_certs = serde_json::json!({
            "participant_chain_base64": vec!["AQID"; MAX_CERT_CHAIN_LEN + 1],
        })
        .to_string();
        let too_many_crls = serde_json::json!({
            "owner_ca_crls_base64": vec!["AQID"; MAX_CRLS + 1],
        })
        .to_string();
        let cases: Vec<(&str, &str)> = vec![
            (
                r#"{"participant_chain_base64": "AQID"}"#,
                "participant_chain_base64",
            ),
            (r#"{"participant_chain_base64": []}"#, "participant_chain_base64"),
            (
                r#"{"participant_chain_base64": [123]}"#,
                "participant_chain_base64",
            ),
            (
                r#"{"participant_chain_base64": ["!!!"]}"#,
                "participant_chain_base64",
            ),
            (too_many_certs.as_str(), "participant_chain_base64"),
            (r#"{"owner_ca_crls_base64": "AQID"}"#, "owner_ca_crls_base64"),
            (r#"{"owner_ca_crls_base64": [true]}"#, "owner_ca_crls_base64"),
            (r#"{"owner_ca_crls_base64": ["!!!"]}"#, "owner_ca_crls_base64"),
            (too_many_crls.as_str(), "owner_ca_crls_base64"),
            (r#"{"mesh_id_hex": "abcd"}"#, "mesh_id_hex"),
            (
                r#"{"mesh_id_hex": "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}"#,
                "mesh_id_hex",
            ),
        ];
        for (raw, expected_field) in cases {
            let err = TunnelOptions::from_json(raw).unwrap_err();
            assert!(
                matches!(err, OptionsError::InvalidField { field, .. } if field == expected_field),
                "case {raw}: expected InvalidField({expected_field}), got {err:?}"
            );
        }
    }
}
