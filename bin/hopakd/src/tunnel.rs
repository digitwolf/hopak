//! Persistent and CLI-overridable tunnel backend, protocol support, and PQC certificate settings
//! (`designs/quinn-pqc-backend.md`).
//!
//! When `<state_dir>/settings` exists, [`TunnelSettings::resolve`] reads the chosen active backend
//! (`kernel` or `quinn`), supported communication protocols (`wireguard`, `quinn`, or `both`), dedicated
//! QUIC UDP port (`quic_port`, default `51822`), certificate mode (`self-issued` or `owner-ca`),
//! post-quantum KEM/signature algorithms, and optional DER certificate paths before the Tokio runtime
//! starts. Command-line flags on `hopakd` override individual fields on top of the file.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use hopak_core::defense::DefenseSettingError;
use hopak_core::{
    BackendKind, CertMode, CongestionKind, DEFAULT_GW_QUIC_PORT, DEFAULT_QUIC_PORT,
    DEFAULT_TCP_FALLBACK_PORT, DEFAULT_TCP_FALLBACK_SNI, PqKem, PqSig, SupportedProtocols, TcpFallbackMode,
    TunnelSettingError,
};
use hopak_pki::{DEFAULT_CUSTOM_ROOTS_DIR, TrustPolicy, decode_pem_cert_chain_or_der, extract_leaf_claims};
use hopak_proto::{MeshId, PosturePolicy, format_min_os_specs, parse_min_os_specs, parse_rot_list};

use crate::defense::{DefenseOverrides, DefenseSettings, parse_allow_list, resolve_defense_settings};
use crate::error::StateError;
use crate::files::{self, Bounded};
use crate::state::{JoinAnchor, LocalAnchor, StateDir};

/// File name inside `<state_dir>` holding persistent tunnel settings.
pub const SETTINGS_FILE: &str = "settings";
/// Maximum size of `<state_dir>/settings` in bytes.
const MAX_SETTINGS_LEN: usize = 16 * 1024;
/// Maximum size of an X.509 DER certificate file (`ML-DSA-87` certs are ~7.5 KiB; 32 KiB bounds
/// hostile input).
const MAX_CERT_DER_LEN: usize = 32 * 1024;

/// Shorthand for a whole Security Posture Verification policy, set with `--spv-preset` or
/// `spv_preset = ...` in `<state_dir>/settings` (DESIGN.md section 10.4, row 177).
///
/// A preset replaces the policy as a whole; the fine-grained `spv_*` keys then apply on top of it,
/// so `spv_preset = cnsa2-strict` with `spv_min_os = linux>=6.6` keeps hardware attestation and adds
/// the OS floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpvPreset {
    /// Accept any certificate-authenticated peer, hardware-backed or not (the default).
    Permissive,
    /// Require every peer to report a hardware Root of Trust (`TPM 2.0`, Secure Enclave, `StrongBox`,
    /// Android TEE, or HSM).
    HardwareRot,
    /// Require a hardware Root of Trust and a hardware-attested posture from every peer.
    Cnsa2Strict,
}

impl SpvPreset {
    /// The canonical setting value (`permissive`, `hardware-rot`, `cnsa2-strict`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Permissive => "permissive",
            Self::HardwareRot => "hardware-rot",
            Self::Cnsa2Strict => "cnsa2-strict",
        }
    }

    /// The policy this preset stands for.
    pub fn policy(self) -> PosturePolicy {
        match self {
            Self::Permissive => PosturePolicy::permissive(),
            Self::HardwareRot => PosturePolicy::require_hardware_rot(),
            Self::Cnsa2Strict => PosturePolicy::strict_hardware_attested(),
        }
    }
}

impl std::fmt::Display for SpvPreset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for SpvPreset {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text.trim() {
            "permissive" => Ok(Self::Permissive),
            "hardware-rot" => Ok(Self::HardwareRot),
            "cnsa2-strict" => Ok(Self::Cnsa2Strict),
            other => Err(format!(
                "invalid spv preset `{other}` (expected permissive, hardware-rot, or cnsa2-strict)"
            )),
        }
    }
}

/// Returns the tunnel backend protocols compiled into this binary via Cargo features
/// (`backend-kernel` and/or `backend-quinn`).
pub const fn compiled_backends() -> SupportedProtocols {
    match (cfg!(feature = "backend-kernel"), cfg!(feature = "backend-quinn")) {
        (true, false) => SupportedProtocols::WireGuard,
        (false, true) => SupportedProtocols::Quinn,
        // `(false, false)` is rejected at compile time in `lib.rs`.
        (true, true) | (false, false) => SupportedProtocols::Both,
    }
}

/// Returns the default active mesh tunnel backend for this binary's compiled feature set.
///
/// Post-quantum QUIC + X.509 mTLS (`BackendKind::Quinn`) is the primary default whenever
/// `backend-quinn` is compiled in; in-kernel WireGuard (`BackendKind::Kernel`) is the fallback.
pub const fn default_backend() -> BackendKind {
    if cfg!(feature = "backend-quinn") {
        BackendKind::Quinn
    } else {
        BackendKind::Kernel
    }
}

/// Active tunnel backend, protocol-support declaration, dedicated QUIC UDP port, and post-quantum
/// certificate settings for `hpk0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSettings {
    /// Which tunnel adapter drives `hpk0` (`kernel` or `quinn`).
    pub backend: BackendKind,
    /// Which tunnel adapter drives `hpk-gw0` spoke gateway (`kernel` or `quinn`).
    pub gw_backend: BackendKind,
    /// Which tunnel protocols this hub or device declares it supports (`wireguard`, `quinn`, or `both`).
    pub protocols: SupportedProtocols,
    /// Dedicated UDP port bound by `QuinnBackend` on `hpk0` (`51822` by default, separate from `wg_port = 51821`).
    pub quic_port: u16,
    /// Dedicated UDP port bound by `QuinnBackend` on `hpk-gw0` (`51823` by default, separate from `gw_port = 51820`).
    pub gw_quic_port: u16,
    /// Participant X.509 certificate mode (`self-issued` or `owner-ca`).
    pub cert_mode: CertMode,
    /// Post-quantum TLS 1.3 key-exchange group (`mlkem1024` or `x25519-mlkem768`).
    pub pq_kem: PqKem,
    /// Post-quantum X.509 & TLS 1.3 signature algorithm (`mldsa87` or `mldsa65`).
    pub pq_sig: PqSig,
    /// Outer QUIC congestion controller (`unconstrained` or `bbr`).
    pub congestion: CongestionKind,
    /// DER-encoded Owner Root CA certificate (`owner-ca` mode, optional when chaining to
    /// compiled-in `OFFICIAL_ROOT_CAS` or `ca_trust`).
    pub owner_ca_cert_der: Option<Vec<u8>>,
    /// DER-encoded participant leaf certificate signed by the Owner CA (`owner-ca` mode).
    pub participant_cert_der: Option<Vec<u8>>,
    /// Ordered DER certificate chain `[leaf_der, intermediate_der, ...]` loaded from PEM/DER.
    pub participant_chain_der: Vec<Vec<u8>>,
    /// Multi-root CA trust policy (`official-only` by default; `official+custom` or `custom-only`
    /// when opted in).
    pub ca_trust: TrustPolicy,
    /// Adaptive UDP port defense firewall settings (`designs/udp-port-defense-firewall.md` §3.3).
    pub defense: DefenseSettings,
    /// Automatic UDP-to-TCP/443 TLS 1.3 fallback policy (`auto`, `off`, or `force`).
    pub tcp_fallback: TcpFallbackMode,
    /// Remote dial and local listen port for TCP/443 fallback (`443` by default).
    pub tcp_fallback_port: u16,
    /// Explicit TCP/443 listener toggle (`None` = auto best-effort on `hpk0`, `Some(true)` =
    /// mandatory bind on `hpk0`, `Some(false)` = outbound client fallback only).
    pub tcp_fallback_listen: Option<bool>,
    /// TLS SNI and HTTP `Host` header presented on TCP/443 fallback connections.
    pub tcp_fallback_sni: String,
    /// Per-participant Security Posture Verification (SPV) and certificate-`AuthZ` preferences
    /// enforced when peers connect to this hub (`DESIGN.md` section 10.4).
    pub posture_policy: PosturePolicy,
    /// Anchored mesh identifier enforcing cross-mesh `NameConstraints` and `urn:hopak:mesh:`
    /// binding on `OwnerCa` TLS 1.3 handshakes when known from `anchor`, `join`, or the local leaf.
    pub mesh_id: Option<MeshId>,
}

impl Default for TunnelSettings {
    fn default() -> Self {
        Self {
            backend: default_backend(),
            gw_backend: default_backend(),
            protocols: compiled_backends(),
            quic_port: DEFAULT_QUIC_PORT,
            gw_quic_port: DEFAULT_GW_QUIC_PORT,
            cert_mode: CertMode::SelfIssued,
            pq_kem: PqKem::MlKem1024,
            pq_sig: PqSig::MlDsa87,
            congestion: CongestionKind::Unconstrained,
            owner_ca_cert_der: None,
            participant_cert_der: None,
            participant_chain_der: Vec::new(),
            ca_trust: TrustPolicy::OfficialOnly,
            defense: DefenseSettings::default(),
            tcp_fallback: TcpFallbackMode::Auto,
            tcp_fallback_port: DEFAULT_TCP_FALLBACK_PORT,
            tcp_fallback_listen: None,
            tcp_fallback_sni: DEFAULT_TCP_FALLBACK_SNI.to_owned(),
            posture_policy: PosturePolicy::permissive(),
            mesh_id: None,
        }
    }
}

/// Optional overrides supplied from the command line or a settings file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelOverrides {
    /// Override for the active mesh tunnel backend (`hpk0`).
    pub backend: Option<BackendKind>,
    /// Override for the active spoke-gateway tunnel backend (`hpk-gw0`).
    pub gw_backend: Option<BackendKind>,
    /// Override for the supported protocols (`wireguard`, `quinn`, or `both`).
    pub protocols: Option<SupportedProtocols>,
    /// Override for the dedicated mesh QUIC UDP port (`1..=65535`).
    pub quic_port: Option<u16>,
    /// Override for the dedicated spoke-gateway QUIC UDP port (`1..=65535`).
    pub gw_quic_port: Option<u16>,
    /// Override for the X.509 certificate mode (`self-issued` or `owner-ca`).
    pub cert_mode: Option<CertMode>,
    /// Override for the TLS 1.3 post-quantum KEM group.
    pub pq_kem: Option<PqKem>,
    /// Override for the X.509 and TLS 1.3 `ML-DSA` signature algorithm.
    pub pq_sig: Option<PqSig>,
    /// Override for the outer QUIC congestion controller.
    pub congestion: Option<CongestionKind>,
    /// Path to the DER/PEM Owner Root CA certificate (`owner-ca` mode, optional with official roots).
    pub owner_ca_cert: Option<PathBuf>,
    /// Path to this node's DER or multi-cert PEM participant chain (`owner-ca` mode).
    pub participant_cert: Option<PathBuf>,
    /// Override for Root CA trust policy (`official-only`, `official+custom`, or `custom-only`).
    pub ca_trust: Option<String>,
    /// Directory containing guarded custom Root CA `.crt`/`.pem` files (`/etc/hopak/trusted-roots.d`).
    pub trusted_roots_dir: Option<PathBuf>,
    /// Overrides for adaptive UDP port defense settings.
    pub defense: DefenseOverrides,
    /// Override for the TCP/443 fallback mode (`auto`, `off`, or `force`).
    pub tcp_fallback: Option<TcpFallbackMode>,
    /// Override for the TCP/443 fallback port (`1..=65535`).
    pub tcp_fallback_port: Option<u16>,
    /// Override for enabling or disabling the inbound TCP/443 fallback listener.
    pub tcp_fallback_listen: Option<bool>,
    /// Override for the TLS SNI / HTTP `Host` header on TCP/443 fallback connections.
    pub tcp_fallback_sni: Option<String>,
    /// Override replacing the whole SPV policy with a preset before the fine-grained `spv_*` fields
    /// below apply (`permissive`, `hardware-rot`, or `cnsa2-strict`).
    pub spv_preset: Option<SpvPreset>,
    /// Override requiring connecting peers to have a hardware Root of Trust (`true` or `false`).
    pub spv_require_hardware_rot: Option<bool>,
    /// Override requiring connecting peers to carry hardware-attested SPV posture (`true` or `false`).
    pub spv_require_attestation: Option<bool>,
    /// Override restricting accepted peer Hardware `RoT` kinds (comma-separated, e.g. `tpm2,secure-enclave`).
    pub spv_allowed_rots: Option<String>,
    /// Override setting minimum OS versions per family (e.g. `ios>=18.0,android>=14,linux>=6.6`).
    pub spv_min_os: Option<String>,
}

impl TunnelSettings {
    /// Returns `true` if `OwnerCa` participant chain or root + leaf DER material has been loaded.
    pub const fn owner_ca_configured(&self) -> bool {
        !self.participant_chain_der.is_empty()
            || (self.owner_ca_cert_der.is_some() && self.participant_cert_der.is_some())
    }

    /// Converts into [`hopak_quinn::QuinnSettings`] for `device` when compiled with `backend-quinn`.
    ///
    /// Only the mesh device (`DeviceId::Mesh`) binds the inbound TCP/443 fallback listener so
    /// dual-device hubs (`hpk0` + `hpk-gw0`) never collide on the same TCP port.
    #[cfg(feature = "backend-quinn")]
    pub fn to_quinn_settings(&self, device: hopak_core::DeviceId) -> hopak_quinn::QuinnSettings {
        let owner_ca = match (&self.owner_ca_cert_der, &self.participant_cert_der) {
            (Some(root), Some(leaf)) => Some(hopak_quinn::OwnerCaMaterial {
                root_ca_cert_der: root.clone(),
                participant_cert_der: leaf.clone(),
            }),
            _ => None,
        };
        let (listen_port, listen_best_effort) =
            if device == hopak_core::DeviceId::Mesh && self.tcp_fallback.is_enabled() {
                match self.tcp_fallback_listen {
                    Some(true) => (Some(self.tcp_fallback_port), false),
                    Some(false) => (None, false),
                    None => (Some(self.tcp_fallback_port), true),
                }
            } else {
                (None, false)
            };
        let require_three_tier = self.participant_chain_der.len() >= 2 || self.owner_ca_cert_der.is_none();
        let mesh_id = self.mesh_id.or_else(|| {
            self.participant_chain_der
                .first()
                .or(self.participant_cert_der.as_ref())
                .and_then(|leaf| extract_leaf_claims(leaf).ok())
                .and_then(|claims| claims.mesh_id)
        });
        hopak_quinn::QuinnSettings {
            cert_mode: self.cert_mode,
            pq_kem: self.pq_kem,
            pq_sig: self.pq_sig,
            congestion: self.congestion,
            owner_ca,
            participant_chain_der: self.participant_chain_der.clone(),
            ca_trust: self.ca_trust.clone(),
            mesh_id,
            require_three_tier,
            posture_policy: self.posture_policy.clone(),
            local_posture: Some(hopak_keystore::detect_local_security_posture(1)),
            tcp_fallback: hopak_quinn::TcpFallbackSettings {
                mode: self.tcp_fallback,
                port: self.tcp_fallback_port,
                listen_port,
                listen_best_effort,
                sni: self.tcp_fallback_sni.clone(),
                ..hopak_quinn::TcpFallbackSettings::default()
            },
            ..hopak_quinn::QuinnSettings::default()
        }
    }

    /// Reads `<state_dir>/settings` if present, applies `cli` overrides, validates against this binary's
    /// compiled backend features and protocol declarations, and loads DER certificate files when
    /// [`CertMode::OwnerCa`] is selected with [`BackendKind::Quinn`].
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] if the settings file or certificate files cannot be read or fail validation.
    pub fn resolve(dir: &StateDir, cli: &TunnelOverrides) -> Result<Self, StateError> {
        let settings_path = dir.root().join(SETTINGS_FILE);
        let from_disk = load_overrides_file(&settings_path)?;
        let defense = resolve_defense_settings(&from_disk.defense, &cli.defense).map_err(|err| {
            StateError::SettingsSyntax {
                path: settings_path.clone(),
                line: 0,
                detail: err.to_string(),
            }
        })?;
        let merged = merge_overrides(from_disk, cli);

        let mut out = Self {
            defense,
            ..Self::default()
        };
        apply_merged_overrides(&mut out, &merged, &settings_path)?;
        validate_backends_and_protocols(&out, &settings_path)?;
        load_owner_ca_material(&mut out, &merged, &settings_path)?;
        out.mesh_id = LocalAnchor::load(dir)
            .ok()
            .flatten()
            .map(|a| a.mesh)
            .or_else(|| JoinAnchor::load(dir).ok().flatten().map(|j| j.mesh))
            .or_else(|| {
                out.participant_chain_der
                    .first()
                    .or(out.participant_cert_der.as_ref())
                    .and_then(|leaf| extract_leaf_claims(leaf).ok())
                    .and_then(|claims| claims.mesh_id)
            });
        Ok(out)
    }

    /// Formats a persistent `<state_dir>/settings` file for `self` and optional `OwnerCa` certificate paths.
    pub fn to_text(&self, cert_paths: Option<(&Path, &Path)>) -> String {
        let mut text = String::new();
        let _infallible = writeln!(text, "# hopak tunnel settings");
        let _infallible = writeln!(text, "backend = {}", self.backend);
        let _infallible = writeln!(text, "gw_backend = {}", self.gw_backend);
        let _infallible = writeln!(text, "protocols = {}", self.protocols);
        let _infallible = writeln!(text, "quic_port = {}", self.quic_port);
        let _infallible = writeln!(text, "gw_quic_port = {}", self.gw_quic_port);
        let _infallible = writeln!(text, "cert_mode = {}", self.cert_mode);
        let _infallible = writeln!(text, "pq_kem = {}", self.pq_kem);
        let _infallible = writeln!(text, "pq_sig = {}", self.pq_sig);
        let _infallible = writeln!(text, "congestion = {}", self.congestion);
        if self.ca_trust != TrustPolicy::OfficialOnly {
            let _infallible = writeln!(text, "ca_trust = {}", self.ca_trust.mode_name());
            if let TrustPolicy::OfficialPlusCustom { dir, .. } | TrustPolicy::CustomOnly { dir, .. } =
                &self.ca_trust
                && dir != Path::new(DEFAULT_CUSTOM_ROOTS_DIR)
            {
                let _infallible = writeln!(text, "trusted_roots_dir = {}", dir.display());
            }
        }
        if let Some((ca, leaf)) = cert_paths {
            let _infallible = writeln!(text, "owner_ca_cert = {}", ca.display());
            let _infallible = writeln!(text, "participant_cert = {}", leaf.display());
        }
        let _infallible = writeln!(text, "defense = {}", self.defense.mode);
        let _infallible = writeln!(text, "defense_notrack = {}", self.defense.notrack);
        let _infallible = writeln!(text, "defense_allow_lan = {}", self.defense.allow_lan);
        if !self.defense.allow.is_empty() {
            let joined: Vec<String> = self.defense.allow.iter().map(ToString::to_string).collect();
            let _infallible = writeln!(text, "defense_allow = {}", joined.join(", "));
        }
        let _infallible = writeln!(text, "defense_ban_ttl_s = {}", self.defense.ban_ttl_s);
        if self.posture_policy.require_hardware_rot {
            let _infallible = writeln!(text, "spv_require_hardware_rot = true");
        }
        if self.posture_policy.require_hardware_attestation {
            let _infallible = writeln!(text, "spv_require_attestation = true");
        }
        if let Some(rots) = &self.posture_policy.allowed_rots {
            let joined: Vec<&str> = rots.iter().map(|r| r.as_str()).collect();
            let _infallible = writeln!(text, "spv_allowed_rots = {}", joined.join(","));
        }
        if !self.posture_policy.min_os_versions.is_empty() {
            let _infallible = writeln!(
                text,
                "spv_min_os = {}",
                format_min_os_specs(&self.posture_policy.min_os_versions)
            );
        }
        let _infallible = writeln!(text, "defense_ban_threshold = {}", self.defense.ban_threshold);
        let _infallible = writeln!(text, "defense_flood_sources = {}", self.defense.flood_sources);
        let _infallible = writeln!(text, "tcp_fallback = {}", self.tcp_fallback);
        let _infallible = writeln!(text, "tcp_fallback_port = {}", self.tcp_fallback_port);
        if let Some(listen) = self.tcp_fallback_listen {
            let _infallible = writeln!(text, "tcp_fallback_listen = {listen}");
        }
        let _infallible = writeln!(text, "tcp_fallback_sni = {}", self.tcp_fallback_sni);
        text
    }

    /// Crash-consistently writes `<state_dir>/settings` with mode `0600`.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if writing, syncing, or renaming fails.
    pub fn store(&self, dir: &StateDir, cert_paths: Option<(&Path, &Path)>) -> Result<(), StateError> {
        let path = dir.root().join(SETTINGS_FILE);
        let rendered = self.to_text(cert_paths);
        files::write_atomic(&path, rendered.as_bytes()).map_err(|source| StateError::Io {
            action: "writing",
            path,
            source,
        })
    }

    /// Reads any existing `owner_ca_cert` and `participant_cert` paths configured in `<state_dir>/settings`
    /// so callers updating non-path settings (such as `hopak-web`) preserve local operator certificate paths.
    pub fn read_cert_paths(dir: &StateDir) -> (Option<PathBuf>, Option<PathBuf>) {
        let settings_path = dir.root().join(SETTINGS_FILE);
        match load_overrides_file(&settings_path) {
            Ok(ov) => (ov.owner_ca_cert, ov.participant_cert),
            Err(_) => (None, None),
        }
    }
}

fn merge_overrides(base: TunnelOverrides, high: &TunnelOverrides) -> TunnelOverrides {
    TunnelOverrides {
        backend: high.backend.or(base.backend),
        gw_backend: high.gw_backend.or(base.gw_backend),
        protocols: high.protocols.or(base.protocols),
        quic_port: high.quic_port.or(base.quic_port),
        gw_quic_port: high.gw_quic_port.or(base.gw_quic_port),
        cert_mode: high.cert_mode.or(base.cert_mode),
        pq_kem: high.pq_kem.or(base.pq_kem),
        pq_sig: high.pq_sig.or(base.pq_sig),
        congestion: high.congestion.or(base.congestion),
        owner_ca_cert: high.owner_ca_cert.clone().or(base.owner_ca_cert),
        participant_cert: high.participant_cert.clone().or(base.participant_cert),
        ca_trust: high.ca_trust.clone().or(base.ca_trust),
        trusted_roots_dir: high.trusted_roots_dir.clone().or(base.trusted_roots_dir),
        defense: high.defense.clone(),
        tcp_fallback: high.tcp_fallback.or(base.tcp_fallback),
        tcp_fallback_port: high.tcp_fallback_port.or(base.tcp_fallback_port),
        tcp_fallback_listen: high.tcp_fallback_listen.or(base.tcp_fallback_listen),
        tcp_fallback_sni: high.tcp_fallback_sni.clone().or(base.tcp_fallback_sni),
        spv_preset: high.spv_preset.or(base.spv_preset),
        spv_require_hardware_rot: high.spv_require_hardware_rot.or(base.spv_require_hardware_rot),
        spv_require_attestation: high.spv_require_attestation.or(base.spv_require_attestation),
        spv_allowed_rots: high.spv_allowed_rots.clone().or(base.spv_allowed_rots),
        spv_min_os: high.spv_min_os.clone().or(base.spv_min_os),
    }
}

fn apply_merged_overrides(
    out: &mut TunnelSettings,
    merged: &TunnelOverrides,
    settings_path: &Path,
) -> Result<(), StateError> {
    if let Some(backend) = merged.backend {
        out.backend = backend;
    }
    if let Some(gw_backend) = merged.gw_backend {
        out.gw_backend = gw_backend;
    } else if let Some(protocols) = merged.protocols
        && !protocols.supports(out.gw_backend)
    {
        out.gw_backend = out.backend;
    }
    if let Some(protocols) = merged.protocols {
        out.protocols = protocols;
    }
    if let Some(quic_port) = merged.quic_port {
        if quic_port == 0 {
            return Err(StateError::SettingsSyntax {
                path: settings_path.to_owned(),
                line: 0,
                detail: "quic_port must be between 1 and 65535".to_owned(),
            });
        }
        out.quic_port = quic_port;
    }
    if let Some(gw_quic_port) = merged.gw_quic_port {
        if gw_quic_port == 0 {
            return Err(StateError::SettingsSyntax {
                path: settings_path.to_owned(),
                line: 0,
                detail: "gw_quic_port must be between 1 and 65535".to_owned(),
            });
        }
        out.gw_quic_port = gw_quic_port;
    }
    if let Some(mode) = merged.cert_mode {
        out.cert_mode = mode;
    }
    if let Some(kem) = merged.pq_kem {
        out.pq_kem = kem;
    }
    if let Some(sig) = merged.pq_sig {
        out.pq_sig = sig;
    }
    if let Some(cc) = merged.congestion {
        out.congestion = cc;
    }
    if let Some(mode) = merged.tcp_fallback {
        out.tcp_fallback = mode;
    }
    if let Some(port) = merged.tcp_fallback_port {
        if port == 0 {
            return Err(StateError::SettingsSyntax {
                path: settings_path.to_owned(),
                line: 0,
                detail: "tcp_fallback_port must be between 1 and 65535".to_owned(),
            });
        }
        out.tcp_fallback_port = port;
    }
    if let Some(listen) = merged.tcp_fallback_listen {
        out.tcp_fallback_listen = Some(listen);
    }
    if let Some(sni) = &merged.tcp_fallback_sni {
        if sni.is_empty() || sni.len() > 253 || !sni.is_ascii() {
            return Err(StateError::SettingsSyntax {
                path: settings_path.to_owned(),
                line: 0,
                detail: "tcp_fallback_sni must be a non-empty ASCII hostname (<= 253 chars)".to_owned(),
            });
        }
        out.tcp_fallback_sni.clone_from(sni);
    }
    apply_spv_overrides(&mut out.posture_policy, merged, settings_path)?;
    Ok(())
}

fn apply_spv_overrides(
    policy: &mut PosturePolicy,
    merged: &TunnelOverrides,
    settings_path: &Path,
) -> Result<(), StateError> {
    if let Some(preset) = merged.spv_preset {
        *policy = preset.policy();
    }
    if let Some(req) = merged.spv_require_hardware_rot {
        policy.require_hardware_rot = req;
        if req {
            policy.require_posture_claims = true;
        }
    }
    if let Some(req) = merged.spv_require_attestation {
        policy.require_hardware_attestation = req;
        if req {
            policy.require_posture_claims = true;
        }
    }
    if let Some(raw_rots) = &merged.spv_allowed_rots {
        let rots = parse_rot_list(raw_rots).map_err(|err| StateError::SettingsSyntax {
            path: settings_path.to_owned(),
            line: 0,
            detail: err.to_string(),
        })?;
        policy.allowed_rots = Some(rots);
        policy.require_posture_claims = true;
    }
    if let Some(raw_os) = &merged.spv_min_os {
        let specs = parse_min_os_specs(raw_os).map_err(|err| StateError::SettingsSyntax {
            path: settings_path.to_owned(),
            line: 0,
            detail: err.to_string(),
        })?;
        policy.min_os_versions = specs;
        if !policy.min_os_versions.is_empty() {
            policy.require_posture_claims = true;
        }
    }
    Ok(())
}

fn validate_backends_and_protocols(out: &TunnelSettings, settings_path: &Path) -> Result<(), StateError> {
    let compiled = compiled_backends();
    if !compiled.supports(out.backend) {
        return Err(StateError::SettingsSyntax {
            path: settings_path.to_owned(),
            line: 0,
            detail: format!(
                "backend `{}` is not compiled into this binary (compiled: `{compiled}`)",
                out.backend
            ),
        });
    }
    if !compiled.supports(out.gw_backend) {
        return Err(StateError::SettingsSyntax {
            path: settings_path.to_owned(),
            line: 0,
            detail: format!(
                "gw_backend `{}` is not compiled into this binary (compiled: `{compiled}`)",
                out.gw_backend
            ),
        });
    }
    if !compiled.contains_all(out.protocols) {
        return Err(StateError::SettingsSyntax {
            path: settings_path.to_owned(),
            line: 0,
            detail: format!(
                "protocols `{}` requires a backend not compiled into this binary (compiled: `{compiled}`)",
                out.protocols
            ),
        });
    }
    if !out.protocols.supports(out.backend) {
        return Err(StateError::SettingsSyntax {
            path: settings_path.to_owned(),
            line: 0,
            detail: format!(
                "active backend `{}` is excluded by `protocols = {}`",
                out.backend, out.protocols
            ),
        });
    }
    if !out.protocols.supports(out.gw_backend) {
        return Err(StateError::SettingsSyntax {
            path: settings_path.to_owned(),
            line: 0,
            detail: format!(
                "active gw_backend `{}` is excluded by `protocols = {}`",
                out.gw_backend, out.protocols
            ),
        });
    }
    Ok(())
}

fn load_owner_ca_material(
    out: &mut TunnelSettings,
    merged: &TunnelOverrides,
    settings_path: &Path,
) -> Result<(), StateError> {
    if let Some(raw_trust) = merged.ca_trust.as_deref() {
        let dir = merged
            .trusted_roots_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CUSTOM_ROOTS_DIR));
        out.ca_trust = match raw_trust {
            "official-only" => TrustPolicy::OfficialOnly,
            "official+custom" => TrustPolicy::OfficialPlusCustom {
                dir,
                require_root_owner: true,
            },
            "custom-only" => TrustPolicy::CustomOnly {
                dir,
                require_root_owner: true,
            },
            other => {
                return Err(StateError::SettingsSyntax {
                    path: settings_path.to_owned(),
                    line: 0,
                    detail: format!(
                        "invalid ca_trust `{other}` (expected official-only, official+custom, or custom-only)"
                    ),
                });
            }
        };
    }

    let uses_quinn = out.backend == BackendKind::Quinn || out.gw_backend == BackendKind::Quinn;
    match (&merged.owner_ca_cert, &merged.participant_cert) {
        (Some(ca_path), Some(leaf_path)) => {
            let ca_chain = read_cert_chain(ca_path)?;
            let leaf_chain = read_cert_chain(leaf_path)?;
            out.owner_ca_cert_der = ca_chain.into_iter().next();
            out.participant_cert_der = leaf_chain.first().cloned();
            out.participant_chain_der = leaf_chain;
        }
        (None, Some(leaf_path)) => {
            let leaf_chain = read_cert_chain(leaf_path)?;
            out.participant_cert_der = leaf_chain.first().cloned();
            out.participant_chain_der = leaf_chain;
        }
        (Some(_ca_only), None) => {
            return Err(StateError::SettingsSyntax {
                path: settings_path.to_owned(),
                line: 0,
                detail: "both owner_ca_cert and participant_cert must be set together".to_owned(),
            });
        }
        (None, None) if uses_quinn && out.cert_mode == CertMode::OwnerCa => {
            return Err(StateError::SettingsSyntax {
                path: settings_path.to_owned(),
                line: 0,
                detail: "owner-CA mode requires root CA and participant certificate material".to_owned(),
            });
        }
        (None, None) => {}
    }
    Ok(())
}

fn load_overrides_file(path: &Path) -> Result<TunnelOverrides, StateError> {
    let content = match files::read_bounded(path, MAX_SETTINGS_LEN).map_err(|source| StateError::Io {
        action: "reading",
        path: path.to_owned(),
        source,
    })? {
        None => return Ok(TunnelOverrides::default()),
        Some(Bounded::TooLong(_)) => {
            return Err(StateError::SettingsSyntax {
                path: path.to_owned(),
                line: 1,
                detail: "settings file exceeds 16 KiB limit".to_owned(),
            });
        }
        Some(Bounded::Read(bytes)) => bytes,
    };
    let text = std::str::from_utf8(&content).map_err(|_err| StateError::SettingsSyntax {
        path: path.to_owned(),
        line: 1,
        detail: "settings file is not valid UTF-8".to_owned(),
    })?;
    parse_overrides_text(path, text)
}

fn parse_overrides_text(path: &Path, text: &str) -> Result<TunnelOverrides, StateError> {
    let mut out = TunnelOverrides::default();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            return Err(StateError::SettingsSyntax {
                path: path.to_owned(),
                line: line_no,
                detail: "expected `key = value`".to_owned(),
            });
        };
        let key = raw_key.trim();
        let val = raw_val.trim().trim_matches('"');
        let bad = |err: TunnelSettingError| StateError::SettingsSyntax {
            path: path.to_owned(),
            line: line_no,
            detail: err.to_string(),
        };
        match key {
            "backend" => out.backend = Some(val.parse().map_err(bad)?),
            "gw_backend" => out.gw_backend = Some(val.parse().map_err(bad)?),
            "protocols" => out.protocols = Some(val.parse().map_err(bad)?),
            "quic_port" => out.quic_port = Some(parse_u16_setting(path, line_no, "quic_port", val)?),
            "gw_quic_port" => out.gw_quic_port = Some(parse_u16_setting(path, line_no, "gw_quic_port", val)?),
            "cert_mode" => out.cert_mode = Some(val.parse().map_err(bad)?),
            "pq_kem" => out.pq_kem = Some(val.parse().map_err(bad)?),
            "pq_sig" => out.pq_sig = Some(val.parse().map_err(bad)?),
            "congestion" => out.congestion = Some(val.parse().map_err(bad)?),
            "owner_ca_cert" => out.owner_ca_cert = Some(PathBuf::from(val)),
            "participant_cert" => out.participant_cert = Some(PathBuf::from(val)),
            "ca_trust" => out.ca_trust = Some(val.to_owned()),
            "trusted_roots_dir" => out.trusted_roots_dir = Some(PathBuf::from(val)),
            "tcp_fallback" => out.tcp_fallback = Some(val.parse().map_err(bad)?),
            "tcp_fallback_port" => {
                out.tcp_fallback_port = Some(parse_u16_setting(path, line_no, "tcp_fallback_port", val)?);
            }
            "tcp_fallback_listen" => {
                out.tcp_fallback_listen =
                    Some(val.parse::<bool>().map_err(|_err| StateError::SettingsSyntax {
                        path: path.to_owned(),
                        line: line_no,
                        detail: format!("invalid tcp_fallback_listen `{val}` (expected true or false)"),
                    })?);
            }
            "tcp_fallback_sni" => out.tcp_fallback_sni = Some(val.to_owned()),
            "spv_preset" => {
                out.spv_preset = Some(val.parse().map_err(|detail: String| StateError::SettingsSyntax {
                    path: path.to_owned(),
                    line: line_no,
                    detail,
                })?);
            }
            "spv_require_hardware_rot" => {
                out.spv_require_hardware_rot =
                    Some(val.parse::<bool>().map_err(|_err| StateError::SettingsSyntax {
                        path: path.to_owned(),
                        line: line_no,
                        detail: format!("invalid spv_require_hardware_rot `{val}` (expected true or false)"),
                    })?);
            }
            "spv_require_attestation" => {
                out.spv_require_attestation =
                    Some(val.parse::<bool>().map_err(|_err| StateError::SettingsSyntax {
                        path: path.to_owned(),
                        line: line_no,
                        detail: format!("invalid spv_require_attestation `{val}` (expected true or false)"),
                    })?);
            }
            "spv_allowed_rots" => out.spv_allowed_rots = Some(val.to_owned()),
            "spv_min_os" => out.spv_min_os = Some(val.to_owned()),
            other => {
                if !parse_defense_key(path, line_no, other, val, &mut out.defense)? {
                    return Err(StateError::SettingsSyntax {
                        path: path.to_owned(),
                        line: line_no,
                        detail: format!("unknown setting key `{other}`"),
                    });
                }
            }
        }
    }
    Ok(out)
}

fn parse_u16_setting(path: &Path, line: usize, key: &str, val: &str) -> Result<u16, StateError> {
    val.parse().map_err(|_err| StateError::SettingsSyntax {
        path: path.to_owned(),
        line,
        detail: format!("invalid {key} `{val}`"),
    })
}

fn parse_u32_setting(path: &Path, line: usize, key: &str, val: &str) -> Result<u32, StateError> {
    val.parse().map_err(|_err| StateError::SettingsSyntax {
        path: path.to_owned(),
        line,
        detail: format!("invalid {key} `{val}`"),
    })
}

fn parse_defense_key(
    path: &Path,
    line: usize,
    key: &str,
    val: &str,
    out: &mut DefenseOverrides,
) -> Result<bool, StateError> {
    let bad_defense = |err: DefenseSettingError| StateError::SettingsSyntax {
        path: path.to_owned(),
        line,
        detail: err.to_string(),
    };
    match key {
        "defense" => out.mode = Some(val.parse().map_err(bad_defense)?),
        "defense_notrack" => out.notrack = Some(val.parse().map_err(bad_defense)?),
        "defense_allow_lan" => {
            let allow_lan: bool = val.parse().map_err(|_err| StateError::SettingsSyntax {
                path: path.to_owned(),
                line,
                detail: format!("invalid defense_allow_lan `{val}` (expected true or false)"),
            })?;
            out.allow_lan = Some(allow_lan);
        }
        "defense_allow" => {
            let parsed = parse_allow_list(val).map_err(|err| StateError::SettingsSyntax {
                path: path.to_owned(),
                line,
                detail: err.to_string(),
            })?;
            out.allow.extend(parsed);
        }
        "defense_ban_ttl_s" => out.ban_ttl_s = Some(parse_u32_setting(path, line, key, val)?),
        "defense_ban_threshold" => out.ban_threshold = Some(parse_u32_setting(path, line, key, val)?),
        "defense_flood_sources" => out.flood_sources = Some(parse_u32_setting(path, line, key, val)?),
        _ => return Ok(false),
    }
    Ok(true)
}

fn read_cert_chain(path: &Path) -> Result<Vec<Vec<u8>>, StateError> {
    let raw = match files::read_bounded(path, MAX_CERT_DER_LEN * 2).map_err(|source| StateError::Io {
        action: "reading",
        path: path.to_owned(),
        source,
    })? {
        None => {
            return Err(StateError::Io {
                action: "reading",
                path: path.to_owned(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "certificate PEM/DER file not found",
                ),
            });
        }
        Some(Bounded::TooLong(_)) => {
            return Err(StateError::SettingsSyntax {
                path: path.to_owned(),
                line: 0,
                detail: "certificate PEM/DER exceeds 64 KiB limit".to_owned(),
            });
        }
        Some(Bounded::Read(bytes)) if bytes.is_empty() => {
            return Err(StateError::SettingsSyntax {
                path: path.to_owned(),
                line: 0,
                detail: "certificate PEM/DER file is empty".to_owned(),
            });
        }
        Some(Bounded::Read(bytes)) => bytes,
    };
    decode_pem_cert_chain_or_der(&raw).map_err(|err| StateError::SettingsSyntax {
        path: path.to_owned(),
        line: 0,
        detail: format!("invalid certificate PEM/DER: {err}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_roundtrip_and_cli_precedence() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = StateDir::new(tmp.path());
        dir.ensure().expect("ensure dir");

        // Default matches this build's compiled features (QUIC PQC primary, WireGuard fallback).
        let def = TunnelSettings::resolve(&dir, &TunnelOverrides::default()).expect("default");
        assert_eq!(def.backend, default_backend());
        #[cfg(feature = "backend-quinn")]
        {
            assert_eq!(def.backend, BackendKind::Quinn);
            assert_eq!(def.gw_backend, BackendKind::Quinn);
        }
        assert_eq!(def.protocols, compiled_backends());
        assert_eq!(def.quic_port, DEFAULT_QUIC_PORT);
        assert_eq!(def.cert_mode, CertMode::SelfIssued);

        #[cfg(feature = "backend-quinn")]
        {
            let custom = TunnelSettings {
                backend: BackendKind::Quinn,
                gw_backend: BackendKind::Quinn,
                protocols: compiled_backends(),
                quic_port: 51_833,
                gw_quic_port: 51_834,
                cert_mode: CertMode::SelfIssued,
                pq_kem: PqKem::MlKem1024,
                pq_sig: PqSig::MlDsa65,
                congestion: CongestionKind::Bbr,
                owner_ca_cert_der: None,
                participant_cert_der: None,
                participant_chain_der: Vec::new(),
                ca_trust: TrustPolicy::OfficialOnly,
                defense: DefenseSettings::default(),
                tcp_fallback: TcpFallbackMode::Force,
                tcp_fallback_port: 8443,
                tcp_fallback_listen: Some(true),
                tcp_fallback_sni: "edge.example.com".to_owned(),
                posture_policy: PosturePolicy::permissive(),
                mesh_id: None,
            };
            custom.store(&dir, None).expect("store");

            let loaded = TunnelSettings::resolve(&dir, &TunnelOverrides::default()).expect("load stored");
            assert_eq!(loaded, custom);
            let q_mesh = loaded.to_quinn_settings(hopak_core::DeviceId::Mesh);
            assert_eq!(q_mesh.tcp_fallback.mode, TcpFallbackMode::Force);
            assert_eq!(q_mesh.tcp_fallback.port, 8443);
            assert_eq!(q_mesh.tcp_fallback.listen_port, Some(8443));
            assert!(!q_mesh.tcp_fallback.listen_best_effort);
            assert_eq!(q_mesh.tcp_fallback.sni, "edge.example.com");
            let q_gw = loaded.to_quinn_settings(hopak_core::DeviceId::Gateway);
            assert_eq!(q_gw.tcp_fallback.listen_port, None);

            // `owner-ca` on `quinn` without cert paths fails cleanly.
            let missing_ca = TunnelOverrides {
                backend: Some(BackendKind::Quinn),
                cert_mode: Some(CertMode::OwnerCa),
                ..TunnelOverrides::default()
            };
            let _err = TunnelSettings::resolve(&dir, &missing_ca).unwrap_err();
        }

        #[cfg(all(feature = "backend-kernel", feature = "backend-quinn"))]
        {
            // CLI override wins over on-disk value.
            let cli = TunnelOverrides {
                backend: Some(BackendKind::Kernel),
                protocols: Some(SupportedProtocols::Both),
                ..TunnelOverrides::default()
            };
            let overridden = TunnelSettings::resolve(&dir, &cli).expect("cli override");
            assert_eq!(overridden.backend, BackendKind::Kernel);
            assert_eq!(overridden.protocols, SupportedProtocols::Both);
            assert_eq!(overridden.pq_kem, PqKem::MlKem1024);

            // Reject incompatible `protocols` vs `backend`.
            let conflict = TunnelOverrides {
                backend: Some(BackendKind::Quinn),
                protocols: Some(SupportedProtocols::WireGuard),
                ..TunnelOverrides::default()
            };
            let _err = TunnelSettings::resolve(&dir, &conflict).unwrap_err();
        }

        #[cfg(not(feature = "backend-quinn"))]
        {
            let disabled = TunnelOverrides {
                backend: Some(BackendKind::Quinn),
                ..TunnelOverrides::default()
            };
            let _err = TunnelSettings::resolve(&dir, &disabled).unwrap_err();
        }

        #[cfg(not(feature = "backend-kernel"))]
        {
            let disabled = TunnelOverrides {
                backend: Some(BackendKind::Kernel),
                ..TunnelOverrides::default()
            };
            let _err = TunnelSettings::resolve(&dir, &disabled).unwrap_err();
        }
    }

    #[test]
    fn defense_settings_roundtrip_cli_override_and_validation() {
        use hopak_core::defense::{DefenseMode, NotrackPolicy};

        use crate::defense::parse_cidr;

        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = StateDir::new(tmp.path());
        dir.ensure().expect("ensure dir");

        let custom = TunnelSettings {
            defense: DefenseSettings {
                mode: DefenseMode::Monitor,
                notrack: NotrackPolicy::Always,
                allow_lan: false,
                allow: vec![
                    parse_cidr("192.0.2.0/24").expect("cidr"),
                    parse_cidr("2001:db8::/32").expect("cidr6"),
                ],
                ban_ttl_s: 120,
                ban_threshold: 45,
                flood_sources: 256,
            },
            ..TunnelSettings::default()
        };
        custom.store(&dir, None).expect("store settings");

        let loaded = TunnelSettings::resolve(&dir, &TunnelOverrides::default()).expect("reload settings");
        assert_eq!(loaded.defense, custom.defense);

        let cli = TunnelOverrides {
            defense: DefenseOverrides {
                mode: Some(DefenseMode::Off),
                notrack: Some(NotrackPolicy::Never),
                allow_lan: Some(true),
                allow: vec![parse_cidr("198.51.100.0/24").expect("cidr")],
                ban_ttl_s: Some(90),
                ..DefenseOverrides::default()
            },
            ..TunnelOverrides::default()
        };
        let merged = TunnelSettings::resolve(&dir, &cli).expect("cli override");
        assert_eq!(merged.defense.mode, DefenseMode::Off);
        assert_eq!(merged.defense.notrack, NotrackPolicy::Never);
        assert!(merged.defense.allow_lan);
        assert_eq!(merged.defense.ban_ttl_s, 90);
        assert_eq!(merged.defense.allow.len(), 3);

        // Out-of-range TTL fails validation cleanly without panicking.
        let bad_ttl = TunnelOverrides {
            defense: DefenseOverrides {
                ban_ttl_s: Some(5),
                ..DefenseOverrides::default()
            },
            ..TunnelOverrides::default()
        };
        let _err = TunnelSettings::resolve(&dir, &bad_ttl).unwrap_err();
    }

    #[test]
    fn spv_settings_parse_roundtrip_and_resolve_to_quinn() {
        use std::collections::{BTreeMap, BTreeSet};

        use hopak_proto::{HardwareRot, OsFamily, OsVersion};

        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = StateDir::new(tmp.path());
        dir.ensure().expect("ensure dir");

        // Permissive default omits all `spv_*` lines in rendered settings text.
        let default_text = TunnelSettings::default().to_text(None);
        assert!(
            !default_text.contains("spv_require_hardware_rot"),
            "{default_text}"
        );
        assert!(
            !default_text.contains("spv_require_attestation"),
            "{default_text}"
        );
        assert!(!default_text.contains("spv_allowed_rots"), "{default_text}");
        assert!(!default_text.contains("spv_min_os"), "{default_text}");

        // Write a settings file containing all four SPV keys and resolve from disk.
        let settings_path = dir.root().join(SETTINGS_FILE);
        std::fs::write(
            &settings_path,
            "\
# SPV posture settings
spv_require_hardware_rot = true
spv_require_attestation = true
spv_allowed_rots = tpm2, secure-enclave, strongbox
spv_min_os = ios>=18.2, android>=14, linux>=6.6.1
",
        )
        .expect("write settings");

        let resolved = TunnelSettings::resolve(&dir, &TunnelOverrides::default()).expect("resolve SPV");
        assert!(resolved.posture_policy.require_posture_claims);
        assert!(resolved.posture_policy.require_hardware_rot);
        assert!(resolved.posture_policy.require_hardware_attestation);
        assert_eq!(
            resolved.posture_policy.allowed_rots,
            Some(BTreeSet::from([
                HardwareRot::Tpm2,
                HardwareRot::SecureEnclave,
                HardwareRot::StrongBox,
            ]))
        );
        assert_eq!(
            resolved.posture_policy.min_os_versions,
            BTreeMap::from([
                (OsFamily::Linux, OsVersion::new(6, 6, 1)),
                (OsFamily::Ios, OsVersion::new(18, 2, 0)),
                (OsFamily::Android, OsVersion::new(14, 0, 0)),
            ])
        );

        // Round-trip via `to_text` -> `store` -> `resolve` preserves exact `posture_policy`.
        let rendered = resolved.to_text(None);
        assert!(
            rendered.contains("spv_require_hardware_rot = true\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("spv_require_attestation = true\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("spv_allowed_rots = tpm2,secure-enclave,strongbox\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("spv_min_os = linux>=6.6.1,ios>=18.2.0,android>=14.0.0\n"),
            "{rendered}"
        );
        resolved.store(&dir, None).expect("store SPV settings");
        let reloaded = TunnelSettings::resolve(&dir, &TunnelOverrides::default()).expect("reload SPV");
        assert_eq!(reloaded.posture_policy, resolved.posture_policy);

        #[cfg(feature = "backend-quinn")]
        {
            let expected_mesh = MeshId::from_bytes([0x42; 32]);
            let mut scoped = reloaded;
            scoped.mesh_id = Some(expected_mesh);

            let q_mesh = scoped.to_quinn_settings(hopak_core::DeviceId::Mesh);
            assert_eq!(q_mesh.posture_policy, scoped.posture_policy);
            assert_eq!(q_mesh.mesh_id, Some(expected_mesh));
            assert!(q_mesh.local_posture.is_some());
            assert!(q_mesh.require_three_tier);

            let q_gw = scoped.to_quinn_settings(hopak_core::DeviceId::Gateway);
            assert_eq!(q_gw.posture_policy, scoped.posture_policy);
            assert_eq!(q_gw.mesh_id, Some(expected_mesh));
            assert!(q_gw.local_posture.is_some());
            assert!(q_gw.require_three_tier);
        }
    }

    #[test]
    fn spv_settings_cli_merge_and_validation_errors() {
        use std::collections::{BTreeMap, BTreeSet};

        use hopak_proto::{HardwareRot, OsFamily, OsVersion};

        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = StateDir::new(tmp.path());
        dir.ensure().expect("ensure dir");

        let settings_path = dir.root().join(SETTINGS_FILE);
        std::fs::write(
            &settings_path,
            "\
spv_require_hardware_rot = true
spv_require_attestation = true
spv_allowed_rots = tpm2,secure-enclave
spv_min_os = ios>=18.0
",
        )
        .expect("write settings");

        // CLI overrides merge on top of on-disk SPV settings while preserving unspecified fields.
        let cli = TunnelOverrides {
            spv_require_attestation: Some(false),
            spv_allowed_rots: Some("tpm2,hsm".to_owned()),
            spv_min_os: Some("linux>=6.12.0".to_owned()),
            ..TunnelOverrides::default()
        };
        let merged = TunnelSettings::resolve(&dir, &cli).expect("merge SPV CLI overrides");
        assert!(merged.posture_policy.require_posture_claims);
        assert!(merged.posture_policy.require_hardware_rot);
        assert!(!merged.posture_policy.require_hardware_attestation);
        assert_eq!(
            merged.posture_policy.allowed_rots,
            Some(BTreeSet::from([HardwareRot::Tpm2, HardwareRot::Hsm]))
        );
        assert_eq!(
            merged.posture_policy.min_os_versions,
            BTreeMap::from([(OsFamily::Linux, OsVersion::new(6, 12, 0))])
        );

        // Malformed SPV settings fail cleanly without panicking.
        for bad_line in [
            "spv_require_hardware_rot = yes",
            "spv_require_attestation = 1",
            "spv_allowed_rots = nonexistent-chip",
            "spv_allowed_rots = ",
            "spv_min_os = ios=18.0",
            "spv_min_os = plan9>=1.0",
            "spv_min_os = ios>=abc",
        ] {
            std::fs::write(&settings_path, format!("{bad_line}\n")).expect("write bad setting");
            let res = TunnelSettings::resolve(&dir, &TunnelOverrides::default());
            assert!(
                res.is_err(),
                "expected syntax error for `{bad_line}`, got {res:?}"
            );
        }
    }

    #[test]
    fn spv_preset_parses_expands_and_combines_with_fine_grained_flags() {
        use std::collections::BTreeMap;

        use hopak_proto::{OsFamily, OsVersion};

        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = StateDir::new(tmp.path());
        dir.ensure().expect("ensure dir");
        let settings_path = dir.root().join(SETTINGS_FILE);

        assert_eq!("permissive".parse::<SpvPreset>(), Ok(SpvPreset::Permissive));
        assert_eq!("hardware-rot".parse::<SpvPreset>(), Ok(SpvPreset::HardwareRot));
        assert_eq!("cnsa2-strict".parse::<SpvPreset>(), Ok(SpvPreset::Cnsa2Strict));
        let _err = "unknown".parse::<SpvPreset>().unwrap_err();

        // File preset `hardware-rot` + fine-grained `spv_min_os` applies both cleanly.
        std::fs::write(
            &settings_path,
            "spv_preset = hardware-rot\nspv_min_os = ios>=18.0\n",
        )
        .expect("write preset");
        let hw = TunnelSettings::resolve(&dir, &TunnelOverrides::default()).expect("resolve hardware-rot");
        assert!(hw.posture_policy.require_posture_claims);
        assert!(hw.posture_policy.require_hardware_rot);
        assert!(!hw.posture_policy.require_hardware_attestation);
        assert_eq!(
            hw.posture_policy.min_os_versions,
            BTreeMap::from([(OsFamily::Ios, OsVersion::new(18, 0, 0))])
        );

        // CLI `--spv-preset cnsa2-strict` overrides file preset and enables attestation, while
        // preserving fine-grained `spv_min_os` from disk.
        let strict_cli = TunnelOverrides {
            spv_preset: Some(SpvPreset::Cnsa2Strict),
            ..TunnelOverrides::default()
        };
        let strict = TunnelSettings::resolve(&dir, &strict_cli).expect("resolve cnsa2-strict");
        assert!(strict.posture_policy.require_hardware_rot);
        assert!(strict.posture_policy.require_hardware_attestation);
        assert_eq!(
            strict.posture_policy.min_os_versions,
            BTreeMap::from([(OsFamily::Ios, OsVersion::new(18, 0, 0))])
        );

        // CLI `--spv-preset permissive` relaxes the policy while keeping explicit fine-grained flags.
        let relaxed_cli = TunnelOverrides {
            spv_preset: Some(SpvPreset::Permissive),
            spv_require_hardware_rot: Some(false),
            ..TunnelOverrides::default()
        };
        let relaxed = TunnelSettings::resolve(&dir, &relaxed_cli).expect("resolve permissive");
        assert!(!relaxed.posture_policy.require_hardware_rot);
        assert!(!relaxed.posture_policy.require_hardware_attestation);

        // Unknown `spv_preset` in settings fails cleanly.
        std::fs::write(&settings_path, "spv_preset = ultra-mega\n").expect("write bad preset");
        let _err = TunnelSettings::resolve(&dir, &TunnelOverrides::default()).unwrap_err();
    }
}
