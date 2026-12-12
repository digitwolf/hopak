//! Security Posture Verification (SPV), Hardware Root of Trust (`RoT`), and certificate-bound
//! authorization (`CertRole`) types (`DESIGN.md` sections 3.6 and 10.4).
//!
//! Every operational node in Hopak reports its OS version and Hardware Root of Trust inside its
//! Issuing-CA-signed Tier-2 leaf certificate (and live peer posture reports). Each participant
//! evaluates incoming peers against its own local [`PosturePolicy`] so strict nodes can require
//! hardware-backed keys (`TPM 2.0`, Apple Secure Enclave, Android StrongBox/TEE, or HSM) and
//! minimum OS versions while other participants may allow software-backed keys.
//!
//! This module is pure sans-IO (Ring 0): deterministic `BTreeSet`/`BTreeMap` collections, bounded
//! string parsers, and zero production panics.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use thiserror::Error;

/// Maximum UTF-8 byte length of an optional OS detail label carried in [`OsPosture`].
pub const MAX_OS_DETAIL_LEN: usize = 48;

/// Maximum UTF-8 byte length of a parsed posture token or policy specifier.
const MAX_POSTURE_TOKEN_LEN: usize = 96;

/// Error raised while parsing an SPV posture, hardware `RoT`, OS version, or role identifier.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid {what}: {reason}")]
pub struct PostureParseError {
    /// Which SPV field failed validation.
    pub what: &'static str,
    /// Human-readable validation failure reason.
    pub reason: &'static str,
}

const _: () = {
    const fn assert_error_bounds<E: std::error::Error + Send + Sync + 'static>() {}
    assert_error_bounds::<PostureParseError>();
    assert!(
        std::mem::size_of::<PostureParseError>() <= 64,
        "PostureParseError must stay compact"
    );
};

/// Operational role authorized inside a Tier-2 leaf certificate (`urn:hopak:role:<role>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CertRole {
    /// Mesh hub daemon (`hopakd`) participating in peer-to-peer routing.
    Hub,
    /// Mobile or laptop spoke client (`iOS` / `Android` / desktop).
    Spoke,
    /// Hub authorized to terminate spoke gateway traffic (`hpk-gw0`).
    Gateway,
    /// Hub authorized to act as an internet exit node.
    Exit,
    /// Hub authorized to relay encrypted traffic between `NATed` peers.
    Relay,
    /// Control-plane authority leaf authorized to sign Rosters and Policies.
    Authority,
    /// Authenticated human/CLI administrator (`hopak-web` mTLS / MCP).
    Admin,
    /// TLS server identity (`hopak-web` HTTPS server leaf).
    Server,
}

impl CertRole {
    /// Canonical lowercase role token encoded in `urn:hopak:role:<role>`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hub => "hub",
            Self::Spoke => "spoke",
            Self::Gateway => "gateway",
            Self::Exit => "exit",
            Self::Relay => "relay",
            Self::Authority => "authority",
            Self::Admin => "admin",
            Self::Server => "server",
        }
    }
}

impl fmt::Display for CertRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CertRole {
    type Err = PostureParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "hub" => Ok(Self::Hub),
            "spoke" => Ok(Self::Spoke),
            "gateway" => Ok(Self::Gateway),
            "exit" => Ok(Self::Exit),
            "relay" => Ok(Self::Relay),
            "authority" => Ok(Self::Authority),
            "admin" => Ok(Self::Admin),
            "server" => Ok(Self::Server),
            _ => Err(PostureParseError {
                what: "certificate role",
                reason: "expected hub, spoke, gateway, exit, relay, authority, admin, or server",
            }),
        }
    }
}

/// Hardware Root of Trust (`RoT`) custody backing a node's operational certificate key
/// (`urn:hopak:rot:<rot>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HardwareRot {
    /// Discrete or firmware TPM 2.0 (`EK`/`AK` attested, PCR-bound key custody).
    Tpm2,
    /// Apple Secure Enclave (`iOS` / `macOS` non-exportable hardware key).
    SecureEnclave,
    /// Android `StrongBox` dedicated Hardware Security Module.
    StrongBox,
    /// Android Hardware-backed Trusted Execution Environment (`TEE`) Keystore.
    AndroidTee,
    /// External hardware security module or smartcard (`YubiKey PIV` / `PKCS#11`).
    Hsm,
    /// Software-only key custody (no hardware Root of Trust).
    Software,
}

impl HardwareRot {
    /// Canonical lowercase `RoT` token encoded in `urn:hopak:rot:<rot>`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tpm2 => "tpm2",
            Self::SecureEnclave => "secure-enclave",
            Self::StrongBox => "strongbox",
            Self::AndroidTee => "android-tee",
            Self::Hsm => "hsm",
            Self::Software => "software",
        }
    }

    /// Returns `true` when the private key is backed by dedicated hardware silicon rather than
    /// general-purpose RAM/filesystem storage.
    pub const fn is_hardware(self) -> bool {
        !matches!(self, Self::Software)
    }

    /// Coarse numeric assurance rank (`0` = software-only, `1` = TEE, `2` = dedicated HSM/SE/TPM).
    pub const fn assurance_tier(self) -> u8 {
        match self {
            Self::Software => 0,
            Self::AndroidTee => 1,
            Self::Tpm2 | Self::SecureEnclave | Self::StrongBox | Self::Hsm => 2,
        }
    }
}

impl fmt::Display for HardwareRot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HardwareRot {
    type Err = PostureParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "tpm2" | "tpm" => Ok(Self::Tpm2),
            "secure-enclave" | "se" => Ok(Self::SecureEnclave),
            "strongbox" => Ok(Self::StrongBox),
            "android-tee" | "tee" => Ok(Self::AndroidTee),
            "hsm" | "yubikey" => Ok(Self::Hsm),
            "software" | "none" => Ok(Self::Software),
            _ => Err(PostureParseError {
                what: "hardware root of trust",
                reason: "expected tpm2, secure-enclave, strongbox, android-tee, hsm, or software",
            }),
        }
    }
}

/// Operating system family reported during Security Posture Verification (`urn:hopak:os:<family>:<ver>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsFamily {
    /// Linux kernel / distribution (`hopakd`, Linux CLI).
    Linux,
    /// Apple iOS / iPadOS (`NEPacketTunnelProvider` app).
    Ios,
    /// Android (`VpnService` app).
    Android,
    /// Apple macOS.
    MacOs,
    /// Microsoft Windows.
    Windows,
    /// Other POSIX or embedded OS.
    Other,
}

impl OsFamily {
    /// Canonical lowercase OS family token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Ios => "ios",
            Self::Android => "android",
            Self::MacOs => "macos",
            Self::Windows => "windows",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for OsFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OsFamily {
    type Err = PostureParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "linux" => Ok(Self::Linux),
            "ios" => Ok(Self::Ios),
            "android" => Ok(Self::Android),
            "macos" | "darwin" => Ok(Self::MacOs),
            "windows" => Ok(Self::Windows),
            "other" => Ok(Self::Other),
            _ => Err(PostureParseError {
                what: "OS family",
                reason: "expected linux, ios, android, macos, windows, or other",
            }),
        }
    }
}

/// Comparable semantic OS version (`major.minor.patch`) used for SPV minimum-version checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsVersion {
    /// Major OS or kernel release number (e.g. `18` for iOS 18.2, `6` for Linux 6.12.4).
    pub major: u16,
    /// Minor OS or kernel release number.
    pub minor: u16,
    /// Patch level (defaults to `0` when omitted, e.g. `"18.2"` -> `18.2.0`).
    pub patch: u16,
}

impl OsVersion {
    /// Constructs an [`OsVersion`] from explicit `(major, minor, patch)` components.
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self { major, minor, patch }
    }
}

impl fmt::Display for OsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for OsVersion {
    type Err = PostureParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.len() > 32 {
            return Err(PostureParseError {
                what: "OS version",
                reason: "must be 1..=32 ASCII characters",
            });
        }
        // Strip any kernel build suffix after '-' or '+' (e.g. "6.12.4-arch1-1" -> "6.12.4").
        let numeric = trimmed.split(['-', '+', ' ']).next().unwrap_or(trimmed);
        let mut parts = numeric.split('.');
        let major_str = parts.next().ok_or(PostureParseError {
            what: "OS version",
            reason: "missing major version",
        })?;
        let major: u16 = major_str.parse().map_err(|_err| PostureParseError {
            what: "OS version",
            reason: "invalid major version integer",
        })?;
        let minor: u16 = match parts.next() {
            Some(seg) => seg.parse().map_err(|_err| PostureParseError {
                what: "OS version",
                reason: "invalid minor version integer",
            })?,
            None => 0,
        };
        let patch: u16 = match parts.next() {
            Some(seg) => seg.parse().map_err(|_err| PostureParseError {
                what: "OS version",
                reason: "invalid patch version integer",
            })?,
            None => 0,
        };
        Ok(Self { major, minor, patch })
    }
}

/// Sanitized operating-system posture claim (`family`, `version`, and optional bounded detail).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsPosture {
    /// OS family (`linux`, `ios`, `android`, `macos`, `windows`, `other`).
    pub family: OsFamily,
    /// Comparable `major.minor.patch` version.
    pub version: OsVersion,
    /// Optional bounded printable ASCII release label (e.g. `"arch"`, `"ubuntu-24.04"`).
    pub detail: Option<String>,
}

impl OsPosture {
    /// Creates an [`OsPosture`] without extra detail.
    pub const fn new(family: OsFamily, version: OsVersion) -> Self {
        Self {
            family,
            version,
            detail: None,
        }
    }

    /// Attaches a validated ASCII release detail label (`1..=48` safe URI characters).
    pub fn with_detail(mut self, detail: &str) -> Result<Self, PostureParseError> {
        let trimmed = detail.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_OS_DETAIL_LEN {
            return Err(PostureParseError {
                what: "OS posture detail",
                reason: "detail must be 1..=48 characters",
            });
        }
        if !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(PostureParseError {
                what: "OS posture detail",
                reason: "detail may contain only ASCII letters, digits, '.', '-', and '_'",
            });
        }
        self.detail = Some(trimmed.to_owned());
        Ok(self)
    }

    /// Canonical compact token encoded after `urn:hopak:os:` (`<family>:<major.minor.patch>[:<detail>]`).
    pub fn to_claim_value(&self) -> String {
        match &self.detail {
            Some(d) => format!("{}:{}:{d}", self.family, self.version),
            None => format!("{}:{}", self.family, self.version),
        }
    }
}

impl fmt::Display for OsPosture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_claim_value())
    }
}

impl FromStr for OsPosture {
    type Err = PostureParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_POSTURE_TOKEN_LEN {
            return Err(PostureParseError {
                what: "OS posture",
                reason: "must be 1..=96 characters",
            });
        }
        let mut parts = trimmed.splitn(3, ':');
        let family_str = parts.next().ok_or(PostureParseError {
            what: "OS posture",
            reason: "missing OS family",
        })?;
        let ver_str = parts.next().ok_or(PostureParseError {
            what: "OS posture",
            reason: "expected `<family>:<version>`",
        })?;
        let family: OsFamily = family_str.parse()?;
        let version: OsVersion = ver_str.parse()?;
        let posture = Self::new(family, version);
        match parts.next() {
            Some(detail) if !detail.is_empty() => posture.with_detail(detail),
            _ => Ok(posture),
        }
    }
}

/// Strength of key-origin and posture attestation verified by the Issuing CA at enrollment time
/// (`urn:hopak:spv:<level>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationLevel {
    /// Hardware `RoT` attestation plus verified measured-boot PCR quote (`TPM 2.0` PCR `[0, 2, 7]`).
    MeasuredBoot,
    /// Cryptographic hardware key attestation verified by the Issuing CA (TPM EK/AK, Secure
    /// Enclave App Attest, Android Key Attestation chain, or HSM).
    HardwareAttested,
    /// Self-reported posture with CSR Proof-of-Possession only (no hardware attestation chain).
    SelfReported,
}

impl AttestationLevel {
    /// Canonical lowercase SPV level token encoded in `urn:hopak:spv:<level>`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MeasuredBoot => "measured-boot",
            Self::HardwareAttested => "hardware-attested",
            Self::SelfReported => "self-reported",
        }
    }

    /// Returns `true` when the key and posture were cryptographically attested by hardware.
    pub const fn is_hardware_attested(self) -> bool {
        matches!(self, Self::MeasuredBoot | Self::HardwareAttested)
    }
}

impl fmt::Display for AttestationLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AttestationLevel {
    type Err = PostureParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "measured-boot" => Ok(Self::MeasuredBoot),
            "hardware-attested" => Ok(Self::HardwareAttested),
            "self-reported" => Ok(Self::SelfReported),
            _ => Err(PostureParseError {
                what: "attestation level",
                reason: "expected measured-boot, hardware-attested, or self-reported",
            }),
        }
    }
}

/// Complete Security Posture Verification (SPV) claim set bound into a node's Tier-2 leaf
/// certificate by its Issuing CA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityPosture {
    /// Operating system family and version running on the device.
    pub os: OsPosture,
    /// Hardware Root of Trust custody backing the operational leaf key.
    pub rot: HardwareRot,
    /// Attestation level verified by the Issuing CA at enrollment/rotation time.
    pub attestation: AttestationLevel,
    /// Monotonic epoch incremented on every permission, role, or posture-driven leaf rotation.
    pub posture_epoch: u64,
    /// Optional SHA-256 digest of the hardware attestation evidence verified at issuance.
    pub attestation_digest: Option<[u8; 32]>,
}

impl SecurityPosture {
    /// Builds a [`SecurityPosture`] with explicit OS, `RoT`, attestation level, and epoch.
    pub const fn new(
        os: OsPosture,
        rot: HardwareRot,
        attestation: AttestationLevel,
        posture_epoch: u64,
    ) -> Self {
        Self {
            os,
            rot,
            attestation,
            posture_epoch,
            attestation_digest: None,
        }
    }

    /// Attaches the SHA-256 digest of the verified hardware attestation evidence.
    #[must_use]
    pub const fn with_attestation_digest(mut self, digest: [u8; 32]) -> Self {
        self.attestation_digest = Some(digest);
        self
    }
}

/// Specific reason a peer's verified certificate failed the local participant's [`PosturePolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PostureViolation {
    /// Local policy requires SPV posture claims, but the peer's certificate omitted them.
    #[error("peer certificate lacks required Security Posture Verification (SPV) claims")]
    MissingPosture,
    /// Local policy requires a hardware Root of Trust, but the peer uses software-only keys.
    #[error("peer lacks a hardware Root of Trust (reported: {got})")]
    NoHardwareRot {
        /// The `RoT` reported in the peer's certificate.
        got: HardwareRot,
    },
    /// Peer's hardware `RoT` is not in the local participant's explicit `allowed_rots` set.
    #[error("peer Root of Trust `{got}` is not permitted by local SPV policy")]
    DisallowedRot {
        /// The `RoT` reported in the peer's certificate.
        got: HardwareRot,
    },
    /// Local policy requires hardware-attested posture, but the peer is only self-reported.
    #[error("peer security posture is not hardware-attested (reported: {got})")]
    UnattestedPosture {
        /// The attestation level reported in the peer's certificate.
        got: AttestationLevel,
    },
    /// Peer's OS version is older than the local participant's minimum for that OS family.
    #[error("peer OS {family} {got} is below minimum required version {min_required}")]
    OsVersionTooOld {
        /// Peer's OS family.
        family: OsFamily,
        /// Version reported by the peer.
        got: OsVersion,
        /// Minimum version required by the local participant.
        min_required: OsVersion,
    },
    /// Peer's certificate is missing a role required by the local participant's `AuthZ` policy.
    #[error("peer certificate is missing required role `{required}`")]
    MissingRole {
        /// Missing operational role.
        required: CertRole,
    },
    /// Peer's certificate has no role permitted by the local participant's `allowed_roles` policy.
    #[error("peer certificate carries no role permitted by local AuthZ policy")]
    DisallowedRole,
    /// Peer's certificate is missing a tag required by the local participant's `AuthZ` policy.
    #[error("peer certificate is missing required tag `{required}`")]
    MissingTag {
        /// Missing tag name.
        required: String,
    },
    /// Peer's certificate `posture_epoch` is older than the minimum required epoch.
    #[error("peer certificate epoch {got} is below minimum required epoch {min_required}")]
    StaleEpoch {
        /// Epoch on the presented certificate.
        got: u64,
        /// Minimum epoch accepted by policy.
        min_required: u64,
    },
}

const _: () = {
    const fn assert_error_bounds<E: std::error::Error + Send + Sync + 'static>() {}
    assert_error_bounds::<PostureViolation>();
    assert!(
        std::mem::size_of::<PostureViolation>() <= 64,
        "PostureViolation must remain compact"
    );
};

/// Per-participant Security Posture Verification (SPV) and certificate-based `AuthZ` preference.
///
/// Every device and hub on the network sets its own [`PosturePolicy`] independently: one node may
/// refuse peers without a hardware `RoT` (`require_hardware_rot = true`) or outdated mobile OS
/// versions (`min_os_versions`), while another node may accept software-backed peers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PosturePolicy {
    /// Reject peers whose certificate omits SPV posture claims (`urn:hopak:rot:` / `urn:hopak:os:`).
    pub require_posture_claims: bool,
    /// Reject peers running [`HardwareRot::Software`] (no hardware Root of Trust).
    pub require_hardware_rot: bool,
    /// Optional explicit allowlist of acceptable [`HardwareRot`] values.
    pub allowed_rots: Option<BTreeSet<HardwareRot>>,
    /// Reject peers whose [`AttestationLevel`] is [`AttestationLevel::SelfReported`].
    pub require_hardware_attestation: bool,
    /// Per-OS-family minimum accepted [`OsVersion`] (e.g. `Ios -> 18.0.0`, `Android -> 14.0.0`).
    pub min_os_versions: BTreeMap<OsFamily, OsVersion>,
    /// Roles that MUST all be present on the peer's verified leaf certificate.
    pub required_roles: BTreeSet<CertRole>,
    /// Optional set of permitted roles (when `Some`, the peer must carry at least one role in it).
    pub allowed_roles: Option<BTreeSet<CertRole>>,
    /// Tags that MUST all be present on the peer's verified leaf certificate.
    pub required_tags: BTreeSet<String>,
    /// Optional minimum `urn:hopak:epoch:` counter (rejects stale pre-rotation leaves).
    pub min_posture_epoch: Option<u64>,
}

impl PosturePolicy {
    /// Permissive default policy accepting any valid certificate-authenticated peer regardless of
    /// hardware `RoT` (appropriate for participants that opt in to accepting software-backed peers).
    pub fn permissive() -> Self {
        Self::default()
    }

    /// Policy requiring every peer to report SPV claims backed by a real hardware Root of Trust
    /// (`TPM 2.0`, Apple Secure Enclave, Android StrongBox/TEE, or HSM).
    pub fn require_hardware_rot() -> Self {
        Self {
            require_posture_claims: true,
            require_hardware_rot: true,
            ..Self::default()
        }
    }

    /// Strict policy requiring both hardware `RoT` custody and cryptographic hardware attestation.
    pub fn strict_hardware_attested() -> Self {
        Self {
            require_posture_claims: true,
            require_hardware_rot: true,
            require_hardware_attestation: true,
            ..Self::default()
        }
    }

    /// Adds a minimum accepted OS version requirement for `family`.
    #[must_use]
    pub fn with_min_os_version(mut self, family: OsFamily, min_version: OsVersion) -> Self {
        self.require_posture_claims = true;
        self.min_os_versions.insert(family, min_version);
        self
    }

    /// Restricts accepted peers to an explicit allowlist of [`HardwareRot`] kinds.
    #[must_use]
    pub fn with_allowed_rots(mut self, rots: impl IntoIterator<Item = HardwareRot>) -> Self {
        self.require_posture_claims = true;
        self.allowed_rots = Some(rots.into_iter().collect());
        self
    }

    /// Requires every peer's leaf certificate to carry `role`.
    #[must_use]
    pub fn with_required_role(mut self, role: CertRole) -> Self {
        self.required_roles.insert(role);
        self
    }

    /// Requires every peer's leaf certificate to carry `tag`.
    #[must_use]
    pub fn with_required_tag(mut self, tag: impl Into<String>) -> Self {
        self.required_tags.insert(tag.into());
        self
    }

    /// Returns `true` when this policy imposes at least one SPV or certificate-`AuthZ` constraint.
    pub fn has_constraints(&self) -> bool {
        self.require_posture_claims
            || self.require_hardware_rot
            || self.allowed_rots.is_some()
            || self.require_hardware_attestation
            || !self.min_os_versions.is_empty()
            || !self.required_roles.is_empty()
            || self.allowed_roles.is_some()
            || !self.required_tags.is_empty()
            || self.min_posture_epoch.is_some()
    }

    /// Evaluates a peer's verified [`SecurityPosture`], `roles`, and `tags` against this policy.
    ///
    /// # Errors
    ///
    /// Returns the first [`PostureViolation`] encountered (checked deterministically in order:
    /// presence, hardware `RoT`, `RoT` allowlist, hardware attestation, OS version, epoch, roles,
    /// tags).
    pub fn evaluate(
        &self,
        posture: Option<&SecurityPosture>,
        roles: &BTreeSet<CertRole>,
        tags: &BTreeSet<String>,
    ) -> Result<(), PostureViolation> {
        let needs_posture = self.require_posture_claims
            || self.require_hardware_rot
            || self.allowed_rots.is_some()
            || self.require_hardware_attestation
            || !self.min_os_versions.is_empty()
            || self.min_posture_epoch.is_some();

        if let Some(p) = posture {
            if self.require_hardware_rot && !p.rot.is_hardware() {
                return Err(PostureViolation::NoHardwareRot { got: p.rot });
            }
            if let Some(allowed) = &self.allowed_rots
                && !allowed.contains(&p.rot)
            {
                return Err(PostureViolation::DisallowedRot { got: p.rot });
            }
            if self.require_hardware_attestation && !p.attestation.is_hardware_attested() {
                return Err(PostureViolation::UnattestedPosture { got: p.attestation });
            }
            if let Some(&min_required) = self.min_os_versions.get(&p.os.family)
                && p.os.version < min_required
            {
                return Err(PostureViolation::OsVersionTooOld {
                    family: p.os.family,
                    got: p.os.version,
                    min_required,
                });
            }
            if let Some(min_epoch) = self.min_posture_epoch
                && p.posture_epoch < min_epoch
            {
                return Err(PostureViolation::StaleEpoch {
                    got: p.posture_epoch,
                    min_required: min_epoch,
                });
            }
        } else if needs_posture {
            return Err(PostureViolation::MissingPosture);
        }

        for &required in &self.required_roles {
            if !roles.contains(&required) {
                return Err(PostureViolation::MissingRole { required });
            }
        }
        if let Some(allowed) = &self.allowed_roles
            && !roles.iter().any(|r| allowed.contains(r))
        {
            return Err(PostureViolation::DisallowedRole);
        }
        for required in &self.required_tags {
            if !tags.contains(required) {
                return Err(PostureViolation::MissingTag {
                    required: required.clone(),
                });
            }
        }

        Ok(())
    }
}

/// Parses a comma-separated minimum-OS preference list such as `"ios>=18.0,android>=14,linux>=6.6"`
/// into a deterministic map for [`PosturePolicy::min_os_versions`].
pub fn parse_min_os_specs(raw: &str) -> Result<BTreeMap<OsFamily, OsVersion>, PostureParseError> {
    let mut out = BTreeMap::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (family_raw, ver_raw) =
            item.split_once(">=")
                .or_else(|| item.split_once(':'))
                .ok_or(PostureParseError {
                    what: "min OS version spec",
                    reason: "expected `<family>>=<version>` (e.g. `ios>=18.0`)",
                })?;
        let family: OsFamily = family_raw.parse()?;
        let version: OsVersion = ver_raw.parse()?;
        out.insert(family, version);
    }
    Ok(out)
}

/// Formats a `min_os_versions` map into the canonical comma-separated string parsed by
/// [`parse_min_os_specs`].
pub fn format_min_os_specs(specs: &BTreeMap<OsFamily, OsVersion>) -> String {
    let mut out = String::new();
    for (idx, (family, ver)) in specs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _infallible = fmt::write(&mut out, format_args!("{family}>={ver}"));
    }
    out
}

/// Parses a comma-separated list of [`HardwareRot`] names (e.g. `"tpm2,secure-enclave,strongbox"`).
pub fn parse_rot_list(raw: &str) -> Result<BTreeSet<HardwareRot>, PostureParseError> {
    let mut out = BTreeSet::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.insert(item.parse()?);
    }
    if out.is_empty() {
        return Err(PostureParseError {
            what: "allowed RoT list",
            reason: "must name at least one Root of Trust",
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_version_parses_and_orders_cleanly() {
        let v_short: OsVersion = "18".parse().expect("major only");
        assert_eq!(v_short, OsVersion::new(18, 0, 0));
        let v_ios: OsVersion = "18.2".parse().expect("major.minor");
        assert_eq!(v_ios, OsVersion::new(18, 2, 0));
        let v_linux: OsVersion = "6.12.4-arch1-1".parse().expect("linux kernel release");
        assert_eq!(v_linux, OsVersion::new(6, 12, 4));
        assert!(v_short < v_ios);
        assert!(OsVersion::new(6, 6, 0) < v_linux);
    }

    #[test]
    fn os_posture_round_trips_with_and_without_detail() {
        let plain: OsPosture = "ios:18.2.1".parse().expect("plain");
        assert_eq!(plain.family, OsFamily::Ios);
        assert_eq!(plain.version, OsVersion::new(18, 2, 1));
        assert_eq!(plain.to_claim_value(), "ios:18.2.1");

        let detailed: OsPosture = "linux:6.12.4:arch".parse().expect("detailed");
        assert_eq!(detailed.detail.as_deref(), Some("arch"));
        assert_eq!(detailed.to_claim_value(), "linux:6.12.4:arch");

        let _err = OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 0))
            .with_detail("bad space")
            .unwrap_err();
    }

    #[test]
    fn posture_policy_respects_per_participant_rot_and_os_preferences() {
        let sw_posture = SecurityPosture::new(
            OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 0)),
            HardwareRot::Software,
            AttestationLevel::SelfReported,
            1,
        );
        let hw_posture = SecurityPosture::new(
            OsPosture::new(OsFamily::Ios, OsVersion::new(18, 2, 0)),
            HardwareRot::SecureEnclave,
            AttestationLevel::HardwareAttested,
            2,
        );
        let old_ios_posture = SecurityPosture::new(
            OsPosture::new(OsFamily::Ios, OsVersion::new(16, 5, 0)),
            HardwareRot::SecureEnclave,
            AttestationLevel::HardwareAttested,
            2,
        );
        let roles: BTreeSet<CertRole> = [CertRole::Spoke].into_iter().collect();
        let tags: BTreeSet<String> = ["prod".to_owned()].into_iter().collect();

        // Participant A: accepts software-only peers (permissive).
        let permissive = PosturePolicy::permissive();
        assert_eq!(permissive.evaluate(Some(&sw_posture), &roles, &tags), Ok(()));
        assert_eq!(permissive.evaluate(None, &roles, &tags), Ok(()));

        // Participant B: rejects devices with no hardware RoT and iOS < 18.0.
        let strict = PosturePolicy::strict_hardware_attested()
            .with_min_os_version(OsFamily::Ios, OsVersion::new(18, 0, 0))
            .with_required_role(CertRole::Spoke)
            .with_required_tag("prod");
        assert_eq!(
            strict.evaluate(Some(&sw_posture), &roles, &tags),
            Err(PostureViolation::NoHardwareRot {
                got: HardwareRot::Software
            })
        );
        assert_eq!(
            strict.evaluate(Some(&old_ios_posture), &roles, &tags),
            Err(PostureViolation::OsVersionTooOld {
                family: OsFamily::Ios,
                got: OsVersion::new(16, 5, 0),
                min_required: OsVersion::new(18, 0, 0),
            })
        );
        assert_eq!(strict.evaluate(Some(&hw_posture), &roles, &tags), Ok(()));
        assert_eq!(
            strict.evaluate(None, &roles, &tags),
            Err(PostureViolation::MissingPosture)
        );
    }

    #[test]
    fn min_os_specs_and_rot_list_round_trip() {
        let parsed = parse_min_os_specs("ios>=18.0,android>=14,linux>=6.6.1").expect("parse");
        assert_eq!(parsed.get(&OsFamily::Ios), Some(&OsVersion::new(18, 0, 0)));
        assert_eq!(parsed.get(&OsFamily::Android), Some(&OsVersion::new(14, 0, 0)));
        assert_eq!(parsed.get(&OsFamily::Linux), Some(&OsVersion::new(6, 6, 1)));
        let formatted = format_min_os_specs(&parsed);
        assert_eq!(parse_min_os_specs(&formatted).expect("reparse"), parsed);

        let rots = parse_rot_list("tpm2,secure-enclave,strongbox").expect("rots");
        assert_eq!(rots.len(), 3);
        assert!(rots.contains(&HardwareRot::Tpm2));
        assert!(rots.contains(&HardwareRot::SecureEnclave));
        assert!(rots.contains(&HardwareRot::StrongBox));
    }
}
