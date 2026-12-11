//! Typed administrative wire DTOs shared identically across Web, TUI, CLI, MCP, iOS, and Android.
//!
//! Secret fields are wrapped in [`Zeroizing`] and redacted in manual [`fmt::Debug`] implementations.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::perms::PermissionSet;

/// Soft periodic rotation age for issued client admin certificates (90 days).
pub const CLIENT_CERT_ROTATION_DAYS: u32 = 90;

/// Serde helpers for [`Zeroizing<String>`] and [`Option<Zeroizing<String>>`].
pub mod serde_zeroizing {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    /// Serializes a zeroized string as a plain JSON string on the wire.
    pub fn serialize<S: Serializer>(val: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(val.as_str())
    }

    /// Deserializes a JSON string directly into a [`Zeroizing<String>`].
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(deserializer).map(Zeroizing::new)
    }

    /// Optional variant of [`super::serde_zeroizing`].
    pub mod opt {
        use serde::{Deserialize, Deserializer, Serializer};
        use zeroize::Zeroizing;

        /// Serializes an optional zeroized string.
        pub fn serialize<S: Serializer>(
            val: &Option<Zeroizing<String>>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match val {
                Some(s) => serializer.serialize_some(s.as_str()),
                None => serializer.serialize_none(),
            }
        }

        /// Deserializes an optional JSON string into `Option<Zeroizing<String>>`.
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Zeroizing<String>>, D::Error> {
            Option::<String>::deserialize(deserializer).map(|opt| opt.map(Zeroizing::new))
        }
    }
}

fn default_custody_mode() -> String {
    "software_v2".to_owned()
}

const fn default_true() -> bool {
    true
}

/// Authority key session-vault status returned to Web, MCP, iOS, and Android clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityStatus {
    /// Whether an authority key is currently unsealed in memory.
    pub unlocked: bool,
    /// Remaining seconds before the cached key auto-locks and wipes itself (0 when locked).
    pub remaining_secs: u64,
    /// Configured idle timeout in seconds.
    pub idle_timeout_secs: u64,
    /// Short fingerprint of the authority public key, if known.
    pub key_fingerprint: Option<String>,
    /// Custody mode (`"tpm_pcr_only"`, `"tpm_pin"`, `"software_v2"`, `"software_v1"`, or `"none"`).
    #[serde(default = "default_custody_mode")]
    pub custody_mode: String,
    /// Authority signature algorithm (`"HybridP256MlDsa87"`, `"HybridEd25519MlDsa87"`, `"Ed25519"`).
    #[serde(default)]
    pub algorithm: Option<String>,
    /// Whether signing is isolated behind `hopak-signerd` over `AF_UNIX`.
    #[serde(default)]
    pub via_signerd: bool,
    /// Whether unlocking requires a human secret (`false` for PIN-less PCR-only TPM 2.0).
    #[serde(default = "default_true")]
    pub requires_secret: bool,
}

impl Default for AuthorityStatus {
    fn default() -> Self {
        Self {
            unlocked: false,
            remaining_secs: 0,
            idle_timeout_secs: 900,
            key_fingerprint: None,
            custody_mode: "none".to_owned(),
            algorithm: None,
            via_signerd: false,
            requires_secret: true,
        }
    }
}

/// Standardized UI presentation metadata derived from [`AuthorityStatus`] so Web, TUI, iOS, and
/// Android render identical authority custody badges, prompt labels, and secret requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityCustodyView {
    /// Short badge label for the custody mode.
    pub custody_badge: String,
    /// Full tooltip/description combining custody mode, algorithm, and `hopak-signerd` isolation.
    pub custody_summary: String,
    /// Modal/sheet title for unlocking the authority key.
    pub unlock_title: String,
    /// Explanatory description shown in the unlock prompt.
    pub unlock_description: String,
    /// Input field label when a secret is required (`None` for PIN-less PCR-only TPM 2.0).
    pub secret_label: Option<String>,
    /// Minimum required secret length in characters (`0` when no secret is required).
    pub min_secret_len: usize,
    /// Primary submit button label.
    pub submit_label: String,
    /// Whether unlocking requires a human passphrase or PIN.
    pub requires_secret: bool,
    /// Whether hardware TPM 2.0 custody is active.
    pub is_tpm: bool,
}

impl AuthorityCustodyView {
    /// Derives canonical custody display metadata from `status`.
    pub fn from_status(status: &AuthorityStatus) -> Self {
        let mode = status.custody_mode.as_str();
        let is_tpm = matches!(mode, "tpm_pcr_only" | "tpm_pin");
        let custody_badge = match mode {
            "tpm_pcr_only" => "TPM 2.0 · PCR-only",
            "tpm_pin" => "TPM 2.0 · PIN + PCR",
            "software_v2" => "Software · hpkseal v2",
            "software_v1" => "Software · hpkseal v1",
            _ => "Uninitialized",
        }
        .to_owned();

        let mode_long = match mode {
            "tpm_pcr_only" => "TPM 2.0 (PCR-only, PIN-less)",
            "tpm_pin" => "TPM 2.0 + Owner PIN",
            "software_v2" => "Software (hpkseal v2)",
            "software_v1" => "Software (legacy hpkseal v1)",
            _ => "Not initialized",
        };
        let mut parts = vec![mode_long.to_owned()];
        if let Some(alg) = &status.algorithm
            && !alg.is_empty()
        {
            parts.push(alg.clone());
        }
        if status.via_signerd {
            parts.push("via hopak-signerd".to_owned());
        }
        let custody_summary = parts.join(" · ");

        match mode {
            "tpm_pcr_only" => Self {
                custody_badge,
                custody_summary,
                unlock_title: "TPM 2.0 Authority Key (PCR-only)".to_owned(),
                unlock_description: "Hardware TPM 2.0 (PCR 0, 2, 7) with post-quantum \
                    HybridP256MlDsa87. No passphrase or PIN is required."
                    .to_owned(),
                secret_label: None,
                min_secret_len: 0,
                submit_label: "Unlock via TPM 2.0".to_owned(),
                requires_secret: false,
                is_tpm,
            },
            "tpm_pin" => Self {
                custody_badge,
                custody_summary,
                unlock_title: "Unlock TPM 2.0 Authority Key".to_owned(),
                unlock_description: "Enter the TPM 2.0 owner PIN bound to PCR [0, 2, 7] (hardware \
                    dictionary-attack protected)."
                    .to_owned(),
                secret_label: Some("TPM 2.0 Owner PIN (min 8 chars)".to_owned()),
                min_secret_len: 8,
                submit_label: "Unlock with TPM PIN".to_owned(),
                requires_secret: true,
                is_tpm,
            },
            _ => Self {
                custody_badge,
                custody_summary,
                unlock_title: "Unlock Authority Signing Key".to_owned(),
                unlock_description: "Enter the authority key passphrase to unseal the key into \
                    zeroized RAM until the idle timer expires or you lock it."
                    .to_owned(),
                secret_label: Some("Authority Key Passphrase".to_owned()),
                min_secret_len: 1,
                submit_label: "Unlock Authority Key".to_owned(),
                requires_secret: status.requires_secret,
                is_tpm,
            },
        }
    }
}

/// One diagnostic check from `hopak doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    /// Severity level: `"pass"`, `"warn"`, or `"fail"`.
    pub status: String,
    /// Human-readable check summary.
    pub message: String,
    /// Optional remediation hint.
    pub advice: Option<String>,
}

/// Combined host and agent diagnostic report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Summary count of passing checks.
    pub pass: usize,
    /// Warning count.
    pub warn: usize,
    /// Failure count.
    pub fail: usize,
    /// Individual findings.
    pub checks: Vec<DoctorCheck>,
}

/// Verified roster history entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterLogEntry {
    /// Monotonic roster serial number.
    pub serial: u64,
    /// Roster payload SHA-256 hex digest.
    pub hash: String,
    /// Unix timestamp when signed.
    pub issued_at: u64,
    /// Authority key ID hex.
    pub signer_key_id: String,
    /// Writer software version string.
    pub writer: String,
    /// Member count in this roster.
    pub members: usize,
    /// Spoke count in this roster.
    pub spokes: usize,
    /// Open invite count in this roster.
    pub invites: usize,
}

/// Durable audit entry describing an administrative action from Web, mobile, or CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Monotonic row ID.
    pub id: i64,
    /// Unix timestamp in seconds.
    pub ts: u64,
    /// Actor label (`web:<user>` or `cert:<name> (<id>)`).
    pub actor: String,
    /// Auth kind (`web-session`, `mtls-cert`, `cli`).
    pub auth_kind: String,
    /// Operation name (e.g. `device.add`, `cert.revoke`, `auth.login`).
    pub action: String,
    /// Target identifier (device name, cert ID, etc.).
    pub target: String,
    /// Outcome (`ok`, `denied`, `error`).
    pub outcome: String,
    /// Short bounded detail message.
    pub detail: String,
}

/// Public summary of a web login account (never includes password hashes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebUserRecord {
    /// Login username.
    pub username: String,
    /// Granted permissions.
    pub permissions: PermissionSet,
    /// Whether login is disabled.
    pub disabled: bool,
    /// Creation timestamp (Unix seconds).
    pub created_at: u64,
    /// Last update timestamp (Unix seconds).
    pub updated_at: u64,
}

/// Public summary of an issued mobile/client mTLS admin certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCertRecord {
    /// Hub-assigned certificate identifier (`adm-...`).
    pub cert_id: String,
    /// Human-readable device label.
    pub name: String,
    /// Optional mesh spoke/device name.
    pub spoke_name: Option<String>,
    /// SHA-256 uppercase hex fingerprint of the leaf X.509 DER.
    pub fingerprint: String,
    /// Uppercase hexadecimal X.509 certificate serial number (used in RFC 5280 CRLs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_serial_hex: Option<String>,
    /// Granted permissions enforced on every mTLS request.
    pub permissions: PermissionSet,
    /// Issue timestamp (Unix seconds).
    pub issued_at: u64,
    /// Expiration timestamp (Unix seconds).
    pub not_after: u64,
    /// Revocation timestamp if revoked.
    pub revoked_at: Option<u64>,
    /// Last time this certificate authenticated an API request.
    pub last_seen_at: Option<u64>,
}

impl ClientCertRecord {
    /// Returns `true` when this active certificate has reached the 90-day soft rotation threshold.
    pub const fn is_rotation_due(&self, now_unix: u64) -> bool {
        self.revoked_at.is_none()
            && now_unix <= self.not_after
            && now_unix.saturating_sub(self.issued_at) >= (CLIENT_CERT_ROTATION_DAYS as u64) * 86_400
    }
}

/// Generic mutation outcome returned by roster and operational changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionOutcome {
    /// Human-readable summary of what happened.
    pub message: String,
    /// New roster serial number, if a roster was signed.
    pub roster_serial: Option<u64>,
    /// Detailed step output (agent / coordinator verdicts).
    pub details: Vec<String>,
}

/// Request to add a new stock/mobile WireGuard or QUIC spoke (`hopak admin device add`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAddRequest {
    /// Unique spoke name (e.g. `my-iphone`).
    pub name: String,
    /// Optional gateway member name (defaults to local hub).
    #[serde(default)]
    pub gateway: Option<String>,
    /// Policy tags assigned to this device.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Validity duration in days (default 180).
    #[serde(default)]
    pub days: Option<u32>,
    /// Optional LAN endpoint override for a second home Wi-Fi profile.
    #[serde(default)]
    pub lan_endpoint: Option<String>,
    /// Whether this device may use its gateway as an IPv4 internet exit.
    #[serde(default)]
    pub exit: bool,
    /// IPv4 DNS resolvers required when `exit` is true.
    #[serde(default)]
    pub dns: Vec<String>,
    /// Bypass stale-base warning when other peers are offline.
    #[serde(default)]
    pub force: bool,
}

/// One-time result of adding a spoke device.
///
/// The WireGuard configuration contains the device's private key and PSK and is shown once only.
/// Secret fields are wrapped in [`Zeroizing`] and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAddResult {
    /// Device name.
    pub name: String,
    /// New roster serial number.
    pub roster_serial: u64,
    /// Primary `wg-quick` configuration text (shown once; zeroized on drop).
    #[serde(with = "serde_zeroizing")]
    pub config: Zeroizing<String>,
    /// SVG QR code rendering of `config`.
    #[serde(with = "serde_zeroizing")]
    pub qr_svg: Zeroizing<String>,
    /// Optional LAN `wg-quick` configuration when `lan_endpoint` was requested (zeroized on drop).
    #[serde(with = "serde_zeroizing::opt")]
    pub lan_config: Option<Zeroizing<String>>,
    /// Optional SVG QR code rendering of `lan_config` (zeroized on drop).
    #[serde(with = "serde_zeroizing::opt")]
    pub lan_qr_svg: Option<Zeroizing<String>>,
    /// Step details (agent/coordinator status).
    pub details: Vec<String>,
    /// Entry-point gateway member name this device connects through (e.g. `box` or `vps`).
    #[serde(default)]
    pub gateway: Option<String>,
    /// Whether the spoke carries an authority-signed X.509 `ML-DSA` SPKI commitment in the roster.
    #[serde(default)]
    pub x509_authenticated: bool,
}

impl fmt::Debug for DeviceAddResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAddResult")
            .field("name", &self.name)
            .field("roster_serial", &self.roster_serial)
            .field("gateway", &self.gateway)
            .field("x509_authenticated", &self.x509_authenticated)
            .field("has_lan_config", &self.lan_config.is_some())
            .field("details", &self.details)
            .finish_non_exhaustive()
    }
}

/// Request to renew a spoke device's expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRenewRequest {
    /// Device name.
    pub name: String,
    /// New lifetime in days from now (default 180).
    #[serde(default)]
    pub days: Option<u32>,
    /// Bypass stale-base warning.
    #[serde(default)]
    pub force: bool,
}

/// Request to enable or disable a spoke device's internet exit grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceExitRequest {
    /// Device name.
    pub name: String,
    /// True to enable internet exit, false to disable.
    pub enabled: bool,
    /// Bypass stale-base warning.
    #[serde(default)]
    pub force: bool,
}

/// Request to create a mesh member join invitation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteCreateRequest {
    /// New member's mesh name.
    pub name: String,
    /// Policy tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Mesh roles (`coordinator`, `relay`, `gateway`, `witness`, `exit`, `edge`).
    #[serde(default)]
    pub roles: Vec<String>,
    /// Expiry duration string (`15m`, `2h`, etc.; default `15m`).
    #[serde(default)]
    pub expires: Option<String>,
    /// Bypass stale-base warning.
    #[serde(default)]
    pub force: bool,
}

/// Result of creating a join invitation (token shown once; zeroized on drop).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteCreateResult {
    /// Invited member name.
    pub name: String,
    /// Assigned node ID.
    pub node_id: u16,
    /// New roster serial number.
    pub roster_serial: u64,
    /// Join token (`hpk1.…` or `hpk2.…`, zeroized on drop).
    #[serde(with = "serde_zeroizing")]
    pub token: Zeroizing<String>,
    /// SVG QR code rendering of `token` (zeroized on drop).
    #[serde(with = "serde_zeroizing")]
    pub qr_svg: Zeroizing<String>,
    /// Unix timestamp when the invite lapses.
    pub not_after: u64,
    /// Step details.
    pub details: Vec<String>,
}

impl fmt::Debug for InviteCreateResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteCreateResult")
            .field("name", &self.name)
            .field("node_id", &self.node_id)
            .field("roster_serial", &self.roster_serial)
            .field("not_after", &self.not_after)
            .field("details", &self.details)
            .finish_non_exhaustive()
    }
}

/// Pending unconfirmed enrolment redemption reported by the coordinator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRedemption {
    /// Invite name.
    pub name: String,
    /// Assigned node ID.
    pub node_id: u16,
    /// 16-byte base32 enrolment fingerprint shown on the joining host.
    pub fingerprint: String,
    /// Invite expiry timestamp.
    pub not_after: u64,
    /// Whether the invite has lapsed (still confirmable within 24h coordinator hold).
    pub lapsed: bool,
}

/// Request to confirm a pending enrolment redemption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteConfirmRequest {
    /// Invite name.
    pub name: String,
    /// Expected 16-byte enrolment fingerprint (verified before signing).
    pub fingerprint: String,
    /// Bypass stale-base warning.
    #[serde(default)]
    pub force: bool,
}

/// Request to update a mesh member's roles, tags, or endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSetRequest {
    /// Member name.
    pub name: String,
    /// Roles to add.
    #[serde(default)]
    pub add_roles: Vec<String>,
    /// Roles to remove.
    #[serde(default)]
    pub rm_roles: Vec<String>,
    /// Tags to add.
    #[serde(default)]
    pub add_tags: Vec<String>,
    /// Tags to remove.
    #[serde(default)]
    pub rm_tags: Vec<String>,
    /// Replacement static endpoints (when `Some`, replaces existing list).
    #[serde(default)]
    pub static_endpoints: Option<Vec<String>>,
    /// Gateway spoke endpoint (`host[:port]`).
    #[serde(default)]
    pub spoke_endpoint: Option<String>,
    /// Replacement authorized Hopak exit hubs in failover priority order (`Some([])` clears all).
    #[serde(default)]
    pub allow_exits: Option<Vec<String>>,
    /// Bypass stale-base warning.
    #[serde(default)]
    pub force: bool,
}

/// Current policy TOML document from the verified roster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDocument {
    /// Current roster serial number.
    pub roster_serial: u64,
    /// Policy TOML text.
    pub toml: String,
}

/// Result of running embedded `[[test]]` cases on a candidate policy TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCheckResult {
    /// Whether syntax, compilation, and all tests succeeded.
    pub ok: bool,
    /// Number of test cases executed.
    pub tests_run: usize,
    /// Number of test cases passed.
    pub tests_passed: usize,
    /// Human-readable check output lines.
    pub lines: Vec<String>,
}

/// Result of planning a candidate policy TOML against the current roster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPlanResult {
    /// Whether the candidate policy compiled cleanly.
    pub ok: bool,
    /// SHA-256 plan hash required by [`PolicyApplyRequest`] to confirm exact diff.
    pub plan_hash: String,
    /// Reachability flows added by this change.
    pub added: Vec<String>,
    /// Reachability flows removed by this change.
    pub removed: Vec<String>,
    /// Warnings or error messages.
    pub warnings: Vec<String>,
}

/// Request to sign and apply a planned policy TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyApplyRequest {
    /// Candidate policy TOML text.
    pub toml: String,
    /// Plan hash previously returned by `policy_plan`.
    pub plan_hash: String,
    /// Bypass stale-base warning.
    #[serde(default)]
    pub force: bool,
}

/// Official GitHub CNSA 2.0 PQC software update status returned to Web, iOS, and Android clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    /// Running Hopak version.
    pub current_version: String,
    /// Official GitHub repository (`owner/repo`).
    pub repository: String,
    /// PQC verification suite description.
    pub pqc_suite: String,
    /// Number of configured trusted `ML-DSA-87` release public keys.
    pub trusted_key_count: usize,
    /// Detected package/binary install method (`deb` or `tarball`).
    pub install_method: String,
    /// Whether `hopak-update.timer` is enabled (`None` when systemd is unavailable).
    pub timer_enabled: Option<bool>,
    /// Latest release version discovered from GitHub, if checked.
    pub latest_version: Option<String>,
    /// Latest release tag on GitHub (e.g. `v0.5.0`), if checked.
    pub latest_tag: Option<String>,
    /// Whether a newer version than `current_version` is available.
    pub update_available: bool,
    /// `ML-DSA-87` verification status string.
    pub signature_status: Option<String>,
    /// Verified `ML-DSA-87` release signing key fingerprint.
    pub signing_key_fingerprint: Option<String>,
    /// Negotiated TLS 1.3 PQC key-exchange posture from the last GitHub contact.
    pub pqc_tls_posture: Option<String>,
    /// Official GitHub release URL.
    pub release_url: Option<String>,
    /// RFC 3339 publication timestamp.
    pub published_at: Option<String>,
    /// Unix timestamp of the last check.
    pub last_checked_at: Option<u64>,
    /// Unix timestamp of the last install or rollback.
    pub last_applied_at: Option<u64>,
    /// Summary of the most recent update outcome.
    pub last_outcome: Option<String>,
    /// Previous version available for rollback, if any.
    pub rollback_version: Option<String>,
}

/// Request to apply a PQC-verified official GitHub update.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateApplyRequest {
    /// Optional specific version or tag to install (defaults to latest official release).
    #[serde(default)]
    pub version: Option<String>,
    /// Consider pre-releases when selecting latest.
    #[serde(default)]
    pub include_prerelease: bool,
    /// Download and PQC-verify without modifying installed binaries or packages.
    #[serde(default)]
    pub dry_run: bool,
}

/// Request to manually ban an IP or IPv6 `/64` CIDR in UDP port defense.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenseBanRequest {
    /// IPv4 address, IPv6 address, or IPv6 `/64` CIDR prefix.
    pub target: String,
    /// Optional TTL duration string (`60s`, `10m`, `1h`, `1d`).
    #[serde(default)]
    pub ttl: Option<String>,
    /// Optional human note.
    #[serde(default)]
    pub reason: Option<String>,
}
