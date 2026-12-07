//! Port trait and typed DTOs bridging `hopak-web` to live Hopak operations (`hopakd`, `hopak-coord`,
//! and the sealed authority key).
//!
//! `hopak-web` consumes an implementation of [`AdminBackend`] through generics (`B: AdminBackend`),
//! keeping the HTTP/TLS/RBAC layer testable without root privileges or live kernel interfaces.

use hopak_trust::Passphrase;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::BackendError;
pub use crate::hub_types::{
    EdgeBypassActionRequest, EdgeDnsActionRequest, EdgeExitSelectRequest, EdgeExtAddRequest,
    EdgeFailModeSetRequest, EdgeFeedsActionRequest, HubConfigSnapshot, HubEdgeConfig, HubEdgeSetupRequest,
    HubInitRequest, HubInitResult, HubJoinRequest, HubJoinResult, HubMemberConfig, HubNetcheckRequest,
    HubRekeyRequest, HubTunnelConfig, HubTunnelUpdateRequest,
};
use crate::perms::VaultScope;

pub(crate) mod serde_zeroizing {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub(crate) fn serialize<S: Serializer>(
        val: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(val.as_str())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(deserializer).map(Zeroizing::new)
    }

    pub(super) mod opt {
        use serde::{Deserialize, Deserializer, Serializer};
        use zeroize::Zeroizing;

        #[expect(
            clippy::ref_option,
            reason = "serde(with) serialize signature requires &Option<T>"
        )]
        pub(crate) fn serialize<S: Serializer>(
            val: &Option<Zeroizing<String>>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match val {
                Some(s) => serializer.serialize_some(s.as_str()),
                None => serializer.serialize_none(),
            }
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Zeroizing<String>>, D::Error> {
            Option::<String>::deserialize(deserializer).map(|opt| opt.map(Zeroizing::new))
        }
    }
}

/// Authority key session-vault status returned to web and iOS clients.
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
    /// Summary counts.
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

/// Request to add a new stock/iOS WireGuard spoke (`hopak admin device add`).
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
/// Secret fields are wrapped in [`Zeroizing`] and redacted in [`std::fmt::Debug`].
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
}

impl std::fmt::Debug for DeviceAddResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAddResult")
            .field("name", &self.name)
            .field("roster_serial", &self.roster_serial)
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
    /// Mesh roles (`coordinator`, `relay`, `gateway`, `witness`).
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
    /// Join token (`hpk1.…`, zeroized on drop).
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

impl std::fmt::Debug for InviteCreateResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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

/// Official GitHub CNSA 2.0 PQC software update status returned to web and iOS clients.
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
    /// Latest release tag on GitHub (e.g. `v0.2.0`), if checked.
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

/// Port trait implemented by the Hopak composition root (`bin/hopak`) and test doubles.
pub trait AdminBackend: Send + Sync + 'static {
    /// Returns the agent's status JSON document.
    fn status(&self) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Runs host and agent diagnostic checks.
    fn doctor(&self) -> impl Future<Output = Result<DoctorReport, BackendError>> + Send;

    /// Returns Prometheus-format agent metrics.
    fn metrics(&self) -> impl Future<Output = Result<String, BackendError>> + Send;

    /// Returns verified roster history entries (newest first, bounded by `limit`).
    fn roster_log(
        &self,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<RosterLogEntry>, BackendError>> + Send;

    /// Reports whether the authority key is currently unlocked for `scope` in the session vault.
    fn authority_status(
        &self,
        scope: &VaultScope,
    ) -> impl Future<Output = Result<AuthorityStatus, BackendError>> + Send;

    /// Unseals the authority key with `passphrase` into zeroized memory scoped exclusively to
    /// `scope` for the configured idle window.
    fn authority_unlock(
        &self,
        scope: &VaultScope,
        passphrase: Passphrase,
    ) -> impl Future<Output = Result<AuthorityStatus, BackendError>> + Send;

    /// Immediately locks and zeroes `scope`'s cached authority key.
    fn authority_lock(
        &self,
        scope: &VaultScope,
    ) -> impl Future<Output = Result<AuthorityStatus, BackendError>> + Send;

    /// Returns adaptive UDP port defense status JSON.
    fn defense_status(&self) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Returns active UDP port defense bans JSON (bounded page).
    fn defense_bans(&self, limit: u32) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Manually bans an IP or IPv6 `/64` prefix.
    fn defense_ban(
        &self,
        req: DefenseBanRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Removes an active UDP defense ban.
    fn defense_unban(
        &self,
        target: String,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Signs a new spoke device into the roster and returns its one-time WireGuard config + QR SVG.
    fn device_add(
        &self,
        scope: &VaultScope,
        req: DeviceAddRequest,
    ) -> impl Future<Output = Result<DeviceAddResult, BackendError>> + Send;

    /// Renews a spoke device's expiry in the roster.
    fn device_renew(
        &self,
        scope: &VaultScope,
        req: DeviceRenewRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Enables or disables a spoke device's internet exit grant.
    fn device_exit(
        &self,
        scope: &VaultScope,
        req: DeviceExitRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Revokes a spoke device.
    fn device_rm(
        &self,
        scope: &VaultScope,
        name: String,
        force: bool,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Signs a member join invite into the roster and returns the one-time token + QR SVG.
    fn invite_create(
        &self,
        scope: &VaultScope,
        req: InviteCreateRequest,
    ) -> impl Future<Output = Result<InviteCreateResult, BackendError>> + Send;

    /// Lists pending unconfirmed enrolment redemptions waiting on the coordinator.
    fn invite_pending(&self) -> impl Future<Output = Result<Vec<PendingRedemption>, BackendError>> + Send;

    /// Confirms a pending enrolment redemption after fingerprint match.
    fn invite_confirm(
        &self,
        scope: &VaultScope,
        req: InviteConfirmRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Edits a mesh member's roles, tags, or endpoints.
    fn node_set(
        &self,
        scope: &VaultScope,
        req: NodeSetRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Revokes members, spokes, or open invites.
    fn revoke(
        &self,
        scope: &VaultScope,
        names: Vec<String>,
        force: bool,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Reads the current access policy TOML from the verified roster.
    fn policy_get(&self) -> impl Future<Output = Result<PolicyDocument, BackendError>> + Send;

    /// Runs syntax, compilation, and `[[test]]` cases on candidate policy TOML.
    fn policy_check(
        &self,
        toml: String,
    ) -> impl Future<Output = Result<PolicyCheckResult, BackendError>> + Send;

    /// Computes reachability diff and plan hash for candidate policy TOML.
    fn policy_plan(
        &self,
        toml: String,
    ) -> impl Future<Output = Result<PolicyPlanResult, BackendError>> + Send;

    /// Signs and applies candidate policy TOML whose plan hash matches.
    fn policy_apply(
        &self,
        scope: &VaultScope,
        req: PolicyApplyRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Returns cached official GitHub PQC update status, timer state, and rollback availability.
    fn update_status(&self) -> impl Future<Output = Result<UpdateStatus, BackendError>> + Send;

    /// Queries official GitHub Releases over PQC TLS 1.3, verifies the `ML-DSA-87` manifest, and
    /// returns the refreshed status.
    fn update_check(
        &self,
        include_prerelease: bool,
    ) -> impl Future<Output = Result<UpdateStatus, BackendError>> + Send;

    /// Downloads, verifies (`ML-DSA-87` + `SHA-384`), and installs an official GitHub release.
    fn update_apply(
        &self,
        req: UpdateApplyRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Restores the previous Hopak version from the local rollback snapshot.
    fn update_rollback(&self) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Returns a complete snapshot of this hub's configuration, tunnel/PQC settings, Edge Shield,
    /// and connections to peer hubs.
    fn hub_config(&self) -> impl Future<Output = Result<HubConfigSnapshot, BackendError>> + Send;

    /// Initializes a brand-new Hopak mesh on an uninitialized hub (`hopak admin init`) and unlocks
    /// the new authority key into `scope`'s session vault.
    fn hub_init(
        &self,
        scope: &VaultScope,
        req: HubInitRequest,
    ) -> impl Future<Output = Result<HubInitResult, BackendError>> + Send;

    /// Starts joining this hub to an existing hub's mesh using an `hpk1.` token (`hopak join --no-wait`),
    /// returning the 26-character out-of-band enrolment fingerprint.
    fn hub_join(
        &self,
        req: HubJoinRequest,
    ) -> impl Future<Output = Result<HubJoinResult, BackendError>> + Send;

    /// Rotates, stages (`announce`), or commits (`commit`) this hub's `hpk0` mesh WireGuard key.
    fn hub_rekey(
        &self,
        req: HubRekeyRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Validates and persists `<state_dir>/settings` tunnel, PQC, TCP/443 fallback, and defense settings.
    fn hub_tunnel_set(
        &self,
        req: HubTunnelUpdateRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Probes local interfaces, IPv4/IPv6 reachability, MTU, and optional peer-hub UDP endpoints.
    fn hub_netcheck(
        &self,
        req: HubNetcheckRequest,
    ) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Updates persistent Home Edge Shield settings (`edge.json`).
    fn hub_edge_setup(
        &self,
        req: HubEdgeSetupRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Imports an external WireGuard exit / hub trunk `.conf` profile (`hpk-ext0`).
    fn hub_edge_ext_add(
        &self,
        req: EdgeExtAddRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Wipes and removes a configured external WireGuard exit / hub trunk profile.
    fn hub_edge_ext_rm(
        &self,
        name: String,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Pins an active encrypted exit (`hopak:<hub>`, `ext:<profile>`) or restores `"auto"` failover.
    fn hub_edge_exit_select(
        &self,
        req: EdgeExitSelectRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Updates runtime Edge Shield failover posture (`open`, `closed`, or timed `emergency_open`).
    fn hub_edge_fail_mode(
        &self,
        req: EdgeFailModeSetRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Runs an Edge Shield DNS filtering or allow/block domain override command.
    fn hub_edge_dns(
        &self,
        req: EdgeDnsActionRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Adds or removes a LAN IPv4 split-tunnel exit bypass entry.
    fn hub_edge_bypass(
        &self,
        req: EdgeBypassActionRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;

    /// Enables, disables, TLS-1.3 updates, or reloads curated Threat-IP CIDR feeds.
    fn hub_edge_feeds(
        &self,
        req: EdgeFeedsActionRequest,
    ) -> impl Future<Output = Result<ActionOutcome, BackendError>> + Send;
}
