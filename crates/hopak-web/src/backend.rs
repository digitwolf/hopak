//! Port trait and typed DTOs bridging `hopak-web` to live Hopak operations (`hopakd`, `hopak-coord`,
//! and the sealed authority key).
//!
//! All DTO definitions live in the common Ring 1 crate [`hopak_admin`] and are re-exported here
//! so Web, TUI, CLI, MCP, iOS, and Android share a single source of truth.

pub use hopak_admin::hub_types::{
    EdgeBypassActionRequest, EdgeDnsActionRequest, EdgeExitSelectRequest, EdgeExtAddRequest,
    EdgeFailModeSetRequest, EdgeFeedsActionRequest, HubConfigSnapshot, HubEdgeConfig, HubEdgeSetupRequest,
    HubInitRequest, HubInitResult, HubJoinRequest, HubJoinResult, HubMemberConfig, HubNetcheckRequest,
    HubRekeyRequest, HubTunnelConfig, HubTunnelUpdateRequest,
};
pub use hopak_admin::types::{
    ActionOutcome, AuthorityCustodyView, AuthorityStatus, DefenseBanRequest, DeviceAddRequest,
    DeviceAddResult, DeviceExitRequest, DeviceRenewRequest, DoctorCheck, DoctorReport, InviteConfirmRequest,
    InviteCreateRequest, InviteCreateResult, NodeSetRequest, PendingRedemption, PolicyApplyRequest,
    PolicyCheckResult, PolicyDocument, PolicyPlanResult, RosterLogEntry, UpdateApplyRequest, UpdateStatus,
    serde_zeroizing,
};
use hopak_trust::Passphrase;
use serde_json::Value;

use crate::error::BackendError;
use crate::perms::VaultScope;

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
