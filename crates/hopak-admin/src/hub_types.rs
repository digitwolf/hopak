//! Typed DTOs for configuring a Hopak hub, its tunnel/PQC data plane, Home Edge Shield, and
//! peer-hub connections across Web, TUI, MCP, iOS, and Android.
//!
//! Secret-bearing inputs (`passphrase`, join `token`, external WireGuard `.conf` `config`) are
//! wrapped in [`Zeroizing`] and redacted in manual [`fmt::Debug`] implementations.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::types::{AuthorityStatus, serde_zeroizing};

/// Configuration and live connection view of one mesh member (this hub or a connected peer hub).
#[expect(
    clippy::struct_excessive_bools,
    reason = "flat JSON wire DTO mirroring hub member capability and liveness flags"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubMemberConfig {
    /// Assigned mesh node ID.
    pub node_id: u16,
    /// Unique member name in the signed roster.
    pub name: String,
    /// Whether this entry represents the local hub itself.
    pub is_self: bool,
    /// Mesh IPv4 application address (`100.x.y.z`), if derived.
    pub app4: Option<String>,
    /// Mesh IPv6 ULA application address, if derived.
    pub app6: Option<String>,
    /// Assigned member roles (`coordinator`, `relay`, `gateway`, `witness`, `exit`, `edge`).
    pub roles: Vec<String>,
    /// Assigned policy tags.
    pub tags: Vec<String>,
    /// Configured static outer endpoints (`host:port`) dialed directly by other hubs.
    pub static_endpoints: Vec<String>,
    /// Gateway endpoint (`host:port`) published for spoke QR devices, if `gateway` role is set.
    pub spoke_endpoint: Option<String>,
    /// Authorized Hopak exit hubs in failover priority order (member names).
    pub allowed_exits: Vec<String>,
    /// Current path state reported by `PathManager` (`direct`, `relayed`, etc.).
    pub path: Option<String>,
    /// Detailed path state description.
    pub path_detail: Option<String>,
    /// Live outer peer endpoint observed on `hpk0`, if any.
    pub live_endpoint: Option<String>,
    /// Seconds since the most recent cryptographic handshake on `hpk0`.
    pub handshake_age_s: Option<u64>,
    /// Total received bytes from this peer on `hpk0`.
    pub rx_bytes: Option<u64>,
    /// Total transmitted bytes to this peer on `hpk0`.
    pub tx_bytes: Option<u64>,
    /// Whether in-band gossip considers this peer live.
    pub gossip_live: bool,
    /// Latest roster serial announced by this peer in gossip `Head` messages.
    pub gossip_serial: Option<u64>,
    /// Whether this member has published a `NodeRecord` containing a spoke gateway key (`gw_pub`).
    #[serde(default)]
    pub has_gateway_record: bool,
    /// Whether this member's `NodeRecord` publishes a post-quantum X.509 `hpk-gw0` SPKI commitment
    /// (`gw_quic_spki_commit`), allowing direct authority-signed X.509 spoke provisioning.
    #[serde(default)]
    pub has_gw_quic_spki: bool,
}

/// Persistent and live tunnel, PQC transport, UDP defense, and mesh-key settings for the local hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubTunnelConfig {
    /// Compiled backend capabilities (`wireguard`, `quinn`, or `both`).
    pub compiled_backends: String,
    /// Active mesh backend on `hpk0` (`kernel` or `quinn`).
    pub backend: String,
    /// Active spoke-gateway backend on `hpk-gw0` (`kernel` or `quinn`).
    pub gw_backend: String,
    /// Declared supported protocols (`wireguard`, `quinn`, or `both`).
    pub protocols: String,
    /// Mesh WireGuard UDP port (`51821` default).
    pub wg_port: u16,
    /// Spoke-gateway WireGuard UDP port (`51820` default).
    pub gw_port: u16,
    /// Mesh PQC QUIC UDP port (`51822` default).
    pub quic_port: u16,
    /// Spoke-gateway PQC QUIC UDP port (`51823` default).
    pub gw_quic_port: u16,
    /// QUIC X.509 certificate mode (`self-issued` or `owner-ca`).
    pub cert_mode: String,
    /// Whether Owner Root CA and participant DER certificates are present on disk.
    pub owner_ca_configured: bool,
    /// Post-quantum TLS 1.3 KEM group (`mlkem1024` or `x25519-mlkem768`).
    pub pq_kem: String,
    /// Post-quantum signature algorithm (`mldsa87` or `mldsa65`).
    pub pq_sig: String,
    /// Outer QUIC congestion controller (`unconstrained` or `bbr`).
    pub congestion: String,
    /// Automatic UDP-to-TCP/443 TLS 1.3 fallback policy (`auto`, `off`, or `force`).
    pub tcp_fallback: String,
    /// TCP port for TLS 1.3 fallback (`443` default).
    pub tcp_fallback_port: u16,
    /// Inbound TCP fallback listener policy (`auto`, `on`, or `off`).
    pub tcp_fallback_listen_mode: String,
    /// TLS SNI / HTTP `Host` header presented on TCP fallback connections.
    pub tcp_fallback_sni: String,
    /// Persistent UDP port defense posture (`enforce`, `monitor`, or `off`).
    pub defense_mode: String,
    /// Symmetric `notrack` policy (`auto`, `always`, or `never`).
    pub defense_notrack: String,
    /// Whether RFC 1918 LAN prefixes are allowlisted in UDP port defense.
    pub defense_allow_lan: bool,
    /// Explicit non-bannable IPv4/IPv6 CIDR allowlist entries.
    pub defense_allow: Vec<String>,
    /// Initial strike auto-ban TTL in seconds (`15..=3600`).
    pub defense_ban_ttl_s: u32,
    /// Strike score threshold triggering an automatic ban (`10..=1000`).
    pub defense_ban_threshold: u32,
    /// Unique unknown offending sources in 5 s triggering Flood Mode (`16..=4096`).
    pub defense_flood_sources: u32,
    /// Active `hpk0` mesh WireGuard public key.
    pub mesh_key: Option<String>,
    /// Staged next `hpk0` mesh WireGuard public key (`rekey --announce`), if any.
    pub next_mesh_key: Option<String>,
    /// Mesh key lifecycle state (`current`, `rotation_due`, or `expired`).
    pub mesh_key_lifecycle: Option<String>,
    /// Unix timestamp when the active mesh key was issued.
    pub mesh_key_issued_at: Option<u64>,
    /// Unix timestamp when soft 90-day key rotation becomes due.
    pub mesh_key_rotation_due_at: Option<u64>,
    /// Unix timestamp when hard 360-day key lifetime expires.
    pub mesh_key_expires_at: Option<u64>,
}

impl Default for HubTunnelConfig {
    fn default() -> Self {
        Self {
            compiled_backends: "both".to_owned(),
            backend: "quinn".to_owned(),
            gw_backend: "quinn".to_owned(),
            protocols: "both".to_owned(),
            wg_port: 51_821,
            gw_port: 51_820,
            quic_port: 51_822,
            gw_quic_port: 51_823,
            cert_mode: "self-issued".to_owned(),
            owner_ca_configured: false,
            pq_kem: "mlkem1024".to_owned(),
            pq_sig: "mldsa87".to_owned(),
            congestion: "unconstrained".to_owned(),
            tcp_fallback: "auto".to_owned(),
            tcp_fallback_port: 443,
            tcp_fallback_listen_mode: "auto".to_owned(),
            tcp_fallback_sni: "relay.hopak.internal".to_owned(),
            defense_mode: "enforce".to_owned(),
            defense_notrack: "auto".to_owned(),
            defense_allow_lan: true,
            defense_allow: Vec::new(),
            defense_ban_ttl_s: 60,
            defense_ban_threshold: 30,
            defense_flood_sources: 128,
            mesh_key: None,
            next_mesh_key: None,
            mesh_key_lifecycle: None,
            mesh_key_issued_at: None,
            mesh_key_rotation_due_at: None,
            mesh_key_expires_at: None,
        }
    }
}

/// Combined persistent (`edge.json`) and live (`hopakd`) Home Edge Shield & exit-trunk view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubEdgeConfig {
    /// Sanitized `edge.json` settings (interfaces, mode, `fail_mode`, DNS, `ext_exits` metadata).
    pub settings: Value,
    /// Live Edge Shield runtime status from `hopakd` (exits with health/RTT, DNS & nft counters).
    pub live: Option<Value>,
    /// Curated Tier-1 and Tier-2 Threat-IP CIDR feed presets and local freshness stats.
    pub feed_presets: Vec<Value>,
}

impl Default for HubEdgeConfig {
    fn default() -> Self {
        Self {
            settings: json!({ "mode": "off", "ext_exits": [] }),
            live: None,
            feed_presets: Vec::new(),
        }
    }
}

/// Full snapshot of the local hub's configuration, onboarding state, and peer-hub connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubConfigSnapshot {
    /// Whether `hopakd` has been initialized into or joined to a mesh.
    pub initialised: bool,
    /// Whether a sealed authority key or TPM bundle is present in `admin_dir` on this hub.
    pub has_authority_key: bool,
    /// Whether a hardware TPM 2.0 (`/dev/tpmrm0`) is accessible on this hub for default provisioning.
    #[serde(default)]
    pub tpm_available: bool,
    /// Active authority key custody mode (`"tpm_pcr_only"`, `"tpm_pin"`, `"software_v2"`,
    /// `"software_v1"`, or `"none"`).
    #[serde(default)]
    pub authority_custody: Option<String>,
    /// Active authority signature algorithm (`"HybridP256MlDsa87"`, `"HybridEd25519MlDsa87"`, `"Ed25519"`).
    #[serde(default)]
    pub authority_algorithm: Option<String>,
    /// Local node ID, once initialized or joining.
    pub node_id: Option<u16>,
    /// Local hub name in the signed roster, if listed.
    pub hub_name: Option<String>,
    /// Hex-encoded 32-byte mesh ID, once initialized or joining.
    pub mesh_id: Option<String>,
    /// Mesh IPv4 `/24` prefix from the signed roster, if present.
    pub mesh4: Option<String>,
    /// Mesh DNS suffix (defaults to `"mesh.internal"`).
    pub dns_suffix: String,
    /// Current verified roster serial number, if present.
    pub roster_serial: Option<u64>,
    /// Live enrolment view while this hub is joining an existing primary hub.
    pub enrolment: Option<Value>,
    /// Live coordinator connection view from `hopakd`.
    pub coordinator: Option<Value>,
    /// All members in the roster (this hub + connected hubs), merged with live path/gossip telemetry.
    pub members: Vec<HubMemberConfig>,
    /// Persistent and live tunnel, PQC transport, UDP defense, and mesh-key settings.
    pub tunnel: HubTunnelConfig,
    /// Persistent and live Home Edge Shield & exit-trunk configuration.
    pub edge: HubEdgeConfig,
}

impl Default for HubConfigSnapshot {
    fn default() -> Self {
        Self {
            initialised: true,
            has_authority_key: true,
            tpm_available: false,
            authority_custody: None,
            authority_algorithm: None,
            node_id: Some(1),
            hub_name: Some("hub".to_owned()),
            mesh_id: None,
            mesh4: Some("100.80.7.0/24".to_owned()),
            dns_suffix: "mesh.internal".to_owned(),
            roster_serial: Some(1),
            enrolment: None,
            coordinator: None,
            members: Vec::new(),
            tunnel: HubTunnelConfig::default(),
            edge: HubEdgeConfig::default(),
        }
    }
}

/// Request to initialize a brand-new Hopak mesh on an uninitialized hub (`hopak admin init`).
#[derive(Clone, Serialize, Deserialize)]
pub struct HubInitRequest {
    /// Hub member name in the new mesh (e.g. `hub`).
    pub name: String,
    /// Public DNS name or IP (`host[:port]`) where spoke devices reach this hub.
    pub endpoint: String,
    /// Desired custody mode: `"auto"`, `"tpm_pcr_only"`, `"tpm_pin"`, or `"software"`.
    #[serde(default)]
    pub custody: Option<String>,
    /// Passphrase or TPM owner PIN (empty/omitted for PIN-less PCR-only TPM 2.0).
    #[serde(default, with = "serde_zeroizing")]
    pub passphrase: Zeroizing<String>,
}

impl fmt::Debug for HubInitRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubInitRequest")
            .field("name", &self.name)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// Result of initializing a new mesh on the local hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubInitResult {
    /// Hub name recorded in Roster #1.
    pub name: String,
    /// Hex-encoded 32-byte mesh ID.
    pub mesh_id: String,
    /// Allocated mesh IPv4 subnet (e.g. `100.80.7.0/24`).
    pub mesh4: String,
    /// Resolved gateway endpoint (`host:port`).
    pub endpoint: String,
    /// Initial roster serial (`1`).
    pub roster_serial: u64,
    /// Unlocked session vault status so the admin can immediately sign subsequent changes.
    pub authority: AuthorityStatus,
    /// Step-by-step agent and coordinator initialization report lines.
    pub details: Vec<String>,
}

/// Request to join this hub to another hub's mesh using a one-time `hpk1.`/`hpk2.` invitation token.
#[derive(Clone, Serialize, Deserialize)]
pub struct HubJoinRequest {
    /// Invitation token (`hpk1.<base64url>` or `hpk2.<base64url>`), wiped on drop.
    #[serde(with = "serde_zeroizing")]
    pub token: Zeroizing<String>,
}

impl fmt::Debug for HubJoinRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubJoinRequest").finish_non_exhaustive()
    }
}

/// Result of starting an enrolment against an existing primary hub (`hopak join --no-wait`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubJoinResult {
    /// Assigned node ID from the invitation token.
    pub node_id: u16,
    /// Coordinator host node ID named in the invitation token.
    pub coordinator_id: u16,
    /// Hex-encoded 32-byte mesh ID.
    pub mesh_id: String,
    /// 26-character base32 out-of-band enrolment fingerprint to confirm on the primary hub.
    pub fingerprint: String,
    /// Unix timestamp when the invitation token lapses.
    pub not_after: u64,
    /// Human-readable status notes.
    pub details: Vec<String>,
}

/// Request to rotate, stage (`announce`), or commit (`commit`) this hub's `hpk0` mesh key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubRekeyRequest {
    /// Rotation phase: `"rotate"` (default immediate), `"announce"`, or `"commit"`.
    #[serde(default)]
    pub phase: Option<String>,
    /// Bypass the static-host guard when rotating immediately on a relay/gateway/coordinator.
    #[serde(default)]
    pub force: bool,
}

/// Request to update persistent hub tunnel, PQC transport, TCP/443 fallback, and defense settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubTunnelUpdateRequest {
    /// Active mesh backend (`"kernel"` or `"quinn"`).
    #[serde(default)]
    pub backend: Option<String>,
    /// Active spoke-gateway backend (`"kernel"` or `"quinn"`).
    #[serde(default)]
    pub gw_backend: Option<String>,
    /// Supported protocols (`"wireguard"`, `"quinn"`, or `"both"`).
    #[serde(default)]
    pub protocols: Option<String>,
    /// Dedicated mesh QUIC UDP port (`1..=65535`).
    #[serde(default)]
    pub quic_port: Option<u16>,
    /// Dedicated spoke-gateway QUIC UDP port (`1..=65535`).
    #[serde(default)]
    pub gw_quic_port: Option<u16>,
    /// QUIC X.509 certificate mode (`"self-issued"` or `"owner-ca"`).
    #[serde(default)]
    pub cert_mode: Option<String>,
    /// Post-quantum KEM group (`"mlkem1024"` or `"x25519-mlkem768"`).
    #[serde(default)]
    pub pq_kem: Option<String>,
    /// Post-quantum signature algorithm (`"mldsa87"` or `"mldsa65"`).
    #[serde(default)]
    pub pq_sig: Option<String>,
    /// QUIC congestion controller (`"unconstrained"` or `"bbr"`).
    #[serde(default)]
    pub congestion: Option<String>,
    /// Automatic TCP/443 fallback policy (`"auto"`, `"off"`, or `"force"`).
    #[serde(default)]
    pub tcp_fallback: Option<String>,
    /// TCP fallback port (`1..=65535`).
    #[serde(default)]
    pub tcp_fallback_port: Option<u16>,
    /// Inbound TCP fallback listener policy (`"auto"`, `"on"`, or `"off"`).
    #[serde(default)]
    pub tcp_fallback_listen_mode: Option<String>,
    /// TLS SNI / HTTP `Host` header for TCP fallback.
    #[serde(default)]
    pub tcp_fallback_sni: Option<String>,
    /// Persistent UDP defense mode (`"enforce"`, `"monitor"`, or `"off"`).
    #[serde(default)]
    pub defense_mode: Option<String>,
    /// Persistent `notrack` policy (`"auto"`, `"always"`, or `"never"`).
    #[serde(default)]
    pub defense_notrack: Option<String>,
    /// Whether RFC 1918 LAN prefixes are allowlisted.
    #[serde(default)]
    pub defense_allow_lan: Option<bool>,
    /// Replacement explicit CIDR allowlist entries.
    #[serde(default)]
    pub defense_allow: Option<Vec<String>>,
    /// Initial strike auto-ban TTL in seconds (`15..=3600`).
    #[serde(default)]
    pub defense_ban_ttl_s: Option<u32>,
    /// Strike score threshold triggering an automatic ban (`10..=1000`).
    #[serde(default)]
    pub defense_ban_threshold: Option<u32>,
    /// Unique unknown offending sources in 5 s triggering Flood Mode (`16..=4096`).
    #[serde(default)]
    pub defense_flood_sources: Option<u32>,
}

/// Request to probe local interfaces, IPv4/IPv6 reachability, MTU, and peer-hub UDP endpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubNetcheckRequest {
    /// Per-probe timeout in seconds (`1..=10`, default `2`).
    #[serde(default)]
    pub timeout_s: Option<u64>,
    /// Optional peer-hub UDP endpoints (`host:port`, at most 8) to probe.
    #[serde(default)]
    pub probes: Vec<String>,
}

/// Request to update persistent Home Edge Shield settings (`edge.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubEdgeSetupRequest {
    /// Enforcement posture (`"off"`, `"monitor"`, or `"enforce"`).
    #[serde(default)]
    pub mode: Option<String>,
    /// Upstream WAN interface name (e.g. `"eth0"`).
    #[serde(default)]
    pub wan_if: Option<String>,
    /// Downstream LAN interface name (e.g. `"eth1"`).
    #[serde(default)]
    pub lan_if: Option<String>,
    /// Home LAN IPv4 prefix (e.g. `"192.0.2.0/24"`).
    #[serde(default)]
    pub lan_cidr: Option<String>,
    /// Router LAN gateway IPv4 address (e.g. `"192.0.2.1"`).
    #[serde(default)]
    pub lan_gw_ip: Option<String>,
    /// Downstream router topology (`"bridge"` or `"nat_downstream"`).
    #[serde(default)]
    pub lan_topology: Option<String>,
    /// Failover posture (`"open"` or `"closed"`).
    #[serde(default)]
    pub fail_mode: Option<String>,
    /// IPv6 handling (`"block_lan_leak"` or `"tunnel"`).
    #[serde(default)]
    pub ipv6_mode: Option<String>,
    /// Intercept hardcoded LAN port-53 DNS and block `DoT`/`DoH` bypasses.
    #[serde(default)]
    pub enforce_dns: Option<bool>,
    /// Whether LAN clients can reach Hopak mesh prefixes directly.
    #[serde(default)]
    pub allow_lan_to_mesh: Option<bool>,
    /// Optional upstream modem diagnostics IPv4 (empty string clears to `None`).
    #[serde(default)]
    pub modem_ui_ip: Option<String>,
    /// Upstream DNS resolver socket addresses (`ip:port` or `ip`, port defaults to `53`).
    #[serde(default)]
    pub upstream_dns: Option<Vec<String>>,
}

/// Request to import an external WireGuard exit / hub trunk `.conf` profile (`hpk-ext0`).
#[derive(Clone, Serialize, Deserialize)]
pub struct EdgeExtAddRequest {
    /// Profile slug (`1..=32` lowercase ASCII alphanumerics, `-`, or `_`).
    pub name: String,
    /// Standard WireGuard `.conf` contents (`[Interface]` + `[Peer]`), wiped on drop.
    #[serde(with = "serde_zeroizing")]
    pub config: Zeroizing<String>,
}

impl fmt::Debug for EdgeExtAddRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeExtAddRequest")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Request to pin an active encrypted exit hub/profile or restore automatic priority failover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeExitSelectRequest {
    /// Target exit (`"auto"`, `"hopak:<hub>"`, `"node:<id>"`, or `"ext:<profile>"`).
    pub target: String,
}

/// Request to switch runtime Edge Shield failover mode (`open`, `closed`, or timed `emergency_open`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeFailModeSetRequest {
    /// Mode (`"open"`, `"closed"`, or `"emergency_open"`).
    pub mode: String,
    /// Optional duration for `"emergency_open"` (e.g. `"30m"`).
    #[serde(default)]
    pub ttl: Option<String>,
}

/// Request to control Edge Shield DNS ad/malware filtering and domain allow/block overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeDnsActionRequest {
    /// Action (`"pause"`, `"resume"`, `"allow"`, `"block"`, `"unallow"`, or `"unblock"`).
    pub action: String,
    /// Domain name for allow/block actions.
    #[serde(default)]
    pub domain: Option<String>,
    /// Pause duration string (e.g. `"10m"`, `"1h"`) when `action == "pause"`.
    #[serde(default)]
    pub ttl: Option<String>,
}

/// Request to add or remove a LAN IPv4 split-tunnel exit bypass entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeBypassActionRequest {
    /// Action (`"add"` or `"rm"`).
    pub action: String,
    /// Target IPv4 address or CIDR.
    pub target: String,
}

/// Request to enable, disable, TLS-1.3 update, or kernel-reload curated Threat-IP CIDR feeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeFeedsActionRequest {
    /// Action (`"enable"`, `"disable"`, `"update"`, or `"reload"`).
    pub action: String,
    /// Curated preset ID (`"tier1"`, `"spamhaus-drop"`, `"feodo-c2"`, etc.) when enabling/disabling/updating.
    #[serde(default)]
    pub preset: Option<String>,
}
