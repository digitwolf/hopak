//! Port trait and typed DTOs extending [`hopak_web::backend::AdminBackend`] with hub-local
//! diagnostics (`netcheck`, `bugreport`) and Home Edge Shield controls for `hopak-mcp`.
//!
//! `hopak-mcp` consumes an implementation of [`McpBackend`] through generics (`B: McpBackend`),
//! keeping the protocol, RBAC, and transport layers completely testable without root privileges
//! or live kernel interfaces.

use hopak_web::backend::AdminBackend;
use hopak_web::error::BackendError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Request to run `hopak netcheck` local interface, IPv4/IPv6, MTU, and UDP endpoint probes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetcheckRequest {
    /// Per-probe timeout in seconds (`1..=10`, default `2`).
    #[serde(default)]
    pub timeout_s: Option<u64>,
    /// Optional UDP endpoints (`host:port`) to probe for NAT mapping consistency.
    #[serde(default)]
    pub probes: Vec<String>,
}

/// Request to query Home Edge Shield behavioral threat events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeThreatsRequest {
    /// Maximum number of threat events to return (`1..=500`, default `50`).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Optional minimum severity filter (`low`, `medium`, `high`, `critical`).
    #[serde(default)]
    pub min_severity: Option<String>,
    /// Optional LAN client IP filter.
    #[serde(default)]
    pub client_ip: Option<String>,
}

/// Request to set Home Edge Shield fail mode (`open` or `closed`, with optional TTL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeFailModeRequest {
    /// Target fail mode (`"open"` or `"closed"`).
    pub mode: String,
    /// Optional auto-revert TTL in seconds (`0` or omitted for persistent).
    #[serde(default)]
    pub ttl_s: Option<u64>,
}

/// Request to control Home Edge Shield ad/malware DNS filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeDnsRequest {
    /// Action: `"stats"`, `"pause"`, `"resume"`, `"allow"`, `"block"`, `"unallow"`, or `"unblock"`.
    pub action: String,
    /// Domain name required for `"allow"`, `"block"`, `"unallow"`, and `"unblock"`.
    #[serde(default)]
    pub domain: Option<String>,
    /// Pause duration in seconds required for `"pause"`.
    #[serde(default)]
    pub pause_s: Option<u64>,
}

/// Request to quarantine or unquarantine a LAN client in Home Edge Shield.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeQuarantineRequest {
    /// LAN client IP address.
    pub client_ip: String,
    /// `true` to quarantine the client; `false` to lift quarantine.
    pub active: bool,
    /// Optional quarantine TTL in seconds (`0` or omitted for indefinite).
    #[serde(default)]
    pub ttl_s: Option<u64>,
    /// Optional audit reason recorded by the agent.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request to inspect or update Home Edge Shield exit-bypass targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeBypassRequest {
    /// Action: `"ls"`, `"add"`, or `"rm"`.
    pub action: String,
    /// Target IP, CIDR, or domain (required for `"add"` and `"rm"`).
    #[serde(default)]
    pub target: Option<String>,
    /// Optional reason recorded when adding a bypass entry.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Port trait implemented by the Hopak hub composition root (`bin/hopak`) and test doubles.
///
/// Extends [`AdminBackend`] (mesh status, doctor, metrics, roster log, authority vault, devices,
/// invites, nodes, policy, UDP defense, PQC updates) with local network diagnostics and Home Edge
/// Shield management.
pub trait McpBackend: AdminBackend + Send + Sync + 'static {
    /// Probes local interfaces, IPv4/IPv6 reachability, MTUs, and optional UDP NAT endpoints.
    fn netcheck(&self, req: NetcheckRequest) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Collects a redacted zero-secret diagnostic bundle for the local hub.
    fn bugreport(&self) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Returns Home Edge Shield live status JSON (mode, exits, DNS stats, firewall counters).
    fn edge_status(&self) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Returns recent Home Edge Shield behavioral threat events JSON.
    fn edge_threats(
        &self,
        req: EdgeThreatsRequest,
    ) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Returns observed Home Edge Shield LAN clients, risk scores, and quarantine status JSON.
    fn edge_clients(&self, limit: u32) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Selects the active Home Edge Shield exit (`"auto"`, `"mesh:<node>"`, or `"ext:<name>"`).
    fn edge_exit_select(&self, target: String) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Changes Home Edge Shield fail mode (`"open"` or `"closed"`).
    fn edge_fail_mode(
        &self,
        req: EdgeFailModeRequest,
    ) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Runs a Home Edge Shield DNS filtering command (`stats`, `pause`, `resume`, `allow`, `block`,
    /// `unallow`, `unblock`).
    fn edge_dns(&self, req: EdgeDnsRequest) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Quarantines or unquarantines a Home Edge Shield LAN client IP.
    fn edge_quarantine(
        &self,
        req: EdgeQuarantineRequest,
    ) -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Lists, adds, or removes Home Edge Shield exit bypass targets.
    fn edge_bypass(&self, req: EdgeBypassRequest)
    -> impl Future<Output = Result<Value, BackendError>> + Send;

    /// Queries status of or reloads Home Edge Shield threat/adblock feeds (`"status"` or `"reload"`).
    fn edge_feeds(&self, action: String) -> impl Future<Output = Result<Value, BackendError>> + Send;
}
