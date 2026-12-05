//! Bounded JSON status snapshots for the userspace mesh engine (DESIGN.md sections 11.2 and 12.4).
//!
//! Snapshots carry strictly public operational state and never include private keys, preshared keys, or
//! join token seeds. Peer lists are hard-bounded to [`MAX_STATUS_PEERS`] (64, DESIGN.md section 11.2).

use std::net::SocketAddr;

use hopak_core::defense::DefenseMode;
use hopak_core::path::PathState;
use hopak_proto::{MeshId, NodeId, RosterHash, Serial, WgPublicKey};
use hopak_trust::EnrolFingerprint;

use crate::dns::DnsStats;
use crate::filter::FilterStats;

/// Maximum number of peers serialized into a status snapshot (DESIGN.md section 11.2).
pub const MAX_STATUS_PEERS: usize = 64;
/// Maximum byte length of `last_error` / `policy_fault` strings inside a status snapshot.
const MAX_ERROR_TEXT_LEN: usize = 256;

/// Lifecycle state of [`crate::MeshEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineState {
    /// Engine created but [`crate::MeshEngine::start`] has not run yet.
    Created,
    /// Bootstrapped from a join token, awaiting owner confirmation in a verified roster.
    Enrolling,
    /// Running as an active mesh member.
    Running,
    /// Suspended during OS sleep (`sleep` called; waiting for `wake`).
    Suspended,
    /// Member was revoked or removed from the active roster; all peers have been cut.
    Revoked,
    /// Engine was explicitly stopped.
    Stopped,
}

impl EngineState {
    /// Stable lowercase state label emitted in JSON snapshots.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Enrolling => "enrolling",
            Self::Running => "running",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
            Self::Stopped => "stopped",
        }
    }
}

/// Public operational status of a single peer inside [`StatusSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    /// Peer node id.
    pub node_id: NodeId,
    /// Peer WireGuard public key.
    pub public_key: WgPublicKey,
    /// Current path manager state for this peer, if tracked.
    pub path_state: Option<PathState>,
    /// Current endpoint reported by the backend snapshot.
    pub endpoint: Option<SocketAddr>,
    /// Age of the last handshake in whole seconds, if established.
    pub handshake_age_s: Option<u64>,
    /// Bytes received from this peer.
    pub rx_bytes: u64,
    /// Bytes sent to this peer.
    pub tx_bytes: u64,
    /// Whether gossip considers this peer's session live.
    pub live: bool,
}

/// Compact, secret-free UDP port defense summary included in [`StatusSnapshot`].
///
/// Carries only aggregate counts, posture, and active flood ports — never raw attacker or peer IPs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenseStatusSummary {
    /// Active defense enforcement posture (`enforce`, `monitor`, or `off`).
    pub mode: DefenseMode,
    /// Total currently active bans across IPv4 `/32`, IPv6 `/128`, and IPv6 `/64` scopes.
    pub active_bans: usize,
    /// Sorted list of local UDP ports currently in Flood Mode.
    pub flood_ports: Vec<u16>,
    /// Cumulative pre-crypto `FastDropCache` drops plus rejected invalid datagrams.
    pub total_drops: u64,
}

/// Bounded operational status snapshot of a [`crate::MeshEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSnapshot {
    /// Current lifecycle state.
    pub state: EngineState,
    /// Mesh identifier.
    pub mesh_id: MeshId,
    /// Local node id.
    pub node_id: NodeId,
    /// Local mesh WireGuard public key.
    pub public_key: WgPublicKey,
    /// Enrolment fingerprint while bootstrapping from a join token.
    pub enrol_fingerprint: Option<EnrolFingerprint>,
    /// Current verified roster serial, if a roster has been applied.
    pub roster_serial: Option<Serial>,
    /// Current verified roster hash, if a roster has been applied.
    pub roster_hash: Option<RosterHash>,
    /// Total peers currently known to the netmap (may exceed `peers.len()` if truncated).
    pub total_peers: usize,
    /// Bounded peer status entries (at most [`MAX_STATUS_PEERS`]).
    pub peers: Vec<PeerStatus>,
    /// Packet filter counters.
    pub filter: FilterStats,
    /// Mesh DNS responder counters.
    pub dns: DnsStats,
    /// Number of names currently loaded in the Mesh DNS zone.
    pub dns_zone_names: usize,
    /// UDP port defense summary (counts and flood ports only; zero raw IPs or secrets).
    pub defense: DefenseStatusSummary,
    /// Number of peers tracked by gossip.
    pub gossip_peers: usize,
    /// Total network change events handled.
    pub network_changes: u64,
    /// Total sleep transitions handled.
    pub sleep_count: u64,
    /// Total wake transitions handled.
    pub wake_count: u64,
    /// Most recent policy fault from the active netmap, if any.
    pub policy_fault: Option<String>,
    /// Most recent transient error description, if any.
    pub last_error: Option<String>,
}

impl StatusSnapshot {
    /// Serializes this snapshot as bounded JSON containing zero secret material.
    pub fn to_json(&self) -> String {
        let peers_json: Vec<serde_json::Value> = self
            .peers
            .iter()
            .take(MAX_STATUS_PEERS)
            .map(|peer| {
                serde_json::json!({
                    "node_id": peer.node_id.get(),
                    "public_key": peer.public_key.to_string(),
                    "path_state": peer.path_state.map(path_state_label),
                    "endpoint": peer.endpoint.map(|ep| ep.to_string()),
                    "handshake_age_s": peer.handshake_age_s,
                    "rx_bytes": peer.rx_bytes,
                    "tx_bytes": peer.tx_bytes,
                    "live": peer.live,
                })
            })
            .collect();

        serde_json::json!({
            "state": self.state.as_str(),
            "mesh_id": self.mesh_id.to_string(),
            "node_id": self.node_id.get(),
            "public_key": self.public_key.to_string(),
            "enrol_fingerprint": self.enrol_fingerprint.map(|fp| fp.to_string()),
            "roster_serial": self.roster_serial.map(u64::from),
            "roster_hash": self.roster_hash.map(|hash| hash.to_string()),
            "peer_count": self.total_peers,
            "peers": peers_json,
            "filter": {
                "accepted": self.filter.accepted,
                "accepted_reply": self.filter.accepted_reply,
                "control_consumed": self.filter.control_consumed,
                "dropped": self.filter.dropped,
                "active_flows": self.filter.active_flows,
            },
            "dns": {
                "zone_names": self.dns_zone_names,
                "queries": self.dns.queries,
                "records": self.dns.records,
                "nodata": self.dns.nodata,
                "nxdomain": self.dns.nxdomain,
                "refused": self.dns.refused,
                "malformed": self.dns.malformed,
            },
            "defense": {
                "mode": self.defense.mode.as_str(),
                "active_bans": self.defense.active_bans,
                "flood_ports": self.defense.flood_ports,
                "total_drops": self.defense.total_drops,
            },
            "gossip_peers": self.gossip_peers,
            "network_changes": self.network_changes,
            "sleep_count": self.sleep_count,
            "wake_count": self.wake_count,
            "policy_fault": self.policy_fault.as_deref().map(truncate_error),
            "last_error": self.last_error.as_deref().map(truncate_error),
        })
        .to_string()
    }
}

fn path_state_label(state: PathState) -> &'static str {
    match state {
        PathState::Static => "static",
        PathState::Passive => "passive",
        PathState::Relayed { .. } => "relayed",
        PathState::Probing { .. } => "probing",
        PathState::Direct => "direct",
        PathState::Suspect => "suspect",
        PathState::Unreachable => "unreachable",
    }
}

fn truncate_error(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        let next_len = out.len().saturating_add(ch.len_utf8());
        if next_len > MAX_ERROR_TEXT_LEN {
            break;
        }
        out.push(ch);
    }
    out
}
