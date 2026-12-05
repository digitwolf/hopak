//! Telemetry, counter, and point-in-time snapshot types for [`UdpDefense`](super::UdpDefense)
//! (`designs/udp-port-defense-firewall.md` §3.1, §3.3).

use std::time::Duration;

use super::config::{DefenseMode, DefenseProfile, NotrackPolicy};
use super::types::{BanKey, BanOrigin, RejectReason};
use crate::Mono;

/// Per-port Flood Mode hysteresis phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FloodPhase {
    /// Normal operation; port is not in `@flood_ports`.
    Normal,
    /// Under active flood; port is in `@flood_ports` and held for at least `flood_min_hold`.
    Armed,
    /// Post-hold quiet confirmation; port remains in `@flood_ports` until `flood_exit_quiet` elapses.
    Cooldown,
}

impl FloodPhase {
    /// Returns `true` when the port is currently armed in `@flood_ports` (`Armed` or `Cooldown`).
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Armed | Self::Cooldown)
    }

    /// Canonical lowercase phase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Armed => "armed",
            Self::Cooldown => "cooldown",
        }
    }
}

/// Snapshot of Flood Mode state for one local UDP port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortFloodStatus {
    /// Protected local UDP port.
    pub local_port: u16,
    /// Current hysteresis phase.
    pub phase: FloodPhase,
    /// Monotonic time when Flood Mode was entered, if currently active.
    pub entered_at: Option<Mono>,
    /// Most recent observed drop rate (packets/sec) for this port.
    pub recent_drops_per_sec: u64,
}

/// Summary of one active ban entry for `hopak defense bans` and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveBanSummary {
    /// Banned target key.
    pub key: BanKey,
    /// Provenance of the ban.
    pub origin: BanOrigin,
    /// Escalation strike count (`1` for first offense, `2` for second, `3` for max tier).
    pub strikes: u8,
    /// Total observed reject/autoban hits attributed to this ban.
    pub hits: u64,
    /// Remaining duration until expiry at the snapshot time.
    pub remaining: Duration,
    /// Monotonic expiration timestamp.
    pub expires_at: Mono,
}

/// Cumulative monotonic counters exposed by [`UdpDefense::snapshot`](super::UdpDefense::snapshot)
/// for Prometheus closed-label metrics and status reporting.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DefenseCounters {
    /// Total `RejectReason::SizeViolation` packets observed.
    pub rejects_size_violation: u64,
    /// Total `RejectReason::BadStealthTag` packets observed.
    pub rejects_bad_stealth_tag: u64,
    /// Total `RejectReason::Replay` packets observed.
    pub rejects_replay: u64,
    /// Total `RejectReason::MalformedInitial` packets observed.
    pub rejects_malformed_initial: u64,
    /// Total `RejectReason::UnknownPeer` packets observed.
    pub rejects_unknown_peer: u64,
    /// Total `RejectReason::KernelAutoBan` events observed.
    pub rejects_kernel_autoban: u64,
    /// Total `RejectReason::KernelGlobalCap` events observed.
    pub rejects_kernel_global_cap: u64,
    /// Total IPv4 `/32` bans installed.
    pub bans_installed_v4: u64,
    /// Total IPv6 `/128` bans installed.
    pub bans_installed_v6: u64,
    /// Total IPv6 `/64` prefix bans installed.
    pub bans_installed_v6_net: u64,
    /// Total bans expired naturally on tick.
    pub bans_expired: u64,
    /// Total active bans evicted due to capacity ceiling.
    pub bans_evicted: u64,
    /// Total operator manual bans refused due to allowlist or known-peer protection.
    pub manual_bans_rejected: u64,
    /// Total reject batches ignored because the source IP is a known peer.
    pub known_peer_reject_ignored: u64,
    /// Total reject batches ignored because the source IP is allowlisted.
    pub allowlist_reject_ignored: u64,
    /// Total tracked-source slots deterministically evicted under capacity pressure.
    pub tracked_sources_evicted: u64,
    /// Total per-port Flood Mode entries.
    pub flood_entries: u64,
    /// Total per-port Flood Mode clean exits.
    pub flood_exits: u64,
    /// Total `ShedMemory` passes completed.
    pub memory_sheds: u64,
}

impl DefenseCounters {
    /// Returns the cumulative count for a specific [`RejectReason`].
    pub const fn reject_count(&self, reason: RejectReason) -> u64 {
        match reason {
            RejectReason::SizeViolation => self.rejects_size_violation,
            RejectReason::BadStealthTag => self.rejects_bad_stealth_tag,
            RejectReason::Replay => self.rejects_replay,
            RejectReason::MalformedInitial => self.rejects_malformed_initial,
            RejectReason::UnknownPeer => self.rejects_unknown_peer,
            RejectReason::KernelAutoBan => self.rejects_kernel_autoban,
            RejectReason::KernelGlobalCap => self.rejects_kernel_global_cap,
        }
    }

    pub(crate) fn record_reject(&mut self, reason: RejectReason, count: u64) {
        let slot = match reason {
            RejectReason::SizeViolation => &mut self.rejects_size_violation,
            RejectReason::BadStealthTag => &mut self.rejects_bad_stealth_tag,
            RejectReason::Replay => &mut self.rejects_replay,
            RejectReason::MalformedInitial => &mut self.rejects_malformed_initial,
            RejectReason::UnknownPeer => &mut self.rejects_unknown_peer,
            RejectReason::KernelAutoBan => &mut self.rejects_kernel_autoban,
            RejectReason::KernelGlobalCap => &mut self.rejects_kernel_global_cap,
        };
        *slot = slot.saturating_add(count);
    }
}

/// Complete point-in-time snapshot of [`UdpDefense`](super::UdpDefense) for status, metrics, and
/// operator inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenseSnapshot {
    /// Configured enforcement posture.
    pub mode: DefenseMode,
    /// Configured `notrack` policy.
    pub notrack: NotrackPolicy,
    /// Configured resource profile.
    pub profile: DefenseProfile,
    /// Count of currently active IPv4 `/32` bans.
    pub active_bans_v4: usize,
    /// Count of currently active IPv6 `/128` bans.
    pub active_bans_v6: usize,
    /// Count of currently active IPv6 `/64` prefix bans.
    pub active_bans_v6_net: usize,
    /// Count of currently tracked offending sources.
    pub tracked_sources: usize,
    /// Count of currently tracked IPv6 `/64` prefix escalation buckets.
    pub tracked_v6_prefixes: usize,
    /// Count of currently active Tier-1 known peer endpoints.
    pub known_peer_endpoints: usize,
    /// Count of currently protected Tier-2 known peer IPs.
    pub known_peer_ips: usize,
    /// Sorted list of local UDP ports currently in Flood Mode (`Armed` or `Cooldown`).
    pub flood_ports: Vec<u16>,
    /// Detailed per-port Flood Mode states, sorted by port.
    pub port_flood_states: Vec<PortFloodStatus>,
    /// Active bans at `now`, sorted deterministically by [`BanKey`].
    pub active_bans: Vec<ActiveBanSummary>,
    /// Cumulative monotonic defense counters.
    pub counters: DefenseCounters,
}
