//! Sans-IO adaptive UDP port defense state machine (`designs/udp-port-defense-firewall.md` §3.1).
//!
//! [`UdpDefense`] consumes coalesced cryptographic rejection telemetry, kernel `nflog` auto-ban
//! events, kernel drop-counter deltas, authenticated peer updates, and `PathManager` probe
//! candidate notifications, returning deterministic [`DefenseAction`] commands for Ring-2/3
//! drivers (`BanHandle` over `NETLINK_NETFILTER` on Linux and `FastDropCache` in `hopak-quinn` /
//! `hopak-engine`).
//!
//! # Guarantees
//!
//! - **Sans-IO & deterministic:** Never reads a clock, opens a socket, or uses randomized map
//!   seeds. All time enters via [`Mono`], and every map is a `BTreeMap`/`BTreeSet`.
//! - **Bounded memory:** Every table enforces compile-time and profile caps (`4096` Linux, `256`
//!   iOS, emergency `64` via [`DefenseEvent::ShedMemory`]) with deterministic eviction.
//! - **Spoof-proof & CGNAT-safe:** Allowlisted and active known-peer IPs can never be banned;
//!   peer IP protection is reference-counted across shared CGNAT/LAN endpoints.
//! - **Integer-only math:** Half-life score decay and Flood Mode hysteresis use exact integer
//!   arithmetic with saturating operations (zero floats, zero panics).

mod bans;
mod config;
mod flood;
mod handlers;
mod peers;
mod redact;
mod score;
mod snapshot;
mod types;

use std::net::IpAddr;

pub use config::{
    DEFAULT_BAN_SCORE_THRESHOLD, DEFAULT_BAN_TTLS, DEFAULT_FLOOD_ENTER_DROPS, DEFAULT_FLOOD_ENTER_SOURCES,
    DEFAULT_FLOOD_EXIT_DROPS, DEFAULT_FLOOD_EXIT_QUIET, DEFAULT_FLOOD_KERNEL_TTL, DEFAULT_FLOOD_MIN_HOLD,
    DEFAULT_FLOOD_REFRESH_INTERVAL, DEFAULT_KNOWN_PEER_EP_TTL, DEFAULT_KNOWN_PEER_IP_TTL,
    DEFAULT_PROBE_CANDIDATE_TTL, DEFAULT_SCORE_HALFLIFE, DEFAULT_STRIKE_MEMORY,
    DEFAULT_V6_NET_ESCALATION_COUNT, DEFAULT_V6_NET_ESCALATION_WINDOW, DefenseConfig, DefenseMode,
    DefenseProfile, DefenseSettingError, MAX_ACTIVE_BANS, MAX_ACTIVE_V6_NET_BANS, MAX_ALLOWLIST_ENTRIES,
    MAX_KNOWN_PEERS, MAX_MANUAL_BAN_TTL, MAX_TRACKED_SOURCES, MIN_TIMER_DURATION, MOBILE_MAX_ACTIVE_BANS,
    MOBILE_MAX_KNOWN_PEERS, MOBILE_MAX_TRACKED_SOURCES, NotrackPolicy, SHED_TRACKED_SOURCES,
    SHED_V6_PREFIXES,
};
pub use redact::{redact_ban_key_for_bugreport, redact_ip_for_bugreport};
pub use score::ipv6_net64;
pub use snapshot::{ActiveBanSummary, DefenseCounters, DefenseSnapshot, FloodPhase, PortFloodStatus};
pub use types::{BanKey, BanKeyParseError, BanOrigin, DefenseAction, DefenseEvent, RejectReason};

use crate::Mono;
use bans::BanTable;
use flood::FloodTable;
use peers::{KnownPeers, is_ip_allowlisted};
use score::{PrefixTable, SourceTable, StrikeTable};

/// Sans-IO adaptive UDP port defense state machine (`designs/udp-port-defense-firewall.md` §3.1).
#[derive(Debug)]
pub struct UdpDefense {
    config: DefenseConfig,
    tracked: SourceTable,
    v6_prefixes: PrefixTable,
    strikes: StrikeTable,
    bans: BanTable,
    peers: KnownPeers,
    flood: FloodTable,
    counters: DefenseCounters,
}

impl UdpDefense {
    /// Creates a new state machine with `config` (sanitized into compile-time safety bounds).
    pub fn new(config: DefenseConfig, _now: Mono) -> Self {
        Self {
            config: config.sanitized(),
            tracked: SourceTable::default(),
            v6_prefixes: PrefixTable::default(),
            strikes: StrikeTable::default(),
            bans: BanTable::default(),
            peers: KnownPeers::default(),
            flood: FloodTable::default(),
            counters: DefenseCounters::default(),
        }
    }

    /// Returns the active sanitized configuration.
    pub fn config(&self) -> &DefenseConfig {
        &self.config
    }

    /// Feeds one [`DefenseEvent`] at monotonic time `now` and returns deterministic
    /// [`DefenseAction`] commands for the Ring-2/3 driver to apply in order.
    pub fn step(&mut self, now: Mono, event: DefenseEvent) -> Vec<DefenseAction> {
        if self.config.mode == DefenseMode::Off {
            return Vec::new();
        }
        let mut actions = Vec::new();
        match event {
            DefenseEvent::Tick => {
                self.sweep_expired(now);
                self.flood
                    .tick(now, &self.config, &mut self.counters, &mut actions);
            }
            DefenseEvent::KernelCounters { port_flood_drops } => {
                for (local_port, delta) in port_flood_drops {
                    self.flood.record_kernel_drops(
                        local_port,
                        delta,
                        now,
                        &self.config,
                        &mut self.counters,
                        &mut actions,
                    );
                }
            }
            DefenseEvent::Reject {
                src_ip,
                src_port: _,
                local_port,
                reason,
                count,
            } => self.handle_reject(src_ip, local_port, reason, count, now, &mut actions),
            DefenseEvent::KernelAutoban { key, local_port } => {
                self.counters.record_reject(RejectReason::KernelAutoBan, 1);
                self.apply_kernel_autoban(key, local_port, 1, now, &mut actions);
            }
            DefenseEvent::PeerAuthenticated {
                endpoint,
                local_port: _,
            } => {
                self.unban_host_for_peer(endpoint.ip(), true, &mut actions);
                self.peers
                    .record_authenticated(endpoint, now, &self.config, &mut actions);
            }
            DefenseEvent::ProbeCandidates { endpoints } => {
                for endpoint in endpoints {
                    if self.bans.is_manually_banned(endpoint.ip(), now) {
                        continue;
                    }
                    self.unban_host_for_peer(endpoint.ip(), false, &mut actions);
                    self.peers
                        .record_probe_candidate(endpoint, now, &self.config, &mut actions);
                }
            }
            DefenseEvent::ProbeCandidatesFailed { endpoints } => {
                self.peers.fail_probe_candidates(&endpoints, &mut actions);
            }
            DefenseEvent::PeerRevoked { endpoints } => {
                self.peers.revoke_endpoints(&endpoints, now, &mut actions);
            }
            DefenseEvent::UpdateAllowlist(prefixes) => {
                self.handle_update_allowlist(prefixes, &mut actions);
            }
            DefenseEvent::ManualBan { key, ttl } => {
                self.handle_manual_ban(key, ttl, now, &mut actions);
            }
            DefenseEvent::ManualUnban { key } => {
                self.handle_manual_unban(key, &mut actions);
            }
            DefenseEvent::ShedMemory => self.shed_memory(now),
        }
        actions
    }

    /// Shrinks non-essential tracking state under low-memory pressure (iOS `< 8 MiB` headroom)
    /// while preserving all active bans, known peers, and allowlist entries.
    pub fn shed_memory(&mut self, now: Mono) {
        self.sweep_expired(now);
        self.tracked.shed_to(
            SHED_TRACKED_SOURCES.min(self.config.max_tracked_sources),
            now,
            self.config.score_halflife,
        );
        self.v6_prefixes.shed_to(
            SHED_V6_PREFIXES.min(self.config.max_tracked_sources),
            now,
            self.config.v6_net_escalation_window,
        );
        let bans = &self.bans;
        self.strikes.shed_keeping(
            SHED_TRACKED_SOURCES.min(self.config.max_active_bans),
            now,
            self.config.strike_memory,
            |key| bans.contains_key(key),
        );
        self.flood.shed_memory();
        self.counters.memory_sheds = self.counters.memory_sheds.saturating_add(1);
    }

    /// Returns the earliest monotonic time at which a timer-driven transition falls due.
    pub fn next_deadline(&self) -> Option<Mono> {
        if self.config.mode == DefenseMode::Off {
            return None;
        }
        [
            self.bans.next_deadline(),
            self.peers.next_deadline(),
            self.flood.next_deadline(&self.config),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Returns a deterministic point-in-time snapshot of active bans, flood states, and counters.
    pub fn snapshot(&self, now: Mono) -> DefenseSnapshot {
        let (active_bans, active_bans_v4, active_bans_v6, active_bans_v6_net) = self.bans.summarize_all(now);
        DefenseSnapshot {
            mode: self.config.mode,
            notrack: self.config.notrack,
            profile: self.config.profile,
            active_bans_v4,
            active_bans_v6,
            active_bans_v6_net,
            tracked_sources: self.tracked.len(),
            tracked_v6_prefixes: self.v6_prefixes.len(),
            known_peer_endpoints: self.peers.active_endpoint_count(now),
            known_peer_ips: self.peers.active_ip_count(now),
            flood_ports: self.flood.active_flood_ports(),
            port_flood_states: self.flood.statuses(now),
            active_bans,
            counters: self.counters,
        }
    }

    /// Returns up to `limit` active bans sorted deterministically by [`BanKey`].
    pub fn active_bans(&self, now: Mono, limit: usize) -> Vec<ActiveBanSummary> {
        self.bans.summarize_page(now, limit)
    }

    /// Pure fast-path enforcement check for userspace `FastDropCache` and tests.
    ///
    /// Returns `false` when mode is [`DefenseMode::Monitor`] or [`DefenseMode::Off`], or when
    /// `ip` is allowlisted or an active known peer IP (even if its `/64` is banned).
    pub fn is_banned(&self, ip: IpAddr, now: Mono) -> bool {
        if self.config.mode != DefenseMode::Enforce {
            return false;
        }
        if self.is_allowlisted(ip) || self.is_known_peer_ip(ip, now) {
            return false;
        }
        self.bans.matching_active_key(ip, now).is_some()
    }

    /// Returns `true` if `ip` is protected by the built-in or dynamic non-bannable allowlist.
    pub fn is_allowlisted(&self, ip: IpAddr) -> bool {
        is_ip_allowlisted(ip, &self.config)
    }

    /// Returns `true` if `ip` currently enjoys Tier-2 known-peer ban immunity at `now`.
    pub fn is_known_peer_ip(&self, ip: IpAddr, now: Mono) -> bool {
        self.peers.is_known_ip(ip, now)
    }
}
