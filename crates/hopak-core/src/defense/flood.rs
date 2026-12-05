//! Per-port Flood Mode hysteresis state machine (`designs/udp-port-defense-firewall.md` §3.1).
//!
//! Each protected local UDP port (`51820`–`51823`) tracks its own drop-counter window, unique
//! unknown-source churn, and `Normal -> Armed -> Cooldown -> Normal` transitions independently so
//! a volumetric `DDoS` on one tunnel port never starves another port and never flaps while drops
//! persist.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use super::config::DefenseConfig;
use super::snapshot::{DefenseCounters, FloodPhase, PortFloodStatus};
use super::types::DefenseAction;
use crate::Mono;

/// Hard upper bound on distinct local UDP ports tracked for Flood Mode (Hopak exposes at most 4
/// tunnel ports; 16 leaves headroom for custom port configurations while staying strictly bounded).
const MAX_FLOOD_TRACKED_PORTS: usize = 16;

/// Sliding window for accumulating kernel `defense_flood_drop_<port>` deltas before arming Flood
/// Mode (`3 s`, per §3.1).
const DROP_WINDOW: Duration = Duration::from_secs(3);

/// Sliding window for counting unique unknown offending sources on a port (`5 s`, per §3.1).
const CHURN_WINDOW: Duration = Duration::from_secs(5);

/// Fixed ring capacity for 3-second kernel drop samples (at 1 s busy ticks, 8 slots comfortably
/// covers sub-second bursts without heap allocation).
const DROP_RING_LEN: usize = 8;

#[derive(Debug, Clone, Copy, Default)]
struct DropSample {
    at: Mono,
    drops: u64,
    occupied: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortState {
    Normal,
    Armed {
        entered_at: Mono,
        hold_until: Option<Mono>,
        last_refresh_at: Mono,
    },
    Cooldown {
        entered_at: Mono,
        cooldown_started_at: Mono,
        last_refresh_at: Mono,
    },
}

impl PortState {
    const fn phase(self) -> FloodPhase {
        match self {
            Self::Normal => FloodPhase::Normal,
            Self::Armed { .. } => FloodPhase::Armed,
            Self::Cooldown { .. } => FloodPhase::Cooldown,
        }
    }

    const fn entered_at(self) -> Option<Mono> {
        match self {
            Self::Normal => None,
            Self::Armed { entered_at, .. } | Self::Cooldown { entered_at, .. } => Some(entered_at),
        }
    }
}

#[derive(Debug)]
struct PortFloodTracker {
    state: PortState,
    drop_ring: [DropSample; DROP_RING_LEN],
    drop_cursor: usize,
    last_counter_at: Option<Mono>,
    last_drop_rate_pps: u64,
    recent_sources: BTreeMap<IpAddr, Mono>,
}

impl Default for PortFloodTracker {
    fn default() -> Self {
        Self {
            state: PortState::Normal,
            drop_ring: [DropSample::default(); DROP_RING_LEN],
            drop_cursor: 0,
            last_counter_at: None,
            last_drop_rate_pps: 0,
            recent_sources: BTreeMap::new(),
        }
    }
}

impl PortFloodTracker {
    fn record_drop_delta(&mut self, delta: u64, now: Mono) {
        let elapsed_s = self
            .last_counter_at
            .map(|prev| now.since(prev).as_secs().max(1))
            .unwrap_or(1);
        self.last_counter_at = Some(now);
        self.last_drop_rate_pps = delta / elapsed_s;

        if delta > 0 {
            let slot = self.drop_cursor % DROP_RING_LEN;
            if let Some(sample) = self.drop_ring.get_mut(slot) {
                *sample = DropSample {
                    at: now,
                    drops: delta,
                    occupied: true,
                };
            }
            self.drop_cursor = self.drop_cursor.wrapping_add(1);
        }
    }

    fn drops_in_window(&self, now: Mono) -> u64 {
        self.drop_ring
            .iter()
            .filter(|s| s.occupied && now.since(s.at) <= DROP_WINDOW)
            .fold(0_u64, |acc, s| acc.saturating_add(s.drops))
    }

    fn current_drop_rate_pps(&self, now: Mono) -> u64 {
        match self.last_counter_at {
            Some(at) if now.since(at) <= DROP_WINDOW => self.last_drop_rate_pps,
            _ => 0,
        }
    }

    fn record_unknown_source(&mut self, src_ip: IpAddr, now: Mono, max_sources: usize) {
        self.prune_sources(now);
        if !self.recent_sources.contains_key(&src_ip)
            && self.recent_sources.len() >= max_sources
            && let Some(oldest_ip) = self
                .recent_sources
                .iter()
                .min_by_key(|(ip, seen)| (**seen, **ip))
                .map(|(ip, _)| *ip)
        {
            self.recent_sources.remove(&oldest_ip);
        }
        if self.recent_sources.contains_key(&src_ip) || self.recent_sources.len() < max_sources {
            self.recent_sources.insert(src_ip, now);
        }
    }

    fn prune_sources(&mut self, now: Mono) {
        self.recent_sources
            .retain(|_, &mut seen| now.since(seen) <= CHURN_WINDOW);
    }

    fn evaluate(
        &mut self,
        local_port: u16,
        now: Mono,
        cfg: &DefenseConfig,
        counters: &mut DefenseCounters,
        actions: &mut Vec<DefenseAction>,
    ) {
        self.prune_sources(now);
        let drops_3s = self.drops_in_window(now);
        let rate_pps = self.current_drop_rate_pps(now);
        let unique_sources = u32::try_from(self.recent_sources.len()).unwrap_or(u32::MAX);
        // Exit churn threshold is 1/4 of enter threshold (minimum 1) for hysteresis.
        let flood_exit_sources = (cfg.flood_enter_sources / 4).max(1);

        let should_arm = drops_3s >= cfg.flood_enter_drops || unique_sources >= cfg.flood_enter_sources;
        let still_hot = rate_pps > cfg.flood_exit_drops || unique_sources >= cfg.flood_enter_sources;
        let quiet_enough = rate_pps <= cfg.flood_exit_drops && unique_sources < flood_exit_sources;

        match self.state {
            PortState::Normal => {
                if should_arm {
                    let hold_until = if cfg.flood_min_hold.is_zero() {
                        None
                    } else {
                        Some(now.saturating_add(cfg.flood_min_hold))
                    };
                    self.state = PortState::Armed {
                        entered_at: now,
                        hold_until,
                        last_refresh_at: now,
                    };
                    counters.flood_entries = counters.flood_entries.saturating_add(1);
                    actions.push(DefenseAction::SetFloodPort {
                        local_port,
                        ttl: cfg.flood_kernel_ttl,
                    });
                }
            }
            PortState::Armed {
                entered_at,
                hold_until,
                mut last_refresh_at,
            } => {
                let hold_elapsed = hold_until.is_none_or(|hold| now >= hold);
                if hold_elapsed && quiet_enough {
                    if cfg.flood_exit_quiet.is_zero() {
                        self.state = PortState::Normal;
                        counters.flood_exits = counters.flood_exits.saturating_add(1);
                        actions.push(DefenseAction::ClearFloodPort { local_port });
                    } else {
                        maybe_refresh(local_port, now, cfg, &mut last_refresh_at, actions);
                        self.state = PortState::Cooldown {
                            entered_at,
                            cooldown_started_at: now,
                            last_refresh_at,
                        };
                    }
                } else {
                    maybe_refresh(local_port, now, cfg, &mut last_refresh_at, actions);
                    self.state = PortState::Armed {
                        entered_at,
                        hold_until: if hold_elapsed { None } else { hold_until },
                        last_refresh_at,
                    };
                }
            }
            PortState::Cooldown {
                entered_at,
                cooldown_started_at,
                mut last_refresh_at,
            } => {
                if still_hot {
                    maybe_refresh(local_port, now, cfg, &mut last_refresh_at, actions);
                    self.state = PortState::Armed {
                        entered_at,
                        hold_until: None,
                        last_refresh_at,
                    };
                } else if now.since(cooldown_started_at) >= cfg.flood_exit_quiet {
                    self.state = PortState::Normal;
                    counters.flood_exits = counters.flood_exits.saturating_add(1);
                    actions.push(DefenseAction::ClearFloodPort { local_port });
                } else {
                    maybe_refresh(local_port, now, cfg, &mut last_refresh_at, actions);
                    self.state = PortState::Cooldown {
                        entered_at,
                        cooldown_started_at,
                        last_refresh_at,
                    };
                }
            }
        }
    }

    fn next_deadline(&self, cfg: &DefenseConfig) -> Option<Mono> {
        match self.state {
            PortState::Normal => None,
            PortState::Armed {
                hold_until,
                last_refresh_at,
                ..
            } => {
                let refresh = last_refresh_at.saturating_add(cfg.flood_refresh_interval);
                Some(hold_until.map(|hold| refresh.min(hold)).unwrap_or(refresh))
            }
            PortState::Cooldown {
                cooldown_started_at,
                last_refresh_at,
                ..
            } => {
                let refresh = last_refresh_at.saturating_add(cfg.flood_refresh_interval);
                let exit = cooldown_started_at.saturating_add(cfg.flood_exit_quiet);
                Some(refresh.min(exit))
            }
        }
    }
}

fn maybe_refresh(
    local_port: u16,
    now: Mono,
    cfg: &DefenseConfig,
    last_refresh_at: &mut Mono,
    actions: &mut Vec<DefenseAction>,
) {
    if now.since(*last_refresh_at) >= cfg.flood_refresh_interval {
        *last_refresh_at = now;
        actions.push(DefenseAction::SetFloodPort {
            local_port,
            ttl: cfg.flood_kernel_ttl,
        });
    }
}

/// Bounded per-port Flood Mode registry.
#[derive(Debug, Default)]
pub(crate) struct FloodTable {
    ports: BTreeMap<u16, PortFloodTracker>,
}

impl FloodTable {
    pub(crate) fn is_port_flooding(&self, local_port: u16) -> bool {
        self.ports
            .get(&local_port)
            .is_some_and(|tracker| tracker.state.phase().is_active())
    }

    pub(crate) fn record_kernel_drops(
        &mut self,
        local_port: u16,
        delta: u64,
        now: Mono,
        cfg: &DefenseConfig,
        counters: &mut DefenseCounters,
        actions: &mut Vec<DefenseAction>,
    ) {
        let Some(tracker) = self.tracker_mut(local_port) else {
            return;
        };
        tracker.record_drop_delta(delta, now);
        tracker.evaluate(local_port, now, cfg, counters, actions);
    }

    pub(crate) fn record_unknown_source(
        &mut self,
        local_port: u16,
        src_ip: IpAddr,
        now: Mono,
        cfg: &DefenseConfig,
        counters: &mut DefenseCounters,
        actions: &mut Vec<DefenseAction>,
    ) {
        let Some(tracker) = self.tracker_mut(local_port) else {
            return;
        };
        let churn_cap = usize::try_from(cfg.flood_enter_sources)
            .unwrap_or(cfg.max_tracked_sources)
            .min(cfg.max_tracked_sources);
        tracker.record_unknown_source(src_ip, now, churn_cap);
        tracker.evaluate(local_port, now, cfg, counters, actions);
    }

    pub(crate) fn tick(
        &mut self,
        now: Mono,
        cfg: &DefenseConfig,
        counters: &mut DefenseCounters,
        actions: &mut Vec<DefenseAction>,
    ) {
        for (&local_port, tracker) in &mut self.ports {
            tracker.evaluate(local_port, now, cfg, counters, actions);
        }
    }

    pub(crate) fn next_deadline(&self, cfg: &DefenseConfig) -> Option<Mono> {
        self.ports
            .values()
            .filter_map(|tracker| tracker.next_deadline(cfg))
            .min()
    }

    pub(crate) fn active_flood_ports(&self) -> Vec<u16> {
        self.ports
            .iter()
            .filter(|(_, tracker)| tracker.state.phase().is_active())
            .map(|(&port, _)| port)
            .collect()
    }

    pub(crate) fn statuses(&self, now: Mono) -> Vec<PortFloodStatus> {
        self.ports
            .iter()
            .map(|(&local_port, tracker)| PortFloodStatus {
                local_port,
                phase: tracker.state.phase(),
                entered_at: tracker.state.entered_at(),
                recent_drops_per_sec: tracker.current_drop_rate_pps(now),
            })
            .collect()
    }

    pub(crate) fn shed_memory(&mut self) {
        for tracker in self.ports.values_mut() {
            if tracker.state.phase() == FloodPhase::Normal {
                tracker.recent_sources.clear();
            }
        }
    }

    fn tracker_mut(&mut self, local_port: u16) -> Option<&mut PortFloodTracker> {
        if !self.ports.contains_key(&local_port) && self.ports.len() >= MAX_FLOOD_TRACKED_PORTS {
            let evict = self
                .ports
                .iter()
                .find(|(_, t)| t.state.phase() == FloodPhase::Normal)
                .map(|(&port, _)| port)?;
            self.ports.remove(&evict);
        }
        Some(self.ports.entry(local_port).or_default())
    }
}
