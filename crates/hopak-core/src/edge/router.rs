//! Deterministic sans-IO exit selection, failover, and fail-open / fail-closed state machine
//! (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §3.4).

use std::collections::BTreeMap;
use std::time::Duration;

use crate::Mono;
use crate::edge::config::{EdgeConfig, ExitTarget, FailMode, MAX_EMERGENCY_FAIL_OPEN_TTL, MAX_EXITS};

/// Active routing posture of [`EdgeRouter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitState {
    /// Home LAN traffic is routed through this healthy remote exit (`hpk0` or `hpk-ext0`).
    Active(ExitTarget),
    /// All configured exits are unreachable and `fail_mode == FailMode::Open`: home LAN traffic flows
    /// through ISP WAN under full firewall, Threat IP, DNS ad/malware blocking, and `DoT` protection.
    FailOpenDegraded,
    /// All configured exits are unreachable and `fail_mode == FailMode::Closed`: hard kill switch active.
    FailClosed,
    /// Operator explicitly granted a temporary fail-open window from `FailClosed` until `until`.
    EmergencyFailOpen {
        /// Monotonic instant when the temporary bypass automatically expires back to `FailClosed`.
        until: Mono,
    },
}

impl ExitState {
    /// Whether LAN -> WAN cleartext gate (`@edge_fail_open_active`) should be open right now.
    pub const fn allows_wan_fallback(&self) -> bool {
        matches!(self, Self::FailOpenDegraded | Self::EmergencyFailOpen { .. })
    }

    /// Returns the active exit target if currently routing through a remote tunnel.
    pub const fn active_target(&self) -> Option<&ExitTarget> {
        match self {
            Self::Active(target) => Some(target),
            Self::FailOpenDegraded | Self::FailClosed | Self::EmergencyFailOpen { .. } => None,
        }
    }
}

/// Observed health of a single configured exit target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitHealth {
    /// No probe result has arrived yet since startup or reconfiguration.
    Unknown,
    /// Exit answered its most recent health probe.
    Healthy {
        /// Most recent measured round-trip latency in milliseconds.
        rtt_ms: u32,
        /// Monotonic instant when continuous health began (used for `recovery_hold` hysteresis).
        healthy_since: Mono,
        /// Monotonic instant of the latest successful probe.
        last_ok: Mono,
    },
    /// Exit missed at least one probe but has not exceeded `failover_grace`.
    Suspect {
        /// Consecutive missed probes.
        missed: u8,
        /// Monotonic instant of the first consecutive miss.
        since: Mono,
    },
    /// Exit exceeded `failover_grace` (or was reported unreachable by peer standing).
    Unhealthy {
        /// Monotonic instant when the outage began.
        since: Mono,
    },
}

impl ExitHealth {
    /// Returns `true` if the exit is currently healthy.
    pub const fn is_healthy(&self) -> bool {
        matches!(self, Self::Healthy { .. })
    }

    /// Returns the last observed RTT in milliseconds if healthy.
    pub const fn rtt_ms(&self) -> Option<u32> {
        match self {
            Self::Healthy { rtt_ms, .. } => Some(*rtt_ms),
            Self::Unknown | Self::Suspect { .. } | Self::Unhealthy { .. } => None,
        }
    }
}

/// Input events fed into [`EdgeRouter::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeEvent {
    /// Periodic driver tick (`1 s` when degraded/suspect, `5 s` steady).
    Tick,
    /// Result of an exit liveness probe (UDP 8766 `ProbeAck` for Hopak exits; WG handshake + tunnel probe
    /// for `hpk-ext0`). `rtt_ms = None` signals a missed/timed-out probe.
    ExitProbeResult {
        /// Target that was probed.
        target: ExitTarget,
        /// Round-trip time in milliseconds, or `None` on timeout/failure.
        rtt_ms: Option<u32>,
    },
    /// Updated priority list of authorized exit targets (from verified `Netmap::allowed_exits` merged
    /// with local `hpk-ext0` profiles).
    ExitsUpdated(Vec<ExitTarget>),
    /// Operator manually pinned a specific exit (`Some(target)`) or restored automatic priority (`None`).
    OperatorSelectExit(Option<ExitTarget>),
    /// Operator switched `fail_mode` (`open` or `closed`) live.
    OperatorSetFailMode(FailMode),
    /// Operator granted temporary emergency fail-open while in `FailMode::Closed`.
    OperatorEmergencyFailOpen {
        /// Requested lifetime (clamped to [`MAX_EMERGENCY_FAIL_OPEN_TTL`]).
        ttl: Duration,
    },
    /// Operator cancelled an active emergency fail-open override immediately.
    OperatorCancelEmergencyFailOpen,
}

/// Deterministic side-effect actions emitted by [`EdgeRouter::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeAction {
    /// Driver must update policy routing table `87` and `hpk0` `0.0.0.0/0` peer to this target (`None`
    /// clears default route in table `87` or installs `unreachable` when fail-closed).
    SetActiveExit(Option<ExitTarget>),
    /// Driver must toggle `@edge_fail_open_active` over `NETLINK_NETFILTER`.
    SetFailOpenGate(bool),
    /// Structured transition event for audit log and threat monitor.
    StateChanged {
        /// Previous state.
        from: ExitState,
        /// New state.
        to: ExitState,
        /// Short machine-readable transition cause.
        reason: &'static str,
    },
}

/// Snapshot of one exit target for status/CLI/dashboard display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitTargetStatus {
    /// Exit identifier (`hopak:<id>` or `ext:<name>`).
    pub target: ExitTarget,
    /// Current health state.
    pub health: ExitHealth,
    /// Whether this target is the active egress route.
    pub active: bool,
    /// Whether this target is pinned by the operator.
    pub pinned: bool,
}

/// Immutable status snapshot of [`EdgeRouter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeRouterSnapshot {
    /// Current routing state.
    pub state: ExitState,
    /// Configured outage posture (`open` or `closed`).
    pub fail_mode: FailMode,
    /// Operator-pinned exit, if any.
    pub pinned_exit: Option<ExitTarget>,
    /// Per-exit health status in priority order.
    pub exits: Vec<ExitTargetStatus>,
    /// Total number of exit failovers executed since start.
    pub failover_count: u64,
    /// Total number of fail-open degraded entries since start.
    pub fail_open_count: u64,
    /// Total number of fail-closed kill-switch entries since start.
    pub fail_closed_count: u64,
}

/// Deterministic sans-IO exit failover and fail-open / fail-closed state machine.
#[derive(Debug)]
pub struct EdgeRouter {
    config: EdgeConfig,
    exits: Vec<ExitTarget>,
    health: BTreeMap<ExitTarget, ExitHealth>,
    pinned: Option<ExitTarget>,
    state: ExitState,
    failover_count: u64,
    fail_open_count: u64,
    fail_closed_count: u64,
}

impl EdgeRouter {
    /// Creates a new [`EdgeRouter`] starting in `FailOpenDegraded` (when `fail_mode == Open`) or
    /// `FailClosed` (when `fail_mode == Closed`) until the first exit probe confirms liveness.
    pub fn new(config: EdgeConfig) -> Self {
        let exits: Vec<ExitTarget> = config.exits.iter().take(MAX_EXITS).cloned().collect();
        let mut health = BTreeMap::new();
        for target in &exits {
            health.insert(target.clone(), ExitHealth::Unknown);
        }
        let initial_state = match config.fail_mode {
            FailMode::Open => ExitState::FailOpenDegraded,
            FailMode::Closed => ExitState::FailClosed,
        };
        Self {
            config,
            exits,
            health,
            pinned: None,
            state: initial_state,
            failover_count: 0,
            fail_open_count: 0,
            fail_closed_count: 0,
        }
    }

    /// Current routing posture.
    #[inline]
    pub const fn state(&self) -> &ExitState {
        &self.state
    }

    /// Configured outage fail mode.
    #[inline]
    pub const fn fail_mode(&self) -> FailMode {
        self.config.fail_mode
    }

    /// Returns a deterministic status snapshot for `hopak edge status`, `hopak dash`, and `hopak metrics`.
    pub fn snapshot(&self) -> EdgeRouterSnapshot {
        let exits = self
            .exits
            .iter()
            .map(|target| ExitTargetStatus {
                target: target.clone(),
                health: self.health.get(target).copied().unwrap_or(ExitHealth::Unknown),
                active: self.state.active_target() == Some(target),
                pinned: self.pinned.as_ref() == Some(target),
            })
            .collect();
        EdgeRouterSnapshot {
            state: self.state.clone(),
            fail_mode: self.config.fail_mode,
            pinned_exit: self.pinned.clone(),
            exits,
            failover_count: self.failover_count,
            fail_open_count: self.fail_open_count,
            fail_closed_count: self.fail_closed_count,
        }
    }

    /// Advances the state machine by one event at monotonic time `now`, returning ordered actions.
    pub fn step(&mut self, now: Mono, event: EdgeEvent) -> Vec<EdgeAction> {
        let mut actions = Vec::new();
        match event {
            EdgeEvent::Tick => {
                self.advance_timers(now);
                self.reconcile(now, "tick", &mut actions);
            }
            EdgeEvent::ExitProbeResult { target, rtt_ms } => {
                if self.health.contains_key(&target) {
                    self.record_probe(now, &target, rtt_ms);
                    self.reconcile(now, "probe", &mut actions);
                }
            }
            EdgeEvent::ExitsUpdated(new_exits) => {
                self.update_exits(new_exits);
                self.reconcile(now, "exits_updated", &mut actions);
            }
            EdgeEvent::OperatorSelectExit(pin) => {
                self.pinned = pin.filter(|t| self.health.contains_key(t));
                self.reconcile(now, "operator_select", &mut actions);
            }
            EdgeEvent::OperatorSetFailMode(mode) => {
                self.config.fail_mode = mode;
                self.reconcile(now, "operator_fail_mode", &mut actions);
            }
            EdgeEvent::OperatorEmergencyFailOpen { ttl } => {
                let bounded = ttl.clamp(Duration::from_secs(1), MAX_EMERGENCY_FAIL_OPEN_TTL);
                if matches!(
                    self.state,
                    ExitState::FailClosed | ExitState::EmergencyFailOpen { .. }
                ) {
                    let next = ExitState::EmergencyFailOpen {
                        until: now.saturating_add(bounded),
                    };
                    self.transition(next, "operator_emergency_fail_open", &mut actions);
                }
            }
            EdgeEvent::OperatorCancelEmergencyFailOpen => {
                if matches!(self.state, ExitState::EmergencyFailOpen { .. }) {
                    let fallback = match self.config.fail_mode {
                        FailMode::Open => ExitState::FailOpenDegraded,
                        FailMode::Closed => ExitState::FailClosed,
                    };
                    self.transition(fallback, "operator_cancel_emergency_fail_open", &mut actions);
                }
            }
        }
        actions
    }

    fn record_probe(&mut self, now: Mono, target: &ExitTarget, rtt_ms: Option<u32>) {
        let prev = self.health.get(target).copied().unwrap_or(ExitHealth::Unknown);
        let next = match rtt_ms {
            Some(rtt_ms) => {
                let healthy_since = match prev {
                    ExitHealth::Healthy { healthy_since, .. } => healthy_since,
                    ExitHealth::Unknown | ExitHealth::Suspect { .. } | ExitHealth::Unhealthy { .. } => now,
                };
                ExitHealth::Healthy {
                    rtt_ms,
                    healthy_since,
                    last_ok: now,
                }
            }
            None => match prev {
                ExitHealth::Unknown => ExitHealth::Unhealthy { since: now },
                ExitHealth::Healthy { .. } => ExitHealth::Suspect {
                    missed: 1,
                    since: now,
                },
                ExitHealth::Suspect { missed, since } => {
                    let missed = missed.saturating_add(1);
                    if missed >= self.config.suspect_misses && now.since(since) >= self.config.failover_grace
                    {
                        ExitHealth::Unhealthy { since }
                    } else {
                        ExitHealth::Suspect { missed, since }
                    }
                }
                ExitHealth::Unhealthy { since } => ExitHealth::Unhealthy { since },
            },
        };
        self.health.insert(target.clone(), next);
    }

    fn advance_timers(&mut self, now: Mono) {
        for health in self.health.values_mut() {
            if let ExitHealth::Suspect { missed, since } = *health
                && missed >= self.config.suspect_misses
                && now.since(since) >= self.config.failover_grace
            {
                *health = ExitHealth::Unhealthy { since };
            }
        }
    }

    fn update_exits(&mut self, new_exits: Vec<ExitTarget>) {
        let mut deduped = Vec::new();
        for target in new_exits {
            if deduped.len() >= MAX_EXITS {
                break;
            }
            if !deduped.contains(&target) {
                deduped.push(target);
            }
        }
        self.health.retain(|k, _| deduped.contains(k));
        for target in &deduped {
            self.health.entry(target.clone()).or_insert(ExitHealth::Unknown);
        }
        if self.pinned.as_ref().is_some_and(|p| !deduped.contains(p)) {
            self.pinned = None;
        }
        self.exits = deduped;
    }

    fn best_healthy_exit(&self, now: Mono, require_hold: bool) -> Option<ExitTarget> {
        let is_eligible = |target: &ExitTarget| -> bool {
            let Some(ExitHealth::Healthy { healthy_since, .. }) = self.health.get(target) else {
                return false;
            };
            if require_hold {
                now.since(*healthy_since) >= self.config.recovery_hold
            } else {
                true
            }
        };
        if let Some(pinned) = &self.pinned
            && is_eligible(pinned)
        {
            return Some(pinned.clone());
        }
        self.exits.iter().find(|t| is_eligible(t)).cloned()
    }

    fn reconcile(&mut self, now: Mono, reason: &'static str, actions: &mut Vec<EdgeAction>) {
        // Expire temporary emergency fail-open if its deadline passed.
        if let ExitState::EmergencyFailOpen { until } = self.state
            && now >= until
        {
            let next = match self.config.fail_mode {
                FailMode::Open => ExitState::FailOpenDegraded,
                FailMode::Closed => ExitState::FailClosed,
            };
            self.transition(next, "emergency_fail_open_expired", actions);
        }

        match &self.state {
            ExitState::Active(current) => {
                let current = current.clone();
                let current_exists = self.health.contains_key(&current);
                let current_health = self.health.get(&current).copied().unwrap_or(ExitHealth::Unknown);

                // If operator pinned another healthy exit, switch immediately.
                if let Some(pinned) = &self.pinned
                    && pinned != &current
                    && self.health.get(pinned).is_some_and(ExitHealth::is_healthy)
                {
                    let next = ExitState::Active(pinned.clone());
                    self.transition(next, reason, actions);
                    return;
                }

                // Stay on current exit while healthy or within suspect grace.
                if current_exists
                    && matches!(
                        current_health,
                        ExitHealth::Healthy { .. } | ExitHealth::Suspect { .. }
                    )
                {
                    return;
                }

                // Current exit is gone or unhealthy: fail over to next healthy standby immediately.
                if let Some(standby) = self.best_healthy_exit(now, false) {
                    self.failover_count = self.failover_count.saturating_add(1);
                    self.transition(ExitState::Active(standby), "exit_failover", actions);
                    return;
                }

                // No healthy exit left: enter configured fail mode (`Open` default, or `Closed`).
                let degraded = match self.config.fail_mode {
                    FailMode::Open => ExitState::FailOpenDegraded,
                    FailMode::Closed => ExitState::FailClosed,
                };
                self.transition(degraded, "all_exits_unhealthy", actions);
            }
            ExitState::FailOpenDegraded | ExitState::FailClosed | ExitState::EmergencyFailOpen { .. } => {
                // First check if a healthy exit has satisfied `recovery_hold` (or immediate on
                // operator select).
                let require_hold = reason != "operator_select";
                if let Some(healthy) = self.best_healthy_exit(now, require_hold) {
                    self.transition(ExitState::Active(healthy), "exit_recovered", actions);
                    return;
                }

                // Otherwise align degraded state with `fail_mode` unless in active emergency override.
                if !matches!(self.state, ExitState::EmergencyFailOpen { .. }) {
                    let desired = match self.config.fail_mode {
                        FailMode::Open => ExitState::FailOpenDegraded,
                        FailMode::Closed => ExitState::FailClosed,
                    };
                    if self.state != desired {
                        self.transition(desired, reason, actions);
                    }
                }
            }
        }
    }

    fn transition(&mut self, next: ExitState, reason: &'static str, actions: &mut Vec<EdgeAction>) {
        if self.state == next {
            return;
        }
        let from = self.state.clone();
        let prev_target = from.active_target().cloned();
        let next_target = next.active_target().cloned();
        let prev_gate = from.allows_wan_fallback();
        let next_gate = next.allows_wan_fallback();

        match &next {
            ExitState::FailOpenDegraded => {
                self.fail_open_count = self.fail_open_count.saturating_add(1);
            }
            ExitState::FailClosed => {
                self.fail_closed_count = self.fail_closed_count.saturating_add(1);
            }
            ExitState::Active(_) | ExitState::EmergencyFailOpen { .. } => {}
        }

        self.state = next.clone();

        // When closing the WAN fallback gate, close it BEFORE or WITH updating the exit route; when
        // opening it, clear the dead exit route first so packets route cleanly to main.
        if !next_gate && prev_gate {
            actions.push(EdgeAction::SetFailOpenGate(false));
        }
        if prev_target != next_target {
            actions.push(EdgeAction::SetActiveExit(next_target));
        }
        if next_gate && !prev_gate {
            actions.push(EdgeAction::SetFailOpenGate(true));
        }
        actions.push(EdgeAction::StateChanged {
            from,
            to: next,
            reason,
        });
    }
}

#[cfg(test)]
mod tests {
    use hopak_proto::NodeId;

    use super::*;
    use crate::edge::config::EdgeMode;

    fn node(n: u32) -> NodeId {
        NodeId::try_from(n).unwrap()
    }

    fn t(secs: u64) -> Mono {
        Mono::from_millis(secs * 1000)
    }

    #[test]
    fn default_fail_mode_is_open_and_recovers_after_hold() {
        let exit1 = ExitTarget::Hopak(node(2));
        let cfg = EdgeConfig {
            mode: EdgeMode::Enforce,
            exits: vec![exit1.clone()],
            ..Default::default()
        };
        assert_eq!(cfg.fail_mode, FailMode::Open);
        assert_eq!(cfg.validate(), Ok(()));

        let mut router = EdgeRouter::new(cfg);
        assert_eq!(router.state(), &ExitState::FailOpenDegraded);

        // First healthy probe starts recovery_hold; does not flip immediately.
        let acts = router.step(
            t(10),
            EdgeEvent::ExitProbeResult {
                target: exit1.clone(),
                rtt_ms: Some(18),
            },
        );
        assert!(
            acts.is_empty(),
            "must wait recovery_hold before promoting: {acts:?}"
        );

        // After 15s of continuous health, promotes to Active and closes fail-open gate.
        let acts = router.step(t(25), EdgeEvent::Tick);
        assert_eq!(router.state(), &ExitState::Active(exit1.clone()));
        assert!(acts.contains(&EdgeAction::SetFailOpenGate(false)));
        assert!(acts.contains(&EdgeAction::SetActiveExit(Some(exit1))));
    }

    #[test]
    fn mixed_hopak_and_external_wg_failover_then_fail_open() {
        let hopak_exit = ExitTarget::Hopak(node(2));
        let ext_exit = ExitTarget::external("mullvad-sea").unwrap();
        let cfg = EdgeConfig {
            exits: vec![hopak_exit.clone(), ext_exit.clone()],
            ..Default::default()
        };
        let mut router = EdgeRouter::new(cfg);

        // Both become healthy at t=0, promoted at t=15.
        let _ = router.step(
            t(0),
            EdgeEvent::ExitProbeResult {
                target: hopak_exit.clone(),
                rtt_ms: Some(15),
            },
        );
        let _ = router.step(
            t(0),
            EdgeEvent::ExitProbeResult {
                target: ext_exit.clone(),
                rtt_ms: Some(22),
            },
        );
        let _ = router.step(t(15), EdgeEvent::Tick);
        assert_eq!(router.state(), &ExitState::Active(hopak_exit.clone()));

        // Primary misses probes for failover_grace -> seamless failover to external WG exit.
        let _ = router.step(
            t(20),
            EdgeEvent::ExitProbeResult {
                target: hopak_exit.clone(),
                rtt_ms: None,
            },
        );
        let _ = router.step(
            t(25),
            EdgeEvent::ExitProbeResult {
                target: hopak_exit,
                rtt_ms: None,
            },
        );
        let acts = router.step(t(36), EdgeEvent::Tick);
        assert_eq!(router.state(), &ExitState::Active(ext_exit.clone()));
        assert!(acts.contains(&EdgeAction::SetActiveExit(Some(ext_exit.clone()))));
        assert_eq!(router.snapshot().failover_count, 1);

        // Secondary also fails -> falls open cleanly (default fail_mode == Open).
        let _ = router.step(
            t(40),
            EdgeEvent::ExitProbeResult {
                target: ext_exit.clone(),
                rtt_ms: None,
            },
        );
        let _ = router.step(
            t(45),
            EdgeEvent::ExitProbeResult {
                target: ext_exit,
                rtt_ms: None,
            },
        );
        let acts = router.step(t(56), EdgeEvent::Tick);
        assert_eq!(router.state(), &ExitState::FailOpenDegraded);
        assert!(acts.contains(&EdgeAction::SetActiveExit(None)));
        assert!(acts.contains(&EdgeAction::SetFailOpenGate(true)));
    }

    #[test]
    fn fail_closed_blocks_cleartext_and_honors_timed_emergency_override() {
        let exit1 = ExitTarget::Hopak(node(2));
        let cfg = EdgeConfig {
            fail_mode: FailMode::Closed,
            exits: vec![exit1],
            ..Default::default()
        };
        let mut router = EdgeRouter::new(cfg);
        assert_eq!(router.state(), &ExitState::FailClosed);
        assert!(!router.state().allows_wan_fallback());

        // Operator grants 60s emergency fail-open.
        let acts = router.step(
            t(100),
            EdgeEvent::OperatorEmergencyFailOpen {
                ttl: Duration::from_secs(60),
            },
        );
        assert!(router.state().allows_wan_fallback());
        assert!(acts.contains(&EdgeAction::SetFailOpenGate(true)));

        // Auto-expires back to FailClosed at t=160.
        let acts = router.step(t(160), EdgeEvent::Tick);
        assert_eq!(router.state(), &ExitState::FailClosed);
        assert!(acts.contains(&EdgeAction::SetFailOpenGate(false)));
    }

    #[test]
    fn switching_fail_mode_live_toggles_gate_immediately() {
        let cfg = EdgeConfig {
            fail_mode: FailMode::Open,
            ..Default::default()
        };
        let mut router = EdgeRouter::new(cfg);
        assert_eq!(router.state(), &ExitState::FailOpenDegraded);

        let acts = router.step(t(10), EdgeEvent::OperatorSetFailMode(FailMode::Closed));
        assert_eq!(router.state(), &ExitState::FailClosed);
        assert!(acts.contains(&EdgeAction::SetFailOpenGate(false)));

        let acts = router.step(t(20), EdgeEvent::OperatorSetFailMode(FailMode::Open));
        assert_eq!(router.state(), &ExitState::FailOpenDegraded);
        assert!(acts.contains(&EdgeAction::SetFailOpenGate(true)));
    }
}
