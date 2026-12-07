//! Full userspace mesh member engine composing `hopak-core` over a generic [`WgBackend`] (DESIGN.md
//! sections 11.2, 12.1, 12.2, and 16.2 M4).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hopak_core::defense::{
    DefenseAction, DefenseConfig, DefenseEvent, DefenseMode, DefenseProfile, DefenseSnapshot, UdpDefense,
};
use hopak_core::gossip::{Gossip, GossipIn, GossipOut, PeerView, SESSION_LIMIT};
use hopak_core::path::{Action, Event, LocalNet, OwnPath, PathConfig, PathManager};
use hopak_core::{
    Access, DeviceId, DeviceSpec, DeviceSync, Mono, Netmap, NetmapBuilder, NetmapError, PeerKind, PeerOp,
    PeerStats, Seed, WgBackend,
};
use hopak_proto::{FreshnessStmt, InBand, NodeId, NodeRecord, Roster, WallTime, WgPublicKey, chain, inband};
use hopak_trust::{
    Batch, BatchReport, EnrolFingerprint, FreshnessOutcome, RecordOutcome, RosterOutcome, Signed, TrustState,
};
use tracing::{info, warn};

use crate::defense::{FastDropCache, sum_reject_counters};
use crate::dns::{DnsPacketOutcome, MeshDns};
use crate::enrol::{BOOTSTRAP_MTU, EnrolPhase, EnrolmentState, MemberKeys};
use crate::error::EngineError;
use crate::filter::{DropReason, FilterDecision, OutboundFilterDecision, PacketFilter};
use crate::status::{DefenseStatusSummary, EngineState, MAX_STATUS_PEERS, PeerStatus, StatusSnapshot};

/// Default UDP listen port for a userspace mesh member (DESIGN.md section 13.2).
pub const DEFAULT_WG_PORT: u16 = 51_821;
/// Default control port used before a roster is loaded.
const DEFAULT_CONTROL_PORT: u16 = 8765;
/// Default sync port used before a roster is loaded.
const DEFAULT_SYNC_PORT: u16 = 8767;

/// Local configuration for [`MeshEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineConfig {
    /// Local UDP listen port for the mesh tunnel device (never 0).
    pub wg_port: u16,
    /// Whether this node runs as a mobile client (`mobile` feature bit: no keepalive on direct paths,
    /// idle return to relay, max 4 direct peers per DESIGN.md section 6.9).
    pub mobile: bool,
    /// Own resolved static endpoints, if any (empty for mobile / NAT-ed clients).
    pub own_statics: Vec<SocketAddr>,
    /// Wall-clock second at engine start, used as the initial path-manager candidate epoch.
    pub start_epoch: u64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            wg_port: DEFAULT_WG_PORT,
            mobile: true,
            own_statics: Vec::new(),
            start_epoch: 1,
        }
    }
}

/// Outbound side effects produced by a driver step (in-band datagrams, DNS resolutions, peer syncs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepEffects {
    /// In-band datagrams (`Head`, `Probe`, `ProbeAck`, `PathOffer`, `Commit`, etc.) to transmit on UDP 8766.
    pub send_inband: Vec<(NodeId, InBand)>,
    /// Peers whose static hostnames need DNS resolution (`Event::Resolved`).
    pub resolve_peers: Vec<NodeId>,
    /// Peers whose sync port should be contacted to pull a newer roster.
    pub sync_peers: Vec<NodeId>,
}

/// Decision for an outbound IP packet read from utun.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundDecision {
    /// Forward the packet into the encrypted mesh tunnel.
    Forward,
    /// Inject this locally synthesized Mesh DNS reply packet directly back into utun.
    DnsReply(Vec<u8>),
    /// Drop the packet silently.
    Drop(DropReason),
}

/// Userspace mesh member engine over a generic [`WgBackend`].
pub struct MeshEngine<B: WgBackend> {
    backend: B,
    config: EngineConfig,
    state: EngineState,
    me: NodeId,
    keys: MemberKeys,
    trust: TrustState,
    enrolment: Option<EnrolmentState>,
    netmap_builder: NetmapBuilder,
    current_netmap: Option<Arc<Netmap>>,
    next_netmap_expiry: Option<WallTime>,
    device_sync: DeviceSync,
    path_manager: PathManager,
    gossip: Gossip,
    filter: PacketFilter,
    dns: MeshDns,
    defense: UdpDefense,
    fast_drop: FastDropCache,
    last_now: Mono,
    last_bans_expired: u64,
    #[cfg(feature = "backend-quinn")]
    quinn_fast_drop: Option<hopak_quinn::FastDropCache>,
    #[cfg(feature = "backend-quinn")]
    quinn_defense_rx: Option<hopak_quinn::DefenseTelemetryReceiver>,
    #[cfg(feature = "backend-quinn")]
    quinn_spki_sync: Option<fn(&mut B, &TrustState)>,
    last_stats: BTreeMap<WgPublicKey, PeerStats>,
    network_changes: u64,
    sleep_count: u64,
    wake_count: u64,
    last_error: Option<String>,
}

impl<B: WgBackend + std::fmt::Debug> std::fmt::Debug for MeshEngine<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshEngine")
            .field("state", &self.state)
            .field("me", &self.me)
            .field("keys", &self.keys)
            .field("enrolment", &self.enrolment)
            .field("has_netmap", &self.current_netmap.is_some())
            .field("network_changes", &self.network_changes)
            .field("sleep_count", &self.sleep_count)
            .field("wake_count", &self.wake_count)
            .finish_non_exhaustive()
    }
}

impl<B: WgBackend> MeshEngine<B> {
    /// Creates a mesh engine for an already-configured member starting from `trust` (e.g., an authority
    /// anchor or restored cache).
    pub fn new(
        backend: B,
        config: EngineConfig,
        me: NodeId,
        keys: MemberKeys,
        trust: TrustState,
        seed: &Seed,
        now: Mono,
    ) -> Result<Self, EngineError> {
        if config.wg_port == 0 {
            return Err(EngineError::InvalidConfig {
                what: "wg_port must be non-zero",
            });
        }
        let path_manager = PathManager::new(seed, now, config.start_epoch);
        let mut dns = MeshDns::new();
        dns.refresh(&trust, me);
        Ok(Self {
            backend,
            config,
            state: EngineState::Created,
            me,
            keys,
            trust,
            enrolment: None,
            netmap_builder: NetmapBuilder::new(me),
            current_netmap: None,
            next_netmap_expiry: None,
            device_sync: DeviceSync::new(DeviceId::Mesh),
            path_manager,
            gossip: Gossip::new(),
            filter: PacketFilter::new(),
            dns,
            defense: UdpDefense::new(DefenseConfig::for_profile(DefenseProfile::MobileConstrained), now),
            fast_drop: FastDropCache::new(),
            last_now: now,
            last_bans_expired: 0,
            #[cfg(feature = "backend-quinn")]
            quinn_fast_drop: None,
            #[cfg(feature = "backend-quinn")]
            quinn_defense_rx: None,
            #[cfg(feature = "backend-quinn")]
            quinn_spki_sync: None,
            last_stats: BTreeMap::new(),
            network_changes: 0,
            sleep_count: 0,
            wake_count: 0,
            last_error: None,
        })
    }

    /// Creates a mesh engine bootstrapped from a join token string, returning the engine and the 128-bit
    /// [`EnrolFingerprint`] that the owner verifies during confirmation (DESIGN.md section 3.4).
    pub fn from_join_token(
        backend: B,
        config: EngineConfig,
        token_text: &str,
        keys: MemberKeys,
        seed: &Seed,
        now: Mono,
        wall_now: WallTime,
    ) -> Result<(Self, EnrolFingerprint), EngineError> {
        if config.wg_port == 0 {
            return Err(EngineError::InvalidConfig {
                what: "wg_port must be non-zero",
            });
        }
        let enrolment = EnrolmentState::from_token_text(token_text, &keys, wall_now)?;
        let fingerprint = enrolment.fingerprint();
        let me = enrolment.node_id();
        let trust = TrustState::new(enrolment.mesh_id(), enrolment.anchor());
        let path_manager = PathManager::new(seed, now, config.start_epoch);
        let engine = Self {
            backend,
            config,
            state: EngineState::Created,
            me,
            keys,
            trust,
            enrolment: Some(enrolment),
            netmap_builder: NetmapBuilder::new(me),
            current_netmap: None,
            next_netmap_expiry: None,
            device_sync: DeviceSync::new(DeviceId::Mesh),
            path_manager,
            gossip: Gossip::new(),
            filter: PacketFilter::new(),
            dns: MeshDns::new(),
            defense: UdpDefense::new(DefenseConfig::for_profile(DefenseProfile::MobileConstrained), now),
            fast_drop: FastDropCache::new(),
            last_now: now,
            last_bans_expired: 0,
            #[cfg(feature = "backend-quinn")]
            quinn_fast_drop: None,
            #[cfg(feature = "backend-quinn")]
            quinn_defense_rx: None,
            #[cfg(feature = "backend-quinn")]
            quinn_spki_sync: None,
            last_stats: BTreeMap::new(),
            network_changes: 0,
            sleep_count: 0,
            wake_count: 0,
            last_error: None,
        };
        Ok((engine, fingerprint))
    }

    /// Returns the engine's current lifecycle state.
    #[inline]
    pub const fn state(&self) -> EngineState {
        self.state
    }

    /// Returns this member's node id.
    #[inline]
    pub const fn node_id(&self) -> NodeId {
        self.me
    }

    /// Returns the underlying verified [`TrustState`].
    #[inline]
    pub const fn trust(&self) -> &TrustState {
        &self.trust
    }

    /// Returns the active [`Netmap`], if the node has a verified roster and is a live member.
    #[inline]
    pub fn netmap(&self) -> Option<&Arc<Netmap>> {
        self.current_netmap.as_ref()
    }

    /// Returns the enrolment state, if bootstrapped from a join token.
    #[inline]
    pub const fn enrolment(&self) -> Option<&EnrolmentState> {
        self.enrolment.as_ref()
    }

    /// Returns a reference to the underlying tunnel backend.
    #[inline]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns a mutable reference to the underlying tunnel backend (for tests or driver inspection).
    #[inline]
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Returns a reference to the in-tunnel [`MeshDns`] responder.
    #[inline]
    pub const fn dns(&self) -> &MeshDns {
        &self.dns
    }

    /// Returns a reference to the userspace [`PacketFilter`].
    #[inline]
    pub const fn filter(&self) -> &PacketFilter {
        &self.filter
    }

    /// Replaces the mobile [`UdpDefense`] configuration (for example to set `Monitor` / `Off`
    /// posture or a custom allowlist), resetting defense tables cleanly.
    #[must_use]
    pub fn with_defense_config(mut self, config: DefenseConfig, now: Mono) -> Self {
        let cap = config.max_active_bans;
        self.defense = UdpDefense::new(config, now);
        self.fast_drop = FastDropCache::with_capacity(cap);
        self.last_now = self.last_now.max(now);
        self.last_bans_expired = 0;
        #[cfg(feature = "backend-quinn")]
        if let Some(cache) = &self.quinn_fast_drop {
            cache.clear();
        }
        self
    }

    /// Returns a reference to the embedded sans-IO [`UdpDefense`] state machine.
    #[inline]
    pub const fn defense(&self) -> &UdpDefense {
        &self.defense
    }

    /// Returns a shared handle to the mobile pre-queue [`FastDropCache`] synced with [`UdpDefense`].
    pub fn defense_fast_drop(&self) -> FastDropCache {
        self.fast_drop.clone()
    }

    /// Returns a deterministic point-in-time [`DefenseSnapshot`] at monotonic time `now`.
    pub fn defense_snapshot(&self, now: Mono) -> DefenseSnapshot {
        self.defense.snapshot(now)
    }

    /// Feeds one [`DefenseEvent`] into [`UdpDefense`] at monotonic time `now`, synchronizing
    /// `InstallBan` / `RemoveBan` (and expired bans) into [`FastDropCache`] and any attached
    /// `hopak-quinn` pre-GMAC cache.
    pub fn defense_event(&mut self, now: Mono, event: DefenseEvent) -> Vec<DefenseAction> {
        self.last_now = self.last_now.max(now);
        let actions = self.defense.step(now, event);
        self.sync_defense_actions(now, &actions);
        actions
    }

    /// Shrinks non-essential UDP defense tracking state under low-memory pressure (`< 8 MiB` iOS
    /// headroom, `designs/udp-port-defense-firewall.md` §2.5) while keeping active bans intact.
    pub fn shed_memory(&mut self, now: Mono) {
        self.last_now = self.last_now.max(now);
        let actions = self.defense.step(now, DefenseEvent::ShedMemory);
        self.sync_defense_actions(now, &actions);
    }

    #[cfg(feature = "backend-quinn")]
    pub(crate) fn attach_quinn_defense(
        &mut self,
        fast_drop: hopak_quinn::FastDropCache,
        rx: hopak_quinn::DefenseTelemetryReceiver,
    ) {
        self.quinn_fast_drop = Some(fast_drop);
        self.quinn_defense_rx = Some(rx);
    }

    #[cfg(feature = "backend-quinn")]
    pub(crate) fn set_quinn_spki_sync(&mut self, sync: fn(&mut B, &TrustState)) {
        self.quinn_spki_sync = Some(sync);
    }

    #[cfg(feature = "backend-quinn")]
    pub(crate) fn sync_with_trust(&mut self, sync: fn(&mut B, &TrustState)) {
        sync(&mut self.backend, &self.trust);
    }

    /// Drains all queued non-blocking `hopak-quinn` telemetry events into [`UdpDefense`] and syncs
    /// resulting ban updates back into both [`FastDropCache`] and `hopak-quinn`'s pre-GMAC cache.
    #[cfg(feature = "backend-quinn")]
    pub fn drain_quinn_defense(&mut self, now: Mono) -> Vec<DefenseAction> {
        let mut drained = Vec::new();
        if let Some(rx) = &mut self.quinn_defense_rx {
            while let Some(ev) = rx.try_recv() {
                drained.push(ev);
            }
        }
        let mut all_actions = Vec::new();
        for ev in drained {
            let mut actions = self.defense_event(now, ev);
            all_actions.append(&mut actions);
        }
        all_actions
    }

    /// Returns the earliest monotonic deadline from [`PathManager`], [`Gossip`], and [`UdpDefense`].
    pub fn next_deadline(&self) -> Option<Mono> {
        [
            self.path_manager.next_deadline(),
            self.gossip.next_deadline(),
            self.defense.next_deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Returns the next wall-clock expiry at which the netmap must be rebuilt (DESIGN.md section 12.2).
    #[inline]
    pub const fn next_netmap_expiry(&self) -> Option<WallTime> {
        self.next_netmap_expiry
    }

    /// Starts the mesh engine: configures the backend device and installs either bootstrap enrolment peers
    /// or the reconciled netmap peers.
    pub async fn start(&mut self, now: Mono, wall_now: WallTime) -> Result<StepEffects, EngineError> {
        self.last_now = self.last_now.max(now);
        if !matches!(self.state, EngineState::Created | EngineState::Stopped) {
            return Err(EngineError::InvalidState {
                action: "start",
                state: self.state.as_str(),
            });
        }

        if let Some(enrol) = &self.enrolment
            && enrol.phase() == EnrolPhase::AwaitingConfirmation
        {
            let spec = enrol.bootstrap_device_spec(self.config.wg_port)?;
            self.backend
                .configure(&spec)
                .await
                .map_err(|source| EngineError::Backend {
                    action: "configure",
                    source,
                })?;
            let ops = enrol.bootstrap_peer_ops();
            self.backend
                .apply(&ops)
                .await
                .map_err(|source| EngineError::Backend {
                    action: "apply",
                    source,
                })?;
            self.state = EngineState::Enrolling;
            self.last_error = None;
            info!(
                node = self.me.get(),
                "userspace mesh engine started in enrolment mode"
            );
            return Ok(StepEffects::default());
        }

        let mtu = self
            .trust
            .roster()
            .map(|r| r.object().params().mtu().saturating_add(80))
            .unwrap_or(BOOTSTRAP_MTU);
        let spec = DeviceSpec {
            device: DeviceId::Mesh,
            private_key: self.keys.clone_mesh_wg(),
            listen_port: self.config.wg_port,
            mtu,
        };
        self.backend
            .configure(&spec)
            .await
            .map_err(|source| EngineError::Backend {
                action: "configure",
                source,
            })?;
        self.state = EngineState::Running;
        self.last_error = None;
        let effects = self.reconcile_state(now, wall_now).await?;
        info!(node = self.me.get(), "userspace mesh engine started");
        Ok(effects)
    }

    /// Applies a signed roster to [`TrustState`] and immediately reconciles backend peers, packet filter,
    /// DNS zone, path manager, and gossip.
    ///
    /// If the new roster revokes this member (`NetmapError::NotAMember`), every peer on the backend is
    /// removed immediately, the filter and DNS zone are cleared, and the engine enters
    /// [`EngineState::Revoked`].
    pub async fn apply_roster(
        &mut self,
        signed: Signed<Roster>,
        now: Mono,
        wall_now: WallTime,
    ) -> Result<(RosterOutcome, StepEffects), EngineError> {
        let outcome = self.trust.apply_roster(signed);
        let effects = match &outcome {
            Ok(applied) if applied.is_changed() => {
                info!(
                    node = self.me.get(),
                    serial = self.trust.serial().map(u64::from),
                    "applied verified roster"
                );
                self.reconcile_after_trust_change(now, wall_now).await?
            }
            Ok(_) => StepEffects::default(),
            Err(rejection) => {
                warn!(node = self.me.get(), error = %chain(rejection), "rejected roster");
                StepEffects::default()
            }
        };
        Ok((outcome, effects))
    }

    /// Applies a signed node record to [`TrustState`] and reconciles the netmap and backend if changed.
    pub async fn apply_record(
        &mut self,
        signed: Signed<NodeRecord>,
        now: Mono,
        wall_now: WallTime,
    ) -> Result<(RecordOutcome, StepEffects), EngineError> {
        let outcome = self.trust.apply_record(signed);
        let effects = match &outcome {
            Ok(applied) if applied.is_changed() => {
                info!(node = self.me.get(), "applied verified node record");
                self.reconcile_after_trust_change(now, wall_now).await?
            }
            Ok(_) => StepEffects::default(),
            Err(rejection) => {
                warn!(node = self.me.get(), error = %chain(rejection), "rejected node record");
                StepEffects::default()
            }
        };
        Ok((outcome, effects))
    }

    /// Applies a signed freshness statement to [`TrustState`] and reconciles if changed.
    pub async fn apply_freshness(
        &mut self,
        signed: Signed<FreshnessStmt>,
        now: Mono,
        wall_now: WallTime,
    ) -> Result<(FreshnessOutcome, StepEffects), EngineError> {
        let outcome = self.trust.apply_freshness_at(signed, wall_now);
        let effects = match &outcome {
            Ok(applied) if applied.is_changed() => {
                info!(node = self.me.get(), "applied verified freshness statement");
                self.reconcile_after_trust_change(now, wall_now).await?
            }
            Ok(_) => StepEffects::default(),
            Err(rejection) => {
                warn!(node = self.me.get(), error = %chain(rejection), "rejected freshness statement");
                StepEffects::default()
            }
        };
        Ok((outcome, effects))
    }

    /// Applies a whole signed `Update` [`Batch`] (rosters, then records, then freshness statements) and
    /// reconciles once after the batch (DESIGN.md section 3.2).
    pub async fn apply_batch(
        &mut self,
        batch: Batch,
        now: Mono,
        wall_now: WallTime,
    ) -> Result<(BatchReport, StepEffects), EngineError> {
        let report = self.trust.apply_batch_at(batch, wall_now);
        let effects = if report.is_changed() {
            info!(
                node = self.me.get(),
                refused = report.refused(),
                "applied verified batch"
            );
            self.reconcile_after_trust_change(now, wall_now).await?
        } else {
            StepEffects::default()
        };
        Ok((report, effects))
    }

    /// Advances the periodic driver tick: snapshots backend stats, drives [`PathManager`], [`Gossip`],
    /// and [`UdpDefense`], and rebuilds the netmap if an expiry was reached.
    pub async fn tick(&mut self, now: Mono, wall_now: WallTime) -> Result<StepEffects, EngineError> {
        self.last_now = self.last_now.max(now);
        if self.state != EngineState::Running {
            let _ = self.defense_event(now, DefenseEvent::Tick);
            return Ok(StepEffects::default());
        }
        let mut effects = StepEffects::default();
        if self.next_netmap_expiry.is_some_and(|exp| wall_now >= exp) {
            let rebuilt = self.reconcile_state(now, wall_now).await?;
            merge_effects(&mut effects, rebuilt);
            if self.state != EngineState::Running {
                let _ = self.defense_event(now, DefenseEvent::Tick);
                return Ok(effects);
            }
        }
        #[cfg(feature = "backend-quinn")]
        let _ = self.drain_quinn_defense(now);

        let stats = self
            .backend
            .snapshot()
            .await
            .map_err(|source| EngineError::Backend {
                action: "snapshot",
                source,
            })?;
        let auth_endpoints: Vec<SocketAddr> = stats
            .iter()
            .filter_map(|entry| {
                let endpoint = entry.endpoint?;
                let prev_rx = self
                    .last_stats
                    .get(&entry.key)
                    .map(|prev| prev.rx_bytes)
                    .unwrap_or(0);
                (entry.rx_bytes > prev_rx).then_some(endpoint)
            })
            .collect();
        self.update_stats_cache(&stats);
        for endpoint in auth_endpoints {
            let _ = self.defense_event(
                now,
                DefenseEvent::PeerAuthenticated {
                    endpoint,
                    local_port: self.config.wg_port,
                },
            );
        }
        let _ = self.defense_event(now, DefenseEvent::Tick);

        let path_actions = self.path_manager.step(now, Event::Tick(stats));
        let path_effects = self.execute_path_actions(path_actions).await?;
        merge_effects(&mut effects, path_effects);

        let views = self.gossip_peer_views();
        let peer_out = self.gossip.step(now, GossipIn::Peers(&views), &self.trust);
        collect_gossip_out(peer_out, &mut effects);
        let tick_out = self.gossip.step(now, GossipIn::Tick, &self.trust);
        collect_gossip_out(tick_out, &mut effects);

        Ok(effects)
    }

    /// Handles a received in-band UDP 8766 datagram from peer `from`.
    pub async fn handle_inband(
        &mut self,
        from: NodeId,
        datagram: &[u8],
        now: Mono,
    ) -> Result<StepEffects, EngineError> {
        if self.state != EngineState::Running {
            return Ok(StepEffects::default());
        }
        let msg = inband::decode(datagram).map_err(|source| EngineError::InBand { source })?;
        let mut effects = StepEffects::default();
        if matches!(msg, InBand::Head { .. }) {
            let out = self
                .gossip
                .step(now, GossipIn::InBand { from, msg: &msg }, &self.trust);
            collect_gossip_out(out, &mut effects);
        } else {
            let actions = self.path_manager.step(now, Event::InBand { from, msg });
            let path_effects = self.execute_path_actions(actions).await?;
            merge_effects(&mut effects, path_effects);
        }
        Ok(effects)
    }

    /// Feeds resolved DNS addresses for a static peer back into [`PathManager`].
    pub async fn resolved(
        &mut self,
        peer: NodeId,
        addrs: Vec<SocketAddr>,
        now: Mono,
    ) -> Result<StepEffects, EngineError> {
        if self.state != EngineState::Running {
            return Ok(StepEffects::default());
        }
        let actions = self.path_manager.step(now, Event::Resolved { peer, addrs });
        self.execute_path_actions(actions).await
    }

    /// Reports the completion of a gossip-triggered peer sync stream.
    pub fn sync_ended(&mut self, peer: NodeId, opened: bool, now: Mono) -> StepEffects {
        let mut effects = StepEffects::default();
        let out = self
            .gossip
            .step(now, GossipIn::SyncEnded { peer, opened }, &self.trust);
        collect_gossip_out(out, &mut effects);
        effects
    }

    /// Notifies the engine that the device's network path changed (`NWPathMonitor` / link monitor).
    pub async fn network_changed(&mut self, local: LocalNet, now: Mono) -> Result<StepEffects, EngineError> {
        if matches!(
            self.state,
            EngineState::Created | EngineState::Stopped | EngineState::Revoked
        ) {
            return Ok(StepEffects::default());
        }
        self.network_changes = self.network_changes.saturating_add(1);
        info!(
            node = self.me.get(),
            changes = self.network_changes,
            "network path changed"
        );
        if self.state != EngineState::Running {
            return Ok(StepEffects::default());
        }
        let actions = self.path_manager.step(now, Event::NetChanged(local));
        self.execute_path_actions(actions).await
    }

    /// Suspends the engine for OS sleep (`sleepWithCompletionHandler`, DESIGN.md section 11.2).
    pub fn sleep(&mut self) -> Result<(), EngineError> {
        match self.state {
            EngineState::Running | EngineState::Enrolling => {
                self.filter.clear_pins();
                self.state = EngineState::Suspended;
                self.sleep_count = self.sleep_count.saturating_add(1);
                info!(
                    node = self.me.get(),
                    sleep_count = self.sleep_count,
                    "userspace mesh engine suspended"
                );
                Ok(())
            }
            EngineState::Suspended => Ok(()),
            EngineState::Created | EngineState::Revoked | EngineState::Stopped => {
                Err(EngineError::InvalidState {
                    action: "sleep",
                    state: self.state.as_str(),
                })
            }
        }
    }

    /// Resumes the engine after [`Self::sleep`] (`wake`, DESIGN.md sections 11.2 and 12.2).
    ///
    /// Rebuilds the netmap at `wall_now` so expiries that occurred during sleep take effect immediately,
    /// then notifies [`PathManager`] with `Event::Wake { slept }`.
    pub async fn wake(
        &mut self,
        slept: Duration,
        now: Mono,
        wall_now: WallTime,
    ) -> Result<StepEffects, EngineError> {
        if self.state != EngineState::Suspended {
            return Err(EngineError::InvalidState {
                action: "wake",
                state: self.state.as_str(),
            });
        }
        self.wake_count = self.wake_count.saturating_add(1);
        let awaiting_enrol = self
            .enrolment
            .as_ref()
            .is_some_and(|e| e.phase() == EnrolPhase::AwaitingConfirmation);
        if awaiting_enrol {
            self.state = EngineState::Enrolling;
            info!(
                node = self.me.get(),
                wake_count = self.wake_count,
                "userspace mesh engine resumed (enrolling)"
            );
            return Ok(StepEffects::default());
        }

        self.state = EngineState::Running;
        let mut effects = self.reconcile_state(now, wall_now).await?;
        if self.state == EngineState::Running {
            let actions = self.path_manager.step(now, Event::Wake { slept });
            let path_effects = self.execute_path_actions(actions).await?;
            merge_effects(&mut effects, path_effects);
        }
        info!(
            node = self.me.get(),
            wake_count = self.wake_count,
            "userspace mesh engine resumed"
        );
        Ok(effects)
    }

    /// Stops the engine cleanly, removing all peers from the backend and clearing filter and DNS state.
    pub async fn stop(&mut self) -> Result<(), EngineError> {
        if self.state == EngineState::Stopped {
            return Ok(());
        }
        if self.state != EngineState::Created {
            self.clear_backend_peers().await?;
        }
        self.filter.clear();
        self.dns.clear();
        self.current_netmap = None;
        self.next_netmap_expiry = None;
        self.last_stats.clear();
        self.device_sync = DeviceSync::new(DeviceId::Mesh);
        self.state = EngineState::Stopped;
        info!(node = self.me.get(), "userspace mesh engine stopped");
        Ok(())
    }

    /// Evaluates an inbound decrypted IP packet against the userspace policy filter before utun delivery.
    pub fn filter_inbound(&mut self, packet: &[u8], now: Mono) -> FilterDecision {
        self.filter.filter_inbound(packet, now)
    }

    /// Evaluates an outbound IP packet read from utun: answers Mesh DNS sentinel queries directly, drops
    /// malformed local DNS queries before flow tracking, or applies the outbound filter and flow tracker.
    pub fn handle_outbound(&mut self, packet: &[u8], now: Mono) -> OutboundDecision {
        match self.dns.handle_outbound_packet(packet) {
            DnsPacketOutcome::Reply(reply) => return OutboundDecision::DnsReply(reply),
            DnsPacketOutcome::DropMalformed => return OutboundDecision::Drop(DropReason::Malformed),
            DnsPacketOutcome::NotLocalDns => {}
        }
        match self.filter.filter_outbound(packet, now) {
            OutboundFilterDecision::Allow => OutboundDecision::Forward,
            OutboundFilterDecision::Drop(reason) => OutboundDecision::Drop(reason),
        }
    }

    /// Builds a bounded, secret-free [`StatusSnapshot`] suitable for JSON serialization.
    pub fn status_snapshot(&self) -> StatusSnapshot {
        let mut peers = Vec::new();
        let mut total_peers = 0_usize;
        if let Some(netmap) = &self.current_netmap {
            let mesh_peers = netmap.mesh().peers();
            total_peers = mesh_peers.len();
            for peer in mesh_peers.iter().take(MAX_STATUS_PEERS) {
                let stats = self.last_stats.get(&peer.key());
                let handshake_age_s = stats.and_then(|s| s.handshake_age).map(|age| age.as_secs());
                let live = stats
                    .and_then(|s| s.handshake_age)
                    .is_some_and(|age| age < SESSION_LIMIT);
                peers.push(PeerStatus {
                    node_id: peer.node(),
                    public_key: peer.key(),
                    path_state: self.path_manager.state(peer.node()),
                    endpoint: stats.and_then(|s| s.endpoint),
                    handshake_age_s,
                    rx_bytes: stats.map(|s| s.rx_bytes).unwrap_or(0),
                    tx_bytes: stats.map(|s| s.tx_bytes).unwrap_or(0),
                    live,
                });
            }
        }

        let defense_snap = self.defense.snapshot(self.last_now);
        let active_bans = defense_snap
            .active_bans_v4
            .saturating_add(defense_snap.active_bans_v6)
            .saturating_add(defense_snap.active_bans_v6_net);
        #[cfg(feature = "backend-quinn")]
        let quinn_fast_drops = self
            .quinn_fast_drop
            .as_ref()
            .map(hopak_quinn::FastDropCache::dropped_total)
            .unwrap_or(0);
        #[cfg(not(feature = "backend-quinn"))]
        let quinn_fast_drops = 0_u64;
        let total_drops = self
            .fast_drop
            .dropped_total()
            .saturating_add(quinn_fast_drops)
            .saturating_add(sum_reject_counters(&defense_snap.counters));

        StatusSnapshot {
            state: self.state,
            mesh_id: self.trust.mesh_id(),
            node_id: self.me,
            public_key: self.keys.mesh_wg_public(),
            enrol_fingerprint: self.enrolment.as_ref().map(EnrolmentState::fingerprint),
            roster_serial: self.trust.serial(),
            roster_hash: self.trust.hash(),
            total_peers,
            peers,
            filter: self.filter.stats(),
            dns: self.dns.stats(),
            dns_zone_names: self.dns.zone_name_count(),
            defense: DefenseStatusSummary {
                mode: defense_snap.mode,
                active_bans,
                flood_ports: defense_snap.flood_ports,
                total_drops,
            },
            gossip_peers: self.gossip.peers().count(),
            network_changes: self.network_changes,
            sleep_count: self.sleep_count,
            wake_count: self.wake_count,
            policy_fault: self
                .current_netmap
                .as_ref()
                .and_then(|nm| nm.policy().fault())
                .map(|fault| chain(fault).to_string()),
            last_error: self.last_error.clone(),
        }
    }

    fn sync_defense_actions(&mut self, now: Mono, actions: &[DefenseAction]) {
        if self.defense.config().mode != DefenseMode::Enforce {
            if !self.fast_drop.is_empty() {
                self.fast_drop.clear();
            }
            #[cfg(feature = "backend-quinn")]
            if let Some(cache) = &self.quinn_fast_drop
                && !cache.is_empty()
            {
                cache.clear();
            }
            return;
        }
        for action in actions {
            self.fast_drop.apply_action(action);
            #[cfg(feature = "backend-quinn")]
            if let Some(cache) = &self.quinn_fast_drop {
                cache.apply_action(action);
            }
        }
        let snap = self.defense.snapshot(now);
        if snap.counters.bans_expired != self.last_bans_expired {
            self.last_bans_expired = snap.counters.bans_expired;
            self.fast_drop
                .sync_active_bans(snap.active_bans.iter().map(|b| b.key));
            #[cfg(feature = "backend-quinn")]
            if let Some(cache) = &self.quinn_fast_drop {
                cache.sync_active_bans(snap.active_bans.iter().map(|b| b.key));
            }
        }
    }

    async fn reconcile_after_trust_change(
        &mut self,
        now: Mono,
        wall_now: WallTime,
    ) -> Result<StepEffects, EngineError> {
        // Check if an enrolling node was just confirmed as a member in the verified roster.
        let just_confirmed = self
            .enrolment
            .as_ref()
            .is_some_and(|e| e.phase() == EnrolPhase::AwaitingConfirmation)
            && self
                .trust
                .member(self.me)
                .is_some_and(|member| member.identity_key() == self.keys.identity().public_key());

        if just_confirmed {
            if let Some(enrol) = &mut self.enrolment {
                enrol.mark_confirmed();
            }
            if matches!(self.state, EngineState::Enrolling | EngineState::Running) {
                let mtu = self
                    .trust
                    .roster()
                    .map(|r| r.object().params().mtu().saturating_add(80))
                    .unwrap_or(BOOTSTRAP_MTU);
                let spec = DeviceSpec {
                    device: DeviceId::Mesh,
                    private_key: self.keys.clone_mesh_wg(),
                    listen_port: self.config.wg_port,
                    mtu,
                };
                self.backend
                    .configure(&spec)
                    .await
                    .map_err(|source| EngineError::Backend {
                        action: "configure",
                        source,
                    })?;
                self.device_sync = DeviceSync::new(DeviceId::Mesh);
                self.state = EngineState::Running;
                info!(
                    node = self.me.get(),
                    "enrolment confirmed; switched backend to member WireGuard key"
                );
            }
        }

        if matches!(self.state, EngineState::Running | EngineState::Enrolling) {
            self.reconcile_state(now, wall_now).await
        } else {
            self.dns.refresh(&self.trust, self.me);
            #[cfg(feature = "backend-quinn")]
            if let Some(sync_spki) = self.quinn_spki_sync {
                sync_spki(&mut self.backend, &self.trust);
            }
            Ok(StepEffects::default())
        }
    }

    async fn reconcile_state(&mut self, now: Mono, wall_now: WallTime) -> Result<StepEffects, EngineError> {
        self.last_now = self.last_now.max(now);
        self.dns.refresh(&self.trust, self.me);
        let empty_psks = BTreeMap::new();
        match self.netmap_builder.build(&self.trust, &empty_psks, wall_now) {
            Ok((netmap, next_expiry)) => {
                let netmap = Arc::new(netmap);
                self.next_netmap_expiry = next_expiry;

                // Driver rule (DESIGN.md section 12.2): PathManager gets Event::Peers BEFORE the differ's
                // ops are applied so `initial_endpoint` knows every new peer.
                let own = OwnPath {
                    wg_port: self.config.wg_port,
                    mobile: self.config.mobile,
                    statics: self.config.own_statics.clone(),
                };
                let path_cfg = PathConfig::from_netmap(&netmap, own);
                let path_actions = self.path_manager.step(now, Event::Peers(path_cfg));

                // Reconcile backend peers through DeviceSync.
                let mut ops = if let Some(ops) = self.device_sync.ops(&netmap, None) {
                    ops
                } else {
                    let live = self
                        .backend
                        .snapshot()
                        .await
                        .map_err(|source| EngineError::Backend {
                            action: "snapshot",
                            source,
                        })?;
                    self.update_stats_cache(&live);
                    self.device_sync.ops(&netmap, Some(&live)).unwrap_or_default()
                };
                // Fill initial_endpoint from PathManager where the differ left None.
                for op in &mut ops {
                    if let PeerOp::Upsert {
                        key,
                        initial_endpoint,
                        ..
                    } = op
                        && initial_endpoint.is_none()
                        && let Some(peer) = netmap.mesh().peer(key)
                    {
                        *initial_endpoint = self.path_manager.initial_endpoint(now, peer.node());
                    }
                }
                #[cfg(feature = "backend-quinn")]
                if let Some(sync_spki) = self.quinn_spki_sync {
                    sync_spki(&mut self.backend, &self.trust);
                }
                let outcome = self.backend.apply(&ops).await;
                self.device_sync.applied(&outcome);
                outcome.map_err(|source| EngineError::Backend {
                    action: "apply",
                    source,
                })?;
                self.notify_removed_peers(&ops, now);

                // Refresh filter atomically from the newly applied netmap.
                let (control_port, sync_port) = self
                    .trust
                    .roster()
                    .map(|r| {
                        (
                            r.object().params().control_port(),
                            r.object().params().sync_port(),
                        )
                    })
                    .unwrap_or((DEFAULT_CONTROL_PORT, DEFAULT_SYNC_PORT));
                self.filter
                    .apply_netmap(&netmap, control_port, sync_port, self.config.wg_port);
                self.current_netmap = Some(netmap);

                let mut effects = self.execute_path_actions(path_actions).await?;
                let views = self.gossip_peer_views();
                let peers_out = self.gossip.step(now, GossipIn::Peers(&views), &self.trust);
                collect_gossip_out(peers_out, &mut effects);
                let changed_out = self.gossip.step(now, GossipIn::StateChanged, &self.trust);
                collect_gossip_out(changed_out, &mut effects);

                Ok(effects)
            }
            Err(NetmapError::NoRoster) => Ok(StepEffects::default()),
            Err(NetmapError::NotAMember { .. }) => self.handle_revoked_member().await,
            Err(NetmapError::Contested { .. }) => {
                // DESIGN.md section 12.2: Contested keeps the last applied netmap and devices as they are
                // until the next serial resolves equivocation.
                warn!(
                    node = self.me.get(),
                    "roster equivocation affects this member; keeping last applied netmap"
                );
                Ok(StepEffects::default())
            }
            Err(source) => {
                self.last_error = Some(chain(&source).to_string());
                Err(EngineError::Netmap { source })
            }
        }
    }

    async fn handle_revoked_member(&mut self) -> Result<StepEffects, EngineError> {
        // DESIGN.md section 12.2: if this node is revoked or not a member (once confirmed or
        // non-enrolling), empty the device immediately and clear policy & DNS.
        if self.state == EngineState::Enrolling {
            return Ok(StepEffects::default());
        }
        warn!(
            node = self.me.get(),
            "member revoked in verified roster; cutting all peers immediately"
        );
        self.clear_backend_peers().await?;
        self.filter.clear();
        self.dns.clear();
        self.current_netmap = None;
        self.next_netmap_expiry = None;
        self.last_stats.clear();
        self.device_sync = DeviceSync::new(DeviceId::Mesh);
        self.state = EngineState::Revoked;
        Ok(StepEffects::default())
    }

    async fn clear_backend_peers(&mut self) -> Result<(), EngineError> {
        let live = self
            .backend
            .snapshot()
            .await
            .map_err(|source| EngineError::Backend {
                action: "snapshot",
                source,
            })?;
        if live.is_empty() {
            return Ok(());
        }
        let removals: Vec<PeerOp> = live.into_iter().map(|s| PeerOp::Remove { key: s.key }).collect();
        self.backend
            .apply(&removals)
            .await
            .map_err(|source| EngineError::Backend {
                action: "apply",
                source,
            })
    }

    async fn execute_path_actions(&mut self, actions: Vec<Action>) -> Result<StepEffects, EngineError> {
        let mut effects = StepEffects::default();
        for action in actions {
            if let Some(op) = action.peer_op() {
                // Driver rule (DESIGN.md section 12.2): failed backend ops from PathManager are logged
                // rather than reported back; the next snapshot reveals truth.
                if let Err(err) = self.backend.apply(&[op]).await {
                    warn!(node = self.me.get(), error = %chain(&err), "path action backend op failed");
                    self.last_error = Some(chain(&err).to_string());
                }
                continue;
            }
            match action {
                Action::Pin { peer } => self.filter.pin(peer),
                Action::Unpin { peer } => self.filter.unpin(peer),
                Action::SendInBand { to, msg } => effects.send_inband.push((to, msg)),
                Action::Resolve { peer } => effects.resolve_peers.push(peer),
                Action::SetEndpoint { .. } | Action::SetEndpointIf { .. } | Action::SetKeepalive { .. } => {}
            }
        }
        Ok(effects)
    }

    fn notify_removed_peers(&mut self, ops: &[PeerOp], now: Mono) {
        let removed_endpoints: Vec<SocketAddr> = ops
            .iter()
            .filter_map(|op| match op {
                PeerOp::Remove { key } => self.last_stats.get(key).and_then(|s| s.endpoint),
                PeerOp::Upsert { .. }
                | PeerOp::SetKeepalive { .. }
                | PeerOp::SetEndpoint { .. }
                | PeerOp::SetEndpointIf { .. } => None,
            })
            .collect();
        if !removed_endpoints.is_empty() {
            let _ = self.defense_event(
                now,
                DefenseEvent::PeerRevoked {
                    endpoints: removed_endpoints,
                },
            );
        }
    }

    fn update_stats_cache(&mut self, stats: &[PeerStats]) {
        self.last_stats.clear();
        for entry in stats {
            self.last_stats.insert(entry.key, *entry);
        }
    }

    fn gossip_peer_views(&self) -> Vec<PeerView> {
        let Some(netmap) = &self.current_netmap else {
            return Vec::new();
        };
        netmap
            .mesh()
            .peers()
            .iter()
            .filter_map(|peer| {
                let PeerKind::Member(member) = peer.kind() else {
                    return None;
                };
                if member.access() != Access::Full {
                    return None;
                }
                let live = self
                    .last_stats
                    .get(&peer.key())
                    .and_then(|s| s.handshake_age)
                    .is_some_and(|age| age < SESSION_LIMIT);
                Some(PeerView {
                    node: peer.node(),
                    live,
                })
            })
            .collect()
    }
}

fn collect_gossip_out(out: Vec<GossipOut>, effects: &mut StepEffects) {
    for item in out {
        match item {
            GossipOut::SendInBand { to, msg } => effects.send_inband.push((to, msg)),
            GossipOut::Sync { peer } => effects.sync_peers.push(peer),
        }
    }
}

fn merge_effects(dst: &mut StepEffects, mut src: StepEffects) {
    dst.send_inband.append(&mut src.send_inband);
    dst.resolve_peers.append(&mut src.resolve_peers);
    dst.sync_peers.append(&mut src.sync_peers);
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use hopak_policy::Policy;
    use hopak_proto::signed::encode_payload;
    use hopak_proto::{Roles, wire};
    use hopak_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, WgSecretKey};

    use super::*;
    use crate::memory_backend::MemoryBackend;
    use crate::packet::build_udp_ip_packet;

    const T0: u64 = 1_800_000_000;

    fn build_two_node_dns_engine() -> (MeshEngine<MemoryBackend>, Ipv4Addr, Ipv6Addr, Ipv6Addr) {
        let mesh = hopak_proto::MeshId::from_bytes([0x44; 32]);
        let authority = AuthoritySecretKey::from_bytes(&[0xA1; 32]);
        let hub_id = IdentitySecretKey::from_bytes(&[0xB1; 32]);
        let me_id = IdentitySecretKey::from_bytes(&[0xB2; 32]);
        let hub_wg = WgSecretKey::from_bytes(&[0xC1; 32]);
        let me_wg = WgSecretKey::from_bytes(&[0xC2; 32]);

        let roster_wire = wire::Roster {
            format: 1,
            mesh_id: mesh.into(),
            serial: 1,
            issued_at: T0,
            authorities: vec![authority.public_key().to_wire()],
            params: Some(wire::Params {
                mesh4: "100.80.7.0/24".to_owned(),
                mtu: 1280,
                dns_suffix: "mesh.internal".to_owned(),
                min_cap: 1,
                freshness_mode: 1,
                freshness_ttl_s: 14 * 24 * 3600,
                freshness_quorum: 1,
                pq_mode: 0,
                control_port: 8765,
                sync_port: 8767,
            }),
            members: vec![
                wire::Member {
                    node_id: 1,
                    name: "hub".to_owned(),
                    identity_pub: hub_id.public_key().to_wire(),
                    roles: Roles::ALL.bits(),
                    static_endpoints: vec!["192.0.2.1:51821".to_owned()],
                    ..Default::default()
                },
                wire::Member {
                    node_id: 2,
                    name: "phone".to_owned(),
                    identity_pub: me_id.public_key().to_wire(),
                    roles: Roles::NONE.bits(),
                    ..Default::default()
                },
            ],
            policy_toml: Policy::INIT.to_owned(),
            ..Default::default()
        };
        let roster = Roster::from_payload(encode_payload(&roster_wire).expect("enc")).expect("roster");
        let hub_rec = NodeRecord::from_payload(
            encode_payload(&wire::NodeRecord {
                mesh_id: mesh.into(),
                node_id: 1,
                seq: 1,
                wg_pub: hub_wg.public_key().into(),
                wg_port: 51_821,
                cap: 1,
                issued_at: T0,
                not_after: T0 + 86_400,
                ..Default::default()
            })
            .expect("enc"),
        )
        .expect("hub rec");

        let mut trust = TrustState::new(
            mesh,
            Anchor::AuthorityKey {
                key: authority.public_key(),
            },
        );
        trust.apply_roster(authority.sign(&roster)).expect("apply roster");
        trust.apply_record(hub_id.sign(&hub_rec)).expect("apply hub rec");

        let me = NodeId::new(2).expect("node 2");
        let plan = roster.address_plan();
        let (own_v4, own_v6) = plan.app(me).expect("own app ips");
        let sentinel = plan.ula().dns_sentinel();

        let engine = MeshEngine::new(
            MemoryBackend::new(DeviceId::Mesh),
            EngineConfig::default(),
            me,
            MemberKeys::new(me_id, me_wg),
            trust,
            &Seed::from_bytes([7; 32]),
            Mono::ZERO,
        )
        .expect("new engine");
        (engine, own_v4, own_v6, sentinel)
    }

    #[tokio::test]
    async fn malformed_local_dns_queries_are_dropped_without_polluting_flow_table() {
        let (mut engine, own_v4, own_v6, sentinel) = build_two_node_dns_engine();
        engine
            .start(Mono::from_millis(100), WallTime::from(T0 + 5))
            .await
            .expect("start engine");

        // 1. Truncated (< 12-byte DNS header) UDP query to DNS sentinel `ula:ffff::53` -> dropped!
        let short_sentinel =
            build_udp_ip_packet(IpAddr::V6(own_v6), 53_000, IpAddr::V6(sentinel), 53, b"short")
                .expect("build v6 udp");
        assert_eq!(
            engine.handle_outbound(&short_sentinel, Mono::from_millis(200)),
            OutboundDecision::Drop(DropReason::Malformed)
        );

        // 2. DNS packet with QR=1 response bit set addressed to own IPv4 port 53 -> dropped!
        let mut qr_response = [0_u8; 12];
        qr_response[2] = 0x80; // QR = 1 (response, not a query)
        let bad_own_v4 =
            build_udp_ip_packet(IpAddr::V4(own_v4), 53_001, IpAddr::V4(own_v4), 53, &qr_response)
                .expect("build v4 udp");
        assert_eq!(
            engine.handle_outbound(&bad_own_v4, Mono::from_millis(200)),
            OutboundDecision::Drop(DropReason::Malformed)
        );

        // 3. Truncated DNS packet addressed to own IPv6 port 53 -> dropped!
        let bad_own_v6 =
            build_udp_ip_packet(IpAddr::V6(own_v6), 53_002, IpAddr::V6(own_v6), 53, &[0x12, 0x34])
                .expect("build own v6 udp");
        assert_eq!(
            engine.handle_outbound(&bad_own_v6, Mono::from_millis(200)),
            OutboundDecision::Drop(DropReason::Malformed)
        );

        assert_eq!(
            engine.filter().stats().active_flows,
            0,
            "malformed local DNS packets must never be recorded in the outbound flow table"
        );
        assert_eq!(engine.dns().stats().malformed, 3);
    }
}
