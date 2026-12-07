//! Home Edge Shield Ring-3 runtime (`EdgeRuntime`) driving Ring-1 [`EdgeRouter`] + [`ThreatMonitor`] +
//! [`DomainFilter`], `table inet hopak-edge`, policy routing table `87`, Edge DNS server, `nflog` group
//! `89`, bounded local audit log, and all `Req::Edge*` local socket RPCs
//! (`DESIGN.md` section 5.10, `designs/home-edge-shield.md`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use hopak_core::edge::{
    CompiledThreatCidrs, EXT_EXIT_INTERFACE, EdgeAction, EdgeEvent, EdgeMode, EdgeRouter, ExitState,
    ExitTarget, FailMode, Ipv6Mode, LanTopology, MAX_THREAT_FEED_FILE_BYTES, THREAT_FEED_STALE_SECS,
    compile_threat_cidrs, parse_threat_ip_list,
};
use hopak_core::edge_dns::{CategoryBits, DomainFilter, DomainFilterBuilder};
use hopak_core::threat::{ThreatAction, ThreatInput, ThreatMonitor, ThreatMonitorConfig, ThreatSeverity};
use hopak_core::{DeviceId, IpNet, Netmap, PeerKind};
use hopak_host::{
    EdgeFilterConfig, EdgeForwardConfig, EdgeKernelCounters, EdgeNflogReader, EdgeNftHandle, EdgeRouteTarget,
    IfName, LinuxHost, render_edge_table,
};
use hopak_proto::wire::{self, local_reply::Reply};
use hopak_proto::{NodeId, Roles};
use serde_json::json;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::edge::audit::EdgeAuditLog;
use crate::edge::config::{DEFAULT_CLI_EMERGENCY_TTL, EdgeSettings};
use crate::edge::dns::{EdgeDnsServerConfig, EdgeDnsShared, run_edge_dns_udp};
use crate::files;
use crate::listen::notice;

pub mod audit;
pub mod config;
pub mod dns;
pub mod ext_wg;

/// Bounded queue depth between background Edge DNS / `nflog` group `89` workers and [`EdgeRuntime`].
/// Drops telemetry via `try_send` rather than stalling DNS or packet processing under burst load.
const THREAT_QUEUE_CAPACITY: usize = 1024;

/// Maximum single local blocklist/threat feed file size read into memory (`32 MiB`).
/// Prevents corrupted or unexpectedly huge feed files from exhausting router RAM.
pub const MAX_FEED_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// How often Hopak exit and external WireGuard exit handshake health is polled (`5 s`, `CORE-01`).
const EXIT_PROBE_INTERVAL: Duration = Duration::from_secs(5);

/// Maximum WireGuard handshake age before a Hopak exit peer is considered unhealthy (`180 s`, `CORE-01`).
pub const HOPAK_EXIT_HANDSHAKE_MAX_AGE: Duration = Duration::from_secs(180);

/// Accessibility state of a configured local feed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FeedFileState {
    Missing,
    Unreadable,
    Loaded,
}

/// Observed status of one local feed file during load/reload.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FeedFileStatus {
    name: String,
    path: PathBuf,
    category: String,
    state: FeedFileState,
    cidr_v4: usize,
    cidr_v6: usize,
    rejected_lines: usize,
    truncated: bool,
    age_secs: Option<u64>,
    stale: bool,
}

#[derive(Debug, Default)]
struct EdgeSyncFlags {
    netmap_dirty: bool,
    host_dirty: bool,
    nflog_active: bool,
}

/// Ring-3 supervisor owning all Home Edge Shield state for `hopakd`.
#[derive(Debug)]
pub struct EdgeRuntime {
    state_dir: PathBuf,
    settings: EdgeSettings,
    router: EdgeRouter,
    monitor: ThreatMonitor,
    dns_shared: Arc<EdgeDnsShared>,
    pause_until: Option<Instant>,
    nft: Option<EdgeNftHandle>,
    counters: EdgeKernelCounters,
    audit: EdgeAuditLog,
    loaded_domains: usize,
    filter_memory_bytes: usize,
    raw_threat_cidr_v4: Vec<IpNet>,
    raw_threat_cidr_v6: Vec<IpNet>,
    compiled_threat_cidrs: CompiledThreatCidrs,
    feed_statuses: Vec<FeedFileStatus>,
    protected_ips: BTreeSet<IpAddr>,
    last_hopak_probe: Option<Instant>,
    last_ext_probe: Option<Instant>,
    threat_tx: mpsc::Sender<ThreatInput>,
    threat_rx: mpsc::Receiver<ThreatInput>,
    worker_stop: Option<watch::Sender<bool>>,
    worker_tasks: JoinSet<()>,
    last_filter_script: Option<String>,
    last_route_target: Option<EdgeRouteTarget>,
    last_ext_active: Option<String>,
    flags: EdgeSyncFlags,
}

impl Drop for EdgeRuntime {
    fn drop(&mut self) {
        self.stop_workers();
    }
}

/// Closed-cardinality Edge Shield metrics snapshot for Prometheus exposition (`hopak_edge_*`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EdgeMetricsSnapshot {
    /// Whether Edge Shield is active (`mode != off`).
    pub active: bool,
    /// Active exit is healthy (`1` = active exit tunnel, `0` = degraded/closed).
    pub exit_up: bool,
    /// Fail-open ISP fallback is currently active (`1` = degraded fail-open, `0` = normal/closed).
    pub fail_open_active: bool,
    /// Total DNS queries processed.
    pub dns_queries_total: u64,
    /// Ad/tracker/telemetry DNS queries blocked.
    pub dns_ads_blocked_total: u64,
    /// Malware/phishing/C2/DGA DNS queries blocked.
    pub dns_threats_blocked_total: u64,
    /// CNAME cloaking responses blocked.
    pub dns_cname_cloaks_total: u64,
    /// DNS rebinding attempts blocked.
    pub dns_rebinding_total: u64,
    /// Currently loaded filter domain count.
    pub loaded_domains: u64,
    /// Currently active quarantined LAN clients.
    pub quarantined_clients: u64,
    /// Cumulative failovers between exits.
    pub failovers_total: u64,
    /// Cumulative kernel firewall counters.
    pub kernel: EdgeKernelCounters,
    /// Threat event counts by closed severity label `[info, low, medium, high, critical]`.
    pub threats_by_severity: [(&'static str, u64); 5],
}

impl EdgeRuntime {
    /// Initializes [`EdgeRuntime`] from `/var/lib/hopak/edge.json` (defaults to `EdgeMode::Off` when
    /// no Edge Shield configuration is present, with zero host side effects).
    pub fn load(state_dir: PathBuf) -> Self {
        let settings = match EdgeSettings::load(&state_dir) {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(error = %err, "failed to load edge.json; starting Edge Shield in off mode");
                EdgeSettings::default()
            }
        };
        let core_cfg = settings.to_core_config(&[]);
        let router = EdgeRouter::new(core_cfg);
        let protected_ips = collect_protected_ips(&settings, None);
        let monitor = ThreatMonitor::new(ThreatMonitorConfig {
            mode: settings.mode,
            lan_topology: settings.lan_topology,
            lan_cidr: Some(settings.lan_cidr),
            lan_gw_ip: Some(settings.lan_gw_ip),
            admin_v4: settings.admin_v4.clone(),
            protected_destinations: protected_ips.iter().copied().collect(),
            ..Default::default()
        });
        let (filter, loaded_domains, filter_memory_bytes) = compile_filter(&settings);
        let wall_now = SystemTime::now();
        let (raw_threat_cidr_v4, raw_threat_cidr_v6, feed_statuses) =
            load_threat_ip_feeds(&settings, wall_now);
        let (prot_v4, prot_v6) = collect_protected_prefixes(&settings, None, None, &protected_ips);
        let compiled_threat_cidrs =
            compile_threat_cidrs(&raw_threat_cidr_v4, &raw_threat_cidr_v6, &prot_v4, &prot_v6);
        let dns_shared = Arc::new(EdgeDnsShared::new(
            filter,
            settings.enforce_dns,
            router.state().active_target().is_some(),
        ));
        let audit = EdgeAuditLog::new(&state_dir);
        let (threat_tx, threat_rx) = mpsc::channel(THREAT_QUEUE_CAPACITY);
        Self {
            state_dir,
            settings,
            router,
            monitor,
            dns_shared,
            pause_until: None,
            nft: None,
            counters: EdgeKernelCounters::default(),
            audit,
            loaded_domains,
            filter_memory_bytes,
            raw_threat_cidr_v4,
            raw_threat_cidr_v6,
            compiled_threat_cidrs,
            feed_statuses,
            protected_ips,
            last_hopak_probe: None,
            last_ext_probe: None,
            threat_tx,
            threat_rx,
            worker_stop: None,
            worker_tasks: JoinSet::new(),
            last_filter_script: None,
            last_route_target: None,
            last_ext_active: None,
            flags: EdgeSyncFlags::default(),
        }
    }

    /// Returns the active [`EdgeMode`].
    #[inline]
    pub const fn mode(&self) -> EdgeMode {
        self.settings.mode
    }

    /// Returns the active Home Edge Shield LAN-to-`hpk0` forwarding parameters for `table inet hopak`
    /// (`HOST-02`), or `None` when Edge Shield is off.
    pub fn edge_forward_config(&self) -> Option<EdgeForwardConfig> {
        if self.settings.mode == EdgeMode::Off {
            return None;
        }
        let lan_if = IfName::new(&self.settings.lan_if).ok()?;
        Some(EdgeForwardConfig {
            lan_if,
            allow_lan_to_mesh: self.settings.allow_lan_to_mesh,
            tunnel_ipv6: self.tunnel_ipv6(),
        })
    }

    /// Returns the earliest deadline at which [`Self::on_tick`] must run (`EXIT_PROBE_INTERVAL`
    /// health polling or active DNS ad-block pause expiry), or `None` when Edge Shield is off.
    pub fn next_wake(&self, now: Instant) -> Option<Instant> {
        if self.settings.mode == EdgeMode::Off {
            return None;
        }
        let mut wake = self
            .last_hopak_probe
            .map(|prev| prev + EXIT_PROBE_INTERVAL)
            .unwrap_or(now);
        if !self.settings.ext_exits.is_empty() {
            let ext_due = self
                .last_ext_probe
                .map(|prev| prev + EXIT_PROBE_INTERVAL)
                .unwrap_or(now);
            wake = wake.min(ext_due);
        }
        if let Some(until) = self.pause_until {
            wake = wake.min(until);
        }
        Some(wake)
    }

    /// Returns `true` and records `now` when the periodic 5-second Hopak exit handshake probe is due
    /// (`CORE-01`).
    pub fn take_hopak_probe_due(&mut self, now: Instant) -> bool {
        if self.settings.mode == EdgeMode::Off {
            return false;
        }
        let due = self
            .last_hopak_probe
            .is_none_or(|prev| now.saturating_duration_since(prev) >= EXIT_PROBE_INTERVAL);
        if due {
            self.last_hopak_probe = Some(now);
        }
        due
    }

    /// Whether IPv6 LAN traffic should be tunneled over the active exit (`false` = block LAN IPv6 leak).
    #[inline]
    pub const fn tunnel_ipv6(&self) -> bool {
        matches!(self.settings.ipv6_mode, Ipv6Mode::Tunnel)
    }

    /// Returns `true` and clears the flag when the active Hopak exit peer changed and `hpk0` needs a
    /// netmap rebuild so `0.0.0.0/0` moves immediately.
    #[inline]
    pub fn take_netmap_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.flags.netmap_dirty, false)
    }

    /// Returns `true` and clears the flag when `table inet hopak-edge` or policy routing needs a resync.
    #[inline]
    pub fn take_host_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.flags.host_dirty, false)
    }

    /// Starts the background Edge DNS responder and `nflog` group `89` listener when `mode != Off`.
    pub fn start_workers(&mut self, mesh4: IpNet, mesh6_ula: IpNet) {
        if self.settings.mode == EdgeMode::Off || self.worker_stop.is_some() {
            return;
        }
        let (stop_tx, stop_rx) = watch::channel(false);
        self.worker_stop = Some(stop_tx);

        // Task 1: `nflog` group `89` packet metadata telemetry -> `ThreatMonitor`.
        let nflog_tx = self.threat_tx.clone();
        let mut nflog_stop = stop_rx.clone();
        self.flags.nflog_active = true;
        self.worker_tasks.spawn(async move {
            let Ok(mut reader) = EdgeNflogReader::bind_default().await else {
                tracing::info!("edge nflog group 89 unavailable; continuing with NFT_MSG_GETOBJ counters");
                return;
            };
            loop {
                // Both branches are cancel-safe: `watch::Receiver::changed` is cancel-safe, and
                // `EdgeNflogReader::recv_batch` reads whole netlink datagrams from a kernel socket so
                // dropping it before readiness loses no partial frame.
                tokio::select! {
                    biased;
                    _ = nflog_stop.changed() => {
                        if *nflog_stop.borrow() {
                            return;
                        }
                    }
                    batch = reader.recv_batch() => {
                        match batch {
                            Ok(events) => {
                                for ev in events {
                                    let _dropped = nflog_tx.try_send(ev.into_threat_input());
                                }
                            }
                            Err(err) => {
                                tracing::debug!(error = %err, "edge nflog recv_batch stopped");
                                return;
                            }
                        }
                    }
                }
            }
        });

        // Task 2: Local LAN Edge DNS UDP server (`<lan_gw_ip>:53`).
        let dns_cfg = EdgeDnsServerConfig {
            bind_addr: SocketAddr::from((self.settings.lan_gw_ip, 53)),
            upstreams: self.settings.upstream_dns.clone(),
            mesh4,
            mesh6_ula,
            rebind_allow: self.settings.rebind_allow.clone(),
        };
        let shared = Arc::clone(&self.dns_shared);
        let dns_tx = self.threat_tx.clone();
        self.worker_tasks.spawn(async move {
            if let Err(err) = run_edge_dns_udp(dns_cfg, shared, dns_tx, stop_rx).await {
                tracing::warn!(error = %err, "edge DNS responder exited");
            }
        });
    }

    /// Stops all background Edge Shield workers cleanly, aborting every owned [`JoinSet`] handle.
    pub fn stop_workers(&mut self) {
        if let Some(stop) = self.worker_stop.take() {
            let _ignored = stop.send(true);
        }
        self.worker_tasks.abort_all();
        self.flags.nflog_active = false;
    }

    /// Waits for the next asynchronous [`ThreatInput`] from Edge DNS or `nflog` group `89`.
    /// Pending forever while Edge Shield is off so `tokio::select!` never busy-loops.
    pub async fn next_threat_input(&mut self) -> ThreatInput {
        if self.settings.mode == EdgeMode::Off {
            return std::future::pending().await;
        }
        match self.threat_rx.recv().await {
            Some(ev) => ev,
            None => std::future::pending().await,
        }
    }

    /// Feeds Hopak exit peer liveness (from `PathManager` / `hpk0` handshake snapshots) into [`EdgeRouter`].
    pub async fn observe_hopak_exits(&mut self, now: hopak_core::Mono, peer_health: &[(NodeId, bool, u32)]) {
        if self.settings.mode == EdgeMode::Off {
            return;
        }
        for &(node, ok, rtt_ms) in peer_health {
            let ev = EdgeEvent::ExitProbeResult {
                target: ExitTarget::Hopak(node),
                rtt_ms: ok.then_some(rtt_ms),
            };
            let acts = self.router.step(now, ev);
            self.apply_router_actions(now, &acts).await;
        }
    }

    /// Reconciles `table inet hopak-edge`, `table 87` policy routes, sentinel sets, and `hpk-ext0`
    /// against the current [`EdgeRouter`] state and latest verified [`Netmap`].
    pub async fn sync_host_plane(&mut self, host: &LinuxHost, netmap: &Netmap, outer_ports: &[u16]) {
        if self.settings.mode == EdgeMode::Off {
            if self.last_filter_script.take().is_some() {
                let _ignored = host.teardown_edge_table().await;
                let _ignored = host.teardown_edge_policy_routes().await;
                ext_wg::tear_down_external_exit(host).await;
                self.last_route_target = None;
                self.last_ext_active = None;
            }
            return;
        }
        let Ok(wan_if) = IfName::new(&self.settings.wan_if) else {
            tracing::warn!(wan = %self.settings.wan_if, "invalid Edge Shield wan_if");
            return;
        };
        let Ok(lan_if) = IfName::new(&self.settings.lan_if) else {
            tracing::warn!(lan = %self.settings.lan_if, "invalid Edge Shield lan_if");
            return;
        };
        let cfg = self.build_edge_filter_config(wan_if, lan_if, netmap, outer_ports);
        let script = render_edge_table(&cfg);
        if self.last_filter_script.as_deref() != Some(script.as_str()) {
            match host.apply_edge_table(&script).await {
                Ok(nflog_ok) => {
                    self.last_filter_script = Some(script.as_str().to_owned());
                    self.flags.nflog_active = nflog_ok;
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed applying table inet hopak-edge");
                    return;
                }
            }
        }
        // Bring up or tear down `hpk-ext0` if an external WireGuard profile is active.
        self.sync_ext_wg(host).await;
        // Sync dynamic sentinel sets (`@edge_fail_open_active` and `@edge_dns_via_exit`).
        let fail_open = matches!(
            self.router.state(),
            ExitState::FailOpenDegraded | ExitState::EmergencyFailOpen { .. }
        );
        let via_exit = self.router.state().active_target().is_some();
        if let Some(nft) = self.ensure_nft() {
            let _ignored = nft.set_fail_open_gate(fail_open).await;
            let _ignored = nft.set_dns_via_exit(via_exit).await;
        }
        // Sync Linux policy routing (`table 87` + rules `1000/1050/1100/1110`).
        let target = match self.router.state().active_target() {
            Some(ExitTarget::Hopak(_)) => EdgeRouteTarget::Interface {
                iface: DeviceId::Mesh.interface().to_owned(),
                tunnel_ipv6: self.tunnel_ipv6(),
            },
            Some(ExitTarget::External(_)) => EdgeRouteTarget::Interface {
                iface: EXT_EXIT_INTERFACE.to_owned(),
                tunnel_ipv6: self.tunnel_ipv6(),
            },
            None if fail_open => EdgeRouteTarget::FailOpenMain,
            None => EdgeRouteTarget::FailClosedUnreachable,
        };
        if self.last_route_target.as_ref() != Some(&target) {
            match host.apply_edge_policy_routes(lan_if, &target).await {
                Ok(()) => self.last_route_target = Some(target),
                Err(err) => {
                    tracing::warn!(error = %err, "failed applying Edge Shield policy routes");
                }
            }
        }
    }

    fn build_edge_filter_config(
        &mut self,
        wan_if: IfName,
        lan_if: IfName,
        netmap: &Netmap,
        outer_ports: &[u16],
    ) -> EdgeFilterConfig {
        let plan = netmap.address_plan();
        self.protected_ips = collect_protected_ips(&self.settings, Some(netmap));
        self.monitor
            .set_protected_destinations(self.protected_ips.iter().copied().collect());
        self.monitor.set_network_scope(
            Some(self.settings.lan_cidr),
            Some(self.settings.lan_gw_ip),
            self.settings.admin_v4.clone(),
        );
        let wan_connected_v4 = None;
        let (prot_v4, prot_v6) = collect_protected_prefixes(
            &self.settings,
            Some(netmap),
            wan_connected_v4,
            &self.protected_ips,
        );
        self.compiled_threat_cidrs = compile_threat_cidrs(
            &self.raw_threat_cidr_v4,
            &self.raw_threat_cidr_v6,
            &prot_v4,
            &prot_v6,
        );
        EdgeFilterConfig {
            wan_if,
            lan_if,
            lan_cidr: self.settings.lan_cidr,
            lan_gw_ip: self.settings.lan_gw_ip,
            wan_connected_v4,
            mesh4: IpNet::from(plan.mesh4()),
            mesh6_ula: IpNet::from(plan.ula().prefix()),
            outer_tunnel_ports: outer_ports.to_vec(),
            mode: self.settings.mode,
            lan_topology: self.settings.lan_topology,
            ipv6_mode: self.settings.ipv6_mode,
            enforce_dns: self.settings.enforce_dns,
            bypass_v4: self.settings.bypass_v4.clone(),
            admin_v4: self.settings.admin_v4.clone(),
            dns_bypass_v4: self.settings.dns_bypass_v4.clone(),
            dns_bypass_v6: self.settings.dns_bypass_v6.clone(),
            modem_ui_ip: self.settings.modem_ui_ip,
            allow_lan_to_mesh: self.settings.allow_lan_to_mesh,
            doh_v4: self.settings.doh_v4.clone(),
            doh_v6: self.settings.doh_v6.clone(),
            threat_cidr_v4: self.compiled_threat_cidrs.v4.clone(),
            threat_cidr_v6: self.compiled_threat_cidrs.v6.clone(),
            emit_nflog: true,
        }
    }

    async fn sync_ext_wg(&mut self, host: &LinuxHost) {
        // Bring up `hpk-ext0` for the active external exit, or for the highest-priority external exit
        // while no exit is active yet so `probe_external_exit_healthy` can observe live handshakes
        // (`CORE-01`).
        let desired_ext = match self.router.state().active_target() {
            Some(ExitTarget::External(name)) => Some(name.clone()),
            Some(ExitTarget::Hopak(_)) => None,
            None => self.settings.ext_exits.first().map(|e| e.name.clone()),
        };
        if desired_ext == self.last_ext_active {
            return;
        }
        match &desired_ext {
            Some(name) => {
                if let Some(profile) = self.settings.ext_exits.iter().find(|e| e.name == *name) {
                    match ext_wg::bring_up_external_exit(&self.state_dir, host, profile).await {
                        Ok(true) => self.last_ext_active = Some(name.clone()),
                        Ok(false) => {
                            tracing::warn!(profile = %name, "kernel backend disabled; cannot open hpk-ext0");
                        }
                        Err(err) => {
                            tracing::warn!(profile = %name, error = %err, "failed bringing up hpk-ext0");
                        }
                    }
                }
            }
            None => {
                if self.last_ext_active.take().is_some() {
                    ext_wg::tear_down_external_exit(host).await;
                }
            }
        }
    }

    /// Produces a closed-cardinality snapshot for `hopak metrics` (`hopak_edge_*`).
    pub fn metrics_snapshot(&self, now: hopak_core::Mono) -> EdgeMetricsSnapshot {
        let r_snap = self.router.snapshot();
        let d_stats = self.monitor.dns_stats();
        let sev = self.monitor.severity_counts();
        let quarantined = self.monitor.active_quarantine_count(now);
        let fail_open_active = matches!(
            r_snap.state,
            ExitState::FailOpenDegraded | ExitState::EmergencyFailOpen { .. }
        );
        let [info, low, medium, high, critical] = sev;
        EdgeMetricsSnapshot {
            active: self.settings.mode != EdgeMode::Off,
            exit_up: r_snap.state.active_target().is_some(),
            fail_open_active,
            dns_queries_total: d_stats.total_queries,
            dns_ads_blocked_total: d_stats.ads_blocked,
            dns_threats_blocked_total: d_stats.threats_blocked,
            dns_cname_cloaks_total: d_stats.cname_cloaks_blocked,
            dns_rebinding_total: d_stats.rebinding_blocked,
            loaded_domains: u64::try_from(self.loaded_domains).unwrap_or(u64::MAX),
            quarantined_clients: u64::try_from(quarantined).unwrap_or(u64::MAX),
            failovers_total: r_snap.failover_count,
            kernel: self.counters,
            threats_by_severity: [
                ("info", info),
                ("low", low),
                ("medium", medium),
                ("high", high),
                ("critical", critical),
            ],
        }
    }

    /// Returns the shared Edge DNS state handle for the LAN DNS responder.
    #[inline]
    pub fn dns_shared(&self) -> Arc<EdgeDnsShared> {
        Arc::clone(&self.dns_shared)
    }

    /// Returns the active Hopak exit [`NodeId`] if currently routing through a Hopak exit peer on `hpk0`.
    #[inline]
    pub fn active_hopak_exit(&self) -> Option<NodeId> {
        self.router
            .state()
            .active_target()
            .and_then(ExitTarget::hopak_node)
    }

    /// Updates the authorized Hopak exit nodes from the latest verified `Netmap::allowed_exits`.
    pub async fn sync_authorized_exits(&mut self, now: hopak_core::Mono, hopak_exits: &[NodeId]) {
        let mut combined: Vec<ExitTarget> = hopak_exits.iter().copied().map(ExitTarget::Hopak).collect();
        for ext in &self.settings.ext_exits {
            if let Ok(t) = ExitTarget::external(&ext.name) {
                combined.push(t);
            }
        }
        let actions = self.router.step(now, EdgeEvent::ExitsUpdated(combined));
        self.apply_router_actions(now, &actions).await;
    }

    /// Feeds a periodic tick into [`EdgeRouter`] and [`ThreatMonitor`], probes external WireGuard exits
    /// every `5 s` (`CORE-01`), expires ad-block pause timers, and polls `NFT_MSG_GETOBJ` counters when
    /// active.
    pub async fn on_tick(&mut self, mono_now: hopak_core::Mono, wall_inst: Instant) {
        if let Some(until) = self.pause_until
            && wall_inst >= until
        {
            self.pause_until = None;
            self.dns_shared.set_paused_privacy(false);
        }
        if self.settings.mode != EdgeMode::Off
            && !self.settings.ext_exits.is_empty()
            && self
                .last_ext_probe
                .is_none_or(|prev| wall_inst.saturating_duration_since(prev) >= EXIT_PROBE_INTERVAL)
        {
            self.last_ext_probe = Some(wall_inst);
            self.probe_external_exits(mono_now).await;
        }
        let r_acts = self.router.step(mono_now, EdgeEvent::Tick);
        self.apply_router_actions(mono_now, &r_acts).await;
        let t_acts = self.monitor.step(mono_now, ThreatInput::Tick);
        self.apply_threat_actions(&t_acts).await;
        if self.settings.mode != EdgeMode::Off
            && let Some(nft) = self.ensure_nft()
            && let Ok(c) = nft.read_counters().await
        {
            self.counters = c;
        }
    }

    async fn probe_external_exits(&mut self, mono_now: hopak_core::Mono) {
        let profiles: Vec<(String, hopak_proto::WgPublicKey)> = self
            .settings
            .ext_exits
            .iter()
            .map(|e| (e.name.clone(), e.peer_public_key))
            .collect();
        for (name, peer_key) in profiles {
            let result = ext_wg::probe_external_exit_healthy(peer_key).await;
            let rtt_ms = match result {
                Some(true) => Some(1),
                Some(false) => None,
                None if self.last_ext_active.as_deref() == Some(name.as_str()) => None,
                None => continue,
            };
            let ev = EdgeEvent::ExitProbeResult {
                target: ExitTarget::External(name),
                rtt_ms,
            };
            let acts = self.router.step(mono_now, ev);
            self.apply_router_actions(mono_now, &acts).await;
        }
    }

    /// Feeds one telemetry input (from Edge DNS or `EdgeNflogReader` group `89`) into [`ThreatMonitor`].
    pub async fn on_threat_input(&mut self, now: hopak_core::Mono, input: ThreatInput) {
        let actions = self.monitor.step(now, input);
        self.apply_threat_actions(&actions).await;
    }

    /// Builds the compact `"edge"` JSON summary embedded in `hopak edge status` and `status --json`.
    pub fn status_json(&self, now: hopak_core::Mono, wall_inst: Instant) -> serde_json::Value {
        let r_snap = self.router.snapshot();
        let d_stats = self.monitor.dns_stats();
        let sev = self.monitor.severity_counts();
        let [info, low, medium, high, critical] = sev;
        let pause_rem_s = match self.pause_until {
            Some(until) if until > wall_inst => until.saturating_duration_since(wall_inst).as_secs(),
            _ => 0,
        };
        let state_label = match &r_snap.state {
            hopak_core::edge::ExitState::Active(t) => format!("active:{t}"),
            hopak_core::edge::ExitState::FailOpenDegraded => String::from("fail_open_degraded"),
            hopak_core::edge::ExitState::FailClosed => String::from("fail_closed"),
            hopak_core::edge::ExitState::EmergencyFailOpen { .. } => String::from("emergency_fail_open"),
        };
        let exits_json: Vec<serde_json::Value> = r_snap
            .exits
            .iter()
            .map(|e| {
                json!({
                    "target": e.target.to_string(),
                    "interface": e.target.egress_interface(),
                    "active": e.active,
                    "pinned": e.pinned,
                    "healthy": e.health.is_healthy(),
                    "rtt_ms": e.health.rtt_ms(),
                })
            })
            .collect();
        json!({
            "mode": self.settings.mode.to_string(),
            "wan_if": self.settings.wan_if,
            "lan_if": self.settings.lan_if,
            "lan_cidr": self.settings.lan_cidr.to_string(),
            "lan_topology": self.settings.lan_topology.to_string(),
            "fail_mode": r_snap.fail_mode.to_string(),
            "ipv6_mode": self.settings.ipv6_mode.to_string(),
            "exit_state": state_label,
            "active_exit": r_snap.state.active_target().map(ToString::to_string),
            "exits": exits_json,
            "failover_count": r_snap.failover_count,
            "fail_open_count": r_snap.fail_open_count,
            "fail_closed_count": r_snap.fail_closed_count,
            "dns": {
                "enforce_dns": self.settings.enforce_dns,
                "adblock_paused_s": pause_rem_s,
                "loaded_domains": self.loaded_domains,
                "filter_memory_bytes": self.filter_memory_bytes,
                "total_queries": d_stats.total_queries,
                "ads_blocked": d_stats.ads_blocked,
                "threats_blocked": d_stats.threats_blocked,
                "cname_cloaks_blocked": d_stats.cname_cloaks_blocked,
                "rebinding_blocked": d_stats.rebinding_blocked,
                "top_blocked_ads": d_stats.top_blocked_ads,
            },
            "threats": {
                "active_quarantines": self.monitor.active_quarantine_count(now),
                "info": info,
                "low": low,
                "medium": medium,
                "high": high,
                "critical": critical,
            },
            "threat_feeds": {
                "enabled_count": self
                    .settings
                    .feeds
                    .iter()
                    .filter(|f| f.category == "threat_ip")
                    .count(),
                "cidr_v4": self.compiled_threat_cidrs.v4.len(),
                "cidr_v6": self.compiled_threat_cidrs.v6.len(),
                "stale_count": self.feed_statuses.iter().filter(|f| f.stale).count(),
            },
            "kernel": {
                "wan_bogon_drop": self.counters.wan_bogon_drop,
                "lan_spoof_drop": self.counters.lan_spoof_drop,
                "wan_in_drop": self.counters.wan_in_drop,
                "lan_in_drop": self.counters.lan_in_drop,
                "invalid_drop": self.counters.invalid_drop,
                "wan_fwd_drop": self.counters.wan_fwd_drop,
                "tunnel_in_drop": self.counters.tunnel_in_drop,
                "threat_ip_drop": self.counters.threat_ip_drop,
                "quarantine_drop": self.counters.quarantine_drop,
                "egress_drop": self.counters.egress_drop,
                "killswitch_drop": self.counters.killswitch_drop,
                "exit_pass": self.counters.exit_pass,
            },
        })
    }

    /// Handles `Req::EdgeStatus`.
    pub fn handle_status(&self, now: hopak_core::Mono, wall_inst: Instant) -> wire::LocalReply {
        json_reply(&self.status_json(now, wall_inst))
    }

    /// Handles `Req::EdgeThreats`.
    pub fn handle_threats(&self, req: &wire::EdgeThreats) -> wire::LocalReply {
        let min_sev = if req.min_severity.is_empty() {
            ThreatSeverity::Info
        } else {
            let Some(sev) = ThreatSeverity::parse_label(&req.min_severity) else {
                return notice("invalid min_severity (expected info, low, medium, high, or critical)");
            };
            sev
        };
        let client = if req.client_ip.is_empty() {
            None
        } else {
            let Ok(ip) = req.client_ip.parse::<IpAddr>() else {
                return notice("invalid client_ip filter");
            };
            Some(ip)
        };
        let limit = if req.limit == 0 {
            50
        } else {
            usize::try_from(req.limit).unwrap_or(256).min(256)
        };
        let rows: Vec<serde_json::Value> = self
            .monitor
            .recent_events(min_sev, client, limit)
            .into_iter()
            .map(|ev| {
                json!({
                    "at_ms": ev.at.since_origin().as_millis(),
                    "severity": ev.severity.as_str(),
                    "kind": ev.kind.as_str(),
                    "client_ip": ev.client_ip.map(|ip| ip.to_string()),
                    "target": ev.target,
                    "detail": ev.detail,
                    "action": ev.action,
                })
            })
            .collect();
        json_reply(&json!({ "events": rows }))
    }

    /// Handles `Req::EdgeClients`.
    pub fn handle_clients(&self, now: hopak_core::Mono, req: &wire::EdgeClients) -> wire::LocalReply {
        let limit = if req.limit == 0 {
            64
        } else {
            usize::try_from(req.limit).unwrap_or(256).min(256)
        };
        let rows: Vec<serde_json::Value> = self
            .monitor
            .clients_snapshot(now, limit)
            .into_iter()
            .map(|c| {
                let mac = c.mac.map(|[b0, b1, b2, b3, b4, b5]| {
                    format!("{b0:02x}:{b1:02x}:{b2:02x}:{b3:02x}:{b4:02x}:{b5:02x}")
                });
                json!({
                    "ip": c.ip.to_string(),
                    "mac": mac,
                    "threat_score": c.threat_score,
                    "threat_hits": c.threat_hits,
                    "dns_queries": c.dns_queries,
                    "ads_blocked": c.ads_blocked,
                    "quarantined": c.quarantined,
                    "quarantine_remaining_s": c.quarantine_remaining_s,
                })
            })
            .collect();
        json_reply(&json!({
            "lan_topology": self.settings.lan_topology.to_string(),
            "clients": rows,
        }))
    }

    /// Handles `Req::EdgeExitSelect`.
    pub async fn handle_exit_select(
        &mut self,
        now: hopak_core::Mono,
        req: &wire::EdgeExitSelect,
    ) -> wire::LocalReply {
        let target = if req.target == "auto" || req.target.is_empty() {
            None
        } else if let Some(rest) = req.target.strip_prefix("hopak:") {
            let Ok(raw_id) = rest.parse::<u32>() else {
                return notice("invalid hopak:<node_id> exit target");
            };
            let Ok(id) = NodeId::try_from(raw_id) else {
                return notice("node_id out of range");
            };
            Some(ExitTarget::Hopak(id))
        } else if let Some(rest) = req.target.strip_prefix("ext:") {
            let Ok(ext) = ExitTarget::external(rest) else {
                return notice("invalid ext:<name> external WireGuard exit target");
            };
            Some(ext)
        } else {
            return notice("target must be 'auto', 'hopak:<node_id>', or 'ext:<name>'");
        };
        let actions = self.router.step(now, EdgeEvent::OperatorSelectExit(target));
        self.apply_router_actions(now, &actions).await;
        let snap = self.router.snapshot();
        json_reply(&json!({
            "ok": true,
            "active_exit": snap.state.active_target().map(ToString::to_string),
            "pinned_exit": snap.pinned_exit.map(|p| p.to_string()),
        }))
    }

    /// Handles `Req::EdgeFailMode`.
    pub async fn handle_fail_mode(
        &mut self,
        now: hopak_core::Mono,
        req: &wire::EdgeFailMode,
    ) -> wire::LocalReply {
        let event = match req.mode.as_str() {
            "open" => {
                let prev = self.settings.fail_mode;
                self.settings.fail_mode = FailMode::Open;
                if let Err(msg) = self.save_settings_async().await {
                    self.settings.fail_mode = prev;
                    return notice(&msg);
                }
                EdgeEvent::OperatorSetFailMode(FailMode::Open)
            }
            "closed" => {
                let prev = self.settings.fail_mode;
                self.settings.fail_mode = FailMode::Closed;
                if let Err(msg) = self.save_settings_async().await {
                    self.settings.fail_mode = prev;
                    return notice(&msg);
                }
                EdgeEvent::OperatorSetFailMode(FailMode::Closed)
            }
            "emergency_open" => {
                let ttl = if req.ttl_s == 0 {
                    DEFAULT_CLI_EMERGENCY_TTL
                } else {
                    Duration::from_secs(req.ttl_s)
                };
                EdgeEvent::OperatorEmergencyFailOpen { ttl }
            }
            _ => return notice("mode must be 'open', 'closed', or 'emergency_open'"),
        };
        let actions = self.router.step(now, event);
        self.apply_router_actions(now, &actions).await;
        json_reply(&json!({
            "ok": true,
            "fail_mode": self.router.fail_mode().to_string(),
            "allows_wan_fallback": self.router.state().allows_wan_fallback(),
        }))
    }

    /// Handles `Req::EdgeDnsCmd`.
    pub async fn handle_dns_cmd(&mut self, wall_inst: Instant, req: &wire::EdgeDnsCmd) -> wire::LocalReply {
        match req.action.as_str() {
            "stats" => {
                let stats = self.monitor.dns_stats();
                let pause_rem_s = match self.pause_until {
                    Some(until) if until > wall_inst => until.saturating_duration_since(wall_inst).as_secs(),
                    _ => 0,
                };
                json_reply(&json!({
                    "adblock_paused_s": pause_rem_s,
                    "loaded_domains": self.loaded_domains,
                    "filter_memory_bytes": self.filter_memory_bytes,
                    "total_queries": stats.total_queries,
                    "ads_blocked": stats.ads_blocked,
                    "threats_blocked": stats.threats_blocked,
                    "cname_cloaks_blocked": stats.cname_cloaks_blocked,
                    "rebinding_blocked": stats.rebinding_blocked,
                    "top_blocked_ads": stats.top_blocked_ads,
                }))
            }
            "pause" => {
                let secs = if req.pause_s == 0 {
                    600
                } else {
                    req.pause_s.min(86_400)
                };
                self.pause_until = Some(wall_inst + Duration::from_secs(secs));
                self.dns_shared.set_paused_privacy(true);
                json_reply(&json!({
                    "ok": true,
                    "paused_s": secs,
                    "note": "ads/trackers paused; malware/phishing/C2 and DNS rebinding stay enforced",
                }))
            }
            "resume" => {
                self.pause_until = None;
                self.dns_shared.set_paused_privacy(false);
                json_reply(&json!({ "ok": true, "paused_s": 0 }))
            }
            "allow" => {
                let dom = req.domain.trim().to_ascii_lowercase();
                if dom.is_empty() {
                    return notice("domain must not be empty");
                }
                if !self.settings.allowlist_domains.contains(&dom) {
                    self.settings.allowlist_domains.push(dom.clone());
                }
                if let Err(msg) = self.save_settings_async().await {
                    return notice(&msg);
                }
                self.reload_filter_async().await;
                json_reply(&json!({ "ok": true, "allowed": dom }))
            }
            "block" => {
                let dom = req.domain.trim().to_ascii_lowercase();
                if dom.is_empty() {
                    return notice("domain must not be empty");
                }
                if !self.settings.blocklist_domains.contains(&dom) {
                    self.settings.blocklist_domains.push(dom.clone());
                }
                if let Err(msg) = self.save_settings_async().await {
                    return notice(&msg);
                }
                self.reload_filter_async().await;
                json_reply(&json!({ "ok": true, "blocked": dom }))
            }
            "unallow" => {
                let dom = req.domain.trim().to_ascii_lowercase();
                self.settings.allowlist_domains.retain(|d| d != &dom);
                if let Err(msg) = self.save_settings_async().await {
                    return notice(&msg);
                }
                self.reload_filter_async().await;
                json_reply(&json!({ "ok": true, "removed": dom }))
            }
            "unblock" => {
                let dom = req.domain.trim().to_ascii_lowercase();
                self.settings.blocklist_domains.retain(|d| d != &dom);
                if let Err(msg) = self.save_settings_async().await {
                    return notice(&msg);
                }
                self.reload_filter_async().await;
                json_reply(&json!({ "ok": true, "removed": dom }))
            }
            _ => notice("unknown dns action (expected stats, pause, resume, allow, block, unallow, unblock)"),
        }
    }

    /// Handles `Req::EdgeQuarantine`.
    pub async fn handle_quarantine(
        &mut self,
        now: hopak_core::Mono,
        req: &wire::EdgeQuarantine,
    ) -> wire::LocalReply {
        let Ok(ip) = req.client_ip.parse::<Ipv4Addr>() else {
            return notice("invalid IPv4 client_ip");
        };
        if req.active && self.settings.lan_topology == LanTopology::NatDownstream {
            return notice(
                "refusing LAN source quarantine in Eero Router Mode (nat_downstream) \
                 to avoid blackholing the home network",
            );
        }
        let actions = if req.active {
            let ttl = if req.ttl_s == 0 {
                Duration::from_hours(1)
            } else {
                Duration::from_secs(req.ttl_s.min(86_400))
            };
            let reason = if req.reason.is_empty() {
                "operator request"
            } else {
                req.reason.as_str()
            };
            self.monitor.manual_quarantine(now, ip, ttl, reason)
        } else {
            self.monitor.manual_unquarantine(ip)
        };
        self.apply_threat_actions(&actions).await;
        json_reply(&json!({
            "ok": true,
            "client_ip": ip.to_string(),
            "quarantined": req.active,
        }))
    }

    /// Handles `Req::EdgeBypass`.
    pub async fn handle_bypass(&mut self, req: &wire::EdgeBypass) -> wire::LocalReply {
        match req.action.as_str() {
            "ls" => json_reply(&json!({
                "bypass_v4": self.settings.bypass_v4.iter().map(ToString::to_string).collect::<Vec<_>>(),
            })),
            "add" => {
                let net = parse_v4_or_cidr(&req.target);
                let Some(net) = net else {
                    return notice("invalid IPv4 address or CIDR");
                };
                let added = if self.settings.bypass_v4.contains(&net) {
                    false
                } else {
                    self.settings.bypass_v4.push(net);
                    true
                };
                if let Err(msg) = self.save_settings_async().await {
                    if added {
                        self.settings.bypass_v4.retain(|x| x != &net);
                    }
                    return notice(&msg);
                }
                if added {
                    self.flags.host_dirty = true;
                }
                json_reply(&json!({ "ok": true, "added": net.to_string() }))
            }
            "rm" => {
                let Some(net) = parse_v4_or_cidr(&req.target) else {
                    return notice("invalid IPv4 address or CIDR");
                };
                let prev = self.settings.bypass_v4.clone();
                self.settings.bypass_v4.retain(|x| x != &net);
                let removed = self.settings.bypass_v4.len() < prev.len();
                if let Err(msg) = self.save_settings_async().await {
                    self.settings.bypass_v4 = prev;
                    return notice(&msg);
                }
                if removed {
                    self.flags.host_dirty = true;
                }
                json_reply(&json!({
                    "ok": true,
                    "removed": removed,
                    "target": net.to_string(),
                }))
            }
            _ => notice("bypass action must be 'add', 'rm', or 'ls'"),
        }
    }

    /// Handles `Req::EdgeFeedsCmd`.
    pub async fn handle_feeds(&mut self, req: &wire::EdgeFeedsCmd) -> wire::LocalReply {
        match req.action.as_str() {
            "status" => {
                let any_stale = self.feed_statuses.iter().any(|f| f.stale);
                let feeds: Vec<serde_json::Value> = self
                    .feed_statuses
                    .iter()
                    .map(|f| {
                        json!({
                            "name": f.name,
                            "path": f.path.to_string_lossy(),
                            "category": f.category,
                            "exists": f.state != FeedFileState::Missing,
                            "readable": f.state == FeedFileState::Loaded,
                            "cidr_v4": f.cidr_v4,
                            "cidr_v6": f.cidr_v6,
                            "rejected_lines": f.rejected_lines,
                            "truncated": f.truncated,
                            "age_secs": f.age_secs,
                            "stale": f.stale,
                        })
                    })
                    .collect();
                json_reply(&json!({
                    "loaded_domains": self.loaded_domains,
                    "filter_memory_bytes": self.filter_memory_bytes,
                    "cidr_v4": self.compiled_threat_cidrs.v4.len(),
                    "cidr_v6": self.compiled_threat_cidrs.v6.len(),
                    "stale": any_stale,
                    "feeds": feeds,
                }))
            }
            "reload" => {
                self.refresh_and_reload_async().await;
                self.flags.host_dirty = true;
                let any_stale = self.feed_statuses.iter().any(|f| f.stale);
                json_reply(&json!({
                    "ok": true,
                    "loaded_domains": self.loaded_domains,
                    "filter_memory_bytes": self.filter_memory_bytes,
                    "cidr_v4": self.compiled_threat_cidrs.v4.len(),
                    "cidr_v6": self.compiled_threat_cidrs.v6.len(),
                    "stale": any_stale,
                }))
            }
            _ => notice("feeds action must be 'status' or 'reload'"),
        }
    }

    async fn save_settings_async(&self) -> Result<(), String> {
        let state_dir = self.state_dir.clone();
        let settings = self.settings.clone();
        let res = tokio::task::spawn_blocking(move || settings.save(&state_dir)).await;
        match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "failed persisting edge.json");
                Err(format!("failed saving edge.json: {err}"))
            }
            Err(err) => {
                tracing::warn!(error = %err, "blocking save task failed for edge.json");
                Err("failed saving edge.json".to_owned())
            }
        }
    }

    async fn reload_filter_async(&mut self) {
        let settings = self.settings.clone();
        let protected = self.protected_ips.clone();
        if let Ok(reloaded) =
            tokio::task::spawn_blocking(move || build_reloaded_feeds(&settings, &protected)).await
        {
            self.apply_reloaded_feeds(reloaded);
        }
    }

    async fn refresh_and_reload_async(&mut self) {
        let state_dir = self.state_dir.clone();
        let mut settings = self.settings.clone();
        let protected = self.protected_ips.clone();
        if let Ok((disk_feeds, reloaded)) = tokio::task::spawn_blocking(move || {
            let disk_feeds = EdgeSettings::load(&state_dir).ok().map(|d| d.feeds);
            if let Some(ref f) = disk_feeds {
                settings.feeds.clone_from(f);
            }
            let reloaded = build_reloaded_feeds(&settings, &protected);
            (disk_feeds, reloaded)
        })
        .await
        {
            if let Some(feeds) = disk_feeds {
                self.settings.feeds = feeds;
            }
            self.apply_reloaded_feeds(reloaded);
        }
    }

    fn apply_reloaded_feeds(&mut self, reloaded: ReloadedFeeds) {
        self.loaded_domains = reloaded.loaded_domains;
        self.filter_memory_bytes = reloaded.filter_memory_bytes;
        self.dns_shared.swap_filter(reloaded.filter);
        let changed = reloaded.compiled != self.compiled_threat_cidrs;
        self.raw_threat_cidr_v4 = reloaded.raw_v4;
        self.raw_threat_cidr_v6 = reloaded.raw_v6;
        self.compiled_threat_cidrs = reloaded.compiled;
        self.feed_statuses = reloaded.statuses;
        if changed {
            self.flags.host_dirty = true;
        }
    }

    fn is_protected_ip(&self, ip: IpAddr) -> bool {
        self.protected_ips.contains(&canonical_ip(ip))
    }

    fn ensure_nft(&mut self) -> Option<&mut EdgeNftHandle> {
        if self.nft.is_none() {
            match EdgeNftHandle::open() {
                Ok(handle) => self.nft = Some(handle),
                Err(err) => {
                    tracing::debug!(error = %err, "could not open NETLINK_NETFILTER handle for hopak-edge");
                    return None;
                }
            }
        }
        self.nft.as_mut()
    }

    async fn apply_router_actions(&mut self, now: hopak_core::Mono, actions: &[EdgeAction]) {
        for act in actions {
            match act {
                EdgeAction::SetActiveExit(target) => {
                    let via_exit = target.is_some();
                    self.dns_shared.set_use_exit_mark(via_exit);
                    self.flags.netmap_dirty = true;
                    self.flags.host_dirty = true;
                    if self.settings.mode != EdgeMode::Off
                        && let Some(nft) = self.ensure_nft()
                        && let Err(err) = nft.set_dns_via_exit(via_exit).await
                    {
                        tracing::warn!(error = %err, via_exit, "failed toggling @edge_dns_via_exit");
                    }
                }
                EdgeAction::SetFailOpenGate(open) => {
                    self.flags.host_dirty = true;
                    if self.settings.mode != EdgeMode::Off
                        && let Some(nft) = self.ensure_nft()
                        && let Err(err) = nft.set_fail_open_gate(*open).await
                    {
                        tracing::warn!(error = %err, open, "failed toggling @edge_fail_open_active");
                    }
                }
                EdgeAction::StateChanged { from, to, reason } => {
                    let degraded = to.active_target().is_none();
                    let summary = format!("{from:?} -> {to:?} ({reason})");
                    tracing::info!(
                        from = ?from,
                        to = ?to,
                        reason = %reason,
                        degraded,
                        "edge exit state changed"
                    );
                    let t_acts = self
                        .monitor
                        .step(now, ThreatInput::ExitStateChanged { summary, degraded });
                    self.apply_threat_actions(&t_acts).await;
                }
            }
        }
    }

    async fn apply_threat_actions(&mut self, actions: &[ThreatAction]) {
        for act in actions {
            match act {
                ThreatAction::QuarantineClient { ip, ttl, .. } => {
                    tracing::warn!(client = %ip, ttl_s = ttl.as_secs(), "edge client quarantined");
                    if self.settings.mode == EdgeMode::Enforce
                        && let Some(nft) = self.ensure_nft()
                        && let Err(err) = nft.quarantine_v4(*ip, *ttl).await
                    {
                        tracing::warn!(error = %err, client = %ip, "failed to add @edge_quarantine_v4");
                    }
                }
                ThreatAction::UnquarantineClient { ip } => {
                    tracing::info!(client = %ip, "edge client released from quarantine");
                    if self.settings.mode == EdgeMode::Enforce
                        && let Some(nft) = self.ensure_nft()
                        && let Err(err) = nft.unquarantine_v4(*ip).await
                    {
                        tracing::warn!(error = %err, client = %ip, "failed to clear @edge_quarantine_v4");
                    }
                }
                ThreatAction::TempBlockDestination { ip, ttl, .. } => {
                    if self.is_protected_ip(*ip) {
                        tracing::debug!(
                            dst = %ip,
                            "skipping @edge_threat_* insertion for protected infrastructure IP"
                        );
                        continue;
                    }
                    if self.settings.mode == EdgeMode::Enforce
                        && let Some(nft) = self.ensure_nft()
                    {
                        let res = match ip {
                            IpAddr::V4(v4) => nft.add_threat_v4(*v4, *ttl).await,
                            IpAddr::V6(v6) => nft.add_threat_v6(*v6, *ttl).await,
                        };
                        if let Err(err) = res {
                            tracing::warn!(error = %err, dst = %ip, "failed to add @edge_threat_*");
                        }
                    }
                }
                ThreatAction::RecordAudit(ev) => {
                    if self.settings.mode != EdgeMode::Off {
                        let audit = self.audit.clone();
                        let ev_owned = ev.clone();
                        let res = tokio::task::spawn_blocking(move || audit.append(&ev_owned)).await;
                        if let Ok(Err(err)) = res {
                            tracing::debug!(error = %err, "edge audit append skipped");
                        }
                    }
                }
            }
        }
    }
}

fn json_reply(val: &serde_json::Value) -> wire::LocalReply {
    let json = serde_json::to_string(val).unwrap_or_else(|_| String::from("{}"));
    wire::LocalReply::from(Reply::EdgeJson(wire::EdgeJsonReply { json }))
}

fn parse_v4_or_cidr(s: &str) -> Option<IpNet> {
    if let Some(net) = config::parse_ipnet(s) {
        return Some(net);
    }
    s.parse::<Ipv4Addr>().ok().map(IpNet::from)
}

struct ReloadedFeeds {
    filter: Arc<DomainFilter>,
    loaded_domains: usize,
    filter_memory_bytes: usize,
    raw_v4: Vec<IpNet>,
    raw_v6: Vec<IpNet>,
    compiled: CompiledThreatCidrs,
    statuses: Vec<FeedFileStatus>,
}

fn build_reloaded_feeds(settings: &EdgeSettings, protected_ips: &BTreeSet<IpAddr>) -> ReloadedFeeds {
    let (filter, loaded_domains, filter_memory_bytes) = compile_filter(settings);
    let wall_now = SystemTime::now();
    let (raw_v4, raw_v6, statuses) = load_threat_ip_feeds(settings, wall_now);
    let (prot_v4, prot_v6) = collect_protected_prefixes(settings, None, None, protected_ips);
    let compiled = compile_threat_cidrs(&raw_v4, &raw_v6, &prot_v4, &prot_v6);
    ReloadedFeeds {
        filter,
        loaded_domains,
        filter_memory_bytes,
        raw_v4,
        raw_v6,
        compiled,
        statuses,
    }
}

fn compile_filter(settings: &EdgeSettings) -> (Arc<DomainFilter>, usize, usize) {
    let mut builder = DomainFilterBuilder::new();
    for dom in &settings.allowlist_domains {
        builder.insert(dom, CategoryBits::ALLOWLIST);
    }
    for dom in &settings.blocklist_domains {
        builder.insert(dom, CategoryBits::ADS);
    }
    for feed in &settings.feeds {
        let cats = match feed.category.as_str() {
            "ads" => CategoryBits::ADS,
            "trackers" => CategoryBits::TRACKERS,
            "telemetry" => CategoryBits::TELEMETRY,
            "social" => CategoryBits::SOCIAL,
            "adult" => CategoryBits::ADULT,
            "malware" => CategoryBits::MALWARE,
            "phishing" => CategoryBits::PHISHING,
            "c2" => CategoryBits::C2,
            "cryptominer" => CategoryBits::CRYPTOMINER,
            _ => continue,
        };
        let read = match files::read_bounded_regular(&feed.path, MAX_FEED_FILE_BYTES) {
            Ok(Some(r)) => r,
            Ok(None) => continue,
            Err(err) => {
                tracing::warn!(
                    feed = %feed.name,
                    path = %feed.path.display(),
                    error = %err,
                    "skipping unreadable, symlinked, or oversized Edge Shield DNS feed file"
                );
                continue;
            }
        };
        if let Ok(text) = std::str::from_utf8(&read.bytes) {
            builder.parse_list(text, cats);
        }
    }
    let filter = builder.build();
    let count = filter.len();
    let mem = filter.memory_bytes();
    (Arc::new(filter), count, mem)
}

/// Reads local feed files safely (`O_NOFOLLOW`, regular-file check, `<= 16 MiB` cap for `"threat_ip"`),
/// parses `"threat_ip"` lists via [`parse_threat_ip_list`], and records per-feed staleness (`> 7d`).
fn load_threat_ip_feeds(
    settings: &EdgeSettings,
    wall_now: SystemTime,
) -> (Vec<IpNet>, Vec<IpNet>, Vec<FeedFileStatus>) {
    let mut raw_v4 = Vec::new();
    let mut raw_v6 = Vec::new();
    let mut statuses = Vec::with_capacity(settings.feeds.len());

    for feed in &settings.feeds {
        if feed.category != "threat_ip" {
            let (file_state, age_secs, stale) = inspect_non_threat_feed(&feed.path, wall_now);
            statuses.push(FeedFileStatus {
                name: feed.name.clone(),
                path: feed.path.clone(),
                category: feed.category.clone(),
                state: file_state,
                cidr_v4: 0,
                cidr_v6: 0,
                rejected_lines: 0,
                truncated: false,
                age_secs,
                stale,
            });
            continue;
        }
        let status = load_one_threat_feed(feed, wall_now, &mut raw_v4, &mut raw_v6);
        statuses.push(status);
    }

    (raw_v4, raw_v6, statuses)
}

fn load_one_threat_feed(
    feed: &config::FeedSource,
    wall_now: SystemTime,
    raw_v4: &mut Vec<IpNet>,
    raw_v6: &mut Vec<IpNet>,
) -> FeedFileStatus {
    let mut status = FeedFileStatus {
        name: feed.name.clone(),
        path: feed.path.clone(),
        category: feed.category.clone(),
        state: FeedFileState::Missing,
        cidr_v4: 0,
        cidr_v6: 0,
        rejected_lines: 0,
        truncated: false,
        age_secs: None,
        stale: false,
    };
    let read = match files::read_bounded_regular(&feed.path, MAX_THREAT_FEED_FILE_BYTES) {
        Ok(Some(r)) => r,
        Ok(None) => return status,
        Err(err) => {
            tracing::warn!(
                feed = %feed.name,
                path = %feed.path.display(),
                error = %err,
                "ignoring unreadable, symlinked, or oversized threat_ip feed file"
            );
            status.state = FeedFileState::Unreadable;
            return status;
        }
    };
    let age_secs = read
        .modified
        .and_then(|mtime| wall_now.duration_since(mtime).ok())
        .map(|d| d.as_secs());
    let stale = age_secs.is_some_and(|age| age > THREAT_FEED_STALE_SECS);
    status.age_secs = age_secs;
    status.stale = stale;
    if stale {
        tracing::warn!(
            feed = %feed.name,
            age_secs = age_secs.unwrap_or(0),
            threshold_secs = THREAT_FEED_STALE_SECS,
            "threat_ip feed file is stale (> 7 days old); run `hopak edge feeds update`"
        );
    }
    let Ok(text) = std::str::from_utf8(&read.bytes) else {
        tracing::warn!(
            feed = %feed.name,
            path = %feed.path.display(),
            "ignoring non-UTF-8 threat_ip feed file"
        );
        status.state = FeedFileState::Unreadable;
        return status;
    };
    let parsed = parse_threat_ip_list(text);
    status.state = FeedFileState::Loaded;
    status.cidr_v4 = parsed.v4.len();
    status.cidr_v6 = parsed.v6.len();
    status.rejected_lines = parsed.rejected_lines;
    status.truncated = parsed.truncated;
    raw_v4.extend(parsed.v4);
    raw_v6.extend(parsed.v6);
    status
}

fn inspect_non_threat_feed(
    path: &std::path::Path,
    wall_now: SystemTime,
) -> (FeedFileState, Option<u64>, bool) {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {
            let age_secs = meta
                .modified()
                .ok()
                .and_then(|mtime| wall_now.duration_since(mtime).ok())
                .map(|d| d.as_secs());
            let stale = age_secs.is_some_and(|age| age > THREAT_FEED_STALE_SECS);
            (FeedFileState::Loaded, age_secs, stale)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (FeedFileState::Missing, None, false),
        Ok(_) | Err(_) => (FeedFileState::Unreadable, None, false),
    }
}

/// Collects protected infrastructure IPs (Coordinator, Relays, Exits, external WG endpoints, modem UI,
/// upstream DNS, LAN gateway) that must never be blocked by dynamic `@edge_threat_*` or static
/// `@edge_threat_cidr_*` (`CORE-05`).
fn collect_protected_ips(settings: &EdgeSettings, netmap: Option<&Netmap>) -> BTreeSet<IpAddr> {
    let mut out = BTreeSet::new();
    out.insert(IpAddr::V4(settings.lan_gw_ip));
    if let Some(modem_ip) = settings.modem_ui_ip {
        out.insert(IpAddr::V4(modem_ip));
    }
    for sa in &settings.upstream_dns {
        out.insert(canonical_ip(sa.ip()));
    }
    for ext in &settings.ext_exits {
        if let Ok(sa) = ext.endpoint.parse::<SocketAddr>() {
            out.insert(canonical_ip(sa.ip()));
        }
    }
    if let Some(netmap) = netmap {
        for peer in netmap.mesh().peers() {
            let is_infra = matches!(
                peer.kind(),
                PeerKind::Member(m)
                    if m.roles().contains(Roles::COORDINATOR)
                        || m.roles().contains(Roles::RELAY)
                        || m.roles().contains(Roles::EXIT)
            );
            if !is_infra {
                continue;
            }
            if let Some(ep) = peer.initial_endpoint() {
                out.insert(canonical_ip(ep.ip()));
            }
            for ep in peer.static_endpoints() {
                if let Some(sa) = ep.socket_addr() {
                    out.insert(canonical_ip(sa.ip()));
                }
            }
            if let PeerKind::Member(m) = peer.kind() {
                for sa in m.local_endpoints() {
                    out.insert(canonical_ip(sa.ip()));
                }
            }
        }
    }
    out
}

/// Collects all protected IPv4 and IPv6 prefixes subtracted from external threat-IP feeds before loading
/// `@edge_threat_cidr_v4` / `@edge_threat_cidr_v6`.
fn collect_protected_prefixes(
    settings: &EdgeSettings,
    netmap: Option<&Netmap>,
    wan_connected_v4: Option<IpNet>,
    protected_ips: &BTreeSet<IpAddr>,
) -> (Vec<IpNet>, Vec<IpNet>) {
    let mut v4 = Vec::with_capacity(protected_ips.len() + 6);
    let mut v6 = Vec::with_capacity(protected_ips.len() + 4);
    match settings.lan_cidr.addr() {
        IpAddr::V4(_) => v4.push(settings.lan_cidr),
        IpAddr::V6(_) => v6.push(settings.lan_cidr),
    }
    v4.push(IpNet::from(settings.lan_gw_ip));
    if let Some(wan) = wan_connected_v4 {
        v4.push(wan);
    }
    if let Some(netmap) = netmap {
        let plan = netmap.address_plan();
        v4.push(IpNet::from(plan.mesh4()));
        v6.push(IpNet::from(plan.ula().prefix()));
    }
    for &ip in protected_ips {
        match ip {
            IpAddr::V4(addr) => v4.push(IpNet::from(addr)),
            IpAddr::V6(addr) => v6.push(IpNet::from(addr)),
        }
    }
    (v4, v6)
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_json(reply: wire::LocalReply) -> serde_json::Value {
        match reply.reply {
            Some(Reply::EdgeJson(body)) => serde_json::from_str(&body.json).unwrap(),
            other => panic!("expected EdgeJson reply, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn edge_runtime_rpcs_cover_fail_mode_dns_pause_bypass_and_nat_downstream_guard() {
        let dir = tempfile::tempdir().unwrap();
        let settings = EdgeSettings {
            mode: EdgeMode::Monitor,
            lan_topology: LanTopology::NatDownstream,
            fail_mode: FailMode::Open,
            blocklist_domains: vec![String::from("ads.example.net")],
            ..Default::default()
        };
        settings.save(dir.path()).unwrap();

        let mut rt = EdgeRuntime::load(dir.path().to_path_buf());
        let now = hopak_core::Mono::from_millis(10_000);
        let wall = Instant::now();

        // Default status reports fail_mode=open and nat_downstream.
        let status = decode_json(rt.handle_status(now, wall));
        assert_eq!(status["mode"], "monitor");
        assert_eq!(status["lan_topology"], "nat_downstream");
        assert_eq!(status["fail_mode"], "open");

        // Switch fail_mode -> closed -> emergency -> open.
        let closed = decode_json(
            rt.handle_fail_mode(
                now,
                &wire::EdgeFailMode {
                    mode: String::from("closed"),
                    ttl_s: 0,
                },
            )
            .await,
        );
        assert_eq!(closed["fail_mode"], "closed");

        // Hard safety guard: NatDownstream MUST refuse LAN source-IP quarantine so Eero's NAT IP is
        // never blackholed.
        let quar_reply = rt
            .handle_quarantine(
                now,
                &wire::EdgeQuarantine {
                    client_ip: String::from("172.16.87.2"),
                    active: true,
                    ttl_s: 3600,
                    reason: String::from("test"),
                },
            )
            .await;
        assert!(
            matches!(quar_reply.reply, Some(Reply::Notice(_))),
            "NatDownstream must refuse quarantine: {quar_reply:?}"
        );

        // DNS ad-block pause sets paused_privacy while leaving filter active; allow/block mutate overrides.
        let paused = decode_json(
            rt.handle_dns_cmd(
                wall,
                &wire::EdgeDnsCmd {
                    action: String::from("pause"),
                    domain: String::new(),
                    pause_s: 300,
                },
            )
            .await,
        );
        assert_eq!(paused["paused_s"], 300);
        assert!(rt.dns_shared().is_privacy_paused());
        assert_eq!(rt.next_wake(wall), Some(wall));

        let resumed = decode_json(
            rt.handle_dns_cmd(
                wall,
                &wire::EdgeDnsCmd {
                    action: String::from("resume"),
                    domain: String::new(),
                    pause_s: 0,
                },
            )
            .await,
        );
        assert_eq!(resumed["paused_s"], 0);
        assert!(!rt.dns_shared().is_privacy_paused());

        // Bypass add/ls/rm roundtrip.
        let added = decode_json(
            rt.handle_bypass(&wire::EdgeBypass {
                action: String::from("add"),
                target: String::from("192.168.50.25"),
                reason: String::from("apple tv"),
            })
            .await,
        );
        assert_eq!(added["ok"], true);
        let listed = decode_json(
            rt.handle_bypass(&wire::EdgeBypass {
                action: String::from("ls"),
                target: String::new(),
                reason: String::new(),
            })
            .await,
        );
        assert_eq!(listed["bypass_v4"], json!(["192.168.50.25/32"]));
        let removed = decode_json(
            rt.handle_bypass(&wire::EdgeBypass {
                action: String::from("rm"),
                target: String::from("192.168.50.25"),
                reason: String::new(),
            })
            .await,
        );
        assert_eq!(removed["removed"], true);
    }

    #[test]
    fn import_wireguard_conf_parses_standard_provider_config_and_deletes_secret() {
        let dir = tempfile::tempdir().unwrap();
        let peer_pk = hopak_trust::WgSecretKey::from_bytes(&[0x77; 32]).public_key();
        // Valid 44-char base64 of 32 bytes (0x11 repeated 32 times = ERER...ERERE=).
        let priv_b64 = "ERERERERERERERERERERERERERERERERERERERERERE=";
        let psk_b64 = "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=";
        let conf = format!(
            "[Interface]\nPrivateKey = {priv_b64}\nAddress = 10.64.12.34/32, fc00:bbbb:bbbb::1/128\n\n\
             [Peer]\nPublicKey = {peer_pk}\nPresharedKey = {psk_b64}\nEndpoint = 198.51.100.20:51820\n"
        );
        let (profile, secret) = config::import_wireguard_conf("provider-sea", &conf).unwrap();
        assert_eq!(profile.name, "provider-sea");
        assert_eq!(profile.endpoint, "198.51.100.20:51820");
        assert_eq!(profile.address_v4, Ipv4Addr::new(10, 64, 12, 34));
        assert!(profile.address_v6.is_some());
        assert_eq!(profile.peer_public_key, peer_pk);
        assert!(secret.preshared_key().is_some());

        config::save_external_wg_secret(dir.path(), &profile.name, &secret).unwrap();
        config::delete_external_wg_secret(dir.path(), &profile.name).unwrap();
        let _err = config::load_external_wg_secret(dir.path(), &profile.name).unwrap_err();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn observe_hopak_exits_promotes_healthy_exit_and_parses_threat_ip_feeds() {
        let dir = tempfile::tempdir().unwrap();
        let feed_path = dir.path().join("feodo.txt");
        std::fs::write(
            &feed_path,
            "# Feodo C2 IPs\n198.51.100.44\n198.51.100.45/32\n2001:db8::99\n1.1.1.1\nnot-an-ip\n",
        )
        .unwrap();
        let settings = EdgeSettings {
            mode: EdgeMode::Enforce,
            fail_mode: FailMode::Open,
            feeds: vec![config::FeedSource {
                name: String::from("feodo"),
                path: feed_path,
                category: String::from("threat_ip"),
            }],
            ..Default::default()
        };
        settings.save(dir.path()).unwrap();

        let mut rt = EdgeRuntime::load(dir.path().to_path_buf());
        // threat_ip feed parsed and coalesced v4/v6 CIDRs, and upstream DNS 1.1.1.1 is subtracted out.
        assert!(
            rt.compiled_threat_cidrs
                .v4
                .iter()
                .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))))
        );
        assert!(
            rt.compiled_threat_cidrs
                .v4
                .iter()
                .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 45))))
        );
        assert!(
            !rt.compiled_threat_cidrs
                .v4
                .iter()
                .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))))
        );
        assert!(
            rt.compiled_threat_cidrs
                .v6
                .iter()
                .any(|n| n.contains(IpAddr::V6("2001:db8::99".parse().unwrap())))
        );
        assert!(rt.is_protected_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(!rt.is_protected_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))));

        // Enriched feeds status JSON exposes cidr_v4, cidr_v6, and stale flags.
        let feeds_status = decode_json(
            rt.handle_feeds(&wire::EdgeFeedsCmd {
                action: String::from("status"),
            })
            .await,
        );
        assert_eq!(feeds_status["cidr_v4"], 1); // 198.51.100.44 and .45 coalesce into 198.51.100.44/31!
        assert_eq!(feeds_status["cidr_v6"], 1);
        assert_eq!(feeds_status["stale"], false);

        // Initially FailOpenDegraded with no active exit; observe_hopak_exits promotes exit once healthy
        // across recovery_hold (`CORE-01`).
        let exit_node = NodeId::new(42).unwrap();
        let t0 = hopak_core::Mono::from_millis(1_000);
        rt.sync_authorized_exits(t0, &[exit_node]).await;
        assert_eq!(rt.active_hopak_exit(), None);

        rt.observe_hopak_exits(t0, &[(exit_node, true, 12)]).await;
        let t1 = hopak_core::Mono::from_millis(20_000);
        rt.observe_hopak_exits(t1, &[(exit_node, true, 12)]).await;
        assert_eq!(rt.active_hopak_exit(), Some(exit_node));
        assert!(rt.edge_forward_config().is_some());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn threat_ip_feed_loader_rejects_symlinks_detects_staleness_and_reloads_from_disk() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let real_feed = dir.path().join("real.netset");
        std::fs::write(&real_feed, "198.51.100.0/24 ; SBL1\n").unwrap();
        let link_feed = dir.path().join("link.netset");
        symlink(&real_feed, &link_feed).unwrap();

        let settings = EdgeSettings {
            mode: EdgeMode::Enforce,
            feeds: vec![config::FeedSource {
                name: String::from("symlink-attempt"),
                path: link_feed,
                category: String::from("threat_ip"),
            }],
            ..Default::default()
        };
        settings.save(dir.path()).unwrap();

        let mut rt = EdgeRuntime::load(dir.path().to_path_buf());
        // Symlinked feed MUST be ignored via O_NOFOLLOW.
        assert!(
            rt.compiled_threat_cidrs.v4.is_empty(),
            "{:?}",
            rt.compiled_threat_cidrs.v4
        );
        let st = decode_json(
            rt.handle_feeds(&wire::EdgeFeedsCmd {
                action: String::from("status"),
            })
            .await,
        );
        assert_eq!(st["feeds"][0]["readable"], false);

        // Staleness detection when wall_now is > 7 days after file mtime.
        let valid_settings = EdgeSettings {
            mode: EdgeMode::Enforce,
            feeds: vec![config::FeedSource {
                name: String::from("spamhaus-drop"),
                path: real_feed,
                category: String::from("threat_ip"),
            }],
            ..Default::default()
        };
        valid_settings.save(dir.path()).unwrap();
        let future_now = SystemTime::now() + Duration::from_secs(THREAT_FEED_STALE_SECS + 120);
        let (_, _, statuses) = load_threat_ip_feeds(&valid_settings, future_now);
        assert_eq!(statuses.len(), 1);
        assert!(statuses[0].stale, "expected feed > 7d old to be stale");

        // Live reload refreshes feeds from edge.json on disk and marks host_dirty.
        let reloaded = decode_json(
            rt.handle_feeds(&wire::EdgeFeedsCmd {
                action: String::from("reload"),
            })
            .await,
        );
        assert_eq!(reloaded["ok"], true);
        assert_eq!(reloaded["cidr_v4"], 1);
        assert!(rt.take_host_dirty());
    }
}
