//! Runtime UDP port defense settings, [`DefenseBackend`] port, and [`DefenseRuntime`] driver
//! (`designs/udp-port-defense-firewall.md` §2.3, §2.4, §3.2, §3.3).
//!
//! [`DefenseRuntime`] owns the sans-IO [`UdpDefense`] state machine (`DefenseProfile::LinuxServer`),
//! drives a generic [`DefenseBackend`] (`NetlinkDefenseBackend` in production, `NoopDefenseBackend`
//! in tests), bridges bounded telemetry from `hopak-quinn` (`PeerMuxSocket`) and `hopak-host`
//! (`NflogReader` group 88), synchronizes the pre-GMAC `FastDropCache`, and computes monotonic
//! deltas from named `nf_tables` drop counters to drive per-port Flood Mode.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(feature = "backend-quinn")]
use hopak_core::defense::MAX_ACTIVE_BANS;
use hopak_core::defense::{
    ActiveBanSummary, BanKey, DEFAULT_BAN_SCORE_THRESHOLD, DEFAULT_BAN_TTLS, DEFAULT_FLOOD_ENTER_SOURCES,
    DefenseAction, DefenseConfig, DefenseEvent, DefenseMode, DefenseProfile, DefenseSnapshot,
    MAX_ALLOWLIST_ENTRIES, NotrackPolicy, RejectReason, UdpDefense,
};
use hopak_core::{DeviceId, IpNet, Mono, PeerStats};
use hopak_host::{BanError, BanHandle, NflogError, NflogReader, flood_drop_counter_name};
use hopak_proto::{NodeId, WgPublicKey, chain};
#[cfg(feature = "backend-quinn")]
use hopak_quinn::{DefenseTelemetry, DefenseTelemetryReceiver, FastDropCache};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::metrics::DefenseDropCounts;
use crate::record::Ports;

/// Minimum initial per-element auto-ban TTL accepted in settings and CLI (`15 s`, §3.3).
pub const MIN_BAN_TTL_S: u32 = 15;
/// Maximum initial per-element auto-ban TTL accepted in settings and CLI (`3600 s`, §3.3).
pub const MAX_BAN_TTL_S: u32 = 3600;
/// Default initial per-element auto-ban TTL (`60 s`, §3.3).
pub const DEFAULT_BAN_TTL_S: u32 = 60;
/// Minimum ban score threshold accepted in settings (`10`, §3.3).
pub const MIN_BAN_THRESHOLD: u32 = 10;
/// Maximum ban score threshold accepted in settings (`1000`, §3.3).
pub const MAX_BAN_THRESHOLD: u32 = 1000;
/// Minimum Flood Mode unique-source threshold accepted in settings (`16`, §3.3).
pub const MIN_FLOOD_SOURCES: u32 = 16;
/// Maximum Flood Mode unique-source threshold accepted in settings (`4096`, §3.3).
pub const MAX_FLOOD_SOURCES: u32 = 4096;

/// Periodic defense counter/expiry tick interval while idle (`5 s`, matching `STATS_TICK_IDLE`).
pub(crate) const DEFENSE_TICK_IDLE: Duration = Duration::from_secs(5);
/// Periodic defense counter/expiry tick interval while bans, tracked sources, or Flood Mode are active
/// (`1 s`, matching `STATS_TICK_BUSY`).
pub(crate) const DEFENSE_TICK_BUSY: Duration = Duration::from_secs(1);
/// Minimum interval between steady-state `@known_peer_ep_*` refreshes for an already-authenticated
/// peer whose endpoint has not changed (`60 s`, safely under the `180 s` kernel TTL).
const KNOWN_PEER_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
/// Handshake age ceiling below which an active peer is treated as authenticated on first observation
/// (`180 s`, matching WireGuard session liveness).
const HANDSHAKE_AUTH_WINDOW: Duration = Duration::from_secs(180);
/// Bounded channel capacity for defense telemetry events arriving from `NflogReader` or tests (§4).
pub const DEFENSE_EVENT_QUEUE: usize = 256;
/// Back-off after a transient `NflogReader::recv_batch` I/O error so the reader task never busy-spins.
const NFLOG_RETRY_DELAY: Duration = Duration::from_secs(2);

/// Fixed kernel named drop counters polled alongside per-port `defense_flood_drop_<port>` counters.
const BASE_KERNEL_COUNTERS: [&str; 7] = [
    "defense_ban_drop_v4",
    "defense_ban_drop_v6",
    "defense_ban_drop_v6_net",
    "defense_autoban_v4",
    "defense_autoban_v6",
    "defense_autoban_v6_net",
    "defense_soft_drop",
];

/// Persistent and CLI-overridable UDP port defense settings (`designs/udp-port-defense-firewall.md` §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenseSettings {
    /// Enforcement posture (`enforce`, `monitor`, or `off`).
    pub mode: DefenseMode,
    /// Per-port symmetric `notrack` policy (`auto`, `always`, or `never`).
    pub notrack: NotrackPolicy,
    /// Include RFC 1918 private LAN prefixes (`10/8`, `172.16/12`, `192.168/16`) in the allowlist.
    pub allow_lan: bool,
    /// Operator-configured non-bannable IPv4/IPv6 CIDR prefixes.
    pub allow: Vec<IpNet>,
    /// Initial strike ban TTL in seconds (`15..=3600`, default `60`).
    pub ban_ttl_s: u32,
    /// Rejection score threshold before automatic ban (`10..=1000`, default `30`).
    pub ban_threshold: u32,
    /// Unique unknown offending sources in 5 s to enter Flood Mode (`16..=4096`, default `128`).
    pub flood_sources: u32,
}

impl Default for DefenseSettings {
    fn default() -> Self {
        Self {
            mode: DefenseMode::Enforce,
            notrack: NotrackPolicy::Auto,
            allow_lan: true,
            allow: Vec::new(),
            ban_ttl_s: DEFAULT_BAN_TTL_S,
            ban_threshold: DEFAULT_BAN_SCORE_THRESHOLD,
            flood_sources: DEFAULT_FLOOD_ENTER_SOURCES,
        }
    }
}

impl DefenseSettings {
    /// Builds a Ring-1 [`DefenseConfig`] (`DefenseProfile::LinuxServer`) from these settings.
    pub fn to_core_config(&self) -> DefenseConfig {
        let initial = Duration::from_secs(u64::from(self.ban_ttl_s));
        let mut cfg = DefenseConfig::linux_server();
        cfg.mode = self.mode;
        cfg.notrack = self.notrack;
        cfg.profile = DefenseProfile::LinuxServer;
        cfg.allow_lan = self.allow_lan;
        cfg.allowlist.clone_from(&self.allow);
        cfg.ban_score_threshold = self.ban_threshold;
        cfg.flood_enter_sources = self.flood_sources;
        let [_, tier1, tier2] = DEFAULT_BAN_TTLS;
        cfg.ban_ttls = [initial, tier1.max(initial), tier2.max(initial)];
        cfg
    }
}

/// Optional UDP defense overrides supplied from CLI flags or `<state_dir>/settings`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefenseOverrides {
    /// Override for enforcement posture (`enforce`, `monitor`, or `off`).
    pub mode: Option<DefenseMode>,
    /// Override for symmetric `notrack` policy (`auto`, `always`, or `never`).
    pub notrack: Option<NotrackPolicy>,
    /// Override for RFC 1918 LAN allowlisting (`true` or `false`).
    pub allow_lan: Option<bool>,
    /// Operator allowlist CIDRs (`--defense-allow` / `defense_allow`).
    pub allow: Vec<IpNet>,
    /// Override for initial strike ban TTL in seconds (`15..=3600`).
    pub ban_ttl_s: Option<u32>,
    /// Override for rejection score ban threshold (`10..=1000`).
    pub ban_threshold: Option<u32>,
    /// Override for Flood Mode source-churn entry threshold (`16..=4096`).
    pub flood_sources: Option<u32>,
}

/// Error returned when parsing or validating a UDP port defense setting or CIDR prefix.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DefenseConfigError {
    /// An allowlist CIDR string is empty, malformed, uses `/0`, or has non-zero host bits.
    #[error("{detail}")]
    InvalidCidr {
        /// What was wrong with the CIDR text.
        detail: String,
    },
    /// The allowlist exceeds [`MAX_ALLOWLIST_ENTRIES`].
    #[error("defense_allow has {count} entries, exceeding limit of {MAX_ALLOWLIST_ENTRIES}")]
    TooManyAllowEntries {
        /// Number of allowlist entries supplied.
        count: usize,
    },
    /// A numeric setting fell outside its validated range.
    #[error("{name} must be between {min} and {max} (got {got})")]
    OutOfRange {
        /// Setting key name.
        name: &'static str,
        /// Minimum allowed value.
        min: u32,
        /// Maximum allowed value.
        max: u32,
        /// Rejected value.
        got: u32,
    },
}

/// Reason an operator manual ban (`hopak defense ban`) was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManualBanRefusal {
    /// UDP port defense is configured to `mode = off`.
    #[error("UDP port defense is disabled (mode = off)")]
    Disabled,
    /// Target falls inside the built-in or dynamic non-bannable allowlist.
    #[error("refusing to ban {target}: target is in the non-bannable allowlist")]
    Allowlisted {
        /// Canonical target key.
        target: BanKey,
    },
    /// Target IP belongs to an active authenticated peer (Tier-2 CGNAT-safe immunity).
    #[error("refusing to ban {target}: target is an active known peer IP")]
    KnownPeer {
        /// Canonical target key.
        target: BanKey,
    },
    /// Target prefix overlaps a non-bannable allowlist entry or active known peer.
    #[error("refusing to ban {target}: target overlaps the non-bannable allowlist or an active known peer")]
    Protected {
        /// Canonical target key.
        target: BanKey,
    },
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<DefenseConfigError>();
    is_error::<ManualBanRefusal>();
};

/// Parses one IPv4/IPv6 CIDR prefix or bare host IP for `--defense-allow` / `defense_allow`.
///
/// Rejects `/0` prefixes (`0.0.0.0/0`, `::/0`) so a misconfiguration cannot accidentally allowlist
/// the entire internet, and rejects addresses with non-zero host bits.
///
/// # Errors
///
/// Returns [`DefenseConfigError::InvalidCidr`] on malformed input.
pub fn parse_cidr(raw: &str) -> Result<IpNet, DefenseConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DefenseConfigError::InvalidCidr {
            detail: "empty allowlist CIDR".to_owned(),
        });
    }
    if let Some((addr_str, len_str)) = trimmed.split_once('/') {
        let addr: IpAddr = addr_str.parse().map_err(|_err| DefenseConfigError::InvalidCidr {
            detail: format!("invalid IP address in CIDR `{trimmed}`"),
        })?;
        let prefix_len: u8 = len_str.parse().map_err(|_err| DefenseConfigError::InvalidCidr {
            detail: format!("invalid prefix length in CIDR `{trimmed}`"),
        })?;
        if prefix_len == 0 {
            return Err(DefenseConfigError::InvalidCidr {
                detail: format!("prefix length /0 is not permitted in defense_allow (`{trimmed}`)"),
            });
        }
        IpNet::new(addr, prefix_len).map_err(|err| DefenseConfigError::InvalidCidr {
            detail: format!("invalid CIDR `{trimmed}`: {err}"),
        })
    } else {
        let addr: IpAddr = trimmed.parse().map_err(|_err| DefenseConfigError::InvalidCidr {
            detail: format!("invalid IP or CIDR `{trimmed}`"),
        })?;
        Ok(IpNet::host(addr))
    }
}

/// Parses a comma-separated list of IPv4/IPv6 CIDRs from `<state_dir>/settings`.
///
/// # Errors
///
/// Returns [`DefenseConfigError`] if any entry is invalid or the total count exceeds
/// [`MAX_ALLOWLIST_ENTRIES`].
pub fn parse_allow_list(raw: &str) -> Result<Vec<IpNet>, DefenseConfigError> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if out.len() >= MAX_ALLOWLIST_ENTRIES {
            return Err(DefenseConfigError::TooManyAllowEntries {
                count: out.len().saturating_add(1),
            });
        }
        out.push(parse_cidr(trimmed)?);
    }
    Ok(out)
}

/// Validates and merges `base` (disk) and `high` (CLI) defense overrides into [`DefenseSettings`].
///
/// # Errors
///
/// Returns [`DefenseConfigError`] if any numeric setting is out of its permitted range or the
/// combined allowlist exceeds [`MAX_ALLOWLIST_ENTRIES`].
pub(crate) fn resolve_defense_settings(
    base: &DefenseOverrides,
    high: &DefenseOverrides,
) -> Result<DefenseSettings, DefenseConfigError> {
    let mut out = DefenseSettings::default();
    if let Some(mode) = high.mode.or(base.mode) {
        out.mode = mode;
    }
    if let Some(notrack) = high.notrack.or(base.notrack) {
        out.notrack = notrack;
    }
    if let Some(allow_lan) = high.allow_lan.or(base.allow_lan) {
        out.allow_lan = allow_lan;
    }
    if let Some(ban_ttl_s) = high.ban_ttl_s.or(base.ban_ttl_s) {
        if !(MIN_BAN_TTL_S..=MAX_BAN_TTL_S).contains(&ban_ttl_s) {
            return Err(DefenseConfigError::OutOfRange {
                name: "defense_ban_ttl_s",
                min: MIN_BAN_TTL_S,
                max: MAX_BAN_TTL_S,
                got: ban_ttl_s,
            });
        }
        out.ban_ttl_s = ban_ttl_s;
    }
    if let Some(ban_threshold) = high.ban_threshold.or(base.ban_threshold) {
        if !(MIN_BAN_THRESHOLD..=MAX_BAN_THRESHOLD).contains(&ban_threshold) {
            return Err(DefenseConfigError::OutOfRange {
                name: "defense_ban_threshold",
                min: MIN_BAN_THRESHOLD,
                max: MAX_BAN_THRESHOLD,
                got: ban_threshold,
            });
        }
        out.ban_threshold = ban_threshold;
    }
    if let Some(flood_sources) = high.flood_sources.or(base.flood_sources) {
        if !(MIN_FLOOD_SOURCES..=MAX_FLOOD_SOURCES).contains(&flood_sources) {
            return Err(DefenseConfigError::OutOfRange {
                name: "defense_flood_sources",
                min: MIN_FLOOD_SOURCES,
                max: MAX_FLOOD_SOURCES,
                got: flood_sources,
            });
        }
        out.flood_sources = flood_sources;
    }

    let mut allow: Vec<IpNet> = base.allow.iter().chain(high.allow.iter()).copied().collect();
    allow.sort_unstable();
    allow.dedup();
    if allow.len() > MAX_ALLOWLIST_ENTRIES {
        return Err(DefenseConfigError::TooManyAllowEntries { count: allow.len() });
    }
    out.allow = allow;
    Ok(out)
}

/// Port driving kernel `nf_tables` UDP defense dynamic sets and named drop counters
/// (`designs/udp-port-defense-firewall.md` §3.2).
pub trait DefenseBackend: Send + 'static {
    /// Error returned when a kernel set update or counter read fails.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Applies one [`DefenseAction`] emitted by [`UdpDefense`] to the kernel ruleset.
    fn apply_action(
        &mut self,
        action: &DefenseAction,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Reads named kernel `nf_tables` counter objects, returning `(name, packets, bytes)` for each
    /// counter present in the table.
    fn read_counters(
        &mut self,
        names: &[&str],
    ) -> impl Future<Output = Result<Vec<(String, u64, u64)>, Self::Error>> + Send;
}

/// Default no-op [`DefenseBackend`] used by tests and agents running without kernel devices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoopDefenseBackend;

impl DefenseBackend for NoopDefenseBackend {
    type Error = std::io::Error;

    fn apply_action(
        &mut self,
        _action: &DefenseAction,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        std::future::ready(Ok(()))
    }

    fn read_counters(
        &mut self,
        _names: &[&str],
    ) -> impl Future<Output = Result<Vec<(String, u64, u64)>, Self::Error>> + Send {
        std::future::ready(Ok(Vec::new()))
    }
}

/// Real Linux `NETLINK_NETFILTER` [`DefenseBackend`] lazily wrapping [`hopak_host::BanHandle`].
///
/// Opens its netlink socket on the first action or counter poll so constructing the agent before the
/// runtime or table is ready never fails.
#[derive(Debug, Default)]
pub struct NetlinkDefenseBackend {
    handle: Option<BanHandle>,
}

impl NetlinkDefenseBackend {
    /// Creates an unopened netlink defense backend; the socket opens lazily on first use.
    #[must_use]
    pub const fn new() -> Self {
        Self { handle: None }
    }

    fn handle(&mut self) -> Result<&mut BanHandle, BanError> {
        if self.handle.is_none() {
            self.handle = Some(BanHandle::open()?);
        }
        self.handle.as_mut().ok_or(BanError::NoRuntime)
    }
}

impl DefenseBackend for NetlinkDefenseBackend {
    type Error = BanError;

    async fn apply_action(&mut self, action: &DefenseAction) -> Result<(), Self::Error> {
        self.handle()?.apply_action(action).await
    }

    async fn read_counters(&mut self, names: &[&str]) -> Result<Vec<(String, u64, u64)>, Self::Error> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        self.handle()?.read_counters(names).await
    }
}

/// Aborts a spawned helper task when dropped so background netlink readers never outlive `Agent`.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Tracks last-seen raw kernel packet counter values and accumulates monotonic drop totals across
/// table reloads.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct KernelDropCounters {
    last_raw: BTreeMap<String, u64>,
    totals: DefenseDropCounts,
}

impl KernelDropCounters {
    /// Ingests raw `(counter_name, packets, bytes)` samples from `BanHandle::read_counters`,
    /// updating cumulative drop totals and returning per-port `(port, delta_packets)` flood deltas
    /// for `DefenseEvent::KernelCounters`.
    fn ingest(&mut self, samples: &[(String, u64, u64)], active_ports: &[u16]) -> Vec<(u16, u64)> {
        let mut flood_deltas: BTreeMap<u16, u64> = active_ports.iter().map(|&port| (port, 0_u64)).collect();

        for (name, packets, _bytes) in samples {
            let prev = self.last_raw.insert(name.clone(), *packets);
            let delta = match prev {
                Some(prev) if *packets >= prev => packets.saturating_sub(prev),
                Some(_) | None => *packets, // Initial sample or kernel counter reset after table recreate.
            };
            match name.as_str() {
                "defense_ban_drop_v4" => self.totals.ban_v4 = self.totals.ban_v4.saturating_add(delta),
                "defense_ban_drop_v6" => self.totals.ban_v6 = self.totals.ban_v6.saturating_add(delta),
                "defense_ban_drop_v6_net" => {
                    self.totals.ban_v6_net = self.totals.ban_v6_net.saturating_add(delta);
                }
                "defense_autoban_v4" => {
                    self.totals.autoban_v4 = self.totals.autoban_v4.saturating_add(delta);
                }
                "defense_autoban_v6" => {
                    self.totals.autoban_v6 = self.totals.autoban_v6.saturating_add(delta);
                }
                "defense_autoban_v6_net" => {
                    self.totals.autoban_v6_net = self.totals.autoban_v6_net.saturating_add(delta);
                }
                "defense_soft_drop" => self.totals.soft_cap = self.totals.soft_cap.saturating_add(delta),
                other => {
                    if let Some(port_str) = other.strip_prefix("defense_flood_drop_")
                        && let Ok(port) = port_str.parse::<u16>()
                    {
                        self.totals.flood_cap = self.totals.flood_cap.saturating_add(delta);
                        flood_deltas.insert(port, delta);
                    }
                }
            }
        }

        flood_deltas.into_iter().collect()
    }
}

/// Per-peer observation state used to trigger `PeerAuthenticated` on rx progress, roam, or periodic
/// TTL refresh without spamming kernel netlink on every tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ObservedPeer {
    rx_bytes: u64,
    endpoint: Option<SocketAddr>,
    last_auth_at: Option<Mono>,
}

/// Complete Ring-3 UDP port defense runtime owned by [`crate::Agent`].
pub struct DefenseRuntime<B: DefenseBackend = NoopDefenseBackend> {
    engine: UdpDefense,
    backend: B,
    settings: DefenseSettings,
    /// Whether periodic counter polling and ticks are active (`true` with devices or custom backend).
    periodic: bool,
    next_tick_at: Instant,
    /// Bounded channel receiving `NflogReader` events and test-injected `DefenseEvent`s.
    events_tx: mpsc::Sender<DefenseEvent>,
    events_rx: mpsc::Receiver<DefenseEvent>,
    #[cfg(feature = "backend-quinn")]
    fast_drop: Option<FastDropCache>,
    #[cfg(feature = "backend-quinn")]
    quinn_telemetry: Option<DefenseTelemetry>,
    #[cfg(feature = "backend-quinn")]
    quinn_rx: Option<DefenseTelemetryReceiver>,
    nflog_active: bool,
    nflog_dropped: Arc<AtomicU64>,
    nflog_task: Option<AbortOnDrop>,
    notrack_ports: Vec<u16>,
    active_ports: Vec<u16>,
    allowlist: Vec<IpNet>,
    kernel_drops: KernelDropCounters,
    peer_rx: BTreeMap<(DeviceId, WgPublicKey), ObservedPeer>,
    netmap_peers: BTreeMap<(DeviceId, WgPublicKey), Vec<SocketAddr>>,
    probing_candidates: BTreeMap<NodeId, Vec<SocketAddr>>,
}

impl<B: DefenseBackend> fmt::Debug for DefenseRuntime<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DefenseRuntime")
            .field("mode", &self.settings.mode)
            .field("notrack", &self.settings.notrack)
            .field("periodic", &self.periodic)
            .field("nflog_active", &self.nflog_active)
            .field("active_ports", &self.active_ports)
            .finish_non_exhaustive()
    }
}

impl<B: DefenseBackend> DefenseRuntime<B> {
    /// Builds a new runtime around `settings`, `backend`, monotonic `now`, and starting wall `tick_at`.
    pub fn new(settings: DefenseSettings, backend: B, now: Mono, tick_at: Instant, periodic: bool) -> Self {
        let (events_tx, events_rx) = mpsc::channel(DEFENSE_EVENT_QUEUE);
        let engine = UdpDefense::new(settings.to_core_config(), now);
        Self {
            engine,
            backend,
            settings,
            periodic,
            next_tick_at: tick_at + DEFENSE_TICK_IDLE,
            events_tx,
            events_rx,
            #[cfg(feature = "backend-quinn")]
            fast_drop: None,
            #[cfg(feature = "backend-quinn")]
            quinn_telemetry: None,
            #[cfg(feature = "backend-quinn")]
            quinn_rx: None,
            nflog_active: false,
            nflog_dropped: Arc::new(AtomicU64::new(0)),
            nflog_task: None,
            notrack_ports: Vec::new(),
            active_ports: Vec::new(),
            allowlist: Vec::new(),
            kernel_drops: KernelDropCounters::default(),
            peer_rx: BTreeMap::new(),
            netmap_peers: BTreeMap::new(),
            probing_candidates: BTreeMap::new(),
        }
    }

    /// Swaps the [`DefenseBackend`] while preserving all state and channels.
    pub fn with_backend<B2: DefenseBackend>(self, backend: B2, enable_periodic: bool) -> DefenseRuntime<B2> {
        DefenseRuntime {
            engine: self.engine,
            backend,
            settings: self.settings,
            periodic: self.periodic || enable_periodic,
            next_tick_at: self.next_tick_at,
            events_tx: self.events_tx,
            events_rx: self.events_rx,
            #[cfg(feature = "backend-quinn")]
            fast_drop: self.fast_drop,
            #[cfg(feature = "backend-quinn")]
            quinn_telemetry: self.quinn_telemetry,
            #[cfg(feature = "backend-quinn")]
            quinn_rx: self.quinn_rx,
            nflog_active: self.nflog_active,
            nflog_dropped: self.nflog_dropped,
            nflog_task: self.nflog_task,
            notrack_ports: self.notrack_ports,
            active_ports: self.active_ports,
            allowlist: self.allowlist,
            kernel_drops: self.kernel_drops,
            peer_rx: self.peer_rx,
            netmap_peers: self.netmap_peers,
            probing_candidates: self.probing_candidates,
        }
    }

    /// Replaces the active settings and rebuilds the underlying [`UdpDefense`] state machine.
    pub fn reconfigure(&mut self, settings: DefenseSettings, now: Mono) {
        let mut cfg = settings.to_core_config();
        if !self.allowlist.is_empty() {
            cfg.allowlist.clone_from(&self.allowlist);
        }
        self.engine = UdpDefense::new(cfg, now);
        self.settings = settings;
        #[cfg(feature = "backend-quinn")]
        if self.settings.mode == DefenseMode::Off
            && let Some(cache) = &self.fast_drop
        {
            cache.clear();
        }
    }

    /// Attaches the shared `hopak-quinn` telemetry channel and pre-GMAC [`FastDropCache`].
    #[cfg(feature = "backend-quinn")]
    pub fn attach_quinn(
        &mut self,
        telemetry: DefenseTelemetry,
        rx: DefenseTelemetryReceiver,
        fast_drop: FastDropCache,
    ) {
        self.quinn_telemetry = Some(telemetry);
        self.quinn_rx = Some(rx);
        self.fast_drop = Some(fast_drop);
    }

    /// Replaces the inbound external event receiver (used by tests injecting synthetic defense events).
    pub fn set_external_events(&mut self, rx: mpsc::Receiver<DefenseEvent>) {
        self.events_rx = rx;
        self.periodic = true;
    }

    /// Returns a bounded sender for pushing [`DefenseEvent`]s into this runtime.
    pub fn event_sender(&self) -> mpsc::Sender<DefenseEvent> {
        self.events_tx.clone()
    }

    /// Returns the active [`DefenseSettings`].
    #[inline]
    pub const fn settings(&self) -> &DefenseSettings {
        &self.settings
    }

    /// Returns the active [`DefenseMode`].
    #[inline]
    pub const fn mode(&self) -> DefenseMode {
        self.settings.mode
    }

    /// Returns a reference to the underlying [`DefenseBackend`] (for tests inspecting applied actions).
    #[inline]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns `true` if `nfnetlink_log` group 88 telemetry is bound and running.
    #[inline]
    pub const fn nflog_active(&self) -> bool {
        self.nflog_active
    }

    /// Returns the resolved `@defense_notrack_ports` active on the host.
    #[inline]
    pub fn notrack_ports(&self) -> &[u16] {
        &self.notrack_ports
    }

    /// Updates the resolved `@defense_notrack_ports` and active outer UDP ports.
    pub fn set_ports(&mut self, active_ports: Vec<u16>, notrack_ports: Vec<u16>) {
        self.active_ports = active_ports;
        self.notrack_ports = notrack_ports;
    }

    /// Starts the optional `NflogReader` group 88 background task, degrading cleanly if
    /// `nfnetlink_log` is unavailable or unpermitted in the current namespace.
    pub async fn start_nflog(&mut self) {
        if self.settings.mode == DefenseMode::Off || self.nflog_task.is_some() {
            return;
        }
        match NflogReader::bind_default().await {
            Ok(reader) => {
                self.nflog_active = true;
                let tx = self.events_tx.clone();
                let dropped = Arc::clone(&self.nflog_dropped);
                let task = tokio::spawn(run_nflog_loop(reader, tx, dropped));
                self.nflog_task = Some(AbortOnDrop(task));
                tracing::info!(
                    group = hopak_host::NFLOG_GROUP,
                    "UDP defense nflog telemetry listener active"
                );
            }
            Err(error @ (NflogError::Unavailable { .. } | NflogError::Permission { .. })) => {
                self.nflog_active = false;
                tracing::warn!(
                    error = %chain(&error),
                    "nfnetlink_log group 88 unavailable; UDP defense continuing with netlink counter polling"
                );
            }
            Err(error) => {
                self.nflog_active = false;
                tracing::warn!(
                    error = %chain(&error),
                    "failed to bind nflog group 88; UDP defense continuing without nflog telemetry"
                );
            }
        }
    }

    /// Stops any spawned `NflogReader` background task cleanly.
    pub fn stop(&mut self) {
        self.nflog_task = None;
        self.nflog_active = false;
    }

    /// Waits for the next asynchronous defense event from `hopak-quinn` or `NflogReader`. Cancel-safe.
    pub async fn next_event(&mut self) -> DefenseEvent {
        #[cfg(feature = "backend-quinn")]
        {
            let Self {
                events_rx, quinn_rx, ..
            } = self;
            tokio::select! {
                biased;
                ev = recv_quinn(quinn_rx) => ev,
                ev = recv_mpsc(events_rx) => ev,
            }
        }
        #[cfg(not(feature = "backend-quinn"))]
        {
            recv_mpsc(&mut self.events_rx).await
        }
    }

    /// Earliest monotonic instant at which [`DefenseRuntime`] needs a timer tick or deadline step.
    pub fn next_wake(&self, origin: Instant) -> Option<Instant> {
        if self.settings.mode == DefenseMode::Off {
            return None;
        }
        let deadline = self
            .engine
            .next_deadline()
            .and_then(|at| origin.checked_add(at.since_origin()));
        if self.periodic {
            Some(
                deadline
                    .map(|at| at.min(self.next_tick_at))
                    .unwrap_or(self.next_tick_at),
            )
        } else {
            deadline
        }
    }

    /// Feeds one [`DefenseEvent`] into [`UdpDefense`], executes all emitted [`DefenseAction`]s
    /// against `backend` and `FastDropCache`, and returns `(actions, apply_duration)`.
    pub async fn step_and_apply(
        &mut self,
        now: Mono,
        event: DefenseEvent,
    ) -> (Vec<DefenseAction>, Option<Duration>) {
        let expired_before = self.engine.snapshot(now).counters.bans_expired;
        let actions = self.engine.step(now, event);
        let expired_after = self.engine.snapshot(now).counters.bans_expired;
        let took = self.apply_actions(&actions).await;

        #[cfg(feature = "backend-quinn")]
        if expired_after > expired_before
            && let Some(cache) = &self.fast_drop
        {
            let keys = self
                .engine
                .active_bans(now, MAX_ACTIVE_BANS)
                .into_iter()
                .map(|entry| entry.key);
            cache.sync_active_bans(keys);
        }
        #[cfg(not(feature = "backend-quinn"))]
        let _ = (expired_before, expired_after);

        (actions, took)
    }

    /// Executes `actions` against `FastDropCache` (immediately, in-process) and `self.backend`
    /// (over `NETLINK_NETFILTER`), returning the total duration spent talking to the backend.
    pub async fn apply_actions(&mut self, actions: &[DefenseAction]) -> Option<Duration> {
        if actions.is_empty() {
            return None;
        }
        #[cfg(feature = "backend-quinn")]
        if self.settings.mode == DefenseMode::Enforce
            && let Some(cache) = &self.fast_drop
        {
            for action in actions {
                cache.apply_action(action);
            }
        }
        let started = Instant::now();
        for action in actions {
            if let Err(error) = self.backend.apply_action(action).await {
                tracing::debug!(
                    ?action,
                    error = %chain(&error),
                    "UDP defense backend action failed"
                );
            }
        }
        Some(Instant::now().saturating_duration_since(started))
    }

    /// Polls named kernel `nf_tables` drop counters, feeds [`DefenseEvent::KernelCounters`] and
    /// [`DefenseEvent::Tick`] into [`UdpDefense`], applies any resulting actions, and schedules the
    /// next periodic tick (`1 s` busy / `5 s` idle).
    pub async fn poll_tick(&mut self, now: Mono, tick_now: Instant) -> Option<Duration> {
        if self.settings.mode == DefenseMode::Off {
            return None;
        }
        let mut total_took: Option<Duration> = None;

        if self.periodic {
            let mut owned_names: Vec<String> = Vec::with_capacity(self.active_ports.len());
            for &port in &self.active_ports {
                owned_names.push(flood_drop_counter_name(port));
            }
            let mut names: Vec<&str> = Vec::with_capacity(BASE_KERNEL_COUNTERS.len() + owned_names.len());
            names.extend_from_slice(&BASE_KERNEL_COUNTERS);
            for name in &owned_names {
                names.push(name.as_str());
            }

            match self.backend.read_counters(&names).await {
                Ok(samples) if !samples.is_empty() => {
                    let port_flood_drops = self.kernel_drops.ingest(&samples, &self.active_ports);
                    if !port_flood_drops.is_empty() {
                        let (_, took) = self
                            .step_and_apply(now, DefenseEvent::KernelCounters { port_flood_drops })
                            .await;
                        total_took = combine_duration(total_took, took);
                    }
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::debug!(error = %chain(&error), "UDP defense counter poll failed");
                }
            }
        }

        let (_, took) = self.step_and_apply(now, DefenseEvent::Tick).await;
        total_took = combine_duration(total_took, took);

        let snap = self.engine.snapshot(now);
        let busy = !snap.flood_ports.is_empty()
            || snap.active_bans_v4 > 0
            || snap.active_bans_v6 > 0
            || snap.active_bans_v6_net > 0
            || snap.tracked_sources > 0;
        let interval = if busy {
            DEFENSE_TICK_BUSY
        } else {
            DEFENSE_TICK_IDLE
        };
        self.next_tick_at = tick_now + interval;
        total_took
    }

    /// Replaces the dynamic allowlist if it changed, preserving caller priority order (so pinned
    /// entries such as `mesh4` and ULA `/48` at the front are never dropped by truncation) before
    /// canonical sorting.
    pub async fn update_allowlist(&mut self, now: Mono, prefixes: Vec<IpNet>) -> Option<Duration> {
        let mut seen = BTreeSet::new();
        let mut kept = Vec::with_capacity(prefixes.len().min(MAX_ALLOWLIST_ENTRIES));
        for prefix in prefixes {
            if seen.insert(prefix) {
                kept.push(prefix);
                if kept.len() >= MAX_ALLOWLIST_ENTRIES {
                    break;
                }
            }
        }
        kept.sort_unstable();
        if kept == self.allowlist {
            return None;
        }
        self.allowlist.clone_from(&kept);
        self.step_and_apply(now, DefenseEvent::UpdateAllowlist(kept))
            .await
            .1
    }

    /// Reconciles active peers against a newly built netmap: revokes any peers that were removed
    /// from the roster/netmap via [`DefenseEvent::PeerRevoked`].
    pub async fn sync_netmap_peers(
        &mut self,
        now: Mono,
        current_peers: BTreeMap<(DeviceId, WgPublicKey), Vec<SocketAddr>>,
    ) -> Option<Duration> {
        let mut revoked_endpoints = Vec::new();
        for (peer_id, mut known_eps) in std::mem::take(&mut self.netmap_peers) {
            if !current_peers.contains_key(&peer_id) {
                if let Some(obs) = self.peer_rx.remove(&peer_id)
                    && let Some(ep) = obs.endpoint
                    && !known_eps.contains(&ep)
                {
                    known_eps.push(ep);
                }
                revoked_endpoints.extend(known_eps);
            }
        }
        self.netmap_peers = current_peers;
        if revoked_endpoints.is_empty() {
            return None;
        }
        revoked_endpoints.sort_unstable();
        revoked_endpoints.dedup();
        self.step_and_apply(
            now,
            DefenseEvent::PeerRevoked {
                endpoints: revoked_endpoints,
            },
        )
        .await
        .1
    }

    /// Processes a fresh device [`PeerStats`] snapshot, emitting [`DefenseEvent::PeerAuthenticated`]
    /// when a peer's `rx_bytes` advances, its endpoint roams with active traffic, or its initial
    /// authenticated session / periodic refresh is due.
    pub async fn observe_peer_stats(
        &mut self,
        now: Mono,
        device: DeviceId,
        local_port: u16,
        stats: &[PeerStats],
    ) -> Option<Duration> {
        if self.settings.mode == DefenseMode::Off {
            return None;
        }
        let mut total_took = None;
        for peer in stats {
            let Some(endpoint) = peer.endpoint else {
                continue;
            };
            let id = (device, peer.key);
            let prev = self.peer_rx.get(&id).copied();
            let recent_handshake = peer.handshake_age.is_some_and(|age| age < HANDSHAKE_AUTH_WINDOW);
            let rx_advanced = prev.is_some_and(|p| peer.rx_bytes > p.rx_bytes);
            let roamed_active =
                prev.is_some_and(|p| p.endpoint != Some(endpoint)) && (peer.rx_bytes > 0 || recent_handshake);
            let first_auth =
                prev.is_none_or(|p| p.last_auth_at.is_none()) && (peer.rx_bytes > 0 || recent_handshake);
            let refresh_due = prev
                .and_then(|p| p.last_auth_at)
                .is_some_and(|last| now.since(last) >= KNOWN_PEER_REFRESH_INTERVAL)
                && (rx_advanced || recent_handshake);

            let should_emit = first_auth
                || roamed_active
                || refresh_due
                || (rx_advanced && prev.is_none_or(|p| p.last_auth_at.is_none()));
            let last_auth_at = if should_emit {
                Some(now)
            } else {
                prev.and_then(|p| p.last_auth_at)
            };
            self.peer_rx.insert(
                id,
                ObservedPeer {
                    rx_bytes: peer.rx_bytes,
                    endpoint: Some(endpoint),
                    last_auth_at,
                },
            );
            if should_emit {
                if let Some(eps) = self.netmap_peers.get_mut(&id)
                    && !eps.contains(&endpoint)
                {
                    eps.push(endpoint);
                }
                let (_, took) = self
                    .step_and_apply(now, DefenseEvent::PeerAuthenticated { endpoint, local_port })
                    .await;
                total_took = combine_duration(total_took, took);
            }
        }
        total_took
    }

    /// Records sanitised candidate endpoints accepted by `PathManager` for `peer`, evicting any
    /// superseded candidates from a prior round before installing the new probe grace window.
    pub async fn note_probe_candidates(
        &mut self,
        now: Mono,
        peer: NodeId,
        endpoints: Vec<SocketAddr>,
    ) -> Option<Duration> {
        if self.settings.mode == DefenseMode::Off {
            return None;
        }
        let mut total_took = None;
        let prev = if endpoints.is_empty() {
            self.probing_candidates.remove(&peer)
        } else {
            self.probing_candidates.insert(peer, endpoints.clone())
        };
        if let Some(prev) = prev {
            let superseded: Vec<SocketAddr> = prev.into_iter().filter(|ep| !endpoints.contains(ep)).collect();
            if !superseded.is_empty() {
                let (_, took) = self
                    .step_and_apply(
                        now,
                        DefenseEvent::ProbeCandidatesFailed {
                            endpoints: superseded,
                        },
                    )
                    .await;
                total_took = combine_duration(total_took, took);
            }
        }
        if endpoints.is_empty() {
            return total_took;
        }
        let (_, took) = self
            .step_and_apply(now, DefenseEvent::ProbeCandidates { endpoints })
            .await;
        combine_duration(total_took, took)
    }

    /// Evicts unconfirmed probe candidates for `peer` when a probe round fails without commit.
    pub async fn fail_probe_candidates(&mut self, now: Mono, peer: NodeId) -> Option<Duration> {
        let endpoints = self.probing_candidates.remove(&peer)?;
        if self.settings.mode == DefenseMode::Off || endpoints.is_empty() {
            return None;
        }
        self.step_and_apply(now, DefenseEvent::ProbeCandidatesFailed { endpoints })
            .await
            .1
    }

    /// Clears tracked probe candidates for `peer` once a direct path is confirmed.
    pub fn clear_probe_candidates(&mut self, peer: NodeId) {
        self.probing_candidates.remove(&peer);
    }

    /// Attempts an operator manual ban (`hopak defense ban`), refusing allowlisted or active
    /// known-peer targets with a typed [`ManualBanRefusal`].
    ///
    /// # Errors
    ///
    /// Returns [`ManualBanRefusal`] if defense is `off` or the target is protected.
    pub async fn manual_ban(
        &mut self,
        now: Mono,
        key: BanKey,
        ttl: Duration,
    ) -> Result<(BanKey, Duration, Option<Duration>), ManualBanRefusal> {
        if self.settings.mode == DefenseMode::Off {
            return Err(ManualBanRefusal::Disabled);
        }
        let key = key.normalized();
        match key {
            BanKey::V4(v4) => {
                let ip = IpAddr::V4(v4);
                if self.engine.is_allowlisted(ip) {
                    return Err(ManualBanRefusal::Allowlisted { target: key });
                }
                if self.engine.is_known_peer_ip(ip, now) {
                    return Err(ManualBanRefusal::KnownPeer { target: key });
                }
            }
            BanKey::V6(v6) => {
                let ip = IpAddr::V6(v6);
                if self.engine.is_allowlisted(ip) {
                    return Err(ManualBanRefusal::Allowlisted { target: key });
                }
                if self.engine.is_known_peer_ip(ip, now) {
                    return Err(ManualBanRefusal::KnownPeer { target: key });
                }
            }
            BanKey::V6Net(_) => {}
        }
        let before_rejected = self.engine.snapshot(now).counters.manual_bans_rejected;
        let (actions, took) = self
            .step_and_apply(now, DefenseEvent::ManualBan { key, ttl })
            .await;
        let after_rejected = self.engine.snapshot(now).counters.manual_bans_rejected;
        if after_rejected > before_rejected {
            return Err(ManualBanRefusal::Protected { target: key });
        }
        let effective_ttl = actions
            .iter()
            .find_map(|action| match action {
                DefenseAction::InstallBan { ttl, .. } => Some(*ttl),
                _ => None,
            })
            .unwrap_or(ttl);
        Ok((key, effective_ttl, took))
    }

    /// Removes an active ban (`hopak defense unban`) from userspace, `FastDropCache`, and kernel sets.
    /// Returns `(canonical_key, was_active_in_userspace, apply_duration)`.
    pub async fn manual_unban(&mut self, now: Mono, key: BanKey) -> (BanKey, bool, Option<Duration>) {
        let key = key.normalized();
        let (actions, mut took) = self.step_and_apply(now, DefenseEvent::ManualUnban { key }).await;
        let removed = actions
            .iter()
            .any(|action| matches!(action, DefenseAction::RemoveBan { .. }));
        // Even if the ban was kernel-only (for example when nflog was unavailable), issue an
        // idempotent kernel delete so the operator always clears `@udp_ban_*` cleanly.
        if !removed && self.settings.mode != DefenseMode::Off {
            let extra = self.apply_actions(&[DefenseAction::RemoveBan { key }]).await;
            took = combine_duration(took, extra);
        }
        (key, removed, took)
    }

    /// Returns a point-in-time [`DefenseSnapshot`] from `UdpDefense`.
    pub fn snapshot(&self, now: Mono) -> DefenseSnapshot {
        self.engine.snapshot(now)
    }

    /// Returns up to `limit` active bans sorted deterministically by [`BanKey`].
    pub fn active_bans(&self, now: Mono, limit: usize) -> Vec<ActiveBanSummary> {
        self.engine.active_bans(now, limit)
    }

    /// Returns cumulative telemetry events dropped across `NflogReader` and `hopak-quinn` bounded channels.
    pub fn telemetry_dropped_total(&self) -> u64 {
        let nflog = self.nflog_dropped.load(Ordering::Relaxed);
        #[cfg(feature = "backend-quinn")]
        let quinn = self
            .quinn_telemetry
            .as_ref()
            .map(DefenseTelemetry::dropped_total)
            .unwrap_or(0);
        #[cfg(not(feature = "backend-quinn"))]
        let quinn = 0_u64;
        nflog.saturating_add(quinn)
    }

    /// Returns cumulative drop counts across kernel stages and userspace `FastDropCache`.
    pub fn drop_counts(&self) -> DefenseDropCounts {
        #[cfg(feature = "backend-quinn")]
        {
            let mut counts = self.kernel_drops.totals;
            if let Some(cache) = &self.fast_drop {
                counts.fast_drop = cache.dropped_total();
            }
            counts
        }
        #[cfg(not(feature = "backend-quinn"))]
        {
            self.kernel_drops.totals
        }
    }

    /// Builds a [`crate::metrics::DefenseMetrics`] snapshot for Prometheus exposition and `status` JSON.
    pub fn metrics_snapshot(&self, now: Mono, ports: Ports) -> crate::metrics::DefenseMetrics {
        let snap = self.engine.snapshot(now);
        let drops = self.drop_counts();
        let is_flood = |port: u16| snap.flood_ports.contains(&port);
        crate::metrics::DefenseMetrics {
            drops,
            rejects: crate::metrics::DefenseRejectCounts {
                size: snap.counters.reject_count(RejectReason::SizeViolation),
                bad_tag: snap.counters.reject_count(RejectReason::BadStealthTag),
                replay: snap.counters.reject_count(RejectReason::Replay),
                malformed_initial: snap.counters.reject_count(RejectReason::MalformedInitial),
                unknown_peer: snap.counters.reject_count(RejectReason::UnknownPeer),
                kernel_autoban: snap.counters.reject_count(RejectReason::KernelAutoBan),
                kernel_global_cap: snap.counters.reject_count(RejectReason::KernelGlobalCap),
            },
            active_bans_v4: u64::try_from(snap.active_bans_v4).unwrap_or(u64::MAX),
            active_bans_v6: u64::try_from(snap.active_bans_v6).unwrap_or(u64::MAX),
            active_bans_v6_net: u64::try_from(snap.active_bans_v6_net).unwrap_or(u64::MAX),
            tracked_sources: u64::try_from(snap.tracked_sources).unwrap_or(u64::MAX),
            bans_issued: snap
                .counters
                .bans_installed_v4
                .saturating_add(snap.counters.bans_installed_v6)
                .saturating_add(snap.counters.bans_installed_v6_net),
            bans_evicted: snap.counters.bans_evicted,
            bans_expired: snap.counters.bans_expired,
            telemetry_dropped: self.telemetry_dropped_total(),
            flood_roles: crate::metrics::DefenseFloodRoles::default()
                .with_armed(crate::metrics::DefensePortRole::MeshWg, is_flood(ports.wg))
                .with_armed(crate::metrics::DefensePortRole::GwWg, is_flood(ports.gw))
                .with_armed(crate::metrics::DefensePortRole::MeshQuic, is_flood(ports.quic))
                .with_armed(crate::metrics::DefensePortRole::GwQuic, is_flood(ports.gw_quic)),
        }
    }
}

fn combine_duration(lhs: Option<Duration>, rhs: Option<Duration>) -> Option<Duration> {
    match (lhs, rhs) {
        (Some(a), Some(b)) => Some(a.saturating_add(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

async fn recv_mpsc(rx: &mut mpsc::Receiver<DefenseEvent>) -> DefenseEvent {
    match rx.recv().await {
        Some(event) => event,
        None => std::future::pending().await,
    }
}

#[cfg(feature = "backend-quinn")]
async fn recv_quinn(rx: &mut Option<DefenseTelemetryReceiver>) -> DefenseEvent {
    match rx {
        Some(receiver) => {
            if let Some(event) = receiver.recv().await {
                event
            } else {
                *rx = None;
                std::future::pending().await
            }
        }
        None => std::future::pending().await,
    }
}

/// Background task reading batches from `NflogReader` (group 88) and forwarding them non-blockingly
/// into `DefenseRuntime`'s bounded channel.
async fn run_nflog_loop(mut reader: NflogReader, tx: mpsc::Sender<DefenseEvent>, dropped: Arc<AtomicU64>) {
    loop {
        match reader.recv_batch().await {
            Ok(batch) => {
                for event in batch {
                    match tx.try_send(event.to_defense_event()) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_)) => {
                            dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(TrySendError::Closed(_)) => return,
                    }
                }
            }
            Err(NflogError::Protocol) => {
                tracing::debug!("malformed nflog packet ignored");
            }
            Err(error) => {
                tracing::warn!(error = %chain(&error), "nflog group 88 read failed; retrying");
                tokio::time::sleep(NFLOG_RETRY_DELAY).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use hopak_core::defense::BanOrigin;

    use super::*;

    #[derive(Debug, Default)]
    struct SpyBackend {
        actions: Vec<DefenseAction>,
        counters: Vec<(String, u64, u64)>,
    }

    impl DefenseBackend for SpyBackend {
        type Error = std::io::Error;

        fn apply_action(
            &mut self,
            action: &DefenseAction,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send {
            self.actions.push(action.clone());
            std::future::ready(Ok(()))
        }

        fn read_counters(
            &mut self,
            names: &[&str],
        ) -> impl Future<Output = Result<Vec<(String, u64, u64)>, Self::Error>> + Send {
            let out = self
                .counters
                .iter()
                .filter(|(name, _, _)| names.contains(&name.as_str()))
                .cloned()
                .collect();
            std::future::ready(Ok(out))
        }
    }

    #[test]
    fn cidr_and_settings_validation_rejects_invalid_values_cleanly() {
        assert_eq!(
            parse_cidr("192.0.2.0/24").unwrap(),
            IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24).unwrap()
        );
        assert_eq!(
            parse_cidr("203.0.113.7").unwrap(),
            IpNet::host(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
        );
        assert_eq!(
            parse_cidr("2001:db8::/32").unwrap(),
            IpNet::new(IpAddr::V6("2001:db8::".parse().unwrap()), 32).unwrap()
        );
        assert!(parse_cidr("0.0.0.0/0").is_err(), "/0 must be refused");
        assert!(parse_cidr("::/0").is_err(), "::/0 must be refused");
        assert!(parse_cidr("192.0.2.1/24").is_err(), "host bits must be refused");
        let _err = parse_cidr("not-an-ip").unwrap_err();

        let bad_ttl = DefenseOverrides {
            ban_ttl_s: Some(5),
            ..DefenseOverrides::default()
        };
        let _err = resolve_defense_settings(&DefenseOverrides::default(), &bad_ttl).unwrap_err();

        let base = DefenseOverrides {
            mode: Some(DefenseMode::Monitor),
            notrack: Some(NotrackPolicy::Never),
            allow_lan: Some(false),
            allow: vec![parse_cidr("192.0.2.0/24").unwrap()],
            ban_ttl_s: Some(120),
            ban_threshold: Some(40),
            flood_sources: Some(64),
        };
        let cli = DefenseOverrides {
            mode: Some(DefenseMode::Enforce),
            allow: vec![parse_cidr("198.51.100.0/24").unwrap()],
            ..DefenseOverrides::default()
        };
        let resolved = resolve_defense_settings(&base, &cli).unwrap();
        assert_eq!(resolved.mode, DefenseMode::Enforce);
        assert_eq!(resolved.notrack, NotrackPolicy::Never);
        assert!(!resolved.allow_lan);
        assert_eq!(resolved.ban_ttl_s, 120);
        assert_eq!(resolved.allow.len(), 2);
    }

    #[tokio::test]
    async fn runtime_dispatches_ban_unban_flood_and_peer_actions() {
        let mut runtime = DefenseRuntime::new(
            DefenseSettings::default(),
            SpyBackend::default(),
            Mono::ZERO,
            Instant::now(),
            true,
        );
        runtime.set_ports(vec![51_821], vec![51_821]);

        let attacker = Ipv4Addr::new(198, 51, 100, 42);
        let key = BanKey::V4(attacker);

        // Manual ban dispatches InstallBan to the backend.
        let (banned, ttl, _) = runtime
            .manual_ban(Mono::from_millis(1_000), key, Duration::from_secs(90))
            .await
            .expect("manual ban succeeds");
        assert_eq!(banned, key);
        assert_eq!(ttl, Duration::from_secs(90));
        assert!(matches!(
            runtime.backend().actions.as_slice(),
            [DefenseAction::InstallBan {
                key: k,
                ttl: t,
                origin: BanOrigin::Manual
            }] if *k == key && *t == Duration::from_secs(90)
        ));

        // Allowlisted LAN IP is refused cleanly when allow_lan = true.
        let lan = BanKey::V4(Ipv4Addr::new(192, 168, 1, 5));
        let err = runtime
            .manual_ban(Mono::from_millis(2_000), lan, Duration::from_secs(60))
            .await
            .unwrap_err();
        assert!(matches!(err, ManualBanRefusal::Allowlisted { .. }), "{err:?}");

        // Manual unban dispatches RemoveBan and reports removed = true.
        let (_, removed, _) = runtime.manual_unban(Mono::from_millis(3_000), key).await;
        assert!(removed);
        assert!(matches!(
            runtime.backend().actions.last(),
            Some(DefenseAction::RemoveBan { key: k }) if *k == key
        ));

        // Kernel counter spike drives Flood Mode via poll_tick.
        runtime.backend.counters = vec![
            ("defense_ban_drop_v4".to_owned(), 12, 1200),
            ("defense_flood_drop_51821".to_owned(), 600, 60_000),
        ];
        runtime.poll_tick(Mono::from_millis(4_000), Instant::now()).await;
        let snap = runtime.snapshot(Mono::from_millis(4_000));
        assert_eq!(snap.flood_ports, vec![51_821]);
        assert_eq!(runtime.drop_counts().ban_v4, 12);
        assert_eq!(runtime.drop_counts().flood_cap, 600);
        assert!(runtime.backend().actions.iter().any(|a| matches!(
            a,
            DefenseAction::SetFloodPort {
                local_port: 51_821,
                ..
            }
        )));

        // Active peer stats emit PeerAuthenticated once, and protect IP from manual ban.
        let peer_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 9));
        let peer_sock = SocketAddr::new(peer_ip, 51_821);
        let peer_stats = [PeerStats {
            key: hopak_trust::WgSecretKey::from_bytes(&[0x33; 32]).public_key(),
            endpoint: Some(peer_sock),
            handshake_age: Some(Duration::from_secs(5)),
            rx_bytes: 1024,
            tx_bytes: 512,
        }];
        runtime
            .observe_peer_stats(Mono::from_millis(5_000), DeviceId::Mesh, 51_821, &peer_stats)
            .await;
        assert!(runtime.backend().actions.iter().any(|a| matches!(
            a,
            DefenseAction::UpsertKnownPeer { endpoint, .. } if *endpoint == peer_sock
        )));
        let err = runtime
            .manual_ban(
                Mono::from_millis(6_000),
                BanKey::from_ip(peer_ip),
                Duration::from_secs(60),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ManualBanRefusal::KnownPeer { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn netlink_defense_backend_stays_unopened_for_empty_counter_poll() {
        let mut backend = NetlinkDefenseBackend::new();
        assert!(backend.handle.is_none());
        let empty = backend.read_counters(&[]).await.expect("empty read succeeds");
        assert!(empty.is_empty(), "{empty:?}");
        assert!(backend.handle.is_none());
    }

    #[tokio::test]
    async fn sync_netmap_peers_revokes_with_cgnat_refcount_and_probe_candidates_fail_cleanly() {
        let mut runtime = DefenseRuntime::new(
            DefenseSettings::default(),
            SpyBackend::default(),
            Mono::ZERO,
            Instant::now(),
            true,
        );
        let shared_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let ep_a = SocketAddr::new(shared_ip, 41_000);
        let ep_b = SocketAddr::new(shared_ip, 42_000);
        let key_a = hopak_trust::WgSecretKey::from_bytes(&[0x41; 32]).public_key();
        let key_b = hopak_trust::WgSecretKey::from_bytes(&[0x42; 32]).public_key();

        let peers_both = BTreeMap::from([
            ((DeviceId::Mesh, key_a), vec![ep_a]),
            ((DeviceId::Mesh, key_b), vec![ep_b]),
        ]);
        runtime
            .sync_netmap_peers(Mono::from_millis(1_000), peers_both)
            .await;
        runtime
            .observe_peer_stats(
                Mono::from_millis(2_000),
                DeviceId::Mesh,
                51_821,
                &[
                    PeerStats {
                        key: key_a,
                        endpoint: Some(ep_a),
                        handshake_age: Some(Duration::from_secs(2)),
                        rx_bytes: 200,
                        tx_bytes: 100,
                    },
                    PeerStats {
                        key: key_b,
                        endpoint: Some(ep_b),
                        handshake_age: Some(Duration::from_secs(2)),
                        rx_bytes: 200,
                        tx_bytes: 100,
                    },
                ],
            )
            .await;

        // Removing peer A while peer B still uses `shared_ip` keeps IP-wide immunity (`remove_ip: false`).
        runtime.backend.actions.clear();
        let peers_only_b = BTreeMap::from([((DeviceId::Mesh, key_b), vec![ep_b])]);
        runtime
            .sync_netmap_peers(Mono::from_millis(3_000), peers_only_b)
            .await;
        assert_eq!(
            runtime.backend().actions,
            vec![DefenseAction::RemoveKnownPeer {
                endpoint: ep_a,
                remove_ip: false,
            }]
        );

        // Removing peer B drops the final ref on `shared_ip` (`remove_ip: true`).
        runtime.backend.actions.clear();
        runtime
            .sync_netmap_peers(Mono::from_millis(4_000), BTreeMap::new())
            .await;
        assert_eq!(
            runtime.backend().actions,
            vec![DefenseAction::RemoveKnownPeer {
                endpoint: ep_b,
                remove_ip: true,
            }]
        );

        // Probe candidates grant temporary endpoint grace (ip_ttl = None) and evict on failure.
        let probe_ep = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88)), 51_821);
        let peer_node = NodeId::new(3).expect("node id");
        runtime.backend.actions.clear();
        runtime
            .note_probe_candidates(Mono::from_millis(5_000), peer_node, vec![probe_ep])
            .await;
        assert!(matches!(
            runtime.backend().actions.as_slice(),
            [DefenseAction::UpsertKnownPeer {
                endpoint,
                ip_ttl: None,
                ..
            }] if *endpoint == probe_ep
        ));
        runtime.backend.actions.clear();
        runtime
            .fail_probe_candidates(Mono::from_millis(6_000), peer_node)
            .await;
        assert_eq!(
            runtime.backend().actions,
            vec![DefenseAction::RemoveKnownPeer {
                endpoint: probe_ep,
                remove_ip: false,
            }]
        );
    }

    #[test]
    fn kernel_drop_counters_handle_table_recreate_resets_monotonically() {
        let mut counters = KernelDropCounters::default();
        let deltas_1 = counters.ingest(
            &[
                ("defense_ban_drop_v4".to_owned(), 100, 10_000),
                ("defense_flood_drop_51821".to_owned(), 250, 25_000),
            ],
            &[51_821],
        );
        assert_eq!(deltas_1, vec![(51_821, 250)]);
        assert_eq!(counters.totals.ban_v4, 100);
        assert_eq!(counters.totals.flood_cap, 250);

        // Counter drops below previous value (table recreated) -> treat new value as fresh delta.
        let deltas_2 = counters.ingest(
            &[
                ("defense_ban_drop_v4".to_owned(), 15, 1_500),
                ("defense_flood_drop_51821".to_owned(), 40, 4_000),
            ],
            &[51_821],
        );
        assert_eq!(deltas_2, vec![(51_821, 40)]);
        assert_eq!(counters.totals.ban_v4, 115);
        assert_eq!(counters.totals.flood_cap, 290);
    }

    #[cfg(feature = "backend-quinn")]
    #[tokio::test]
    async fn quinn_fast_drop_cache_syncs_bans_unbans_and_expiry() {
        let mut runtime = DefenseRuntime::new(
            DefenseSettings::default(),
            SpyBackend::default(),
            Mono::ZERO,
            Instant::now(),
            true,
        );
        let (tx, rx) = DefenseTelemetry::channel(16);
        let cache = FastDropCache::new();
        runtime.attach_quinn(tx, rx, cache.clone());

        let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        let key = BanKey::from_ip(attacker);
        let _ = runtime
            .manual_ban(Mono::from_millis(1_000), key, Duration::from_secs(30))
            .await
            .expect("ban succeeds");
        assert!(cache.contains(attacker), "FastDropCache must contain banned IP");

        // Advancing past expiry and ticking purges FastDropCache.
        runtime.poll_tick(Mono::from_millis(35_000), Instant::now()).await;
        assert!(
            !cache.contains(attacker),
            "expired ban must be purged from FastDropCache"
        );
    }

    #[tokio::test]
    async fn note_probe_candidates_evicts_superseded_endpoints_and_update_allowlist_pins_front() {
        let mut runtime = DefenseRuntime::new(
            DefenseSettings::default(),
            SpyBackend::default(),
            Mono::ZERO,
            Instant::now(),
            true,
        );
        let peer_node = NodeId::new(7).expect("node id");
        let ep1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 51_821);
        let ep2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)), 51_821);
        let ep3 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)), 51_821);

        runtime
            .note_probe_candidates(Mono::from_millis(1_000), peer_node, vec![ep1, ep2])
            .await;
        runtime.backend.actions.clear();

        // Overwriting probe candidates for the same peer must evict superseded `ep1` while installing `ep3`.
        runtime
            .note_probe_candidates(Mono::from_millis(2_000), peer_node, vec![ep2, ep3])
            .await;
        assert!(
            runtime
                .backend()
                .actions
                .contains(&DefenseAction::RemoveKnownPeer {
                    endpoint: ep1,
                    remove_ip: false,
                }),
            "superseded candidate ep1 must be evicted: {:?}",
            runtime.backend().actions
        );

        // Pin mesh4 and ULA at front ahead of > 128 IPv4 prefixes: neither may be truncated.
        let mesh4 = IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0)), 24).expect("mesh4");
        let ula = IpNet::new(IpAddr::V6("fd5e:1c2b:3a49::".parse().expect("ula")), 48).expect("ula");
        let mut prefixes = vec![mesh4, ula];
        for octet in 0_u8..150 {
            prefixes.push(IpNet::new(IpAddr::V4(Ipv4Addr::new(10, 1, octet, 0)), 24).expect("net"));
        }
        runtime.update_allowlist(Mono::from_millis(3_000), prefixes).await;
        assert_eq!(runtime.allowlist.len(), MAX_ALLOWLIST_ENTRIES);
        assert!(runtime.allowlist.contains(&mesh4));
        assert!(runtime.allowlist.contains(&ula));
    }
}
