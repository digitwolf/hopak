//! Sans-IO real-time behavioral threat monitor, per-client scoring, DGA/DNS-tunnel/C2-beaconing
//! detectors, and Eero-topology-safe containment (`DESIGN.md` section 5.10,
//! `designs/home-edge-shield.md` §6).
//!
//! All internal structures use deterministic `BTreeMap` / `BTreeSet` / `VecDeque` with hard compile-time
//! capacity caps so hostile LAN storms or internet scans can never OOM `hopakd`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use crate::edge::{EdgeMode, LanTopology};
use crate::edge_dns::{CategoryBits, DnsVerdict, QTYPE_TXT, RCODE_NXDOMAIN, ResponseInspection};
use crate::threat::dga::{base_domain, fnv1a_64, is_dga_candidate};
use crate::{IpNet, Mono};

/// Maximum number of active LAN client profiles retained simultaneously.
pub const MAX_CLIENT_PROFILES: usize = 512;
/// Maximum number of recent security threat events kept in the in-memory ring buffer.
pub const MAX_THREAT_EVENTS: usize = 2048;
/// Maximum number of top blocked ad/tracker domains tracked in memory.
pub const MAX_TOP_AD_DOMAINS: usize = 256;
/// Maximum number of `(client, destination)` C2 beaconing trackers kept in memory.
pub const MAX_BEACON_TRACKERS: usize = 1024;
/// Maximum number of unique-subdomain sketches tracked per client for DNS tunneling detection.
const MAX_TUNNEL_DOMAINS_PER_CLIENT: usize = 16;
/// Maximum unique subdomain hashes kept per `(client, base_domain)` sketch before firing.
const MAX_SUBDOMAIN_SKETCH: usize = 64;

/// Score decay half-life (`5 min`).
pub const DEFAULT_SCORE_HALFLIFE: Duration = Duration::from_mins(5);
/// Per-client decaying score threshold that triggers automatic quarantine in Bridge Mode (`80`).
pub const DEFAULT_QUARANTINE_THRESHOLD: u32 = 80;
/// Default automatic quarantine duration (`1 h`).
pub const DEFAULT_QUARANTINE_TTL: Duration = Duration::from_hours(1);
/// Hard upper bound on a single quarantine TTL (`24 h`) so no client quarantine is permanent.
pub const MAX_QUARANTINE_TTL: Duration = Duration::from_hours(24);
/// Default temporary destination block TTL when `LanTopology::NatDownstream` avoids LAN IP quarantine.
pub const DEFAULT_TEMP_DST_BLOCK_TTL: Duration = Duration::from_mins(30);

/// High-entropy `NXDOMAIN` count per client inside `60 s` required to raise `SuspectedDga`.
const DGA_BURST_THRESHOLD: u16 = 25;
/// Distinct subdomains of one base domain inside `60 s` with long QNAMEs to raise `SuspectedDnsTunnel`.
const DNS_TUNNEL_SUBDOMAIN_THRESHOLD: usize = 40;
/// Minimum mean QNAME length (bytes) paired with [`DNS_TUNNEL_SUBDOMAIN_THRESHOLD`].
const DNS_TUNNEL_MEAN_LEN_MIN: usize = 56;
/// `TXT` query count for a single base domain in `60 s` that triggers `SuspectedDnsTunnel`.
const DNS_TUNNEL_TXT_THRESHOLD: u16 = 30;
/// Sliding window for DGA / DNS tunneling bursts (`60 s`).
const ANOMALY_WINDOW: Duration = Duration::from_mins(1);
/// Number of consecutive periodic intervals required to flag a C2 beacon.
const BEACON_SAMPLE_COUNT: usize = 8;
/// Minimum inter-arrival interval considered for beaconing (`10 s`, avoids rapid page-load bursts).
const BEACON_MIN_INTERVAL_MS: u64 = 10_000;
/// Maximum inter-arrival interval considered for beaconing (`1 h`).
const BEACON_MAX_INTERVAL_MS: u64 = 3_600_000;

/// Severity level of a security threat event (ordered from lowest to highest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ThreatSeverity {
    /// Informational security event (e.g., opportunistic WAN probe dropped).
    Info,
    /// Low-severity notice (e.g., new LAN device seen, rogue plaintext DNS redirected).
    Low,
    /// Medium-severity anomaly (e.g., egress hygiene hit, LAN->Mesh attempt, possible beacon).
    Medium,
    /// High-severity active threat (malware/phishing/C2 domain, Threat IP hit, rebinding, DGA, scan).
    High,
    /// Critical containment trigger (auto-quarantine threshold reached or repeated C2 compromise).
    Critical,
}

impl ThreatSeverity {
    /// Parses a lowercase severity label (`"info"`, `"low"`, `"medium"`, `"high"`, `"critical"`).
    pub fn parse_label(s: &str) -> Option<Self> {
        match s {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    /// Canonical lowercase label for CLI/JSON/closed-cardinality metrics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for ThreatSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classification of a detected security event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ThreatKind {
    /// Blocked known malware distribution domain.
    MalwareDomain,
    /// Blocked known phishing domain.
    PhishingDomain,
    /// Blocked known Command-and-Control domain.
    C2Domain,
    /// Blocked known cryptominer domain.
    CryptominerDomain,
    /// Upstream CNAME pointed to a blocked security threat domain.
    CnameCloakThreat,
    /// Public domain returned an internal/private/mesh IP address.
    DnsRebinding,
    /// High-entropy NXDOMAIN burst consistent with a Domain Generation Algorithm.
    SuspectedDga,
    /// High unique-subdomain or TXT burst consistent with DNS tunneling.
    SuspectedDnsTunnel,
    /// Outbound LAN packet hit kernel `@edge_threat_v4`/`v6` C2/botnet IP set.
    ThreatIpHit,
    /// LAN client tripped the per-client outbound port-scan / new-flow rate meter.
    LanPortScan,
    /// Clockwork low-jitter periodic check-ins consistent with C2 beaconing.
    SuspectedBeacon,
    /// Blocked outbound egress hygiene violation (`TCP/25`, `SMB/445`, etc.).
    EgressHygiene,
    /// LAN client attempted to reach Hopak mesh addresses directly.
    LanToMeshAttempt,
    /// LAN client sent plaintext DNS to an external IP (transparently intercepted).
    RogueDns,
    /// Outbound LAN packet blocked by fail-closed kill switch.
    KillSwitchBlock,
    /// Unsolicited inbound WAN probe/scan dropped.
    WanInboundProbe,
    /// First-seen LAN client IP/MAC in Bridge Mode.
    NewLanDevice,
    /// Edge exit routing failover or fail-open/closed transition.
    ExitStateChange,
}

impl ThreatKind {
    /// Canonical `snake_case` identifier for JSON and closed-cardinality metrics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MalwareDomain => "malware_domain",
            Self::PhishingDomain => "phishing_domain",
            Self::C2Domain => "c2_domain",
            Self::CryptominerDomain => "cryptominer_domain",
            Self::CnameCloakThreat => "cname_cloak_threat",
            Self::DnsRebinding => "dns_rebinding",
            Self::SuspectedDga => "suspected_dga",
            Self::SuspectedDnsTunnel => "suspected_dns_tunnel",
            Self::ThreatIpHit => "threat_ip_hit",
            Self::LanPortScan => "lan_port_scan",
            Self::SuspectedBeacon => "suspected_beacon",
            Self::EgressHygiene => "egress_hygiene",
            Self::LanToMeshAttempt => "lan_to_mesh_attempt",
            Self::RogueDns => "rogue_dns",
            Self::KillSwitchBlock => "kill_switch_block",
            Self::WanInboundProbe => "wan_inbound_probe",
            Self::NewLanDevice => "new_lan_device",
            Self::ExitStateChange => "exit_state_change",
        }
    }
}

impl fmt::Display for ThreatKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kernel `nflog` group `89` signal classification parsed by `hopak-host::edge_nflog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EdgeKernelSignal {
    /// Unsolicited WAN packet dropped (`hpk:edge-wan`).
    WanDrop,
    /// Outbound LAN packet matched `@edge_threat_v4`/`v6` (`hpk:edge-threat`).
    ThreatIpHit,
    /// Quarantined LAN client packet dropped (`hpk:edge-quar`).
    QuarantineHit,
    /// Outbound egress hygiene or LAN->Mesh violation (`hpk:edge-egress`).
    EgressDrop,
    /// Per-client new-flow rate meter tripped (`hpk:edge-scan`).
    PortScanTrip,
    /// Fail-closed kill switch rejected LAN -> WAN packet (`hpk:edge-ks`).
    KillSwitchReject,
}

/// One structured security threat event stored in the bounded ring buffer and local audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatEvent {
    /// Monotonic timestamp (milliseconds since monitor start).
    pub at: Mono,
    /// Event severity.
    pub severity: ThreatSeverity,
    /// Machine-readable threat classification.
    pub kind: ThreatKind,
    /// Source LAN client IP (or remote WAN scanner IP for `WanInboundProbe`).
    pub client_ip: Option<IpAddr>,
    /// Target domain name or destination IP:port (bounded length).
    pub target: String,
    /// Human-readable summary without secrets.
    pub detail: String,
    /// Action taken (`"blocked"`, `"quarantined"`, `"alerted"`, `"redirected"`, `"failover"`).
    pub action: &'static str,
}

/// Input fed into [`ThreatMonitor::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreatInput {
    /// Periodic tick (`1 s` busy / `5 s` idle) for score decay and quarantine expiry.
    Tick,
    /// Query evaluated by Edge DNS (`hopak-core::edge_dns::DomainFilter`).
    DnsQuery {
        /// Requesting LAN client IP.
        client: IpAddr,
        /// Lowercase queried domain.
        qname: String,
        /// DNS QTYPE.
        qtype: u16,
        /// Filter verdict.
        verdict: DnsVerdict,
    },
    /// Upstream DNS response inspected by [`crate::edge_dns::inspect_upstream_response`].
    DnsResponse {
        /// Requesting LAN client IP.
        client: IpAddr,
        /// Lowercase queried domain.
        qname: String,
        /// DNS QTYPE.
        qtype: u16,
        /// Inspection result.
        inspection: ResponseInspection,
    },
    /// Kernel `nflog` group `89` packet event.
    Kernel {
        /// Signal class from `NFULA_PREFIX`.
        signal: EdgeKernelSignal,
        /// Source IP in packet header.
        src: IpAddr,
        /// Destination IP in packet header.
        dst: IpAddr,
        /// Destination port (0 for ICMP).
        dst_port: u16,
    },
    /// New LAN device MAC/IP observed on `lan_if` (Bridge Mode).
    LanDeviceSeen {
        /// Client IP.
        ip: IpAddr,
        /// Client 6-byte Ethernet MAC.
        mac: [u8; 6],
    },
    /// Edge exit routing state change from [`crate::edge::EdgeRouter`].
    ExitStateChanged {
        /// Description of transition.
        summary: String,
        /// Whether routing is degraded (fail-open or fail-closed).
        degraded: bool,
    },
}

/// Side-effect actions emitted by [`ThreatMonitor::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreatAction {
    /// Driver must quarantine `ip` in kernel `@edge_quarantine_v4` (Bridge Mode only!).
    QuarantineClient {
        /// Offending LAN IPv4 address.
        ip: Ipv4Addr,
        /// Quarantine duration.
        ttl: Duration,
        /// Triggering threat kind.
        reason: ThreatKind,
    },
    /// Driver must remove `ip` from `@edge_quarantine_v4`.
    UnquarantineClient {
        /// Released LAN IPv4 address.
        ip: Ipv4Addr,
    },
    /// Driver must add `ip` to `@edge_threat_v4`/`v6` for `ttl` (used in `NatDownstream` mode where
    /// quarantining Eero's NAT IP is forbidden).
    TempBlockDestination {
        /// Malicious remote IP.
        ip: IpAddr,
        /// Block duration.
        ttl: Duration,
        /// Triggering threat kind.
        reason: ThreatKind,
    },
    /// Persist one security event to `/var/lib/hopak/edge-events.jsonl`.
    RecordAudit(ThreatEvent),
}

/// Configuration knobs for [`ThreatMonitor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatMonitorConfig {
    /// Edge operating posture (`Monitor` alerts only; `Enforce` also triggers containment).
    pub mode: EdgeMode,
    /// Downstream Eero topology (`Bridge` allows client quarantine; `NatDownstream` hard-disables it).
    pub lan_topology: LanTopology,
    /// Decaying client score threshold for auto-quarantine (default: `80`).
    pub quarantine_threshold: u32,
    /// Automatic quarantine duration (default: `1 h`).
    pub quarantine_ttl: Duration,
    /// Half-life for client threat score decay (default: `5 m`).
    pub score_halflife: Duration,
    /// Optional home LAN IPv4 prefix (`CORE-05`): when set, IPv4 `src_ip` outside `lan_cidr` is ignored.
    pub lan_cidr: Option<IpNet>,
    /// Optional router LAN gateway IPv4 (`CORE-05`): never profiled or auto-quarantined.
    pub lan_gw_ip: Option<Ipv4Addr>,
    /// Optional operator admin LAN prefixes (`CORE-05`): never profiled or auto-quarantined.
    pub admin_v4: Vec<IpNet>,
    /// Protected infrastructure IPs (Coordinator, Relays, upstream DNS) never emitted in
    /// [`ThreatAction::TempBlockDestination`] (`CORE-05`).
    pub protected_destinations: Vec<IpAddr>,
}

impl Default for ThreatMonitorConfig {
    fn default() -> Self {
        Self {
            mode: EdgeMode::Enforce,
            lan_topology: LanTopology::Bridge,
            quarantine_threshold: DEFAULT_QUARANTINE_THRESHOLD,
            quarantine_ttl: DEFAULT_QUARANTINE_TTL,
            score_halflife: DEFAULT_SCORE_HALFLIFE,
            lan_cidr: None,
            lan_gw_ip: None,
            admin_v4: Vec::new(),
            protected_destinations: Vec::new(),
        }
    }
}

/// Snapshot of one observed LAN client for `hopak edge clients` and `hopak dash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSnapshot {
    /// Client IP address.
    pub ip: IpAddr,
    /// Observed MAC address (if seen in Bridge Mode).
    pub mac: Option<[u8; 6]>,
    /// Current decaying threat score.
    pub threat_score: u32,
    /// Cumulative security threat hits attributed to this client.
    pub threat_hits: u64,
    /// Cumulative DNS queries sent by this client.
    pub dns_queries: u64,
    /// Cumulative ad/tracker queries blocked for this client.
    pub ads_blocked: u64,
    /// Whether this client is currently quarantined.
    pub quarantined: bool,
    /// Remaining quarantine seconds if quarantined.
    pub quarantine_remaining_s: u64,
}

/// Snapshot of aggregate Edge DNS and ad-blocking statistics (`hopak edge dns stats`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EdgeDnsStats {
    /// Total DNS queries processed.
    pub total_queries: u64,
    /// Total ad/tracker/telemetry queries blocked.
    pub ads_blocked: u64,
    /// Total malware/phishing/C2/miner queries blocked.
    pub threats_blocked: u64,
    /// Total CNAME-cloaked queries blocked.
    pub cname_cloaks_blocked: u64,
    /// Total DNS rebinding attempts refused.
    pub rebinding_blocked: u64,
    /// Bounded top blocked ad/tracker domains `(domain, count)` sorted descending.
    pub top_blocked_ads: Vec<(String, u64)>,
}

#[derive(Debug, Clone)]
struct TunnelSketch {
    window_start: Mono,
    subdomains: BTreeSet<u64>,
    len_sum: usize,
    query_count: u16,
    txt_count: u16,
    alerted: bool,
}

#[derive(Debug, Clone)]
struct ClientProfile {
    mac: Option<[u8; 6]>,
    score: u32,
    /// Whether at least one source-verified signal (kernel TCP/conntrack event, not unverified UDP/53)
    /// contributed to the current non-zero score (`CORE-05`).
    has_verified_hit: bool,
    last_decay: Mono,
    last_seen: Mono,
    threat_hits: u64,
    dns_queries: u64,
    ads_blocked: u64,
    quarantined_until: Option<Mono>,
    /// Cooldown preventing unbounded Critical alert spam in `NatDownstream` mode (`CORE-05`).
    nat_alert_until: Option<Mono>,
    dga_window_start: Mono,
    dga_nxdomains: u16,
    dga_alerted: bool,
    tunnel_sketches: BTreeMap<String, TunnelSketch>,
}

impl ClientProfile {
    fn new(now: Mono) -> Self {
        Self {
            mac: None,
            score: 0,
            has_verified_hit: false,
            last_decay: now,
            last_seen: now,
            threat_hits: 0,
            dns_queries: 0,
            ads_blocked: 0,
            quarantined_until: None,
            nat_alert_until: None,
            dga_window_start: now,
            dga_nxdomains: 0,
            dga_alerted: false,
            tunnel_sketches: BTreeMap::new(),
        }
    }

    fn decay(&mut self, now: Mono, halflife: Duration) {
        if self.score == 0 || halflife.is_zero() {
            self.last_decay = now;
            return;
        }
        let elapsed_ms = now.since(self.last_decay).as_millis();
        let half_ms = halflife.as_millis();
        if half_ms == 0 || elapsed_ms < half_ms {
            return;
        }
        let shifts = u32::try_from(elapsed_ms / half_ms).unwrap_or(32).min(31);
        self.score >>= shifts;
        if self.score == 0 {
            self.has_verified_hit = false;
        }
        self.last_decay = now;
    }
}

#[derive(Debug, Clone)]
struct BeaconTracker {
    samples: VecDeque<Mono>,
    alerted: bool,
}

impl BeaconTracker {
    fn new() -> Self {
        Self {
            samples: VecDeque::with_capacity(BEACON_SAMPLE_COUNT),
            alerted: false,
        }
    }

    /// Records a timestamp and returns `true` on the transition where periodic low-jitter beaconing is
    /// confirmed across [`BEACON_SAMPLE_COUNT`] samples.
    fn record(&mut self, now: Mono) -> bool {
        if self.samples.len() == BEACON_SAMPLE_COUNT {
            let _ = self.samples.pop_front();
        }
        self.samples.push_back(now);
        if self.samples.len() < BEACON_SAMPLE_COUNT || self.alerted {
            return false;
        }
        let mut intervals = [0_u64; BEACON_SAMPLE_COUNT - 1];
        for (i, slot) in intervals.iter_mut().enumerate() {
            let (Some(a), Some(b)) = (self.samples.get(i), self.samples.get(i.saturating_add(1))) else {
                return false;
            };
            let dt = u64::try_from(b.since(*a).as_millis()).unwrap_or(u64::MAX);
            if !(BEACON_MIN_INTERVAL_MS..=BEACON_MAX_INTERVAL_MS).contains(&dt) {
                return false;
            }
            *slot = dt;
        }
        let sum: u64 = intervals.iter().copied().fold(0_u64, u64::saturating_add);
        let mean = sum / u64::try_from(intervals.len()).unwrap_or(1);
        if mean == 0 {
            return false;
        }
        let tol = (mean / 10).max(1_000);
        let periodic = intervals.iter().all(|&dt| dt.abs_diff(mean) <= tol);
        if periodic {
            self.alerted = true;
            true
        } else {
            false
        }
    }
}

/// Deterministic sans-IO real-time threat monitor for Home Edge Shield.
#[derive(Debug)]
pub struct ThreatMonitor {
    config: ThreatMonitorConfig,
    clients: BTreeMap<IpAddr, ClientProfile>,
    events: VecDeque<ThreatEvent>,
    beacons: BTreeMap<(IpAddr, String), BeaconTracker>,
    total_dns_queries: u64,
    ads_blocked: u64,
    threats_blocked: u64,
    cname_cloaks_blocked: u64,
    rebinding_blocked: u64,
    top_ad_domains: BTreeMap<String, u64>,
    severity_counts: [u64; 5],
}

impl ThreatMonitor {
    /// Creates a fresh [`ThreatMonitor`] with bounded memory ceilings.
    pub fn new(config: ThreatMonitorConfig) -> Self {
        Self {
            config,
            clients: BTreeMap::new(),
            events: VecDeque::with_capacity(256),
            beacons: BTreeMap::new(),
            total_dns_queries: 0,
            ads_blocked: 0,
            threats_blocked: 0,
            cname_cloaks_blocked: 0,
            rebinding_blocked: 0,
            top_ad_domains: BTreeMap::new(),
            severity_counts: [0; 5],
        }
    }

    /// Processes one event at monotonic time `now`, returning ordered containment and audit actions.
    pub fn step(&mut self, now: Mono, input: ThreatInput) -> Vec<ThreatAction> {
        let mut actions = Vec::new();
        match input {
            ThreatInput::Tick => self.handle_tick(now, &mut actions),
            ThreatInput::DnsQuery {
                client,
                qname,
                qtype,
                verdict,
            } => self.handle_dns_query(now, client, &qname, qtype, verdict, &mut actions),
            ThreatInput::DnsResponse {
                client,
                qname,
                qtype,
                inspection,
            } => self.handle_dns_response(now, client, &qname, qtype, inspection, &mut actions),
            ThreatInput::Kernel {
                signal,
                src,
                dst,
                dst_port,
            } => self.handle_kernel(now, signal, src, dst, dst_port, &mut actions),
            ThreatInput::LanDeviceSeen { ip, mac } => {
                self.handle_lan_device(now, ip, mac, &mut actions);
            }
            ThreatInput::ExitStateChanged { summary, degraded } => {
                let sev = if degraded {
                    ThreatSeverity::High
                } else {
                    ThreatSeverity::Info
                };
                self.emit_event(
                    now,
                    sev,
                    ThreatKind::ExitStateChange,
                    None,
                    String::from("exit"),
                    summary,
                    "failover",
                    &mut actions,
                );
            }
        }
        actions
    }

    /// Updates protected infrastructure destinations (Coordinator, Relays, upstream DNS) that must never
    /// be targeted by [`ThreatAction::TempBlockDestination`] (`CORE-05`).
    pub fn set_protected_destinations(&mut self, destinations: Vec<IpAddr>) {
        self.config.protected_destinations = destinations;
    }

    /// Updates LAN network boundary and admin exemptions (`CORE-05`).
    pub fn set_network_scope(
        &mut self,
        lan_cidr: Option<IpNet>,
        lan_gw_ip: Option<Ipv4Addr>,
        admin_v4: Vec<IpNet>,
    ) {
        self.config.lan_cidr = lan_cidr;
        self.config.lan_gw_ip = lan_gw_ip;
        self.config.admin_v4 = admin_v4;
    }

    /// Returns the number of tracked client profiles (guaranteed `<= MAX_CLIENT_PROFILES`).
    #[inline]
    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// Manually quarantines a LAN IPv4 client (honored regardless of score; still obeys `NatDownstream`
    /// and LAN/gateway/admin scope protection, clamps `ttl` to `1 s ..= MAX_QUARANTINE_TTL`, and refuses
    /// untracked quarantines when all [`MAX_CLIENT_PROFILES`] slots already hold active quarantines).
    pub fn manual_quarantine(
        &mut self,
        now: Mono,
        ip: Ipv4Addr,
        ttl: Duration,
        reason: &str,
    ) -> Vec<ThreatAction> {
        let client = IpAddr::V4(ip);
        if self.config.lan_topology == LanTopology::NatDownstream || self.is_ignored_client(client) {
            return Vec::new();
        }
        let ttl = ttl.clamp(Duration::from_secs(1), MAX_QUARANTINE_TTL);
        let Some(profile) = self.ensure_client(now, client) else {
            return Vec::new();
        };
        profile.quarantined_until = Some(now.saturating_add(ttl));
        let mut actions = vec![ThreatAction::QuarantineClient {
            ip,
            ttl,
            reason: ThreatKind::ThreatIpHit,
        }];
        let bounded_reason = truncate_target(reason);
        self.emit_event(
            now,
            ThreatSeverity::Critical,
            ThreatKind::ThreatIpHit,
            Some(client),
            ip.to_string(),
            format!("manual quarantine: {bounded_reason}"),
            "quarantined",
            &mut actions,
        );
        actions
    }

    /// Manually releases a LAN IPv4 client from quarantine.
    pub fn manual_unquarantine(&mut self, ip: Ipv4Addr) -> Vec<ThreatAction> {
        if let Some(profile) = self.clients.get_mut(&IpAddr::V4(ip)) {
            profile.quarantined_until = None;
            profile.score = 0;
            profile.has_verified_hit = false;
        }
        vec![ThreatAction::UnquarantineClient { ip }]
    }

    /// Returns recent security threat events (newest first), filtered by severity and optional client IP.
    pub fn recent_events(
        &self,
        min_severity: ThreatSeverity,
        client_filter: Option<IpAddr>,
        limit: usize,
    ) -> Vec<ThreatEvent> {
        let cap = limit.clamp(1, 256);
        self.events
            .iter()
            .rev()
            .filter(|ev| ev.severity >= min_severity)
            .filter(|ev| client_filter.is_none_or(|want| ev.client_ip == Some(want)))
            .take(cap)
            .cloned()
            .collect()
    }

    /// Returns observed LAN client profiles sorted by descending threat score then IP.
    pub fn clients_snapshot(&self, now: Mono, limit: usize) -> Vec<ClientSnapshot> {
        let cap = limit.clamp(1, 256);
        let mut rows: Vec<ClientSnapshot> = self
            .clients
            .iter()
            .map(|(&ip, p)| {
                let rem = match p.quarantined_until {
                    Some(until) => until.since(now).as_secs(),
                    None => 0,
                };
                ClientSnapshot {
                    ip,
                    mac: p.mac,
                    threat_score: p.score,
                    threat_hits: p.threat_hits,
                    dns_queries: p.dns_queries,
                    ads_blocked: p.ads_blocked,
                    quarantined: rem > 0,
                    quarantine_remaining_s: rem,
                }
            })
            .collect();
        rows.sort_by(|a, b| {
            b.quarantined
                .cmp(&a.quarantined)
                .then_with(|| b.threat_score.cmp(&a.threat_score))
                .then_with(|| a.ip.cmp(&b.ip))
        });
        rows.truncate(cap);
        rows
    }

    /// Returns aggregate Edge DNS & ad-blocking statistics (cleanly separated from threat alerts).
    pub fn dns_stats(&self) -> EdgeDnsStats {
        let mut top: Vec<(String, u64)> = self.top_ad_domains.iter().map(|(k, &v)| (k.clone(), v)).collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top.truncate(20);
        EdgeDnsStats {
            total_queries: self.total_dns_queries,
            ads_blocked: self.ads_blocked,
            threats_blocked: self.threats_blocked,
            cname_cloaks_blocked: self.cname_cloaks_blocked,
            rebinding_blocked: self.rebinding_blocked,
            top_blocked_ads: top,
        }
    }

    /// Returns closed-cardinality cumulative event counts indexed by `[Info, Low, Medium, High, Critical]`.
    #[inline]
    pub const fn severity_counts(&self) -> [u64; 5] {
        self.severity_counts
    }

    /// Returns total currently quarantined clients.
    pub fn active_quarantine_count(&self, now: Mono) -> usize {
        self.clients
            .values()
            .filter(|p| p.quarantined_until.is_some_and(|u| u > now))
            .count()
    }

    fn handle_tick(&mut self, now: Mono, actions: &mut Vec<ThreatAction>) {
        let halflife = self.config.score_halflife;
        for (&ip, profile) in &mut self.clients {
            profile.decay(now, halflife);
            if let Some(until) = profile.quarantined_until
                && now >= until
            {
                profile.quarantined_until = None;
                if let IpAddr::V4(v4) = ip {
                    actions.push(ThreatAction::UnquarantineClient { ip: v4 });
                }
            }
        }
    }

    fn handle_dns_query(
        &mut self,
        now: Mono,
        client: IpAddr,
        qname: &str,
        qtype: u16,
        verdict: DnsVerdict,
        actions: &mut Vec<ThreatAction>,
    ) {
        if self.is_ignored_client(client) {
            return;
        }
        self.total_dns_queries = self.total_dns_queries.saturating_add(1);
        if let Some(profile) = self.ensure_client(now, client) {
            profile.dns_queries = profile.dns_queries.saturating_add(1);
        }

        match verdict {
            DnsVerdict::BlockAd { .. } => {
                self.ads_blocked = self.ads_blocked.saturating_add(1);
                if let Some(profile) = self.clients.get_mut(&client) {
                    profile.ads_blocked = profile.ads_blocked.saturating_add(1);
                }
                self.record_top_ad(qname);
            }
            DnsVerdict::BlockThreat { category } => {
                self.threats_blocked = self.threats_blocked.saturating_add(1);
                let (kind, weight, sev) = if category.intersects(CategoryBits::C2) {
                    (ThreatKind::C2Domain, 40, ThreatSeverity::High)
                } else if category.intersects(CategoryBits::PHISHING) {
                    (ThreatKind::PhishingDomain, 30, ThreatSeverity::High)
                } else if category.intersects(CategoryBits::CRYPTOMINER) {
                    (ThreatKind::CryptominerDomain, 25, ThreatSeverity::Medium)
                } else {
                    (ThreatKind::MalwareDomain, 30, ThreatSeverity::High)
                };
                // Unverified UDP/53 queries must never trigger auto-quarantine alone (`CORE-05`).
                self.score_and_emit(
                    now,
                    client,
                    None,
                    false,
                    weight,
                    sev,
                    kind,
                    truncate_target(qname),
                    format!("blocked {category} domain {qname}"),
                    "blocked",
                    actions,
                );
            }
            DnsVerdict::Allow => {
                self.check_dns_tunnel(now, client, qname, qtype, actions);
                self.check_beacon(now, client, qname, actions);
            }
            DnsVerdict::BlockDohCanary => {}
        }
    }

    fn handle_dns_response(
        &mut self,
        now: Mono,
        client: IpAddr,
        qname: &str,
        _qtype: u16,
        inspection: ResponseInspection,
        actions: &mut Vec<ThreatAction>,
    ) {
        if self.is_ignored_client(client) {
            return;
        }
        match inspection {
            ResponseInspection::Clean { rcode, .. } => {
                if rcode == RCODE_NXDOMAIN && is_dga_candidate(qname) {
                    self.record_dga_nxdomain(now, client, qname, actions);
                }
            }
            ResponseInspection::CnameCloakBlocked {
                cname_target,
                category,
                is_security,
            } => {
                self.cname_cloaks_blocked = self.cname_cloaks_blocked.saturating_add(1);
                if is_security {
                    self.threats_blocked = self.threats_blocked.saturating_add(1);
                    self.score_and_emit(
                        now,
                        client,
                        None,
                        false,
                        35,
                        ThreatSeverity::High,
                        ThreatKind::CnameCloakThreat,
                        truncate_target(&cname_target),
                        format!("CNAME cloak {qname} -> {cname_target} ({category})"),
                        "blocked",
                        actions,
                    );
                } else {
                    self.ads_blocked = self.ads_blocked.saturating_add(1);
                    if let Some(p) = self.clients.get_mut(&client) {
                        p.ads_blocked = p.ads_blocked.saturating_add(1);
                    }
                    self.record_top_ad(&cname_target);
                }
            }
            ResponseInspection::DnsRebinding { offending_ip } => {
                self.rebinding_blocked = self.rebinding_blocked.saturating_add(1);
                self.score_and_emit(
                    now,
                    client,
                    None,
                    false,
                    30,
                    ThreatSeverity::High,
                    ThreatKind::DnsRebinding,
                    truncate_target(qname),
                    format!("DNS rebinding blocked: {qname} resolved to internal {offending_ip}"),
                    "blocked",
                    actions,
                );
            }
        }
    }

    fn handle_kernel(
        &mut self,
        now: Mono,
        signal: EdgeKernelSignal,
        src: IpAddr,
        dst: IpAddr,
        dst_port: u16,
        actions: &mut Vec<ThreatAction>,
    ) {
        match signal {
            EdgeKernelSignal::WanDrop => {
                self.emit_event(
                    now,
                    ThreatSeverity::Info,
                    ThreatKind::WanInboundProbe,
                    Some(src),
                    format!("{dst}:{dst_port}"),
                    format!("dropped unsolicited WAN packet from {src} to port {dst_port}"),
                    "blocked",
                    actions,
                );
            }
            EdgeKernelSignal::ThreatIpHit => {
                if self.is_ignored_client(src) {
                    return;
                }
                self.score_and_emit(
                    now,
                    src,
                    Some(dst),
                    true,
                    40,
                    ThreatSeverity::High,
                    ThreatKind::ThreatIpHit,
                    format!("{dst}:{dst_port}"),
                    format!("LAN client {src} contacted known threat IP {dst}:{dst_port}"),
                    "blocked",
                    actions,
                );
            }
            EdgeKernelSignal::QuarantineHit => {
                self.emit_event(
                    now,
                    ThreatSeverity::Medium,
                    ThreatKind::ThreatIpHit,
                    Some(src),
                    format!("{dst}:{dst_port}"),
                    format!("quarantined client {src} attempted egress to {dst}:{dst_port}"),
                    "quarantined",
                    actions,
                );
            }
            EdgeKernelSignal::EgressDrop => {
                if self.is_ignored_client(src) {
                    return;
                }
                // Pass `remote_dst: None` so `NatDownstream` NEVER blackholes an arbitrary public IP
                // across all ports (443/53/51821) just because a device probed port 25/445 (`CORE-05`).
                self.score_and_emit(
                    now,
                    src,
                    None,
                    true,
                    10,
                    ThreatSeverity::Medium,
                    ThreatKind::EgressHygiene,
                    format!("{dst}:{dst_port}"),
                    format!("blocked restricted egress from {src} to {dst}:{dst_port}"),
                    "blocked",
                    actions,
                );
            }
            EdgeKernelSignal::PortScanTrip => {
                if self.is_ignored_client(src) {
                    return;
                }
                // Do not blackhole an arbitrary scan target IP in `NatDownstream` mode (`CORE-05`).
                self.score_and_emit(
                    now,
                    src,
                    None,
                    true,
                    20,
                    ThreatSeverity::High,
                    ThreatKind::LanPortScan,
                    format!("{dst}:{dst_port}"),
                    format!("outbound port-scan / connection burst detected from {src}"),
                    "alerted",
                    actions,
                );
            }
            EdgeKernelSignal::KillSwitchReject => {
                self.emit_event(
                    now,
                    ThreatSeverity::Low,
                    ThreatKind::KillSwitchBlock,
                    Some(src),
                    format!("{dst}:{dst_port}"),
                    format!("fail-closed kill switch blocked LAN->WAN from {src} to {dst}:{dst_port}"),
                    "blocked",
                    actions,
                );
            }
        }
    }

    fn handle_lan_device(&mut self, now: Mono, ip: IpAddr, mac: [u8; 6], actions: &mut Vec<ThreatAction>) {
        if self.is_ignored_client(ip) {
            return;
        }
        let is_new = self
            .clients
            .get(&ip)
            .is_none_or(|p| p.mac.is_none_or(|old| old != mac));
        let Some(profile) = self.ensure_client(now, ip) else {
            return;
        };
        profile.mac = Some(mac);
        if is_new && self.config.lan_topology == LanTopology::Bridge {
            let [m0, m1, m2, m3, m4, m5] = mac;
            let mac_str = format!("{m0:02x}:{m1:02x}:{m2:02x}:{m3:02x}:{m4:02x}:{m5:02x}");
            self.emit_event(
                now,
                ThreatSeverity::Low,
                ThreatKind::NewLanDevice,
                Some(ip),
                mac_str.clone(),
                format!("new LAN device observed: {ip} ({mac_str})"),
                "alerted",
                actions,
            );
        }
    }

    fn record_dga_nxdomain(
        &mut self,
        now: Mono,
        client: IpAddr,
        qname: &str,
        actions: &mut Vec<ThreatAction>,
    ) {
        let trigger = {
            let Some(profile) = self.ensure_client(now, client) else {
                return;
            };
            if now.since(profile.dga_window_start) >= ANOMALY_WINDOW {
                profile.dga_window_start = now;
                profile.dga_nxdomains = 0;
                profile.dga_alerted = false;
            }
            profile.dga_nxdomains = profile.dga_nxdomains.saturating_add(1);
            if profile.dga_nxdomains >= DGA_BURST_THRESHOLD && !profile.dga_alerted {
                profile.dga_alerted = true;
                true
            } else {
                false
            }
        };
        if trigger {
            self.score_and_emit(
                now,
                client,
                None,
                false,
                25,
                ThreatSeverity::High,
                ThreatKind::SuspectedDga,
                truncate_target(qname),
                format!(
                    "suspected DGA: >= {DGA_BURST_THRESHOLD} high-entropy NXDOMAINs in 60s (sample {qname})"
                ),
                "alerted",
                actions,
            );
        }
    }

    fn check_dns_tunnel(
        &mut self,
        now: Mono,
        client: IpAddr,
        qname: &str,
        qtype: u16,
        actions: &mut Vec<ThreatAction>,
    ) {
        let Some(base) = base_domain(qname) else {
            return;
        };
        if qname.len() <= base.len().saturating_add(1) {
            return;
        }
        let trigger = {
            let Some(profile) = self.ensure_client(now, client) else {
                return;
            };
            if !profile.tunnel_sketches.contains_key(base)
                && profile.tunnel_sketches.len() >= MAX_TUNNEL_DOMAINS_PER_CLIENT
                && let Some(oldest) = profile
                    .tunnel_sketches
                    .iter()
                    .min_by_key(|(_, s)| s.window_start)
                    .map(|(k, _)| k.clone())
            {
                profile.tunnel_sketches.remove(&oldest);
            }
            let sketch = profile
                .tunnel_sketches
                .entry(base.to_owned())
                .or_insert_with(|| TunnelSketch {
                    window_start: now,
                    subdomains: BTreeSet::new(),
                    len_sum: 0,
                    query_count: 0,
                    txt_count: 0,
                    alerted: false,
                });
            if now.since(sketch.window_start) >= ANOMALY_WINDOW {
                sketch.window_start = now;
                sketch.subdomains.clear();
                sketch.len_sum = 0;
                sketch.query_count = 0;
                sketch.txt_count = 0;
                sketch.alerted = false;
            }
            if sketch.subdomains.len() < MAX_SUBDOMAIN_SKETCH {
                sketch.subdomains.insert(fnv1a_64(qname.as_bytes()));
            }
            sketch.len_sum = sketch.len_sum.saturating_add(qname.len());
            sketch.query_count = sketch.query_count.saturating_add(1);
            if qtype == QTYPE_TXT {
                sketch.txt_count = sketch.txt_count.saturating_add(1);
            }
            let mean_len = sketch
                .len_sum
                .checked_div(usize::from(sketch.query_count))
                .unwrap_or(0);
            let hit = (sketch.subdomains.len() >= DNS_TUNNEL_SUBDOMAIN_THRESHOLD
                && mean_len >= DNS_TUNNEL_MEAN_LEN_MIN)
                || sketch.txt_count >= DNS_TUNNEL_TXT_THRESHOLD;
            if hit && !sketch.alerted {
                sketch.alerted = true;
                true
            } else {
                false
            }
        };
        if trigger {
            self.score_and_emit(
                now,
                client,
                None,
                false,
                25,
                ThreatSeverity::High,
                ThreatKind::SuspectedDnsTunnel,
                truncate_target(base),
                format!("suspected DNS tunneling to {base} from {client}"),
                "alerted",
                actions,
            );
        }
    }

    fn check_beacon(&mut self, now: Mono, client: IpAddr, qname: &str, actions: &mut Vec<ThreatAction>) {
        let Some(base) = base_domain(qname) else {
            return;
        };
        let key = (client, base.to_owned());
        if !self.beacons.contains_key(&key)
            && self.beacons.len() >= MAX_BEACON_TRACKERS
            && let Some(evict_key) = self
                .beacons
                .iter()
                .min_by_key(|&(k, b)| (b.samples.back().copied().unwrap_or(Mono::ZERO), k))
                .map(|(k, _)| k.clone())
        {
            self.beacons.remove(&evict_key);
        }
        let fired = self
            .beacons
            .entry(key)
            .or_insert_with(BeaconTracker::new)
            .record(now);
        if fired {
            self.score_and_emit(
                now,
                client,
                None,
                false,
                20,
                ThreatSeverity::Medium,
                ThreatKind::SuspectedBeacon,
                truncate_target(base),
                format!("periodic C2-style beaconing detected from {client} to {base}"),
                "alerted",
                actions,
            );
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal correlation helper combining score + event emission"
    )]
    fn score_and_emit(
        &mut self,
        now: Mono,
        client: IpAddr,
        remote_dst: Option<IpAddr>,
        source_verified: bool,
        weight: u32,
        severity: ThreatSeverity,
        kind: ThreatKind,
        target: String,
        detail: String,
        action: &'static str,
        actions: &mut Vec<ThreatAction>,
    ) {
        let halflife = self.config.score_halflife;
        let threshold = self.config.quarantine_threshold;
        let enforce = self.config.mode == EdgeMode::Enforce;
        let topology = self.config.lan_topology;
        let qttl = self.config.quarantine_ttl;

        let crossed = if let Some(profile) = self.ensure_client(now, client) {
            profile.decay(now, halflife);
            profile.score = profile.score.saturating_add(weight);
            profile.threat_hits = profile.threat_hits.saturating_add(1);
            if source_verified {
                profile.has_verified_hit = true;
            }
            match topology {
                LanTopology::Bridge => {
                    let already_quarantined = profile.quarantined_until.is_some_and(|u| u > now);
                    if enforce
                        && profile.score >= threshold
                        && profile.has_verified_hit
                        && !already_quarantined
                    {
                        profile.quarantined_until = Some(now.saturating_add(qttl));
                        true
                    } else {
                        false
                    }
                }
                LanTopology::NatDownstream => {
                    let on_cooldown = profile.nat_alert_until.is_some_and(|u| u > now);
                    if enforce && profile.score >= threshold && profile.has_verified_hit && !on_cooldown {
                        profile.nat_alert_until = Some(now.saturating_add(DEFAULT_TEMP_DST_BLOCK_TTL));
                        true
                    } else {
                        false
                    }
                }
            }
        } else {
            false
        };

        self.emit_event(
            now,
            severity,
            kind,
            Some(client),
            target.clone(),
            detail,
            action,
            actions,
        );

        if crossed {
            match topology {
                LanTopology::Bridge => {
                    if let IpAddr::V4(v4) = client {
                        actions.push(ThreatAction::QuarantineClient {
                            ip: v4,
                            ttl: qttl,
                            reason: kind,
                        });
                        self.emit_event(
                            now,
                            ThreatSeverity::Critical,
                            kind,
                            Some(client),
                            target,
                            format!(
                                "auto-quarantined LAN client {v4} for {}s (score >= {threshold})",
                                qttl.as_secs()
                            ),
                            "quarantined",
                            actions,
                        );
                    }
                }
                LanTopology::NatDownstream => {
                    // Self-DoS guard: NEVER quarantine Eero's NAT IP! Only block confirmed `ThreatIpHit`
                    // destinations that are NOT protected infrastructure (Coordinator/Relay/DNS) (`CORE-05`).
                    if kind == ThreatKind::ThreatIpHit
                        && let Some(dst_ip) = remote_dst
                        && !self.is_protected_destination(dst_ip)
                    {
                        actions.push(ThreatAction::TempBlockDestination {
                            ip: dst_ip,
                            ttl: DEFAULT_TEMP_DST_BLOCK_TTL,
                            reason: kind,
                        });
                    }
                    self.emit_event(
                        now,
                        ThreatSeverity::Critical,
                        kind,
                        Some(client),
                        target,
                        String::from(
                            "critical threat score behind Eero Router Mode NAT \
                             (IP quarantine skipped to protect home Wi-Fi)",
                        ),
                        "alerted",
                        actions,
                    );
                }
            }
        }
    }

    fn is_ignored_client(&self, ip: IpAddr) -> bool {
        let canonical = canonicalize_ip(ip);
        if self
            .config
            .lan_gw_ip
            .is_some_and(|gw| canonical == IpAddr::V4(gw))
        {
            return true;
        }
        if self.config.admin_v4.iter().any(|net| net.contains(canonical)) {
            return true;
        }
        if matches!(canonical, IpAddr::V4(_))
            && self.config.lan_cidr.is_some_and(|cidr| !cidr.contains(canonical))
        {
            return true;
        }
        false
    }

    fn is_protected_destination(&self, ip: IpAddr) -> bool {
        let canonical = canonicalize_ip(ip);
        if self
            .config
            .lan_gw_ip
            .is_some_and(|gw| canonical == IpAddr::V4(gw))
        {
            return true;
        }
        self.config
            .protected_destinations
            .iter()
            .any(|&p| canonicalize_ip(p) == canonical)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal event constructor for bounded ring + audit"
    )]
    fn emit_event(
        &mut self,
        at: Mono,
        severity: ThreatSeverity,
        kind: ThreatKind,
        client_ip: Option<IpAddr>,
        target: String,
        detail: String,
        action: &'static str,
        actions: &mut Vec<ThreatAction>,
    ) {
        let sev_idx = match severity {
            ThreatSeverity::Info => 0,
            ThreatSeverity::Low => 1,
            ThreatSeverity::Medium => 2,
            ThreatSeverity::High => 3,
            ThreatSeverity::Critical => 4,
        };
        if let Some(slot) = self.severity_counts.get_mut(sev_idx) {
            *slot = slot.saturating_add(1);
        }
        let ev = ThreatEvent {
            at,
            severity,
            kind,
            client_ip,
            target,
            detail,
            action,
        };
        if self.events.len() >= MAX_THREAT_EVENTS {
            let _ = self.events.pop_front();
        }
        self.events.push_back(ev.clone());
        actions.push(ThreatAction::RecordAudit(ev));
    }

    /// Returns a mutable reference to `ip`'s profile, hard-capped at [`MAX_CLIENT_PROFILES`] (`512`).
    /// When all `512` slots hold actively quarantined clients, refuses insertion and returns `None`
    /// (`CORE-05`).
    fn ensure_client(&mut self, now: Mono, ip: IpAddr) -> Option<&mut ClientProfile> {
        if !self.clients.contains_key(&ip) {
            if self.clients.len() >= MAX_CLIENT_PROFILES {
                let evict_ip = self
                    .clients
                    .iter()
                    .filter(|(_, p)| p.quarantined_until.is_none_or(|u| u <= now))
                    .min_by_key(|(_, p)| p.last_seen)
                    .map(|(&k, _)| k)?;
                self.clients.remove(&evict_ip);
            }
            self.clients.insert(ip, ClientProfile::new(now));
        }
        let entry = self.clients.get_mut(&ip)?;
        entry.last_seen = now;
        Some(entry)
    }

    fn record_top_ad(&mut self, domain: &str) {
        let key = truncate_target(domain);
        if let Some(cnt) = self.top_ad_domains.get_mut(&key) {
            *cnt = cnt.saturating_add(1);
            return;
        }
        if self.top_ad_domains.len() >= MAX_TOP_AD_DOMAINS
            && let Some(min_key) = self
                .top_ad_domains
                .iter()
                .min_by_key(|(_, v)| *v)
                .map(|(k, _)| k.clone())
        {
            self.top_ad_domains.remove(&min_key);
        }
        self.top_ad_domains.insert(key, 1);
    }
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
    }
}

fn truncate_target(s: &str) -> String {
    s.chars().take(128).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge_dns::QTYPE_A;

    fn t(secs: u64) -> Mono {
        Mono::from_millis(secs * 1000)
    }

    #[test]
    fn ad_blocks_never_spam_threat_events_while_c2_triggers_quarantine_in_bridge_mode() {
        let mut mon = ThreatMonitor::new(ThreatMonitorConfig::default());
        let client = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 42));

        // 100 ad blocks produce zero threat events and zero quarantines.
        for i in 0..100_u64 {
            let acts = mon.step(
                t(i),
                ThreatInput::DnsQuery {
                    client,
                    qname: String::from("pixel.ads.example"),
                    qtype: QTYPE_A,
                    verdict: DnsVerdict::BlockAd {
                        category: CategoryBits::ADS,
                    },
                },
            );
            assert!(
                acts.is_empty(),
                "ad block must not generate threat alerts: {acts:?}"
            );
        }
        assert_eq!(mon.dns_stats().ads_blocked, 100);
        assert_eq!(mon.recent_events(ThreatSeverity::Info, None, 10), []);

        // Two unverified UDP/53 C2 hits alert and block domains, but NEVER auto-quarantine alone (`CORE-05`).
        let acts1 = mon.step(
            t(200),
            ThreatInput::DnsQuery {
                client,
                qname: String::from("a.evil-c2.example"),
                qtype: QTYPE_A,
                verdict: DnsVerdict::BlockThreat {
                    category: CategoryBits::C2,
                },
            },
        );
        assert!(
            !acts1
                .iter()
                .any(|a| matches!(a, ThreatAction::QuarantineClient { .. }))
        );
        let acts2 = mon.step(
            t(205),
            ThreatInput::DnsQuery {
                client,
                qname: String::from("b.evil-c2.example"),
                qtype: QTYPE_A,
                verdict: DnsVerdict::BlockThreat {
                    category: CategoryBits::C2,
                },
            },
        );
        assert!(
            !acts2
                .iter()
                .any(|a| matches!(a, ThreatAction::QuarantineClient { .. })),
            "unverified UDP/53 queries alone must never auto-quarantine a LAN client"
        );
        // Once a verified kernel signal arrives (score already >= 80), Bridge Mode auto-quarantines.
        let acts3 = mon.step(
            t(210),
            ThreatInput::Kernel {
                signal: EdgeKernelSignal::ThreatIpHit,
                src: client,
                dst: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
                dst_port: 443,
            },
        );
        assert!(acts3.iter().any(|a| matches!(
            a,
            ThreatAction::QuarantineClient {
                ip,
                reason: ThreatKind::ThreatIpHit,
                ..
            } if *ip == Ipv4Addr::new(192, 168, 50, 42)
        )));
    }

    #[test]
    fn hard_caps_clients_at_512_protects_scope_and_never_tempblocks_on_egress_drop() {
        let lan_cidr = IpNet::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 16).unwrap();
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let admin = IpNet::from(Ipv4Addr::new(10, 0, 0, 10));
        let protected_coord = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let mut mon = ThreatMonitor::new(ThreatMonitorConfig {
            lan_cidr: Some(lan_cidr),
            lan_gw_ip: Some(gw),
            admin_v4: vec![admin],
            protected_destinations: vec![protected_coord],
            ..Default::default()
        });

        // Out-of-LAN, gateway, and admin IPs are ignored for profiling and quarantine.
        for ignored in [
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
            IpAddr::V4(gw),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
        ] {
            for i in 0..3_u64 {
                let acts = mon.step(
                    t(i),
                    ThreatInput::Kernel {
                        signal: EdgeKernelSignal::ThreatIpHit,
                        src: ignored,
                        dst: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
                        dst_port: 443,
                    },
                );
                assert!(
                    acts.is_empty(),
                    "ignored client {ignored} must produce no actions: {acts:?}"
                );
            }
        }
        assert_eq!(mon.client_count(), 0);

        // Fill all 512 slots with actively quarantined clients; further clients MUST NOT grow the map
        // or emit untracked `QuarantineClient` actions.
        for idx in 0..600_u16 {
            let ip = Ipv4Addr::new(
                10,
                0,
                u8::try_from((idx / 250) + 1).unwrap(),
                u8::try_from((idx % 250) + 1).unwrap(),
            );
            let acts = mon.manual_quarantine(t(100), ip, Duration::from_hours(1), "test");
            if usize::from(idx) < MAX_CLIENT_PROFILES {
                assert!(
                    acts.iter()
                        .any(|a| matches!(a, ThreatAction::QuarantineClient { .. }))
                );
            } else {
                assert_eq!(
                    acts,
                    [],
                    "table-full manual quarantine must not emit untracked action"
                );
            }
        }
        assert_eq!(mon.client_count(), MAX_CLIENT_PROFILES);

        // NatDownstream: EgressDrop NEVER emits TempBlockDestination, and protected Coordinator IP
        // NEVER gets TempBlockDestination even on ThreatIpHit.
        let mut nat_mon = ThreatMonitor::new(ThreatMonitorConfig {
            lan_topology: LanTopology::NatDownstream,
            protected_destinations: vec![protected_coord],
            ..Default::default()
        });
        let nat_ip = IpAddr::V4(Ipv4Addr::new(172, 16, 87, 2));
        for i in 0..10_u64 {
            let acts = nat_mon.step(
                t(i),
                ThreatInput::Kernel {
                    signal: EdgeKernelSignal::EgressDrop,
                    src: nat_ip,
                    dst: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
                    dst_port: 445,
                },
            );
            assert!(
                !acts
                    .iter()
                    .any(|a| matches!(a, ThreatAction::TempBlockDestination { .. })),
                "EgressDrop must never emit TempBlockDestination: {acts:?}"
            );
        }
        let mut nat_mon2 = ThreatMonitor::new(ThreatMonitorConfig {
            lan_topology: LanTopology::NatDownstream,
            protected_destinations: vec![protected_coord],
            ..Default::default()
        });
        for i in 0..3_u64 {
            let acts = nat_mon2.step(
                t(i),
                ThreatInput::Kernel {
                    signal: EdgeKernelSignal::ThreatIpHit,
                    src: nat_ip,
                    dst: protected_coord,
                    dst_port: 443,
                },
            );
            assert!(
                !acts
                    .iter()
                    .any(|a| matches!(a, ThreatAction::TempBlockDestination { .. })),
                "protected infrastructure IP must never be TempBlockDestination'd: {acts:?}"
            );
        }
    }

    #[test]
    fn nat_downstream_never_quarantines_eero_nat_ip() {
        let cfg = ThreatMonitorConfig {
            lan_topology: LanTopology::NatDownstream,
            ..Default::default()
        };
        let mut mon = ThreatMonitor::new(cfg);
        let eero = IpAddr::V4(Ipv4Addr::new(172, 16, 87, 2));
        let c2_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));

        for i in 0..3_u64 {
            let acts = mon.step(
                t(i),
                ThreatInput::Kernel {
                    signal: EdgeKernelSignal::ThreatIpHit,
                    src: eero,
                    dst: c2_ip,
                    dst_port: 443,
                },
            );
            assert!(
                !acts
                    .iter()
                    .any(|a| matches!(a, ThreatAction::QuarantineClient { .. })),
                "Eero Router Mode must NEVER emit QuarantineClient"
            );
            if i == 1 {
                assert!(acts.iter().any(|a| matches!(
                    a,
                    ThreatAction::TempBlockDestination { ip, .. } if *ip == c2_ip
                )));
            }
        }
    }

    #[test]
    fn detects_dga_burst_and_periodic_beaconing() {
        let mut mon = ThreatMonitor::new(ThreatMonitorConfig::default());
        let client = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 77));

        // 25 high-entropy NXDOMAINs in 30s -> SuspectedDga.
        let mut saw_dga = false;
        for i in 0..25_u64 {
            let acts = mon.step(
                t(10 + i),
                ThreatInput::DnsResponse {
                    client,
                    qname: format!("x9k2m7q4v8p{i:02}z5w3.example"),
                    qtype: QTYPE_A,
                    inspection: ResponseInspection::Clean {
                        rcode: RCODE_NXDOMAIN,
                        answers: 0,
                    },
                },
            );
            if acts.iter().any(|a| {
                matches!(
                    a,
                    ThreatAction::RecordAudit(ThreatEvent {
                        kind: ThreatKind::SuspectedDga,
                        ..
                    })
                )
            }) {
                saw_dga = true;
            }
        }
        assert!(
            saw_dga,
            "expected SuspectedDga alert after 25 high-entropy NXDOMAINs"
        );

        // 8 periodic check-ins every 30s -> SuspectedBeacon.
        let mut saw_beacon = false;
        for i in 0..8_u64 {
            let acts = mon.step(
                t(1000 + i * 30),
                ThreatInput::DnsQuery {
                    client,
                    qname: String::from("c2.periodic.example"),
                    qtype: QTYPE_A,
                    verdict: DnsVerdict::Allow,
                },
            );
            if acts.iter().any(|a| {
                matches!(
                    a,
                    ThreatAction::RecordAudit(ThreatEvent {
                        kind: ThreatKind::SuspectedBeacon,
                        ..
                    })
                )
            }) {
                saw_beacon = true;
            }
        }
        assert!(
            saw_beacon,
            "expected SuspectedBeacon alert after 8 periodic check-ins"
        );
    }

    #[test]
    fn manual_quarantine_respects_nat_downstream_scope_and_clamps_ttl() {
        let mut nat_mon = ThreatMonitor::new(ThreatMonitorConfig {
            lan_topology: LanTopology::NatDownstream,
            ..Default::default()
        });
        assert_eq!(
            nat_mon.manual_quarantine(
                t(10),
                Ipv4Addr::new(172, 16, 87, 2),
                Duration::from_mins(10),
                "operator"
            ),
            []
        );

        let lan_cidr = IpNet::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 16).unwrap();
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let admin = Ipv4Addr::new(10, 0, 0, 10);
        let mut mon = ThreatMonitor::new(ThreatMonitorConfig {
            lan_cidr: Some(lan_cidr),
            lan_gw_ip: Some(gw),
            admin_v4: vec![IpNet::from(admin)],
            ..Default::default()
        });
        for protected in [gw, admin, Ipv4Addr::new(198, 51, 100, 9)] {
            assert_eq!(
                mon.manual_quarantine(t(10), protected, Duration::from_mins(10), "operator"),
                []
            );
        }

        let min_acts = mon.manual_quarantine(t(10), Ipv4Addr::new(10, 0, 1, 5), Duration::ZERO, "zero");
        assert!(min_acts.contains(&ThreatAction::QuarantineClient {
            ip: Ipv4Addr::new(10, 0, 1, 5),
            ttl: Duration::from_secs(1),
            reason: ThreatKind::ThreatIpHit,
        }));

        let max_acts = mon.manual_quarantine(
            t(10),
            Ipv4Addr::new(10, 0, 1, 6),
            Duration::from_hours(72),
            "oversized",
        );
        assert!(max_acts.contains(&ThreatAction::QuarantineClient {
            ip: Ipv4Addr::new(10, 0, 1, 6),
            ttl: MAX_QUARANTINE_TTL,
            reason: ThreatKind::ThreatIpHit,
        }));
    }

    #[test]
    fn beacon_tracker_evicts_stalest_entry_not_lowest_ip() {
        let mut mon = ThreatMonitor::new(ThreatMonitorConfig::default());
        // Lowest-IP LAN client starts periodic C2 beaconing.
        let low_client = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let high_client = IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1));

        // Seed 1020 stale one-shot queries from a higher IP at t = 10s.
        for idx in 0..1020_u16 {
            let _ = mon.step(
                t(10),
                ThreatInput::DnsQuery {
                    client: high_client,
                    qname: format!("stale-{idx}.noise.example"),
                    qtype: QTYPE_A,
                    verdict: DnsVerdict::Allow,
                },
            );
        }

        // Low-IP client sends 4 periodic beacons at t = 100, 130, 160, 190s.
        for step_idx in 0..4_u64 {
            let _ = mon.step(
                t(100 + step_idx * 30),
                ThreatInput::DnsQuery {
                    client: low_client,
                    qname: String::from("checkin.c2-low.example"),
                    qtype: QTYPE_A,
                    verdict: DnsVerdict::Allow,
                },
            );
        }

        // Push 50 more distinct high-IP queries at t = 195s, forcing > 45 tracker evictions.
        // Stalest-sample eviction removes the t = 10s noise entries and preserves `low_client`!
        for idx in 1020..1070_u16 {
            let _ = mon.step(
                t(195),
                ThreatInput::DnsQuery {
                    client: high_client,
                    qname: format!("fresh-{idx}.noise.example"),
                    qtype: QTYPE_A,
                    verdict: DnsVerdict::Allow,
                },
            );
        }

        // Remaining 4 periodic check-ins at t = 220, 250, 280, 310s must trigger `SuspectedBeacon`.
        let mut saw_beacon = false;
        for step_idx in 4..8_u64 {
            let acts = mon.step(
                t(100 + step_idx * 30),
                ThreatInput::DnsQuery {
                    client: low_client,
                    qname: String::from("checkin.c2-low.example"),
                    qtype: QTYPE_A,
                    verdict: DnsVerdict::Allow,
                },
            );
            if acts.iter().any(|a| {
                matches!(
                    a,
                    ThreatAction::RecordAudit(ThreatEvent {
                        kind: ThreatKind::SuspectedBeacon,
                        ..
                    })
                )
            }) {
                saw_beacon = true;
            }
        }
        assert!(
            saw_beacon,
            "lowest-IP active beacon tracker must not be evicted ahead of stale noise entries"
        );
    }
}
