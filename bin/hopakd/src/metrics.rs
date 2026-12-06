//! The agent's measurements of its own work (DESIGN.md section 15.5, decision-log row 137): how often each
//! step of the control plane ran and how long it took, and a few counts, for `hopak status --json`,
//! `hopak metrics` (Prometheus' text format) and the dashboard's Performance tab.
//!
//! Nothing leaves the host: the numbers are a part of the status document on the agent's root-only socket,
//! and only what asks for the status reads them. Names are fixed and labels are closed sets (the device),
//! so no name, address or key of a member or device appears in them.
//!
//! A [`Timing`] keeps a count, a sum, the last and the largest duration, and a histogram of 26 buckets whose
//! upper bounds are powers of two in microseconds, from 1 µs to 2^24 µs (about 16.8 s), then one for
//! anything longer. The durations are measured on Tokio's clock, so a simulation under paused time sees
//! the same numbers on every run.

use std::fmt::{self, Write as _};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::Instant;

use crate::devices::{Applied, Took};

/// How many bounded buckets a [`Timing`] has: 2^0 to 2^24 µs.
pub const BOUNDED: usize = 25;

/// The upper bounds of the bounded buckets, in microseconds; a last bucket holds anything longer.
pub fn bounds_us() -> [u64; BOUNDED] {
    std::array::from_fn(|power| 1_u64 << power)
}

/// The step a duration was measured for. The set is closed: a new step is a new variant, with its name in
/// [`Step::name`] and its words in [`Step::about`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// One rebuild: the netmap, both devices and the host, as `build_and_apply` does it.
    Apply,
    /// The netmap from the verified state.
    NetmapBuild,
    /// `hpk0` brought to the netmap: configure, read when needed, and the peer operations.
    MeshDevice,
    /// `hpk-gw0` brought to the netmap.
    GatewayDevice,
    /// The host adapter: addresses, routes, forwarding flags and the nftables table.
    Host,
    /// Signed objects verified and applied to the state, one batch.
    Take,
    /// The cache encoded and written, with its previous generation kept.
    CacheWrite,
    /// The status document, with fresh reads of both devices.
    Status,
    /// A `Hello` to the coordinator until its answer.
    CoordinatorHello,
    /// A request on the agent's socket, but `status`: from its arrival to its answer.
    LocalRequest,
    /// One UDP port defense kernel/cache update batch (`BanHandle`).
    DefenseApply,
}

impl Step {
    /// Every step, in the order the document lists them.
    pub const ALL: [Self; 11] = [
        Self::Apply,
        Self::NetmapBuild,
        Self::MeshDevice,
        Self::GatewayDevice,
        Self::Host,
        Self::Take,
        Self::CacheWrite,
        Self::Status,
        Self::CoordinatorHello,
        Self::LocalRequest,
        Self::DefenseApply,
    ];

    /// The step's name in the document and in Prometheus' text format.
    pub fn name(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::NetmapBuild => "netmap_build",
            Self::MeshDevice => "mesh_device",
            Self::GatewayDevice => "gateway_device",
            Self::Host => "host",
            Self::Take => "take",
            Self::CacheWrite => "cache_write",
            Self::Status => "status",
            Self::CoordinatorHello => "coordinator_hello",
            Self::LocalRequest => "local_request",
            Self::DefenseApply => "defense_apply",
        }
    }

    /// What the step is, in words a user reads.
    pub fn about(self) -> &'static str {
        match self {
            Self::Apply => "bring this computer to the roster (all of it)",
            Self::NetmapBuild => "work out the peers from the roster",
            Self::MeshDevice => "update the mesh interface hpk0",
            Self::GatewayDevice => "update the devices' interface hpk-gw0",
            Self::Host => "update addresses, routes and the firewall",
            Self::Take => "check and take signed changes",
            Self::CacheWrite => "save the roster to disk",
            Self::Status => "answer a status request",
            Self::CoordinatorHello => "round trip to the coordinator",
            Self::LocalRequest => "answer an admin command",
            Self::DefenseApply => "apply UDP defense updates to kernel sets",
        }
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|step| *step == self).unwrap_or(0)
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A count the agent keeps. The set is closed, as [`Step`]'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Count {
    /// Rebuilds whose devices or host were not brought to the netmap.
    ApplyFailed,
    /// Peer operations sent to the two devices.
    PeerOps,
    /// Rebuilds that changed something on the host.
    HostChanged,
    /// Cache writes that failed.
    CacheWriteFailed,
    /// Rosters and records that changed the state.
    ObjectsTaken,
}

impl Count {
    /// Every count, in the order the document lists them.
    pub const ALL: [Self; 5] = [
        Self::ApplyFailed,
        Self::PeerOps,
        Self::HostChanged,
        Self::CacheWriteFailed,
        Self::ObjectsTaken,
    ];

    /// The count's name in the document and in Prometheus' text format.
    pub fn name(self) -> &'static str {
        match self {
            Self::ApplyFailed => "apply_failed",
            Self::PeerOps => "peer_ops",
            Self::HostChanged => "host_changed",
            Self::CacheWriteFailed => "cache_write_failed",
            Self::ObjectsTaken => "objects_taken",
        }
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|count| *count == self).unwrap_or(0)
    }
}

/// The durations of one step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Timing {
    count: u64,
    sum_us: u64,
    max_us: u64,
    last_us: u64,
    /// One per bounded bucket, then the one for anything longer; not cumulative.
    buckets: [u64; BOUNDED + 1],
}

impl Timing {
    /// Adds one duration.
    pub fn record(&mut self, took: Duration) {
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        self.count = self.count.saturating_add(1);
        self.sum_us = self.sum_us.saturating_add(us);
        self.max_us = self.max_us.max(us);
        self.last_us = us;
        let bucket = bounds_us()
            .iter()
            .position(|bound| us <= *bound)
            .unwrap_or(BOUNDED);
        if let Some(slot) = self.buckets.get_mut(bucket) {
            *slot = slot.saturating_add(1);
        }
    }

    /// How many durations were recorded.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The upper bound, in microseconds, of the bucket that holds the `per_mille`th duration in order
    /// (500 for the median, 950 for the 95th percentile); `None` before any, and for the last bucket the
    /// largest duration seen.
    pub fn quantile_us(&self, per_mille: u64) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        // The rank of the duration asked for, from 1: the ceiling of count * per_mille / 1000.
        let rank = self
            .count
            .saturating_mul(per_mille.min(1000))
            .div_ceil(1000)
            .max(1);
        let mut seen = 0_u64;
        for (index, bucket) in self.buckets.iter().enumerate() {
            seen = seen.saturating_add(*bucket);
            if seen >= rank {
                return Some(bounds_us().get(index).copied().unwrap_or(self.max_us));
            }
        }
        Some(self.max_us)
    }

    fn to_json(&self) -> Value {
        json!({
            "count": self.count,
            "sum_us": self.sum_us,
            "max_us": self.max_us,
            "last_us": self.last_us,
            "p50_us": self.quantile_us(500),
            "p95_us": self.quantile_us(950),
            "buckets": self.buckets.to_vec(),
        })
    }
}

/// The agent's timings and counts since it started.
#[derive(Debug, Clone)]
pub struct Metrics {
    started: Instant,
    /// On the heap: about 2.4 KiB that would otherwise sit in the agent's future.
    timings: Box<[Timing; Step::ALL.len()]>,
    counts: [u64; Count::ALL.len()],
}

impl Metrics {
    /// Empty, from `started`.
    pub fn new(started: Instant) -> Self {
        Self {
            started,
            timings: Box::new(std::array::from_fn(|_| Timing::default())),
            counts: [0; Count::ALL.len()],
        }
    }

    /// Records that `step` took from `since` until now.
    pub fn since(&mut self, step: Step, since: Instant) {
        self.record(step, Instant::now().saturating_duration_since(since));
    }

    /// Records that `step` took `took`.
    pub fn record(&mut self, step: Step, took: Duration) {
        if let Some(timing) = self.timings.get_mut(step.index()) {
            timing.record(took);
        }
    }

    /// Adds `by` to `count`.
    pub fn add(&mut self, count: Count, by: u64) {
        if let Some(value) = self.counts.get_mut(count.index()) {
            *value = value.saturating_add(by);
        }
    }

    /// Records one apply of the devices: the parts that ran, as [`Devices::took`](crate::Devices::took)
    /// gives them, the whole rebuild from `started`, and what it did: its peer operations and whether the
    /// host changed, or, with no `applied`, a failure.
    pub(crate) fn apply(&mut self, started: Instant, took: Took, applied: Option<&Applied>) {
        for (step, took) in [
            (Step::MeshDevice, took.mesh),
            (Step::GatewayDevice, took.gateway),
            (Step::Host, took.host),
        ] {
            if let Some(took) = took {
                self.record(step, took);
            }
        }
        self.since(Step::Apply, started);
        match applied {
            Some(applied) => {
                let [mesh, gateway] = applied.ops;
                let ops = u64::try_from(mesh.saturating_add(gateway)).unwrap_or(u64::MAX);
                self.add(Count::PeerOps, ops);
                self.add(Count::HostChanged, u64::from(applied.host_changed));
            }
            None => self.add(Count::ApplyFailed, 1),
        }
    }

    /// The durations of `step`.
    pub fn timing(&self, step: Step) -> &Timing {
        static EMPTY: Timing = Timing {
            count: 0,
            sum_us: 0,
            max_us: 0,
            last_us: 0,
            buckets: [0; BOUNDED + 1],
        };
        self.timings.get(step.index()).unwrap_or(&EMPTY)
    }

    /// The value of `count`.
    pub fn count(&self, count: Count) -> u64 {
        self.counts.get(count.index()).copied().unwrap_or(0)
    }

    /// The `metrics` object of the status document.
    pub fn to_json(&self) -> Value {
        let timings: serde_json::Map<String, Value> = Step::ALL
            .iter()
            .map(|step| {
                let mut timing = self.timing(*step).to_json();
                if let Some(object) = timing.as_object_mut() {
                    object.insert("about".to_owned(), step.about().into());
                }
                (step.name().to_owned(), timing)
            })
            .collect();
        let counts: serde_json::Map<String, Value> = Count::ALL
            .iter()
            .map(|count| (count.name().to_owned(), self.count(*count).into()))
            .collect();
        json!({
            "uptime_s": Instant::now().saturating_duration_since(self.started).as_secs(),
            "bounds_us": bounds_us().to_vec(),
            "timings": timings,
            "counts": counts,
        })
    }
}

/// Cumulative UDP port defense packet drops broken down by closed enforcement stage
/// (`designs/udp-port-defense-firewall.md` §3.3).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DefenseDropCounts {
    /// Drops in `@udp_ban_v4` (`defense_ban_drop_v4`).
    pub ban_v4: u64,
    /// Drops in `@udp_ban_v6` (`defense_ban_drop_v6`).
    pub ban_v6: u64,
    /// Drops in `@udp_ban_v6_net` (`defense_ban_drop_v6_net`).
    pub ban_v6_net: u64,
    /// Auto-ban drops for IPv4 `/32` (`defense_autoban_v4`).
    pub autoban_v4: u64,
    /// Auto-ban drops for IPv6 `/128` (`defense_autoban_v6`).
    pub autoban_v6: u64,
    /// Auto-ban drops for IPv6 `/64` (`defense_autoban_v6_net`).
    pub autoban_v6_net: u64,
    /// Tier-2 known-peer CGNAT soft-cap drops (`defense_soft_drop`).
    pub soft_cap: u64,
    /// Per-port Flood Mode and global unknown-source safety ceiling drops (`defense_flood_drop_*`).
    pub flood_cap: u64,
    /// Userspace pre-GMAC `FastDropCache` drops in `hopak-quinn`.
    pub fast_drop: u64,
}

impl DefenseDropCounts {
    /// Sum of drops across all kernel and userspace defense stages.
    #[inline]
    pub const fn total(self) -> u64 {
        self.ban_v4
            .saturating_add(self.ban_v6)
            .saturating_add(self.ban_v6_net)
            .saturating_add(self.autoban_v4)
            .saturating_add(self.autoban_v6)
            .saturating_add(self.autoban_v6_net)
            .saturating_add(self.soft_cap)
            .saturating_add(self.flood_cap)
            .saturating_add(self.fast_drop)
    }

    /// Closed-label stage rows for Prometheus exposition.
    pub const fn stages(self) -> [(&'static str, u64); 9] {
        [
            ("ban_v4", self.ban_v4),
            ("ban_v6", self.ban_v6),
            ("ban_v6_net", self.ban_v6_net),
            ("autoban_v4", self.autoban_v4),
            ("autoban_v6", self.autoban_v6),
            ("autoban_v6_net", self.autoban_v6_net),
            ("soft_cap", self.soft_cap),
            ("flood_cap", self.flood_cap),
            ("fast_drop", self.fast_drop),
        ]
    }
}

/// Cumulative UDP port defense rejections broken down by closed [`hopak_core::defense::RejectReason`] label.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DefenseRejectCounts {
    /// Framing size violations (`size`).
    pub size: u64,
    /// Failed outer AES-256-GMAC stealth tags (`bad_tag`).
    pub bad_tag: u64,
    /// Duplicate or stale sequence numbers (`replay`).
    pub replay: u64,
    /// Malformed QUIC Initial/Long-Header framing (`malformed_initial`).
    pub malformed_initial: u64,
    /// Unauthorized/revoked peer identity at mTLS (`unknown_peer`).
    pub unknown_peer: u64,
    /// Kernel `nflog` auto-ban notifications (`kernel_autoban`).
    pub kernel_autoban: u64,
    /// Kernel `nflog` per-port global safety ceiling hints (`kernel_global_cap`).
    pub kernel_global_cap: u64,
}

impl DefenseRejectCounts {
    /// Closed-label rejection rows for Prometheus exposition.
    pub const fn reasons(self) -> [(&'static str, u64); 7] {
        [
            ("size", self.size),
            ("bad_tag", self.bad_tag),
            ("replay", self.replay),
            ("malformed_initial", self.malformed_initial),
            ("unknown_peer", self.unknown_peer),
            ("kernel_autoban", self.kernel_autoban),
            ("kernel_global_cap", self.kernel_global_cap),
        ]
    }
}

/// Closed tunnel port-role label used by `hopak_defense_flood_mode{port_role=...}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefensePortRole {
    /// Mesh WireGuard port (`hpk0`).
    MeshWg,
    /// Spoke-gateway WireGuard port (`hpk-gw0`).
    GwWg,
    /// Mesh QUIC port (`hpk0`).
    MeshQuic,
    /// Spoke-gateway QUIC port (`hpk-gw0`).
    GwQuic,
}

impl DefensePortRole {
    /// All four closed tunnel port roles in deterministic exposition order.
    pub const ALL: [Self; 4] = [Self::MeshWg, Self::GwWg, Self::MeshQuic, Self::GwQuic];

    /// Closed Prometheus label value for this port role.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MeshWg => "mesh_wg",
            Self::GwWg => "gw_wg",
            Self::MeshQuic => "mesh_quic",
            Self::GwQuic => "gw_quic",
        }
    }

    #[inline]
    const fn bit(self) -> u8 {
        match self {
            Self::MeshWg => 1 << 0,
            Self::GwWg => 1 << 1,
            Self::MeshQuic => 1 << 2,
            Self::GwQuic => 1 << 3,
        }
    }
}

/// Bitmask of tunnel port roles currently armed in Flood Mode.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DefenseFloodRoles(u8);

impl DefenseFloodRoles {
    /// Returns a copy with `role` armed when `armed` is `true`, or cleared otherwise.
    #[inline]
    #[must_use]
    pub const fn with_armed(self, role: DefensePortRole, armed: bool) -> Self {
        if armed {
            Self(self.0 | role.bit())
        } else {
            Self(self.0 & !role.bit())
        }
    }

    /// Returns whether `role` is currently armed in Flood Mode.
    #[inline]
    pub const fn is_armed(self, role: DefensePortRole) -> bool {
        (self.0 & role.bit()) != 0
    }
}

/// Closed-label UDP port defense metrics snapshot (`designs/udp-port-defense-firewall.md` §3.3).
///
/// Strictly forbids unbounded labels: no source IP, CIDR, or peer identifier ever appears in any
/// metric label.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DefenseMetrics {
    /// Cumulative drops by closed enforcement stage.
    pub drops: DefenseDropCounts,
    /// Cumulative rejections by closed reason label.
    pub rejects: DefenseRejectCounts,
    /// Active IPv4 `/32` bans (`scope="v4"`).
    pub active_bans_v4: u64,
    /// Active IPv6 `/128` bans (`scope="v6"`).
    pub active_bans_v6: u64,
    /// Active IPv6 `/64` prefix bans (`scope="v6_net"`).
    pub active_bans_v6_net: u64,
    /// Currently tracked unknown offending source IPs.
    pub tracked_sources: u64,
    /// Cumulative bans issued across all scopes.
    pub bans_issued: u64,
    /// Cumulative bans evicted under capacity pressure.
    pub bans_evicted: u64,
    /// Cumulative bans expired naturally.
    pub bans_expired: u64,
    /// Cumulative telemetry events dropped by bounded `hopak-quinn`/`nflog` channels.
    pub telemetry_dropped: u64,
    /// Tunnel port roles currently armed in Flood Mode.
    pub flood_roles: DefenseFloodRoles,
}

impl DefenseMetrics {
    /// Total currently active bans across IPv4 `/32`, IPv6 `/128`, and IPv6 `/64` scopes.
    #[inline]
    pub const fn active_bans_total(self) -> u64 {
        self.active_bans_v4
            .saturating_add(self.active_bans_v6)
            .saturating_add(self.active_bans_v6_net)
    }

    /// Appends all closed-label `hopak_defense_*` metrics in Prometheus text exposition format 0.0.4.
    pub fn write_prometheus(&self, out: &mut String) {
        let _infallible = writeln!(
            out,
            "# HELP hopak_defense_drops_total UDP defense packet drops by enforcement stage."
        );
        let _infallible = writeln!(out, "# TYPE hopak_defense_drops_total counter");
        for (stage, count) in self.drops.stages() {
            let _infallible = writeln!(out, "hopak_defense_drops_total{{stage=\"{stage}\"}} {count}");
        }

        let _infallible = writeln!(
            out,
            "# HELP hopak_defense_rejects_total UDP defense rejected packet observations by reason."
        );
        let _infallible = writeln!(out, "# TYPE hopak_defense_rejects_total counter");
        for (reason, count) in self.rejects.reasons() {
            let _infallible = writeln!(out, "hopak_defense_rejects_total{{reason=\"{reason}\"}} {count}");
        }

        let _infallible = writeln!(
            out,
            "# HELP hopak_defense_active_bans Currently active UDP defense bans by scope."
        );
        let _infallible = writeln!(out, "# TYPE hopak_defense_active_bans gauge");
        for (scope, count) in [
            ("v4", self.active_bans_v4),
            ("v6", self.active_bans_v6),
            ("v6_net", self.active_bans_v6_net),
        ] {
            let _infallible = writeln!(out, "hopak_defense_active_bans{{scope=\"{scope}\"}} {count}");
        }

        let _infallible = writeln!(
            out,
            "# HELP hopak_defense_flood_mode 1 while Flood Mode is armed on the tunnel port role."
        );
        let _infallible = writeln!(out, "# TYPE hopak_defense_flood_mode gauge");
        for role in DefensePortRole::ALL {
            let port_role = role.as_str();
            let val = u8::from(self.flood_roles.is_armed(role));
            let _infallible = writeln!(out, "hopak_defense_flood_mode{{port_role=\"{port_role}\"}} {val}");
        }

        let _infallible = writeln!(
            out,
            "# HELP hopak_defense_tracked_sources Currently tracked unknown offending UDP sources."
        );
        let _infallible = writeln!(out, "# TYPE hopak_defense_tracked_sources gauge");
        let _infallible = writeln!(out, "hopak_defense_tracked_sources {}", self.tracked_sources);

        let _infallible = writeln!(
            out,
            "# HELP hopak_defense_bans_issued_total Total UDP defense bans issued since start."
        );
        let _infallible = writeln!(out, "# TYPE hopak_defense_bans_issued_total counter");
        let _infallible = writeln!(out, "hopak_defense_bans_issued_total {}", self.bans_issued);

        let _infallible = writeln!(
            out,
            "# HELP hopak_defense_bans_evicted_total Total UDP defense bans evicted under capacity pressure."
        );
        let _infallible = writeln!(out, "# TYPE hopak_defense_bans_evicted_total counter");
        let _infallible = writeln!(out, "hopak_defense_bans_evicted_total {}", self.bans_evicted);

        let _infallible = writeln!(
            out,
            "# HELP hopak_defense_telemetry_dropped_total \
             Defense telemetry events dropped when bounded queues filled."
        );
        let _infallible = writeln!(out, "# TYPE hopak_defense_telemetry_dropped_total counter");
        let _infallible = writeln!(
            out,
            "hopak_defense_telemetry_dropped_total {}",
            self.telemetry_dropped
        );
    }

    /// Renders all closed-label `hopak_defense_*` metrics as Prometheus text.
    pub fn to_prometheus(&self) -> String {
        let mut out = String::with_capacity(1536);
        self.write_prometheus(&mut out);
        out
    }
}

/// Appends closed-cardinality Home Edge Shield metrics (`hopak_edge_*`) in Prometheus text
/// exposition format 0.0.4 (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §6.3).
///
/// Strictly bounded labels only — never includes IP addresses, MACs, or queried domain names.
pub fn write_edge_prometheus(m: &crate::edge::EdgeMetricsSnapshot, out: &mut String) {
    let _infallible = writeln!(
        out,
        "# HELP hopak_edge_exit_up 1 while an encrypted Edge Shield exit tunnel is active."
    );
    let _infallible = writeln!(out, "# TYPE hopak_edge_exit_up gauge");
    let _infallible = writeln!(out, "hopak_edge_exit_up {}", u8::from(m.exit_up));

    let _infallible = writeln!(
        out,
        "# HELP hopak_edge_fail_open_active 1 while fail-open ISP fallback is engaged."
    );
    let _infallible = writeln!(out, "# TYPE hopak_edge_fail_open_active gauge");
    let _infallible = writeln!(
        out,
        "hopak_edge_fail_open_active {}",
        u8::from(m.fail_open_active)
    );

    let _infallible = writeln!(
        out,
        "# HELP hopak_edge_failovers_total Cumulative Edge Shield exit failover transitions."
    );
    let _infallible = writeln!(out, "# TYPE hopak_edge_failovers_total counter");
    let _infallible = writeln!(out, "hopak_edge_failovers_total {}", m.failovers_total);

    let _infallible = writeln!(
        out,
        "# HELP hopak_edge_dns_queries_total Edge DNS queries processed by verdict."
    );
    let _infallible = writeln!(out, "# TYPE hopak_edge_dns_queries_total counter");
    let _infallible = writeln!(
        out,
        "hopak_edge_dns_queries_total{{verdict=\"all\"}} {}",
        m.dns_queries_total
    );
    let _infallible = writeln!(
        out,
        "hopak_edge_dns_queries_total{{verdict=\"ad_blocked\"}} {}",
        m.dns_ads_blocked_total
    );
    let _infallible = writeln!(
        out,
        "hopak_edge_dns_queries_total{{verdict=\"threat_blocked\"}} {}",
        m.dns_threats_blocked_total
    );
    let _infallible = writeln!(
        out,
        "hopak_edge_dns_queries_total{{verdict=\"cname_cloak\"}} {}",
        m.dns_cname_cloaks_total
    );
    let _infallible = writeln!(
        out,
        "hopak_edge_dns_queries_total{{verdict=\"dns_rebind\"}} {}",
        m.dns_rebinding_total
    );

    let _infallible = writeln!(
        out,
        "# HELP hopak_edge_dns_filter_domains Currently compiled Edge DNS blocklist domain count."
    );
    let _infallible = writeln!(out, "# TYPE hopak_edge_dns_filter_domains gauge");
    let _infallible = writeln!(out, "hopak_edge_dns_filter_domains {}", m.loaded_domains);

    let _infallible = writeln!(
        out,
        "# HELP hopak_edge_quarantined_clients Currently quarantined LAN clients (Bridge Mode)."
    );
    let _infallible = writeln!(out, "# TYPE hopak_edge_quarantined_clients gauge");
    let _infallible = writeln!(out, "hopak_edge_quarantined_clients {}", m.quarantined_clients);

    let _infallible = writeln!(
        out,
        "# HELP hopak_edge_threats_total Edge Shield threat events by severity."
    );
    let _infallible = writeln!(out, "# TYPE hopak_edge_threats_total counter");
    for (sev, count) in m.threats_by_severity {
        let _infallible = writeln!(out, "hopak_edge_threats_total{{severity=\"{sev}\"}} {count}");
    }

    let _infallible = writeln!(
        out,
        "# HELP hopak_edge_drops_total Edge Shield kernel firewall packet drops by stage."
    );
    let _infallible = writeln!(out, "# TYPE hopak_edge_drops_total counter");
    for (stage, count) in [
        ("wan_bogon", m.kernel.wan_bogon_drop),
        ("lan_spoof", m.kernel.lan_spoof_drop),
        ("wan_in", m.kernel.wan_in_drop),
        ("lan_in", m.kernel.lan_in_drop),
        ("invalid", m.kernel.invalid_drop),
        ("quarantine", m.kernel.quarantine_drop),
        ("wan_fwd", m.kernel.wan_fwd_drop),
        ("tunnel_in", m.kernel.tunnel_in_drop),
        ("threat_ip", m.kernel.threat_ip_drop),
        ("egress", m.kernel.egress_drop),
        ("killswitch", m.kernel.killswitch_drop),
    ] {
        let _infallible = writeln!(out, "hopak_edge_drops_total{{stage=\"{stage}\"}} {count}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn us(micros: u64) -> Duration {
        Duration::from_micros(micros)
    }

    #[test]
    fn a_duration_lands_in_the_first_bucket_whose_bound_holds_it() {
        let mut timing = Timing::default();
        for micros in [0, 1, 2, 3, 1000, 1024, 1025, 20_000_000] {
            timing.record(us(micros));
        }
        // 0 and 1 in the 1 µs bucket, 2 in 2, 3 in 4, 1000 and 1024 in 1024, 1025 in 2048, and 20 s past
        // them all.
        assert_eq!(timing.buckets[0], 2);
        assert_eq!(timing.buckets[1], 1);
        assert_eq!(timing.buckets[2], 1);
        assert_eq!(timing.buckets[10], 2);
        assert_eq!(timing.buckets[11], 1);
        assert_eq!(timing.buckets[BOUNDED], 1);
        assert_eq!(timing.count(), 8);
        assert_eq!(timing.max_us, 20_000_000);
        assert_eq!(timing.last_us, 20_000_000);
        assert_eq!(timing.sum_us, 20_003_055);
    }

    #[test]
    fn quantiles_name_the_bound_of_their_bucket() {
        let mut timing = Timing::default();
        assert_eq!(timing.quantile_us(500), None);
        for _ in 0..19 {
            timing.record(us(300));
        }
        timing.record(us(5000));
        assert_eq!(timing.quantile_us(500), Some(512));
        assert_eq!(timing.quantile_us(950), Some(512), "19 of 20 are at most 512 µs");
        assert_eq!(timing.quantile_us(1000), Some(8192));
        timing.record(us(60_000_000));
        assert_eq!(
            timing.quantile_us(1000),
            Some(60_000_000),
            "past the last bound: the largest"
        );
    }

    #[test]
    fn nothing_overflows() {
        let mut timing = Timing::default();
        timing.record(Duration::MAX);
        timing.record(Duration::MAX);
        assert_eq!(timing.sum_us, u64::MAX);
        assert_eq!(timing.quantile_us(500), Some(u64::MAX));
        let mut metrics = Metrics::new(Instant::now());
        metrics.add(Count::PeerOps, u64::MAX);
        metrics.add(Count::PeerOps, 1);
        assert_eq!(metrics.count(Count::PeerOps), u64::MAX);
    }

    #[tokio::test(start_paused = true)]
    async fn the_document_names_every_step_and_count_and_measures_on_tokios_clock() {
        let mut metrics = Metrics::new(Instant::now());
        let since = Instant::now();
        tokio::time::advance(Duration::from_millis(3)).await;
        metrics.since(Step::Apply, since);
        metrics.add(Count::PeerOps, 4);
        tokio::time::advance(Duration::from_secs(10)).await;
        let doc = metrics.to_json();
        assert_eq!(doc["uptime_s"], 10);
        assert_eq!(doc["bounds_us"].as_array().map(Vec::len), Some(BOUNDED));
        assert_eq!(doc["timings"]["apply"]["count"], 1);
        assert_eq!(doc["timings"]["apply"]["last_us"], 3000);
        assert_eq!(doc["timings"]["apply"]["p50_us"], 4096);
        assert_eq!(doc["timings"]["host"]["count"], 0);
        assert_eq!(doc["timings"]["host"]["p50_us"], Value::Null);
        assert_eq!(doc["counts"]["peer_ops"], 4);
        let names: Vec<&str> = Step::ALL.iter().map(|step| step.name()).collect();
        let keys: Vec<&str> = doc["timings"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for name in names {
            assert!(keys.contains(&name), "{name}");
        }
    }

    #[test]
    fn defense_prometheus_metrics_use_closed_labels_only() {
        let metrics = DefenseMetrics {
            drops: DefenseDropCounts {
                ban_v4: 10,
                ban_v6: 2,
                ban_v6_net: 3,
                autoban_v4: 4,
                autoban_v6: 1,
                autoban_v6_net: 0,
                soft_cap: 5,
                flood_cap: 500,
                fast_drop: 9,
            },
            rejects: DefenseRejectCounts {
                size: 1,
                bad_tag: 12,
                replay: 2,
                malformed_initial: 3,
                unknown_peer: 4,
                kernel_autoban: 5,
                kernel_global_cap: 6,
            },
            active_bans_v4: 7,
            active_bans_v6: 2,
            active_bans_v6_net: 1,
            tracked_sources: 14,
            bans_issued: 11,
            bans_evicted: 1,
            bans_expired: 2,
            telemetry_dropped: 3,
            flood_roles: DefenseFloodRoles::default()
                .with_armed(DefensePortRole::MeshWg, true)
                .with_armed(DefensePortRole::GwQuic, true),
        };
        assert_eq!(metrics.drops.total(), 534);
        assert_eq!(metrics.active_bans_total(), 10);
        let text = metrics.to_prometheus();
        for expected in [
            "hopak_defense_drops_total{stage=\"ban_v4\"} 10",
            "hopak_defense_drops_total{stage=\"flood_cap\"} 500",
            "hopak_defense_drops_total{stage=\"fast_drop\"} 9",
            "hopak_defense_rejects_total{reason=\"bad_tag\"} 12",
            "hopak_defense_rejects_total{reason=\"kernel_global_cap\"} 6",
            "hopak_defense_active_bans{scope=\"v4\"} 7",
            "hopak_defense_active_bans{scope=\"v6_net\"} 1",
            "hopak_defense_flood_mode{port_role=\"mesh_wg\"} 1",
            "hopak_defense_flood_mode{port_role=\"gw_wg\"} 0",
            "hopak_defense_flood_mode{port_role=\"gw_quic\"} 1",
            "hopak_defense_tracked_sources 14",
            "hopak_defense_bans_issued_total 11",
            "hopak_defense_bans_evicted_total 1",
            "hopak_defense_telemetry_dropped_total 3",
        ] {
            assert!(
                text.lines().any(|line| line == expected),
                "missing line {expected:?} in:\n{text}"
            );
        }
    }
}
