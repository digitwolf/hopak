//! Configuration, limits, and posture settings for [`UdpDefense`](super::UdpDefense)
//! (`designs/udp-port-defense-firewall.md` §3.1, §3.3, §4).

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use thiserror::Error;

use crate::IpNet;
use crate::error::truncate_error_got;

/// Hard compile-time cap on tracked offending source IPs (Linux server profile; matches the
/// `size 4096` kernel nftables meter sets so userspace memory stays bounded under random-IP floods).
pub const MAX_TRACKED_SOURCES: usize = 4096;

/// Hard compile-time cap on active ban entries across `/32`, `/128`, and `/64` scopes (matches
/// kernel `size 4096` ban sets; raising this linearly increases worst-case heap and ban-list size).
pub const MAX_ACTIVE_BANS: usize = 4096;

/// Hard compile-time cap on active IPv6 `/64` network bans (matches `@udp_ban_v6_net` `size 4096`).
pub const MAX_ACTIVE_V6_NET_BANS: usize = 4096;

/// Hard compile-time cap on tracked authenticated peer endpoints (matches `@known_peer_ep_*`
/// `size 1024`).
pub const MAX_KNOWN_PEERS: usize = 1024;

/// Hard compile-time cap on dynamic allowlist prefixes (`mesh4`, ULA, local interface IPs, and
/// operator CIDRs).
pub const MAX_ALLOWLIST_ENTRIES: usize = 128;

/// Mobile profile cap on tracked sources (`~44 KiB` total `UdpDefense` ceiling within the iOS
/// 50 MiB `NEPacketTunnelProvider` budget).
pub const MOBILE_MAX_TRACKED_SOURCES: usize = 256;

/// Mobile profile cap on active bans (mirrors the 256-slot mobile `FastDropCache`).
pub const MOBILE_MAX_ACTIVE_BANS: usize = 256;

/// Mobile profile cap on tracked authenticated peers (matches DESIGN.md §11.2 64-peer engine cap).
pub const MOBILE_MAX_KNOWN_PEERS: usize = 64;

/// Emergency tracked-source cap applied by `ShedMemory` on iOS `< 8 MiB` headroom pressure
/// (`< 8 KiB` footprint while keeping active bans intact).
pub const SHED_TRACKED_SOURCES: usize = 64;

/// Emergency IPv6 `/64` prefix-tracker cap applied by `ShedMemory`.
pub const SHED_V6_PREFIXES: usize = 16;

/// Default score threshold within the half-life decay window before banning an unknown source.
/// At default weights (`BadStealthTag = 3`, `SizeViolation = 4`, `UnknownPeer = 10`), this bans
/// after 10 bad tags, 8 size violations, or 3 unknown-peer mTLS rejections.
pub const DEFAULT_BAN_SCORE_THRESHOLD: u32 = 30;

/// Default integer half-life for score right-shift decay (`10 s`). Short enough that occasional
/// stale packets decay cleanly, long enough that sustained floods cross threshold quickly.
pub const DEFAULT_SCORE_HALFLIFE: Duration = Duration::from_secs(10);

/// Default exponential ban TTL escalation ladder: `60 s -> 5 min -> 30 min` hard cap.
/// The short `60 s` first strike minimizes accidental lockout impact; `30 min` caps worst-case
/// recovery time.
pub const DEFAULT_BAN_TTLS: [Duration; 3] = [
    Duration::from_secs(60),
    Duration::from_secs(300),
    Duration::from_mins(30),
];

/// Default offender strike memory window (`1 h`). Silence longer than this resets strike level to 0.
pub const DEFAULT_STRIKE_MEMORY: Duration = Duration::from_secs(3600);

/// Default number of distinct offending `/128` sources inside one `/64` before escalating to a
/// `/64` ban (`4`). Prevents a single offending host from banning innocent `/64` neighbors while
/// stopping IID-rotation floods quickly.
pub const DEFAULT_V6_NET_ESCALATION_COUNT: u8 = 4;

/// Sliding window (`30 s`) over which distinct offending `/128` addresses inside a `/64` count
/// toward `/64` escalation.
pub const DEFAULT_V6_NET_ESCALATION_WINDOW: Duration = Duration::from_secs(30);

/// Default unique unknown offending sources within 5 seconds that arm per-port Flood Mode (`128`).
pub const DEFAULT_FLOOD_ENTER_SOURCES: u32 = 128;

/// Default per-port kernel `defense_flood_drop_<port>` packet delta over 3 seconds that arms
/// Flood Mode (`500`).
pub const DEFAULT_FLOOD_ENTER_DROPS: u64 = 500;

/// Default per-port drop rate (packets/sec) at or below which Flood Mode may enter Cooldown (`25`).
pub const DEFAULT_FLOOD_EXIT_DROPS: u64 = 25;

/// Minimum time Flood Mode stays armed before cooldown (`60 s`), preventing rapid arm/disarm
/// oscillation under pulsed floods.
pub const DEFAULT_FLOOD_MIN_HOLD: Duration = Duration::from_secs(60);

/// Quiet duration required after `flood_min_hold` before clearing `@flood_ports` (`30 s`).
pub const DEFAULT_FLOOD_EXIT_QUIET: Duration = Duration::from_secs(30);

/// Dead-man timeout written to kernel `@flood_ports` (`120 s`), ensuring fail-open recovery if
/// `hopakd` crashes or hangs.
pub const DEFAULT_FLOOD_KERNEL_TTL: Duration = Duration::from_secs(120);

/// Interval between `@flood_ports` dead-man TTL refreshes while Flood Mode remains active (`45 s`,
/// safely under half of `120 s` so a single delayed tick never drops protection).
pub const DEFAULT_FLOOD_REFRESH_INTERVAL: Duration = Duration::from_secs(45);

/// Default TTL for Tier-1 exact `(ip, port)` entries in `@known_peer_ep_*` (`180 s`, matching the
/// kernel WireGuard rekey window).
pub const DEFAULT_KNOWN_PEER_EP_TTL: Duration = Duration::from_secs(180);

/// Default TTL for Tier-2 IP entries in `@known_peer_*` (`900 s` = 15 min) so mobile NAT port
/// rebinds remain ban-immune.
pub const DEFAULT_KNOWN_PEER_IP_TTL: Duration = Duration::from_mins(15);

/// Short grace TTL for unconfirmed `PathManager` probe candidates (`15 s`, strictly shorter than
/// `DIRECT_KEEPALIVE_S = 25 s` so candidates cannot be pinned indefinitely without auth).
pub const DEFAULT_PROBE_CANDIDATE_TTL: Duration = Duration::from_secs(15);

/// Upper cap for operator manual bans (`24 h`) so no ban is ever permanent.
pub const MAX_MANUAL_BAN_TTL: Duration = Duration::from_hours(24);

/// Lower bound for non-zero ban or timer durations (`1 s`), avoiding zero-second kernel timeouts.
pub const MIN_TIMER_DURATION: Duration = Duration::from_secs(1);

/// Error returned when parsing a UDP defense configuration value from text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown {what} setting `{got}`")]
pub struct DefenseSettingError {
    /// Which setting was being parsed.
    pub what: &'static str,
    /// The rejected text value (truncated to at most 64 characters).
    pub got: String,
}

const _: () = {
    const fn is_std_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_std_error::<DefenseSettingError>();
    assert!(size_of::<DefenseSettingError>() <= 64, "keep the Err side small");
};

/// Enforcement posture selectable in `<state_dir>/settings` and `hopakd` flags.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DefenseMode {
    /// Enforce bans, per-source meters, and per-port Flood Mode (drops attack packets).
    #[default]
    Enforce,
    /// Dry-run: compute scores, record bans and flood transitions for telemetry, never drop packets.
    Monitor,
    /// Completely disabled: no defense rules, sets, or actions are emitted.
    Off,
}

impl DefenseMode {
    /// Canonical lowercase setting name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Monitor => "monitor",
            Self::Off => "off",
        }
    }
}

impl fmt::Display for DefenseMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DefenseMode {
    type Err = DefenseSettingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "enforce" => Ok(Self::Enforce),
            "monitor" => Ok(Self::Monitor),
            "off" => Ok(Self::Off),
            other => Err(DefenseSettingError {
                what: "defense mode",
                got: truncate_error_got(other),
            }),
        }
    }
}

/// Controls which active tunnel ports enter `@defense_notrack_ports` (applied symmetrically in
/// `raw_prerouting` via `defense_accept` and in `raw_output`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotrackPolicy {
    /// Populate `@defense_notrack_ports` only for ports where `ufw` is inactive or has a stateless
    /// unrestricted allow rule, preserving `ufw` `ESTABLISHED` on NAT-ed laptops.
    #[default]
    Auto,
    /// Populate `@defense_notrack_ports` with all active tunnel ports (recommended for dedicated hubs).
    Always,
    /// Leave `@defense_notrack_ports` empty (pre-conntrack drops at `-300` still protect conntrack).
    Never,
}

impl NotrackPolicy {
    /// Canonical lowercase setting name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

impl fmt::Display for NotrackPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NotrackPolicy {
    type Err = DefenseSettingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "never" => Ok(Self::Never),
            other => Err(DefenseSettingError {
                what: "defense notrack policy",
                got: truncate_error_got(other),
            }),
        }
    }
}

/// Runtime resource profile controlling table bounds and default auto-ban provenance.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DefenseProfile {
    /// Linux daemon/hub profile (`4096` tracked / `4096` bans / `1024` known peers).
    #[default]
    LinuxServer,
    /// Constrained mobile / iOS network-extension profile (`256` tracked / `256` bans / `64` known
    /// peers, `< 64 KiB` RAM ceiling, `< 8 KiB` after `ShedMemory`).
    MobileConstrained,
}

/// Tunable thresholds and bounds for [`UdpDefense`](super::UdpDefense).
///
/// Use [`DefenseConfig::linux_server`], [`DefenseConfig::mobile`], or [`DefenseConfig::default`]
/// and override individual fields as needed. [`UdpDefense::new`](super::UdpDefense::new) clamps
/// runtime bounds to the compile-time safety ceilings (`MAX_*`) and non-zero durations so invalid
/// values can never cause panics, divide-by-zero, or unbounded allocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenseConfig {
    /// Enforcement posture (`Enforce`, `Monitor`, or `Off`).
    pub mode: DefenseMode,
    /// Symmetric `notrack` policy for Linux `nftables` generation.
    pub notrack: NotrackPolicy,
    /// Resource profile (`LinuxServer` or `MobileConstrained`).
    pub profile: DefenseProfile,
    /// Runtime cap on tracked offending sources (`1..=MAX_TRACKED_SOURCES`).
    pub max_tracked_sources: usize,
    /// Runtime cap on active bans (`1..=MAX_ACTIVE_BANS`).
    pub max_active_bans: usize,
    /// Runtime cap on tracked known peer endpoints (`1..=MAX_KNOWN_PEERS`).
    pub max_known_peers: usize,
    /// Score threshold triggering an automatic ban (default: `30`).
    pub ban_score_threshold: u32,
    /// Half-life for integer right-shift score decay (default: `10 s`).
    pub score_halflife: Duration,
    /// Exponential ban TTL ladder: `[strike 0, strike 1, strike >= 2]` (default: `[60s, 300s, 1800s]`).
    pub ban_ttls: [Duration; 3],
    /// Offender strike memory window before resetting escalation level to `0` (default: `3600 s`).
    pub strike_memory: Duration,
    /// Distinct offending `/128` sources inside one `/64` within `v6_net_escalation_window` that
    /// trigger a `/64` ban (default: `4`).
    pub v6_net_escalation_count: u8,
    /// Sliding window for IPv6 `/64` escalation (default: `30 s`).
    pub v6_net_escalation_window: Duration,
    /// Unique unknown offending sources in 5 s on a port to arm Flood Mode (default: `128`).
    pub flood_enter_sources: u32,
    /// Per-port kernel drop delta over 3 s to arm Flood Mode (default: `500`).
    pub flood_enter_drops: u64,
    /// Per-port drop rate (packets/sec) at or below which Flood Mode enters Cooldown (default: `25`).
    pub flood_exit_drops: u64,
    /// Minimum time Flood Mode stays armed before Cooldown (default: `60 s`).
    pub flood_min_hold: Duration,
    /// Quiet period required in Cooldown before disarming Flood Mode (default: `30 s`).
    pub flood_exit_quiet: Duration,
    /// Dead-man timeout written to kernel `@flood_ports` (default: `120 s`).
    pub flood_kernel_ttl: Duration,
    /// Refresh interval for kernel `@flood_ports` while armed/cooling down (default: `45 s`).
    pub flood_refresh_interval: Duration,
    /// TTL for Tier-1 exact `(ip, port)` known-peer entries (default: `180 s`).
    pub known_peer_ep_ttl: Duration,
    /// TTL for Tier-2 known-peer IP immunity entries (default: `900 s`).
    pub known_peer_ip_ttl: Duration,
    /// Grace TTL for unconfirmed `PathManager` probe candidates (default: `15 s`).
    pub probe_candidate_ttl: Duration,
    /// Include RFC 1918 private LAN ranges (`10/8`, `172.16/12`, `192.168/16`) in the non-bannable
    /// allowlist (default: `true`; set `false` in cloud VPCs or container labs).
    pub allow_lan: bool,
    /// Additional static, mesh, local-interface, and operator allowlist prefixes (never bannable;
    /// truncated to `MAX_ALLOWLIST_ENTRIES`).
    pub allowlist: Vec<IpNet>,
}

impl Default for DefenseConfig {
    fn default() -> Self {
        Self::linux_server()
    }
}

impl DefenseConfig {
    /// Returns the default configuration for the given [`DefenseProfile`].
    pub fn for_profile(profile: DefenseProfile) -> Self {
        match profile {
            DefenseProfile::LinuxServer => Self::linux_server(),
            DefenseProfile::MobileConstrained => Self::mobile(),
        }
    }

    /// Safe defaults for Linux hubs, gateways, and desktops (`4096` tracked / `4096` bans).
    pub fn linux_server() -> Self {
        Self {
            mode: DefenseMode::Enforce,
            notrack: NotrackPolicy::Auto,
            profile: DefenseProfile::LinuxServer,
            max_tracked_sources: MAX_TRACKED_SOURCES,
            max_active_bans: MAX_ACTIVE_BANS,
            max_known_peers: MAX_KNOWN_PEERS,
            ban_score_threshold: DEFAULT_BAN_SCORE_THRESHOLD,
            score_halflife: DEFAULT_SCORE_HALFLIFE,
            ban_ttls: DEFAULT_BAN_TTLS,
            strike_memory: DEFAULT_STRIKE_MEMORY,
            v6_net_escalation_count: DEFAULT_V6_NET_ESCALATION_COUNT,
            v6_net_escalation_window: DEFAULT_V6_NET_ESCALATION_WINDOW,
            flood_enter_sources: DEFAULT_FLOOD_ENTER_SOURCES,
            flood_enter_drops: DEFAULT_FLOOD_ENTER_DROPS,
            flood_exit_drops: DEFAULT_FLOOD_EXIT_DROPS,
            flood_min_hold: DEFAULT_FLOOD_MIN_HOLD,
            flood_exit_quiet: DEFAULT_FLOOD_EXIT_QUIET,
            flood_kernel_ttl: DEFAULT_FLOOD_KERNEL_TTL,
            flood_refresh_interval: DEFAULT_FLOOD_REFRESH_INTERVAL,
            known_peer_ep_ttl: DEFAULT_KNOWN_PEER_EP_TTL,
            known_peer_ip_ttl: DEFAULT_KNOWN_PEER_IP_TTL,
            probe_candidate_ttl: DEFAULT_PROBE_CANDIDATE_TTL,
            allow_lan: true,
            allowlist: Vec::new(),
        }
    }

    /// Constrained defaults for iOS / mobile engines (`256` tracked / `256` bans / `64` known
    /// peers, `< 64 KiB` total footprint).
    pub fn mobile() -> Self {
        let mut cfg = Self::linux_server();
        cfg.profile = DefenseProfile::MobileConstrained;
        cfg.notrack = NotrackPolicy::Never;
        cfg.max_tracked_sources = MOBILE_MAX_TRACKED_SOURCES;
        cfg.max_active_bans = MOBILE_MAX_ACTIVE_BANS;
        cfg.max_known_peers = MOBILE_MAX_KNOWN_PEERS;
        cfg
    }

    /// Returns a sanitized copy with all bounds clamped into safe compile-time ceilings.
    pub(crate) fn sanitized(mut self) -> Self {
        self.max_tracked_sources = self.max_tracked_sources.clamp(1, MAX_TRACKED_SOURCES);
        self.max_active_bans = self.max_active_bans.clamp(1, MAX_ACTIVE_BANS);
        self.max_known_peers = self.max_known_peers.clamp(1, MAX_KNOWN_PEERS);
        self.ban_score_threshold = self.ban_score_threshold.max(1);
        self.score_halflife = self.score_halflife.max(MIN_TIMER_DURATION);
        for ttl in &mut self.ban_ttls {
            *ttl = (*ttl).clamp(MIN_TIMER_DURATION, MAX_MANUAL_BAN_TTL);
        }
        self.strike_memory = self.strike_memory.max(MIN_TIMER_DURATION);
        self.v6_net_escalation_count = self.v6_net_escalation_count.max(2);
        self.v6_net_escalation_window = self.v6_net_escalation_window.max(MIN_TIMER_DURATION);
        self.flood_enter_sources = self.flood_enter_sources.max(1);
        self.flood_enter_drops = self.flood_enter_drops.max(1);
        self.flood_kernel_ttl = self.flood_kernel_ttl.max(MIN_TIMER_DURATION);
        self.flood_refresh_interval = self
            .flood_refresh_interval
            .clamp(MIN_TIMER_DURATION, self.flood_kernel_ttl);
        self.known_peer_ep_ttl = self.known_peer_ep_ttl.max(MIN_TIMER_DURATION);
        self.known_peer_ip_ttl = self.known_peer_ip_ttl.max(self.known_peer_ep_ttl);
        self.probe_candidate_ttl = self.probe_candidate_ttl.max(MIN_TIMER_DURATION);
        self.allowlist = super::handlers::dedup_and_cap_allowlist(self.allowlist);
        self
    }
}
