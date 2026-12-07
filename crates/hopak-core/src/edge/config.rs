//! Configuration types and bounded invariants for Hopak Edge Shield
//! (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §1–§4).

use std::fmt;
use std::net::Ipv4Addr;
use std::time::Duration;

use hopak_proto::NodeId;

use crate::IpNet;

/// Dedicated kernel WireGuard interface name for third-party WireGuard exit providers (`hpk-ext0`),
/// kept strictly isolated from `hpk0` and `hpk-gw0` (`designs/home-edge-shield.md` §3.2).
pub const EXT_EXIT_INTERFACE: &str = "hpk-ext0";

/// Maximum number of configured exit targets (Hopak + external WireGuard) in priority order.
pub const MAX_EXITS: usize = 16;

/// Maximum number of explicit per-device WAN bypass entries (`@edge_bypass_v4`).
pub const MAX_BYPASS_ENTRIES: usize = 256;

/// Maximum number of LAN admin entries allowed router management / modem UI access (`@edge_admin_v4`).
pub const MAX_ADMIN_ENTRIES: usize = 64;

/// Maximum number of LAN entries exempt from transparent port-53 DNS interception (`@edge_dns_bypass_v4`).
pub const MAX_DNS_BYPASS_ENTRIES: usize = 64;

/// Maximum length of a third-party WireGuard exit profile name (lowercase ASCII slug).
pub const MAX_EXT_NAME_LEN: usize = 32;

/// Default consecutive probe failures before marking an active exit suspect (`2` probes = `~6 s`).
pub const DEFAULT_SUSPECT_MISSES: u8 = 2;

/// Default grace period before failing over or falling open/closed (`15 s`).
pub const DEFAULT_FAILOVER_GRACE: Duration = Duration::from_secs(15);

/// Default continuous healthy period required before returning from degraded fail-open/closed to an exit
/// (`15 s`, prevents flapping on unstable WAN or VPS links).
pub const DEFAULT_RECOVERY_HOLD: Duration = Duration::from_secs(15);

/// Default TTL for an operator-initiated emergency fail-open override when in `FailMode::Closed` (`30 m`).
pub const DEFAULT_EMERGENCY_FAIL_OPEN_TTL: Duration = Duration::from_mins(30);

/// Maximum TTL allowed for an operator-initiated emergency fail-open override (`24 h`).
pub const MAX_EMERGENCY_FAIL_OPEN_TTL: Duration = Duration::from_hours(24);

/// Operating posture of Hopak Edge Shield.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EdgeMode {
    /// Disabled: no `inet hopak-edge` table, no policy routing table `87`, no LAN DNS listener.
    #[default]
    Off,
    /// Dry-run: runs threat/ad-block monitoring and logs what would drop without blocking traffic.
    Monitor,
    /// Full enforcement: WAN/LAN perimeter firewall, exit routing, DNS ad/malware sinkhole, and containment.
    Enforce,
}

impl fmt::Display for EdgeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Off => "off",
            Self::Monitor => "monitor",
            Self::Enforce => "enforce",
        };
        f.write_str(s)
    }
}

/// Topology of the downstream Wi-Fi / LAN network behind the Hopak Edge router
/// (`designs/home-edge-shield.md` §1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LanTopology {
    /// Eero (or AP) in **Bridge Mode**: Hopak is the LAN L3 gateway and sees individual device IPs/MACs,
    /// enabling per-device attribution, per-device bypass, and safe per-client auto-quarantine.
    #[default]
    Bridge,
    /// Eero in **Automatic / Router Mode** (drop-in transit subnet): all home devices arrive behind
    /// Eero's single WAN IP. Auto-quarantine against LAN source IPs is **hard-disabled** to prevent a
    /// single compromised `IoT` device from blackholing the entire home.
    NatDownstream,
}

impl fmt::Display for LanTopology {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Bridge => "bridge",
            Self::NatDownstream => "nat_downstream",
        };
        f.write_str(s)
    }
}

/// Behavior when every configured remote exit endpoint becomes unreachable
/// (`DESIGN.md` section 5.10, row 166).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FailMode {
    /// **Default:** Allow LAN traffic to fall back to ISP WAN cleartext while keeping the WAN firewall,
    /// Threat IP blocklist, LAN-to-mesh isolation, DNS ad/malware blocking, encrypted `DoT` upstream, and
    /// threat monitoring 100% active. Automatically resumes tunneling once an exit recovers.
    #[default]
    Open,
    /// **Hard Kill Switch:** Reject all LAN -> WAN cleartext traffic (`icmp admin-prohibited`) whenever
    /// no remote exit is healthy. Cleartext flows only under an explicit timed operator override.
    Closed,
}

impl fmt::Display for FailMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Open => "open",
            Self::Closed => "closed",
        };
        f.write_str(s)
    }
}

/// IPv6 handling on the home LAN behind the Hopak Edge router (`designs/home-edge-shield.md` §1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Ipv6Mode {
    /// **Default:** Prevent Xfinity DHCPv6-PD Happy-Eyeballs leaks by rejecting LAN IPv6 egress with
    /// fast `icmpv6 admin-prohibited` so dual-stack clients fall back cleanly to the IPv4 exit tunnel.
    #[default]
    BlockLanLeak,
    /// Tunnel IPv6 through a dual-stack Hopak or third-party exit (`::/0` in table `87`).
    Tunnel,
}

impl fmt::Display for Ipv6Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::BlockLanLeak => "block_lan_leak",
            Self::Tunnel => "tunnel",
        };
        f.write_str(s)
    }
}

/// One remote exit endpoint in Edge Shield's priority list (`designs/home-edge-shield.md` §3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExitTarget {
    /// An owner-signed Hopak mesh member holding `Roles::EXIT` (routed via `hpk0`).
    Hopak(NodeId),
    /// A local third-party WireGuard provider profile (routed via isolated `hpk-ext0`).
    External(String),
}

impl ExitTarget {
    /// Validates an external WireGuard profile slug: 1..=32 ASCII lowercase alphanumerics, `-`, or `_`,
    /// starting with an alphanumeric character.
    pub fn external(name: &str) -> Result<Self, EdgeConfigError> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_EXT_NAME_LEN {
            return Err(EdgeConfigError::InvalidExternalName);
        }
        let first_ok = bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let rest_ok = bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_');
        if !first_ok || !rest_ok {
            return Err(EdgeConfigError::InvalidExternalName);
        }
        Ok(Self::External(String::from(name)))
    }

    /// Returns the Linux egress interface carrying this exit target (`hpk0` or `hpk-ext0`).
    pub const fn egress_interface(&self) -> &'static str {
        match self {
            Self::Hopak(_) => "hpk0",
            Self::External(_) => EXT_EXIT_INTERFACE,
        }
    }

    /// Returns the Hopak `NodeId` if this is a mesh exit target.
    pub const fn hopak_node(&self) -> Option<NodeId> {
        match self {
            Self::Hopak(id) => Some(*id),
            Self::External(_) => None,
        }
    }
}

impl fmt::Display for ExitTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hopak(id) => write!(f, "hopak:{id}"),
            Self::External(name) => write!(f, "ext:{name}"),
        }
    }
}

/// Validation errors raised when checking an [`EdgeConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EdgeConfigError {
    /// More than [`MAX_EXITS`] exits were configured.
    #[error("more than {MAX_EXITS} exit targets configured")]
    TooManyExits,
    /// Duplicate exit target in priority list.
    #[error("duplicate exit target in priority list")]
    DuplicateExit,
    /// External WireGuard profile name violated slug syntax or length.
    #[error("external exit name must be 1..=32 lowercase ASCII alphanumerics, '-' or '_'")]
    InvalidExternalName,
    /// More than [`MAX_BYPASS_ENTRIES`] bypass entries were configured.
    #[error("more than {MAX_BYPASS_ENTRIES} WAN bypass entries configured")]
    TooManyBypassEntries,
    /// More than [`MAX_ADMIN_ENTRIES`] admin LAN entries were configured.
    #[error("more than {MAX_ADMIN_ENTRIES} admin LAN entries configured")]
    TooManyAdminEntries,
    /// More than [`MAX_DNS_BYPASS_ENTRIES`] DNS bypass entries were configured.
    #[error("more than {MAX_DNS_BYPASS_ENTRIES} DNS bypass entries configured")]
    TooManyDnsBypassEntries,
    /// `suspect_misses` must be at least 1.
    #[error("suspect_misses must be at least 1")]
    ZeroSuspectMisses,
    /// `failover_grace` must be between 1 s and 300 s.
    #[error("failover_grace must be between 1s and 300s")]
    InvalidFailoverGrace,
    /// `recovery_hold` must be between 1 s and 600 s.
    #[error("recovery_hold must be between 1s and 600s")]
    InvalidRecoveryHold,
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<EdgeConfigError>();
    assert!(size_of::<EdgeConfigError>() <= 64, "keep the Err side small");
};

/// Pure, sans-IO configuration for [`crate::edge::EdgeRouter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeConfig {
    /// Enforcement posture (`off`, `monitor`, or `enforce`).
    pub mode: EdgeMode,
    /// Eero / downstream LAN topology (`bridge` or `nat_downstream`).
    pub lan_topology: LanTopology,
    /// Outage posture when all remote exits fail (`open` default, or `closed`).
    pub fail_mode: FailMode,
    /// IPv6 handling (`block_lan_leak` default, or `tunnel`).
    pub ipv6_mode: Ipv6Mode,
    /// Ordered remote exit priority list (Hopak exits and/or third-party WireGuard profiles).
    pub exits: Vec<ExitTarget>,
    /// Explicit LAN IPv4 prefixes permitted to bypass the exit tunnel directly via WAN.
    pub bypass_v4: Vec<IpNet>,
    /// Explicit LAN IPv4 prefixes permitted admin SSH and optional Xfinity modem UI access.
    pub admin_v4: Vec<IpNet>,
    /// Explicit LAN IPv4 prefixes exempt from transparent port-53 DNS interception.
    pub dns_bypass_v4: Vec<IpNet>,
    /// Optional Xfinity cable modem diagnostics IP (e.g., `192.168.100.1`) reachable from `admin_v4`.
    pub modem_ui_ip: Option<Ipv4Addr>,
    /// Consecutive missed health probes before entering `Suspect` (default: `2`).
    pub suspect_misses: u8,
    /// How long an active exit may remain unhealthy before failing over or falling open/closed
    /// (default: `15 s`).
    pub failover_grace: Duration,
    /// Continuous healthy duration required before returning from fail-open/closed to an exit
    /// (default: `15 s`).
    pub recovery_hold: Duration,
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self {
            mode: EdgeMode::Off,
            lan_topology: LanTopology::Bridge,
            fail_mode: FailMode::Open,
            ipv6_mode: Ipv6Mode::BlockLanLeak,
            exits: Vec::new(),
            bypass_v4: Vec::new(),
            admin_v4: Vec::new(),
            dns_bypass_v4: Vec::new(),
            modem_ui_ip: None,
            suspect_misses: DEFAULT_SUSPECT_MISSES,
            failover_grace: DEFAULT_FAILOVER_GRACE,
            recovery_hold: DEFAULT_RECOVERY_HOLD,
        }
    }
}

impl EdgeConfig {
    /// Validates all bounds and invariants on this configuration.
    ///
    /// # Errors
    ///
    /// Returns an [`EdgeConfigError`] naming the first violated bound.
    pub fn validate(&self) -> Result<(), EdgeConfigError> {
        if self.exits.len() > MAX_EXITS {
            return Err(EdgeConfigError::TooManyExits);
        }
        for (i, target) in self.exits.iter().enumerate() {
            if let ExitTarget::External(name) = target {
                let _ = ExitTarget::external(name)?;
            }
            if self.exits.iter().take(i).any(|prev| prev == target) {
                return Err(EdgeConfigError::DuplicateExit);
            }
        }
        if self.bypass_v4.len() > MAX_BYPASS_ENTRIES {
            return Err(EdgeConfigError::TooManyBypassEntries);
        }
        if self.admin_v4.len() > MAX_ADMIN_ENTRIES {
            return Err(EdgeConfigError::TooManyAdminEntries);
        }
        if self.dns_bypass_v4.len() > MAX_DNS_BYPASS_ENTRIES {
            return Err(EdgeConfigError::TooManyDnsBypassEntries);
        }
        if self.suspect_misses == 0 {
            return Err(EdgeConfigError::ZeroSuspectMisses);
        }
        if self.failover_grace < Duration::from_secs(1) || self.failover_grace > Duration::from_secs(300) {
            return Err(EdgeConfigError::InvalidFailoverGrace);
        }
        if self.recovery_hold < Duration::from_secs(1) || self.recovery_hold > Duration::from_secs(600) {
            return Err(EdgeConfigError::InvalidRecoveryHold);
        }
        Ok(())
    }
}
