//! Pure event, action, and ban-key types for [`UdpDefense`](super::UdpDefense)
//! (`designs/udp-port-defense-firewall.md` §3.1, §3.3).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use thiserror::Error;

use super::score::ipv6_net64;
use crate::IpNet;
use crate::error::{MAX_ERROR_GOT_CHARS, truncate_error_got};

/// Cryptographic or structural rejection class reported by `PeerMuxSocket`, `hopak-engine`, or
/// `NflogReader` (`designs/udp-port-defense-firewall.md` §2.3, §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RejectReason {
    /// Datagram length violated outer framing bounds (`<= 24 B` or `> 2048 B` on QUIC; bad WG length/type).
    SizeViolation,
    /// `hopak-quinn` static-DH AES-256-GMAC verification failed (including unknown-source replays).
    BadStealthTag,
    /// `hopak-quinn` valid tag with duplicate or stale sequence number outside the replay window.
    Replay,
    /// Malformed QUIC header or Initial framing detected after outer stealth tag verification.
    MalformedInitial,
    /// Unconfigured or revoked peer identity rejected at mTLS (`Incoming::ignore()`).
    UnknownPeer,
    /// Kernel `nftables` auto-banned source on WireGuard/QUIC port (`nflog` group 88).
    KernelAutoBan,
    /// Kernel `nftables` per-port global unknown-source safety cap tripped (`nflog` group 88 hint).
    KernelGlobalCap,
}

impl RejectReason {
    /// Default integer severity weight added per rejected packet (§2.3 table).
    pub const fn weight(self) -> u32 {
        match self {
            Self::BadStealthTag => 3,
            Self::SizeViolation => 4,
            Self::Replay => 5,
            Self::MalformedInitial => 6,
            Self::UnknownPeer => 10,
            Self::KernelAutoBan | Self::KernelGlobalCap => 0,
        }
    }

    /// Closed Prometheus label value (`hopak_defense_rejects_total{reason=...}`, §3.3).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SizeViolation => "size",
            Self::BadStealthTag => "bad_tag",
            Self::Replay => "replay",
            Self::MalformedInitial => "malformed_initial",
            Self::UnknownPeer => "unknown_peer",
            Self::KernelAutoBan => "kernel_autoban",
            Self::KernelGlobalCap => "kernel_global_cap",
        }
    }
}

impl fmt::Display for RejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing a [`BanKey`] from operator CLI or IPC text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid ban target `{got}`: expected an IPv4 address, IPv6 address, or IPv6 /64 prefix")]
pub struct BanKeyParseError {
    /// The rejected text (truncated to at most 64 characters).
    pub got: String,
}

const _: () = {
    const fn is_std_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_std_error::<BanKeyParseError>();
    assert!(size_of::<BanKeyParseError>() <= 64, "keep the Err side small");
};

/// Scope of a ban entry (`@udp_ban_v4`, `@udp_ban_v6`, or `@udp_ban_v6_net`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BanKey {
    /// Single IPv4 address (`/32`).
    V4(Ipv4Addr),
    /// Single IPv6 address (`/128`).
    V6(Ipv6Addr),
    /// IPv6 `/64` network prefix (bottom 64 bits always zeroed).
    V6Net(Ipv6Addr),
}

impl BanKey {
    /// Builds a host ban key (`/32` or `/128`) for `ip`.
    #[inline]
    pub const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => Self::V6(v6),
        }
    }

    /// Builds a canonical IPv6 `/64` prefix ban key with the lower 64 interface-ID bits zeroed.
    #[inline]
    pub const fn v6_net(addr: Ipv6Addr) -> Self {
        Self::V6Net(ipv6_net64(addr))
    }

    /// Returns a canonical copy of this key (zeroing host bits on [`BanKey::V6Net`]).
    #[inline]
    #[must_use]
    pub const fn normalized(self) -> Self {
        match self {
            Self::V4(v4) => Self::V4(v4),
            Self::V6(v6) => Self::V6(v6),
            Self::V6Net(v6) => Self::V6Net(ipv6_net64(v6)),
        }
    }

    /// Returns `true` if `ip` is matched by this ban key.
    #[inline]
    pub const fn matches_ip(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(banned), IpAddr::V4(addr)) => banned.to_bits() == addr.to_bits(),
            (Self::V6(banned), IpAddr::V6(addr)) => banned.to_bits() == addr.to_bits(),
            (Self::V6Net(prefix), IpAddr::V6(addr)) => {
                ipv6_net64(prefix).to_bits() == ipv6_net64(addr).to_bits()
            }
            (Self::V4(_), IpAddr::V6(_)) | (Self::V6(_) | Self::V6Net(_), IpAddr::V4(_)) => false,
        }
    }

    /// Closed scope label (`v4`, `v6`, or `v6_net`) for metrics and tables.
    pub const fn scope_str(self) -> &'static str {
        match self {
            Self::V4(_) => "v4",
            Self::V6(_) => "v6",
            Self::V6Net(_) => "v6_net",
        }
    }
}

impl fmt::Display for BanKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(addr) => write!(f, "{addr}"),
            Self::V6(addr) => write!(f, "{addr}"),
            Self::V6Net(prefix) => write!(f, "{}/64", ipv6_net64(*prefix)),
        }
    }
}

impl FromStr for BanKey {
    type Err = BanKeyParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.len() > MAX_ERROR_GOT_CHARS {
            return Err(BanKeyParseError {
                got: truncate_error_got(trimmed),
            });
        }
        if let Some((addr_str, len_str)) = trimmed.split_once('/') {
            let Ok(prefix_len) = len_str.parse::<u8>() else {
                return Err(BanKeyParseError {
                    got: truncate_error_got(trimmed),
                });
            };
            return match (addr_str.parse::<IpAddr>(), prefix_len) {
                (Ok(IpAddr::V4(v4)), 32) => Ok(Self::V4(v4)),
                (Ok(IpAddr::V6(v6)), 128) => Ok(Self::V6(v6)),
                (Ok(IpAddr::V6(v6)), 64) => Ok(Self::v6_net(v6)),
                _ => Err(BanKeyParseError {
                    got: truncate_error_got(trimmed),
                }),
            };
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            Ok(Self::from_ip(ip))
        } else {
            Err(BanKeyParseError {
                got: truncate_error_got(trimmed),
            })
        }
    }
}

/// Provenance of an active ban (shown in `hopak defense bans`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BanOrigin {
    /// Triggered by `hopak-quinn` cryptographic telemetry.
    QuinnCrypto,
    /// Triggered by Linux kernel `nftables` meter (`nflog` group 88) and escalated by `UdpDefense`.
    KernelMeter,
    /// Triggered by `hopak-engine` userspace receiver (iOS / embedded).
    EngineUserspace,
    /// Explicitly added by an operator via `hopak defense ban`.
    Manual,
}

impl BanOrigin {
    /// Canonical lowercase label for CLI tables and IPC.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuinnCrypto => "quinn_crypto",
            Self::KernelMeter => "kernel_meter",
            Self::EngineUserspace => "engine_userspace",
            Self::Manual => "manual",
        }
    }
}

impl fmt::Display for BanOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Input events fed into [`UdpDefense::step`](super::UdpDefense::step).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefenseEvent {
    /// Periodic driver tick (`STATS_TICK_BUSY = 1s` under attack / `STATS_TICK_IDLE = 5s` idle, or
    /// at [`UdpDefense::next_deadline`](super::UdpDefense::next_deadline)).
    Tick,
    /// Kernel named-counter deltas polled via `NETLINK_NETFILTER` (`NFT_MSG_GETOBJ`) on each tick.
    KernelCounters {
        /// `(local_port, delta_packets)` from `defense_flood_drop_<port>` driving Flood Mode.
        port_flood_drops: Vec<(u16, u64)>,
    },
    /// Coalesced invalid-packet batch from `PeerMuxSocket`, `hopak-engine`, or `NflogReader`.
    Reject {
        /// Outer source IP address of the offending datagram(s).
        src_ip: IpAddr,
        /// Outer UDP source port.
        src_port: u16,
        /// Protected local UDP tunnel port (`51820`–`51823`).
        local_port: u16,
        /// Rejection classification.
        reason: RejectReason,
        /// Number of coalesced packets in this batch.
        count: u32,
    },
    /// Direct kernel `nflog` auto-ban notification for a `/32`, `/128`, or `/64` key
    /// (`hpk:ban4 `, `hpk:ban6 `, or `hpk:ban6n `).
    KernelAutoban {
        /// Scope that kernel `nftables` auto-banned.
        key: BanKey,
        /// Protected local UDP tunnel port where the excess occurred.
        local_port: u16,
    },
    /// Confirmed authenticated peer endpoint observed via `snapshot()` (`rx_bytes` rising) or
    /// `PeerMuxSocket` (`confirm_authenticated_rx` / `on_handshake_complete`).
    PeerAuthenticated {
        /// Confirmed remote `(ip, port)` endpoint.
        endpoint: SocketAddr,
        /// Local UDP tunnel port where traffic arrived.
        local_port: u16,
    },
    /// `PathManager` is about to probe candidate endpoints (unbans and temporarily exempts exact
    /// endpoints without granting IP-wide immunity).
    ProbeCandidates {
        /// Candidate remote `(ip, port)` endpoints from `PathOffer` / `PathAnswer` / roster.
        endpoints: Vec<SocketAddr>,
    },
    /// `PathManager` probe step failed without commit; evict unconfirmed candidate endpoints.
    ProbeCandidatesFailed {
        /// Unconfirmed candidate endpoints to evict.
        endpoints: Vec<SocketAddr>,
    },
    /// Peer removed or revoked by a new `Netmap`; immediately evict its endpoints (and IP only
    /// when no other active peer shares that CGNAT/LAN IP).
    PeerRevoked {
        /// Revoked peer's known endpoints.
        endpoints: Vec<SocketAddr>,
    },
    /// Replace the dynamic allowlist (mesh prefixes, own interface IPs, operator CIDRs).
    UpdateAllowlist(Vec<IpNet>),
    /// Operator manual ban (`hopak defense ban`). Refused for allowlisted or known-peer IPs.
    ManualBan {
        /// Target `/32`, `/128`, or `/64` ban key.
        key: BanKey,
        /// Requested ban duration (clamped to `1 s ..= 24 h`).
        ttl: Duration,
    },
    /// Operator manual unban (`hopak defense unban`).
    ManualUnban {
        /// Target `/32`, `/128`, or `/64` ban key.
        key: BanKey,
    },
    /// iOS / constrained-memory low-headroom callback (`< 8 MiB` headroom): shrink non-essential
    /// tracking tables while preserving active bans and known peers.
    ShedMemory,
}

/// Deterministic side-effect commands returned by [`UdpDefense::step`](super::UdpDefense::step)
/// for Ring-2/3 drivers (`BanHandle` and `FastDropCache`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefenseAction {
    /// Insert or refresh a ban in kernel `@udp_ban_*` / `@udp_ban_v6_net` and `FastDropCache`.
    InstallBan {
        /// Ban scope key.
        key: BanKey,
        /// Expiry duration to write per element.
        ttl: Duration,
        /// Provenance of the ban.
        origin: BanOrigin,
    },
    /// Explicitly remove a ban from kernel sets and `FastDropCache`.
    RemoveBan {
        /// Ban scope key to remove.
        key: BanKey,
    },
    /// Install or refresh exact `(ip, port)` in `@known_peer_ep_*` and optionally IP in
    /// `@known_peer_*`.
    UpsertKnownPeer {
        /// Exact peer endpoint `(ip, port)`.
        endpoint: SocketAddr,
        /// TTL for `@known_peer_ep_*`.
        ep_ttl: Duration,
        /// Optional TTL for IP-wide `@known_peer_*` (`None` for unconfirmed probe candidates).
        ip_ttl: Option<Duration>,
    },
    /// Immediately evict an endpoint (and IP iff `remove_ip` is `true`, i.e. ref-count hit 0) from
    /// `@known_peer_ep_*` / `@known_peer_*`.
    RemoveKnownPeer {
        /// Endpoint to evict from `@known_peer_ep_*`.
        endpoint: SocketAddr,
        /// Whether to also evict `endpoint.ip()` from `@known_peer_*`.
        remove_ip: bool,
    },
    /// Arm or refresh Flood Mode on `local_port` (`@flood_ports` with dead-man `ttl`).
    SetFloodPort {
        /// Protected local UDP tunnel port.
        local_port: u16,
        /// Dead-man kernel timeout (`120 s` default).
        ttl: Duration,
    },
    /// Disarm Flood Mode on `local_port` (delete from `@flood_ports`).
    ClearFloodPort {
        /// Protected local UDP tunnel port.
        local_port: u16,
    },
}
