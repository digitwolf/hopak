//! Deterministic `nft -f -` generator and `NETLINK_NETFILTER` dynamic-set handle for
//! `table inet hopak-edge` (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §4).
//!
//! Keeping Edge Shield in its own table `inet hopak-edge` isolates home perimeter rules, Threat IP sets,
//! quarantine sets, and the fail-open gate from `inet hopak` (`@pinned`, `@udp_ban_*`). Non-destructive
//! reloads flush chains and static sets atomically while preserving live elements in `@edge_threat_v4`,
//! `@edge_threat_v6`, `@edge_quarantine_v4`, and `@edge_fail_open_active`.

use std::fmt::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use hopak_core::edge::{EXT_EXIT_INTERFACE, EdgeMode, Ipv6Mode, LanTopology};
use hopak_core::{DeviceId, EXIT_BLOCKED_V4, EXIT_BLOCKED_V6, IpNet};

use crate::filter::{coalesce_v4_intervals, v4_interval};
use crate::filter_defense::{coalesce_v6_intervals, v6_interval};
use crate::nft_batch::{BanError, BanHandle, NfSetKey};
use crate::policy_route::{EDGE_BYPASS_MARK, EDGE_DNS_MARK, EDGE_MARK_MASK};
use crate::uplink::IfName;

/// Full nftables family and table name for Home Edge Shield.
pub const EDGE_TABLE: &str = "inet hopak-edge";

/// Bare table name used in `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) operations.
pub const EDGE_TABLE_NAME: &str = "hopak-edge";

/// `nfnetlink_log` multicast group for Edge Shield threat telemetry (distinct from UDP defense group `88`).
pub const EDGE_NFLOG_GROUP: u16 = 89;

/// Packet header snapshot length for Edge Shield `nflog` messages (covers IPv4/IPv6 + TCP/UDP/ICMP headers).
pub const EDGE_NFLOG_SNAPLEN: u32 = 128;

/// Dynamic set holding C2/botnet/ransomware IPv4 addresses (`timeout` enabled).
pub const EDGE_THREAT_V4_SET: &str = "edge_threat_v4";
/// Dynamic set holding C2/botnet/ransomware IPv6 addresses (`timeout` enabled).
pub const EDGE_THREAT_V6_SET: &str = "edge_threat_v6";
/// Static coalesced interval set holding external threat-IP feed IPv4 CIDRs (`flags interval`).
pub const EDGE_THREAT_CIDR_V4_SET: &str = "edge_threat_cidr_v4";
/// Static coalesced interval set holding external threat-IP feed IPv6 CIDRs (`flags interval`).
pub const EDGE_THREAT_CIDR_V6_SET: &str = "edge_threat_cidr_v6";
/// Maximum number of CIDRs emitted per `add element` statement in `nft -f -` transactions.
/// Keeps individual script lines bounded for large threat-IP sets up to 65,536 entries.
const NFT_ELEMENT_CHUNK_SIZE: usize = 256;
/// Dynamic set holding quarantined LAN IPv4 client addresses (Bridge Mode only).
pub const EDGE_QUARANTINE_V4_SET: &str = "edge_quarantine_v4";
/// Dynamic set holding quarantined LAN IPv6 client addresses (Bridge Mode only).
pub const EDGE_QUARANTINE_V6_SET: &str = "edge_quarantine_v6";

/// Curated well-known public DNS-over-HTTPS (`DoH`) resolver IPv4 endpoints blocked on port `443`
/// when `enforce_dns == true` (Cloudflare, Google, Quad9, `OpenDNS`, `NextDNS`).
pub const DEFAULT_DOH_V4: [Ipv4Addr; 10] = [
    Ipv4Addr::new(1, 0, 0, 1),
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 4, 4),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(9, 9, 9, 9),
    Ipv4Addr::new(45, 90, 28, 0),
    Ipv4Addr::new(45, 90, 30, 0),
    Ipv4Addr::new(149, 112, 112, 112),
    Ipv4Addr::new(208, 67, 220, 220),
    Ipv4Addr::new(208, 67, 222, 222),
];

/// Curated well-known public DNS-over-HTTPS (`DoH`) resolver IPv6 endpoints blocked on port `443`
/// when `enforce_dns == true` (Cloudflare, Google, Quad9, `OpenDNS`).
pub const DEFAULT_DOH_V6: [Ipv6Addr; 8] = [
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    Ipv6Addr::new(0x2620, 0x00FE, 0, 0, 0, 0, 0, 0x0009),
    Ipv6Addr::new(0x2620, 0x00FE, 0, 0, 0, 0, 0, 0x00FE),
    Ipv6Addr::new(0x2620, 0x0119, 0x0035, 0, 0, 0, 0, 0x0035),
    Ipv6Addr::new(0x2620, 0x0119, 0x0053, 0, 0, 0, 0, 0x0053),
];
/// Dynamic sentinel set (`mark`) whose zero sentinel (`0x0`) opens the LAN -> WAN fail-open gate with
/// zero `nft` fork/exec.
pub const EDGE_FAIL_OPEN_SET: &str = "edge_fail_open_active";
/// Dynamic sentinel set (`mark`) whose zero sentinel (`0x0`) marks router-originated DNS queries with
/// [`EDGE_DNS_MARK`] so upstream DNS resolves through `table 87` (the active exit tunnel).
pub const EDGE_DNS_VIA_EXIT_SET: &str = "edge_dns_via_exit";

/// Hard capacity of kernel `@edge_threat_v4` and `@edge_threat_v6` sets.
pub const MAX_EDGE_THREAT_SET_SIZE: u32 = 65_536;
/// Hard capacity of kernel `@edge_quarantine_v4` set.
pub const MAX_EDGE_QUARANTINE_SET_SIZE: u32 = 1_024;
/// Per-client new-flow rate limit (flows/sec) before triggering `hpk:edge-scan` telemetry.
pub const EDGE_SCAN_RATE_PER_SEC: u32 = 60;
/// Burst allowance for per-client new-flow rate meter.
pub const EDGE_SCAN_BURST: u32 = 120;

/// Four zero bytes matching `meta mark & 0x0` in both host byte orders.
const MARK_SENTINEL: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
/// Dead-man timeout applied when inserting sentinel elements (refreshed on tick while active).
const FAIL_OPEN_SENTINEL_TTL: Duration = Duration::from_hours(24);

/// All named kernel counters declared inside `table inet hopak-edge`.
pub const EDGE_KERNEL_COUNTER_NAMES: [&str; 12] = [
    "edge_wan_bogon_drop",
    "edge_lan_spoof_drop",
    "edge_wan_in_drop",
    "edge_lan_in_drop",
    "edge_invalid_drop",
    "edge_quarantine_drop",
    "edge_wan_fwd_drop",
    "edge_tunnel_in_drop",
    "edge_threat_ip_drop",
    "edge_egress_drop",
    "edge_killswitch_drop",
    "edge_exit_pass",
];

/// Pure input parameters for rendering `table inet hopak-edge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeFilterConfig {
    /// Upstream ISP WAN interface (e.g., `eth0` connected to Xfinity modem).
    pub wan_if: IfName,
    /// Downstream home LAN interface (e.g., `eth1` connected to Eero Wi-Fi).
    pub lan_if: IfName,
    /// Home LAN IPv4 prefix (e.g., `192.168.50.0/24` in Bridge Mode or `172.16.87.0/30` in Drop-In Mode).
    pub lan_cidr: IpNet,
    /// Router's own IPv4 gateway address on `lan_if`.
    pub lan_gw_ip: Ipv4Addr,
    /// Connected IPv4 prefix on `wan_if`, if any. If Xfinity modem runs in Gateway Mode (RFC 1918 WAN),
    /// matching bogon ranges are automatically excluded from `@wan_bogon_v4` so WAN DHCP keeps working.
    pub wan_connected_v4: Option<IpNet>,
    /// Hopak mesh IPv4 prefix (`mesh4`).
    pub mesh4: IpNet,
    /// Hopak mesh IPv6 ULA `/48` prefix.
    pub mesh6_ula: IpNet,
    /// Active outer UDP tunnel ports allowed inbound on `wan_if` (already defended by §5.9 `raw_prerouting`).
    pub outer_tunnel_ports: Vec<u16>,
    /// Operating posture (`Enforce` or `Monitor`; `Off` uses [`edge_teardown_script`]).
    pub mode: EdgeMode,
    /// Eero topology (`Bridge` or `NatDownstream`).
    pub lan_topology: LanTopology,
    /// IPv6 handling (`BlockLanLeak` or `Tunnel`).
    pub ipv6_mode: Ipv6Mode,
    /// Whether to intercept hardcoded LAN port-53 DNS via DNAT and block `DoT` (`853`) / `@edge_doh_v4`.
    pub enforce_dns: bool,
    /// Explicit LAN IPv4 prefixes allowed to bypass the exit tunnel directly via WAN.
    pub bypass_v4: Vec<IpNet>,
    /// Explicit LAN IPv4 prefixes allowed router SSH (`22`) and optional modem UI access.
    pub admin_v4: Vec<IpNet>,
    /// Explicit LAN IPv4 prefixes exempt from transparent port-53 DNS DNAT / `DoT` / `DoH` blocking.
    pub dns_bypass_v4: Vec<IpNet>,
    /// Explicit LAN IPv6 prefixes exempt from transparent port-53 DNS DNAT / `DoT` / `DoH` blocking.
    pub dns_bypass_v6: Vec<IpNet>,
    /// Optional Xfinity cable modem UI IPv4 (e.g., `192.168.100.1`) reachable only from `admin_v4`.
    pub modem_ui_ip: Option<Ipv4Addr>,
    /// Whether LAN clients may initiate connections to Hopak mesh prefixes (`false` = zero-trust).
    pub allow_lan_to_mesh: bool,
    /// Known public `DoH` resolver IPv4 addresses blocked when `enforce_dns == true`.
    pub doh_v4: Vec<Ipv4Addr>,
    /// Known public `DoH` resolver IPv6 addresses blocked when `enforce_dns == true`.
    pub doh_v6: Vec<Ipv6Addr>,
    /// Coalesced external threat-IP IPv4 CIDRs loaded into `@edge_threat_cidr_v4` (`flags interval`).
    pub threat_cidr_v4: Vec<IpNet>,
    /// Coalesced external threat-IP IPv6 CIDRs loaded into `@edge_threat_cidr_v6` (`flags interval`).
    pub threat_cidr_v6: Vec<IpNet>,
    /// Whether to emit `nflog` group `89` helper rules (stripped via [`EdgeFilterScript::without_nflog`]).
    pub emit_nflog: bool,
}

/// Rendered `nft -f -` transaction for `table inet hopak-edge`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EdgeFilterScript {
    text: String,
}

impl EdgeFilterScript {
    /// Returns the raw `nft -f -` script text.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Returns a copy of this script with `log ... group 89 snaplen 128` lines omitted so kernels without
    /// `nfnetlink_log` retain full enforcement and `NFT_MSG_GETOBJ` counters.
    #[must_use]
    pub fn without_nflog(&self) -> Self {
        let needle = format!("group {EDGE_NFLOG_GROUP} snaplen {EDGE_NFLOG_SNAPLEN}");
        if !self.text.contains(&needle) {
            return self.clone();
        }
        let mut text = String::with_capacity(self.text.len());
        for line in self.text.split_inclusive('\n') {
            if line.contains(&needle) {
                continue;
            }
            text.push_str(line);
        }
        Self { text }
    }
}

struct Out(String);

impl Out {
    fn new() -> Self {
        Self(String::with_capacity(8192))
    }

    fn line(&mut self, args: fmt::Arguments<'_>) {
        // Writing to a `String` is infallible in Rust's `fmt::Write`.
        let _ignored = self.0.write_fmt(args);
        self.0.push('\n');
    }

    fn raw(&mut self, s: &str) {
        self.0.push_str(s);
        self.0.push('\n');
    }
}

/// Renders the non-destructive atomic `nft -f -` transaction for `table inet hopak-edge`.
///
/// The preamble idempotently creates the table, dynamic sets, named counters, and chains, then flushes
/// only chains and static sets so live `@edge_threat_*`, `@edge_quarantine_v4`, and
/// `@edge_fail_open_active` elements survive configuration reloads without dropping state.
pub fn render_edge_table(cfg: &EdgeFilterConfig) -> EdgeFilterScript {
    let mut out = Out::new();
    render_preamble(&mut out, cfg);
    populate_static_sets(&mut out, cfg);
    out.line(format_args!("table {EDGE_TABLE} {{"));
    render_helper_chains(&mut out, cfg);
    render_raw_and_nat(&mut out, cfg);
    render_input_chain(&mut out, cfg);
    render_forward_chain(&mut out, cfg);
    render_postrouting_chain(&mut out, cfg);
    out.raw("}");
    EdgeFilterScript { text: out.0 }
}

fn render_preamble(out: &mut Out, cfg: &EdgeFilterConfig) {
    out.line(format_args!(
        "# Table {EDGE_TABLE}, generated by hopak Edge Shield \
         (DESIGN.md section 5.10; mode={}, topology={}).",
        cfg.mode, cfg.lan_topology
    ));
    out.line(format_args!("add table {EDGE_TABLE}"));
    out.line(format_args!(
        "add set {EDGE_TABLE} {EDGE_THREAT_V4_SET} \
         {{ type ipv4_addr; flags dynamic, timeout; size {MAX_EDGE_THREAT_SET_SIZE}; }}"
    ));
    out.line(format_args!(
        "add set {EDGE_TABLE} {EDGE_THREAT_V6_SET} \
         {{ type ipv6_addr; flags dynamic, timeout; size {MAX_EDGE_THREAT_SET_SIZE}; }}"
    ));
    out.line(format_args!(
        "add set {EDGE_TABLE} {EDGE_QUARANTINE_V4_SET} \
         {{ type ipv4_addr; flags dynamic, timeout; size {MAX_EDGE_QUARANTINE_SET_SIZE}; }}"
    ));
    out.line(format_args!(
        "add set {EDGE_TABLE} {EDGE_QUARANTINE_V6_SET} \
         {{ type ipv6_addr; flags dynamic, timeout; size {MAX_EDGE_QUARANTINE_SET_SIZE}; }}"
    ));
    out.line(format_args!(
        "add set {EDGE_TABLE} {EDGE_FAIL_OPEN_SET} {{ type mark; flags dynamic, timeout; size 4; }}"
    ));
    out.line(format_args!(
        "add set {EDGE_TABLE} {EDGE_DNS_VIA_EXIT_SET} {{ type mark; flags dynamic, timeout; size 4; }}"
    ));
    for (name, ty) in [
        ("wan_bogon_v4", "ipv4_addr; flags interval"),
        ("wan_bogon_v6", "ipv6_addr; flags interval"),
        ("edge_bypass_v4", "ipv4_addr; flags interval"),
        ("edge_admin_v4", "ipv4_addr; flags interval"),
        ("edge_dns_bypass_v4", "ipv4_addr; flags interval"),
        ("edge_dns_bypass_v6", "ipv6_addr; flags interval"),
        (EDGE_THREAT_CIDR_V4_SET, "ipv4_addr; flags interval"),
        (EDGE_THREAT_CIDR_V6_SET, "ipv6_addr; flags interval"),
        ("edge_doh_v4", "ipv4_addr"),
        ("edge_doh_v6", "ipv6_addr"),
        ("edge_outer_ports", "inet_service"),
    ] {
        out.line(format_args!("add set {EDGE_TABLE} {name} {{ type {ty}; }}"));
    }
    for counter in EDGE_KERNEL_COUNTER_NAMES {
        out.line(format_args!("add counter {EDGE_TABLE} {counter}"));
    }
    for extra in [
        "edge_rogue_dns_dnat",
        "edge_dot_block",
        "edge_doh_block",
        "edge_bypass_pass",
        "edge_failopen_pass",
    ] {
        out.line(format_args!("add counter {EDGE_TABLE} {extra}"));
    }
    render_preamble_chains(out);
    for set_name in [
        "wan_bogon_v4",
        "wan_bogon_v6",
        "edge_bypass_v4",
        "edge_admin_v4",
        "edge_dns_bypass_v4",
        "edge_dns_bypass_v6",
        EDGE_THREAT_CIDR_V4_SET,
        EDGE_THREAT_CIDR_V6_SET,
        "edge_doh_v4",
        "edge_doh_v6",
        "edge_outer_ports",
    ] {
        out.line(format_args!("flush set {EDGE_TABLE} {set_name}"));
    }
}

fn render_preamble_chains(out: &mut Out) {
    let base_chains = [
        (
            "edge_raw_pre",
            "type filter hook prerouting priority raw; policy accept;",
        ),
        (
            "edge_prerouting_nat",
            "type nat hook prerouting priority dstnat; policy accept;",
        ),
        (
            "edge_mangle_pre",
            "type filter hook prerouting priority mangle; policy accept;",
        ),
        (
            "edge_dns_output",
            "type route hook output priority mangle; policy accept;",
        ),
        (
            "edge_input",
            "type filter hook input priority filter - 10; policy accept;",
        ),
        (
            "edge_forward",
            "type filter hook forward priority filter - 10; policy accept;",
        ),
        (
            "edge_postrouting_nat",
            "type nat hook postrouting priority srcnat; policy accept;",
        ),
    ];
    let helper_chains = [
        "edge_log_wan_drop",
        "edge_log_threat_ip",
        "edge_log_quarantine",
        "edge_log_egress",
        "edge_log_scan",
        "edge_log_killswitch",
    ];
    for (ch, spec) in base_chains {
        out.line(format_args!("add chain {EDGE_TABLE} {ch} {{ {spec} }}"));
    }
    for ch in helper_chains {
        out.line(format_args!("add chain {EDGE_TABLE} {ch}"));
    }
    for (ch, _) in base_chains {
        out.line(format_args!("flush chain {EDGE_TABLE} {ch}"));
    }
    for ch in helper_chains {
        out.line(format_args!("flush chain {EDGE_TABLE} {ch}"));
    }
}

fn populate_static_sets(out: &mut Out, cfg: &EdgeFilterConfig) {
    let bogon_v4 = wan_bogons_v4(cfg.wan_connected_v4);
    if !bogon_v4.is_empty() {
        out.line(format_args!(
            "add element {EDGE_TABLE} wan_bogon_v4 {{ {} }}",
            bogon_v4.join(", ")
        ));
    }
    let bogon_v6 = wan_bogons_v6();
    if !bogon_v6.is_empty() {
        out.line(format_args!(
            "add element {EDGE_TABLE} wan_bogon_v6 {{ {} }}",
            bogon_v6.join(", ")
        ));
    }
    for (set_name, list) in [
        ("edge_bypass_v4", &cfg.bypass_v4),
        ("edge_admin_v4", &cfg.admin_v4),
        ("edge_dns_bypass_v4", &cfg.dns_bypass_v4),
    ] {
        let elems = coalesce_ipnets_v4(list);
        if !elems.is_empty() {
            out.line(format_args!(
                "add element {EDGE_TABLE} {set_name} {{ {} }}",
                elems.join(", ")
            ));
        }
    }
    let dns_bypass_v6 = coalesce_ipnets_v6(&cfg.dns_bypass_v6);
    if !dns_bypass_v6.is_empty() {
        out.line(format_args!(
            "add element {EDGE_TABLE} edge_dns_bypass_v6 {{ {} }}",
            dns_bypass_v6.join(", ")
        ));
    }
    let threat_cidr_v4 = coalesce_ipnets_v4(&cfg.threat_cidr_v4);
    for chunk in threat_cidr_v4.chunks(NFT_ELEMENT_CHUNK_SIZE) {
        out.line(format_args!(
            "add element {EDGE_TABLE} {EDGE_THREAT_CIDR_V4_SET} {{ {} }}",
            chunk.join(", ")
        ));
    }
    let threat_cidr_v6 = coalesce_ipnets_v6(&cfg.threat_cidr_v6);
    for chunk in threat_cidr_v6.chunks(NFT_ELEMENT_CHUNK_SIZE) {
        out.line(format_args!(
            "add element {EDGE_TABLE} {EDGE_THREAT_CIDR_V6_SET} {{ {} }}",
            chunk.join(", ")
        ));
    }
    if !cfg.doh_v4.is_empty() {
        let mut doh_v4 = cfg.doh_v4.clone();
        doh_v4.sort_unstable();
        doh_v4.dedup();
        let elems: Vec<String> = doh_v4.iter().map(ToString::to_string).collect();
        out.line(format_args!(
            "add element {EDGE_TABLE} edge_doh_v4 {{ {} }}",
            elems.join(", ")
        ));
    }
    if !cfg.doh_v6.is_empty() {
        let mut doh_v6 = cfg.doh_v6.clone();
        doh_v6.sort_unstable();
        doh_v6.dedup();
        let elems: Vec<String> = doh_v6.iter().map(ToString::to_string).collect();
        out.line(format_args!(
            "add element {EDGE_TABLE} edge_doh_v6 {{ {} }}",
            elems.join(", ")
        ));
    }
    if !cfg.outer_tunnel_ports.is_empty() {
        let mut ports = cfg.outer_tunnel_ports.clone();
        ports.sort_unstable();
        ports.dedup();
        let elems: Vec<String> = ports.iter().map(ToString::to_string).collect();
        out.line(format_args!(
            "add element {EDGE_TABLE} edge_outer_ports {{ {} }}",
            elems.join(", ")
        ));
    }
}

fn render_helper_chains(out: &mut Out, cfg: &EdgeFilterConfig) {
    let monitor = cfg.mode == EdgeMode::Monitor;
    let reject_or_accept = if monitor {
        "accept"
    } else {
        "reject with icmpx admin-prohibited"
    };
    let drop_or_accept = if monitor { "accept" } else { "drop" };
    write_helper_chain(
        out,
        "edge_log_wan_drop",
        if monitor {
            "hpk:mon-edge-wan "
        } else {
            "hpk:edge-wan "
        },
        drop_or_accept,
        cfg.emit_nflog,
    );
    write_helper_chain(
        out,
        "edge_log_threat_ip",
        if monitor {
            "hpk:mon-edge-threat "
        } else {
            "hpk:edge-threat "
        },
        reject_or_accept,
        cfg.emit_nflog,
    );
    write_helper_chain(
        out,
        "edge_log_quarantine",
        if monitor {
            "hpk:mon-edge-quar "
        } else {
            "hpk:edge-quar "
        },
        drop_or_accept,
        cfg.emit_nflog,
    );
    write_helper_chain(
        out,
        "edge_log_egress",
        if monitor {
            "hpk:mon-edge-egress "
        } else {
            "hpk:edge-egress "
        },
        drop_or_accept,
        cfg.emit_nflog,
    );
    write_helper_chain(out, "edge_log_scan", "hpk:edge-scan ", "return", cfg.emit_nflog);
    write_helper_chain(
        out,
        "edge_log_killswitch",
        if monitor {
            "hpk:mon-edge-ks "
        } else {
            "hpk:edge-ks "
        },
        reject_or_accept,
        cfg.emit_nflog,
    );
}

fn render_raw_and_nat(out: &mut Out, cfg: &EdgeFilterConfig) {
    let wan = cfg.wan_if.as_str();
    let lan = cfg.lan_if.as_str();
    let monitor = cfg.mode == EdgeMode::Monitor;

    out.raw("\tchain edge_raw_pre {");
    out.raw("\t\ttype filter hook prerouting priority raw; policy accept;");
    if !monitor {
        out.raw("\t\ttcp flags & (fin|syn|rst|psh|ack|urg) == 0 drop");
        out.raw("\t\ttcp flags & (fin|syn) == (fin|syn) drop");
        out.raw("\t\ttcp flags & (syn|rst) == (syn|rst) drop");
        out.line(format_args!(
            "\t\tiifname \"{wan}\" ip saddr @wan_bogon_v4 counter name edge_wan_bogon_drop drop"
        ));
        out.line(format_args!(
            "\t\tiifname \"{wan}\" ip6 saddr @wan_bogon_v6 counter name edge_wan_bogon_drop drop"
        ));
        // Allow unspecified `::/128` on WAN only for ICMPv6 Neighbor Solicitation (RFC 4862 DAD).
        out.line(format_args!(
            "\t\tiifname \"{wan}\" ip6 saddr ::/128 meta l4proto != ipv6-icmp \
             counter name edge_wan_bogon_drop drop"
        ));
        out.line(format_args!(
            "\t\tiifname \"{wan}\" ip6 saddr ::/128 icmpv6 type != nd-neighbor-solicit \
             counter name edge_wan_bogon_drop drop"
        ));
        out.line(format_args!(
            "\t\tiifname \"{lan}\" ip saddr != {{ {}, 0.0.0.0 }} counter name edge_lan_spoof_drop drop",
            cfg.lan_cidr
        ));
    }
    out.raw("\t}");

    out.raw("\tchain edge_prerouting_nat {");
    out.raw("\t\ttype nat hook prerouting priority dstnat; policy accept;");
    if cfg.enforce_dns && !monitor {
        out.line(format_args!(
            "\t\tiifname \"{lan}\" ip daddr != {} ip saddr != @edge_dns_bypass_v4 \
             meta l4proto {{ udp, tcp }} th dport 53 counter name edge_rogue_dns_dnat redirect to :53",
            cfg.lan_gw_ip
        ));
        out.line(format_args!(
            "\t\tiifname \"{lan}\" fib daddr type != local ip6 saddr != @edge_dns_bypass_v6 \
             meta l4proto {{ udp, tcp }} th dport 53 counter name edge_rogue_dns_dnat redirect to :53"
        ));
    }
    out.raw("\t}");

    out.raw("\tchain edge_mangle_pre {");
    out.raw("\t\ttype filter hook prerouting priority mangle; policy accept;");
    out.line(format_args!(
        "\t\tiifname \"{lan}\" ip saddr @edge_bypass_v4 \
         meta mark set (meta mark & 0xff00ffff) | {EDGE_BYPASS_MARK:#010x}"
    ));
    out.raw("\t}");

    out.raw("\tchain edge_dns_output {");
    out.raw("\t\ttype route hook output priority mangle; policy accept;");
    out.line(format_args!(
        "\t\toifname != {{ \"lo\", \"{lan}\" }} meta l4proto {{ udp, tcp }} th dport {{ 53, 853 }} \
         meta mark & 0x0 @{EDGE_DNS_VIA_EXIT_SET} \
         meta mark set (meta mark & 0xff00ffff) | {EDGE_DNS_MARK:#010x}"
    ));
    out.raw("\t}");
}

fn render_input_chain(out: &mut Out, cfg: &EdgeFilterConfig) {
    let wan = cfg.wan_if.as_str();
    let lan = cfg.lan_if.as_str();
    let ext = EXT_EXIT_INTERFACE;
    let monitor = cfg.mode == EdgeMode::Monitor;

    out.raw("\tchain edge_input {");
    out.raw("\t\ttype filter hook input priority filter - 10; policy accept;");
    out.line(format_args!(
        "\t\tiifname != {{ \"{wan}\", \"{lan}\", \"{ext}\" }} return"
    ));
    out.raw("\t\tct state invalid drop");
    out.raw("\t\tct state { established, related } accept");
    out.line(format_args!("\t\tiifname \"{ext}\" drop"));
    out.line(format_args!(
        "\t\tiifname \"{wan}\" udp sport 67 udp dport 68 accept"
    ));
    out.line(format_args!(
        "\t\tiifname \"{wan}\" ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept"
    ));
    out.line(format_args!(
        "\t\tiifname \"{wan}\" icmp type {{ destination-unreachable, time-exceeded }} accept"
    ));
    out.line(format_args!(
        "\t\tiifname \"{wan}\" \
         icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded }} accept"
    ));
    out.line(format_args!(
        "\t\tiifname \"{wan}\" icmpv6 type nd-redirect counter name edge_wan_in_drop drop"
    ));
    out.line(format_args!(
        "\t\tiifname \"{wan}\" ip6 hoplimit 255 \
         icmpv6 type {{ nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept"
    ));
    out.line(format_args!(
        "\t\tiifname \"{wan}\" ip saddr @{EDGE_THREAT_CIDR_V4_SET} \
         counter name edge_threat_ip_drop goto edge_log_wan_drop"
    ));
    out.line(format_args!(
        "\t\tiifname \"{wan}\" ip6 saddr @{EDGE_THREAT_CIDR_V6_SET} \
         counter name edge_threat_ip_drop goto edge_log_wan_drop"
    ));
    out.line(format_args!(
        "\t\tiifname \"{wan}\" udp dport @edge_outer_ports accept"
    ));
    out.line(format_args!(
        "\t\tiifname \"{wan}\" counter name edge_wan_in_drop goto edge_log_wan_drop"
    ));
    out.line(format_args!("\t\tiifname \"{lan}\" udp dport 67 accept"));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" meta l4proto {{ udp, tcp }} th dport 53 accept"
    ));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" icmp type echo-request limit rate 20/second accept"
    ));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" ip saddr @edge_admin_v4 tcp dport 22 accept"
    ));
    if !monitor {
        out.line(format_args!(
            "\t\tiifname \"{lan}\" counter name edge_lan_in_drop drop"
        ));
    }
    out.raw("\t}");
}

fn render_forward_chain(out: &mut Out, cfg: &EdgeFilterConfig) {
    let wan = cfg.wan_if.as_str();
    let lan = cfg.lan_if.as_str();
    let mesh = DeviceId::Mesh.interface();
    let gw = DeviceId::Gateway.interface();
    let ext = EXT_EXIT_INTERFACE;
    let monitor = cfg.mode == EdgeMode::Monitor;

    out.raw("\tchain edge_forward {");
    out.raw("\t\ttype filter hook forward priority filter - 10; policy accept;");
    out.line(format_args!(
        "\t\tiifname != {{ \"{lan}\", \"{wan}\", \"{ext}\" }} \
         oifname != {{ \"{lan}\", \"{wan}\", \"{ext}\" }} return"
    ));
    out.raw("\t\tct state invalid counter name edge_invalid_drop drop");
    out.line(format_args!(
        "\t\tiifname \"{ext}\" oifname {{ \"{mesh}\", \"{gw}\" }} drop"
    ));
    out.line(format_args!(
        "\t\tiifname {{ \"{mesh}\", \"{gw}\" }} oifname \"{ext}\" drop"
    ));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" oifname {{ \"{mesh}\", \"{ext}\" }} \
         tcp flags syn tcp option maxseg size set rt mtu"
    ));
    out.line(format_args!(
        "\t\tiifname {{ \"{mesh}\", \"{ext}\" }} oifname \"{lan}\" \
         tcp flags syn tcp option maxseg size set rt mtu"
    ));
    if cfg.lan_topology == LanTopology::Bridge {
        out.line(format_args!(
            "\t\tiifname \"{lan}\" ip saddr @{EDGE_QUARANTINE_V4_SET} \
             counter name edge_quarantine_drop goto edge_log_quarantine"
        ));
        out.line(format_args!(
            "\t\tiifname \"{lan}\" ip6 saddr @{EDGE_QUARANTINE_V6_SET} \
             counter name edge_quarantine_drop goto edge_log_quarantine"
        ));
        if !monitor {
            out.line(format_args!(
                "\t\toifname \"{lan}\" ip daddr @{EDGE_QUARANTINE_V4_SET} drop"
            ));
            out.line(format_args!(
                "\t\toifname \"{lan}\" ip6 daddr @{EDGE_QUARANTINE_V6_SET} drop"
            ));
        }
    }
    out.raw("\t\tct state related accept");
    out.raw("\t\tct state established ct direction reply accept");
    out.line(format_args!(
        "\t\tiifname \"{wan}\" ip saddr @{EDGE_THREAT_CIDR_V4_SET} \
         counter name edge_threat_ip_drop goto edge_log_wan_drop"
    ));
    out.line(format_args!(
        "\t\tiifname \"{wan}\" ip6 saddr @{EDGE_THREAT_CIDR_V6_SET} \
         counter name edge_threat_ip_drop goto edge_log_wan_drop"
    ));
    out.line(format_args!(
        "\t\tiifname \"{wan}\" oifname \"{lan}\" counter name edge_wan_fwd_drop goto edge_log_wan_drop"
    ));
    if !monitor {
        out.line(format_args!(
            "\t\tiifname {{ \"{mesh}\", \"{ext}\" }} oifname \"{lan}\" counter name edge_tunnel_in_drop drop"
        ));
    }
    if !cfg.allow_lan_to_mesh && !monitor {
        out.line(format_args!(
            "\t\tiifname \"{lan}\" ip daddr {} counter name edge_egress_drop goto edge_log_egress",
            cfg.mesh4
        ));
        out.line(format_args!(
            "\t\tiifname \"{lan}\" ip6 daddr {} counter name edge_egress_drop goto edge_log_egress",
            cfg.mesh6_ula
        ));
    }
    // Outbound Threat IP blocklist (runs BEFORE exit tunnel, bypass, AND fail-open!).
    render_forward_egress(out, cfg);
    out.raw("\t}");
}

fn render_forward_egress(out: &mut Out, cfg: &EdgeFilterConfig) {
    let wan = cfg.wan_if.as_str();
    let lan = cfg.lan_if.as_str();
    let mesh = DeviceId::Mesh.interface();
    let ext = EXT_EXIT_INTERFACE;
    let monitor = cfg.mode == EdgeMode::Monitor;

    out.line(format_args!(
        "\t\tiifname \"{lan}\" ip daddr @{EDGE_THREAT_V4_SET} \
         counter name edge_threat_ip_drop goto edge_log_threat_ip"
    ));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" ip6 daddr @{EDGE_THREAT_V6_SET} \
         counter name edge_threat_ip_drop goto edge_log_threat_ip"
    ));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" ip saddr != @edge_bypass_v4 ip daddr @{EDGE_THREAT_CIDR_V4_SET} \
         counter name edge_threat_ip_drop goto edge_log_threat_ip"
    ));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" ip6 daddr @{EDGE_THREAT_CIDR_V6_SET} \
         counter name edge_threat_ip_drop goto edge_log_threat_ip"
    ));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" tcp dport {{ 25, 135-139, 445 }} \
         counter name edge_egress_drop goto edge_log_egress"
    ));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" udp dport {{ 135-139, 445 }} \
         counter name edge_egress_drop goto edge_log_egress"
    ));
    if cfg.enforce_dns && !monitor {
        out.line(format_args!(
            "\t\tiifname \"{lan}\" tcp dport 853 ip saddr != @edge_dns_bypass_v4 \
             counter name edge_dot_block reject with tcp reset"
        ));
        out.line(format_args!(
            "\t\tiifname \"{lan}\" tcp dport 853 ip6 saddr != @edge_dns_bypass_v6 \
             counter name edge_dot_block reject with tcp reset"
        ));
        out.line(format_args!(
            "\t\tiifname \"{lan}\" meta l4proto {{ tcp, udp }} th dport 443 ip daddr @edge_doh_v4 \
             ip saddr != @edge_dns_bypass_v4 counter name edge_doh_block reject with icmpx admin-prohibited"
        ));
        out.line(format_args!(
            "\t\tiifname \"{lan}\" meta l4proto {{ tcp, udp }} th dport 443 ip6 daddr @edge_doh_v6 \
             ip6 saddr != @edge_dns_bypass_v6 counter name edge_doh_block reject with icmpx admin-prohibited"
        ));
    }
    out.line(format_args!(
        "\t\tiifname \"{lan}\" ct state new meter edge_lan_new_rate size 2048 \
         {{ ip saddr limit rate over {EDGE_SCAN_RATE_PER_SEC}/second burst {EDGE_SCAN_BURST} packets }} \
         jump edge_log_scan"
    ));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" ct state new meter edge_lan_new_rate_v6 size 2048 \
         {{ ip6 saddr limit rate over {EDGE_SCAN_RATE_PER_SEC}/second burst {EDGE_SCAN_BURST} packets }} \
         jump edge_log_scan"
    ));
    if let Some(modem_ip) = cfg.modem_ui_ip {
        out.line(format_args!(
            "\t\tiifname \"{lan}\" oifname \"{wan}\" ip saddr @edge_admin_v4 ip daddr {modem_ip} \
             tcp dport {{ 80, 443 }} accept"
        ));
    }
    out.line(format_args!(
        "\t\tiifname \"{lan}\" oifname \"{wan}\" ip saddr @edge_bypass_v4 \
         counter name edge_bypass_pass accept"
    ));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" oifname \"{wan}\" meta nfproto ipv4 \
         meta mark & 0x0 @{EDGE_FAIL_OPEN_SET} counter name edge_failopen_pass accept"
    ));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" oifname \"{wan}\" counter name edge_killswitch_drop goto edge_log_killswitch"
    ));
    out.line(format_args!(
        "\t\tiifname \"{lan}\" oifname {{ \"{mesh}\", \"{ext}\" }} meta nfproto ipv4 \
         counter name edge_exit_pass accept"
    ));
    match cfg.ipv6_mode {
        Ipv6Mode::Tunnel => out.line(format_args!(
            "\t\tiifname \"{lan}\" oifname {{ \"{mesh}\", \"{ext}\" }} meta nfproto ipv6 \
             counter name edge_exit_pass accept"
        )),
        Ipv6Mode::BlockLanLeak => out.line(format_args!(
            "\t\tiifname \"{lan}\" oifname {{ \"{mesh}\", \"{ext}\" }} meta nfproto ipv6 \
             reject with icmpv6 admin-prohibited"
        )),
    }
    if !monitor {
        out.raw("\t\tdrop");
    }
}

fn render_postrouting_chain(out: &mut Out, cfg: &EdgeFilterConfig) {
    let wan = cfg.wan_if.as_str();
    let lan = cfg.lan_if.as_str();
    let mesh = DeviceId::Mesh.interface();
    let ext = EXT_EXIT_INTERFACE;
    out.raw("\tchain edge_postrouting_nat {");
    out.raw("\t\ttype nat hook postrouting priority srcnat; policy accept;");
    out.line(format_args!(
        "\t\tiifname \"{lan}\" oifname {{ \"{mesh}\", \"{ext}\", \"{wan}\" }} masquerade"
    ));
    // Router-originated Edge DNS queries rerouted into `table 87` by `edge_dns_output` (`EDGE_DNS_MARK`)
    // must be masqueraded to the tunnel interface's address so `<WAN_ISP_IP>` never leaks into the exit.
    out.line(format_args!(
        "\t\tmeta mark & {EDGE_MARK_MASK:#010x} == {EDGE_DNS_MARK:#010x} \
         oifname {{ \"{mesh}\", \"{ext}\" }} masquerade"
    ));
    out.raw("\t}");
}

/// Renders an atomic `nft -f -` script that cleanly deletes `table inet hopak-edge`.
pub fn edge_teardown_script() -> String {
    format!("add table {EDGE_TABLE}\ndelete table {EDGE_TABLE}\n")
}

fn write_helper_chain(out: &mut Out, name: &str, prefix: &str, verdict: &str, emit_nflog: bool) {
    out.line(format_args!("\tchain {name} {{"));
    if emit_nflog {
        out.line(format_args!(
            "\t\tlimit rate 20/second burst 40 packets log prefix \"{prefix}\" \
             group {EDGE_NFLOG_GROUP} snaplen {EDGE_NFLOG_SNAPLEN}"
        ));
    }
    out.line(format_args!("\t\t{verdict}"));
    out.raw("\t}");
}

/// Computes `@wan_bogon_v4` by taking `EXIT_BLOCKED_V4` and performing exact CIDR interval
/// subtraction of `wan_connected` (when present) rather than dropping an entire enclosing RFC 1918
/// supernet (`HOST-04`). Result is strictly sorted, minimal, and disjoint.
fn wan_bogons_v4(wan_connected: Option<IpNet>) -> Vec<String> {
    let subtract = wan_connected.and_then(|wan| match wan.addr() {
        IpAddr::V4(addr) => v4_interval(addr, wan.prefix_len()),
        IpAddr::V6(_) => None,
    });
    let mut kept = Vec::with_capacity(EXIT_BLOCKED_V4.len() + 8);
    for (net, len) in EXIT_BLOCKED_V4 {
        let Some((b_start, b_end)) = v4_interval(net, len) else {
            continue;
        };
        let Some((s_start, s_end)) = subtract else {
            kept.push((b_start, b_end));
            continue;
        };
        if s_end < b_start || s_start > b_end {
            kept.push((b_start, b_end));
            continue;
        }
        if b_start < s_start {
            kept.push((b_start, s_start - 1));
        }
        if s_end < b_end {
            kept.push((s_end + 1, b_end));
        }
    }
    coalesce_v4_intervals(kept)
        .into_iter()
        .map(|(addr, len)| format_v4_cidr(addr, len))
        .collect()
}

/// Computes `@wan_bogon_v6` for `edge_raw_pre`: all prefixes in `EXIT_BLOCKED_V6` EXCEPT `::/128`
/// (needed for WAN `ICMPv6` NS DAD, restricted by explicit `edge_raw_pre` rules) and `fe80::/10`
/// (needed for WAN `ICMPv6` NDP RA/NS/NA and `DHCPv6-PD` replies, `HOST-03`).
fn wan_bogons_v6() -> Vec<String> {
    let link_local = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 0);
    let intervals: Vec<(u128, u128)> = EXIT_BLOCKED_V6
        .iter()
        .filter(|&&(net, len)| {
            !((net == Ipv6Addr::UNSPECIFIED && len == 128) || (net == link_local && len == 10))
        })
        .filter_map(|&(net, len)| v6_interval(net, len))
        .collect();
    coalesce_v6_intervals(intervals)
        .into_iter()
        .map(|(addr, len)| format_v6_cidr(addr, len))
        .collect()
}

/// Coalesces user-supplied IPv4 prefixes into strictly sorted, disjoint minimal CIDRs so `nft -f`
/// never fails on overlapping `flags interval` elements (`HOST-04`).
fn coalesce_ipnets_v4(list: &[IpNet]) -> Vec<String> {
    let intervals: Vec<(u32, u32)> = list
        .iter()
        .filter_map(|net| match net.addr() {
            IpAddr::V4(addr) => v4_interval(addr, net.prefix_len()),
            IpAddr::V6(_) => None,
        })
        .collect();
    coalesce_v4_intervals(intervals)
        .into_iter()
        .map(|(addr, len)| format_v4_cidr(addr, len))
        .collect()
}

/// Coalesces user-supplied IPv6 prefixes into strictly sorted, disjoint minimal CIDRs so `nft -f`
/// never fails on overlapping `flags interval` elements (`HOST-04`).
fn coalesce_ipnets_v6(list: &[IpNet]) -> Vec<String> {
    let intervals: Vec<(u128, u128)> = list
        .iter()
        .filter_map(|net| match net.addr() {
            IpAddr::V6(addr) => v6_interval(addr, net.prefix_len()),
            IpAddr::V4(_) => None,
        })
        .collect();
    coalesce_v6_intervals(intervals)
        .into_iter()
        .map(|(addr, len)| format_v6_cidr(addr, len))
        .collect()
}

fn format_v4_cidr(addr: Ipv4Addr, len: u8) -> String {
    if len == 32 {
        addr.to_string()
    } else {
        format!("{addr}/{len}")
    }
}

fn format_v6_cidr(addr: Ipv6Addr, len: u8) -> String {
    if len == 128 {
        addr.to_string()
    } else {
        format!("{addr}/{len}")
    }
}

/// Named kernel packet counters polled via `NFT_MSG_GETOBJ` from `table inet hopak-edge`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EdgeKernelCounters {
    /// Packets dropped as WAN bogons/martians pre-conntrack.
    pub wan_bogon_drop: u64,
    /// Packets dropped as spoofed LAN source addresses pre-conntrack.
    pub lan_spoof_drop: u64,
    /// Unsolicited WAN packets dropped at `edge_input`.
    pub wan_in_drop: u64,
    /// Unauthorized LAN packets to the router dropped at `edge_input`.
    pub lan_in_drop: u64,
    /// Invalid conntrack packets dropped at `edge_forward`.
    pub invalid_drop: u64,
    /// Packets dropped from quarantined LAN clients.
    pub quarantine_drop: u64,
    /// Unsolicited WAN -> LAN forwarded packets dropped.
    pub wan_fwd_drop: u64,
    /// Unsolicited tunnel -> LAN forwarded packets dropped.
    pub tunnel_in_drop: u64,
    /// Outbound packets blocked by `@edge_threat_v4` / `@edge_threat_v6`.
    pub threat_ip_drop: u64,
    /// Outbound packets blocked by egress hygiene (`25`, `135-139`, `445`) or LAN->Mesh isolation.
    pub egress_drop: u64,
    /// Outbound LAN -> WAN packets rejected by the fail-closed kill switch.
    pub killswitch_drop: u64,
    /// Outbound packets forwarded cleanly through the encrypted exit tunnel.
    pub exit_pass: u64,
}

/// Direct `NETLINK_NETFILTER` handle for mutating live dynamic sets and polling counters inside
/// `table inet hopak-edge` with zero `nft` subprocess spawns.
#[derive(Debug)]
pub struct EdgeNftHandle {
    inner: BanHandle,
}

impl EdgeNftHandle {
    /// Opens a `NETLINK_NETFILTER` handle bound to `table inet hopak-edge`.
    ///
    /// # Errors
    ///
    /// Returns [`BanError`] if no Tokio runtime is active or the netlink socket cannot be created.
    pub fn open() -> Result<Self, BanError> {
        Ok(Self {
            inner: BanHandle::open_for(EDGE_TABLE_NAME)?,
        })
    }

    /// Toggles `@edge_fail_open_active` (`true` = open LAN->WAN fallback gate; `false` = seal kill switch).
    ///
    /// # Errors
    ///
    /// Returns [`BanError`] on netlink or permission failure.
    pub async fn set_fail_open_gate(&mut self, open: bool) -> Result<(), BanError> {
        let key = [NfSetKey::Ipv4(MARK_SENTINEL)];
        if open {
            self.inner
                .upsert_elements(EDGE_FAIL_OPEN_SET, &key, FAIL_OPEN_SENTINEL_TTL)
                .await
        } else {
            self.inner.delete_elements(EDGE_FAIL_OPEN_SET, &key).await
        }
    }

    /// Toggles `@edge_dns_via_exit` (`true` = mark router-originated DNS queries with [`EDGE_DNS_MARK`]
    /// so they resolve inside `table 87`; `false` = let DNS follow `main` during fail-open fallback).
    ///
    /// # Errors
    ///
    /// Returns [`BanError`] on netlink or permission failure.
    pub async fn set_dns_via_exit(&mut self, via_exit: bool) -> Result<(), BanError> {
        let key = [NfSetKey::Ipv4(MARK_SENTINEL)];
        if via_exit {
            self.inner
                .upsert_elements(EDGE_DNS_VIA_EXIT_SET, &key, FAIL_OPEN_SENTINEL_TTL)
                .await
        } else {
            self.inner.delete_elements(EDGE_DNS_VIA_EXIT_SET, &key).await
        }
    }

    /// Quarantines a LAN IPv4 client in `@edge_quarantine_v4` for `ttl`.
    ///
    /// # Errors
    ///
    /// Returns [`BanError`] on netlink, TTL, or permission failure.
    pub async fn quarantine_v4(&mut self, ip: Ipv4Addr, ttl: Duration) -> Result<(), BanError> {
        self.inner
            .upsert_elements(EDGE_QUARANTINE_V4_SET, &[NfSetKey::Ipv4(ip)], ttl)
            .await
    }

    /// Releases a LAN IPv4 client from `@edge_quarantine_v4`. Idempotent if absent.
    ///
    /// # Errors
    ///
    /// Returns [`BanError`] on netlink or permission failure.
    pub async fn unquarantine_v4(&mut self, ip: Ipv4Addr) -> Result<(), BanError> {
        self.inner
            .delete_elements(EDGE_QUARANTINE_V4_SET, &[NfSetKey::Ipv4(ip)])
            .await
    }

    /// Quarantines a LAN IPv6 client in `@edge_quarantine_v6` for `ttl` (canonicalizing IPv4-mapped
    /// addresses into `@edge_quarantine_v4`).
    ///
    /// # Errors
    ///
    /// Returns [`BanError`] on netlink, TTL, or permission failure.
    pub async fn quarantine_v6(&mut self, ip: Ipv6Addr, ttl: Duration) -> Result<(), BanError> {
        if let Some(v4) = ip.to_ipv4_mapped() {
            return self.quarantine_v4(v4, ttl).await;
        }
        self.inner
            .upsert_elements(EDGE_QUARANTINE_V6_SET, &[NfSetKey::Ipv6(ip)], ttl)
            .await
    }

    /// Releases a LAN IPv6 client from `@edge_quarantine_v6` (or `@edge_quarantine_v4` if IPv4-mapped).
    /// Idempotent if absent.
    ///
    /// # Errors
    ///
    /// Returns [`BanError`] on netlink or permission failure.
    pub async fn unquarantine_v6(&mut self, ip: Ipv6Addr) -> Result<(), BanError> {
        if let Some(v4) = ip.to_ipv4_mapped() {
            return self.unquarantine_v4(v4).await;
        }
        self.inner
            .delete_elements(EDGE_QUARANTINE_V6_SET, &[NfSetKey::Ipv6(ip)])
            .await
    }

    /// Inserts or refreshes a threat IPv4 address in `@edge_threat_v4` with timeout `ttl`.
    ///
    /// # Errors
    ///
    /// Returns [`BanError`] on netlink, TTL, or permission failure.
    pub async fn add_threat_v4(&mut self, ip: Ipv4Addr, ttl: Duration) -> Result<(), BanError> {
        self.inner
            .upsert_elements(EDGE_THREAT_V4_SET, &[NfSetKey::Ipv4(ip)], ttl)
            .await
    }

    /// Removes a threat IPv4 address from `@edge_threat_v4`.
    ///
    /// # Errors
    ///
    /// Returns [`BanError`] on netlink or permission failure.
    pub async fn remove_threat_v4(&mut self, ip: Ipv4Addr) -> Result<(), BanError> {
        self.inner
            .delete_elements(EDGE_THREAT_V4_SET, &[NfSetKey::Ipv4(ip)])
            .await
    }

    /// Inserts or refreshes a threat IPv6 address in `@edge_threat_v6` with timeout `ttl`
    /// (canonicalizing IPv4-mapped addresses into `@edge_threat_v4`).
    ///
    /// # Errors
    ///
    /// Returns [`BanError`] on netlink, TTL, or permission failure.
    pub async fn add_threat_v6(&mut self, ip: Ipv6Addr, ttl: Duration) -> Result<(), BanError> {
        if let Some(v4) = ip.to_ipv4_mapped() {
            return self.add_threat_v4(v4, ttl).await;
        }
        self.inner
            .upsert_elements(EDGE_THREAT_V6_SET, &[NfSetKey::Ipv6(ip)], ttl)
            .await
    }

    /// Polls all named packet counters inside `table inet hopak-edge` via `NFT_MSG_GETOBJ`.
    ///
    /// # Errors
    ///
    /// Returns [`BanError`] on netlink or permission failure.
    pub async fn read_counters(&mut self) -> Result<EdgeKernelCounters, BanError> {
        let rows = self.inner.read_counters(&EDGE_KERNEL_COUNTER_NAMES).await?;
        let mut out = EdgeKernelCounters::default();
        for (name, packets, _bytes) in rows {
            match name.as_str() {
                "edge_wan_bogon_drop" => out.wan_bogon_drop = packets,
                "edge_lan_spoof_drop" => out.lan_spoof_drop = packets,
                "edge_wan_in_drop" => out.wan_in_drop = packets,
                "edge_lan_in_drop" => out.lan_in_drop = packets,
                "edge_invalid_drop" => out.invalid_drop = packets,
                "edge_quarantine_drop" => out.quarantine_drop = packets,
                "edge_wan_fwd_drop" => out.wan_fwd_drop = packets,
                "edge_tunnel_in_drop" => out.tunnel_in_drop = packets,
                "edge_threat_ip_drop" => out.threat_ip_drop = packets,
                "edge_egress_drop" => out.egress_drop = packets,
                "edge_killswitch_drop" => out.killswitch_drop = packets,
                "edge_exit_pass" => out.exit_pass = packets,
                _ => {}
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg(topology: LanTopology) -> EdgeFilterConfig {
        EdgeFilterConfig {
            wan_if: IfName::new("eth0").unwrap(),
            lan_if: IfName::new("eth1").unwrap(),
            lan_cidr: IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 0)), 24).unwrap(),
            lan_gw_ip: Ipv4Addr::new(192, 168, 50, 1),
            wan_connected_v4: None,
            mesh4: IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0)), 24).unwrap(),
            mesh6_ula: IpNet::new(IpAddr::V6("fd5e:1c2b:3a49::".parse().unwrap()), 48).unwrap(),
            outer_tunnel_ports: vec![51_821, 51_822],
            mode: EdgeMode::Enforce,
            lan_topology: topology,
            ipv6_mode: Ipv6Mode::BlockLanLeak,
            enforce_dns: true,
            bypass_v4: vec![IpNet::from(Ipv4Addr::new(192, 168, 50, 20))],
            admin_v4: vec![IpNet::from(Ipv4Addr::new(192, 168, 50, 10))],
            dns_bypass_v4: Vec::new(),
            dns_bypass_v6: Vec::new(),
            modem_ui_ip: Some(Ipv4Addr::new(192, 168, 100, 1)),
            allow_lan_to_mesh: false,
            doh_v4: vec![Ipv4Addr::new(198, 51, 100, 53)],
            doh_v6: vec!["2001:db8::53".parse().unwrap()],
            threat_cidr_v4: Vec::new(),
            threat_cidr_v6: Vec::new(),
            emit_nflog: true,
        }
    }

    #[test]
    fn bridge_mode_includes_quarantine_dns_dnat_and_killswitch() {
        let script = render_edge_table(&sample_cfg(LanTopology::Bridge));
        let text = script.as_str();
        assert!(text.contains("add table inet hopak-edge"));
        assert!(text.contains("@edge_quarantine_v4"));
        assert!(text.contains("@edge_quarantine_v6"));
        assert!(text.contains("redirect to :53"));
        assert!(text.contains("@edge_fail_open_active"));
        assert!(text.contains("goto edge_log_killswitch"));
        assert!(text.contains("group 89 snaplen 128"));
        assert!(!script.without_nflog().as_str().contains("group 89 snaplen 128"));
        // HOST-02: router-originated DNS queries marked with EDGE_DNS_MARK are masqueraded on exit.
        assert!(
            text.contains(&format!(
                "meta mark & {EDGE_MARK_MASK:#010x} == {EDGE_DNS_MARK:#010x} \
                 oifname {{ \"hpk0\", \"hpk-ext0\" }} masquerade"
            )),
            "{text}"
        );
        // HOST-03: WAN NDP hoplimit 255, nd-redirect dropped, paired IPv6 DNS/DoT/DoH rules.
        assert!(text.contains("icmpv6 type nd-redirect counter name edge_wan_in_drop drop"));
        assert!(text.contains(
            "ip6 hoplimit 255 \
             icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept"
        ));
        assert!(text.contains("ip6 saddr != @edge_dns_bypass_v6"));
        assert!(text.contains("ip6 daddr @edge_doh_v6"));
    }

    #[test]
    fn wan_bogon_v6_excludes_link_local_and_unspecified_for_ndp_and_dad() {
        let bogons = wan_bogons_v6();
        assert!(!bogons.iter().any(|p| p == "fe80::/10"), "{bogons:?}");
        assert!(!bogons.iter().any(|p| p == "::" || p == "::/128"), "{bogons:?}");
        assert!(bogons.iter().any(|p| p == "64:ff9b::/96"), "{bogons:?}");
        assert!(bogons.iter().any(|p| p == "64:ff9b:1::/48"), "{bogons:?}");
        assert!(bogons.iter().any(|p| p == "2002::/16"), "{bogons:?}");
        assert!(bogons.iter().any(|p| p == "fc00::/7"), "{bogons:?}");
    }

    #[test]
    fn nat_downstream_mode_omits_lan_source_quarantine_rule() {
        let script = render_edge_table(&sample_cfg(LanTopology::NatDownstream));
        assert!(
            !script.as_str().contains("goto edge_log_quarantine"),
            "Eero Router Mode must never enforce source-IP quarantine against Eero's NAT IP"
        );
    }

    #[test]
    fn rfc1918_wan_gateway_uses_exact_cidr_subtraction() {
        let mut cfg = sample_cfg(LanTopology::Bridge);
        cfg.wan_connected_v4 = Some(IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24).unwrap());
        let bogons = wan_bogons_v4(cfg.wan_connected_v4);
        let parsed: Vec<IpNet> = bogons
            .iter()
            .map(|s| {
                if let Some((ip, len)) = s.split_once('/') {
                    IpNet::new(IpAddr::V4(ip.parse().unwrap()), len.parse().unwrap()).unwrap()
                } else {
                    IpNet::from(s.parse::<Ipv4Addr>().unwrap())
                }
            })
            .collect();
        // WAN modem subnet 192.168.1.0/24 is NOT blocked.
        assert!(
            !parsed
                .iter()
                .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))))
        );
        // Home LAN 192.168.50.0/24 and sibling 192.168.0.0/24 MUST remain blocked!
        assert!(
            parsed
                .iter()
                .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1))))
        );
        assert!(
            parsed
                .iter()
                .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))))
        );
        assert!(
            parsed
                .iter()
                .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))))
        );
    }

    #[test]
    fn overlapping_edge_interval_sets_are_coalesced() {
        let mut cfg = sample_cfg(LanTopology::Bridge);
        cfg.bypass_v4 = vec![
            IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 0)), 25).unwrap(),
            IpNet::from(Ipv4Addr::new(192, 168, 50, 10)),
            IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 128)), 25).unwrap(),
        ];
        cfg.dns_bypass_v6 = vec![
            IpNet::new(IpAddr::V6("2001:db8:1::".parse().unwrap()), 64).unwrap(),
            IpNet::from("2001:db8:1::42".parse::<Ipv6Addr>().unwrap()),
        ];
        let script = render_edge_table(&cfg);
        assert!(
            script
                .as_str()
                .contains("add element inet hopak-edge edge_bypass_v4 { 192.168.50.0/24 }"),
            "{}",
            script.as_str()
        );
        assert!(
            script
                .as_str()
                .contains("add element inet hopak-edge edge_dns_bypass_v6 { 2001:db8:1::/64 }"),
            "{}",
            script.as_str()
        );
    }

    #[test]
    fn threat_cidr_interval_sets_coalesce_and_match_wan_in_and_lan_out() {
        let mut cfg = sample_cfg(LanTopology::Bridge);
        cfg.threat_cidr_v4 = vec![
            IpNet::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 25).unwrap(),
            IpNet::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 128)), 25).unwrap(),
            IpNet::from(Ipv4Addr::new(203, 0, 113, 9)),
        ];
        cfg.threat_cidr_v6 = vec![
            IpNet::new(IpAddr::V6("2001:db8:cafe::".parse().unwrap()), 48).unwrap(),
            IpNet::from("2001:db8:cafe::42".parse::<Ipv6Addr>().unwrap()),
        ];

        let enforce = render_edge_table(&cfg);
        let text = enforce.as_str();
        assert!(
            text.contains("add set inet hopak-edge edge_threat_cidr_v4 { type ipv4_addr; flags interval; }")
        );
        assert!(
            text.contains("add set inet hopak-edge edge_threat_cidr_v6 { type ipv6_addr; flags interval; }")
        );
        assert!(text.contains("flush set inet hopak-edge edge_threat_cidr_v4"));
        assert!(text.contains("flush set inet hopak-edge edge_threat_cidr_v6"));
        assert!(
            text.contains("add element inet hopak-edge edge_threat_cidr_v4 { 198.51.100.0/24, 203.0.113.9 }"),
            "{text}"
        );
        assert!(
            text.contains("add element inet hopak-edge edge_threat_cidr_v6 { 2001:db8:cafe::/48 }"),
            "{text}"
        );
        // WAN inbound silently drops/audits via edge_log_wan_drop (zero ICMP backscatter, never poisons
        // ThreatMonitor as a LAN client); LAN outbound (honoring @edge_bypass_v4) uses edge_log_threat_ip.
        assert!(text.contains(
            "iifname \"eth0\" ip saddr @edge_threat_cidr_v4 \
             counter name edge_threat_ip_drop goto edge_log_wan_drop"
        ));
        assert!(text.contains(
            "iifname \"eth0\" ip6 saddr @edge_threat_cidr_v6 \
             counter name edge_threat_ip_drop goto edge_log_wan_drop"
        ));
        assert!(text.contains(
            "iifname \"eth1\" ip saddr != @edge_bypass_v4 ip daddr @edge_threat_cidr_v4 \
             counter name edge_threat_ip_drop goto edge_log_threat_ip"
        ));
        assert!(text.contains(
            "iifname \"eth1\" ip6 daddr @edge_threat_cidr_v6 \
             counter name edge_threat_ip_drop goto edge_log_threat_ip"
        ));
        // Monitor mode logs without blocking via edge_log_threat_ip.
        cfg.mode = EdgeMode::Monitor;
        let monitor = render_edge_table(&cfg);
        assert!(monitor.as_str().contains("hpk:mon-edge-threat "));
        assert!(monitor.as_str().contains("@edge_threat_cidr_v4"));
    }
}
