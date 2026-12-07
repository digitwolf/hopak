//! Pre-conntrack `inet hopak` UDP port defense `nftables` rendering, IPv6 interval coalescing, and
//! stateless atomic teardown (`designs/udp-port-defense-firewall.md` §1.5, §2.2, §2.4, §3.2).
//!
//! All functions here are pure deterministic string builders invoked by [`crate::filter`] whenever
//! [`DefenseFilterConfig`] is active (`Enforce` or `Monitor`). When defense is `None` (`Off`), none of
//! these rules are emitted so existing `inet hopak` golden snapshots remain byte-for-byte identical.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hopak_core::IpNet;
use hopak_core::defense::DefenseMode;
use hopak_proto::Ipv6Prefix;

use crate::filter::{Out, TABLE, braced, coalesce_v4_intervals, format_ipv4_prefixes, v4_interval};
use crate::nflog::{NFLOG_GROUP, NFLOG_SNAPLEN};
use crate::nft_batch::{
    FLOOD_PORTS_SET, KNOWN_PEER_EP_V4_SET, KNOWN_PEER_EP_V6_SET, KNOWN_PEER_V4_SET, KNOWN_PEER_V6_SET,
    UDP_BAN_V4_SET, UDP_BAN_V6_NET_SET, UDP_BAN_V6_SET, flood_drop_counter_name,
};
use crate::state::{DefenseFilterConfig, FilterParams};

/// Built-in non-bannable IPv4 ranges always present in `@defense_allow_v4` (§1.3, §3.2).
const BUILTIN_ALLOW_V4: [(Ipv4Addr, u8); 2] = [
    (Ipv4Addr::new(127, 0, 0, 0), 8),    // loopback
    (Ipv4Addr::new(169, 254, 0, 0), 16), // link-local
];

/// RFC 1918 private LAN ranges added to `@defense_allow_v4` only when `allow_lan = true`.
const RFC1918_LAN_V4: [(Ipv4Addr, u8); 3] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
];

/// Built-in non-bannable IPv6 ranges always present in `@defense_allow_v6` (§1.3, §3.2).
const BUILTIN_ALLOW_V6: [(Ipv6Addr, u8); 2] = [
    (Ipv6Addr::LOCALHOST, 128),
    (Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 0), 10),
];

/// RFC 4193 Unique Local Address range added to `@defense_allow_v6` only when `allow_lan = true`.
const ULA_LAN_V6: (Ipv6Addr, u8) = (Ipv6Addr::new(0xFC00, 0, 0, 0, 0, 0, 0, 0), 7);

/// Minimum and maximum per-element auto-ban TTL in seconds (`1 s ..= 24 h`).
const MIN_BAN_TTL_S: u32 = 1;
const MAX_BAN_TTL_S: u32 = 86_400;

/// Set declarations whose parameters stay compile-time constant across reloads so changing
/// `initial_ban_ttl_s` never triggers kernel `EEXIST`.
const ALWAYS_DYNAMIC_SETS: [(&str, &str, u32, &str, u32); 14] = [
    (UDP_BAN_V4_SET, "ipv4_addr", 4096, "dynamic, timeout", 60),
    (UDP_BAN_V6_SET, "ipv6_addr", 4096, "dynamic, timeout", 60),
    (UDP_BAN_V6_NET_SET, "ipv6_addr", 4096, "dynamic, timeout", 60),
    (
        KNOWN_PEER_EP_V4_SET,
        "ipv4_addr . inet_service",
        1024,
        "dynamic, timeout",
        180,
    ),
    (
        KNOWN_PEER_EP_V6_SET,
        "ipv6_addr . inet_service",
        1024,
        "dynamic, timeout",
        180,
    ),
    (KNOWN_PEER_V4_SET, "ipv4_addr", 1024, "dynamic, timeout", 900),
    (KNOWN_PEER_V6_SET, "ipv6_addr", 1024, "dynamic, timeout", 900),
    (FLOOD_PORTS_SET, "inet_service", 8, "timeout", 120),
    ("udp_strict_v4", "ipv4_addr", 4096, "dynamic, timeout", 30),
    ("udp_strict_v6", "ipv6_addr", 4096, "dynamic, timeout", 30),
    (
        "known_soft_ep_v4",
        "ipv4_addr . inet_service",
        2048,
        "dynamic, timeout",
        15,
    ),
    (
        "known_soft_ep_v6",
        "ipv6_addr . inet_service",
        2048,
        "dynamic, timeout",
        15,
    ),
    ("known_soft_v4", "ipv4_addr", 1024, "dynamic, timeout", 15),
    ("known_soft_v6", "ipv6_addr", 1024, "dynamic, timeout", 15),
];

const WG_DYNAMIC_SETS: [(&str, &str, u32, &str, u32); 3] = [
    ("wg_data_v4", "ipv4_addr", 4096, "dynamic, timeout", 30),
    ("wg_data_v6", "ipv6_addr", 4096, "dynamic, timeout", 30),
    ("wg_v6_net_rate", "ipv6_addr", 4096, "dynamic, timeout", 30),
];

const QUIC_DYNAMIC_SETS: [(&str, &str, u32, &str, u32); 3] = [
    ("quic_unknown_v4", "ipv4_addr", 4096, "dynamic, timeout", 30),
    ("quic_unknown_v6", "ipv6_addr", 4096, "dynamic, timeout", 30),
    ("quic_v6_net_rate", "ipv6_addr", 4096, "dynamic, timeout", 30),
];

const BASE_DEFENSE_COUNTERS: [&str; 7] = [
    "defense_ban_drop_v4",
    "defense_ban_drop_v6",
    "defense_ban_drop_v6_net",
    "defense_autoban_v4",
    "defense_autoban_v6",
    "defense_autoban_v6_net",
    "defense_soft_drop",
];

const ALWAYS_DEFENSE_CHAINS: [&str; 9] = [
    "raw_prerouting",
    "raw_output",
    "defense_accept",
    "defense_known_v4",
    "defense_known_v6",
    "defense_autoban_v4",
    "defense_autoban_v6",
    "defense_autoban_v6_net",
    "defense_flood_signal",
];

const WG_DEFENSE_CHAINS: [&str; 3] = ["defense_wg_v4", "defense_wg_v6", "defense_wg_v6_net_pass"];

const QUIC_DEFENSE_CHAINS: [&str; 2] = ["defense_quic_v4", "defense_quic_v6"];

/// Resolved defense plan ready for deterministic `nftables` rendering.
pub(crate) struct DefensePlan {
    mode: DefenseMode,
    wg_ports: Vec<u16>,
    quic_ports: Vec<u16>,
    all_ports: Vec<u16>,
    notrack_ports: Vec<u16>,
    allow_v4: Vec<(Ipv4Addr, u8)>,
    allow_v6: Vec<(Ipv6Addr, u8)>,
    initial_ban_ttl_s: u32,
    nflog_available: bool,
}

impl DefensePlan {
    /// Builds a resolved defense plan, or `None` when defense is disabled (`Off`) or no outer UDP
    /// tunnel port is configured.
    pub(crate) fn build(
        params: FilterParams,
        gateway: bool,
        mesh4: (Ipv4Addr, u8),
        ula: Ipv6Prefix,
        cfg: &DefenseFilterConfig,
    ) -> Option<Self> {
        if cfg.mode == DefenseMode::Off {
            return None;
        }
        let mut wg_set = BTreeSet::new();
        if params.wg_port() != 0 {
            wg_set.insert(params.wg_port());
        }
        if gateway
            && let Some(port) = params.gw_wg_port()
            && port != 0
        {
            wg_set.insert(port);
        }

        let mut quic_set = BTreeSet::new();
        if let Some(port) = params.quic_port()
            && port != 0
            && !wg_set.contains(&port)
        {
            quic_set.insert(port);
        }
        if gateway
            && let Some(port) = params.gw_quic_port()
            && port != 0
            && !wg_set.contains(&port)
        {
            quic_set.insert(port);
        }

        let all_set: BTreeSet<u16> = wg_set.iter().chain(quic_set.iter()).copied().collect();
        if all_set.is_empty() {
            return None;
        }
        let notrack_ports: Vec<u16> = cfg
            .notrack_ports
            .iter()
            .copied()
            .filter(|port| all_set.contains(port))
            .collect::<BTreeSet<u16>>()
            .into_iter()
            .collect();

        let allow_v4 = coalesce_defense_allow_v4(mesh4, cfg.allow_lan, &cfg.allow_v4);
        let allow_v6 = coalesce_defense_allow_v6(ula, cfg.allow_lan, &cfg.allow_v6);

        Some(Self {
            mode: cfg.mode,
            wg_ports: wg_set.into_iter().collect(),
            quic_ports: quic_set.into_iter().collect(),
            all_ports: all_set.into_iter().collect(),
            notrack_ports,
            allow_v4,
            allow_v6,
            initial_ban_ttl_s: cfg.initial_ban_ttl_s.clamp(MIN_BAN_TTL_S, MAX_BAN_TTL_S),
            nflog_available: cfg.nflog_available,
        })
    }

    fn has_wg(&self) -> bool {
        !self.wg_ports.is_empty()
    }

    fn has_quic(&self) -> bool {
        !self.quic_ports.is_empty()
    }

    fn is_monitor(&self) -> bool {
        self.mode == DefenseMode::Monitor
    }

    /// Verdict replacing `drop` inside `raw_prerouting` and `defense_known_*`.
    fn prerouting_verdict(&self) -> &'static str {
        if self.is_monitor() {
            "goto defense_accept"
        } else {
            "drop"
        }
    }

    /// Verdict replacing `drop` inside helper chains (`defense_wg_*`, `defense_quic_*`, `defense_autoban_*`).
    fn helper_verdict(&self) -> &'static str {
        if self.is_monitor() { "return" } else { "drop" }
    }

    /// Verdict for `defense_flood_signal` (entered via `goto` from `raw_prerouting`).
    fn flood_signal_verdict(&self) -> &'static str {
        if self.is_monitor() {
            "goto defense_accept"
        } else {
            "drop"
        }
    }

    fn log_prefix(&self, tag: &str) -> String {
        if self.is_monitor() {
            format!("hpk:mon-{tag} ")
        } else {
            format!("hpk:{tag} ")
        }
    }
}

/// Emits the defense preamble declarations (idempotent dynamic sets, static sets, counters, and chains).
pub(crate) fn preamble_declarations(out: &mut Out, plan: &DefensePlan) {
    for &(name, ty, size, flags, timeout_s) in &ALWAYS_DYNAMIC_SETS {
        emit_add_dynamic_set(out, name, ty, size, flags, timeout_s);
    }
    if plan.has_wg() {
        for &(name, ty, size, flags, timeout_s) in &WG_DYNAMIC_SETS {
            emit_add_dynamic_set(out, name, ty, size, flags, timeout_s);
        }
    }
    if plan.has_quic() {
        for &(name, ty, size, flags, timeout_s) in &QUIC_DYNAMIC_SETS {
            emit_add_dynamic_set(out, name, ty, size, flags, timeout_s);
        }
    }

    // Defense static sets.
    out.line(
        0,
        format_args!("add set {TABLE} defense_allow_v4 {{ type ipv4_addr; flags interval; }}"),
    );
    out.line(
        0,
        format_args!("add set {TABLE} defense_allow_v6 {{ type ipv6_addr; flags interval; }}"),
    );
    out.line(
        0,
        format_args!("add set {TABLE} defense_all_ports {{ type inet_service; }}"),
    );
    out.line(
        0,
        format_args!("add set {TABLE} defense_notrack_ports {{ type inet_service; }}"),
    );
    if plan.has_wg() {
        out.line(
            0,
            format_args!("add set {TABLE} defense_wg_ports {{ type inet_service; }}"),
        );
    }
    if plan.has_quic() {
        out.line(
            0,
            format_args!("add set {TABLE} defense_quic_ports {{ type inet_service; }}"),
        );
    }

    // Named counters (idempotent; preserves counts across reloads).
    for counter in BASE_DEFENSE_COUNTERS {
        out.line(0, format_args!("add counter {TABLE} {counter}"));
    }
    for &port in &plan.all_ports {
        let name = flood_drop_counter_name(port);
        out.line(0, format_args!("add counter {TABLE} {name}"));
    }

    // Base raw chains & helper chains.
    out.line(
        0,
        format_args!(
            "add chain {TABLE} raw_prerouting {{ type filter hook prerouting priority raw; policy accept; }}"
        ),
    );
    out.line(
        0,
        format_args!(
            "add chain {TABLE} raw_output {{ type filter hook output priority raw; policy accept; }}"
        ),
    );
    for chain in ALWAYS_DEFENSE_CHAINS.iter().skip(2) {
        out.line(0, format_args!("add chain {TABLE} {chain}"));
    }
    if plan.has_wg() {
        for chain in WG_DEFENSE_CHAINS {
            out.line(0, format_args!("add chain {TABLE} {chain}"));
        }
    }
    if plan.has_quic() {
        for chain in QUIC_DEFENSE_CHAINS {
            out.line(0, format_args!("add chain {TABLE} {chain}"));
        }
    }
}

/// Emits atomic flushes for defense chains and STATIC sets only, and idempotently tears down the
/// unused backend's chains/sets when switching between WireGuard-only, QUIC-only, and dual-backend.
pub(crate) fn preamble_flushes(out: &mut Out, plan: &DefensePlan) {
    for chain in ALWAYS_DEFENSE_CHAINS {
        out.line(0, format_args!("flush chain {TABLE} {chain}"));
    }
    if plan.has_wg() {
        for chain in WG_DEFENSE_CHAINS {
            out.line(0, format_args!("flush chain {TABLE} {chain}"));
        }
    }
    if plan.has_quic() {
        for chain in QUIC_DEFENSE_CHAINS {
            out.line(0, format_args!("flush chain {TABLE} {chain}"));
        }
    }

    out.line(0, format_args!("flush set {TABLE} defense_allow_v4"));
    out.line(0, format_args!("flush set {TABLE} defense_allow_v6"));
    out.line(0, format_args!("flush set {TABLE} defense_all_ports"));
    out.line(0, format_args!("flush set {TABLE} defense_notrack_ports"));
    if plan.has_wg() {
        out.line(0, format_args!("flush set {TABLE} defense_wg_ports"));
    } else {
        // Tear down any leftover WireGuard helper chains/sets when switching `both -> quinn`.
        for chain in WG_DEFENSE_CHAINS {
            out.line(0, format_args!("add chain {TABLE} {chain}"));
            out.line(0, format_args!("flush chain {TABLE} {chain}"));
        }
        for chain in WG_DEFENSE_CHAINS {
            out.line(0, format_args!("delete chain {TABLE} {chain}"));
        }
        for &(name, ty, size, flags, timeout_s) in &WG_DYNAMIC_SETS {
            emit_add_dynamic_set(out, name, ty, size, flags, timeout_s);
            out.line(0, format_args!("delete set {TABLE} {name}"));
        }
        out.line(
            0,
            format_args!("add set {TABLE} defense_wg_ports {{ type inet_service; }}"),
        );
        out.line(0, format_args!("delete set {TABLE} defense_wg_ports"));
    }

    if plan.has_quic() {
        out.line(0, format_args!("flush set {TABLE} defense_quic_ports"));
    } else {
        // Tear down any leftover QUIC helper chains/sets when switching `both -> wireguard`.
        for chain in QUIC_DEFENSE_CHAINS {
            out.line(0, format_args!("add chain {TABLE} {chain}"));
            out.line(0, format_args!("flush chain {TABLE} {chain}"));
        }
        for chain in QUIC_DEFENSE_CHAINS {
            out.line(0, format_args!("delete chain {TABLE} {chain}"));
        }
        for &(name, ty, size, flags, timeout_s) in &QUIC_DYNAMIC_SETS {
            emit_add_dynamic_set(out, name, ty, size, flags, timeout_s);
            out.line(0, format_args!("delete set {TABLE} {name}"));
        }
        out.line(
            0,
            format_args!("add set {TABLE} defense_quic_ports {{ type inet_service; }}"),
        );
        out.line(0, format_args!("delete set {TABLE} defense_quic_ports"));
    }
}

/// Emits all defense sets, named counters, and chains inside `table inet hopak { ... }`.
pub(crate) fn table_body(out: &mut Out, plan: &DefensePlan) {
    // Dynamic sets (declared without `elements = ...` so live entries survive reloads).
    for &(name, ty, size, flags, timeout_s) in &ALWAYS_DYNAMIC_SETS {
        out.blank();
        emit_table_dynamic_set(out, name, ty, size, flags, timeout_s);
    }
    if plan.has_wg() {
        for &(name, ty, size, flags, timeout_s) in &WG_DYNAMIC_SETS {
            out.blank();
            emit_table_dynamic_set(out, name, ty, size, flags, timeout_s);
        }
    }
    if plan.has_quic() {
        for &(name, ty, size, flags, timeout_s) in &QUIC_DYNAMIC_SETS {
            out.blank();
            emit_table_dynamic_set(out, name, ty, size, flags, timeout_s);
        }
    }

    // Named counters.
    out.blank();
    for counter in BASE_DEFENSE_COUNTERS {
        out.line(1, format_args!("counter {counter} {{}}"));
    }
    for &port in &plan.all_ports {
        let name = flood_drop_counter_name(port);
        out.line(1, format_args!("counter {name} {{}}"));
    }

    // Static sets.
    out.blank();
    out.line(1, "set defense_allow_v4 {");
    out.line(2, "type ipv4_addr");
    out.line(2, "flags interval");
    if !plan.allow_v4.is_empty() {
        out.line(
            2,
            format_args!("elements = {}", format_ipv4_prefixes(&plan.allow_v4)),
        );
    }
    out.line(1, "}");

    out.blank();
    out.line(1, "set defense_allow_v6 {");
    out.line(2, "type ipv6_addr");
    out.line(2, "flags interval");
    if !plan.allow_v6.is_empty() {
        out.line(
            2,
            format_args!("elements = {}", format_ipv6_prefixes(&plan.allow_v6)),
        );
    }
    out.line(1, "}");

    out.blank();
    emit_port_set(out, "defense_all_ports", &plan.all_ports);
    out.blank();
    emit_port_set(out, "defense_notrack_ports", &plan.notrack_ports);
    if plan.has_wg() {
        out.blank();
        emit_port_set(out, "defense_wg_ports", &plan.wg_ports);
    }
    if plan.has_quic() {
        out.blank();
        emit_port_set(out, "defense_quic_ports", &plan.quic_ports);
    }

    // Chains.
    out.blank();
    raw_prerouting(out, plan);
    out.blank();
    defense_accept(out);
    out.blank();
    defense_known_v4(out, plan);
    out.blank();
    defense_known_v6(out, plan);
    out.blank();
    raw_output(out, plan);
    if plan.has_wg() {
        out.blank();
        defense_wg_v4(out, plan);
        out.blank();
        defense_wg_v6(out, plan);
        out.blank();
        defense_wg_v6_net_pass(out);
    }
    if plan.has_quic() {
        out.blank();
        defense_quic_v4(out, plan);
        out.blank();
        defense_quic_v6(out, plan);
    }
    out.blank();
    defense_autoban_v4(out, plan);
    out.blank();
    defense_autoban_v6(out, plan);
    out.blank();
    defense_autoban_v6_net(out, plan);
    out.blank();
    defense_flood_signal(out, plan);
}

fn raw_prerouting(out: &mut Out, plan: &DefensePlan) {
    let verdict = plan.prerouting_verdict();
    out.line(1, "chain raw_prerouting {");
    out.line(2, "type filter hook prerouting priority raw; policy accept;");
    // 0. Scope strictly to locally-destined outer UDP on non-tunnel, non-loopback interfaces.
    out.line(2, "iifname { \"lo\", \"hpk0\", \"hpk-gw0\" } accept");
    out.line(2, "meta l4proto != udp accept");
    out.line(2, "fib daddr type != local accept");
    out.line(2, "udp dport != @defense_all_ports accept");
    // 1. Hard allowlist.
    out.line(2, "ip saddr @defense_allow_v4 goto defense_accept");
    out.line(2, "ip6 saddr @defense_allow_v6 goto defense_accept");
    // 2. Tier-1 exact authenticated peer (ip, sport) bypass.
    out.line(
        2,
        format_args!("ip saddr . udp sport @{KNOWN_PEER_EP_V4_SET} goto defense_accept"),
    );
    out.line(
        2,
        format_args!("ip6 saddr . udp sport @{KNOWN_PEER_EP_V6_SET} goto defense_accept"),
    );
    // 3. Tier-2 known peer IP (CGNAT / port rebind) soft-cap, never hard-ban.
    out.line(
        2,
        format_args!("ip saddr @{KNOWN_PEER_V4_SET} goto defense_known_v4"),
    );
    out.line(
        2,
        format_args!("ip6 saddr @{KNOWN_PEER_V6_SET} goto defense_known_v6"),
    );
    // 4. O(1) hard-ban drops (pre-conntrack).
    out.line(
        2,
        format_args!("ip saddr @{UDP_BAN_V4_SET} counter name defense_ban_drop_v4 {verdict}"),
    );
    out.line(
        2,
        format_args!("ip6 saddr @{UDP_BAN_V6_SET} counter name defense_ban_drop_v6 {verdict}"),
    );
    out.line(
        2,
        format_args!(
            "ip6 saddr & ffff:ffff:ffff:ffff:: @{UDP_BAN_V6_NET_SET} counter name defense_ban_drop_v6_net \
             {verdict}"
        ),
    );
    // 5. Per-port Flood Mode clamp.
    for &port in &plan.all_ports {
        let counter = flood_drop_counter_name(port);
        out.line(
            2,
            format_args!(
                "udp dport {port} udp dport @{FLOOD_PORTS_SET} limit rate over 50/second burst 100 packets \
                 counter name {counter} {verdict}"
            ),
        );
    }
    // 6. Protocol-specific unknown-source detection & metering.
    if plan.has_wg() {
        out.line(
            2,
            "meta nfproto ipv4 udp dport @defense_wg_ports jump defense_wg_v4",
        );
        out.line(
            2,
            "meta nfproto ipv6 udp dport @defense_wg_ports jump defense_wg_v6",
        );
    }
    if plan.has_quic() {
        out.line(
            2,
            "meta nfproto ipv4 udp dport @defense_quic_ports jump defense_quic_v4",
        );
        out.line(
            2,
            "meta nfproto ipv6 udp dport @defense_quic_ports jump defense_quic_v6",
        );
    }
    // 7. Per-port normal-mode global unknown-source safety ceiling.
    for &port in &plan.all_ports {
        let counter = flood_drop_counter_name(port);
        out.line(
            2,
            format_args!(
                "udp dport {port} limit rate over 500/second burst 1000 packets counter name {counter} \
                 goto defense_flood_signal"
            ),
        );
    }
    // 8. Surviving unknown-source handshake packets accept (notrack iff port in @defense_notrack_ports).
    out.line(2, "goto defense_accept");
    out.line(1, "}");
}

fn defense_accept(out: &mut Out) {
    out.line(1, "chain defense_accept {");
    out.line(2, "udp dport @defense_notrack_ports notrack");
    out.line(2, "accept");
    out.line(1, "}");
}

fn defense_known_v4(out: &mut Out, plan: &DefensePlan) {
    let verdict = plan.prerouting_verdict();
    out.line(1, "chain defense_known_v4 {");
    out.line(
        2,
        format_args!(
            "update @known_soft_ep_v4 {{ ip saddr . udp sport limit rate over 20/second burst 40 packets }} \
             counter name defense_soft_drop {verdict}"
        ),
    );
    out.line(
        2,
        format_args!(
            "update @known_soft_v4 {{ ip saddr limit rate over 120/second burst 240 packets }} \
             counter name defense_soft_drop {verdict}"
        ),
    );
    out.line(2, "goto defense_accept");
    out.line(1, "}");
}

fn defense_known_v6(out: &mut Out, plan: &DefensePlan) {
    let verdict = plan.prerouting_verdict();
    out.line(1, "chain defense_known_v6 {");
    out.line(
        2,
        format_args!(
            "update @known_soft_ep_v6 {{ ip6 saddr . udp sport limit rate over 20/second burst 40 packets }} \
             counter name defense_soft_drop {verdict}"
        ),
    );
    out.line(
        2,
        format_args!(
            "update @known_soft_v6 {{ ip6 saddr limit rate over 120/second burst 240 packets }} \
             counter name defense_soft_drop {verdict}"
        ),
    );
    out.line(2, "goto defense_accept");
    out.line(1, "}");
}

fn raw_output(out: &mut Out, plan: &DefensePlan) {
    out.line(1, "chain raw_output {");
    out.line(2, "type filter hook output priority raw; policy accept;");
    out.line(2, "oifname { \"lo\", \"hpk0\", \"hpk-gw0\" } accept");
    out.line(2, "meta l4proto != udp accept");
    out.line(2, "udp sport != @defense_all_ports accept");
    out.line(2, "udp sport @defense_notrack_ports notrack");
    out.line(2, "ip daddr @defense_allow_v4 accept");
    out.line(2, "ip6 daddr @defense_allow_v6 accept");
    // Read-only fast path preserves hopakd's 180 s TTL and avoids rhashtable write contention.
    out.line(
        2,
        format_args!("ip daddr . udp dport @{KNOWN_PEER_EP_V4_SET} accept"),
    );
    out.line(
        2,
        format_args!("ip6 daddr . udp dport @{KNOWN_PEER_EP_V6_SET} accept"),
    );
    if plan.has_wg() {
        // Sub-ms WG roaming promotion: ONLY Type 2 (Response) and Type 4 (Data), `udp length` checked
        // BEFORE `@th,64,32`, using `add` (never refreshes) with a 10 s grace TTL.
        out.line(
            2,
            format_args!(
                "udp sport @defense_wg_ports meta nfproto ipv4 udp length 100 @th,64,32 0x02000000 \
                 add @{KNOWN_PEER_EP_V4_SET} {{ ip daddr . udp dport timeout 10s }}"
            ),
        );
        out.line(
            2,
            format_args!(
                "udp sport @defense_wg_ports meta nfproto ipv4 udp length >= 40 @th,64,32 0x04000000 \
                 add @{KNOWN_PEER_EP_V4_SET} {{ ip daddr . udp dport timeout 10s }}"
            ),
        );
        out.line(
            2,
            format_args!(
                "udp sport @defense_wg_ports meta nfproto ipv6 udp length 100 @th,64,32 0x02000000 \
                 add @{KNOWN_PEER_EP_V6_SET} {{ ip6 daddr . udp dport timeout 10s }}"
            ),
        );
        out.line(
            2,
            format_args!(
                "udp sport @defense_wg_ports meta nfproto ipv6 udp length >= 40 @th,64,32 0x04000000 \
                 add @{KNOWN_PEER_EP_V6_SET} {{ ip6 daddr . udp dport timeout 10s }}"
            ),
        );
    }
    out.line(1, "}");
}

fn defense_wg_v4(out: &mut Out, plan: &DefensePlan) {
    let verdict = plan.helper_verdict();
    out.line(1, "chain defense_wg_v4 {");
    for (len_expr, type_hex) in [("156", "0x01000000"), ("100", "0x02000000"), ("72", "0x03000000")] {
        out.line(
            2,
            format_args!(
                "udp length {len_expr} @th,64,32 {type_hex} update @udp_strict_v4 {{ ip saddr limit rate \
                 over 6/second burst 12 packets }} goto defense_autoban_v4"
            ),
        );
        out.line(
            2,
            format_args!("udp length {len_expr} @th,64,32 {type_hex} return"),
        );
    }
    out.line(
        2,
        "udp length >= 40 @th,64,32 0x04000000 update @wg_data_v4 { ip saddr limit rate over 20/second \
         burst 64 packets } goto defense_autoban_v4",
    );
    out.line(2, "udp length >= 40 @th,64,32 0x04000000 return");
    out.line(
        2,
        "update @udp_strict_v4 { ip saddr limit rate over 6/second burst 12 packets } \
         goto defense_autoban_v4",
    );
    out.line(2, verdict);
    out.line(1, "}");
}

fn defense_wg_v6(out: &mut Out, plan: &DefensePlan) {
    let verdict = plan.helper_verdict();
    out.line(1, "chain defense_wg_v6 {");
    for (len_expr, type_hex) in [("156", "0x01000000"), ("100", "0x02000000"), ("72", "0x03000000")] {
        out.line(
            2,
            format_args!(
                "udp length {len_expr} @th,64,32 {type_hex} update @udp_strict_v6 {{ ip6 saddr limit rate \
                 over 6/second burst 12 packets }} goto defense_autoban_v6"
            ),
        );
        out.line(
            2,
            format_args!("udp length {len_expr} @th,64,32 {type_hex} goto defense_wg_v6_net_pass"),
        );
    }
    out.line(
        2,
        "udp length >= 40 @th,64,32 0x04000000 update @wg_data_v6 { ip6 saddr limit rate over 20/second \
         burst 64 packets } goto defense_autoban_v6",
    );
    out.line(
        2,
        "udp length >= 40 @th,64,32 0x04000000 goto defense_wg_v6_net_pass",
    );
    out.line(
        2,
        "update @udp_strict_v6 { ip6 saddr limit rate over 6/second burst 12 packets } \
         goto defense_autoban_v6",
    );
    out.line(
        2,
        "update @wg_v6_net_rate { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 30/second burst 96 \
         packets } goto defense_autoban_v6_net",
    );
    out.line(2, verdict);
    out.line(1, "}");
}

fn defense_wg_v6_net_pass(out: &mut Out) {
    out.line(1, "chain defense_wg_v6_net_pass {");
    out.line(
        2,
        "update @wg_v6_net_rate { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 30/second burst 96 \
         packets } goto defense_autoban_v6_net",
    );
    out.line(1, "}");
}

fn defense_quic_v4(out: &mut Out, plan: &DefensePlan) {
    let verdict = plan.helper_verdict();
    out.line(1, "chain defense_quic_v4 {");
    out.line(
        2,
        "udp length <= 32 update @udp_strict_v4 { ip saddr limit rate over 6/second burst 12 packets } \
         goto defense_autoban_v4",
    );
    out.line(2, format_args!("udp length <= 32 {verdict}"));
    out.line(
        2,
        "udp length > 2056 update @udp_strict_v4 { ip saddr limit rate over 6/second burst 12 packets } \
         goto defense_autoban_v4",
    );
    out.line(2, format_args!("udp length > 2056 {verdict}"));
    out.line(
        2,
        "update @quic_unknown_v4 { ip saddr limit rate over 100/second burst 200 packets } goto \
         defense_autoban_v4",
    );
    out.line(1, "}");
}

fn defense_quic_v6(out: &mut Out, plan: &DefensePlan) {
    let verdict = plan.helper_verdict();
    out.line(1, "chain defense_quic_v6 {");
    out.line(
        2,
        "udp length <= 32 update @udp_strict_v6 { ip6 saddr limit rate over 6/second burst 12 packets } \
         goto defense_autoban_v6",
    );
    out.line(
        2,
        "udp length <= 32 update @quic_v6_net_rate { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over \
         250/second burst 500 packets } goto defense_autoban_v6_net",
    );
    out.line(2, format_args!("udp length <= 32 {verdict}"));
    out.line(
        2,
        "udp length > 2056 update @udp_strict_v6 { ip6 saddr limit rate over 6/second burst 12 packets } \
         goto defense_autoban_v6",
    );
    out.line(
        2,
        "udp length > 2056 update @quic_v6_net_rate { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over \
         250/second burst 500 packets } goto defense_autoban_v6_net",
    );
    out.line(2, format_args!("udp length > 2056 {verdict}"));
    out.line(
        2,
        "update @quic_unknown_v6 { ip6 saddr limit rate over 100/second burst 200 packets } goto \
         defense_autoban_v6",
    );
    out.line(
        2,
        "update @quic_v6_net_rate { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 250/second burst \
         500 packets } goto defense_autoban_v6_net",
    );
    out.line(1, "}");
}

fn defense_autoban_v4(out: &mut Out, plan: &DefensePlan) {
    let ttl = plan.initial_ban_ttl_s;
    let verdict = plan.helper_verdict();
    out.line(1, "chain defense_autoban_v4 {");
    out.line(
        2,
        format_args!("add @{UDP_BAN_V4_SET} {{ ip saddr timeout {ttl}s }}"),
    );
    if plan.nflog_available {
        let pfx = plan.log_prefix("ban4");
        out.line(
            2,
            format_args!(
                "limit rate 20/second burst 40 packets log prefix \"{pfx}\" group {NFLOG_GROUP} snaplen \
                 {NFLOG_SNAPLEN}"
            ),
        );
    }
    out.line(2, format_args!("counter name defense_autoban_v4 {verdict}"));
    out.line(1, "}");
}

fn defense_autoban_v6(out: &mut Out, plan: &DefensePlan) {
    let ttl = plan.initial_ban_ttl_s;
    let verdict = plan.helper_verdict();
    out.line(1, "chain defense_autoban_v6 {");
    out.line(
        2,
        format_args!("add @{UDP_BAN_V6_SET} {{ ip6 saddr timeout {ttl}s }}"),
    );
    if plan.nflog_available {
        let pfx = plan.log_prefix("ban6");
        out.line(
            2,
            format_args!(
                "limit rate 20/second burst 40 packets log prefix \"{pfx}\" group {NFLOG_GROUP} snaplen \
                 {NFLOG_SNAPLEN}"
            ),
        );
    }
    out.line(2, format_args!("counter name defense_autoban_v6 {verdict}"));
    out.line(1, "}");
}

fn defense_autoban_v6_net(out: &mut Out, plan: &DefensePlan) {
    let ttl = plan.initial_ban_ttl_s;
    let verdict = plan.helper_verdict();
    out.line(1, "chain defense_autoban_v6_net {");
    out.line(
        2,
        format_args!("add @{UDP_BAN_V6_NET_SET} {{ ip6 saddr & ffff:ffff:ffff:ffff:: timeout {ttl}s }}"),
    );
    if plan.nflog_available {
        let pfx = plan.log_prefix("ban6n");
        out.line(
            2,
            format_args!(
                "limit rate 20/second burst 40 packets log prefix \"{pfx}\" group {NFLOG_GROUP} snaplen \
                 {NFLOG_SNAPLEN}"
            ),
        );
    }
    out.line(2, format_args!("counter name defense_autoban_v6_net {verdict}"));
    out.line(1, "}");
}

fn defense_flood_signal(out: &mut Out, plan: &DefensePlan) {
    let verdict = plan.flood_signal_verdict();
    out.line(1, "chain defense_flood_signal {");
    if plan.nflog_available {
        let pfx = plan.log_prefix("flood");
        out.line(
            2,
            format_args!(
                "limit rate 10/second burst 20 packets log prefix \"{pfx}\" group {NFLOG_GROUP} snaplen \
                 {NFLOG_SNAPLEN}"
            ),
        );
    }
    out.line(2, verdict);
    out.line(1, "}");
}

fn emit_add_dynamic_set(out: &mut Out, name: &str, ty: &str, size: u32, flags: &str, timeout_s: u32) {
    out.line(
        0,
        format_args!(
            "add set {TABLE} {name} {{ type {ty}; size {size}; flags {flags}; timeout {timeout_s}s; }}"
        ),
    );
}

fn emit_table_dynamic_set(out: &mut Out, name: &str, ty: &str, size: u32, flags: &str, timeout_s: u32) {
    out.line(1, format_args!("set {name} {{"));
    out.line(2, format_args!("type {ty}"));
    out.line(2, format_args!("size {size}"));
    out.line(2, format_args!("flags {flags}"));
    out.line(2, format_args!("timeout {timeout_s}s"));
    out.line(1, "}");
}

fn emit_port_set(out: &mut Out, name: &str, ports: &[u16]) {
    out.line(1, format_args!("set {name} {{"));
    out.line(2, "type inet_service");
    if !ports.is_empty() {
        out.line(2, format_args!("elements = {}", braced(ports)));
    }
    out.line(1, "}");
}

/// Builds a one-shot atomic `nft -f -` teardown script removing any leftover defense chains, sets,
/// and counters found in `listed_table` (output of `nft list table inet hopak`) without deleting table
/// `inet hopak` or touching `@pinned`, `input`, `forward`, `output`, or `postrouting` (§3.2 Note 3).
///
/// Returns `None` when no defense objects are present in `listed_table`.
pub(crate) fn defense_teardown_script(listed_table: &str) -> Option<String> {
    let mut chains = BTreeSet::new();
    let mut sets = BTreeSet::new();
    let mut counters = BTreeSet::new();

    for line in listed_table.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("chain ")
            && let Some(name) = rest.split_whitespace().next()
            && is_defense_chain_name(name)
        {
            chains.insert(name);
        } else if let Some(rest) = trimmed.strip_prefix("set ")
            && let Some(name) = rest.split_whitespace().next()
            && is_defense_set_name(name)
        {
            sets.insert(name);
        } else if let Some(rest) = trimmed.strip_prefix("counter ")
            && let Some(name) = rest.split_whitespace().next()
            && is_defense_counter_name(name)
        {
            counters.insert(name);
        }
    }

    if chains.is_empty() && sets.is_empty() && counters.is_empty() {
        return None;
    }

    let mut out = Out::default();
    // Flush every defense chain first so no set, counter, or helper chain remains referenced.
    for chain in &chains {
        out.line(0, format_args!("flush chain {TABLE} {chain}"));
    }
    for chain in &chains {
        out.line(0, format_args!("delete chain {TABLE} {chain}"));
    }
    for set in &sets {
        out.line(0, format_args!("delete set {TABLE} {set}"));
    }
    for counter in &counters {
        out.line(0, format_args!("delete counter {TABLE} {counter}"));
    }
    Some(out.text)
}

fn is_defense_chain_name(name: &str) -> bool {
    matches!(name, "raw_prerouting" | "raw_output") || name.starts_with("defense_")
}

fn is_defense_set_name(name: &str) -> bool {
    ALWAYS_DYNAMIC_SETS.iter().any(|&(s, ..)| s == name)
        || WG_DYNAMIC_SETS.iter().any(|&(s, ..)| s == name)
        || QUIC_DYNAMIC_SETS.iter().any(|&(s, ..)| s == name)
        || matches!(
            name,
            "defense_allow_v4"
                | "defense_allow_v6"
                | "defense_all_ports"
                | "defense_notrack_ports"
                | "defense_wg_ports"
                | "defense_quic_ports"
        )
}

fn is_defense_counter_name(name: &str) -> bool {
    BASE_DEFENSE_COUNTERS.contains(&name)
        || name
            .strip_prefix("defense_flood_drop_")
            .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
}

/// Coalesces built-in loopback/link-local, `mesh4`, optional RFC 1918 LAN ranges, and extra operator
/// IPv4 prefixes into strictly sorted, disjoint minimal CIDRs for `@defense_allow_v4`.
///
/// Crucially, `mesh4` is included as its specific prefix (e.g. `100.80.7.0/24`), NEVER the full
/// RFC 6598 CGNAT block `100.64.0.0/10`.
pub(crate) fn coalesce_defense_allow_v4(
    mesh4: (Ipv4Addr, u8),
    allow_lan: bool,
    extra: &[IpNet],
) -> Vec<(Ipv4Addr, u8)> {
    let mut intervals = Vec::with_capacity(6 + extra.len());
    for &(addr, len) in &BUILTIN_ALLOW_V4 {
        if let Some(iv) = v4_interval(addr, len) {
            intervals.push(iv);
        }
    }
    if let Some(iv) = v4_interval(mesh4.0, mesh4.1) {
        intervals.push(iv);
    }
    if allow_lan {
        for &(addr, len) in &RFC1918_LAN_V4 {
            if let Some(iv) = v4_interval(addr, len) {
                intervals.push(iv);
            }
        }
    }
    for net in extra {
        if let IpAddr::V4(addr) = net.addr()
            && let Some(iv) = v4_interval(addr, net.prefix_len())
        {
            intervals.push(iv);
        }
    }
    coalesce_v4_intervals(intervals)
}

/// Coalesces built-in `::1/128`, `fe80::/10`, optional `fc00::/7` (when `allow_lan` is true), mesh ULA
/// `/48`, and extra operator IPv6 prefixes into strictly sorted, disjoint minimal CIDRs for
/// `@defense_allow_v6`.
pub(crate) fn coalesce_defense_allow_v6(
    ula: Ipv6Prefix,
    allow_lan: bool,
    extra: &[IpNet],
) -> Vec<(Ipv6Addr, u8)> {
    let mut intervals = Vec::with_capacity(4 + extra.len());
    for &(addr, len) in &BUILTIN_ALLOW_V6 {
        if let Some(iv) = v6_interval(addr, len) {
            intervals.push(iv);
        }
    }
    if allow_lan && let Some(iv) = v6_interval(ULA_LAN_V6.0, ULA_LAN_V6.1) {
        intervals.push(iv);
    }
    if let Some(iv) = v6_interval(ula.network(), ula.prefix_len()) {
        intervals.push(iv);
    }
    for net in extra {
        if let IpAddr::V6(addr) = net.addr()
            && let Some(iv) = v6_interval(addr, net.prefix_len())
        {
            intervals.push(iv);
        }
    }
    coalesce_v6_intervals(intervals)
}

/// Converts an IPv6 address and prefix length (`1..=128`) into its inclusive `[start, end]` `u128` range.
/// Prefix length `0` is ignored so a bogus `::/0` never exempts the entire IPv6 internet.
pub(crate) fn v6_interval(addr: Ipv6Addr, prefix_len: u8) -> Option<(u128, u128)> {
    if prefix_len == 0 || prefix_len > 128 {
        return None;
    }
    let shift = 128_u32.saturating_sub(u32::from(prefix_len));
    let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
    let start = u128::from(addr) & mask;
    let end = start | !mask;
    Some((start, end))
}

/// Merges overlapping and directly adjacent `[start, end]` IPv6 intervals and decomposes them into
/// minimal sorted disjoint CIDRs (`u128` twin of `coalesce_v4_intervals`).
pub(crate) fn coalesce_v6_intervals(mut intervals: Vec<(u128, u128)>) -> Vec<(Ipv6Addr, u8)> {
    if intervals.is_empty() {
        return Vec::new();
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some((_, last_end)) = merged.last_mut()
            && start <= last_end.saturating_add(1)
        {
            if end > *last_end {
                *last_end = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    let mut cidrs = Vec::with_capacity(merged.len());
    for (start, end) in merged {
        let mut cur = start;
        loop {
            let max_align = if cur == 0 {
                127
            } else {
                cur.trailing_zeros().min(127)
            };
            let span = end.saturating_sub(cur);
            let max_size = if span == u128::MAX {
                127
            } else {
                let remaining = span.saturating_add(1);
                127_u32.saturating_sub(remaining.leading_zeros())
            };
            let host_bits = max_align.min(max_size).min(127);
            let prefix_len = u8::try_from(128_u32.saturating_sub(host_bits)).unwrap_or(128);
            cidrs.push((Ipv6Addr::from(cur), prefix_len));
            let step = 1_u128 << host_bits;
            match cur.checked_add(step) {
                Some(next) if next <= end => cur = next,
                _ => break,
            }
        }
    }
    cidrs
}

/// Formats sorted disjoint IPv6 CIDRs as an `nft` set element list; `/128` hosts are written without
/// the suffix, matching `nft list`.
fn format_ipv6_prefixes(prefixes: &[(Ipv6Addr, u8)]) -> String {
    let formatted: Vec<String> = prefixes
        .iter()
        .map(|&(network, prefix_len)| {
            if prefix_len == 128 {
                network.to_string()
            } else {
                format!("{network}/{prefix_len}")
            }
        })
        .collect();
    braced(&formatted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesce_v6_merges_overlaps_siblings_and_handles_u128_endpoints() {
        let p = |s: &str, len: u8| v6_interval(s.parse().unwrap(), len).unwrap();
        let merged = coalesce_v6_intervals(vec![
            p("2001:db8:1::", 49),
            p("2001:db8:1:8000::", 49),
            p("2001:db8:1::42", 128),
            p("::1", 128),
            p("fe80::", 10),
            p("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128),
        ]);
        assert_eq!(
            merged,
            [
                (Ipv6Addr::LOCALHOST, 128),
                ("2001:db8:1::".parse().unwrap(), 48),
                ("fe80::".parse().unwrap(), 10),
                ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(), 128),
            ]
        );
        // /0 is rejected.
        assert_eq!(v6_interval(Ipv6Addr::UNSPECIFIED, 0), None);
    }

    #[test]
    fn defense_allow_v4_includes_mesh4_not_cgnat_and_gates_rfc1918_on_allow_lan() {
        let mesh4 = (Ipv4Addr::new(100, 80, 7, 0), 24);
        let with_lan = coalesce_defense_allow_v4(mesh4, true, &[]);
        assert!(with_lan.contains(&(Ipv4Addr::new(10, 0, 0, 0), 8)));
        assert!(with_lan.contains(&(Ipv4Addr::new(100, 80, 7, 0), 24)));
        assert!(!with_lan.contains(&(Ipv4Addr::new(100, 64, 0, 0), 10)));

        let no_lan = coalesce_defense_allow_v4(mesh4, false, &[]);
        assert!(!no_lan.contains(&(Ipv4Addr::new(10, 0, 0, 0), 8)));
        assert!(!no_lan.contains(&(Ipv4Addr::new(172, 16, 0, 0), 12)));
        assert!(!no_lan.contains(&(Ipv4Addr::new(192, 168, 0, 0), 16)));
        assert!(no_lan.contains(&(Ipv4Addr::new(100, 80, 7, 0), 24)));
        assert!(no_lan.contains(&(Ipv4Addr::new(127, 0, 0, 0), 8)));
        assert!(no_lan.contains(&(Ipv4Addr::new(169, 254, 0, 0), 16)));
    }

    #[test]
    fn defense_allow_v6_gates_ula_fc00_on_allow_lan() {
        let ula = hopak_proto::Ula::from_mesh_id(&hopak_proto::MeshId::from_bytes([1; 32])).prefix();
        let with_lan = coalesce_defense_allow_v6(ula, true, &[]);
        assert!(
            with_lan.contains(&(Ipv6Addr::new(0xFC00, 0, 0, 0, 0, 0, 0, 0), 7)),
            "{with_lan:?}"
        );
        assert!(with_lan.contains(&(Ipv6Addr::LOCALHOST, 128)));
        assert!(with_lan.contains(&(Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 0), 10)));

        let no_lan = coalesce_defense_allow_v6(ula, false, &[]);
        assert!(!no_lan.contains(&(Ipv6Addr::new(0xFC00, 0, 0, 0, 0, 0, 0, 0), 7)));
        assert!(no_lan.contains(&(ula.network(), ula.prefix_len())));
    }

    #[test]
    fn teardown_script_flushes_defense_chains_before_deleting_sets_and_never_touches_pinned() {
        let listed = "\
table inet hopak {
\tset pinned {
\t\ttype ipv6_addr
\t\tflags timeout
\t}
\tset udp_ban_v4 {
\t\ttype ipv4_addr
\t}
\tcounter defense_flood_drop_51821 {
\t\tpackets 0 bytes 0
\t}
\tchain raw_prerouting {
\t\ttype filter hook prerouting priority raw; policy accept;
\t}
\tchain defense_accept {
\t}
\tchain input {
\t\ttype filter hook input priority filter - 10; policy accept;
\t}
}
";
        let script = defense_teardown_script(listed).unwrap();
        assert!(script.contains("flush chain inet hopak raw_prerouting"));
        assert!(script.contains("flush chain inet hopak defense_accept"));
        assert!(script.contains("delete chain inet hopak raw_prerouting"));
        assert!(script.contains("delete set inet hopak udp_ban_v4"));
        assert!(script.contains("delete counter inet hopak defense_flood_drop_51821"));
        assert!(!script.contains("pinned"));
        assert!(!script.contains("chain inet hopak input"));
        assert!(!script.contains("delete table"));
        assert!(
            script.find("flush chain").unwrap() < script.find("delete chain").unwrap()
                && script.find("delete chain").unwrap() < script.find("delete set").unwrap()
        );
    }

    mod properties {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                failure_persistence: None,
                cases: if cfg!(miri) { 8 } else { 256 },
                ..proptest::test_runner::Config::default()
            })]

            #[test]
            fn coalesce_v6_produces_sorted_disjoint_valid_prefixes(
                nets in proptest::collection::vec((any::<u128>(), 1_u8..=128_u8), 0..16),
            ) {
                let raw: Vec<(u128, u128)> = nets
                    .iter()
                    .filter_map(|&(bits, len)| v6_interval(Ipv6Addr::from(bits), len))
                    .collect();
                let coalesced = coalesce_v6_intervals(raw.clone());
                let mut prev_end: Option<u128> = None;
                for (addr, len) in &coalesced {
                    let (start, end) = v6_interval(*addr, *len).unwrap();
                    prop_assert_eq!(u128::from(*addr), start);
                    if let Some(pe) = prev_end {
                        // Strictly separated (adjacent mergeable siblings would have been merged
                        // or at least disjoint: start > pe).
                        prop_assert!(start > pe, "overlap: prev_end={pe:#x}, start={start:#x}");
                    }
                    prev_end = Some(end);
                }
                // Every input endpoint is covered by some output CIDR.
                for (s, e) in raw {
                    let covers = |pt: u128| {
                        coalesced.iter().any(|&(a, l)| {
                            let (cs, ce) = v6_interval(a, l).unwrap();
                            pt >= cs && pt <= ce
                        })
                    };
                    prop_assert!(covers(s));
                    prop_assert!(covers(e));
                }
            }
        }
    }
}
