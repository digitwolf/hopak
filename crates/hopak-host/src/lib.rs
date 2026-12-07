//! The Linux host adapter of hopak: what the agent configures on the host beside the WireGuard peers.
//!
//! The kernel backend owns the WireGuard devices, their MTU and their peers. This crate owns the rest of
//! what a netmap asks of a Linux host (DESIGN.md sections 6.7, 7.1, 7.3, 8.3, 9.2, 11.1 and 12.2): the up
//! flag and the addresses of `hpk0` and `hpk-gw0`, the routes of the main table, table `inet hopak`, and on
//! a gateway the forwarding flags of both interfaces, with, for an internet exit, the uplink's IPv4 flag and
//! table `inet hopak-exit` (row 138); the same for a newcomer's bootstrap tunnel, which has no netmap
//! (section 3.4); what systemd-resolved is told about `hpk0` (section 7.4); and the checks of `hopak doctor`
//! and the commands of `hopak setup` (section 15.5). It is
//! ring 2, Linux only, and never built for Apple targets.
//!
//! | Need | Use |
//! |---|---|
//! | The host part of a netmap | [`HostState::from_netmap`], with the ports of [`FilterParams`] |
//! | The host part of a newcomer's bootstrap tunnel | [`HostState::bootstrap`], with a [`BootstrapHost`] |
//! | The netmap's, with the bootstrap tunnel beside it | [`HostState::with_bootstrap`] |
//! | Bring the host to it | [`LinuxHost::apply`], which reports an [`ApplyReport`] |
//! | Take it all away, as after a failed join | [`LinuxHost::withdraw`] |
//! | The forwarding flags a state wants | [`HostState::forwarding`], each a [`ForwardFlag`] |
//! | How they stand: kept, faults, refusal, resets | [`LinuxHost::forwarding`], a [`Forwarding`] |
//! | The uplinks of an exit | [`LinuxHost::default_route_interfaces`], [`HostState::with_uplinks`] |
//! | Blocked public prefixes | [`LinuxHost::connected_ipv4_prefixes`], [`HostState::with_exit_blocked`] |
//! | Their flags: owned, found on, faults, resets | [`LinuxHost::uplinks`], an [`Uplinks`] |
//! | Their ownership across a restart | [`LinuxHost::with_uplink_record`], an [`UplinkRecord`] |
//! | Clear them for a node that is no member | [`LinuxHost::clear_uplinks`] |
//! | The text of table `inet hopak-exit` | [`exit_table_text`], for an [`IfName`] each |
//! | The filter text alone | [`HostState::filter`], a [`FilterScript`] |
//! | Run `nft` | [`Nft`]: apply, check, list, `list_set` |
//! | Netlink `@pinned` set API | [`PinHandle`], [`LinuxHost::pin_add`], [`LinuxHost::pin_del`] |
//! | Watch link, address, and route changes | [`LinkMonitor`], [`LinuxHost::local_net`] |
//! | Point systemd-resolved at the DNS responder, and take it back | [`Resolvectl`]: set, revert |
//! | Read what the doctor judges | [`Proc`], [`read_ufw_status`], [`read_nft_table`], [`LinuxHost`] |
//! | The same for an exit | [`read_ufw_forward_policy`], [`read_exit_table`], [`read_forward_chains`] |
//! | Judge it | the functions of [`doctor`], each giving a [`Finding`]; an exit's by [`doctor::exit`] |
//! | What `setup --ufw --nm` applies | [`setup::ufw_commands`], [`setup::nm_drop_in`] |
//! | What `setup --ufw` leaves to the user | [`setup::ufw_rules_by_hand`] |
//! | Open a Linux Layer-3 TUN device | [`open_linux_tun`], [`open_linux_tun_with_offload`], [`LinuxTun`] |
//!
//! # What is left out
//!
//! - **Sysctls other than the forwarding flags are read, never written.** A gateway sets
//!   `net.ipv4.conf.<if>.forwarding` and `net.ipv6.conf.<if>.force_forwarding` on `hpk0` and `hpk-gw0`
//!   (DESIGN.md sections 6.7 and 9.2), a relay sets `net.ipv6.conf.hpk0.force_forwarding`, and with an exit
//!   spoke the uplink's IPv4 flag where it reads 0 (row 138). IPv6 on `hpk0` is checked by the doctor, and
//!   enabling it where the host disables it is not built.
//! - **DNS through `HostState`.** The mesh's names are served by the agent's responder, and [`Resolvectl`]
//!   tells systemd-resolved about it; the agent calls it beside [`LinuxHost::apply`], not through it,
//!   because the servers it names are the sockets the agent bound (DESIGN.md section 7.4, row 148).
//! - **The `HostNet` port** of section 12.2 waits for its second implementation, the iOS
//!   `apply_settings` callback of M4; until then [`LinuxHost`] is used as it is.
//!
//! # Guarantees
//!
//! - **Differences, never a flush.** An address or a route that is right is left alone; one whose
//!   attributes changed is replaced in place; a new one is added before a stale one is removed. Only
//!   routes under [`ROUTE_PROTOCOL`] in the main table are ever removed, and addresses only from the
//!   state's own interfaces, or by [`LinuxHost::withdraw`] from `hpk0` and `hpk-gw0`, the IPv6 link-local
//!   ones never.
//! - **Forwarding flags of the agent's interfaces, read before written.** Never `all`, `default` or
//!   `net.ipv4.ip_forward`; a flag that is right already is not written; a wanted flag is set only under the
//!   state's own table, which the same apply listed or wrote, and last; one no longer wanted is cleared
//!   first; while no table of the agent's is known to be in force, the flags it keeps are off; a flag that
//!   cannot be written is a fault that stops nothing else ([`Forwarding`] has the rules).
//! - **Of another interface, only an uplink's IPv4 flag, and only one the agent owns.** With an exit spoke
//!   the agent writes `net.ipv4.conf.<uplink>.forwarding` where it reads 0 and then owns it; one it finds
//!   at 1 it never writes or clears. It records what it owns, synced and renamed, before each write from 0
//!   to 1, so that a restart still clears it, and clears an owned flag when no exit spoke wants it, when the
//!   node is no member and while no table of its own is in force, but never while `net.ipv4.ip_forward`
//!   reads 1, which gives the flag up, at an apply that still wants it too. While it owns one, table
//!   `inet hopak-exit` drops IPv4 that enters that uplink unless it leaves through `hpk-gw0`, so the hub
//!   forwards no more for the LAN than before ([`Uplinks`] has the rules). IPv6 flags of an uplink are never
//!   written.
//! - **One non-destructive transaction for the filter.** `nft -f -` atomically flushes and repopulates the
//!   chains and static sets of table `inet hopak` without deleting the table, so live `@pinned` elements
//!   keep their remaining timeouts across reloads (ISSUES #32). Every apply first checks that the table is
//!   in the ruleset and writes it again if it is not, so a `nft flush ruleset` behind the agent opens the
//!   host, and on a gateway or relay lets the agent's flags forward without a forward chain, for one apply
//!   interval at most: when the table cannot be written again, the apply turns those flags off until it can.
//!   Only the table's presence is checked, not its rules.
//! - **The forward chain names both devices on every node.** What enters or leaves `hpk0` or `hpk-gw0` is
//!   the table's, so a node that lost the gateway role and kept `hpk-gw0` with its spokes and flags, as
//!   after a restart, still drops what they send (DESIGN.md section 8.3, ISSUES #55).
//! - **The table before the interfaces.** While no table of the agent's is known to be in force (the
//!   first apply, after a withdrawal, or after the table went missing), an apply writes it before it brings
//!   an interface up or adds an address or a route, so an `nft` that fails leaves them as they were.
//! - **The table never names the uplink.** Table `inet hopak` matches the exit on "an interface other
//!   than `hpk0` and `hpk-gw0`", so a moved default route never changes its text or empties `@pinned`; only
//!   the uplink flags and table `inet hopak-exit` follow the route.
//! - **Unchanged without an exit.** A state without uplinks, on a host that owns and records no uplink flag
//!   and knows of no exit table, makes exactly the netlink, `/proc` and `nft` calls it made before the exit.
//! - **Deterministic.** The same netmap and ports, or the same bootstrap tunnel, give the same filter text,
//!   byte for byte; the same uplinks give the same exit table text.
//! - **No secrets.** Nothing here reads, holds or logs a key: the netmap's preshared keys are never
//!   touched.
//! - **Panic-free, with audited `ioctl` only for Linux TUN.** Every function returns a value or a typed
//!   error, and no call waits without a time-out. Unsafe code is denied across the crate except in `tun`,
//!   where Linux's `TUNSETIFF`, `TUNSETVNETHDRSZ`, `TUNSETOFFLOAD`, and `SIOCSIFMTU` `ioctl` calls on
//!   `/dev/net/tun` have no safe wrapper in `rustix`.
//! - **The doctor and setup change nothing.** They read and return values; the binary runs the commands
//!   after the user confirms.
//! - **The flags wait on a blocking thread.** [`LinuxHost`] reads and writes them, and the uplinks'
//!   ownership record, through `spawn_blocking`, so it needs a Tokio runtime, as its netlink connection does.
//!   [`LinuxHost::with_uplink_record`] reads the record when the host is built, before the runtime serves
//!   anything.
#![cfg(target_os = "linux")]
#![deny(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "unit tests may panic to pinpoint assertion failures"
    )
)]

pub mod doctor;
mod edge_nflog;
mod error;
mod filter;
mod filter_defense;
mod filter_edge;
mod forwarding;
mod monitor;
mod netlink;
mod nflog;
mod nft;
mod nft_batch;
mod pin;
mod plan;
mod policy_route;
mod probe;
mod resolved;
pub mod setup;
mod state;
mod tun;
mod uplink;

pub use doctor::{
    AgentDefense, AgentForwarding, Check, DefenseHost, Finding, Flag, ForwardChains, ForwardingFlags,
    KernelSupport, NftTable, Status, UfwNeeds, UfwRule, UfwStatus, resolve_notrack_ports,
};
pub use edge_nflog::{EdgeNflogEvent, EdgeNflogReader, parse_edge_nflog_packet};
pub use error::{HostError, NetlinkError, NftError, ProbeError, ResolvectlError, Step};
pub use filter::{FilterScript, PINNED_SET, TABLE};
pub use filter_edge::{
    DEFAULT_DOH_V4, DEFAULT_DOH_V6, EDGE_DNS_VIA_EXIT_SET, EDGE_FAIL_OPEN_SET, EDGE_KERNEL_COUNTER_NAMES,
    EDGE_NFLOG_GROUP, EDGE_NFLOG_SNAPLEN, EDGE_QUARANTINE_V4_SET, EDGE_QUARANTINE_V6_SET, EDGE_SCAN_BURST,
    EDGE_SCAN_RATE_PER_SEC, EDGE_TABLE, EDGE_TABLE_NAME, EDGE_THREAT_CIDR_V4_SET, EDGE_THREAT_CIDR_V6_SET,
    EDGE_THREAT_V4_SET, EDGE_THREAT_V6_SET, EdgeFilterConfig, EdgeFilterScript, EdgeKernelCounters,
    EdgeNftHandle, MAX_EDGE_QUARANTINE_SET_SIZE, MAX_EDGE_THREAT_SET_SIZE, edge_teardown_script,
    render_edge_table,
};
pub use forwarding::{FlagChange, FlagFault, ForwardFlag, Forwarding, SysctlError};
pub use monitor::{DEFAULT_MONITOR_DEBOUNCE, LinkMonitor};
pub use netlink::{AddressChange, ApplyReport, ExitTableChange, LinuxHost, ROUTE_PROTOCOL, RouteChange};
pub use nflog::{
    NFLOG_GROUP, NFLOG_SNAPLEN, NflogError, NflogEvent, NflogKind, NflogReader, parse_nflog_packet,
};
pub use nft::Nft;
pub use nft_batch::{
    BanError, BanHandle, FLOOD_PORTS_SET, KNOWN_PEER_EP_V4_SET, KNOWN_PEER_EP_V6_SET, KNOWN_PEER_V4_SET,
    KNOWN_PEER_V6_SET, MAX_BAN_BATCH, NfSetKey, UDP_BAN_V4_SET, UDP_BAN_V6_NET_SET, UDP_BAN_V6_SET,
    flood_drop_counter_name,
};
pub use pin::{DEFAULT_PIN_TTL, MAX_PIN_BATCH_ADDRS, PinError, PinHandle};
pub use plan::InterfaceAddress;
pub use policy_route::{
    EDGE_BYPASS_MARK, EDGE_DNS_MARK, EDGE_MARK_MASK, EDGE_ROUTE_TABLE, EdgeRouteTarget, PolicyRuleSpec,
    RULE_PRIO_DNS_EXIT, RULE_PRIO_LAN_BYPASS, RULE_PRIO_LAN_EXIT, RULE_PRIO_MAIN_SPECIFIC,
    apply_edge_policy_routes, desired_policy_rules, teardown_edge_policy_routes,
};
pub use probe::{
    Proc, UfwForwardPolicy, read_defense_host, read_exit_table, read_forward_chains, read_nft_table,
    read_ufw_forward_policy, read_ufw_status,
};
pub use resolved::{RESOLVED_RUNTIME_DIR, Resolvectl, server_arg};
pub use state::{
    BootstrapHost, DEFAULT_CONTROL_PORT, DEFAULT_GW_QUIC_PORT, DEFAULT_GW_WG_PORT, DEFAULT_INITIAL_BAN_TTL_S,
    DEFAULT_QUIC_PORT, DEFAULT_SYNC_PORT, DEFAULT_WG_PORT, DNS_PORT, DefenseFilterConfig, EdgeForwardConfig,
    FilterParams, HostState, LinkState, netmap_has_any_exits,
};
pub use tun::{
    LinuxTun, MAX_TUN_QUEUES, TunCapabilities, VIRTIO_NET_HDR_LEN, open_linux_tun,
    open_linux_tun_with_offload,
};
pub use uplink::{
    EXIT_TABLE, IfName, IfNameError, MAX_UPLINKS, RecordError, UplinkChange, UplinkFault, UplinkPlan,
    UplinkRecord, Uplinks, exit_table_text,
};
