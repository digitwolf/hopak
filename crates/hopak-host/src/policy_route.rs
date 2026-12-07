//! Linux policy routing manager (`ip rule` + routing table `87`, protocol `87`) for Hopak Edge Shield
//! (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §3.3).
//!
//! Policy rules ensure zero routing loops:
//! - Priority `1000`: `lookup main suppress_prefixlength 0` (specific LAN, `mesh4`, `ula`, relay `/64`,
//!   and optional modem `/32` routes resolve in `main` first).
//! - Priority `1050`: `iif <lan_if> fwmark 0x00870000/0x00ff0000 lookup main` (explicit bypass devices).
//! - Priority `1100`: `iif <lan_if> lookup 87` (all other home LAN traffic enters the exit table).
//! - Priority `1110`: `fwmark 0x00870001/0x00ff0000 lookup 87` (`hopakd` Edge DNS upstream sockets).
//!
//! Host-originated outer WireGuard/QUIC sockets (`51820`–`51823`, `hpk-ext0`) are unmarked and never
//! arrive on `lan_if`, so they stay in `main` and exit cleanly through the ISP WAN interface.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures_util::TryStreamExt as _;
use hopak_core::{DeviceId, IpNet};
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::address::{AddressAttribute, AddressFlags, AddressHeaderFlags};
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteMetric, RouteProtocol, RouteScope,
    RouteType,
};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleHeader, RuleMessage};
use rtnetlink::{Handle, RouteMessageBuilder};

use crate::error::{EEXIST, ENODEV, ENOENT, EPERM, ESRCH, HostError, NetlinkError, Step};
use crate::netlink::{NETLINK_TIMEOUT, ROUTE_PROTOCOL, ip_of};
use crate::uplink::IfName;

/// Dedicated Linux routing table id for Home Edge Shield exit routing (`table 87`).
pub const EDGE_ROUTE_TABLE: u32 = 87;

/// Firewall mark mask reserved for Hopak Edge Shield policy routing (`0x00ff_0000`).
pub const EDGE_MARK_MASK: u32 = 0x00FF_0000;

/// Firewall mark set on explicit per-device WAN bypass packets (`iif <lan_if> -> main`).
pub const EDGE_BYPASS_MARK: u32 = 0x0087_0000;

/// Firewall mark (`SO_MARK`) set on `hopakd` Edge DNS upstream sockets so DNS travels inside the exit
/// tunnel (`table 87`). Distinct from [`EDGE_BYPASS_MARK`] inside [`EDGE_MARK_MASK`].
pub const EDGE_DNS_MARK: u32 = 0x0088_0000;

/// Priority for specific-route `main` lookup (`suppress_prefixlength 0`).
pub const RULE_PRIO_MAIN_SPECIFIC: u32 = 1000;
/// Priority for explicit per-device WAN bypass rule (`iif <lan_if> fwmark EDGE_BYPASS_MARK -> main`).
pub const RULE_PRIO_LAN_BYPASS: u32 = 1050;
/// Priority for default LAN-to-exit rule (`iif <lan_if> -> table 87`).
pub const RULE_PRIO_LAN_EXIT: u32 = 1100;
/// Priority for Edge DNS upstream tunnel mark (`fwmark EDGE_DNS_MARK -> table 87`).
pub const RULE_PRIO_DNS_EXIT: u32 = 1110;

/// Default tunnel route MTU written into `table 87` (`DESIGN.md` section 5.6).
const EDGE_EXIT_MTU: u32 = 1280;
/// Default IPv4 TCP `advmss` written into `table 87` (`1280 - 40 - 80` nesting margin = `1160`).
const EDGE_EXIT_ADVMSS_V4: u32 = 1160;
/// Default IPv6 TCP `advmss` written into `table 87` (`1280 - 60 - 80` = `1140`).
const EDGE_EXIT_ADVMSS_V6: u32 = 1140;
/// Default IPv6 route metric assigned by Linux (`IP6_RT_PRIO_USER = 1024`) when `RTA_PRIORITY` is unset.
const IPV6_DEFAULT_ROUTE_METRIC: u32 = 1024;

/// Desired default-route state of routing table `87`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeRouteTarget {
    /// Route LAN traffic out `iface` (`hpk0` for a Hopak Exit Node, `hpk-ext0` for a 3rd-party WG exit).
    Interface {
        /// Egress tunnel interface name (`hpk0` or `hpk-ext0`).
        iface: String,
        /// Whether to also install an IPv6 default route into `iface` (`Ipv6Mode::Tunnel`).
        tunnel_ipv6: bool,
    },
    /// Fail-open degraded mode: leave table `87` empty so LAN packets fall through rule `1100` to `main`
    /// (ISP WAN), still guarded by `table inet hopak-edge`.
    FailOpenMain,
    /// Fail-closed kill switch: install `unreachable` default route(s) in table `87` so the kernel
    /// rejects packets immediately even alongside `inet hopak-edge`.
    FailClosedUnreachable,
}

/// Pure specification of the four `ip rule` entries owned by Edge Shield for one address family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRuleSpec {
    /// Rule priority (`1000`, `1050`, `1100`, or `1110`).
    pub priority: u32,
    /// Target routing table (`254` = `main`, or `87` = `EDGE_ROUTE_TABLE`).
    pub table: u32,
    /// Optional incoming interface match (`iifname`).
    pub iifname: Option<String>,
    /// Optional `(mark, mask)` match.
    pub fwmark: Option<(u32, u32)>,
    /// Optional `suppress_prefixlength` (`0` skips default routes in `main`).
    pub suppress_prefixlen: Option<u32>,
}

/// Computes the deterministic four-rule policy set for `lan_if` (`designs/home-edge-shield.md` §3.3).
pub fn desired_policy_rules(lan_if: IfName) -> [PolicyRuleSpec; 4] {
    let lan = lan_if.as_str().to_owned();
    [
        PolicyRuleSpec {
            priority: RULE_PRIO_MAIN_SPECIFIC,
            table: u32::from(RouteHeader::RT_TABLE_MAIN),
            iifname: None,
            fwmark: None,
            suppress_prefixlen: Some(0),
        },
        PolicyRuleSpec {
            priority: RULE_PRIO_LAN_BYPASS,
            table: u32::from(RouteHeader::RT_TABLE_MAIN),
            iifname: Some(lan.clone()),
            fwmark: Some((EDGE_BYPASS_MARK, EDGE_MARK_MASK)),
            suppress_prefixlen: None,
        },
        PolicyRuleSpec {
            priority: RULE_PRIO_LAN_EXIT,
            table: EDGE_ROUTE_TABLE,
            iifname: Some(lan),
            fwmark: None,
            suppress_prefixlen: None,
        },
        PolicyRuleSpec {
            priority: RULE_PRIO_DNS_EXIT,
            table: EDGE_ROUTE_TABLE,
            iifname: None,
            fwmark: Some((EDGE_DNS_MARK, EDGE_MARK_MASK)),
            suppress_prefixlen: None,
        },
    ]
}

fn classify_nl(step: Step, source: rtnetlink::Error) -> HostError {
    let nl = NetlinkError::new(source);
    if nl.errno() == Some(EPERM) {
        HostError::Permission { step }
    } else {
        HostError::Netlink { step, source: nl }
    }
}

/// Reconciles the Edge Shield `ip rule`s and `table 87` default route(s) over `rtnetlink`.
///
/// # Errors
///
/// Returns [`HostError`] if any route or rule netlink request fails or times out.
pub async fn apply_edge_policy_routes(
    handle: &Handle,
    lan_if: IfName,
    target: &EdgeRouteTarget,
) -> Result<(), HostError> {
    let rules = desired_policy_rules(lan_if);
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        reconcile_rules(handle, family, &rules).await?;
    }
    reconcile_table_87(handle, target).await
}

/// Removes all Edge Shield `ip rule`s (priorities `1000`, `1050`, `1100`, `1110`) and all `proto 87`
/// routes from `table 87`.
///
/// # Errors
///
/// Returns [`HostError`] if netlink rule or route deletion fails.
pub async fn teardown_edge_policy_routes(handle: &Handle) -> Result<(), HostError> {
    clear_table_87(handle).await?;
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let existing = list_rules(handle, family).await?;
        for rule in existing {
            if is_edge_rule(&rule) {
                del_rule_checked(handle, rule).await?;
            }
        }
    }
    Ok(())
}

/// Brings an isolated external WireGuard interface (e.g., `hpk-ext0`) UP and assigns its provider
/// `/32` IPv4 (and optional `/128` IPv6) address idempotently over `rtnetlink`.
///
/// # Errors
///
/// Returns [`HostError`] if the link cannot be resolved, addressed, or brought UP.
pub(crate) async fn configure_ext_link_addrs(
    handle: &Handle,
    ifname: &str,
    v4: Ipv4Addr,
    v6: Option<Ipv6Addr>,
) -> Result<(), HostError> {
    let ifindex = require_ifindex(handle, ifname).await?;
    let up = rtnetlink::LinkUnspec::new_with_index(ifindex).up().build();
    tokio::time::timeout(NETLINK_TIMEOUT, handle.link().set(up).execute())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReadLinks,
        })?
        .map_err(|source| classify_nl(Step::ReadLinks, source))?;

    let req4 = handle.address().add(ifindex, IpAddr::V4(v4), 32).replace();
    add_ext_address_checked(req4.execute()).await?;

    if let Some(addr6) = v6 {
        let mut req6 = handle.address().add(ifindex, IpAddr::V6(addr6), 128).replace();
        // WireGuard has no neighbour discovery; `IFA_F_NODAD` avoids holding the IPv6 address tentative.
        let message = req6.message_mut();
        message.header.flags |= AddressHeaderFlags::Nodad;
        message
            .attributes
            .push(AddressAttribute::Flags(AddressFlags::Nodad));
        add_ext_address_checked(req6.execute()).await?;
    }
    Ok(())
}

async fn add_ext_address_checked(
    fut: impl Future<Output = Result<(), rtnetlink::Error>>,
) -> Result<(), HostError> {
    let res = tokio::time::timeout(NETLINK_TIMEOUT, fut)
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReadAddresses,
        })?;
    match res {
        Ok(()) => Ok(()),
        Err(source) => {
            let nl = NetlinkError::new(source);
            match nl.errno() {
                Some(EEXIST) => Ok(()),
                Some(EPERM) => Err(HostError::Permission {
                    step: Step::ReadAddresses,
                }),
                _ => Err(HostError::Netlink {
                    step: Step::ReadAddresses,
                    source: nl,
                }),
            }
        }
    }
}

/// Deletes an isolated external WireGuard interface (e.g., `hpk-ext0`) if present.
///
/// # Errors
///
/// Returns [`HostError`] if deleting an existing link fails.
pub(crate) async fn delete_link_by_name(handle: &Handle, ifname: &str) -> Result<(), HostError> {
    let Some(ifindex) = resolve_ifindex(handle, ifname).await? else {
        return Ok(());
    };
    let res = tokio::time::timeout(NETLINK_TIMEOUT, handle.link().del(ifindex).execute())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReadLinks,
        })?;
    match res {
        Ok(()) => Ok(()),
        Err(source) => {
            let nl = NetlinkError::new(source);
            match nl.errno() {
                Some(ENODEV) => Ok(()),
                Some(EPERM) => Err(HostError::Permission {
                    step: Step::ReadLinks,
                }),
                _ => Err(HostError::Netlink {
                    step: Step::ReadLinks,
                    source: nl,
                }),
            }
        }
    }
}

fn is_edge_rule(msg: &RuleMessage) -> bool {
    msg.attributes.iter().any(|attr| {
        matches!(
            attr,
            RuleAttribute::Priority(
                RULE_PRIO_MAIN_SPECIFIC | RULE_PRIO_LAN_BYPASS | RULE_PRIO_LAN_EXIT | RULE_PRIO_DNS_EXIT
            )
        )
    })
}

async fn list_rules(handle: &Handle, family: AddressFamily) -> Result<Vec<RuleMessage>, HostError> {
    let ip_ver = if family == AddressFamily::Inet6 {
        rtnetlink::IpVersion::V6
    } else {
        rtnetlink::IpVersion::V4
    };
    let mut stream = handle.rule().get(ip_ver).execute();
    let mut out = Vec::new();
    while let Some(rule) = tokio::time::timeout(NETLINK_TIMEOUT, stream.try_next())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReadRoutes,
        })?
        .map_err(|source| classify_nl(Step::ReadRoutes, source))?
    {
        out.push(rule);
    }
    Ok(out)
}

async fn del_rule_checked(handle: &Handle, rule: RuleMessage) -> Result<(), HostError> {
    let res = tokio::time::timeout(NETLINK_TIMEOUT, handle.rule().del(rule).execute())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReadRoutes,
        })?;
    match res {
        Ok(()) => Ok(()),
        Err(source) => {
            let nl = NetlinkError::new(source);
            match nl.errno() {
                Some(ENOENT | ESRCH) => Ok(()),
                Some(EPERM) => Err(HostError::Permission {
                    step: Step::ReadRoutes,
                }),
                _ => Err(HostError::Netlink {
                    step: Step::ReadRoutes,
                    source: nl,
                }),
            }
        }
    }
}

async fn reconcile_rules(
    handle: &Handle,
    family: AddressFamily,
    desired: &[PolicyRuleSpec; 4],
) -> Result<(), HostError> {
    let existing = list_rules(handle, family).await?;
    for spec in desired {
        let already = existing.iter().any(|msg| rule_matches(msg, spec));
        if already {
            continue;
        }
        // Install the replacement rule before deleting stale entries at the same priority so lookup
        // never transiently drops through during updates.
        let msg = build_rule_message(family, spec);
        let res = if family == AddressFamily::Inet {
            let mut r = handle.rule().add().v4();
            *r.message_mut() = msg;
            tokio::time::timeout(NETLINK_TIMEOUT, r.execute()).await
        } else {
            let mut r = handle.rule().add().v6();
            *r.message_mut() = msg;
            tokio::time::timeout(NETLINK_TIMEOUT, r.execute()).await
        };
        let add_res = res.map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReadRoutes,
        })?;
        if let Err(source) = add_res {
            let nl = NetlinkError::new(source);
            match nl.errno() {
                Some(EEXIST) => {}
                Some(EPERM) => {
                    return Err(HostError::Permission {
                        step: Step::ReadRoutes,
                    });
                }
                _ => {
                    return Err(HostError::Netlink {
                        step: Step::ReadRoutes,
                        source: nl,
                    });
                }
            }
        }

        for old in existing.iter().filter(|msg| {
            msg.attributes
                .iter()
                .any(|a| matches!(a, RuleAttribute::Priority(p) if *p == spec.priority))
                && !rule_matches(msg, spec)
        }) {
            del_rule_checked(handle, old.clone()).await?;
        }
    }
    Ok(())
}

fn rule_matches(msg: &RuleMessage, spec: &PolicyRuleSpec) -> bool {
    let prio_ok = msg
        .attributes
        .iter()
        .any(|a| matches!(a, RuleAttribute::Priority(p) if *p == spec.priority));
    let table_ok = u32::from(msg.header.table) == spec.table
        || msg
            .attributes
            .iter()
            .any(|a| matches!(a, RuleAttribute::Table(t) if *t == spec.table));
    let iif_ok = match &spec.iifname {
        Some(want) => msg
            .attributes
            .iter()
            .any(|a| matches!(a, RuleAttribute::Iifname(got) if got == want)),
        None => !msg
            .attributes
            .iter()
            .any(|a| matches!(a, RuleAttribute::Iifname(_))),
    };
    let mark_ok = match spec.fwmark {
        Some((expected_mark, expected_bitmask)) => {
            let mark_present = msg
                .attributes
                .iter()
                .any(|a| matches!(a, RuleAttribute::FwMark(m) if *m == expected_mark));
            let bitmask_present = msg
                .attributes
                .iter()
                .any(|a| matches!(a, RuleAttribute::FwMask(m) if *m == expected_bitmask));
            mark_present && bitmask_present
        }
        None => !msg
            .attributes
            .iter()
            .any(|a| matches!(a, RuleAttribute::FwMark(_))),
    };
    let suppress_ok = match spec.suppress_prefixlen {
        Some(want) => msg
            .attributes
            .iter()
            .any(|a| matches!(a, RuleAttribute::SuppressPrefixLen(got) if *got == want)),
        // Linux `fib_nl_fill_rule` always emits `FRA_SUPPRESS_PREFIXLEN = -1` (`u32::MAX`) when unset.
        None => !msg
            .attributes
            .iter()
            .any(|a| matches!(a, RuleAttribute::SuppressPrefixLen(got) if *got != u32::MAX)),
    };
    prio_ok && table_ok && iif_ok && mark_ok && suppress_ok
}

fn build_rule_message(family: AddressFamily, spec: &PolicyRuleSpec) -> RuleMessage {
    let mut msg = RuleMessage::default();
    msg.header = RuleHeader {
        family,
        table: u8::try_from(spec.table).unwrap_or(0),
        action: RuleAction::ToTable,
        ..Default::default()
    };
    msg.attributes.push(RuleAttribute::Priority(spec.priority));
    msg.attributes.push(RuleAttribute::Table(spec.table));
    if let Some(iif) = &spec.iifname {
        msg.attributes.push(RuleAttribute::Iifname(iif.clone()));
    }
    if let Some((mark_val, bitmask_val)) = spec.fwmark {
        msg.attributes.push(RuleAttribute::FwMark(mark_val));
        msg.attributes.push(RuleAttribute::FwMask(bitmask_val));
    }
    if let Some(len) = spec.suppress_prefixlen {
        msg.attributes.push(RuleAttribute::SuppressPrefixLen(len));
    }
    msg
}

async fn resolve_ifindex(handle: &Handle, name: &str) -> Result<Option<u32>, HostError> {
    let mut links = handle.link().get().match_name(name.to_owned()).execute();
    let res = tokio::time::timeout(NETLINK_TIMEOUT, links.try_next())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReadLinks,
        })?;
    match res {
        Ok(Some(link)) => Ok(Some(link.header.index)),
        Ok(None) => Ok(None),
        Err(source) => {
            let nl = NetlinkError::new(source);
            match nl.errno() {
                Some(ENODEV) => Ok(None),
                Some(EPERM) => Err(HostError::Permission {
                    step: Step::ReadLinks,
                }),
                _ => Err(HostError::Netlink {
                    step: Step::ReadLinks,
                    source: nl,
                }),
            }
        }
    }
}

async fn require_ifindex(handle: &Handle, name: &str) -> Result<u32, HostError> {
    if let Some(ifindex) = resolve_ifindex(handle, name).await? {
        return Ok(ifindex);
    }
    if name == DeviceId::Mesh.interface() {
        return Err(HostError::LinkMissing {
            device: DeviceId::Mesh,
        });
    }
    if name == DeviceId::Gateway.interface() {
        return Err(HostError::LinkMissing {
            device: DeviceId::Gateway,
        });
    }
    Err(HostError::Netlink {
        step: Step::ReadLinks,
        source: NetlinkError::from_errno(ENODEV),
    })
}

/// Desired default route shape in `table 87` for one address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DesiredDefault {
    /// `unreachable default` (`RTN_UNREACHABLE`).
    Unreachable,
    /// `default dev <ifindex> mtu <mtu> advmss <advmss>` (`RTN_UNICAST`).
    Dev { ifindex: u32, mtu: u32, advmss: u32 },
}

fn is_table_87_ours(route: &RouteMessage) -> bool {
    let in_table_87 = u32::from(route.header.table) == EDGE_ROUTE_TABLE
        || route
            .attributes
            .iter()
            .any(|a| matches!(a, RouteAttribute::Table(EDGE_ROUTE_TABLE)));
    in_table_87 && route.header.protocol == RouteProtocol::from(ROUTE_PROTOCOL)
}

fn is_default_priority_slot(route: &RouteMessage, family: AddressFamily) -> bool {
    if route.header.destination_prefix_length != 0 {
        return false;
    }
    let dst_ok = route.attributes.iter().all(|attr| match attr {
        RouteAttribute::Destination(addr) => ip_of(addr).is_some_and(|ip| ip.is_unspecified()),
        _ => true,
    });
    if !dst_ok {
        return false;
    }
    let prio = route.attributes.iter().find_map(|attr| match attr {
        RouteAttribute::Priority(p) => Some(*p),
        _ => None,
    });
    match family {
        AddressFamily::Inet => prio.is_none_or(|p| p == 0),
        _ => prio.is_none_or(|p| p == 0 || p == IPV6_DEFAULT_ROUTE_METRIC),
    }
}

fn route_matches_desired(route: &RouteMessage, family: AddressFamily, desired: DesiredDefault) -> bool {
    if !is_table_87_ours(route) || !is_default_priority_slot(route, family) {
        return false;
    }
    match desired {
        DesiredDefault::Unreachable => route.header.kind == RouteType::Unreachable,
        DesiredDefault::Dev { ifindex, mtu, advmss } => {
            if route.header.kind != RouteType::Unicast {
                return false;
            }
            let oif_ok = route
                .attributes
                .iter()
                .any(|a| matches!(a, RouteAttribute::Oif(idx) if *idx == ifindex));
            let metrics_ok = route.attributes.iter().any(|a| match a {
                RouteAttribute::Metrics(metrics) => {
                    metrics.contains(&RouteMetric::Mtu(mtu)) && metrics.contains(&RouteMetric::Advmss(advmss))
                }
                _ => false,
            });
            oif_ok && metrics_ok
        }
    }
}

fn routes_match_desired(
    existing: &[RouteMessage],
    family: AddressFamily,
    desired: Option<DesiredDefault>,
) -> bool {
    match desired {
        None => existing.is_empty(),
        Some(want) => {
            let [only] = existing else {
                return false;
            };
            route_matches_desired(only, family, want)
        }
    }
}

fn route_dst_net(route: &RouteMessage) -> IpNet {
    for attr in &route.attributes {
        if let RouteAttribute::Destination(addr) = attr
            && let Some(ip) = ip_of(addr)
            && let Ok(net) = IpNet::new(ip, route.header.destination_prefix_length)
        {
            return net;
        }
    }
    match route.header.address_family {
        AddressFamily::Inet => IpNet::DEFAULT_V4,
        _ => IpNet::DEFAULT_V6,
    }
}

async fn list_table_87_routes(
    handle: &Handle,
    family: AddressFamily,
) -> Result<Vec<RouteMessage>, HostError> {
    let mut filter = RouteMessage::default();
    filter.header.address_family = family;
    let mut stream = handle.route().get(filter).execute();
    let mut out = Vec::new();
    while let Some(route) = tokio::time::timeout(NETLINK_TIMEOUT, stream.try_next())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReadRoutes,
        })?
        .map_err(|source| classify_nl(Step::ReadRoutes, source))?
    {
        if is_table_87_ours(&route) {
            out.push(route);
        }
    }
    Ok(out)
}

async fn del_route_checked(handle: &Handle, route: RouteMessage) -> Result<(), HostError> {
    let step = Step::DeleteRoute(route_dst_net(&route));
    let res = tokio::time::timeout(NETLINK_TIMEOUT, handle.route().del(route).execute())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout { step })?;
    match res {
        Ok(()) => Ok(()),
        Err(source) => {
            let nl = NetlinkError::new(source);
            match nl.errno() {
                Some(ENOENT | ESRCH) => Ok(()),
                Some(EPERM) => Err(HostError::Permission { step }),
                _ => Err(HostError::Netlink { step, source: nl }),
            }
        }
    }
}

async fn clear_table_87(handle: &Handle) -> Result<(), HostError> {
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let existing = list_table_87_routes(handle, family).await?;
        for route in existing {
            del_route_checked(handle, route).await?;
        }
    }
    Ok(())
}

async fn reconcile_family_87(
    handle: &Handle,
    family: AddressFamily,
    existing: Vec<RouteMessage>,
    desired: DesiredDefault,
) -> Result<(), HostError> {
    if routes_match_desired(&existing, family, Some(desired)) {
        return Ok(());
    }
    // Atomically replace (`NLM_F_CREATE | NLM_F_REPLACE`) the default route slot in `table 87` first so
    // the table is never transiently empty (`FailOpenMain`) during reconciles or on netlink errors.
    match (family, desired) {
        (_, DesiredDefault::Unreachable) => add_unreachable_default(handle, family).await?,
        (AddressFamily::Inet, DesiredDefault::Dev { ifindex, .. }) => {
            add_dev_default_v4(handle, ifindex).await?;
        }
        (_, DesiredDefault::Dev { ifindex, .. }) => {
            add_dev_default_v6(handle, ifindex).await?;
        }
    }
    // Remove only stale `proto 87` entries outside the default-priority slot that `NLM_F_REPLACE`
    // overwrote in place.
    for stale in existing
        .into_iter()
        .filter(|r| !is_default_priority_slot(r, family))
    {
        del_route_checked(handle, stale).await?;
    }
    Ok(())
}

async fn reconcile_table_87(handle: &Handle, target: &EdgeRouteTarget) -> Result<(), HostError> {
    let v4_existing = list_table_87_routes(handle, AddressFamily::Inet).await?;
    let v6_existing = list_table_87_routes(handle, AddressFamily::Inet6).await?;
    match target {
        EdgeRouteTarget::FailOpenMain => {
            for route in v4_existing.into_iter().chain(v6_existing) {
                del_route_checked(handle, route).await?;
            }
            Ok(())
        }
        EdgeRouteTarget::FailClosedUnreachable => {
            reconcile_family_87(
                handle,
                AddressFamily::Inet,
                v4_existing,
                DesiredDefault::Unreachable,
            )
            .await?;
            reconcile_family_87(
                handle,
                AddressFamily::Inet6,
                v6_existing,
                DesiredDefault::Unreachable,
            )
            .await
        }
        EdgeRouteTarget::Interface { iface, tunnel_ipv6 } => {
            // Resolve before mutating routes so a missing interface never clears `table 87`.
            let ifindex = require_ifindex(handle, iface).await?;
            let desired_v4 = DesiredDefault::Dev {
                ifindex,
                mtu: EDGE_EXIT_MTU,
                advmss: EDGE_EXIT_ADVMSS_V4,
            };
            let desired_v6 = if *tunnel_ipv6 {
                DesiredDefault::Dev {
                    ifindex,
                    mtu: EDGE_EXIT_MTU,
                    advmss: EDGE_EXIT_ADVMSS_V6,
                }
            } else {
                DesiredDefault::Unreachable
            };
            reconcile_family_87(handle, AddressFamily::Inet, v4_existing, desired_v4).await?;
            reconcile_family_87(handle, AddressFamily::Inet6, v6_existing, desired_v6).await
        }
    }
}

async fn add_dev_default_v4(handle: &Handle, ifindex: u32) -> Result<(), HostError> {
    let mut msg = RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
        .output_interface(ifindex)
        .table_id(EDGE_ROUTE_TABLE)
        .protocol(RouteProtocol::from(ROUTE_PROTOCOL))
        .scope(RouteScope::Link)
        .build();
    msg.attributes.push(RouteAttribute::Metrics(vec![
        RouteMetric::Mtu(EDGE_EXIT_MTU),
        RouteMetric::Advmss(EDGE_EXIT_ADVMSS_V4),
    ]));
    tokio::time::timeout(NETLINK_TIMEOUT, handle.route().add(msg).replace().execute())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReplaceRoute(IpNet::DEFAULT_V4),
        })?
        .map_err(|source| classify_nl(Step::ReplaceRoute(IpNet::DEFAULT_V4), source))
}

async fn add_dev_default_v6(handle: &Handle, ifindex: u32) -> Result<(), HostError> {
    let mut msg = RouteMessageBuilder::<Ipv6Addr>::new()
        .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
        .output_interface(ifindex)
        .table_id(EDGE_ROUTE_TABLE)
        .protocol(RouteProtocol::from(ROUTE_PROTOCOL))
        .scope(RouteScope::Universe)
        .build();
    msg.attributes.push(RouteAttribute::Metrics(vec![
        RouteMetric::Mtu(EDGE_EXIT_MTU),
        RouteMetric::Advmss(EDGE_EXIT_ADVMSS_V6),
    ]));
    tokio::time::timeout(NETLINK_TIMEOUT, handle.route().add(msg).replace().execute())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReplaceRoute(IpNet::DEFAULT_V6),
        })?
        .map_err(|source| classify_nl(Step::ReplaceRoute(IpNet::DEFAULT_V6), source))
}

async fn add_unreachable_default(handle: &Handle, family: AddressFamily) -> Result<(), HostError> {
    let dst_net = match family {
        AddressFamily::Inet => IpNet::DEFAULT_V4,
        _ => IpNet::DEFAULT_V6,
    };
    let mut msg = RouteMessage::default();
    msg.header = RouteHeader {
        address_family: family,
        destination_prefix_length: 0,
        table: u8::try_from(EDGE_ROUTE_TABLE).unwrap_or(0),
        protocol: RouteProtocol::from(ROUTE_PROTOCOL),
        scope: RouteScope::Universe,
        kind: RouteType::Unreachable,
        ..Default::default()
    };
    msg.attributes.push(RouteAttribute::Table(EDGE_ROUTE_TABLE));
    msg.attributes.push(RouteAttribute::Destination(match family {
        AddressFamily::Inet => RouteAddress::Inet(Ipv4Addr::UNSPECIFIED),
        _ => RouteAddress::Inet6(Ipv6Addr::UNSPECIFIED),
    }));
    tokio::time::timeout(NETLINK_TIMEOUT, handle.route().add(msg).replace().execute())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReplaceRoute(dst_net),
        })?
        .map_err(|source| classify_nl(Step::ReplaceRoute(dst_net), source))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desired_rules_have_monotonic_priorities_and_non_overlapping_marks() {
        let lan = IfName::new("eth1").unwrap();
        let rules = desired_policy_rules(lan);
        assert_eq!(rules.map(|r| r.priority), [1000, 1050, 1100, 1110]);
        assert_ne!(EDGE_BYPASS_MARK, EDGE_DNS_MARK);
        assert_eq!(EDGE_BYPASS_MARK & EDGE_MARK_MASK, EDGE_BYPASS_MARK);
        assert_eq!(EDGE_DNS_MARK & EDGE_MARK_MASK, EDGE_DNS_MARK);
    }

    #[test]
    fn rule_message_roundtrip_matches_spec() {
        let lan = IfName::new("eth1").unwrap();
        for spec in desired_policy_rules(lan) {
            let mut msg = build_rule_message(AddressFamily::Inet, &spec);
            assert!(
                rule_matches(&msg, &spec),
                "spec did not match built message: {spec:?}"
            );
            assert!(is_edge_rule(&msg));
            if spec.suppress_prefixlen.is_none() {
                // Kernel dumps include `FRA_SUPPRESS_PREFIXLEN = -1` (`u32::MAX`) on rules without
                // `suppress_prefixlength`; reconcile must still treat them as matching.
                msg.attributes.push(RuleAttribute::SuppressPrefixLen(u32::MAX));
                assert!(
                    rule_matches(&msg, &spec),
                    "kernel-dumped FRA_SUPPRESS_PREFIXLEN=-1 broke match: {spec:?}"
                );
            }
        }
    }

    #[test]
    fn table_87_route_matching_detects_idempotent_states_and_stale_entries() {
        let mut v4_dev = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
            .output_interface(7)
            .table_id(EDGE_ROUTE_TABLE)
            .protocol(RouteProtocol::from(ROUTE_PROTOCOL))
            .scope(RouteScope::Link)
            .build();
        // Kernel dumps omit `RTA_DST` on `/0` routes; simulate that exact layout.
        v4_dev
            .attributes
            .retain(|a| !matches!(a, RouteAttribute::Destination(_)));
        v4_dev.attributes.push(RouteAttribute::Metrics(vec![
            RouteMetric::Mtu(EDGE_EXIT_MTU),
            RouteMetric::Advmss(EDGE_EXIT_ADVMSS_V4),
        ]));

        let want_v4 = DesiredDefault::Dev {
            ifindex: 7,
            mtu: EDGE_EXIT_MTU,
            advmss: EDGE_EXIT_ADVMSS_V4,
        };
        assert!(routes_match_desired(
            std::slice::from_ref(&v4_dev),
            AddressFamily::Inet,
            Some(want_v4),
        ));
        // Different egress interface or FailOpenMain does not match.
        assert!(!routes_match_desired(
            std::slice::from_ref(&v4_dev),
            AddressFamily::Inet,
            Some(DesiredDefault::Dev {
                ifindex: 8,
                mtu: EDGE_EXIT_MTU,
                advmss: EDGE_EXIT_ADVMSS_V4,
            }),
        ));
        assert!(!routes_match_desired(
            std::slice::from_ref(&v4_dev),
            AddressFamily::Inet,
            None,
        ));
        assert!(routes_match_desired(&[], AddressFamily::Inet, None));

        // Linux IPv6 unreachable default carries kernel-assigned `Oif(1)` and `Priority(1024)`.
        let mut v6_unreach = RouteMessage::default();
        v6_unreach.header = RouteHeader {
            address_family: AddressFamily::Inet6,
            destination_prefix_length: 0,
            table: u8::try_from(EDGE_ROUTE_TABLE).unwrap(),
            protocol: RouteProtocol::from(ROUTE_PROTOCOL),
            scope: RouteScope::Universe,
            kind: RouteType::Unreachable,
            ..Default::default()
        };
        v6_unreach
            .attributes
            .push(RouteAttribute::Table(EDGE_ROUTE_TABLE));
        v6_unreach.attributes.push(RouteAttribute::Oif(1));
        v6_unreach
            .attributes
            .push(RouteAttribute::Priority(IPV6_DEFAULT_ROUTE_METRIC));
        assert!(routes_match_desired(
            std::slice::from_ref(&v6_unreach),
            AddressFamily::Inet6,
            Some(DesiredDefault::Unreachable),
        ));

        // A stale non-default `/32` route in table 87 prevents an idempotent skip and is flagged outside
        // the default-priority slot so post-replace cleanup deletes it without touching `0.0.0.0/0`.
        let mut stale_host = v4_dev.clone();
        stale_host.header.destination_prefix_length = 32;
        stale_host
            .attributes
            .push(RouteAttribute::Destination(RouteAddress::Inet(Ipv4Addr::new(
                198, 51, 100, 1,
            ))));
        assert!(!is_default_priority_slot(&stale_host, AddressFamily::Inet));
        assert!(!routes_match_desired(
            &[v4_dev, stale_host],
            AddressFamily::Inet,
            Some(want_v4),
        ));
    }
}
