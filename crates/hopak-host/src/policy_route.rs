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

use std::net::{Ipv4Addr, Ipv6Addr};

use futures_util::TryStreamExt as _;
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteMetric, RouteProtocol, RouteScope,
    RouteType,
};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleHeader, RuleMessage};
use rtnetlink::{Handle, RouteMessageBuilder};

use crate::error::{HostError, NetlinkError, Step};
use crate::netlink::{NETLINK_TIMEOUT, ROUTE_PROTOCOL};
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

fn nl_err(step: Step, source: rtnetlink::Error) -> HostError {
    HostError::Netlink {
        step,
        source: NetlinkError::new(source),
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
                tokio::time::timeout(NETLINK_TIMEOUT, handle.rule().del(rule).execute())
                    .await
                    .map_err(|_elapsed| HostError::NetlinkTimeout {
                        step: Step::ReadRoutes,
                    })?
                    .map_err(|source| nl_err(Step::ReadRoutes, source))?;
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
    let ifindex = resolve_ifindex(handle, ifname).await?;
    let up = rtnetlink::LinkUnspec::new_with_index(ifindex).up().build();
    tokio::time::timeout(NETLINK_TIMEOUT, handle.link().set(up).execute())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReadLinks,
        })?
        .map_err(|source| nl_err(Step::ReadLinks, source))?;
    let _ignored = tokio::time::timeout(
        NETLINK_TIMEOUT,
        handle
            .address()
            .add(ifindex, std::net::IpAddr::V4(v4), 32)
            .replace()
            .execute(),
    )
    .await;
    if let Some(addr6) = v6 {
        let _ignored = tokio::time::timeout(
            NETLINK_TIMEOUT,
            handle
                .address()
                .add(ifindex, std::net::IpAddr::V6(addr6), 128)
                .replace()
                .execute(),
        )
        .await;
    }
    Ok(())
}

/// Deletes an isolated external WireGuard interface (e.g., `hpk-ext0`) if present.
///
/// # Errors
///
/// Returns [`HostError`] if deleting an existing link fails.
pub(crate) async fn delete_link_by_name(handle: &Handle, ifname: &str) -> Result<(), HostError> {
    let Ok(ifindex) = resolve_ifindex(handle, ifname).await else {
        return Ok(());
    };
    tokio::time::timeout(NETLINK_TIMEOUT, handle.link().del(ifindex).execute())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReadLinks,
        })?
        .map_err(|source| nl_err(Step::ReadLinks, source))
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
        .map_err(|source| nl_err(Step::ReadRoutes, source))?
    {
        out.push(rule);
    }
    Ok(out)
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
        for old in existing.iter().filter(|msg| {
            msg.attributes
                .iter()
                .any(|a| matches!(a, RuleAttribute::Priority(p) if *p == spec.priority))
        }) {
            let _ignored =
                tokio::time::timeout(NETLINK_TIMEOUT, handle.rule().del(old.clone()).execute()).await;
        }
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
        res.map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReadRoutes,
        })?
        .map_err(|source| nl_err(Step::ReadRoutes, source))?;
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
        None => !msg
            .attributes
            .iter()
            .any(|a| matches!(a, RuleAttribute::SuppressPrefixLen(_))),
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

async fn resolve_ifindex(handle: &Handle, name: &str) -> Result<u32, HostError> {
    let mut links = handle.link().get().match_name(name.to_owned()).execute();
    let link = tokio::time::timeout(NETLINK_TIMEOUT, links.try_next())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::ReadLinks,
        })?
        .map_err(|source| nl_err(Step::ReadLinks, source))?;
    link.map(|l| l.header.index).ok_or(HostError::NetlinkTimeout {
        step: Step::ReadLinks,
    })
}

async fn clear_table_87(handle: &Handle) -> Result<(), HostError> {
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let mut filter = RouteMessage::default();
        filter.header.address_family = family;
        let mut stream = handle.route().get(filter).execute();
        let mut to_del = Vec::new();
        while let Some(route) = tokio::time::timeout(NETLINK_TIMEOUT, stream.try_next())
            .await
            .map_err(|_elapsed| HostError::NetlinkTimeout {
                step: Step::ReadRoutes,
            })?
            .map_err(|source| nl_err(Step::ReadRoutes, source))?
        {
            let in_table_87 = u32::from(route.header.table) == EDGE_ROUTE_TABLE
                || route
                    .attributes
                    .iter()
                    .any(|a| matches!(a, RouteAttribute::Table(t) if *t == EDGE_ROUTE_TABLE));
            if in_table_87 && route.header.protocol == RouteProtocol::Other(ROUTE_PROTOCOL) {
                to_del.push(route);
            }
        }
        for route in to_del {
            let _ignored = tokio::time::timeout(NETLINK_TIMEOUT, handle.route().del(route).execute()).await;
        }
    }
    Ok(())
}

async fn reconcile_table_87(handle: &Handle, target: &EdgeRouteTarget) -> Result<(), HostError> {
    clear_table_87(handle).await?;
    match target {
        EdgeRouteTarget::FailOpenMain => Ok(()),
        EdgeRouteTarget::FailClosedUnreachable => {
            add_unreachable_default(handle, AddressFamily::Inet).await?;
            add_unreachable_default(handle, AddressFamily::Inet6).await
        }
        EdgeRouteTarget::Interface { iface, tunnel_ipv6 } => {
            let ifindex = resolve_ifindex(handle, iface).await?;
            add_dev_default_v4(handle, ifindex).await?;
            if *tunnel_ipv6 {
                add_dev_default_v6(handle, ifindex).await?;
            } else {
                add_unreachable_default(handle, AddressFamily::Inet6).await?;
            }
            Ok(())
        }
    }
}

async fn add_dev_default_v4(handle: &Handle, ifindex: u32) -> Result<(), HostError> {
    let mut msg = RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
        .output_interface(ifindex)
        .table_id(EDGE_ROUTE_TABLE)
        .protocol(RouteProtocol::Other(ROUTE_PROTOCOL))
        .scope(RouteScope::Link)
        .build();
    msg.attributes.push(RouteAttribute::Metrics(vec![
        RouteMetric::Mtu(EDGE_EXIT_MTU),
        RouteMetric::Advmss(EDGE_EXIT_ADVMSS_V4),
    ]));
    tokio::time::timeout(NETLINK_TIMEOUT, handle.route().add(msg).replace().execute())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::AddRoute(hopak_core::IpNet::DEFAULT_V4),
        })?
        .map_err(|source| nl_err(Step::AddRoute(hopak_core::IpNet::DEFAULT_V4), source))
}

async fn add_dev_default_v6(handle: &Handle, ifindex: u32) -> Result<(), HostError> {
    let mut msg = RouteMessageBuilder::<Ipv6Addr>::new()
        .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
        .output_interface(ifindex)
        .table_id(EDGE_ROUTE_TABLE)
        .protocol(RouteProtocol::Other(ROUTE_PROTOCOL))
        .scope(RouteScope::Universe)
        .build();
    msg.attributes.push(RouteAttribute::Metrics(vec![
        RouteMetric::Mtu(EDGE_EXIT_MTU),
        RouteMetric::Advmss(EDGE_EXIT_ADVMSS_V6),
    ]));
    tokio::time::timeout(NETLINK_TIMEOUT, handle.route().add(msg).replace().execute())
        .await
        .map_err(|_elapsed| HostError::NetlinkTimeout {
            step: Step::AddRoute(hopak_core::IpNet::DEFAULT_V6),
        })?
        .map_err(|source| nl_err(Step::AddRoute(hopak_core::IpNet::DEFAULT_V6), source))
}

async fn add_unreachable_default(handle: &Handle, family: AddressFamily) -> Result<(), HostError> {
    let dst_net = match family {
        AddressFamily::Inet => hopak_core::IpNet::DEFAULT_V4,
        _ => hopak_core::IpNet::DEFAULT_V6,
    };
    let mut msg = RouteMessage::default();
    msg.header = RouteHeader {
        address_family: family,
        destination_prefix_length: 0,
        table: u8::try_from(EDGE_ROUTE_TABLE).unwrap_or(0),
        protocol: RouteProtocol::Other(ROUTE_PROTOCOL),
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
            step: Step::AddRoute(dst_net),
        })?
        .map_err(|source| nl_err(Step::AddRoute(dst_net), source))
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
            let msg = build_rule_message(AddressFamily::Inet, &spec);
            assert!(
                rule_matches(&msg, &spec),
                "spec did not match built message: {spec:?}"
            );
            assert!(is_edge_rule(&msg));
        }
    }
}
