//! Async rtnetlink link, address, and route change monitor (DESIGN.md section 6.8).
//!
//! [`LinkMonitor`] subscribes to Linux rtnetlink multicast notifications for links, IPv4/IPv6 addresses,
//! and IPv4/IPv6 routes, filters out the agent's own `hpk*` interfaces, `ROUTE_PROTOCOL` routes, loopback,
//! and virtual container/VM interfaces, coalesces event bursts over a configurable debounce window, and
//! yields deduplicated [`LocalNet`] snapshots ready for `hopakd` to feed into
//! `PathManager::Event::NetChanged`.
//!
//! [`LinkMonitor::next_change`] is cancellation-safe: dropping its future inside `tokio::select!` preserves
//! any pending debounce deadline so no change notification is lost.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::time::Duration;

use futures_util::{Stream, StreamExt as _, TryStreamExt as _};
use hopak_core::path::{LocalAddr, LocalNet, SiteKey};
use hopak_proto::AddressPlan;
use rtnetlink::packet_core::{NetlinkMessage, NetlinkPayload};
use rtnetlink::packet_route::address::{
    AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage, AddressScope,
};
use rtnetlink::packet_route::link::{LinkFlags, LinkMessage};
use rtnetlink::packet_route::route::{RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteType};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::sys::SocketAddr;
use rtnetlink::{Handle, MulticastGroup, RouteMessageBuilder};
use tokio::time::Instant;

use crate::error::{HostError, Step};
use crate::netlink::{
    ROUTE_PROTOCOL, address_of, bounded, default_route_indexes_of, ip_of, is_virtual, link_name, table_of,
};

/// Default burst-coalescing debounce inside [`LinkMonitor`].
///
/// The kernel frequently emits a burst of link, address, and route notifications within a few tens of
/// milliseconds during DHCP or Router Advertisement updates. A short 200 ms coalesce avoids redundant
/// netlink dumps while `PathManager` applies its own 1 s `NET_DEBOUNCE` (DESIGN.md section 6.6).
pub const DEFAULT_MONITOR_DEBOUNCE: Duration = Duration::from_millis(200);

/// Saturation horizon (~30 years, matching Tokio's internal `far_future`) when `Instant::now() + debounce`
/// overflows on pathological `Duration` values such as `Duration::MAX`.
const MAX_DEBOUNCE_FALLBACK: Duration = Duration::from_hours(24 * 365 * 30);

/// Multicast groups watched by [`LinkMonitor`] (DESIGN.md section 6.8).
const MONITOR_GROUPS: &[MulticastGroup] = &[
    MulticastGroup::Link,
    MulticastGroup::Ipv4Ifaddr,
    MulticastGroup::Ipv6Ifaddr,
    MulticastGroup::Ipv4Route,
    MulticastGroup::Ipv6Route,
];

/// FNV-1a 64-bit offset basis for deterministic [`SiteKey`] derivation across processes.
const FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
/// FNV-1a 64-bit prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01B3;

type EventStream = Pin<Box<dyn Stream<Item = (NetlinkMessage<RouteNetlinkMessage>, SocketAddr)> + Send>>;

#[cfg(test)]
type MockSnapshotFn = Box<dyn FnMut() -> Result<(LocalNet, BTreeMap<u32, String>), HostError> + Send>;

enum SnapshotSource {
    Rtnetlink(Handle),
    #[cfg(test)]
    Mock(MockSnapshotFn),
}

/// Watches Linux rtnetlink link, address, and route events and yields deduplicated [`LocalNet`] changes
/// (DESIGN.md section 6.8).
///
/// Construct with [`Self::connect`], spawn the returned connection future on the Tokio runtime (as with
/// [`crate::LinuxHost::connect`]), and poll [`Self::next_change`] in the driver's event loop.
pub struct LinkMonitor {
    source: SnapshotSource,
    messages: EventStream,
    plan: Option<AddressPlan>,
    debounce: Duration,
    last: Option<LocalNet>,
    link_names: BTreeMap<u32, String>,
    /// Preserved across cancellation so `tokio::select!` never drops a coalescing change.
    pending_deadline: Option<Instant>,
}

impl fmt::Debug for LinkMonitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkMonitor")
            .field("plan", &self.plan)
            .field("debounce", &self.debounce)
            .field("last", &self.last)
            .field("tracked_links", &self.link_names.len())
            .field("pending", &self.pending_deadline.is_some())
            .finish_non_exhaustive()
    }
}

impl LinkMonitor {
    /// Opens an rtnetlink multicast connection subscribed to link, IPv4/IPv6 address, and IPv4/IPv6 route
    /// notifications.
    ///
    /// The caller must spawn the returned connection future on the Tokio runtime before awaiting
    /// [`Self::next_change`] or [`Self::snapshot`]. Pass `plan` when the node holds a mesh address plan so
    /// mesh addresses are excluded from local candidates; it can also be set later with
    /// [`Self::set_address_plan`].
    ///
    /// # Errors
    ///
    /// [`HostError::Connect`] if the rtnetlink socket cannot be opened or bound to multicast groups.
    pub fn connect(
        plan: Option<AddressPlan>,
    ) -> Result<(Self, impl Future<Output = ()> + Send + 'static), HostError> {
        let (connection, handle, messages) = rtnetlink::new_multicast_connection(MONITOR_GROUPS)
            .map_err(|source| HostError::Connect { source })?;
        let monitor = Self {
            source: SnapshotSource::Rtnetlink(handle),
            messages: Box::pin(messages),
            plan,
            debounce: DEFAULT_MONITOR_DEBOUNCE,
            last: None,
            link_names: BTreeMap::new(),
            pending_deadline: None,
        };
        Ok((monitor, connection))
    }

    /// Sets the burst-coalescing debounce window applied before reading a fresh [`LocalNet`] snapshot.
    #[must_use]
    pub const fn with_debounce(mut self, debounce: Duration) -> Self {
        self.debounce = debounce;
        self
    }

    /// Updates the mesh [`AddressPlan`] used to exclude mesh addresses from local candidates.
    pub fn set_address_plan(&mut self, plan: Option<AddressPlan>) {
        self.plan = plan;
    }

    /// The last [`LocalNet`] snapshot emitted by this monitor, if any.
    #[inline]
    pub fn last(&self) -> Option<&LocalNet> {
        self.last.as_ref()
    }

    /// Reads the current host network view over rtnetlink without waiting for a multicast event.
    ///
    /// Updates the internal link-name cache used for event filtering.
    ///
    /// # Errors
    ///
    /// The rtnetlink failures of reading links, addresses, and routes.
    pub async fn snapshot(&mut self) -> Result<LocalNet, HostError> {
        let (net, names) = match &mut self.source {
            SnapshotSource::Rtnetlink(handle) => read_local_net(handle, self.plan).await?,
            #[cfg(test)]
            SnapshotSource::Mock(reader) => reader()?,
        };
        self.link_names = names;
        Ok(net)
    }

    /// Waits for the next meaningful network change and returns the new [`LocalNet`], or `Ok(None)` if the
    /// underlying rtnetlink connection has closed.
    ///
    /// - The first call returns the initial host [`LocalNet`] immediately.
    /// - Subsequent calls ignore events for `lo`, `hpk*`, container/VM links, non-main routing tables, and
    ///   routes under [`ROUTE_PROTOCOL`], coalesce bursts for `debounce`, and suppress snapshots equal to
    ///   the last emitted [`LocalNet`] (such as periodic IPv6 Router Advertisement refreshes).
    /// - Cancellation-safe: dropping the returned future inside `tokio::select!` keeps any pending debounce
    ///   deadline active for the next call.
    ///
    /// # Errors
    ///
    /// The rtnetlink failures of reading a fresh snapshot after a change.
    pub async fn next_change(&mut self) -> Result<Option<LocalNet>, HostError> {
        if self.last.is_none() {
            let initial = self.snapshot().await?;
            self.last = Some(initial.clone());
            return Ok(Some(initial));
        }
        loop {
            if let Some(deadline) = self.pending_deadline {
                // Drain burst events until the debounce deadline expires.
                if let Ok(item) = tokio::time::timeout_at(deadline, self.messages.next()).await {
                    if let Some((msg, _)) = item {
                        observe_link_cache(&msg, &mut self.link_names);
                    } else {
                        // Stream closed while a change was pending; emit final snapshot if changed.
                        let fresh = self.snapshot().await?;
                        self.pending_deadline = None;
                        if self.last.as_ref() != Some(&fresh) {
                            self.last = Some(fresh.clone());
                            return Ok(Some(fresh));
                        }
                        return Ok(None);
                    }
                    continue;
                }
                // Deadline elapsed: snapshot before clearing `pending_deadline` so cancellation during
                // the rtnetlink dump still retries on the next poll.
                let fresh = self.snapshot().await?;
                self.pending_deadline = None;
                if self.last.as_ref() != Some(&fresh) {
                    tracing::debug!(
                        addrs = fresh.addrs.len(),
                        gateways = fresh.gateways.len(),
                        site = ?fresh.site,
                        "local network state changed"
                    );
                    self.last = Some(fresh.clone());
                    return Ok(Some(fresh));
                }
                continue;
            }

            let Some((msg, _)) = self.messages.next().await else {
                return Ok(None);
            };
            if is_relevant_message(&msg, &mut self.link_names, self.plan) {
                let now = Instant::now();
                let deadline = now
                    .checked_add(self.debounce)
                    .or_else(|| now.checked_add(MAX_DEBOUNCE_FALLBACK))
                    .unwrap_or(now);
                self.pending_deadline = Some(deadline);
            }
        }
    }
}

/// Reads links, addresses, and IPv4/IPv6 routes over `handle` and builds the canonical [`LocalNet`] plus
/// the full `ifindex -> name` map.
pub(crate) async fn read_local_net(
    handle: &Handle,
    plan: Option<AddressPlan>,
) -> Result<(LocalNet, BTreeMap<u32, String>), HostError> {
    let links: Vec<LinkMessage> =
        bounded(Step::ReadLinks, handle.link().get().execute().try_collect()).await?;
    let addrs: Vec<AddressMessage> = bounded(
        Step::ReadAddresses,
        handle.address().get().execute().try_collect(),
    )
    .await?;
    let v4_routes: Vec<RouteMessage> = bounded(
        Step::ReadRoutes,
        handle
            .route()
            .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
            .execute()
            .try_collect(),
    )
    .await?;
    let v6_routes: Vec<RouteMessage> = bounded(
        Step::ReadRoutes,
        handle
            .route()
            .get(RouteMessageBuilder::<Ipv6Addr>::new().build())
            .execute()
            .try_collect(),
    )
    .await?;
    let names = link_name_map(&links);
    let net = build_local_net(&links, &addrs, &v4_routes, &v6_routes, plan);
    Ok((net, names))
}

fn link_name_map(links: &[LinkMessage]) -> BTreeMap<u32, String> {
    links
        .iter()
        .filter_map(|link| Some((link.header.index, link_name(link)?.to_owned())))
        .collect()
}

/// Whether an interface name is ignored by the network monitor (`lo`, `hpk*`, or container/VM links).
fn is_ignored_ifname(name: &str) -> bool {
    name == "lo" || name.starts_with("hpk") || is_virtual(name)
}

/// Updates `link_names` for `NewLink`/`DelLink` messages while draining bursts.
fn observe_link_cache(msg: &NetlinkMessage<RouteNetlinkMessage>, link_names: &mut BTreeMap<u32, String>) {
    let NetlinkPayload::InnerMessage(inner) = &msg.payload else {
        return;
    };
    match inner {
        RouteNetlinkMessage::NewLink(link) => {
            if let Some(name) = link_name(link) {
                link_names.insert(link.header.index, name.to_owned());
            }
        }
        RouteNetlinkMessage::DelLink(link) => {
            link_names.remove(&link.header.index);
        }
        _ => {}
    }
}

/// Pure filter deciding whether an rtnetlink multicast message could change [`LocalNet`] (DESIGN.md
/// section 6.8).
pub(crate) fn is_relevant_message(
    msg: &NetlinkMessage<RouteNetlinkMessage>,
    link_names: &mut BTreeMap<u32, String>,
    plan: Option<AddressPlan>,
) -> bool {
    let NetlinkPayload::InnerMessage(inner) = &msg.payload else {
        return false;
    };
    match inner {
        RouteNetlinkMessage::NewLink(link) => {
            let name = link_name(link);
            if let Some(name) = name {
                link_names.insert(link.header.index, name.to_owned());
                !is_ignored_ifname(name)
            } else {
                true
            }
        }
        RouteNetlinkMessage::DelLink(link) => {
            let known = link_names.remove(&link.header.index);
            let name = link_name(link).or(known.as_deref());
            name.is_none_or(|n| !is_ignored_ifname(n))
        }
        RouteNetlinkMessage::NewAddress(addr) | RouteNetlinkMessage::DelAddress(addr) => {
            if addr.header.scope == AddressScope::Link {
                return false;
            }
            if link_names
                .get(&addr.header.index)
                .is_some_and(|name| is_ignored_ifname(name))
            {
                return false;
            }
            if let Some(ip) = address_of(addr) {
                if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
                    return false;
                }
                if plan.is_some_and(|p| p.contains(ip)) {
                    return false;
                }
            }
            true
        }
        RouteNetlinkMessage::NewRoute(route) | RouteNetlinkMessage::DelRoute(route) => {
            if route.header.protocol == RouteProtocol::from(ROUTE_PROTOCOL) {
                return false;
            }
            if table_of(route) != u32::from(RouteHeader::RT_TABLE_MAIN) {
                return false;
            }
            if route.header.kind != RouteType::Unicast {
                return false;
            }
            let oif = route.attributes.iter().find_map(|attr| match attr {
                RouteAttribute::Oif(idx) => Some(*idx),
                _ => None,
            });
            if let Some(idx) = oif
                && link_names.get(&idx).is_some_and(|name| is_ignored_ifname(name))
            {
                return false;
            }
            true
        }
        _ => false,
    }
}

/// Pure builder converting kernel link, address, and route dumps into a canonical, sorted, deduplicated
/// [`LocalNet`] (DESIGN.md sections 6.2 and 6.8).
pub(crate) fn build_local_net(
    links: &[LinkMessage],
    addrs: &[AddressMessage],
    v4_routes: &[RouteMessage],
    v6_routes: &[RouteMessage],
    plan: Option<AddressPlan>,
) -> LocalNet {
    let usable_links: BTreeMap<u32, &str> = links
        .iter()
        .filter_map(|link| {
            let name = link_name(link)?;
            if is_ignored_ifname(name) {
                return None;
            }
            if !link.header.flags.contains(LinkFlags::Up | LinkFlags::Running) {
                return None;
            }
            Some((link.header.index, name))
        })
        .collect();

    let mut local_addrs: BTreeSet<LocalAddr> = BTreeSet::new();
    for msg in addrs {
        if !usable_links.contains_key(&msg.header.index) {
            continue;
        }
        if msg.header.scope != AddressScope::Universe {
            continue;
        }
        if is_unusable_addr_flags(msg) {
            continue;
        }
        let Some(addr) = address_of(msg) else {
            continue;
        };
        if addr.is_loopback() || addr.is_multicast() || addr.is_unspecified() {
            continue;
        }
        if plan.is_some_and(|p| p.contains(addr)) {
            continue;
        }
        local_addrs.insert(LocalAddr {
            addr,
            prefix_len: msg.header.prefix_len,
        });
    }

    let mut gateways: BTreeSet<IpAddr> = BTreeSet::new();
    let mut default_ifnames: BTreeSet<&str> = BTreeSet::new();
    for (routes, family) in [
        (v4_routes, AddressFamily::Inet),
        (v6_routes, AddressFamily::Inet6),
    ] {
        let lead_indexes = default_route_indexes_of(routes, family);
        for idx in &lead_indexes {
            if let Some(name) = usable_links.get(idx) {
                default_ifnames.insert(*name);
            }
        }
        for gw in default_gateways_of(routes, family, &usable_links) {
            gateways.insert(gw);
        }
    }

    let addrs_vec: Vec<LocalAddr> = local_addrs.into_iter().collect();
    let gateways_vec: Vec<IpAddr> = gateways.into_iter().collect();
    let site = compute_site_key(&default_ifnames, &gateways_vec, &addrs_vec);
    LocalNet {
        addrs: addrs_vec,
        gateways: gateways_vec,
        site,
        portmapped: None,
    }
}

/// Whether an address message marks a deprecated or tentative address (DESIGN.md section 6.8).
fn is_unusable_addr_flags(msg: &AddressMessage) -> bool {
    let bad_header = msg
        .header
        .flags
        .intersects(AddressHeaderFlags::Deprecated | AddressHeaderFlags::Tentative);
    if bad_header {
        return true;
    }
    msg.attributes.iter().any(|attr| match attr {
        AddressAttribute::Flags(flags) => {
            flags.intersects(AddressFlags::Deprecated | AddressFlags::Tentative)
        }
        _ => false,
    })
}

/// Extracts default gateway IP addresses from lowest-metric main-table unicast default routes on usable
/// links, excluding routes with [`ROUTE_PROTOCOL`].
fn default_gateways_of(
    routes: &[RouteMessage],
    family: AddressFamily,
    usable_links: &BTreeMap<u32, &str>,
) -> Vec<IpAddr> {
    let metric = |message: &RouteMessage| {
        message
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                RouteAttribute::Priority(metric) => Some(*metric),
                _ => None,
            })
            .unwrap_or(0)
    };
    let defaults: Vec<&RouteMessage> = routes
        .iter()
        .filter(|message| {
            message.header.address_family == family
                && message.header.destination_prefix_length == 0
                && message.header.kind == RouteType::Unicast
                && table_of(message) == u32::from(RouteHeader::RT_TABLE_MAIN)
                && message.header.protocol != RouteProtocol::from(ROUTE_PROTOCOL)
        })
        .collect();
    let Some(lowest) = defaults.iter().map(|message| metric(message)).min() else {
        return Vec::new();
    };
    let mut gws = Vec::new();
    for message in defaults.into_iter().filter(|m| metric(m) == lowest) {
        let oif_ok = message
            .attributes
            .iter()
            .find_map(|attr| match attr {
                RouteAttribute::Oif(idx) => Some(*idx),
                _ => None,
            })
            .is_none_or(|idx| usable_links.contains_key(&idx));
        if oif_ok {
            for attr in &message.attributes {
                if let RouteAttribute::Gateway(route_addr) = attr
                    && let Some(ip) = ip_of(route_addr)
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_unspecified()
                {
                    gws.push(ip);
                }
            }
        }
        for attr in &message.attributes {
            if let RouteAttribute::MultiPath(hops) = attr {
                for hop in hops {
                    if !usable_links.contains_key(&hop.interface_index) {
                        continue;
                    }
                    for hop_attr in &hop.attributes {
                        if let RouteAttribute::Gateway(route_addr) = hop_attr
                            && let Some(ip) = ip_of(route_addr)
                            && !ip.is_loopback()
                            && !ip.is_multicast()
                            && !ip.is_unspecified()
                        {
                            gws.push(ip);
                        }
                    }
                }
            }
        }
    }
    gws
}

/// Computes a deterministic [`SiteKey`] from the active default-route interface names, default gateways,
/// and masked on-link prefixes; `None` when the host has no usable addresses or default gateways.
fn compute_site_key(
    default_ifnames: &BTreeSet<&str>,
    gateways: &[IpAddr],
    addrs: &[LocalAddr],
) -> Option<SiteKey> {
    if default_ifnames.is_empty() && gateways.is_empty() && addrs.is_empty() {
        return None;
    }
    let mut hash = FNV_OFFSET_BASIS;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    };
    mix(b"hopak/site/v1");
    mix(b"|ifs:");
    for name in default_ifnames {
        mix(name.as_bytes());
        mix(b",");
    }
    mix(b"|gws:");
    for gw in gateways {
        mix_ip(*gw, &mut mix);
    }
    // Hash masked on-link prefixes so a DHCP lease changing only host bits stays on the same site when
    // gateways match, while moving to another subnet changes the site key.
    let mut prefixes: BTreeSet<(IpAddr, u8)> = BTreeSet::new();
    for local in addrs {
        prefixes.insert((mask_ip(local.addr, local.prefix_len), local.prefix_len));
    }
    mix(b"|pfx:");
    for (net, len) in prefixes {
        mix_ip(net, &mut mix);
        mix(&[len]);
    }
    Some(SiteKey::from_bits(hash))
}

fn mix_ip(ip: IpAddr, mix: &mut impl FnMut(&[u8])) {
    match ip {
        IpAddr::V4(v4) => {
            mix(&[4]);
            mix(&v4.octets());
        }
        IpAddr::V6(v6) => {
            mix(&[6]);
            mix(&v6.octets());
        }
    }
}

fn mask_ip(ip: IpAddr, prefix_len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let shift = 32_u32.saturating_sub(u32::from(prefix_len.min(32)));
            let mask = if prefix_len == 0 {
                0
            } else {
                u32::MAX.checked_shl(shift).unwrap_or(0)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let shift = 128_u32.saturating_sub(u32::from(prefix_len.min(128)));
            let mask = if prefix_len == 0 {
                0
            } else {
                u128::MAX.checked_shl(shift).unwrap_or(0)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

// `LinkMonitor` lives in the agent's task.
const _: fn() = || {
    fn sendable<T: Send>() {}
    sendable::<LinkMonitor>();
};

#[cfg(test)]
mod tests {
    use hopak_proto::{Mesh4, MeshId};
    use rtnetlink::packet_route::link::LinkAttribute;
    use rtnetlink::packet_route::route::RouteAddress;

    use super::*;

    fn mk_link(index: u32, name: &str, up: bool) -> LinkMessage {
        let mut msg = LinkMessage::default();
        msg.header.index = index;
        if up {
            msg.header.flags = LinkFlags::Up | LinkFlags::Running;
        }
        msg.attributes.push(LinkAttribute::IfName(name.to_owned()));
        msg
    }

    fn mk_addr(index: u32, ip: &str, prefix_len: u8, flags: AddressFlags) -> AddressMessage {
        let mut msg = AddressMessage::default();
        msg.header.index = index;
        msg.header.prefix_len = prefix_len;
        msg.header.scope = AddressScope::Universe;
        let parsed: IpAddr = ip.parse().unwrap();
        msg.header.family = match parsed {
            IpAddr::V4(_) => AddressFamily::Inet,
            IpAddr::V6(_) => AddressFamily::Inet6,
        };
        msg.attributes.push(AddressAttribute::Address(parsed));
        if !flags.is_empty() {
            msg.attributes.push(AddressAttribute::Flags(flags));
        }
        msg
    }

    fn mk_default_route(oif: u32, gw: &str, metric: u32, proto: RouteProtocol) -> RouteMessage {
        let mut msg = RouteMessage::default();
        let parsed: IpAddr = gw.parse().unwrap();
        msg.header.address_family = match parsed {
            IpAddr::V4(_) => AddressFamily::Inet,
            IpAddr::V6(_) => AddressFamily::Inet6,
        };
        msg.header.destination_prefix_length = 0;
        msg.header.table = RouteHeader::RT_TABLE_MAIN;
        msg.header.kind = RouteType::Unicast;
        msg.header.protocol = proto;
        msg.attributes.push(RouteAttribute::Oif(oif));
        msg.attributes.push(RouteAttribute::Priority(metric));
        let route_addr = match parsed {
            IpAddr::V4(v4) => RouteAddress::Inet(v4),
            IpAddr::V6(v6) => RouteAddress::Inet6(v6),
        };
        msg.attributes.push(RouteAttribute::Gateway(route_addr));
        msg
    }

    fn wrap(inner: RouteNetlinkMessage) -> NetlinkMessage<RouteNetlinkMessage> {
        NetlinkMessage::from(inner)
    }

    fn test_plan() -> AddressPlan {
        let mesh4 = Mesh4::new(Ipv4Addr::new(100, 80, 7, 0), 24).unwrap();
        AddressPlan::new(mesh4, &MeshId::from_bytes([1; 32]))
    }

    #[test]
    fn build_local_net_excludes_hopak_virtual_down_deprecated_and_mesh_addresses() {
        let plan = test_plan();
        let links = [
            mk_link(1, "lo", true),
            mk_link(2, "eth0", true),
            mk_link(3, "hpk0", true),
            mk_link(4, "docker0", true),
            mk_link(5, "wlan0", false),
        ];
        let addrs = [
            mk_addr(1, "127.0.0.1", 8, AddressFlags::empty()),
            mk_addr(2, "192.0.2.10", 24, AddressFlags::empty()),
            mk_addr(2, "2001:db8::10", 64, AddressFlags::empty()),
            mk_addr(2, "2001:db8::99", 64, AddressFlags::Deprecated),
            mk_addr(2, "2001:db8::98", 64, AddressFlags::Tentative),
            mk_addr(2, "100.80.7.5", 24, AddressFlags::empty()),
            mk_addr(3, "100.80.7.1", 32, AddressFlags::empty()),
            mk_addr(4, "172.17.0.1", 16, AddressFlags::empty()),
            mk_addr(5, "198.51.100.5", 24, AddressFlags::empty()),
        ];
        let v4_routes = [
            mk_default_route(2, "192.0.2.1", 100, RouteProtocol::Dhcp),
            mk_default_route(4, "172.17.0.254", 600, RouteProtocol::Boot),
        ];
        let v6_routes = [mk_default_route(2, "2001:db8::1", 100, RouteProtocol::Ra)];

        let net = build_local_net(&links, &addrs, &v4_routes, &v6_routes, Some(plan));
        assert_eq!(
            net.addrs,
            [
                LocalAddr {
                    addr: "192.0.2.10".parse().unwrap(),
                    prefix_len: 24,
                },
                LocalAddr {
                    addr: "2001:db8::10".parse().unwrap(),
                    prefix_len: 64,
                },
            ]
        );
        assert_eq!(
            net.gateways,
            [
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse::<IpAddr>().unwrap(),
            ]
        );
        assert!(net.site.is_some());

        // Identical inputs yield identical LocalNet and SiteKey (deduplication invariant).
        let again = build_local_net(&links, &addrs, &v4_routes, &v6_routes, Some(plan));
        assert_eq!(net, again);

        // Moving to a different gateway changes SiteKey and LocalNet.
        let moved_routes = [mk_default_route(2, "192.0.2.254", 100, RouteProtocol::Dhcp)];
        let moved = build_local_net(&links, &addrs, &moved_routes, &v6_routes, Some(plan));
        assert_ne!(net.site, moved.site);
        assert_ne!(net, moved);

        // Offline host yields empty LocalNet with no SiteKey.
        let offline = build_local_net(&[], &[], &[], &[], Some(plan));
        assert_eq!(offline, LocalNet::default());
        assert_eq!(offline.site, None);
    }

    #[test]
    fn relevance_filter_ignores_hopak_interfaces_own_routes_virtual_links_and_link_local() {
        let plan = test_plan();
        let mut cache = BTreeMap::from([
            (1, "lo".to_owned()),
            (2, "eth0".to_owned()),
            (3, "hpk0".to_owned()),
            (4, "docker0".to_owned()),
        ]);

        // Ignored link events.
        assert!(!is_relevant_message(
            &wrap(RouteNetlinkMessage::NewLink(mk_link(3, "hpk0", true))),
            &mut cache,
            Some(plan),
        ));
        assert!(!is_relevant_message(
            &wrap(RouteNetlinkMessage::NewLink(mk_link(4, "docker0", true))),
            &mut cache,
            Some(plan),
        ));
        // Real LAN link event is relevant.
        assert!(is_relevant_message(
            &wrap(RouteNetlinkMessage::NewLink(mk_link(2, "eth0", true))),
            &mut cache,
            Some(plan),
        ));

        // Ignored address events: hpk0, docker0, link-local, mesh address.
        assert!(!is_relevant_message(
            &wrap(RouteNetlinkMessage::NewAddress(mk_addr(
                3,
                "192.0.2.9",
                24,
                AddressFlags::empty()
            ))),
            &mut cache,
            Some(plan),
        ));
        let mut link_local = mk_addr(2, "fe80::1", 64, AddressFlags::empty());
        link_local.header.scope = AddressScope::Link;
        assert!(!is_relevant_message(
            &wrap(RouteNetlinkMessage::NewAddress(link_local)),
            &mut cache,
            Some(plan),
        ));
        assert!(!is_relevant_message(
            &wrap(RouteNetlinkMessage::NewAddress(mk_addr(
                2,
                "100.80.7.5",
                32,
                AddressFlags::empty()
            ))),
            &mut cache,
            Some(plan),
        ));
        // Real LAN address event is relevant.
        assert!(is_relevant_message(
            &wrap(RouteNetlinkMessage::NewAddress(mk_addr(
                2,
                "192.0.2.10",
                24,
                AddressFlags::empty()
            ))),
            &mut cache,
            Some(plan),
        ));

        // Ignored route events: agent's own ROUTE_PROTOCOL, non-main table, hpk0 Oif.
        assert!(!is_relevant_message(
            &wrap(RouteNetlinkMessage::NewRoute(mk_default_route(
                2,
                "192.0.2.1",
                100,
                RouteProtocol::from(ROUTE_PROTOCOL),
            ))),
            &mut cache,
            Some(plan),
        ));
        let mut other_table = mk_default_route(2, "192.0.2.1", 100, RouteProtocol::Boot);
        other_table.header.table = 200;
        assert!(!is_relevant_message(
            &wrap(RouteNetlinkMessage::NewRoute(other_table)),
            &mut cache,
            Some(plan),
        ));
        assert!(!is_relevant_message(
            &wrap(RouteNetlinkMessage::NewRoute(mk_default_route(
                3,
                "192.0.2.1",
                100,
                RouteProtocol::Boot,
            ))),
            &mut cache,
            Some(plan),
        ));
        // Real LAN default route event is relevant.
        assert!(is_relevant_message(
            &wrap(RouteNetlinkMessage::NewRoute(mk_default_route(
                2,
                "192.0.2.1",
                100,
                RouteProtocol::Dhcp,
            ))),
            &mut cache,
            Some(plan),
        ));
    }

    fn sample_local_net(addr: &str, gw: &str, site_bits: u64) -> LocalNet {
        LocalNet {
            addrs: vec![LocalAddr {
                addr: addr.parse().unwrap(),
                prefix_len: 24,
            }],
            gateways: vec![gw.parse().unwrap()],
            site: Some(SiteKey::from_bits(site_bits)),
            portmapped: None,
        }
    }

    type MockEventTx = std::sync::mpsc::Sender<(NetlinkMessage<RouteNetlinkMessage>, SocketAddr)>;

    fn mock_monitor(
        snapshots: Vec<LocalNet>,
    ) -> (
        LinkMonitor,
        MockEventTx,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let snapshots = Arc::new(snapshots);
        let reads = Arc::new(AtomicUsize::new(0));
        let snaps_clone = Arc::clone(&snapshots);
        let reads_clone = Arc::clone(&reads);
        let (tx, rx) = std::sync::mpsc::channel();
        let events = futures_util::stream::unfold(rx, |rx| async move {
            loop {
                match rx.try_recv() {
                    Ok(item) => return Some((item, rx)),
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => return None,
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
        });
        let monitor = LinkMonitor {
            source: SnapshotSource::Mock(Box::new(move || {
                let idx = reads_clone.fetch_add(1, Ordering::SeqCst);
                let net = snaps_clone
                    .get(idx)
                    .or_else(|| snaps_clone.last())
                    .cloned()
                    .unwrap();
                let names = BTreeMap::from([(2, "eth0".to_owned()), (3, "hpk0".to_owned())]);
                Ok((net, names))
            })),
            messages: Box::pin(events),
            plan: Some(test_plan()),
            debounce: Duration::from_millis(60),
            last: None,
            link_names: BTreeMap::new(),
            pending_deadline: None,
        };
        (monitor, tx, reads)
    }

    #[tokio::test]
    async fn next_change_coalesces_bursts_suppresses_duplicates_and_is_cancel_safe() {
        use std::sync::atomic::Ordering;

        let net_a = sample_local_net("192.0.2.10", "192.0.2.1", 1);
        let net_b = sample_local_net("198.51.100.20", "198.51.100.1", 2);
        // Sequence: 0 initial (net_a), 1 RA-refresh duplicate (net_a), 2 real change (net_b).
        let (mut monitor, tx, reads) = mock_monitor(vec![net_a.clone(), net_a.clone(), net_b.clone()]);
        let dummy = SocketAddr::new(0, 0);
        let addr_ev = |index, ip| {
            (
                wrap(RouteNetlinkMessage::NewAddress(mk_addr(
                    index,
                    ip,
                    24,
                    AddressFlags::empty(),
                ))),
                dummy,
            )
        };

        // 1. Initial call returns net_a immediately.
        assert_eq!(monitor.next_change().await.unwrap(), Some(net_a));
        assert_eq!(reads.load(Ordering::SeqCst), 1);

        // 2. Ignored hpk0 event triggers no snapshot.
        tx.send(addr_ev(3, "192.0.2.50")).unwrap();
        let _timed_out = tokio::time::timeout(Duration::from_millis(80), monitor.next_change())
            .await
            .unwrap_err();
        assert_eq!(reads.load(Ordering::SeqCst), 1);

        // 3. Relevant RA-refresh event whose snapshot equals net_a is suppressed.
        tx.send(addr_ev(2, "198.51.100.20")).unwrap();
        let _timed_out = tokio::time::timeout(Duration::from_millis(120), monitor.next_change())
            .await
            .unwrap_err();
        assert_eq!(reads.load(Ordering::SeqCst), 2);

        // 4. Burst of 3 events cancelled mid-debounce preserves deadline and still delivers net_b once.
        for _ in 0..3 {
            tx.send(addr_ev(2, "198.51.100.20")).unwrap();
        }
        let _cancelled = tokio::time::timeout(Duration::from_millis(20), monitor.next_change())
            .await
            .unwrap_err();
        assert!(monitor.pending_deadline.is_some(), "deadline preserved on cancel");
        assert_eq!(monitor.next_change().await.unwrap(), Some(net_b));
        assert_eq!(reads.load(Ordering::SeqCst), 3);

        // 5. Closing the stream ends next_change cleanly with Ok(None).
        drop(tx);
        assert_eq!(monitor.next_change().await.unwrap(), None);
    }

    #[tokio::test]
    async fn duration_max_debounce_saturates_cleanly_without_panicking() {
        let net_a = sample_local_net("192.0.2.10", "192.0.2.1", 1);
        let net_b = sample_local_net("198.51.100.20", "198.51.100.1", 2);
        let (monitor, tx, _reads) = mock_monitor(vec![net_a.clone(), net_b.clone()]);
        let mut monitor = monitor.with_debounce(Duration::MAX);

        assert_eq!(monitor.next_change().await.unwrap(), Some(net_a));

        tx.send((
            wrap(RouteNetlinkMessage::NewAddress(mk_addr(
                2,
                "198.51.100.20",
                24,
                AddressFlags::empty(),
            ))),
            SocketAddr::new(0, 0),
        ))
        .unwrap();

        // Must not panic on `Instant::now().checked_add(Duration::MAX)`; saturates into pending debounce.
        let _pending = tokio::time::timeout(Duration::from_millis(20), monitor.next_change())
            .await
            .unwrap_err();
        assert!(monitor.pending_deadline.is_some());

        // Closing the stream flushes the coalesced final snapshot cleanly.
        drop(tx);
        assert_eq!(monitor.next_change().await.unwrap(), Some(net_b));
    }
}
