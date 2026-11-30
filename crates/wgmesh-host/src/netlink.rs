//! The Linux host over rtnetlink: the interfaces' MTU, up flag and addresses, and the routes of the main
//! table (DESIGN.md sections 7.1, 7.3 and 11.1).

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use futures_util::TryStreamExt;
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::address::{
    AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage, AddressScope,
};
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteMetric, RouteProtocol, RouteScope,
};
use rtnetlink::{Handle, LinkUnspec, RouteMessageBuilder};
use wgmesh_core::{DeviceId, IpNet};
use wgmesh_proto::AddressPlan;

use crate::error::{EACCES, EEXIST, ENODEV, EPERM, HostError, NetlinkError, Step};
use crate::filter::FilterScript;
use crate::nft::Nft;
use crate::plan::{self, InterfaceAddress, RouteSpec};
use crate::state::{HostState, LinkState};

/// The route protocol number under which this agent adds its routes to the main table (DESIGN.md section
/// 7.3), so that it removes its own routes and no others. 87 is in no list of `/usr/share/iproute2/rt_protos`
/// on this machine; `ip route show proto 87` lists the routes.
pub const ROUTE_PROTOCOL: u8 = 87;

/// How long the kernel may take to answer one netlink request.
pub(crate) const NETLINK_TIMEOUT: Duration = Duration::from_secs(5);

/// What one [`LinuxHost::apply`] changed. Empty when the host already held the state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyReport {
    /// Interfaces that were down and were brought up.
    pub brought_up: Vec<DeviceId>,
    /// Addresses added and removed, in the order of the changes.
    pub addresses: Vec<AddressChange>,
    /// Routes added, replaced and removed, in the order of the changes.
    pub routes: Vec<RouteChange>,
    /// Whether table `inet wgmesh` was replaced.
    pub filter_replaced: bool,
}

impl ApplyReport {
    /// Whether nothing changed.
    pub fn is_empty(&self) -> bool {
        self.brought_up.is_empty()
            && self.addresses.is_empty()
            && self.routes.is_empty()
            && !self.filter_replaced
    }
}

/// An address change on an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressChange {
    /// The address was added.
    Added(DeviceId, InterfaceAddress),
    /// The address was removed.
    Removed(DeviceId, InterfaceAddress),
}

/// A route change in the main table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteChange {
    /// A route to the destination was added.
    Added(IpNet),
    /// This agent's route to the destination was replaced in place.
    Replaced(IpNet),
    /// This agent's route to the destination was removed.
    Removed(IpNet),
}

/// The Linux host: `HostNet` of DESIGN.md section 12.2 for the agent.
///
/// It configures interfaces that exist; creating and removing the WireGuard devices is the kernel
/// backend's work. Every change is a difference against what the kernel holds when [`Self::apply`] is
/// called, so the agent can start beside a host configured by an earlier run, or by a run that crashed
/// half-way, and converge without flushing anything.
#[derive(Debug)]
pub struct LinuxHost {
    handle: Handle,
    nft: Nft,
    filter: Option<FilterScript>,
}

impl LinuxHost {
    /// Opens a netlink socket in the current network namespace.
    ///
    /// The second value is the connection, which must be spawned on the runtime before the host is used,
    /// and runs until the host and every clone of its handle are dropped:
    ///
    /// ```no_run
    /// # async fn run() -> Result<(), wgmesh_host::HostError> {
    /// let (host, connection) = wgmesh_host::LinuxHost::connect(wgmesh_host::Nft::default())?;
    /// let task = tokio::spawn(connection);
    /// # drop((host, task));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`HostError::Connect`] if the socket cannot be opened.
    pub fn connect(nft: Nft) -> Result<(Self, impl Future<Output = ()> + Send + 'static), HostError> {
        let (connection, handle, _) =
            rtnetlink::new_connection().map_err(|source| HostError::Connect { source })?;
        let host = Self {
            handle,
            nft,
            filter: None,
        };
        Ok((host, connection))
    }

    /// Brings the host to `state`: the interfaces up, their addresses, the routes of this agent in the main
    /// table, and table `inet wgmesh`.
    ///
    /// The kernel backend creates the links down, with their MTU, and configures their peers first
    /// (DESIGN.md section 5.2, "Creation"); the driver calls this afterwards, which brings them up. The
    /// order inside is the one that never leaves a needed thing missing: interfaces first, then addresses
    /// (new ones before old ones go), then routes (new and replaced ones before stale ones go; a spoke
    /// route's `src` needs the address in place), then the filter. The filter is replaced on the first
    /// call, whenever its text changes, and whenever table `inet wgmesh` is missing from the ruleset, as
    /// after `nft flush ruleset`; otherwise it is left alone, so the pinned set keeps its elements.
    ///
    /// # Errors
    ///
    /// [`HostError::LinkMissing`] for an interface that does not exist, [`HostError::Ipv6Disabled`],
    /// [`HostError::RouteTaken`], [`HostError::Permission`], and the netlink and `nft` failures. A failure
    /// stops the call where it happened; calling again with the same state continues from there.
    pub async fn apply(&mut self, state: &HostState) -> Result<ApplyReport, HostError> {
        let mut report = ApplyReport::default();
        let mut indexes = BTreeMap::new();
        for link in state.links() {
            let (index, brought_up) = self.link(link).await?;
            indexes.insert(link.device(), index);
            if brought_up {
                report.brought_up.push(link.device());
            }
        }
        self.addresses(state, &indexes, &mut report).await?;
        self.routes(state, &indexes, &mut report).await?;
        // The same text is not written again, which would empty the pinned set, but a table that is gone
        // is: `nft flush ruleset`, which a restart of `nftables.service` runs, removes it, and ufw's
        // `allow in on wgm0` would then pass everything the table drops.
        let in_force = match &self.filter {
            Some(applied) if applied == state.filter() => self.nft.list_table().await?.is_some(),
            Some(_) | None => false,
        };
        if !in_force {
            self.nft.apply(state.filter()).await?;
            self.filter = Some(state.filter().clone());
            report.filter_replaced = true;
            tracing::info!(table = crate::filter::TABLE, "filter replaced");
        }
        Ok(report)
    }

    /// Forgets which filter was applied, so the next [`Self::apply`] replaces the table even if its text has
    /// not changed: for a driver that learnt the table was changed or removed behind it.
    pub fn forget_filter(&mut self) {
        self.filter = None;
    }

    /// The addresses of the host's other interfaces that a router could forward to: global unicast
    /// addresses outside the mesh, on every interface but loopback and the `wgm` devices, in rising order.
    /// `doctor` compares them with the LAN address that was recorded (DESIGN.md sections 1.5 and 15.5).
    ///
    /// # Errors
    ///
    /// The netlink failures of reading links and addresses.
    pub async fn lan_addresses(&self, plan: Option<AddressPlan>) -> Result<Vec<IpAddr>, HostError> {
        let links: Vec<LinkMessage> = bounded(
            Step::ReadAddresses,
            self.handle.link().get().execute().try_collect(),
        )
        .await?;
        let skip: Vec<u32> = links
            .iter()
            .filter(|link| link_name(link).is_some_and(|name| name == "lo" || name.starts_with("wgm")))
            .map(|link| link.header.index)
            .collect();
        let messages: Vec<AddressMessage> = bounded(
            Step::ReadAddresses,
            self.handle.address().get().execute().try_collect(),
        )
        .await?;
        let mut found: Vec<IpAddr> = messages
            .iter()
            .filter(|message| !skip.contains(&message.header.index))
            .filter(|message| message.header.scope == AddressScope::Universe)
            .filter_map(address_of)
            .filter(|addr| !addr.is_loopback() && !addr.is_multicast() && !addr.is_unspecified())
            .filter(|addr| plan.is_none_or(|plan| !plan.contains(*addr)))
            .collect();
        found.sort_unstable();
        found.dedup();
        Ok(found)
    }

    /// Reads one interface and brings it up if it is down. Its MTU is the kernel backend's, which creates
    /// the link with it (DESIGN.md section 5.6); this adapter never sets it.
    async fn link(&self, link: &LinkState) -> Result<(u32, bool), HostError> {
        let device = link.device();
        let step = Step::ReadLink(device);
        let found = bounded(
            step,
            self.handle
                .link()
                .get()
                .match_name(device.interface())
                .execute()
                .try_next(),
        )
        .await?;
        let Some(message) = found else {
            return Err(HostError::LinkMissing { device });
        };
        let index = message.header.index;
        if message.header.flags.contains(LinkFlags::Up) {
            return Ok((index, false));
        }
        let request = LinkUnspec::new_with_index(index).up().build();
        bounded(Step::SetLink(device), self.handle.link().set(request).execute()).await?;
        tracing::info!(%device, "interface brought up");
        Ok((index, true))
    }

    async fn addresses(
        &self,
        state: &HostState,
        indexes: &BTreeMap<DeviceId, u32>,
        report: &mut ApplyReport,
    ) -> Result<(), HostError> {
        let messages: Vec<AddressMessage> = bounded(
            Step::ReadAddresses,
            self.handle.address().get().execute().try_collect(),
        )
        .await?;
        let mut live = Vec::new();
        let mut held = Vec::new();
        for message in messages {
            let Some(device) = device_of(indexes, message.header.index) else {
                continue;
            };
            // The kernel owns the link-local addresses of an interface.
            if message.header.scope == AddressScope::Link {
                continue;
            }
            let Some(addr) = address_of(&message) else {
                continue;
            };
            let net = InterfaceAddress::new(addr, message.header.prefix_len);
            live.push((device, net));
            held.push(((device, net), message));
        }
        let wanted: Vec<(DeviceId, InterfaceAddress)> = state
            .links()
            .iter()
            .flat_map(|link| {
                link.addresses()
                    .iter()
                    .map(|net| (link.device(), InterfaceAddress::from(*net)))
            })
            .collect();
        let plan = plan::addresses(&live, &wanted);
        for (device, net) in &plan.delete_first {
            self.delete_address(&held, *device, *net, report).await?;
        }
        for (device, net) in &plan.add {
            let Some(index) = indexes.get(device) else {
                continue;
            };
            let mut request = self.handle.address().add(*index, net.addr(), net.prefix_len());
            if net.addr().is_ipv6() {
                // WireGuard has no neighbour discovery, so duplicate address detection would only hold the
                // address tentative, unusable for a second.
                let message = request.message_mut();
                message.header.flags |= AddressHeaderFlags::Nodad;
                message
                    .attributes
                    .push(AddressAttribute::Flags(AddressFlags::Nodad));
            }
            bounded(Step::AddAddress(*device, *net), request.execute()).await?;
            tracing::info!(%device, address = %net, "address added");
            report.addresses.push(AddressChange::Added(*device, *net));
        }
        for (device, net) in &plan.delete {
            self.delete_address(&held, *device, *net, report).await?;
        }
        Ok(())
    }

    async fn delete_address(
        &self,
        held: &[((DeviceId, InterfaceAddress), AddressMessage)],
        device: DeviceId,
        net: InterfaceAddress,
        report: &mut ApplyReport,
    ) -> Result<(), HostError> {
        let Some((_, message)) = held.iter().find(|(key, _)| *key == (device, net)) else {
            return Ok(());
        };
        let request = self.handle.address().del(message.clone());
        bounded(Step::DeleteAddress(device, net), request.execute()).await?;
        tracing::info!(%device, address = %net, "address removed");
        report.addresses.push(AddressChange::Removed(device, net));
        Ok(())
    }

    async fn routes(
        &self,
        state: &HostState,
        indexes: &BTreeMap<DeviceId, u32>,
        report: &mut ApplyReport,
    ) -> Result<(), HostError> {
        let mut messages: Vec<RouteMessage> = bounded(
            Step::ReadRoutes,
            self.handle
                .route()
                .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
                .execute()
                .try_collect(),
        )
        .await?;
        let v6: Vec<RouteMessage> = bounded(
            Step::ReadRoutes,
            self.handle
                .route()
                .get(RouteMessageBuilder::<Ipv6Addr>::new().build())
                .execute()
                .try_collect(),
        )
        .await?;
        messages.extend(v6);
        let ours: Vec<(RouteSpec, RouteMessage)> = messages
            .into_iter()
            .filter(is_ours)
            .filter_map(|message| Some((spec_of(&message, indexes)?, message)))
            .collect();
        let live: Vec<RouteSpec> = ours.iter().map(|(spec, _)| *spec).collect();
        let wanted: Vec<RouteSpec> = state.routes().iter().map(RouteSpec::from).collect();
        let plan = plan::routes(&live, &wanted);
        for spec in &plan.add {
            let Some(message) = message_of(spec, indexes) else {
                continue;
            };
            bounded(
                Step::AddRoute(spec.dst),
                self.handle.route().add(message).execute(),
            )
            .await?;
            tracing::info!(route = %spec.dst, "route added");
            report.routes.push(RouteChange::Added(spec.dst));
        }
        for spec in &plan.replace {
            let Some(message) = message_of(spec, indexes) else {
                continue;
            };
            let request = self.handle.route().add(message).replace();
            bounded(Step::ReplaceRoute(spec.dst), request.execute()).await?;
            tracing::info!(route = %spec.dst, "route replaced");
            report.routes.push(RouteChange::Replaced(spec.dst));
        }
        for index in &plan.delete {
            let Some((spec, message)) = ours.get(*index) else {
                continue;
            };
            let request = self.handle.route().del(message.clone());
            bounded(Step::DeleteRoute(spec.dst), request.execute()).await?;
            tracing::info!(route = %spec.dst, "route removed");
            report.routes.push(RouteChange::Removed(spec.dst));
        }
        Ok(())
    }
}

/// Runs one netlink request under [`NETLINK_TIMEOUT`] and gives its error the meaning the caller can act on.
async fn bounded<T>(
    step: Step,
    request: impl Future<Output = Result<T, rtnetlink::Error>>,
) -> Result<T, HostError> {
    match tokio::time::timeout(NETLINK_TIMEOUT, request).await {
        Err(_) => Err(HostError::NetlinkTimeout { step }),
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(classify(step, NetlinkError::new(error))),
    }
}

fn classify(step: Step, source: NetlinkError) -> HostError {
    match (source.errno(), step) {
        (Some(EPERM), _) => HostError::Permission { step },
        (Some(ENODEV), Step::ReadLink(device)) => HostError::LinkMissing { device },
        (Some(EACCES), Step::AddAddress(device, net)) if net.addr().is_ipv6() => {
            HostError::Ipv6Disabled { device }
        }
        (Some(EEXIST), Step::AddRoute(dst)) => HostError::RouteTaken { dst },
        _ => HostError::Netlink { step, source },
    }
}

fn device_of(indexes: &BTreeMap<DeviceId, u32>, index: u32) -> Option<DeviceId> {
    indexes
        .iter()
        .find(|(_, found)| **found == index)
        .map(|(device, _)| *device)
}

fn link_name(link: &LinkMessage) -> Option<&str> {
    link.attributes.iter().find_map(|attribute| match attribute {
        LinkAttribute::IfName(name) => Some(name.as_str()),
        _ => None,
    })
}

/// The interface's own address of an address message: `IFA_LOCAL` for IPv4, where `IFA_ADDRESS` is the peer
/// of a point-to-point link, and `IFA_ADDRESS` for IPv6.
fn address_of(message: &AddressMessage) -> Option<IpAddr> {
    let local = message.attributes.iter().find_map(|attribute| match attribute {
        AddressAttribute::Local(addr) => Some(*addr),
        _ => None,
    });
    let address = message.attributes.iter().find_map(|attribute| match attribute {
        AddressAttribute::Address(addr) => Some(*addr),
        _ => None,
    });
    local.or(address)
}

/// Whether a route is one of this agent's in the main table.
fn is_ours(message: &RouteMessage) -> bool {
    let table = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or_else(|| u32::from(message.header.table));
    table == u32::from(RouteHeader::RT_TABLE_MAIN)
        && message.header.protocol == RouteProtocol::from(ROUTE_PROTOCOL)
}

/// A route of the kernel as this crate compares it. `None` for a route without a destination this crate
/// can read, which no state wants; it is left alone.
fn spec_of(message: &RouteMessage, indexes: &BTreeMap<DeviceId, u32>) -> Option<RouteSpec> {
    let mut dst = None;
    let mut device = None;
    let mut src = None;
    let mut mtu = None;
    let mut advmss = None;
    for attribute in &message.attributes {
        match attribute {
            RouteAttribute::Destination(address) => dst = ip_of(address),
            RouteAttribute::Oif(index) => device = device_of(indexes, *index),
            RouteAttribute::PrefSource(address) => src = ip_of(address),
            RouteAttribute::Metrics(metrics) => {
                for metric in metrics {
                    match metric {
                        RouteMetric::Mtu(value) => mtu = u16::try_from(*value).ok(),
                        RouteMetric::Advmss(value) => advmss = u16::try_from(*value).ok(),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    let dst = match dst {
        Some(addr) => IpNet::new(addr, message.header.destination_prefix_length).ok()?,
        // A default route has no destination attribute.
        None => match message.header.address_family {
            AddressFamily::Inet => IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).ok()?,
            AddressFamily::Inet6 => IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).ok()?,
            _ => return None,
        },
    };
    Some(RouteSpec {
        dst,
        device,
        src,
        mtu,
        advmss,
    })
}

fn ip_of(address: &RouteAddress) -> Option<IpAddr> {
    match address {
        RouteAddress::Inet(addr) => Some(IpAddr::V4(*addr)),
        RouteAddress::Inet6(addr) => Some(IpAddr::V6(*addr)),
        _ => None,
    }
}

/// The message that adds a route: the main table, this agent's protocol, link scope for IPv4 as `ip route`
/// sets it for a route without a gateway, and the MTU and TCP limit as route metrics.
fn message_of(spec: &RouteSpec, indexes: &BTreeMap<DeviceId, u32>) -> Option<RouteMessage> {
    let index = *indexes.get(&spec.device?)?;
    let mut message = match spec.dst.addr() {
        IpAddr::V4(addr) => {
            let mut builder = RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(addr, spec.dst.prefix_len())
                .output_interface(index)
                .scope(RouteScope::Link);
            if let Some(IpAddr::V4(src)) = spec.src {
                builder = builder.pref_source(src);
            }
            builder.build()
        }
        IpAddr::V6(addr) => {
            let mut builder = RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(addr, spec.dst.prefix_len())
                .output_interface(index);
            if let Some(IpAddr::V6(src)) = spec.src {
                builder = builder.pref_source(src);
            }
            builder.build()
        }
    };
    message.header.protocol = RouteProtocol::from(ROUTE_PROTOCOL);
    let metrics: Vec<RouteMetric> = [
        spec.mtu.map(|mtu| RouteMetric::Mtu(u32::from(mtu))),
        spec.advmss.map(|advmss| RouteMetric::Advmss(u32::from(advmss))),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !metrics.is_empty() {
        message.attributes.push(RouteAttribute::Metrics(metrics));
    }
    Some(message)
}

// The host is owned by the agent's one task; it must be able to live in that task.
const _: fn() = || {
    fn sendable<T: Send>() {}
    sendable::<LinuxHost>();
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_protocol_number_reads_back_as_the_same_number() {
        assert_eq!(u8::from(RouteProtocol::from(ROUTE_PROTOCOL)), ROUTE_PROTOCOL);
        assert!(matches!(
            RouteProtocol::from(ROUTE_PROTOCOL),
            RouteProtocol::Other(_)
        ));
    }

    #[test]
    fn a_route_message_carries_the_attributes_of_its_spec_and_reads_back_as_it() {
        let indexes = BTreeMap::from([(DeviceId::Mesh, 7), (DeviceId::Gateway, 8)]);
        let spec = RouteSpec {
            dst: IpNet::new("100.80.7.20".parse().unwrap(), 32).unwrap(),
            device: Some(DeviceId::Gateway),
            src: Some("100.80.7.1".parse().unwrap()),
            mtu: Some(1280),
            advmss: Some(1160),
        };
        let message = message_of(&spec, &indexes).unwrap();
        assert!(is_ours(&message));
        assert_eq!(message.header.scope, RouteScope::Link);
        assert_eq!(spec_of(&message, &indexes), Some(spec));
    }

    #[test]
    fn errors_get_the_meaning_the_caller_acts_on() {
        let refusal = |errno: i32| {
            let mut message = rtnetlink::packet_core::ErrorMessage::default();
            message.code = std::num::NonZeroI32::new(-errno);
            NetlinkError::new(rtnetlink::Error::NetlinkError(message))
        };
        let v6: IpNet = IpNet::new("fd00::1".parse().unwrap(), 128).unwrap();
        let err = classify(Step::AddAddress(DeviceId::Mesh, v6.into()), refusal(EACCES));
        assert!(
            matches!(
                err,
                HostError::Ipv6Disabled {
                    device: DeviceId::Mesh
                }
            ),
            "{err:?}"
        );
        let err = classify(Step::ReadLink(DeviceId::Gateway), refusal(ENODEV));
        assert!(
            matches!(
                err,
                HostError::LinkMissing {
                    device: DeviceId::Gateway
                }
            ),
            "{err:?}"
        );
        let err = classify(Step::AddRoute(v6), refusal(EEXIST));
        assert!(matches!(err, HostError::RouteTaken { .. }), "{err:?}");
        let err = classify(Step::ReadRoutes, refusal(EPERM));
        assert!(matches!(err, HostError::Permission { .. }), "{err:?}");
        let err = classify(Step::ReadRoutes, refusal(22));
        assert_eq!(err.to_string(), "reading the routes of the main table");
        let source = std::error::Error::source(&err).map(ToString::to_string);
        assert_eq!(
            source.as_deref(),
            Some("the kernel refused the request with Invalid argument (os error 22)")
        );
    }
}
