//! What to change on the host, as a difference between what it holds and what a state wants: pure
//! functions, so the order of the changes is tested without a kernel (DESIGN.md sections 7.1 and 7.3).
//!
//! Nothing is flushed and added again. An address or a route that is right stays as it is; one that must
//! change is replaced where the kernel can replace it, and the new one is in place before the old one goes.

use std::fmt;
use std::net::IpAddr;

use hopak_core::{DeviceId, IpNet, Route};

/// An address on an interface with the prefix length the kernel holds it with. Unlike an [`IpNet`] it may
/// have host bits set, as `192.0.2.10/24` has: that is how an interface holds an address of a LAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceAddress {
    addr: IpAddr,
    prefix_len: u8,
}

impl InterfaceAddress {
    /// The address and its prefix length.
    pub const fn new(addr: IpAddr, prefix_len: u8) -> Self {
        Self { addr, prefix_len }
    }

    /// The address.
    #[inline]
    pub const fn addr(self) -> IpAddr {
        self.addr
    }

    /// The prefix length.
    #[inline]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }
}

impl From<IpNet> for InterfaceAddress {
    fn from(net: IpNet) -> Self {
        Self::new(net.addr(), net.prefix_len())
    }
}

impl fmt::Display for InterfaceAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

/// A route as this crate compares it: the attributes DESIGN.md section 7.3 sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RouteSpec {
    pub(crate) dst: IpNet,
    /// The device the route points to; `None` for a route of ours on an interface that is no device of the
    /// state, which is always stale.
    pub(crate) device: Option<DeviceId>,
    pub(crate) src: Option<IpAddr>,
    pub(crate) mtu: Option<u16>,
    pub(crate) advmss: Option<u16>,
}

impl From<&Route> for RouteSpec {
    fn from(route: &Route) -> Self {
        Self {
            dst: route.dst(),
            device: Some(route.device()),
            src: route.src(),
            mtu: route.mtu(),
            advmss: route.advmss(),
        }
    }
}

/// The address changes, in the order they are made.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct AddressPlan {
    /// Addresses that block one of `add`: the same IPv6 address with another prefix length, which the
    /// kernel refuses to hold twice. They go first.
    pub(crate) delete_first: Vec<(DeviceId, InterfaceAddress)>,
    /// Addresses to add.
    pub(crate) add: Vec<(DeviceId, InterfaceAddress)>,
    /// Addresses to remove once the new ones are in place.
    pub(crate) delete: Vec<(DeviceId, InterfaceAddress)>,
}

/// The address changes that bring `live` to `wanted`. `live` holds the addresses of the state's
/// interfaces that this crate manages: every address but the IPv6 link-local ones, which the kernel owns.
pub(crate) fn addresses(
    live: &[(DeviceId, InterfaceAddress)],
    wanted: &[(DeviceId, InterfaceAddress)],
) -> AddressPlan {
    let mut plan = AddressPlan::default();
    for want in wanted {
        if !live.contains(want) && !plan.add.contains(want) {
            plan.add.push(*want);
        }
    }
    for have in live {
        if wanted.contains(have) {
            continue;
        }
        let (device, net) = *have;
        let blocks = net.addr().is_ipv6()
            && plan
                .add
                .iter()
                .any(|(d, n)| *d == device && n.addr() == net.addr());
        if blocks {
            plan.delete_first.push(*have);
        } else {
            plan.delete.push(*have);
        }
    }
    plan
}

/// The route changes, in the order they are made: additions and replacements in the order of the state,
/// then removals.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct RoutePlan {
    pub(crate) add: Vec<RouteSpec>,
    pub(crate) replace: Vec<RouteSpec>,
    /// Indexes into the live list.
    pub(crate) delete: Vec<usize>,
}

/// The route changes that bring `live`, the routes of this agent's protocol in the main table, to `wanted`.
pub(crate) fn routes(live: &[RouteSpec], wanted: &[RouteSpec]) -> RoutePlan {
    let mut plan = RoutePlan::default();
    let mut kept = vec![false; live.len()];
    for want in wanted {
        let same_dst = || live.iter().enumerate().filter(|(_, have)| have.dst == want.dst);
        if let Some((index, _)) = same_dst().find(|(index, have)| *have == want && !flag(&kept, *index)) {
            set(&mut kept, index);
        } else if let Some((index, _)) = same_dst().find(|(index, _)| !flag(&kept, *index)) {
            set(&mut kept, index);
            plan.replace.push(*want);
        } else if !plan.add.iter().any(|added| added.dst == want.dst) {
            plan.add.push(*want);
        }
    }
    plan.delete = (0..live.len()).filter(|index| !flag(&kept, *index)).collect();
    plan
}

fn flag(flags: &[bool], index: usize) -> bool {
    flags.get(index).copied().unwrap_or(false)
}

fn set(flags: &mut [bool], index: usize) {
    if let Some(flag) = flags.get_mut(index) {
        *flag = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> IpNet {
        let (addr, len) = text.split_once('/').unwrap();
        IpNet::new(addr.parse().unwrap(), len.parse().unwrap()).unwrap()
    }

    fn at(text: &str) -> InterfaceAddress {
        let (addr, len) = text.split_once('/').unwrap();
        InterfaceAddress::new(addr.parse().unwrap(), len.parse().unwrap())
    }

    fn route(dst: &str, device: DeviceId, src: Option<&str>, mtu: Option<u16>) -> RouteSpec {
        RouteSpec {
            dst: net(dst),
            device: Some(device),
            src: src.map(|src| src.parse().unwrap()),
            mtu,
            advmss: mtu.map(|mtu| mtu - 120),
        }
    }

    const MESH: DeviceId = DeviceId::Mesh;
    const GW: DeviceId = DeviceId::Gateway;

    #[test]
    fn addresses_that_are_right_stay_and_the_rest_is_added_before_it_is_removed() {
        let live = [(MESH, at("100.80.7.1/32")), (MESH, at("100.80.7.9/32"))];
        let wanted = [(MESH, at("100.80.7.1/32")), (MESH, at("fd00::1/128"))];
        let plan = addresses(&live, &wanted);
        assert_eq!(plan.delete_first, []);
        assert_eq!(plan.add, [(MESH, at("fd00::1/128"))]);
        assert_eq!(plan.delete, [(MESH, at("100.80.7.9/32"))]);
    }

    #[test]
    fn an_ipv6_address_with_another_length_goes_before_its_replacement() {
        let live = [(MESH, at("fd00::1/64")), (MESH, at("100.80.7.1/24"))];
        let wanted = [(MESH, at("fd00::1/128")), (MESH, at("100.80.7.1/32"))];
        let plan = addresses(&live, &wanted);
        assert_eq!(plan.delete_first, [(MESH, at("fd00::1/64"))]);
        // IPv4 holds both lengths at once, so the old one goes last.
        assert_eq!(plan.delete, [(MESH, at("100.80.7.1/24"))]);
    }

    #[test]
    fn the_same_state_twice_changes_nothing() {
        let wanted = [(MESH, at("100.80.7.1/32")), (MESH, at("fd00::1/128"))];
        assert_eq!(addresses(&wanted, &wanted), AddressPlan::default());
        let routes_wanted = [
            route("100.80.7.0/24", MESH, None, Some(1280)),
            route("100.80.7.20/32", GW, Some("100.80.7.1"), None),
        ];
        assert_eq!(routes(&routes_wanted, &routes_wanted), RoutePlan::default());
    }

    #[test]
    fn a_route_whose_attributes_changed_is_replaced_not_removed_and_added() {
        let live = [route("100.80.7.0/24", MESH, None, Some(1280))];
        let wanted = [route("100.80.7.0/24", MESH, None, Some(1400))];
        let plan = routes(&live, &wanted);
        assert_eq!(plan.replace, wanted);
        assert_eq!((plan.add, plan.delete), (vec![], vec![]));
    }

    #[test]
    fn a_route_on_another_device_is_replaced() {
        let live = [route("100.80.7.20/32", MESH, None, None)];
        let wanted = [route("100.80.7.20/32", GW, Some("100.80.7.1"), None)];
        assert_eq!(routes(&live, &wanted).replace, wanted);
    }

    #[test]
    fn stale_routes_go_after_the_new_ones_are_in() {
        let live = [
            route("100.80.7.21/32", GW, Some("100.80.7.1"), None),
            route("100.80.7.0/24", MESH, None, Some(1280)),
        ];
        let wanted = [
            route("100.80.7.0/24", MESH, None, Some(1280)),
            route("100.80.7.20/32", GW, Some("100.80.7.1"), None),
        ];
        let plan = routes(&live, &wanted);
        assert_eq!(plan.add, [wanted[1]]);
        assert_eq!(plan.replace, []);
        assert_eq!(plan.delete, [0]);
    }

    #[test]
    fn a_second_route_of_ours_to_one_destination_is_removed() {
        let mut stray = route("100.80.7.0/24", MESH, None, Some(1280));
        stray.device = None;
        let live = [route("100.80.7.0/24", MESH, None, Some(1280)), stray];
        let wanted = [route("100.80.7.0/24", MESH, None, Some(1280))];
        let plan = routes(&live, &wanted);
        assert_eq!((plan.add, plan.replace, plan.delete), (vec![], vec![], vec![1]));
    }

    mod properties {
        use std::net::{Ipv4Addr, Ipv6Addr};

        use proptest::prelude::*;

        use super::*;

        /// An address from a small pool, so that live and wanted sets overlap often: a few IPv4 and IPv6
        /// addresses, each with one of two prefix lengths, on one of the two devices.
        fn address() -> impl Strategy<Value = (DeviceId, InterfaceAddress)> {
            (any::<bool>(), any::<bool>(), 1_u8..4, any::<bool>()).prop_map(|(gw, v6, host, wide)| {
                let device = if gw { GW } else { MESH };
                let (addr, len) = if v6 {
                    (
                        IpAddr::V6(Ipv6Addr::new(0xFD00, 0, 0, 0, 0, 0, 0, u16::from(host))),
                        if wide { 64 } else { 128 },
                    )
                } else {
                    (
                        IpAddr::V4(Ipv4Addr::new(100, 80, 7, host)),
                        if wide { 24 } else { 32 },
                    )
                };
                (device, InterfaceAddress::new(addr, len))
            })
        }

        /// An IPv6 address is held once per interface, whatever its length, as the kernel holds it.
        fn ipv6_once(held: &[(DeviceId, InterfaceAddress)]) -> bool {
            held.iter().enumerate().all(|(i, (d, a))| {
                !a.addr().is_ipv6()
                    || !held
                        .iter()
                        .skip(i + 1)
                        .any(|(e, b)| e == d && b.addr() == a.addr())
            })
        }

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                failure_persistence: None,
                cases: if cfg!(miri) { 8 } else { 256 },
                ..proptest::test_runner::Config::default()
            })]

            #[test]
            fn the_address_plan_reaches_the_wanted_set_without_breaking_the_kernels_rule(
                live in proptest::collection::vec(address(), 0..6),
                wanted in proptest::collection::vec(address(), 0..6),
            ) {
                let mut live = live;
                live.sort();
                live.dedup();
                let mut wanted = wanted;
                wanted.sort();
                wanted.dedup();
                // A wanted state never holds one IPv6 address twice, and neither does a kernel.
                prop_assume!(ipv6_once(&live) && ipv6_once(&wanted));
                let plan = addresses(&live, &wanted);
                let mut held = live.clone();
                for gone in &plan.delete_first {
                    held.retain(|have| have != gone);
                }
                for new in &plan.add {
                    held.push(*new);
                    prop_assert!(ipv6_once(&held), "{held:?}");
                }
                for gone in &plan.delete {
                    prop_assert!(!wanted.contains(gone));
                    held.retain(|have| have != gone);
                }
                held.sort();
                prop_assert_eq!(held, wanted);
            }

            #[test]
            fn the_route_plan_leaves_one_route_per_wanted_destination_with_its_attributes(
                live_mtus in proptest::collection::vec((0_u8..4, any::<bool>()), 0..6),
                wanted_mtus in proptest::collection::btree_map(0_u8..4, any::<bool>(), 0..4),
            ) {
                let spec = |host: u8, big: bool| {
                    let dst = IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, host, 0)), 24).unwrap();
                    let mtu = Some(if big { 1400 } else { 1280 });
                    RouteSpec { dst, device: Some(MESH), src: None, mtu, advmss: None }
                };
                let live: Vec<RouteSpec> = live_mtus.iter().map(|(host, big)| spec(*host, *big)).collect();
                let wanted: Vec<RouteSpec> =
                    wanted_mtus.iter().map(|(host, big)| spec(*host, *big)).collect();
                let plan = routes(&live, &wanted);
                // Apply it as the kernel would: an add needs a free destination, a replace an existing one.
                let mut held: Vec<Option<RouteSpec>> = live.iter().copied().map(Some).collect();
                for new in &plan.add {
                    prop_assert!(!held.iter().flatten().any(|have| have.dst == new.dst));
                    held.push(Some(*new));
                }
                for new in &plan.replace {
                    let slot = held.iter_mut().find(|have| have.is_some_and(|have| have.dst == new.dst));
                    prop_assert!(slot.is_some());
                    if let Some(slot) = slot {
                        *slot = Some(*new);
                    }
                }
                for index in &plan.delete {
                    prop_assert!(held.get(*index).is_some());
                    held[*index] = None;
                }
                let mut after: Vec<RouteSpec> = held.into_iter().flatten().collect();
                after.sort_by_key(|route| route.dst);
                prop_assert_eq!(after, wanted);
            }
        }
    }
}
