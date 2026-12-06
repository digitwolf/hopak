//! IP prefixes: the allowed addresses of a peer entry, the addresses on an interface and the destinations
//! of routes (DESIGN.md sections 5.2, 7.2 and 7.3).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hopak_proto::{Ipv6Prefix, Mesh4};

use crate::error::IpNetError;

/// The bits of an IPv4 address.
const V4_BITS: u8 = 32;
/// The bits of an IPv6 address.
const V6_BITS: u8 = 128;

/// An IP prefix: a network address and a length in bits, with no bit set past that length.
///
/// One prefix has one value, so two lists of allowed addresses compare by their entries. The order is by
/// family (IPv4 first), then by address, then by length; lists in a netmap are kept in it.
///
/// An IPv4-mapped IPv6 address is an IPv6 address here. Addresses travel unmapped in hopak (DESIGN.md
/// section 6.2), and whoever reads one from a dual-stack socket converts it first.
///
/// # Example
///
/// ```
/// use std::net::{IpAddr, Ipv4Addr};
///
/// use hopak_core::IpNet;
///
/// # fn main() -> Result<(), hopak_core::IpNetError> {
/// let mesh = IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0)), 24)?;
/// let node = IpNet::from(Ipv4Addr::new(100, 80, 7, 3));
/// assert_eq!(mesh.to_string(), "100.80.7.0/24");
/// assert_eq!(node.to_string(), "100.80.7.3/32");
/// assert!(mesh.contains(node.addr()) && mesh.overlaps(node));
/// assert!(IpNet::new(node.addr(), 24).is_err());
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpNet {
    addr: IpAddr,
    prefix_len: u8,
}

impl IpNet {
    /// The IPv4 default prefix `0.0.0.0/0`.
    pub const DEFAULT_V4: Self = Self {
        addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix_len: 0,
    };

    /// The IPv6 default prefix `::/0`.
    pub const DEFAULT_V6: Self = Self {
        addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        prefix_len: 0,
    };

    /// Checks a prefix as a backend reads it back from a device.
    ///
    /// # Errors
    ///
    /// [`IpNetError::PrefixLen`] for a length above 32 for IPv4 or above 128 for IPv6, and
    /// [`IpNetError::HostBits`] for an address with a bit set past the length.
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, IpNetError> {
        let max = max_len(addr);
        if prefix_len > max {
            return Err(IpNetError::PrefixLen { got: prefix_len, max });
        }
        let net = Self { addr, prefix_len };
        if net.network_of(addr) != Some(addr) {
            return Err(IpNetError::HostBits { addr, prefix_len });
        }
        Ok(net)
    }

    /// The prefix that holds this one address: a /32 or a /128.
    #[inline]
    pub const fn host(addr: IpAddr) -> Self {
        let prefix_len = match addr {
            IpAddr::V4(_) => V4_BITS,
            IpAddr::V6(_) => V6_BITS,
        };
        Self { addr, prefix_len }
    }

    /// The network address: the first address of the prefix.
    #[inline]
    pub const fn addr(self) -> IpAddr {
        self.addr
    }

    /// The length in bits.
    #[inline]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// Whether the prefix holds one address only.
    #[inline]
    pub const fn is_host(self) -> bool {
        self.prefix_len == max_len(self.addr)
    }

    /// Whether an address lies inside the prefix. An address of the other family never does.
    pub fn contains(self, addr: IpAddr) -> bool {
        self.network_of(addr) == Some(self.addr)
    }

    /// Whether the two prefixes share an address: one of them lies inside the other. Cryptokey routing
    /// gives an address to one peer, so the allowed addresses of two peers of a device never overlap.
    pub fn overlaps(self, other: Self) -> bool {
        self.contains(other.addr) || other.contains(self.addr)
    }

    /// The address with every bit past the length of this prefix cleared, or `None` for an address of the
    /// other family.
    fn network_of(self, addr: IpAddr) -> Option<IpAddr> {
        match (self.addr, addr) {
            (IpAddr::V4(_), IpAddr::V4(addr)) => {
                let host_bits = u32::from(V4_BITS.saturating_sub(self.prefix_len));
                let mask = u32::MAX.checked_shl(host_bits).unwrap_or(0);
                Some(IpAddr::V4(Ipv4Addr::from(u32::from(addr) & mask)))
            }
            (IpAddr::V6(_), IpAddr::V6(addr)) => {
                let host_bits = u32::from(V6_BITS.saturating_sub(self.prefix_len));
                let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
                Some(IpAddr::V6(Ipv6Addr::from(u128::from(addr) & mask)))
            }
            (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => None,
        }
    }
}

/// The longest prefix an address of this family can have.
const fn max_len(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => V4_BITS,
        IpAddr::V6(_) => V6_BITS,
    }
}

impl From<IpAddr> for IpNet {
    /// The prefix that holds this one address.
    fn from(addr: IpAddr) -> Self {
        Self::host(addr)
    }
}

impl From<Ipv4Addr> for IpNet {
    /// The /32 of this address.
    fn from(addr: Ipv4Addr) -> Self {
        Self::host(IpAddr::V4(addr))
    }
}

impl From<Ipv6Addr> for IpNet {
    /// The /128 of this address.
    fn from(addr: Ipv6Addr) -> Self {
        Self::host(IpAddr::V6(addr))
    }
}

impl From<Mesh4> for IpNet {
    /// The mesh IPv4 prefix, which has no host bits by its own rules.
    fn from(mesh4: Mesh4) -> Self {
        Self {
            addr: IpAddr::V4(mesh4.network()),
            prefix_len: mesh4.prefix_len(),
        }
    }
}

impl From<Ipv6Prefix> for IpNet {
    /// A prefix of the address plan: the ULA /48 or one of its /64 subnets.
    fn from(prefix: Ipv6Prefix) -> Self {
        Self {
            addr: IpAddr::V6(prefix.network()),
            prefix_len: prefix.prefix_len(),
        }
    }
}

impl fmt::Display for IpNet {
    /// Writes `address/length`, for example `100.80.7.3/32` or `fd5e:1c2b:3a49:1001::/64`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl fmt::Debug for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IpNet({self})")
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("a test address")
    }

    fn net(text: &str) -> IpNet {
        let (addr, len) = text.split_once('/').expect("a test prefix has a length");
        IpNet::new(ip(addr), len.parse().expect("a test length")).expect("a valid test prefix")
    }

    #[test]
    fn a_prefix_has_a_length_within_its_family_and_no_host_bits() {
        assert_eq!(net("100.80.7.0/24").to_string(), "100.80.7.0/24");
        assert_eq!(net("0.0.0.0/0").prefix_len(), 0);
        assert_eq!(net("::/0").addr(), ip("::"));
        assert_eq!(
            IpNet::new(ip("100.80.7.0"), 33),
            Err(IpNetError::PrefixLen { got: 33, max: 32 })
        );
        assert_eq!(
            IpNet::new(ip("fd00::"), 129),
            Err(IpNetError::PrefixLen { got: 129, max: 128 })
        );
        assert_eq!(
            IpNet::new(ip("100.80.7.3"), 24),
            Err(IpNetError::HostBits {
                addr: ip("100.80.7.3"),
                prefix_len: 24
            })
        );
        assert_eq!(
            IpNet::new(ip("fd00:0:0:1001::3"), 64),
            Err(IpNetError::HostBits {
                addr: ip("fd00:0:0:1001::3"),
                prefix_len: 64
            })
        );
    }

    #[test]
    fn a_host_prefix_is_a_slash_32_or_a_slash_128() {
        let (v4, v6) = (IpNet::from(ip("192.0.2.7")), IpNet::from(ip("2001:db8::7")));
        assert_eq!((v4.prefix_len(), v6.prefix_len()), (32, 128));
        assert!(v4.is_host() && v6.is_host());
        assert!(!net("192.0.2.0/24").is_host());
        assert_eq!(IpNet::from(Ipv4Addr::new(192, 0, 2, 7)), v4);
        assert_eq!(IpNet::new(ip("192.0.2.7"), 32), Ok(v4));
        assert_eq!(format!("{v6:?}"), "IpNet(2001:db8::7/128)");
    }

    #[test]
    fn a_prefix_contains_its_addresses_and_none_of_the_other_family() {
        let mesh = net("100.80.7.0/24");
        assert!(mesh.contains(ip("100.80.7.0")) && mesh.contains(ip("100.80.7.255")));
        assert!(!mesh.contains(ip("100.80.8.0")) && !mesh.contains(ip("100.80.6.255")));
        assert!(!mesh.contains(ip("::ffff:100.80.7.3")));
        let transport = net("fd00:0:0:1001::/64");
        assert!(transport.contains(ip("fd00:0:0:1001::3")));
        assert!(!transport.contains(ip("fd00:0:0:1002::3")));
        assert!(!transport.contains(ip("100.80.7.3")));
        assert!(net("0.0.0.0/0").contains(ip("203.0.113.9")));
        assert!(!net("0.0.0.0/0").contains(ip("2001:db8::9")));
    }

    #[test]
    fn two_prefixes_overlap_when_one_lies_inside_the_other() {
        let (wide, inside, beside) = (
            net("fd00:0:0:1001::/64"),
            net("fd00:0:0:1001::3/128"),
            net("fd00:0:0:1002::/64"),
        );
        assert!(wide.overlaps(inside) && inside.overlaps(wide) && wide.overlaps(wide));
        assert!(!wide.overlaps(beside) && !inside.overlaps(beside));
        assert!(!net("100.80.7.3/32").overlaps(net("100.80.7.4/32")));
        assert!(!net("0.0.0.0/0").overlaps(net("::/0")));
    }

    #[test]
    fn prefixes_are_ordered_by_family_then_address_then_length() {
        let mut nets = [
            net("fd00::/48"),
            net("100.80.7.0/24"),
            net("fd00::/16"),
            net("100.80.7.0/25"),
            net("100.80.6.0/24"),
        ];
        nets.sort_unstable();
        let texts: Vec<String> = nets.iter().map(ToString::to_string).collect();
        assert_eq!(
            texts,
            [
                "100.80.6.0/24",
                "100.80.7.0/24",
                "100.80.7.0/25",
                "fd00::/16",
                "fd00::/48"
            ]
        );
    }

    #[test]
    fn the_prefixes_of_the_address_plan_convert_as_they_are() {
        let mesh4: Mesh4 = "100.80.7.0/24".parse().expect("the example prefix");
        assert_eq!(IpNet::from(mesh4), net("100.80.7.0/24"));
        let plan = hopak_proto::AddressPlan::new(mesh4, &hopak_proto::MeshId::from_bytes([7; 32]));
        let ula = IpNet::from(plan.ula().prefix());
        assert_eq!(ula.prefix_len(), 48);
        assert_eq!(IpNet::new(ula.addr(), 48), Ok(ula));
        let app = IpNet::from(plan.ula().app_prefix());
        assert_eq!(IpNet::new(app.addr(), 64), Ok(app));
        assert!(ula.overlaps(app));
    }

    /// Any address with any length its family allows.
    fn any_addr_and_len() -> impl Strategy<Value = (IpAddr, u8)> {
        prop_oneof![
            (any::<u32>(), 0..=V4_BITS).prop_map(|(bits, len)| (IpAddr::V4(Ipv4Addr::from(bits)), len)),
            (any::<u128>(), 0..=V6_BITS).prop_map(|(bits, len)| (IpAddr::V6(Ipv6Addr::from(bits)), len)),
        ]
    }

    /// The prefix of this length that holds the address, built without the type under test.
    fn masked(addr: IpAddr, len: u8) -> IpAddr {
        match addr {
            IpAddr::V4(addr) => {
                let keep = (0..32)
                    .filter(|bit| *bit < u32::from(len))
                    .fold(0_u32, |mask, bit| mask | (1 << (31 - bit)));
                IpAddr::V4(Ipv4Addr::from(u32::from(addr) & keep))
            }
            IpAddr::V6(addr) => {
                let keep = (0..128)
                    .filter(|bit| *bit < u32::from(len))
                    .fold(0_u128, |mask, bit| mask | (1 << (127 - bit)));
                IpAddr::V6(Ipv6Addr::from(u128::from(addr) & keep))
            }
        }
    }

    proptest! {
        #[test]
        fn a_prefix_is_accepted_exactly_when_no_bit_is_set_past_its_length(
            (addr, len) in any_addr_and_len(),
        ) {
            let network = masked(addr, len);
            let net = IpNet::new(network, len);
            prop_assert!(net.is_ok(), "{:?}", net);
            match IpNet::new(addr, len) {
                Ok(same) => {
                    prop_assert_eq!(addr, network);
                    prop_assert_eq!(Ok(same), net);
                }
                Err(error) => {
                    prop_assert_ne!(addr, network);
                    prop_assert_eq!(error, IpNetError::HostBits { addr, prefix_len: len });
                }
            }
            // A length past the family's bits is refused whatever the address.
            let max = if addr.is_ipv4() { V4_BITS } else { V6_BITS };
            let beyond = max + 1 + len % 100;
            prop_assert_eq!(IpNet::new(network, beyond), Err(IpNetError::PrefixLen { got: beyond, max }));
        }

        #[test]
        fn a_prefix_holds_exactly_the_addresses_that_share_its_leading_bits(
            (addr, len) in any_addr_and_len(),
            (other, other_len) in any_addr_and_len(),
        ) {
            let net = IpNet::new(masked(addr, len), len).expect("no host bits are left");
            prop_assert!(net.contains(addr), "{} in {}", addr, net);
            prop_assert_eq!(net.addr(), masked(addr, len));
            prop_assert_eq!(net.prefix_len(), len);
            let same_family = addr.is_ipv4() == other.is_ipv4();
            prop_assert_eq!(net.contains(other), same_family && masked(other, len) == net.addr());
            // Two prefixes share an address exactly when the shorter one holds the other's network.
            let second = IpNet::new(masked(other, other_len), other_len).expect("no host bits are left");
            let (short, long) = if len <= other_len { (net, second) } else { (second, net) };
            prop_assert_eq!(net.overlaps(second), short.contains(long.addr()));
            prop_assert_eq!(net.overlaps(second), second.overlaps(net));
            prop_assert!(net.overlaps(net));
            // A host prefix is its address and nothing else.
            let host = IpNet::host(other);
            prop_assert!(host.is_host() && host.contains(other));
            prop_assert_eq!(host.overlaps(IpNet::host(addr)), other == addr);
            prop_assert_eq!(net.overlaps(host), net.contains(other));
        }
    }
}
