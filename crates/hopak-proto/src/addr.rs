//! The address plan (DESIGN.md sections 7.1 and 7.2): every address of a node follows from its node id, the
//! mesh IPv4 prefix and the mesh id. Nothing allocates addresses and nothing stores them.
//!
//! | Address | Form | Function |
//! |---|---|---|
//! | App IPv4 | `mesh4` base + N | [`Mesh4::app`] |
//! | App IPv6 | `ula::N` in subnet 0 | [`Ula::app`] |
//! | Transport, per relay R | `ula:(0x1000+R)::N` | [`Ula::transport`], in [`Ula::transport_prefix`] |
//! | Engine DNS sentinel | `ula:ffff::53` | [`Ula::dns_sentinel`] |

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::AddressError;
use crate::hash::sha256_prefix;
use crate::ids::{MeshId, NodeId};

/// The highest node id a relay may have (DESIGN.md section 7.1): its transport subnet is `0x1000` plus the
/// id, and 4095 keeps every transport subnet below `0x2000`, clear of the sentinel subnet `0xFFFF`.
pub const MAX_RELAY_ID: NodeId = match NodeId::new(4095) {
    Some(id) => id,
    None => NodeId::MAX,
};

/// The first byte of a locally assigned unique local address, `fd00::/8` (RFC 4193).
const ULA_FIRST_BYTE: u8 = 0xFD;
/// The first transport subnet; relay R owns subnet `0x1000 + R` of the ULA prefix.
const TRANSPORT_SUBNET_BASE: u16 = 0x1000;
/// The subnet of the engine's DNS sentinel.
const SENTINEL_SUBNET: u16 = 0xFFFF;
/// The interface id of the engine's DNS sentinel, `::53`.
const SENTINEL_HOST: u16 = 0x53;
/// 100.64.0.0, the base of the shared address space of RFC 6598.
const SHARED_SPACE: u32 = 0x6440_0000;
/// The /10 mask of that space.
const SHARED_SPACE_MASK: u32 = 0xFFC0_0000;

/// The mesh IPv4 prefix, `mesh4` in the roster parameters (DESIGN.md section 7.1): a /24 by default and a
/// /16 at the widest, inside 100.64.0.0/10, with no host bits set.
///
/// Its size is the number of node ids the mesh can issue over its lifetime, since ids are never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mesh4 {
    network: Ipv4Addr,
    prefix_len: u8,
    max_node_id: NodeId,
}

impl Mesh4 {
    /// The shortest prefix a mesh may have.
    pub const MIN_PREFIX_LEN: u8 = 16;
    /// The longest prefix a mesh may have, and the default.
    pub const MAX_PREFIX_LEN: u8 = 24;

    /// Checks a prefix: its length, that no host bit is set, and that it lies inside 100.64.0.0/10.
    pub fn new(network: Ipv4Addr, prefix_len: u8) -> Result<Self, AddressError> {
        let wrong_len = AddressError::PrefixLen { got: prefix_len };
        if !(Self::MIN_PREFIX_LEN..=Self::MAX_PREFIX_LEN).contains(&prefix_len) {
            return Err(wrong_len);
        }
        // A /16 has 16 host bits and every further prefix bit takes one away. The highest host number is one
        // below the address with every host bit set, which is the broadcast address.
        let host_mask = u16::MAX >> (prefix_len - Self::MIN_PREFIX_LEN);
        let max_node_id = host_mask.checked_sub(1).and_then(NodeId::new).ok_or(wrong_len)?;
        let bits = u32::from(network);
        if bits & u32::from(host_mask) != 0 {
            return Err(AddressError::HostBits { network, prefix_len });
        }
        if bits & SHARED_SPACE_MASK != SHARED_SPACE {
            return Err(AddressError::OutsideSharedSpace { network, prefix_len });
        }
        Ok(Self {
            network,
            prefix_len,
            max_node_id,
        })
    }

    /// The first address of the prefix.
    #[inline]
    pub const fn network(self) -> Ipv4Addr {
        self.network
    }

    /// The prefix length in bits.
    #[inline]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// The highest node id that has an IPv4 address: the last host number of the prefix, 254 for a /24 and
    /// 65534 for a /16. An id above it is never issued.
    #[inline]
    pub const fn max_node_id(self) -> NodeId {
        self.max_node_id
    }

    /// The app IPv4 address of a node: the prefix base plus the node id.
    pub fn app(self, node: NodeId) -> Result<Ipv4Addr, AddressError> {
        if node > self.max_node_id {
            return Err(AddressError::NoIpv4 {
                node,
                prefix_len: self.prefix_len,
                max: self.max_node_id,
            });
        }
        // The host bits of the base are zero and the id fits in them, so this is base + id.
        Ok(Ipv4Addr::from(u32::from(self.network) | u32::from(node)))
    }

    /// Whether an address lies inside the prefix.
    pub fn contains(self, addr: Ipv4Addr) -> bool {
        // The highest id is the host mask less one, and it is even: setting its lowest bit gives the mask.
        let host_mask = u32::from(self.max_node_id.get()) | 1;
        u32::from(addr) & !host_mask == u32::from(self.network)
    }
}

impl FromStr for Mesh4 {
    type Err = AddressError;

    /// Reads the text of the roster parameter, for example `100.80.7.0/24`. Only the form that `Display`
    /// writes is accepted.
    fn from_str(text: &str) -> Result<Self, AddressError> {
        let (network, prefix_len) = text.split_once('/').ok_or(AddressError::Syntax)?;
        // Every valid length has two digits, and `u8::from_str` alone would also take a sign.
        if prefix_len.len() != 2 || !prefix_len.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(AddressError::Syntax);
        }
        let network = network.parse().map_err(|_syntax| AddressError::Syntax)?;
        let prefix_len = prefix_len.parse().map_err(|_syntax| AddressError::Syntax)?;
        Self::new(network, prefix_len)
    }
}

impl fmt::Display for Mesh4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// An IPv6 prefix of the address plan: the ULA /48, or one of its /64 subnets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Prefix {
    network: Ipv6Addr,
    prefix_len: u8,
}

impl Ipv6Prefix {
    /// The first address of the prefix.
    #[inline]
    pub const fn network(self) -> Ipv6Addr {
        self.network
    }

    /// The prefix length in bits.
    #[inline]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// Whether an address lies inside the prefix.
    pub fn contains(self, addr: Ipv6Addr) -> bool {
        let host_bits = 128_u32.saturating_sub(u32::from(self.prefix_len));
        let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
        u128::from(addr) & mask == u128::from(self.network)
    }
}

impl fmt::Display for Ipv6Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// The mesh's IPv6 prefix: the ULA /48 `fdXX:XXXX:XXXX::/48` whose 40-bit global id is the first 40 bits of
/// SHA-256 over the mesh id (DESIGN.md section 7.1).
///
/// A node's IPv6 addresses need only this and its node id, so a newcomer knows them from its join token,
/// before it has a roster.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ula {
    /// The first three 16-bit groups of every address in the prefix.
    groups: [u16; 3],
}

impl Ula {
    /// Derives the prefix of a mesh.
    pub fn from_mesh_id(mesh_id: &MeshId) -> Self {
        Self::from_global_id(sha256_prefix(&[mesh_id.as_bytes()]))
    }

    /// The prefix with this 40-bit global id.
    const fn from_global_id([id0, id1, id2, id3, id4]: [u8; 5]) -> Self {
        let [first, second, third] = [[ULA_FIRST_BYTE, id0], [id1, id2], [id3, id4]];
        Self {
            groups: [
                u16::from_be_bytes(first),
                u16::from_be_bytes(second),
                u16::from_be_bytes(third),
            ],
        }
    }

    /// The address with this subnet and this last group.
    const fn addr(self, subnet: u16, host: u16) -> Ipv6Addr {
        let [a, b, c] = self.groups;
        Ipv6Addr::new(a, b, c, subnet, 0, 0, 0, host)
    }

    /// The /48 that holds every IPv6 address of the mesh.
    pub const fn prefix(self) -> Ipv6Prefix {
        Ipv6Prefix {
            network: self.addr(0, 0),
            prefix_len: 48,
        }
    }

    /// Subnet 0, the /64 that holds the app addresses.
    pub const fn app_prefix(self) -> Ipv6Prefix {
        Ipv6Prefix {
            network: self.addr(0, 0),
            prefix_len: 64,
        }
    }

    /// The app IPv6 address of a node: `ula::N`.
    pub const fn app(self, node: NodeId) -> Ipv6Addr {
        self.addr(0, node.get())
    }

    /// The transport prefix a relay owns: the /64 with subnet `0x1000` plus the relay's node id.
    pub fn transport_prefix(self, relay: NodeId) -> Result<Ipv6Prefix, AddressError> {
        Ok(Ipv6Prefix {
            network: self.addr(transport_subnet(relay)?, 0),
            prefix_len: 64,
        })
    }

    /// A node's transport address in a relay's prefix: `ula:(0x1000+R)::N`. It is used only as a WireGuard
    /// endpoint.
    pub fn transport(self, relay: NodeId, node: NodeId) -> Result<Ipv6Addr, AddressError> {
        Ok(self.addr(transport_subnet(relay)?, node.get()))
    }

    /// The address at which the iOS engine answers DNS: `ula:ffff::53`.
    pub const fn dns_sentinel(self) -> Ipv6Addr {
        self.addr(SENTINEL_SUBNET, SENTINEL_HOST)
    }
}

impl fmt::Display for Ula {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.prefix().fmt(f)
    }
}

impl fmt::Debug for Ula {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ula({self})")
    }
}

/// The subnet number of a relay's transport prefix.
fn transport_subnet(relay: NodeId) -> Result<u16, AddressError> {
    if relay > MAX_RELAY_ID {
        return Err(AddressError::RelayId { relay });
    }
    // The id is below 0x1000, so this is 0x1000 + id.
    Ok(TRANSPORT_SUBNET_BASE | relay.get())
}

/// The address plan of one mesh: its IPv4 prefix from the roster and its ULA prefix from the mesh id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddressPlan {
    mesh4: Mesh4,
    ula: Ula,
}

impl AddressPlan {
    /// The plan of the mesh with this IPv4 prefix and this id.
    pub fn new(mesh4: Mesh4, mesh_id: &MeshId) -> Self {
        Self {
            mesh4,
            ula: Ula::from_mesh_id(mesh_id),
        }
    }

    /// The mesh IPv4 prefix.
    #[inline]
    pub const fn mesh4(self) -> Mesh4 {
        self.mesh4
    }

    /// The mesh IPv6 prefix.
    #[inline]
    pub const fn ula(self) -> Ula {
        self.ula
    }

    /// The two app addresses of a node or spoke, which are its allowed addresses on every other node
    /// (DESIGN.md section 7.2).
    pub fn app(self, node: NodeId) -> Result<(Ipv4Addr, Ipv6Addr), AddressError> {
        Ok((self.mesh4.app(node)?, self.ula.app(node)))
    }

    /// Whether an address lies inside the mesh IPv4 prefix or the ULA /48. A candidate endpoint for which
    /// this holds is dropped, which is the design's only loop protection (DESIGN.md section 6.2). An
    /// IPv4-mapped IPv6 address is judged as the IPv4 address it stands for.
    pub fn contains(self, addr: IpAddr) -> bool {
        match addr.to_canonical() {
            IpAddr::V4(addr) => self.mesh4.contains(addr),
            IpAddr::V6(addr) => self.ula.prefix().contains(addr),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The prefixes of the examples in DESIGN.md section 7.1: `100.80.7.0/24` and `fd5e:1c2b:3a49::/48`.
    fn example() -> AddressPlan {
        let mesh4 = Mesh4::new(Ipv4Addr::new(100, 80, 7, 0), 24).expect("the example prefix is valid");
        AddressPlan {
            mesh4,
            ula: Ula::from_global_id([0x5E, 0x1C, 0x2B, 0x3A, 0x49]),
        }
    }

    fn node(id: u16) -> NodeId {
        NodeId::new(id).expect("a test node id")
    }

    fn v6(text: &str) -> Ipv6Addr {
        text.parse().expect("a test address")
    }

    #[test]
    fn the_example_prefixes_are_written_as_the_design_writes_them() {
        let plan = example();
        assert_eq!(plan.mesh4().to_string(), "100.80.7.0/24");
        assert_eq!(plan.ula().to_string(), "fd5e:1c2b:3a49::/48");
        assert_eq!(plan.ula().prefix().to_string(), "fd5e:1c2b:3a49::/48");
        assert_eq!(format!("{:?}", plan.ula()), "Ula(fd5e:1c2b:3a49::/48)");
    }

    #[test]
    fn node_3_has_the_app_addresses_of_the_design_table() {
        let plan = example();
        assert_eq!(plan.mesh4().app(node(3)), Ok(Ipv4Addr::new(100, 80, 7, 3)));
        assert_eq!(plan.ula().app(node(3)), v6("fd5e:1c2b:3a49::3"));
        assert_eq!(
            plan.app(node(3)),
            Ok((Ipv4Addr::new(100, 80, 7, 3), v6("fd5e:1c2b:3a49::3")))
        );
    }

    #[test]
    fn node_3_behind_relay_1_has_the_transport_address_of_the_design_table() {
        let ula = example().ula();
        assert_eq!(ula.transport(node(1), node(3)), Ok(v6("fd5e:1c2b:3a49:1001::3")));
        let prefix = ula
            .transport_prefix(node(1))
            .expect("relay 1 has a transport prefix");
        assert_eq!(prefix.to_string(), "fd5e:1c2b:3a49:1001::/64");
        assert!(prefix.contains(v6("fd5e:1c2b:3a49:1001::3")), "{prefix}");
        assert!(!prefix.contains(v6("fd5e:1c2b:3a49:1002::3")), "{prefix}");
    }

    #[test]
    fn the_dns_sentinel_is_the_address_of_the_design_table() {
        assert_eq!(example().ula().dns_sentinel(), v6("fd5e:1c2b:3a49:ffff::53"));
    }

    #[test]
    fn spoke_20_has_the_addresses_of_the_spoke_configuration_example() {
        // DESIGN.md sections 7.3 and 9.1: `100.80.7.20/32` and `fd5e:1c2b:3a49::14/128`.
        let plan = example();
        assert_eq!(
            plan.app(node(20)),
            Ok((Ipv4Addr::new(100, 80, 7, 20), v6("fd5e:1c2b:3a49::14")))
        );
        assert_eq!(plan.ula().app_prefix().to_string(), "fd5e:1c2b:3a49::/64");
    }

    #[test]
    fn a_slash_24_holds_254_node_ids_and_a_slash_16_holds_65534() {
        let plan = example();
        assert_eq!(plan.mesh4().max_node_id(), node(254));
        assert_eq!(plan.mesh4().app(node(254)), Ok(Ipv4Addr::new(100, 80, 7, 254)));
        assert_eq!(
            plan.mesh4().app(node(255)),
            Err(AddressError::NoIpv4 {
                node: node(255),
                prefix_len: 24,
                max: node(254)
            })
        );
        // The IPv6 address needs no IPv4 prefix, so it exists for every id.
        assert_eq!(plan.ula().app(node(255)), v6("fd5e:1c2b:3a49::ff"));

        let wide = Mesh4::new(Ipv4Addr::new(100, 80, 0, 0), 16).expect("a /16 is valid");
        assert_eq!(wide.max_node_id(), NodeId::MAX);
        assert_eq!(wide.app(NodeId::MAX), Ok(Ipv4Addr::new(100, 80, 255, 254)));
        assert_eq!(wide.app(node(256)), Ok(Ipv4Addr::new(100, 80, 1, 0)));
    }

    #[test]
    fn every_prefix_length_bounds_the_node_ids_by_its_host_numbers() {
        for (prefix_len, max) in [(16, 65_534), (17, 32_766), (20, 4094), (23, 510), (24, 254)] {
            let mesh4 = Mesh4::new(Ipv4Addr::new(100, 64, 0, 0), prefix_len).expect("a valid prefix");
            assert_eq!(mesh4.max_node_id(), node(max), "/{prefix_len}");
            assert!(mesh4.app(node(max)).is_ok(), "/{prefix_len}");
            if let Some(above) = NodeId::new(max + 1) {
                assert!(
                    matches!(mesh4.app(above), Err(AddressError::NoIpv4 { .. })),
                    "/{prefix_len}"
                );
            }
        }
    }

    #[test]
    fn a_relay_id_above_4095_has_no_transport_prefix() {
        let ula = example().ula();
        assert_eq!(MAX_RELAY_ID, node(4095));
        assert_eq!(
            ula.transport(node(4095), node(3)),
            Ok(v6("fd5e:1c2b:3a49:1fff::3"))
        );
        assert_eq!(
            ula.transport(node(4096), node(3)),
            Err(AddressError::RelayId { relay: node(4096) })
        );
        assert_eq!(
            ula.transport_prefix(node(4096)),
            Err(AddressError::RelayId { relay: node(4096) })
        );
        // The node behind the relay may have any id.
        assert_eq!(
            ula.transport(node(1), NodeId::MAX),
            Ok(v6("fd5e:1c2b:3a49:1001::fffe"))
        );
    }

    #[test]
    fn no_transport_subnet_reaches_the_sentinel_subnet() {
        let ula = example().ula();
        let last = ula
            .transport_prefix(MAX_RELAY_ID)
            .expect("the last relay id has a prefix");
        assert!(!last.contains(ula.dns_sentinel()), "{last}");
        assert!(!ula.app_prefix().contains(ula.dns_sentinel()));
        assert!(ula.prefix().contains(ula.dns_sentinel()));
    }

    #[test]
    fn the_plan_contains_its_own_addresses_and_nothing_around_them() {
        let plan = example();
        for inside in [
            "100.80.7.0",
            "100.80.7.3",
            "100.80.7.255",
            "fd5e:1c2b:3a49::3",
            "fd5e:1c2b:3a49:1001::3",
        ] {
            assert!(plan.contains(inside.parse().expect("a test address")), "{inside}");
        }
        for outside in [
            "100.80.6.255",
            "100.80.8.0",
            "192.0.2.1",
            "fd5e:1c2b:3a4a::3",
            "2001:db8::1",
        ] {
            assert!(
                !plan.contains(outside.parse().expect("a test address")),
                "{outside}"
            );
        }
        // An IPv4-mapped form of a mesh address is still a mesh address.
        assert!(plan.contains("::ffff:100.80.7.3".parse().expect("a test address")));
        assert!(!plan.contains("::ffff:192.0.2.1".parse().expect("a test address")));
    }
}
