//! The internet exit's blocked list (DESIGN.md sections 8.3, 9.1 and 9.4, row 138): the IPv4 destinations
//! a gateway never forwards to for an exit spoke, and the one place that list is written.
//!
//! The host adapter writes it into the forward chain's exit accept as `ip daddr != { … }`, and the command
//! line checks each `--dns` address against it before the passphrase is asked for, so that a profile never
//! names a resolver the gateway would refuse. Which spokes are exit spokes is [`Netmap::exits`].
//!
//! [`Netmap::exits`]: crate::Netmap::exits

use std::net::Ipv4Addr;

/// The bits of an IPv4 address.
const V4_BITS: u8 = 32;

/// The IPv4 prefixes an exit spoke may not reach through its gateway, each as a network address and a
/// length in bits, in rising order and disjoint (DESIGN.md section 8.3, row 138).
///
/// | Prefix | What it holds |
/// |---|---|
/// | 0.0.0.0/8 | "this network" |
/// | 10.0.0.0/8 | private (RFC 1918) |
/// | 100.64.0.0/10 | the shared space of carrier-grade NAT, the mesh among it |
/// | 127.0.0.0/8 | loopback |
/// | 169.254.0.0/16 | link-local |
/// | 172.16.0.0/12 | private (RFC 1918) |
/// | 192.0.0.0/24 | IETF protocol assignments |
/// | 192.168.0.0/16 | private (RFC 1918) |
/// | 198.18.0.0/15 | benchmarking |
/// | 224.0.0.0/3 | multicast, the reserved 240.0.0.0/4 and the limited broadcast |
///
/// The hub's LAN is in it when it is private, as it is at home, with the home router and any resolver on
/// it. The three documentation /24s (192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24) are not: no network
/// routes them, and the rigs and tests need a far side and a resolver there, since the repository uses no
/// other public addresses.
///
/// The list holds private and special ranges only, so what it leaves out stays in reach of an exit spoke,
/// as of a host on the LAN: the home router's public address and what the router serves there, the LAN
/// hosts behind its port forwards through its NAT loopback, and a public prefix connected to the hub. That
/// is a known limit of this version (DESIGN.md row 138, ISSUES #82).
pub const EXIT_BLOCKED_V4: [(Ipv4Addr, u8); 10] = [
    (Ipv4Addr::UNSPECIFIED, 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(224, 0, 0, 0), 3),
];

/// Whether a gateway forwards IPv4 from an exit spoke to `addr`: true unless the address lies in
/// [`EXIT_BLOCKED_V4`].
///
/// It is the test the command line puts each `--dns` address to (DESIGN.md section 9.1). It says nothing
/// of the mesh, whose addresses are blocked here and reached under the policy (section 8.1).
///
/// # Example
///
/// ```
/// use std::net::Ipv4Addr;
///
/// use wgmesh_core::exit_forwards_to;
///
/// // A public resolver, here in a documentation range, is forwarded to.
/// assert!(exit_forwards_to(Ipv4Addr::new(198, 51, 100, 53)));
/// // A resolver on the home LAN is not: it would leave the device without names.
/// assert!(!exit_forwards_to(Ipv4Addr::new(192, 168, 1, 1)));
/// ```
pub fn exit_forwards_to(addr: Ipv4Addr) -> bool {
    !EXIT_BLOCKED_V4
        .iter()
        .any(|(network, prefix_len)| holds(*network, *prefix_len, addr))
}

/// Whether the prefix of `prefix_len` bits at `network` holds `addr`. A length above 32 is taken as 32.
fn holds(network: Ipv4Addr, prefix_len: u8, addr: Ipv4Addr) -> bool {
    let host_bits = u32::from(V4_BITS.saturating_sub(prefix_len));
    let mask = u32::MAX.checked_shl(host_bits).unwrap_or(0);
    u32::from(addr) & mask == u32::from(network) & mask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_holds_the_addresses_that_share_its_leading_bits() {
        let shared = Ipv4Addr::new(100, 64, 0, 0);
        assert!(holds(shared, 10, Ipv4Addr::new(100, 127, 255, 255)));
        assert!(!holds(shared, 10, Ipv4Addr::new(100, 128, 0, 0)));
        assert!(!holds(shared, 10, Ipv4Addr::new(100, 63, 255, 255)));
        // A /0 holds every address, and a /32 one.
        assert!(holds(Ipv4Addr::UNSPECIFIED, 0, Ipv4Addr::BROADCAST));
        let one = Ipv4Addr::new(192, 0, 2, 7);
        assert!(holds(one, 32, one) && !holds(one, 32, Ipv4Addr::new(192, 0, 2, 8)));
        assert!(holds(one, 40, one) && !holds(one, 40, Ipv4Addr::new(192, 0, 2, 8)));
    }
}
