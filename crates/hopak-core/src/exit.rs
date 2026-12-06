//! The internet exit's blocked list (DESIGN.md sections 8.3, 9.1 and 9.4, row 138): the IPv4 destinations
//! a gateway never forwards to for an exit spoke, and the one place that list is written.
//!
//! The host adapter writes it into the forward chain's exit accept as `ip daddr != { … }`, and the command
//! line checks each `--dns` address against it before the passphrase is asked for, so that a profile never
//! names a resolver the gateway would refuse. Which spokes are exit spokes is [`Netmap::exits`].
//!
//! [`Netmap::exits`]: crate::Netmap::exits

use std::net::{Ipv4Addr, Ipv6Addr};

/// The bits of an IPv4 address.
const V4_BITS: u8 = 32;
/// The bits of an IPv6 address.
const V6_BITS: u8 = 128;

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
/// use hopak_core::exit_forwards_to;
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

/// The IPv6 prefixes an exit node never forwards to for an exit client (DESIGN.md section 5.10, row 166):
/// unspecified, loopback, IPv4-mapped, NAT64 (`64:ff9b::/96` and `64:ff9b:1::/48`), discard-only, 6to4
/// (`2002::/16`), unique local (including Hopak's ULA), link-local, and multicast, in rising order and
/// disjoint. Blocking NAT64 and 6to4 prevents IPv6 exit clients from reaching RFC 1918 or link-local IPv4
/// hosts through upstream translation gateways.
pub const EXIT_BLOCKED_V6: [(Ipv6Addr, u8); 10] = [
    (Ipv6Addr::UNSPECIFIED, 128),
    (Ipv6Addr::LOCALHOST, 128),
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0xFFFF, 0, 0), 96),
    (Ipv6Addr::new(0x0064, 0xFF9B, 0, 0, 0, 0, 0, 0), 96),
    (Ipv6Addr::new(0x0064, 0xFF9B, 1, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0xFC00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xFF00, 0, 0, 0, 0, 0, 0, 0), 8),
];

/// Whether an exit node forwards IPv6 traffic to `addr`: true unless the address lies in
/// [`EXIT_BLOCKED_V6`].
pub fn exit_forwards_to_v6(addr: Ipv6Addr) -> bool {
    !EXIT_BLOCKED_V6
        .iter()
        .any(|(network, prefix_len)| holds_v6(*network, *prefix_len, addr))
}

/// Whether the prefix of `prefix_len` bits at `network` holds `addr`. A length above 32 is taken as 32.
fn holds(network: Ipv4Addr, prefix_len: u8, addr: Ipv4Addr) -> bool {
    let host_bits = u32::from(V4_BITS.saturating_sub(prefix_len));
    let mask = u32::MAX.checked_shl(host_bits).unwrap_or(0);
    u32::from(addr) & mask == u32::from(network) & mask
}

/// Whether the IPv6 prefix of `prefix_len` bits at `network` holds `addr`.
fn holds_v6(network: Ipv6Addr, prefix_len: u8, addr: Ipv6Addr) -> bool {
    let host_bits = u32::from(V6_BITS.saturating_sub(prefix_len));
    let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
    u128::from(addr) & mask == u128::from(network) & mask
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

    #[test]
    fn exit_v6_blocks_special_and_allows_global_unicast() {
        assert!(!exit_forwards_to_v6(Ipv6Addr::LOCALHOST));
        assert!(!exit_forwards_to_v6(Ipv6Addr::UNSPECIFIED));
        assert!(!exit_forwards_to_v6("fd5e:1c2b:3a49::1".parse().unwrap()));
        assert!(!exit_forwards_to_v6("fe80::1".parse().unwrap()));
        assert!(!exit_forwards_to_v6("ff02::1".parse().unwrap()));
        assert!(!exit_forwards_to_v6("::ffff:192.0.2.1".parse().unwrap()));
        assert!(!exit_forwards_to_v6("64:ff9b::192.168.1.1".parse().unwrap()));
        assert!(!exit_forwards_to_v6("64:ff9b:1::10.0.0.1".parse().unwrap()));
        assert!(!exit_forwards_to_v6("2002:c0a8:0101::1".parse().unwrap()));
        assert!(exit_forwards_to_v6("2001:db8::1".parse().unwrap()));
    }
}
