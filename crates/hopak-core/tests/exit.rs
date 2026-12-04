//! The internet exit's blocked list through the public interface (DESIGN.md section 8.3, row 138): the
//! constant as the design writes it, examples on both sides of the rule, and a property against an oracle
//! built from the standard library's own address classes, which draws addresses on both sides of every
//! range's boundary.
//!
//! Private, shared, loopback and other special addresses appear here as the subject of the rule. The
//! examples that are forwarded come from the documentation ranges, apart from three addresses just outside
//! the shared space and a private range, which stand for no host.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "workspace member integration test"
)]

use std::net::{IpAddr, Ipv4Addr};

use hopak_core::{EXIT_BLOCKED_V4, IpNet, exit_forwards_to};
use proptest::prelude::*;

fn addr(text: &str) -> Ipv4Addr {
    text.parse().expect("a test address")
}

/// The constant's prefixes, each checked as a prefix with no host bits.
fn blocked() -> Vec<IpNet> {
    EXIT_BLOCKED_V4
        .iter()
        .map(|(network, len)| IpNet::new(IpAddr::V4(*network), *len).expect("a prefix without host bits"))
        .collect()
}

#[test]
fn the_blocked_list_is_the_one_of_design_section_8_3_in_rising_order() {
    // The host filter writes these prefixes in this order into the forward chain, as `nft list` prints a
    // set, so the text is pinned here as DESIGN.md section 8.3 and row 138 write it.
    let texts: Vec<String> = blocked().iter().map(ToString::to_string).collect();
    assert_eq!(
        texts,
        [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "224.0.0.0/3"
        ]
    );
}

#[test]
fn the_blocked_prefixes_are_sorted_and_disjoint() {
    let nets = blocked();
    assert!(nets.is_sorted(), "{nets:?}");
    for (index, net) in nets.iter().enumerate() {
        for other in &nets[index + 1..] {
            assert!(!net.overlaps(*other), "{net} and {other}");
        }
    }
}

#[test]
fn the_gateway_blocks_private_shared_and_special_destinations() {
    for blocked in [
        // Private: the home LAN with its router and resolver.
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        // The shared space of carrier-grade NAT, and the mesh within it.
        "100.64.0.0",
        "100.100.0.9",
        "100.127.255.255",
        "100.80.7.1",
        // This network, loopback and link-local.
        "0.0.0.0",
        "0.255.255.255",
        "127.0.0.1",
        "169.254.1.1",
        // IETF protocol assignments and benchmarking.
        "192.0.0.8",
        "198.18.0.9",
        "198.19.255.255",
        // Multicast, the reserved range and the limited broadcast.
        "224.0.0.251",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        assert!(!exit_forwards_to(addr(blocked)), "{blocked}");
    }
}

#[test]
fn the_gateway_forwards_to_the_documentation_ranges_and_just_past_a_blocked_range() {
    for forwarded in [
        // The documentation /24s, where the rigs put their far side and their resolver.
        "192.0.2.53",
        "198.51.100.53",
        "203.0.113.80",
        "192.0.2.0",
        "203.0.113.255",
        // Just outside the shared space and a private range; the property below tries every boundary.
        "100.63.255.255",
        "100.128.0.0",
        "172.32.0.1",
    ] {
        assert!(exit_forwards_to(addr(forwarded)), "{forwarded}");
    }
}

/// Whether an address is blocked by the ranges DESIGN.md section 8.3 names, judged with the standard
/// library's classes where it has one and with the octets where it has none (shared, the IETF block,
/// benchmarking and the reserved range are not stable in std).
fn blocked_by_oracle(addr: Ipv4Addr) -> bool {
    let [first, second, third, _] = addr.octets();
    let this_network = first == 0;
    let shared = first == 100 && second & 0xC0 == 64;
    let ietf = first == 192 && second == 0 && third == 0;
    let benchmarking = first == 198 && second & 0xFE == 18;
    let reserved = first >= 240;
    this_network
        || addr.is_private()
        || shared
        || addr.is_loopback()
        || addr.is_link_local()
        || ietf
        || benchmarking
        || addr.is_multicast()
        || reserved
        || addr.is_broadcast()
}

/// Addresses in and next to the blocked ranges: a range's network address with its host bits and the two
/// bits above them drawn at random, so that about three draws in four fall just outside the range.
fn near_a_blocked_range() -> impl Strategy<Value = Ipv4Addr> {
    (0..EXIT_BLOCKED_V4.len(), any::<u32>()).prop_map(|(index, bits)| {
        let (network, len) = EXIT_BLOCKED_V4[index];
        let free = 34_u32.saturating_sub(u32::from(len)).min(32);
        let low = u32::MAX.checked_shr(32 - free).unwrap_or(0);
        Ipv4Addr::from(u32::from(network) ^ (bits & low))
    })
}

/// Any address, or one near a blocked range, where a range that is too narrow or too wide shows.
fn any_addr() -> impl Strategy<Value = Ipv4Addr> {
    prop_oneof![any::<u32>().prop_map(Ipv4Addr::from), near_a_blocked_range()]
}

proptest! {
    #[test]
    fn an_address_is_forwarded_exactly_when_no_blocked_range_holds_it(addr in any_addr()) {
        prop_assert_eq!(exit_forwards_to(addr), !blocked_by_oracle(addr), "{}", addr);
        let held = blocked().iter().any(|net| net.contains(IpAddr::V4(addr)));
        prop_assert_eq!(exit_forwards_to(addr), !held, "{}", addr);
    }

    #[test]
    fn a_documentation_address_is_always_forwarded(net in 0..3_usize, host in any::<u8>()) {
        let [a, b, c] = [[192, 0, 2], [198, 51, 100], [203, 0, 113]][net];
        let addr = Ipv4Addr::new(a, b, c, host);
        prop_assert!(addr.is_documentation());
        prop_assert!(exit_forwards_to(addr), "{}", addr);
    }
}
