//! Candidate sanitisation through the public interface (DESIGN.md section 6.2): each rule on both sides of
//! its boundary, and the properties that hold for any address.
//!
//! The private ranges of RFC 1918 appear here as the subject of a rule; everywhere else the tests use the
//! documentation ranges, the shared space and ULA space.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use common::plan;
use hopak_core::{CandidateError, sanitise};
use hopak_proto::CandidateClass;
use proptest::prelude::*;

const CLASSES: [CandidateClass; 5] = [
    CandidateClass::Local,
    CandidateClass::Static,
    CandidateClass::Portmapped,
    CandidateClass::Global,
    CandidateClass::Reflexive,
];

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("a test endpoint")
}

fn judged(class: CandidateClass, text: &str) -> Result<SocketAddr, CandidateError> {
    sanitise(plan(), class, addr(text))
}

#[test]
fn a_public_address_passes_in_every_class_unchanged() {
    for text in [
        "192.0.2.1:51821",
        "198.51.100.200:1",
        "[2001:db8::7]:65535",
        "203.0.113.9:51820",
    ] {
        for class in CLASSES {
            assert_eq!(judged(class, text), Ok(addr(text)), "{text} as {class}");
        }
    }
}

#[test]
fn an_address_that_can_be_no_endpoint_is_dropped_in_every_class() {
    for (text, reason) in [
        ("192.0.2.1:0", CandidateError::Port),
        ("[2001:db8::7]:0", CandidateError::Port),
        ("0.0.0.0:51821", CandidateError::Unspecified),
        ("[::]:51821", CandidateError::Unspecified),
        ("127.0.0.1:51821", CandidateError::Loopback),
        ("127.255.255.254:51821", CandidateError::Loopback),
        ("[::1]:51821", CandidateError::Loopback),
        ("224.0.0.1:51821", CandidateError::Multicast),
        ("239.255.255.255:51821", CandidateError::Multicast),
        ("[ff02::1]:51821", CandidateError::Multicast),
        ("255.255.255.255:51821", CandidateError::Broadcast),
        ("169.254.0.1:51821", CandidateError::LinkLocal),
        ("169.254.255.254:51821", CandidateError::LinkLocal),
        ("[fe80::1]:51821", CandidateError::LinkLocal),
        ("[febf::1]:51821", CandidateError::LinkLocal),
    ] {
        for class in CLASSES {
            assert_eq!(judged(class, text), Err(reason), "{text} as {class}");
        }
    }
    // The neighbours of those ranges are ordinary addresses.
    for text in [
        "126.255.255.255:51821",
        "128.0.0.1:51821",
        "223.255.255.255:51821",
        "169.253.255.255:51821",
    ] {
        assert_eq!(judged(CandidateClass::Static, text), Ok(addr(text)), "{text}");
    }
}

#[test]
fn an_address_inside_the_mesh_prefixes_is_dropped_in_every_class() {
    // The mesh IPv4 prefix, and the whole ULA /48: app addresses, transport addresses, the DNS sentinel.
    for text in [
        "100.80.7.0:51821",
        "100.80.7.3:51821",
        "100.80.7.255:51821",
        "[fd63:dcd:2966::3]:51821",
        "[fd63:dcd:2966:1001::3]:51821",
        "[fd63:dcd:2966:ffff::53]:53",
    ] {
        for class in CLASSES {
            assert_eq!(
                judged(class, text),
                Err(CandidateError::InsideMesh),
                "{text} as {class}"
            );
        }
    }
    // A relay handle is such an address, so one that arrives from the network is refused like any other.
    let handle = plan()
        .ula()
        .transport(common::node(common::HUB), common::node(common::BOX));
    let handle = SocketAddr::new(IpAddr::V6(handle.expect("the hub is a relay")), 51_821);
    assert_eq!(
        sanitise(plan(), CandidateClass::Local, handle),
        Err(CandidateError::InsideMesh)
    );
}

#[test]
fn a_private_address_is_accepted_as_a_local_candidate_only() {
    for text in [
        // RFC 1918.
        "10.0.0.1:51821",
        "10.255.255.254:51821",
        "172.16.0.1:51821",
        "172.31.255.254:51821",
        "192.168.0.1:51821",
        "192.168.255.254:51821",
        // The shared space, outside the mesh prefix.
        "100.64.0.1:51821",
        "100.80.6.255:51821",
        "100.80.8.0:51821",
        "100.127.255.254:51821",
        // Unique local addresses, outside the mesh /48.
        "[fd63:dcd:2967::3]:51821",
        "[fc00::1]:51821",
        "[fdff:ffff:ffff::1]:51821",
    ] {
        assert_eq!(judged(CandidateClass::Local, text), Ok(addr(text)), "{text}");
        for class in CLASSES
            .into_iter()
            .filter(|class| *class != CandidateClass::Local)
        {
            assert_eq!(
                judged(class, text),
                Err(CandidateError::Private { class }),
                "{text} as {class}"
            );
        }
    }
    // Just outside each private range.
    for text in [
        "9.255.255.255:51821",
        "11.0.0.0:51821",
        "172.15.255.255:51821",
        "172.32.0.0:51821",
        "192.167.255.255:51821",
        "192.169.0.0:51821",
        "100.63.255.255:51821",
        "100.128.0.0:51821",
        "[fbff::1]:51821",
        "[fe00::1]:51821",
    ] {
        assert_eq!(judged(CandidateClass::Reflexive, text), Ok(addr(text)), "{text}");
    }
}

#[test]
fn an_ipv4_mapped_address_is_judged_and_returned_as_the_ipv4_address_it_stands_for() {
    assert_eq!(
        judged(CandidateClass::Static, "[::ffff:192.0.2.1]:51821"),
        Ok(addr("192.0.2.1:51821"))
    );
    for (text, reason) in [
        ("[::ffff:127.0.0.1]:51821", CandidateError::Loopback),
        ("[::ffff:100.80.7.3]:51821", CandidateError::InsideMesh),
        ("[::ffff:169.254.0.1]:51821", CandidateError::LinkLocal),
        ("[::ffff:255.255.255.255]:51821", CandidateError::Broadcast),
        (
            "[::ffff:10.0.0.1]:51821",
            CandidateError::Private {
                class: CandidateClass::Static,
            },
        ),
    ] {
        assert_eq!(judged(CandidateClass::Static, text), Err(reason), "{text}");
    }
    assert_eq!(
        judged(CandidateClass::Local, "[::ffff:10.0.0.1]:51821"),
        Ok(addr("10.0.0.1:51821"))
    );
}

#[test]
fn the_port_is_judged_before_the_address_and_the_address_before_the_class() {
    assert_eq!(
        judged(CandidateClass::Static, "127.0.0.1:0"),
        Err(CandidateError::Port)
    );
    assert_eq!(
        judged(CandidateClass::Static, "0.0.0.0:0"),
        Err(CandidateError::Port)
    );
    // A mesh address is in the shared space, and it is refused as a mesh address, also as a local one.
    assert_eq!(
        judged(CandidateClass::Static, "100.80.7.3:51821"),
        Err(CandidateError::InsideMesh)
    );
    assert_eq!(
        judged(CandidateClass::Local, "100.80.7.3:51821"),
        Err(CandidateError::InsideMesh)
    );
}

#[test]
fn a_refusal_names_its_rule_and_no_address() {
    let private = CandidateError::Private {
        class: CandidateClass::Reflexive,
    };
    assert_eq!(
        private.to_string(),
        "the candidate is a private address in the class reflexive, and only a local one may be"
    );
    assert_eq!(
        CandidateError::InsideMesh.to_string(),
        "the candidate lies inside the mesh prefixes"
    );
    assert_eq!(CandidateError::Port.to_string(), "the candidate has port 0");
    for reason in [
        CandidateError::Unspecified,
        CandidateError::Loopback,
        CandidateError::Multicast,
        CandidateError::Broadcast,
        CandidateError::LinkLocal,
    ] {
        let text = reason.to_string();
        assert!(text.starts_with("the candidate is "), "{text}");
        assert!(!text.contains(|c: char| c.is_ascii_digit()), "{text}");
    }
}

/// Any socket address: IPv4 and IPv6 from arbitrary bits, and addresses near the rules.
fn any_addr() -> impl Strategy<Value = SocketAddr> {
    let near = prop_oneof![
        Just(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0))),
        Just(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0))),
        Just(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0))),
        Just(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0))),
        Just(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0))),
        Just(IpAddr::V6(Ipv6Addr::new(0xFD63, 0x0DCD, 0x2966, 0, 0, 0, 0, 0))),
        Just(IpAddr::V6(Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 0))),
        Just(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xFFFF, 0, 0))),
    ];
    let low = any::<u16>().prop_map(u32::from);
    // An address of a range near a rule, with arbitrary low bits.
    let near = (near, low).prop_map(|(base, low)| match base {
        IpAddr::V4(base) => IpAddr::V4(Ipv4Addr::from(u32::from(base) | low)),
        IpAddr::V6(base) => IpAddr::V6(Ipv6Addr::from(u128::from(base) | u128::from(low))),
    });
    let ip = prop_oneof![
        any::<u32>().prop_map(|bits| IpAddr::V4(Ipv4Addr::from(bits))),
        any::<u128>().prop_map(|bits| IpAddr::V6(Ipv6Addr::from(bits))),
        near,
    ];
    let port = prop_oneof![Just(0_u16), any::<u16>()];
    (ip, port).prop_map(|(ip, port)| SocketAddr::new(ip, port))
}

fn any_class() -> impl Strategy<Value = CandidateClass> {
    proptest::sample::select(CLASSES.to_vec())
}

proptest! {
    #[test]
    fn what_passes_is_an_address_a_node_may_send_to(addr in any_addr(), class in any_class()) {
        let Ok(passed) = sanitise(plan(), class, addr) else {
            return Ok(());
        };
        // It is the same address, unmapped, and it is none of the kinds the design lists.
        prop_assert_eq!(passed.ip(), addr.ip().to_canonical());
        prop_assert_eq!(passed.port(), addr.port());
        prop_assert_ne!(passed.port(), 0);
        let ip = passed.ip();
        prop_assert!(!ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast(), "{}", ip);
        prop_assert!(!plan().contains(ip), "{}", ip);
        match ip {
            IpAddr::V4(ip) => {
                prop_assert!(!ip.is_broadcast() && !ip.is_link_local(), "{}", ip);
                let private = ip.is_private() || ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]);
                prop_assert!(!private || class == CandidateClass::Local, "{} as {}", ip, class);
            }
            IpAddr::V6(ip) => {
                prop_assert!(ip.to_ipv4_mapped().is_none(), "{}", ip);
                prop_assert!(ip.segments()[0] & 0xFFC0 != 0xFE80, "{}", ip);
                let private = ip.segments()[0] & 0xFE00 == 0xFC00;
                prop_assert!(!private || class == CandidateClass::Local, "{} as {}", ip, class);
            }
        }
        // Judging it again changes nothing.
        prop_assert_eq!(sanitise(plan(), class, passed), Ok(passed));
    }

    #[test]
    fn the_class_matters_for_private_addresses_only(addr in any_addr(), class in any_class()) {
        let as_local = sanitise(plan(), CandidateClass::Local, addr);
        match sanitise(plan(), class, addr) {
            // Whatever passes in any class passes as a local candidate, as the same address.
            Ok(passed) => prop_assert_eq!(as_local, Ok(passed)),
            // What is refused for being private is exactly what passes as a local candidate only.
            Err(CandidateError::Private { class: named }) => {
                prop_assert_eq!(named, class);
                prop_assert_ne!(class, CandidateClass::Local);
                prop_assert!(as_local.is_ok(), "{:?}", as_local);
            }
            // Every other refusal is the same in every class.
            Err(reason) => prop_assert_eq!(as_local, Err(reason)),
        }
    }
}
