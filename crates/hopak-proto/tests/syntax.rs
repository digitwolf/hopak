//! The text types of the validated model (DESIGN.md section 13.2): node names, tags, DNS names and
//! endpoints, each of which has exactly one spelling.
#![expect(
    clippy::expect_used,
    clippy::panic_in_result_fn,
    reason = "workspace member integration test"
)]

mod common;

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use hopak_proto::{DnsName, Endpoint, Host, NodeName, SyntaxError, Tag};
use proptest::prelude::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn a_node_name_is_one_lower_case_dns_label() -> TestResult {
    for text in ["a", "7", "box2", "phone-stock", "x--y", "0-0", &"z".repeat(63)] {
        let name: NodeName = text.parse()?;
        assert_eq!(name.as_str(), text);
        assert_eq!(name.to_string(), text);
        assert_eq!(NodeName::try_from(text.to_owned())?, name);
        assert_eq!(String::from(name), text);
    }
    let cases = [
        (String::new(), SyntaxError::Empty),
        ("Box2".into(), SyntaxError::Character { index: 0 }),
        ("box2 ".into(), SyntaxError::Character { index: 4 }),
        ("box.2".into(), SyntaxError::Character { index: 3 }),
        ("box_2".into(), SyntaxError::Character { index: 3 }),
        ("box\n".into(), SyntaxError::Character { index: 3 }),
        ("bo\u{445}".into(), SyntaxError::Character { index: 2 }),
        ("-box".into(), SyntaxError::Hyphen),
        ("box-".into(), SyntaxError::Hyphen),
        ("z".repeat(64), SyntaxError::TooLong { len: 64, max: 63 }),
        ("z".repeat(5000), SyntaxError::TooLong { len: 5000, max: 63 }),
    ];
    for (text, error) in cases {
        assert_eq!(text.parse::<NodeName>(), Err(error), "{text:?}");
        assert_eq!(text.parse::<Tag>().map(|_| ()), Err(error), "{text:?}");
        assert_eq!(NodeName::try_from(text.clone()), Err(error), "{text:?}");
    }
    assert_eq!(NodeName::MAX_LEN, 63);
    assert_eq!(Tag::MAX_LEN, 63);
    Ok(())
}

#[test]
fn no_policy_selector_keyword_is_a_name_or_a_tag() {
    // DESIGN.md section 8.1: `*`, `tag:x`, `kind:spoke` and `kind:node` select; a name must not.
    for selector in ["*", "tag:server", "kind:spoke", "kind:node", "box2:tcp/22"] {
        assert!(selector.parse::<NodeName>().is_err(), "{selector}");
        assert!(selector.parse::<Tag>().is_err(), "{selector}");
    }
}

#[test]
fn names_order_and_look_up_as_their_text_does() -> TestResult {
    let names: BTreeSet<NodeName> = ["hub", "box2", "vps"]
        .into_iter()
        .map(str::parse)
        .collect::<Result<_, _>>()?;
    let ordered: Vec<&str> = names.iter().map(NodeName::as_str).collect();
    assert_eq!(ordered, ["box2", "hub", "vps"]);
    // A set of names is searched with a plain text, without building a name first.
    assert!(names.contains("hub") && !names.contains("Hub"));
    assert_eq!(format!("{:?}", "hub".parse::<NodeName>()?), "NodeName(\"hub\")");
    assert_eq!(format!("{:?}", "infra".parse::<Tag>()?), "Tag(\"infra\")");
    Ok(())
}

#[test]
fn a_dns_name_is_lower_case_labels_joined_by_single_dots() -> TestResult {
    for text in [
        "internal",
        "mesh.internal",
        "home.example.net",
        "a.b.c.d.e",
        "1.2.x",
        "xn--bcher-kva.example",
    ] {
        let name: DnsName = text.parse()?;
        assert_eq!(name.as_str(), text);
        assert_eq!(name.to_string(), text);
        assert_eq!(name.labels().collect::<Vec<_>>().join("."), text);
    }
    let cases = [
        ("", SyntaxError::Empty),
        (".", SyntaxError::EmptyLabel),
        ("mesh.", SyntaxError::EmptyLabel),
        (".mesh", SyntaxError::EmptyLabel),
        ("mesh..internal", SyntaxError::EmptyLabel),
        ("Mesh.internal", SyntaxError::Character { index: 0 }),
        ("mesh.Internal", SyntaxError::Character { index: 5 }),
        ("mesh.inter nal", SyntaxError::Character { index: 10 }),
        ("mesh.internal:53", SyntaxError::Character { index: 13 }),
        ("mesh-.internal", SyntaxError::Hyphen),
        ("mesh.-internal", SyntaxError::Hyphen),
        // The last part of every spelling of an IPv4 address starts with a digit.
        ("192.0.2.1", SyntaxError::NumericLabel),
        ("mesh.4", SyntaxError::NumericLabel),
        ("0x7f000001", SyntaxError::NumericLabel),
        ("017700000001", SyntaxError::NumericLabel),
        ("mesh.1nternal", SyntaxError::NumericLabel),
    ];
    for (text, error) in cases {
        assert_eq!(text.parse::<DnsName>(), Err(error), "{text:?}");
    }
    Ok(())
}

#[test]
fn a_dns_name_is_at_most_253_characters_and_a_label_63() -> TestResult {
    let label = "a".repeat(63);
    // Three labels of 63 and one of 61, with three dots: 253 characters.
    let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert_eq!(longest.len(), DnsName::MAX_LEN);
    assert_eq!(longest.parse::<DnsName>()?.labels().count(), 4);
    assert_eq!(
        format!("{longest}b").parse::<DnsName>(),
        Err(SyntaxError::TooLong { len: 254, max: 253 })
    );
    assert_eq!(
        format!("{label}a.internal").parse::<DnsName>(),
        Err(SyntaxError::TooLong { len: 64, max: 63 })
    );
    Ok(())
}

#[test]
fn an_endpoint_is_a_host_and_a_port() -> TestResult {
    let named: Endpoint = "home.example.net:51820".parse()?;
    assert!(matches!(named.host(), Host::Name(name) if name.as_str() == "home.example.net"));
    assert_eq!(named.port(), 51_820);
    assert_eq!(named.socket_addr(), None);
    assert_eq!(named.to_string(), "home.example.net:51820");

    let v4: Endpoint = "203.0.113.7:51821".parse()?;
    assert_eq!(v4.host(), &Host::Ip("203.0.113.7".parse()?));
    assert_eq!(v4.socket_addr(), Some("203.0.113.7:51821".parse()?));
    assert_eq!(v4.to_string(), "203.0.113.7:51821");

    let v6: Endpoint = "[2001:db8::7]:1".parse()?;
    assert_eq!(v6.host(), &Host::Ip("2001:db8::7".parse()?));
    assert_eq!((v6.port(), v6.to_string().as_str()), (1, "[2001:db8::7]:1"));
    assert_eq!(v6.socket_addr(), Some("[2001:db8::7]:1".parse()?));

    assert_eq!(named, "home.example.net:51820".parse()?);
    assert_ne!(named, "home.example.net:51821".parse()?);
    Ok(())
}

#[test]
fn an_endpoint_has_one_spelling() {
    let cases = [
        ("", SyntaxError::NoPort),
        ("home.example.net", SyntaxError::NoPort),
        ("203.0.113.7", SyntaxError::NoPort),
        ("[2001:db8::7]", SyntaxError::NoPort),
        ("[2001:db8::7]51820", SyntaxError::NoPort),
        ("[2001:db8::7:51820", SyntaxError::NoPort),
        ("home.example.net:", SyntaxError::Port),
        ("home.example.net:0", SyntaxError::Port),
        ("home.example.net:00", SyntaxError::Port),
        ("home.example.net:01", SyntaxError::Port),
        ("home.example.net:65536", SyntaxError::Port),
        ("home.example.net:-1", SyntaxError::Port),
        ("home.example.net:+1", SyntaxError::Port),
        ("home.example.net: 1", SyntaxError::Port),
        ("home.example.net:1 ", SyntaxError::Port),
        ("home.example.net:٣", SyntaxError::Port),
        ("[2001:db8::7]:", SyntaxError::Port),
        (":51820", SyntaxError::Empty),
        (" home.example.net:51820", SyntaxError::Character { index: 0 }),
        ("home.example.net :51820", SyntaxError::Character { index: 16 }),
        ("HOME.example.net:51820", SyntaxError::Character { index: 0 }),
        ("user@home.example.net:51820", SyntaxError::Character { index: 4 }),
        ("2001:db8::7:51820", SyntaxError::Character { index: 4 }),
        ("home.example.net.:51820", SyntaxError::EmptyLabel),
        ("203.0.113.007:51820", SyntaxError::Address),
        ("203.0.113.256:51820", SyntaxError::Address),
        ("203.0.113:51820", SyntaxError::Address),
        ("203.0.113.7.1:51820", SyntaxError::Address),
        ("3405803783:51820", SyntaxError::Address),
        ("0xcb007107:51820", SyntaxError::Address),
        ("[203.0.113.7]:51820", SyntaxError::Address),
        ("[home.example.net]:51820", SyntaxError::Address),
        ("[]:51820", SyntaxError::Address),
        ("[2001:DB8::7]:51820", SyntaxError::Address),
        ("[2001:0db8::7]:51820", SyntaxError::Address),
        ("[2001:db8:0:0:0:0:0:7]:51820", SyntaxError::Address),
        ("[2001:db8::7%eth0]:51820", SyntaxError::Address),
        ("[2001:db8::7%1]:51820", SyntaxError::Address),
        ("[::ffff:203.0.113.7]:51820", SyntaxError::Address),
        ("[::ffff:cb00:7107]:51820", SyntaxError::Address),
        ("[[2001:db8::7]]:51820", SyntaxError::Address),
    ];
    for (text, error) in cases {
        assert_eq!(text.parse::<Endpoint>(), Err(error), "{text:?}");
    }
}

#[test]
fn an_endpoint_is_not_judged_for_what_it_points_at() -> TestResult {
    // Loopback, unspecified and mesh addresses are dropped by the sanitiser (DESIGN.md section 6.2), which
    // owns that list; the text form is all that is checked here.
    for text in [
        "127.0.0.1:51820",
        "0.0.0.0:51820",
        "100.80.7.3:51820",
        "[::1]:51820",
        "[::]:51820",
        "localhost:51820",
    ] {
        assert_eq!(text.parse::<Endpoint>()?.to_string(), text);
    }
    Ok(())
}

/// A DNS name built from valid labels.
fn dns_name() -> impl Strategy<Value = String> {
    let label = "[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?";
    let last = "[a-z]([a-z0-9-]{0,10}[a-z0-9])?";
    (proptest::collection::vec(label, 0..4), last).prop_map(|(mut labels, last)| {
        labels.push(last);
        labels.join(".")
    })
}

proptest! {
    #[test]
    fn a_text_that_is_a_name_is_the_name_s_only_spelling(text in "[a-zA-Z0-9._-]{0,12}") {
        if let Ok(name) = text.parse::<NodeName>() {
            prop_assert_eq!(name.as_str(), text.as_str());
            prop_assert!(!text.is_empty() && text.len() <= 63);
            let allowed = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
            prop_assert!(text.bytes().all(allowed));
            prop_assert!(!text.starts_with('-') && !text.ends_with('-'));
            // A name is a tag, and as the only label of a DNS name it is one unless it starts with a digit.
            prop_assert!(text.parse::<Tag>().is_ok());
            let starts_with_digit = text.starts_with(|first: char| first.is_ascii_digit());
            prop_assert_eq!(text.parse::<DnsName>().is_ok(), !starts_with_digit);
        }
    }

    #[test]
    fn any_text_is_a_name_a_dns_name_an_endpoint_or_an_error(text in common::text(40)) {
        if let Ok(name) = text.parse::<NodeName>() {
            prop_assert_eq!(name.as_str(), text.as_str());
        }
        if let Ok(name) = text.parse::<DnsName>() {
            prop_assert_eq!(name.as_str(), text.as_str());
        }
        if let Ok(endpoint) = text.parse::<Endpoint>() {
            prop_assert_eq!(endpoint.to_string(), text);
        }
    }

    #[test]
    fn a_built_dns_name_is_accepted_with_any_port_but_zero(name in dns_name(), port in any::<u16>()) {
        prop_assert_eq!(name.parse::<DnsName>().map(String::from), Ok(name.clone()));
        let text = format!("{name}:{port}");
        match text.parse::<Endpoint>() {
            Ok(endpoint) => {
                prop_assert!(port != 0);
                prop_assert_eq!(endpoint.port(), port);
                prop_assert!(matches!(endpoint.host(), Host::Name(host) if host.as_str() == name));
                prop_assert_eq!(endpoint.to_string(), text);
            }
            Err(error) => prop_assert_eq!((error, port), (SyntaxError::Port, 0)),
        }
    }

    #[test]
    fn a_socket_address_as_std_writes_it_is_an_endpoint_and_reads_back(addr in common::socket_addr()) {
        // The strategy yields IPv4 and unmapped IPv6 addresses, the two kinds that travel.
        let text = addr.to_string();
        match text.parse::<Endpoint>() {
            Ok(endpoint) => {
                prop_assert_eq!(endpoint.socket_addr(), Some(addr));
                prop_assert_eq!(endpoint.host(), &Host::Ip(addr.ip()));
                prop_assert_eq!(endpoint.to_string(), text);
            }
            Err(error) => prop_assert_eq!((error, addr.port()), (SyntaxError::Port, 0)),
        }
    }

    #[test]
    fn an_ipv4_mapped_address_is_never_an_endpoint(v4 in any::<[u8; 4]>(), port in 1_u16..) {
        let mapped = std::net::Ipv4Addr::from(v4).to_ipv6_mapped();
        let text = SocketAddr::new(IpAddr::V6(mapped), port).to_string();
        prop_assert_eq!(text.parse::<Endpoint>(), Err(SyntaxError::Address));
    }

    #[test]
    fn a_text_that_looks_like_an_endpoint_is_one_spelling_or_an_error(
        text in prop_oneof![
            "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}:[0-9]{1,5}",
            "\\[[0-9a-fA-F:.]{0,24}\\]:[0-9]{1,5}",
            "[a-z0-9.-]{0,24}:[0-9]{0,6}",
        ],
    ) {
        if let Ok(endpoint) = text.parse::<Endpoint>() {
            prop_assert_eq!(endpoint.to_string(), text.as_str());
            prop_assert!(endpoint.port() != 0);
            if let Some(addr) = endpoint.socket_addr() {
                // What std reads from the same text is the same address.
                prop_assert_eq!(text.parse::<SocketAddr>(), Ok(addr));
                prop_assert!(!matches!(addr.ip(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some()));
            }
        }
    }
}
