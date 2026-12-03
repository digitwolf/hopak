//! Fuzzes the parser of the spoke's wg-quick text and its summary for Swift (DESIGN.md sections 9.1 and
//! 11.2, decision-log rows 128 and 138).
//!
//! A text that parses is within the limit and has the form the parser documents: both default routes or
//! neither, `DNS` exactly with them and at most `MAX_DNS` addresses, an IPv4 and an IPv6 `Address` with
//! them, and every other `AllowedIPs` prefix inside the mesh ranges. Its summary says the same. Never fuzz
//! with a text that configured a device: the corpus is committed, and its keys are the test constants of
//! `src/config.rs`.
#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libfuzzer_sys::fuzz_target;
use hpk_spoke::config::{self, MAX_CONFIG_LEN, MAX_DNS};
use hpk_spoke::summary;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(parsed) = config::parse(text) else {
        return;
    };
    assert!(text.len() <= MAX_CONFIG_LEN);
    let default = |v4: bool| {
        parsed
            .allowed_ips()
            .iter()
            .any(|cidr| cidr.prefix() == 0 && cidr.addr().is_ipv4() == v4)
    };
    assert_eq!(default(true), default(false));
    assert_eq!(parsed.full_tunnel(), default(true));
    assert_eq!(parsed.full_tunnel(), !parsed.dns().is_empty());
    assert!(parsed.dns().len() <= MAX_DNS);
    if parsed.full_tunnel() {
        for ipv4 in [true, false] {
            let has = parsed
                .addresses()
                .iter()
                .any(|cidr| cidr.addr().is_ipv4() == ipv4);
            assert!(has, "a full tunnel lacks an address of one family");
        }
    }
    for cidr in parsed.allowed_ips() {
        let fits = match cidr.addr() {
            IpAddr::V4(addr) => {
                (cidr.prefix() >= 10 && u32::from(addr) & 0xFFC0_0000 == 0x6440_0000)
                    || (cidr.prefix() == 0 && addr == Ipv4Addr::UNSPECIFIED)
            }
            IpAddr::V6(addr) => {
                (cidr.prefix() >= 7 && addr.octets()[0] & 0xFE == 0xFC)
                    || (cidr.prefix() == 0 && addr == Ipv6Addr::UNSPECIFIED)
            }
        };
        assert!(fits, "{cidr} is outside the mesh ranges and not a default route");
    }
    let json = summary::to_json(&parsed);
    assert_eq!(json["full_tunnel"], parsed.full_tunnel());
    assert_eq!(json["dns"].as_array().map(Vec::len), Some(parsed.dns().len()));
    assert_eq!(
        json["allowed_ips"].as_array().map(Vec::len),
        Some(parsed.allowed_ips().len())
    );
});
