//! Privacy-preserving bugreport IP redaction (`designs/udp-port-defense-firewall.md` §3.3).
//!
//! Truncates public IPv4 addresses to `/24` and IPv6 addresses to `/48`, pairing each prefix with
//! an 8-hex-character ephemeral salted SHA-256 correlation tag so support bundles can correlate
//! repeat offenders without exposing raw public IP addresses.

use std::net::{IpAddr, Ipv4Addr};

use sha2::{Digest, Sha256};

use super::score::ipv6_net48;
use super::types::BanKey;

/// Domain-separation prefix mixed into the bugreport redaction hash so tags cannot collide with
/// other digests even if a caller reuses a 32-byte ephemeral bundle salt.
const REDACT_DOMAIN: &[u8] = b"hopak-defense-bugreport-v1:";

/// Redacts an IP address for `hopak bugreport` by truncating IPv4 to `/24` or IPv6 to `/48` and
/// appending an 8-character uppercase salted SHA-256 tag (e.g. `198.51.100.0/24#A1B2C3D4` or
/// `2001:db8:cafe::/48#A1B2C3D4`).
///
/// The same `(ip, salt)` pair always yields the same tag within one bugreport bundle, while a
/// fresh ephemeral 32-byte `salt` per bundle prevents cross-bundle tracking.
pub fn redact_ip_for_bugreport(ip: IpAddr, salt: &[u8; 32]) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let digest = redact_digest(salt, 4, &v4.octets());
            let [a, b, c, _] = v4.octets();
            let prefix = Ipv4Addr::new(a, b, c, 0);
            format_redacted_prefix(&prefix.to_string(), 24, &digest)
        }
        IpAddr::V6(v6) => {
            let digest = redact_digest(salt, 6, &v6.octets());
            let prefix = ipv6_net48(v6);
            format_redacted_prefix(&prefix.to_string(), 48, &digest)
        }
    }
}

/// Redacts a [`BanKey`] for `hopak bugreport`, truncating `/32` IPv4 to `/24` and `/128` or `/64`
/// IPv6 to `/48` with an ephemeral salted SHA-256 correlation tag.
pub fn redact_ban_key_for_bugreport(key: BanKey, salt: &[u8; 32]) -> String {
    match key.normalized() {
        BanKey::V4(v4) => redact_ip_for_bugreport(IpAddr::V4(v4), salt),
        BanKey::V6(v6) => redact_ip_for_bugreport(IpAddr::V6(v6), salt),
        BanKey::V6Net(prefix) => {
            let digest = redact_digest(salt, 64, &prefix.octets());
            let net48 = ipv6_net48(prefix);
            let mut out = format_redacted_prefix(&net48.to_string(), 48, &digest);
            out.push_str(" (net64)");
            out
        }
    }
}

fn redact_digest(salt: &[u8; 32], kind_tag: u8, octets: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(REDACT_DOMAIN)
        .chain_update(salt)
        .chain_update([kind_tag])
        .chain_update(octets)
        .finalize()
        .into()
}

fn format_redacted_prefix(prefix: &str, prefix_len: u8, digest: &[u8; 32]) -> String {
    let [b0, b1, b2, b3, ..] = *digest;
    format!("{prefix}/{prefix_len}#{b0:02X}{b1:02X}{b2:02X}{b3:02X}")
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    #[test]
    fn redact_truncates_and_matches_exact_domain_separated_vectors() {
        let salt_a = [0x11; 32];
        let salt_b = [0x22; 32];
        let ip_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let r1 = redact_ip_for_bugreport(ip_v4, &salt_a);
        let r2 = redact_ip_for_bugreport(ip_v4, &salt_a);
        let r3 = redact_ip_for_bugreport(ip_v4, &salt_b);
        assert_eq!(r1, "198.51.100.0/24#29F77967");
        assert_eq!(r1, r2);
        assert_ne!(r1, r3);
        assert!(!r1.contains(".42"), "{r1}");

        let ip_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x1234, 0, 0, 0, 0x99));
        let r6 = redact_ip_for_bugreport(ip_v6, &salt_a);
        assert_eq!(r6, "2001:db8:cafe::/48#E1356BC5");
        assert!(!r6.contains("1234") && !r6.contains("99"), "{r6}");

        let salt_net = [0xA5; 32];
        let r_net64 = redact_ban_key_for_bugreport(
            BanKey::v6_net(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x9999, 0, 0, 0, 1)),
            &salt_net,
        );
        assert_eq!(r_net64, "2001:db8:cafe::/48#811AD310 (net64)");
    }
}
