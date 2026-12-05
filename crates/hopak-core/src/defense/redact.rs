//! Privacy-preserving bugreport IP redaction (`designs/udp-port-defense-firewall.md` §3.3).
//!
//! Truncates public IPv4 addresses to `/24` and IPv6 addresses to `/48`, pairing each prefix with
//! an 8-hex-character ephemeral salted SHA-256 correlation tag so support bundles can correlate
//! repeat offenders without exposing raw public IP addresses.

use std::net::{IpAddr, Ipv4Addr};

use super::score::ipv6_net48;
use super::types::BanKey;

/// Domain-separation prefix mixed into the bugreport redaction hash so tags cannot collide with
/// other digests even if a caller reuses a 32-byte ephemeral bundle salt.
const REDACT_DOMAIN: &[u8] = b"hopak-defense-bugreport-v1:";

/// FIPS 180-4 SHA-256 round constants.
const SHA256_K: [u32; 64] = [
    0x428A_2F98,
    0x7137_4491,
    0xB5C0_FBCF,
    0xE9B5_DBA5,
    0x3956_C25B,
    0x59F1_11F1,
    0x923F_82A4,
    0xAB1C_5ED5,
    0xD807_AA98,
    0x1283_5B01,
    0x2431_85BE,
    0x550C_7DC3,
    0x72BE_5D74,
    0x80DE_B1FE,
    0x9BDC_06A7,
    0xC19B_F174,
    0xE49B_69C1,
    0xEFBE_4786,
    0x0FC1_9DC6,
    0x240C_A1CC,
    0x2DE9_2C6F,
    0x4A74_84AA,
    0x5CB0_A9DC,
    0x76F9_88DA,
    0x983E_5152,
    0xA831_C66D,
    0xB003_27C8,
    0xBF59_7FC7,
    0xC6E0_0BF3,
    0xD5A7_9147,
    0x06CA_6351,
    0x1429_2967,
    0x27B7_0A85,
    0x2E1B_2138,
    0x4D2C_6DFC,
    0x5338_0D13,
    0x650A_7354,
    0x766A_0ABB,
    0x81C2_C92E,
    0x9272_2C85,
    0xA2BF_E8A1,
    0xA81A_664B,
    0xC24B_8B70,
    0xC76C_51A3,
    0xD192_E819,
    0xD699_0624,
    0xF40E_3585,
    0x106A_A070,
    0x19A4_C116,
    0x1E37_6C08,
    0x2748_774C,
    0x34B0_BCB5,
    0x391C_0CB3,
    0x4ED8_AA4A,
    0x5B9C_CA4F,
    0x682E_6FF3,
    0x748F_82EE,
    0x78A5_636F,
    0x84C8_7814,
    0x8CC7_0208,
    0x90BE_FFFA,
    0xA450_6CEB,
    0xBEF9_A3F7,
    0xC671_78F2,
];

/// FIPS 180-4 SHA-256 initial hash values.
const SHA256_H0: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

/// Redacts an IP address for `hopak bugreport` by truncating IPv4 to `/24` or IPv6 to `/48` and
/// appending an 8-character uppercase salted SHA-256 tag (e.g. `198.51.100.0/24#A1B2C3D4` or
/// `2001:db8:cafe::/48#A1B2C3D4`).
///
/// The same `(ip, salt)` pair always yields the same tag within one bugreport bundle, while a
/// fresh ephemeral 32-byte `salt` per bundle prevents cross-bundle tracking.
pub fn redact_ip_for_bugreport(ip: IpAddr, salt: &[u8; 32]) -> String {
    let mut input = Vec::with_capacity(REDACT_DOMAIN.len() + 32 + 17);
    input.extend_from_slice(REDACT_DOMAIN);
    input.extend_from_slice(salt);
    match ip {
        IpAddr::V4(v4) => {
            input.push(4);
            input.extend_from_slice(&v4.octets());
            let digest = sha256(&input);
            let [a, b, c, _] = v4.octets();
            let prefix = Ipv4Addr::new(a, b, c, 0);
            format_redacted_prefix(&prefix.to_string(), 24, &digest)
        }
        IpAddr::V6(v6) => {
            input.push(6);
            input.extend_from_slice(&v6.octets());
            let digest = sha256(&input);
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
            let mut input = Vec::with_capacity(REDACT_DOMAIN.len() + 32 + 17);
            input.extend_from_slice(REDACT_DOMAIN);
            input.extend_from_slice(salt);
            input.push(64);
            input.extend_from_slice(&prefix.octets());
            let digest = sha256(&input);
            let net48 = ipv6_net48(prefix);
            let mut out = format_redacted_prefix(&net48.to_string(), 48, &digest);
            out.push_str(" (net64)");
            out
        }
    }
}

fn format_redacted_prefix(prefix: &str, prefix_len: u8, digest: &[u8; 32]) -> String {
    let [b0, b1, b2, b3, ..] = *digest;
    format!("{prefix}/{prefix_len}#{b0:02X}{b1:02X}{b2:02X}{b3:02X}")
}

/// Pure, panic-free FIPS 180-4 SHA-256 for bugreport correlation tagging (zero external crates).
fn sha256(data: &[u8]) -> [u8; 32] {
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len().saturating_add(72));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut state = SHA256_H0;
    for chunk in padded.as_chunks::<64>().0 {
        let mut schedule = [0_u32; 64];
        for (slot, word) in schedule.iter_mut().zip(chunk.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*word);
        }
        for idx in 16..64 {
            let w15 = schedule.get(idx - 15).copied().unwrap_or(0);
            let w2 = schedule.get(idx - 2).copied().unwrap_or(0);
            let w16 = schedule.get(idx - 16).copied().unwrap_or(0);
            let w7 = schedule.get(idx - 7).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(dst) = schedule.get_mut(idx) {
                *dst = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }

        let [mut va, mut vb, mut vc, mut vd, mut ve, mut vf, mut vg, mut vh] = state;
        for (&ki, &wi) in SHA256_K.iter().zip(&schedule) {
            let s1 = ve.rotate_right(6) ^ ve.rotate_right(11) ^ ve.rotate_right(25);
            let ch = (ve & vf) ^ ((!ve) & vg);
            let temp1 = vh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = va.rotate_right(2) ^ va.rotate_right(13) ^ va.rotate_right(22);
            let maj = (va & vb) ^ (va & vc) ^ (vb & vc);
            let temp2 = s0.wrapping_add(maj);

            vh = vg;
            vg = vf;
            vf = ve;
            ve = vd.wrapping_add(temp1);
            vd = vc;
            vc = vb;
            vb = va;
            va = temp1.wrapping_add(temp2);
        }

        let deltas = [va, vb, vc, vd, ve, vf, vg, vh];
        for (slot, delta) in state.iter_mut().zip(deltas) {
            *slot = slot.wrapping_add(delta);
        }
    }

    let mut out = [0_u8; 32];
    for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *dst = word.to_be_bytes();
    }
    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    fn hex(bytes: &[u8; 32]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for &b in bytes {
            out.push(char::from(DIGITS[usize::from(b >> 4)]));
            out.push(char::from(DIGITS[usize::from(b & 0x0F)]));
        }
        out
    }

    #[test]
    fn sha256_matches_fips_180_4_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn redact_truncates_and_tags_deterministically() {
        let salt_a = [0x11; 32];
        let salt_b = [0x22; 32];
        let ip_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let r1 = redact_ip_for_bugreport(ip_v4, &salt_a);
        let r2 = redact_ip_for_bugreport(ip_v4, &salt_a);
        let r3 = redact_ip_for_bugreport(ip_v4, &salt_b);
        assert_eq!(r1, r2);
        assert_ne!(r1, r3);
        assert!(r1.starts_with("198.51.100.0/24#"), "{r1}");
        assert!(!r1.contains(".42"), "{r1}");

        let ip_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x1234, 0, 0, 0, 0x99));
        let r6 = redact_ip_for_bugreport(ip_v6, &salt_a);
        assert!(r6.starts_with("2001:db8:cafe::/48#"), "{r6}");
        assert!(!r6.contains("1234") && !r6.contains("99"), "{r6}");
    }
}
