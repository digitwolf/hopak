//! Zero-panic DNS wire query/response inspector, sinkhole reply builder, CNAME-cloaking detector, and
//! DNS rebinding guard (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §5).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::edge_dns::trie::{CategoryBits, DnsVerdict, DomainFilter, MAX_DOMAIN_LEN};
use crate::{IpNet, exit_forwards_to, exit_forwards_to_v6};

/// Maximum DNS message length accepted over EDNS0 / TCP (`4096 B`).
pub const MAX_DNS_PACKET_LEN: usize = 4096;

/// DNS header length in bytes (RFC 1035).
const DNS_HEADER_LEN: usize = 12;

/// Maximum compression pointer hops allowed while decoding one DNS name (prevents pointer loops).
const MAX_POINTER_HOPS: usize = 16;

/// Maximum answer RRs inspected in one upstream DNS response.
const MAX_INSPECTED_RRS: usize = 64;

/// DNS record type `A` (IPv4 address).
pub const QTYPE_A: u16 = 1;
/// DNS record type `CNAME` (canonical name).
pub const QTYPE_CNAME: u16 = 5;
/// DNS record type `TXT` (text record — tracked for DNS tunneling detection).
pub const QTYPE_TXT: u16 = 16;
/// DNS record type `AAAA` (IPv6 address).
pub const QTYPE_AAAA: u16 = 28;
/// DNS record type `SVCB` (service binding).
pub const QTYPE_SVCB: u16 = 64;
/// DNS record type `HTTPS` (HTTPS service binding).
pub const QTYPE_HTTPS: u16 = 65;

/// DNS response code `NOERROR`.
pub const RCODE_NOERROR: u8 = 0;
/// DNS response code `NXDOMAIN`.
pub const RCODE_NXDOMAIN: u8 = 3;
/// DNS response code `REFUSED`.
pub const RCODE_REFUSED: u8 = 5;

/// Parsed metadata from an inbound DNS query packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQueryInfo {
    /// 16-bit transaction ID.
    pub id: u16,
    /// Lowercase normalized QNAME without trailing dot.
    pub qname: String,
    /// DNS question type (`QTYPE_A`, `QTYPE_AAAA`, `QTYPE_HTTPS`, etc.).
    pub qtype: u16,
    /// DNS question class (`1` = `IN`).
    pub qclass: u16,
    /// Byte offset immediately following the question section (used to echo the question cleanly).
    pub question_end: usize,
}

/// Why a DNS datagram could not be parsed safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EdgeDnsError {
    /// Datagram shorter than 12 bytes or larger than [`MAX_DNS_PACKET_LEN`].
    #[error("DNS packet length out of bounds")]
    BadLength,
    /// Packet is a response (`QR=1`) where a query was expected, or vice versa.
    #[error("unexpected DNS QR flag")]
    UnexpectedQr,
    /// Query did not contain exactly one question (`QDCOUNT != 1`).
    #[error("DNS query must have exactly one question")]
    BadQuestionCount,
    /// Name compression pointer loop, out-of-bounds offset, or malformed label.
    #[error("malformed DNS wire name")]
    MalformedName,
}

/// Result of inspecting an upstream DNS response for CNAME cloaking and DNS rebinding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseInspection {
    /// Response is clean (carries `rcode` and answer count for telemetry).
    Clean {
        /// Upstream DNS response code (`0` = NOERROR, `3` = NXDOMAIN, etc.).
        rcode: u8,
        /// Number of answer records present.
        answers: u16,
    },
    /// Upstream `CNAME` chain pointed at a blocked domain (CNAME cloaking).
    CnameCloakBlocked {
        /// Blocked CNAME target domain.
        cname_target: String,
        /// Matched category bits.
        category: CategoryBits,
        /// `true` when matched a security category (C2/malware/phishing); `false` for ad/tracker.
        is_security: bool,
    },
    /// Public domain resolved to a private, loopback, link-local, or Hopak mesh IP (DNS rebinding!).
    DnsRebinding {
        /// Offending internal IP returned by the upstream resolver.
        offending_ip: IpAddr,
    },
}

/// Extracts the single question from an untrusted DNS query datagram without panicking.
///
/// # Errors
///
/// Returns [`EdgeDnsError`] on malformed, oversized, or non-query datagrams.
pub fn parse_query(packet: &[u8]) -> Result<DnsQueryInfo, EdgeDnsError> {
    if packet.len() < DNS_HEADER_LEN || packet.len() > MAX_DNS_PACKET_LEN {
        return Err(EdgeDnsError::BadLength);
    }
    let id = read_u16(packet, 0).ok_or(EdgeDnsError::BadLength)?;
    let flags = read_u16(packet, 2).ok_or(EdgeDnsError::BadLength)?;
    if (flags & 0x8000) != 0 {
        return Err(EdgeDnsError::UnexpectedQr);
    }
    let qdcount = read_u16(packet, 4).ok_or(EdgeDnsError::BadLength)?;
    if qdcount != 1 {
        return Err(EdgeDnsError::BadQuestionCount);
    }
    let (qname, offset) = decode_name(packet, DNS_HEADER_LEN)?;
    let qtype = read_u16(packet, offset).ok_or(EdgeDnsError::MalformedName)?;
    let qclass = read_u16(packet, offset.saturating_add(2)).ok_or(EdgeDnsError::MalformedName)?;
    let question_end = offset.checked_add(4).ok_or(EdgeDnsError::MalformedName)?;
    Ok(DnsQueryInfo {
        id,
        qname,
        qtype,
        qclass,
        question_end,
    })
}

/// How a blocked domain should be answered to the LAN client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkholeMode {
    /// Answer `0.0.0.0` (`A`), `::` (`AAAA`), or `NOERROR` empty (`HTTPS`/`SVCB`/other).
    NullIp,
    /// Answer `NXDOMAIN` (used for Firefox `DoH` canary and optional strict C2 sinkhole).
    NxDomain,
    /// Answer `REFUSED` (used when rejecting a DNS rebinding attempt).
    Refused,
}

/// Builds a wire-valid DNS reply echoing the client's question from `query_packet` under `mode`.
pub fn build_sinkhole_reply(query_packet: &[u8], info: &DnsQueryInfo, mode: SinkholeMode) -> Option<Vec<u8>> {
    let question_slice = query_packet.get(DNS_HEADER_LEN..info.question_end)?;
    let orig_flags = read_u16(query_packet, 2)?;
    let rd_bit = orig_flags & 0x0100;
    let rcode: u16 = match mode {
        SinkholeMode::NullIp => u16::from(RCODE_NOERROR),
        SinkholeMode::NxDomain => u16::from(RCODE_NXDOMAIN),
        SinkholeMode::Refused => u16::from(RCODE_REFUSED),
    };
    let add_rr = mode == SinkholeMode::NullIp && matches!(info.qtype, QTYPE_A | QTYPE_AAAA);
    let ancount: u16 = u16::from(add_rr);
    let flags: u16 = 0x8000 | rd_bit | 0x0080 | rcode; // QR=1, RD echoed, RA=1

    let mut out = Vec::with_capacity(
        DNS_HEADER_LEN
            .saturating_add(question_slice.len())
            .saturating_add(32),
    );
    out.extend_from_slice(&info.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(question_slice);

    if add_rr {
        // Owner pointer to QNAME at offset 12 (`0xC00C`).
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&info.qtype.to_be_bytes());
        out.extend_from_slice(&1_u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&60_u32.to_be_bytes()); // TTL 60s
        if info.qtype == QTYPE_A {
            out.extend_from_slice(&4_u16.to_be_bytes());
            out.extend_from_slice(&Ipv4Addr::UNSPECIFIED.octets());
        } else {
            out.extend_from_slice(&16_u16.to_be_bytes());
            out.extend_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
        }
    }
    Some(out)
}

/// Policy context passed to [`inspect_upstream_response`].
#[derive(Debug, Clone, Copy)]
pub struct InspectContext<'a> {
    /// Compiled domain filter used for CNAME-cloaking detection.
    pub filter: &'a DomainFilter,
    /// Enabled privacy/security categories.
    pub enabled_mask: CategoryBits,
    /// Whether privacy/ad blocking is temporarily paused (`SECURITY_MASK` remains enforced).
    pub paused_privacy: bool,
    /// Mesh IPv4 prefix (`mesh4`) rejected by DNS rebinding protection.
    pub mesh4: IpNet,
    /// Mesh IPv6 ULA `/48` prefix rejected by DNS rebinding protection.
    pub mesh6_ula: IpNet,
    /// Domain suffixes explicitly allowed to resolve to private IPs (e.g., `plex.direct`).
    pub rebind_allow_suffixes: &'a [String],
}

/// Inspects an upstream DNS response for CNAME cloaking and DNS rebinding attacks.
///
/// # Errors
///
/// Returns [`EdgeDnsError`] if the upstream response is structurally malformed.
pub fn inspect_upstream_response(
    resp: &[u8],
    qname: &str,
    ctx: &InspectContext<'_>,
) -> Result<ResponseInspection, EdgeDnsError> {
    if resp.len() < DNS_HEADER_LEN || resp.len() > MAX_DNS_PACKET_LEN {
        return Err(EdgeDnsError::BadLength);
    }
    let flags = read_u16(resp, 2).ok_or(EdgeDnsError::BadLength)?;
    if (flags & 0x8000) == 0 {
        return Err(EdgeDnsError::UnexpectedQr);
    }
    let rcode = u8::try_from(flags & 0x000F).unwrap_or(0);
    let qdcount = read_u16(resp, 4).ok_or(EdgeDnsError::BadLength)?;
    let ancount = read_u16(resp, 6).ok_or(EdgeDnsError::BadLength)?;

    let mut offset = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let (_, next) = decode_name(resp, offset)?;
        offset = next.checked_add(4).ok_or(EdgeDnsError::MalformedName)?;
    }

    let allow_rebind = is_rebind_allowed(qname, ctx.rebind_allow_suffixes);
    let inspect_count = usize::from(ancount).min(MAX_INSPECTED_RRS);

    for _ in 0..inspect_count {
        let (_, after_name) = decode_name(resp, offset)?;
        let rtype = read_u16(resp, after_name).ok_or(EdgeDnsError::MalformedName)?;
        let rdlength = read_u16(resp, after_name.saturating_add(8)).ok_or(EdgeDnsError::MalformedName)?;
        let rdata_start = after_name.checked_add(10).ok_or(EdgeDnsError::MalformedName)?;
        let rdata_end = rdata_start
            .checked_add(usize::from(rdlength))
            .ok_or(EdgeDnsError::MalformedName)?;
        if rdata_end > resp.len() {
            return Err(EdgeDnsError::MalformedName);
        }

        match rtype {
            QTYPE_CNAME => {
                let (target, _) = decode_name(resp, rdata_start)?;
                match ctx
                    .filter
                    .evaluate(&target, ctx.enabled_mask, ctx.paused_privacy, false)
                {
                    DnsVerdict::BlockThreat { category } => {
                        return Ok(ResponseInspection::CnameCloakBlocked {
                            cname_target: target,
                            category,
                            is_security: true,
                        });
                    }
                    DnsVerdict::BlockAd { category } => {
                        return Ok(ResponseInspection::CnameCloakBlocked {
                            cname_target: target,
                            category,
                            is_security: false,
                        });
                    }
                    DnsVerdict::Allow | DnsVerdict::BlockDohCanary => {}
                }
            }
            QTYPE_A if rdlength == 4 && !allow_rebind => {
                let octets: [u8; 4] = resp
                    .get(rdata_start..rdata_end)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(EdgeDnsError::MalformedName)?;
                let ip = Ipv4Addr::from(octets);
                if !exit_forwards_to(ip) || ctx.mesh4.contains(IpAddr::V4(ip)) {
                    return Ok(ResponseInspection::DnsRebinding {
                        offending_ip: IpAddr::V4(ip),
                    });
                }
            }
            QTYPE_AAAA if rdlength == 16 && !allow_rebind => {
                let octets: [u8; 16] = resp
                    .get(rdata_start..rdata_end)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(EdgeDnsError::MalformedName)?;
                let ip = Ipv6Addr::from(octets);
                if !exit_forwards_to_v6(ip) || ctx.mesh6_ula.contains(IpAddr::V6(ip)) {
                    return Ok(ResponseInspection::DnsRebinding {
                        offending_ip: IpAddr::V6(ip),
                    });
                }
            }
            _ => {}
        }
        offset = rdata_end;
    }

    Ok(ResponseInspection::Clean {
        rcode,
        answers: ancount,
    })
}

fn is_rebind_allowed(qname: &str, allowed_suffixes: &[String]) -> bool {
    let q = qname.trim_end_matches('.');
    for suffix in allowed_suffixes {
        let s = suffix.trim_end_matches('.');
        if q.eq_ignore_ascii_case(s) {
            return true;
        }
        if q.len() > s.len().saturating_add(1)
            && let Some(tail) = q.get(q.len().saturating_sub(s.len())..)
            && tail.eq_ignore_ascii_case(s)
            && q.as_bytes()
                .get(q.len().saturating_sub(s.len()).saturating_sub(1))
                == Some(&b'.')
        {
            return true;
        }
    }
    false
}

fn read_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let slice = buf.get(offset..offset.checked_add(2)?)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_be_bytes(arr))
}

/// Decodes a RFC 1035 wire name starting at `start`, returning `(lowercase_name, next_offset_after_start)`.
///
/// Enforces [`MAX_POINTER_HOPS`] and [`MAX_DOMAIN_LEN`] so hostile compression pointers can never loop
/// or allocate unbounded memory.
fn decode_name(packet: &[u8], start: usize) -> Result<(String, usize), EdgeDnsError> {
    let mut name = String::new();
    let mut pos = start;
    let mut end_pos: Option<usize> = None;
    let mut hops: usize = 0;

    loop {
        let len_byte = *packet.get(pos).ok_or(EdgeDnsError::MalformedName)?;
        if len_byte == 0 {
            let next = pos.checked_add(1).ok_or(EdgeDnsError::MalformedName)?;
            return Ok((name, end_pos.unwrap_or(next)));
        }
        let top_bits = len_byte & 0xC0;
        if top_bits == 0xC0 {
            hops = hops.checked_add(1).ok_or(EdgeDnsError::MalformedName)?;
            if hops > MAX_POINTER_HOPS {
                return Err(EdgeDnsError::MalformedName);
            }
            let second = *packet
                .get(pos.checked_add(1).ok_or(EdgeDnsError::MalformedName)?)
                .ok_or(EdgeDnsError::MalformedName)?;
            let target = usize::from(u16::from_be_bytes([len_byte & 0x3F, second]));
            if target >= packet.len() {
                return Err(EdgeDnsError::MalformedName);
            }
            if end_pos.is_none() {
                end_pos = Some(pos.checked_add(2).ok_or(EdgeDnsError::MalformedName)?);
            }
            pos = target;
            continue;
        }
        if top_bits != 0 {
            return Err(EdgeDnsError::MalformedName);
        }
        let label_len = usize::from(len_byte);
        let label_start = pos.checked_add(1).ok_or(EdgeDnsError::MalformedName)?;
        let label_end = label_start
            .checked_add(label_len)
            .ok_or(EdgeDnsError::MalformedName)?;
        let label = packet
            .get(label_start..label_end)
            .ok_or(EdgeDnsError::MalformedName)?;
        if !name.is_empty() {
            name.push('.');
        }
        if name.len().saturating_add(label.len()) > MAX_DOMAIN_LEN {
            return Err(EdgeDnsError::MalformedName);
        }
        for &b in label {
            if !b.is_ascii_graphic() {
                return Err(EdgeDnsError::MalformedName);
            }
            name.push(char::from(b.to_ascii_lowercase()));
        }
        pos = label_end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge_dns::trie::DomainFilterBuilder;

    fn make_query(id: u16, labels: &[&[u8]], qtype: u16) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&0x0100_u16.to_be_bytes()); // standard query, RD=1
        p.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
        p.extend_from_slice(&0_u16.to_be_bytes());
        p.extend_from_slice(&0_u16.to_be_bytes());
        p.extend_from_slice(&0_u16.to_be_bytes());
        for label in labels {
            p.push(u8::try_from(label.len()).unwrap());
            p.extend_from_slice(label);
        }
        p.push(0);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&1_u16.to_be_bytes()); // IN
        p
    }

    #[test]
    fn sinkhole_reply_answers_null_ip_for_a_and_nodata_for_https() {
        let qa = make_query(0xBEEF, &[b"ads", b"example", b"com"], QTYPE_A);
        let info = parse_query(&qa).unwrap();
        assert_eq!(info.qname, "ads.example.com");
        let reply = build_sinkhole_reply(&qa, &info, SinkholeMode::NullIp).unwrap();
        assert_eq!(&reply[0..2], &0xBEEF_u16.to_be_bytes());
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1);
        assert_eq!(&reply[reply.len() - 4..], &[0, 0, 0, 0]);

        let qh = make_query(0xCAFE, &[b"ads", b"example", b"com"], QTYPE_HTTPS);
        let info_h = parse_query(&qh).unwrap();
        let reply_h = build_sinkhole_reply(&qh, &info_h, SinkholeMode::NullIp).unwrap();
        assert_eq!(u16::from_be_bytes([reply_h[6], reply_h[7]]), 0);
        assert_eq!(reply_h[3] & 0x0F, RCODE_NOERROR);
    }

    #[test]
    fn detects_cname_cloaking_and_dns_rebinding_and_blocks_pointer_loops() {
        let mut b = DomainFilterBuilder::new();
        b.insert("tracker.adtech.example", CategoryBits::TRACKERS);
        let filter = b.build();
        let mesh4 = IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0)), 24).unwrap();
        let ula = IpNet::new(IpAddr::V6("fd5e:1c2b:3a49::".parse().unwrap()), 48).unwrap();

        // Build CNAME response: metrics.shop.example -> CNAME tracker.adtech.example.
        let mut resp = make_query(0x1111, &[b"metrics", b"shop", b"example"], QTYPE_A);
        resp[2] = 0x81;
        resp[3] = 0x80; // QR=1, RD=1, RA=1
        resp[7] = 1; // ANCOUNT=1
        let cname_wire = b"\x07tracker\x06adtech\x07example\x00";
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_CNAME.to_be_bytes());
        resp.extend_from_slice(&1_u16.to_be_bytes());
        resp.extend_from_slice(&60_u32.to_be_bytes());
        resp.extend_from_slice(&u16::try_from(cname_wire.len()).unwrap().to_be_bytes());
        resp.extend_from_slice(cname_wire);

        let ctx = InspectContext {
            filter: &filter,
            enabled_mask: CategoryBits::PRIVACY_MASK,
            paused_privacy: false,
            mesh4,
            mesh6_ula: ula,
            rebind_allow_suffixes: &[],
        };
        let verdict = inspect_upstream_response(&resp, "metrics.shop.example", &ctx).unwrap();
        assert_eq!(
            verdict,
            ResponseInspection::CnameCloakBlocked {
                cname_target: String::from("tracker.adtech.example"),
                category: CategoryBits::TRACKERS,
                is_security: false,
            }
        );

        // Build DNS rebinding response: evil.example -> 192.168.50.1 (router LAN IP!).
        let mut rebind = make_query(0x2222, &[b"evil", b"example"], QTYPE_A);
        rebind[2] = 0x81;
        rebind[3] = 0x80;
        rebind[7] = 1;
        rebind.extend_from_slice(&[0xC0, 0x0C]);
        rebind.extend_from_slice(&QTYPE_A.to_be_bytes());
        rebind.extend_from_slice(&1_u16.to_be_bytes());
        rebind.extend_from_slice(&60_u32.to_be_bytes());
        rebind.extend_from_slice(&4_u16.to_be_bytes());
        rebind.extend_from_slice(&[192, 168, 50, 1]);

        let verdict = inspect_upstream_response(&rebind, "evil.example", &ctx).unwrap();
        assert_eq!(
            verdict,
            ResponseInspection::DnsRebinding {
                offending_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1)),
            }
        );

        // Self-referential compression pointer loop must return Err(MalformedName), never hang.
        let mut loop_pkt = vec![0_u8; 18];
        loop_pkt[5] = 1; // QDCOUNT=1
        loop_pkt[12] = 0xC0;
        loop_pkt[13] = 0x0C; // points to itself!
        assert_eq!(parse_query(&loop_pkt), Err(EdgeDnsError::MalformedName));
    }

    mod properties {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #[test]
            fn arbitrary_dns_bytes_never_panic_on_query_or_response_inspection(
                bytes in prop::collection::vec(any::<u8>(), 0..512),
            ) {
                let _q = parse_query(&bytes);
                let filter = DomainFilterBuilder::new().build();
                let ctx = InspectContext {
                    filter: &filter,
                    enabled_mask: CategoryBits::PRIVACY_MASK.union(CategoryBits::SECURITY_MASK),
                    paused_privacy: false,
                    mesh4: IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0)), 24).unwrap(),
                    mesh6_ula: IpNet::new(IpAddr::V6("fd5e:1c2b:3a49::".parse().unwrap()), 48).unwrap(),
                    rebind_allow_suffixes: &[],
                };
                let _r = inspect_upstream_response(&bytes, "probe.example.net", &ctx);
            }
        }
    }
}
