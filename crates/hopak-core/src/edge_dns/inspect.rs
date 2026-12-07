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

/// Maximum total resource records (Answer + Authority + Additional) inspected in one upstream DNS
/// response. Responses claiming more than this are rejected rather than truncated cleanly (`CORE-03`).
pub const MAX_INSPECTED_RRS: usize = 64;

/// DNS class `IN` (Internet).
pub const QCLASS_IN: u16 = 1;

/// RFC 9460 `SvcParamKey` for `ipv4hint` (`4`).
const SVCPARAM_IPV4HINT: u16 = 4;
/// RFC 9460 `SvcParamKey` for `ipv6hint` (`6`).
const SVCPARAM_IPV6HINT: u16 = 6;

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
    /// Upstream response TXID, opcode, or question did not match the outbound query (`CORE-02`).
    #[error("DNS response does not match outbound query")]
    ResponseMismatch,
    /// Upstream response had the `TC` truncation bit set and must be retried over TCP (`CORE-02`).
    #[error("DNS response truncated (TC=1)")]
    Truncated,
    /// Upstream response exceeded [`MAX_INSPECTED_RRS`] total records (`CORE-03`).
    #[error("DNS response exceeds maximum inspected resource records")]
    TooManyRecords,
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<EdgeDnsError>();
    assert!(size_of::<EdgeDnsError>() <= 64, "keep the Err side small");
};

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
    let (qname, offset) = decode_uncompressed_name(packet, DNS_HEADER_LEN)?;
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

/// Expected upstream query tuple verified against an upstream DNS response (`CORE-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedResponse<'a> {
    /// Expected 16-bit upstream transaction ID.
    pub txid: u16,
    /// Expected normalized QNAME (case-insensitive, trailing dot ignored).
    pub qname: &'a str,
    /// Expected DNS QTYPE.
    pub qtype: u16,
}

/// Returns `true` when `resp` is at least 12 bytes and carries the DNS `TC` (truncation) flag.
#[inline]
pub fn is_truncated_response(resp: &[u8]) -> bool {
    resp.len() >= DNS_HEADER_LEN && read_u16(resp, 2).is_some_and(|flags| (flags & 0x0200) != 0)
}

/// Extracts the 16-bit transaction ID from a DNS packet header, if present.
#[inline]
pub fn packet_txid(packet: &[u8]) -> Option<u16> {
    read_u16(packet, 0)
}

/// Inspects an upstream DNS response for header/question binding (`CORE-02`), CNAME/`HTTPS`/`SVCB`
/// cloaking, and DNS rebinding attacks across Answer, Authority, and Additional sections (`CORE-03`).
///
/// # Errors
///
/// Returns [`EdgeDnsError`] if the upstream response is structurally malformed, truncated (`TC=1`),
/// exceeds [`MAX_INSPECTED_RRS`], or fails TXID/QR/OPCODE/QDCOUNT/QNAME/QTYPE/QCLASS verification.
pub fn inspect_upstream_response(
    resp: &[u8],
    expected: ExpectedResponse<'_>,
    ctx: &InspectContext<'_>,
) -> Result<ResponseInspection, EdgeDnsError> {
    if resp.len() < DNS_HEADER_LEN || resp.len() > MAX_DNS_PACKET_LEN {
        return Err(EdgeDnsError::BadLength);
    }
    let resp_txid = read_u16(resp, 0).ok_or(EdgeDnsError::BadLength)?;
    if resp_txid != expected.txid {
        return Err(EdgeDnsError::ResponseMismatch);
    }
    let flags = read_u16(resp, 2).ok_or(EdgeDnsError::BadLength)?;
    if (flags & 0x8000) == 0 {
        return Err(EdgeDnsError::UnexpectedQr);
    }
    // Require standard query OPCODE == 0.
    if (flags & 0x7800) != 0 {
        return Err(EdgeDnsError::ResponseMismatch);
    }
    // Never cache or forward truncated UDP replies; callers must retry over TCP.
    if (flags & 0x0200) != 0 {
        return Err(EdgeDnsError::Truncated);
    }
    let rcode = u8::try_from(flags & 0x000F).unwrap_or(0);
    let qdcount = read_u16(resp, 4).ok_or(EdgeDnsError::BadLength)?;
    if qdcount != 1 {
        return Err(EdgeDnsError::BadQuestionCount);
    }
    let answer_count = read_u16(resp, 6).ok_or(EdgeDnsError::BadLength)?;
    let authority_count = read_u16(resp, 8).ok_or(EdgeDnsError::BadLength)?;
    let additional_count = read_u16(resp, 10).ok_or(EdgeDnsError::BadLength)?;

    let total_rrs = usize::from(answer_count)
        .saturating_add(usize::from(authority_count))
        .saturating_add(usize::from(additional_count));
    if usize::from(answer_count) > MAX_INSPECTED_RRS || total_rrs > MAX_INSPECTED_RRS {
        return Err(EdgeDnsError::TooManyRecords);
    }

    let (resp_qname, after_qname) = decode_name(resp, DNS_HEADER_LEN)?;
    let resp_qtype = read_u16(resp, after_qname).ok_or(EdgeDnsError::MalformedName)?;
    let resp_qclass = read_u16(resp, after_qname.saturating_add(2)).ok_or(EdgeDnsError::MalformedName)?;
    let mut offset = after_qname.checked_add(4).ok_or(EdgeDnsError::MalformedName)?;
    if offset > resp.len() {
        return Err(EdgeDnsError::MalformedName);
    }
    if resp_qclass != QCLASS_IN
        || resp_qtype != expected.qtype
        || !resp_qname.eq_ignore_ascii_case(expected.qname.trim_end_matches('.'))
    {
        return Err(EdgeDnsError::ResponseMismatch);
    }

    let allow_rebind = is_rebind_allowed(expected.qname, ctx.rebind_allow_suffixes);

    for _ in 0..total_rrs {
        let (hit, next_offset) = inspect_one_rr(resp, offset, allow_rebind, ctx)?;
        if let Some(verdict) = hit {
            return Ok(verdict);
        }
        offset = next_offset;
    }

    Ok(ResponseInspection::Clean {
        rcode,
        answers: answer_count,
    })
}

fn inspect_one_rr(
    resp: &[u8],
    offset: usize,
    allow_rebind: bool,
    ctx: &InspectContext<'_>,
) -> Result<(Option<ResponseInspection>, usize), EdgeDnsError> {
    let (_, meta_pos) = decode_name(resp, offset)?;
    let rtype = read_u16(resp, meta_pos).ok_or(EdgeDnsError::MalformedName)?;
    let rclass = read_u16(resp, meta_pos.saturating_add(2)).ok_or(EdgeDnsError::MalformedName)?;
    let rdlength = read_u16(resp, meta_pos.saturating_add(8)).ok_or(EdgeDnsError::MalformedName)?;
    let rdata_start = meta_pos.checked_add(10).ok_or(EdgeDnsError::MalformedName)?;
    let rdata_end = rdata_start
        .checked_add(usize::from(rdlength))
        .ok_or(EdgeDnsError::MalformedName)?;
    if rdata_end > resp.len() {
        return Err(EdgeDnsError::MalformedName);
    }

    if rclass == QCLASS_IN {
        match rtype {
            QTYPE_CNAME => {
                let (target, _) = decode_name(resp, rdata_start)?;
                if let Some(hit) = check_cloaked_target(&target, ctx) {
                    return Ok((Some(hit), rdata_end));
                }
            }
            QTYPE_A if !allow_rebind => {
                if rdlength != 4 {
                    return Err(EdgeDnsError::MalformedName);
                }
                let octets: [u8; 4] = resp
                    .get(rdata_start..rdata_end)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(EdgeDnsError::MalformedName)?;
                let ip = Ipv4Addr::from(octets);
                if is_rebind_v4(ip, ctx) {
                    return Ok((
                        Some(ResponseInspection::DnsRebinding {
                            offending_ip: IpAddr::V4(ip),
                        }),
                        rdata_end,
                    ));
                }
            }
            QTYPE_AAAA if !allow_rebind => {
                if rdlength != 16 {
                    return Err(EdgeDnsError::MalformedName);
                }
                let octets: [u8; 16] = resp
                    .get(rdata_start..rdata_end)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(EdgeDnsError::MalformedName)?;
                let ip = Ipv6Addr::from(octets);
                if is_rebind_v6(ip, ctx) {
                    return Ok((
                        Some(ResponseInspection::DnsRebinding {
                            offending_ip: IpAddr::V6(ip),
                        }),
                        rdata_end,
                    ));
                }
            }
            QTYPE_SVCB | QTYPE_HTTPS => {
                let rdata = resp
                    .get(rdata_start..rdata_end)
                    .ok_or(EdgeDnsError::MalformedName)?;
                if let Some(hit) = inspect_svcb_rdata(rdata, allow_rebind, ctx)? {
                    return Ok((Some(hit), rdata_end));
                }
            }
            _ => {}
        }
    }
    Ok((None, rdata_end))
}

fn check_cloaked_target(target: &str, ctx: &InspectContext<'_>) -> Option<ResponseInspection> {
    if target.is_empty() {
        return None;
    }
    match ctx
        .filter
        .evaluate(target, ctx.enabled_mask, ctx.paused_privacy, false)
    {
        DnsVerdict::BlockThreat { category } => Some(ResponseInspection::CnameCloakBlocked {
            cname_target: target.to_owned(),
            category,
            is_security: true,
        }),
        DnsVerdict::BlockAd { category } => Some(ResponseInspection::CnameCloakBlocked {
            cname_target: target.to_owned(),
            category,
            is_security: false,
        }),
        DnsVerdict::Allow | DnsVerdict::BlockDohCanary => None,
    }
}

fn is_rebind_v4(ip: Ipv4Addr, ctx: &InspectContext<'_>) -> bool {
    !exit_forwards_to(ip) || ctx.mesh4.contains(IpAddr::V4(ip))
}

fn is_rebind_v6(ip: Ipv6Addr, ctx: &InspectContext<'_>) -> bool {
    !exit_forwards_to_v6(ip) || ctx.mesh6_ula.contains(IpAddr::V6(ip))
}

/// Inspects RFC 9460 `SVCB` (64) / `HTTPS` (65) RDATA: `SvcPriority` (2 B), uncompressed `TargetName`,
/// and `SvcParams` (`ipv4hint` key 4, `ipv6hint` key 6) (`CORE-03`).
fn inspect_svcb_rdata(
    rdata: &[u8],
    allow_rebind: bool,
    ctx: &InspectContext<'_>,
) -> Result<Option<ResponseInspection>, EdgeDnsError> {
    if rdata.len() < 3 {
        return Err(EdgeDnsError::MalformedName);
    }
    // RFC 9460 §2.2: SvcPriority (2 bytes), followed by uncompressed TargetName.
    let (target, mut pos) = decode_uncompressed_name(rdata, 2)?;
    if let Some(hit) = check_cloaked_target(&target, ctx) {
        return Ok(Some(hit));
    }
    while pos < rdata.len() {
        let key = read_u16(rdata, pos).ok_or(EdgeDnsError::MalformedName)?;
        let val_len = read_u16(rdata, pos.saturating_add(2)).ok_or(EdgeDnsError::MalformedName)?;
        let val_start = pos.checked_add(4).ok_or(EdgeDnsError::MalformedName)?;
        let val_end = val_start
            .checked_add(usize::from(val_len))
            .ok_or(EdgeDnsError::MalformedName)?;
        let val = rdata.get(val_start..val_end).ok_or(EdgeDnsError::MalformedName)?;

        if !allow_rebind {
            if key == SVCPARAM_IPV4HINT {
                let (chunks, rem) = val.as_chunks::<4>();
                if chunks.is_empty() || !rem.is_empty() {
                    return Err(EdgeDnsError::MalformedName);
                }
                for &octets in chunks {
                    let ip = Ipv4Addr::from(octets);
                    if is_rebind_v4(ip, ctx) {
                        return Ok(Some(ResponseInspection::DnsRebinding {
                            offending_ip: IpAddr::V4(ip),
                        }));
                    }
                }
            } else if key == SVCPARAM_IPV6HINT {
                let (chunks, rem) = val.as_chunks::<16>();
                if chunks.is_empty() || !rem.is_empty() {
                    return Err(EdgeDnsError::MalformedName);
                }
                for &octets in chunks {
                    let ip = Ipv6Addr::from(octets);
                    if is_rebind_v6(ip, ctx) {
                        return Ok(Some(ResponseInspection::DnsRebinding {
                            offending_ip: IpAddr::V6(ip),
                        }));
                    }
                }
            }
        }
        pos = val_end;
    }
    Ok(None)
}

/// Decodes an uncompressed RFC 1035 wire name inside `buf` starting at `start` (used by
/// [`parse_query`] QNAME so [`build_sinkhole_reply`] never echoes a dangling pointer, and by RFC 9460
/// `SVCB`/`HTTPS` `TargetName`, which forbids compression pointers).
fn decode_uncompressed_name(buf: &[u8], start: usize) -> Result<(String, usize), EdgeDnsError> {
    let mut name = String::new();
    let mut pos = start;
    loop {
        let len_byte = *buf.get(pos).ok_or(EdgeDnsError::MalformedName)?;
        if len_byte == 0 {
            return Ok((name, pos.checked_add(1).ok_or(EdgeDnsError::MalformedName)?));
        }
        if (len_byte & 0xC0) != 0 {
            return Err(EdgeDnsError::MalformedName);
        }
        let label_len = usize::from(len_byte);
        let label_start = pos.checked_add(1).ok_or(EdgeDnsError::MalformedName)?;
        let label_end = label_start
            .checked_add(label_len)
            .ok_or(EdgeDnsError::MalformedName)?;
        let label = buf
            .get(label_start..label_end)
            .ok_or(EdgeDnsError::MalformedName)?;
        if !name.is_empty() {
            name.push('.');
        }
        if name.len().saturating_add(label.len()) > MAX_DOMAIN_LEN {
            return Err(EdgeDnsError::MalformedName);
        }
        for &b in label {
            if !b.is_ascii_graphic() || b == b'.' {
                return Err(EdgeDnsError::MalformedName);
            }
            name.push(char::from(b.to_ascii_lowercase()));
        }
        pos = label_end;
    }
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
/// Enforces RFC 1035 §4.1.4 backward-only pointers (`DNS_HEADER_LEN <= target < pos`),
/// [`MAX_POINTER_HOPS`], and [`MAX_DOMAIN_LEN`] so hostile compression pointers can never jump
/// forward, cycle, or allocate unbounded memory.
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
            if target < DNS_HEADER_LEN || target >= pos {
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
            if !b.is_ascii_graphic() || b == b'.' {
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
        let verdict = inspect_upstream_response(
            &resp,
            ExpectedResponse {
                txid: 0x1111,
                qname: "metrics.shop.example",
                qtype: QTYPE_A,
            },
            &ctx,
        )
        .unwrap();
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

        let verdict = inspect_upstream_response(
            &rebind,
            ExpectedResponse {
                txid: 0x2222,
                qname: "evil.example",
                qtype: QTYPE_A,
            },
            &ctx,
        )
        .unwrap();
        assert_eq!(
            verdict,
            ResponseInspection::DnsRebinding {
                offending_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1)),
            }
        );

        // Embedded '.' inside a wire label is rejected (`CORE-03`).
        let embedded_dot = make_query(0x3333, &[b"a.evil", b"example"], QTYPE_A);
        assert_eq!(parse_query(&embedded_dot), Err(EdgeDnsError::MalformedName));

        // Self-referential compression pointer loop must return Err(MalformedName), never hang.
        let mut loop_pkt = vec![0_u8; 18];
        loop_pkt[5] = 1; // QDCOUNT=1
        loop_pkt[12] = 0xC0;
        loop_pkt[13] = 0x0C; // points to itself!
        assert_eq!(parse_query(&loop_pkt), Err(EdgeDnsError::MalformedName));
    }

    #[test]
    fn rejects_mismatched_txid_question_and_truncated_responses() {
        let filter = DomainFilterBuilder::new().build();
        let ctx = InspectContext {
            filter: &filter,
            enabled_mask: CategoryBits::PRIVACY_MASK,
            paused_privacy: false,
            mesh4: IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0)), 24).unwrap(),
            mesh6_ula: IpNet::new(IpAddr::V6("fd5e:1c2b:3a49::".parse().unwrap()), 48).unwrap(),
            rebind_allow_suffixes: &[],
        };
        let mut resp = make_query(0x2222, &[b"evil", b"example"], QTYPE_A);
        resp[2..4].copy_from_slice(&[0x81, 0x80]);
        resp[7] = 1;
        append_rr(&mut resp, QTYPE_A, &[198, 51, 100, 1]);

        for bad_expected in [
            ExpectedResponse {
                txid: 0x9999,
                qname: "evil.example",
                qtype: QTYPE_A,
            },
            ExpectedResponse {
                txid: 0x2222,
                qname: "other.example",
                qtype: QTYPE_A,
            },
            ExpectedResponse {
                txid: 0x2222,
                qname: "evil.example",
                qtype: QTYPE_AAAA,
            },
        ] {
            assert_eq!(
                inspect_upstream_response(&resp, bad_expected, &ctx),
                Err(EdgeDnsError::ResponseMismatch)
            );
        }
        resp[2] |= 0x02; // TC=1
        assert!(is_truncated_response(&resp));
        assert_eq!(
            inspect_upstream_response(
                &resp,
                ExpectedResponse {
                    txid: 0x2222,
                    qname: "evil.example",
                    qtype: QTYPE_A,
                },
                &ctx,
            ),
            Err(EdgeDnsError::Truncated)
        );
    }

    fn append_rr(pkt: &mut Vec<u8>, rtype: u16, rdata: &[u8]) {
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&rtype.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&60_u32.to_be_bytes());
        pkt.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        pkt.extend_from_slice(rdata);
    }

    #[test]
    fn rejects_excessive_rrs_and_inspects_https_svcb_and_additional_glue() {
        let mut b = DomainFilterBuilder::new();
        b.insert("cloak.tracker.example", CategoryBits::C2);
        let filter = b.build();
        let ctx = InspectContext {
            filter: &filter,
            enabled_mask: CategoryBits::PRIVACY_MASK.union(CategoryBits::SECURITY_MASK),
            paused_privacy: false,
            mesh4: IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0)), 24).unwrap(),
            mesh6_ula: IpNet::new(IpAddr::V6("fd5e:1c2b:3a49::".parse().unwrap()), 48).unwrap(),
            rebind_allow_suffixes: &[],
        };

        let mut too_many = make_query(0x4444, &[b"many", b"example"], QTYPE_A);
        too_many[2..4].copy_from_slice(&[0x81, 0x80]);
        too_many[6..8].copy_from_slice(&65_u16.to_be_bytes());
        assert_eq!(
            inspect_upstream_response(
                &too_many,
                ExpectedResponse {
                    txid: 0x4444,
                    qname: "many.example",
                    qtype: QTYPE_A,
                },
                &ctx,
            ),
            Err(EdgeDnsError::TooManyRecords)
        );

        let mut https_cloak = make_query(0x5555, &[b"cdn", b"example"], QTYPE_HTTPS);
        https_cloak[2..4].copy_from_slice(&[0x81, 0x80]);
        https_cloak[7] = 1;
        let mut rdata = 1_u16.to_be_bytes().to_vec();
        rdata.extend_from_slice(b"\x05cloak\x07tracker\x07example\x00");
        append_rr(&mut https_cloak, QTYPE_HTTPS, &rdata);
        assert_eq!(
            inspect_upstream_response(
                &https_cloak,
                ExpectedResponse {
                    txid: 0x5555,
                    qname: "cdn.example",
                    qtype: QTYPE_HTTPS,
                },
                &ctx,
            )
            .unwrap(),
            ResponseInspection::CnameCloakBlocked {
                cname_target: String::from("cloak.tracker.example"),
                category: CategoryBits::C2,
                is_security: true,
            }
        );

        let mut svcb_rebind = make_query(0x6666, &[b"app", b"example"], QTYPE_SVCB);
        svcb_rebind[2..4].copy_from_slice(&[0x81, 0x80]);
        svcb_rebind[7] = 1;
        let mut rdata_hint = 1_u16.to_be_bytes().to_vec();
        rdata_hint.push(0);
        rdata_hint.extend_from_slice(&SVCPARAM_IPV4HINT.to_be_bytes());
        rdata_hint.extend_from_slice(&4_u16.to_be_bytes());
        rdata_hint.extend_from_slice(&[192, 168, 50, 1]);
        append_rr(&mut svcb_rebind, QTYPE_SVCB, &rdata_hint);
        assert_eq!(
            inspect_upstream_response(
                &svcb_rebind,
                ExpectedResponse {
                    txid: 0x6666,
                    qname: "app.example",
                    qtype: QTYPE_SVCB,
                },
                &ctx,
            )
            .unwrap(),
            ResponseInspection::DnsRebinding {
                offending_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1)),
            }
        );

        let mut glue_rebind = make_query(0x7777, &[b"glue", b"example"], QTYPE_A);
        glue_rebind[2..4].copy_from_slice(&[0x81, 0x80]);
        glue_rebind[11] = 1;
        append_rr(&mut glue_rebind, QTYPE_A, &[100, 80, 7, 1]);
        assert_eq!(
            inspect_upstream_response(
                &glue_rebind,
                ExpectedResponse {
                    txid: 0x7777,
                    qname: "glue.example",
                    qtype: QTYPE_A,
                },
                &ctx,
            )
            .unwrap(),
            ResponseInspection::DnsRebinding {
                offending_ip: IpAddr::V4(Ipv4Addr::new(100, 80, 7, 1)),
            }
        );
    }

    #[test]
    fn rejects_compressed_qname_and_forward_or_header_pointers() {
        // Query with QNAME pointer into the 12-byte header (offset 4 = 0x00,0x01) must be rejected.
        let mut hdr_ptr_query = vec![0_u8; 18];
        hdr_ptr_query[0..2].copy_from_slice(&0x1234_u16.to_be_bytes());
        hdr_ptr_query[4..6].copy_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
        hdr_ptr_query[12..14].copy_from_slice(&[0xC0, 0x04]); // pointer into header
        hdr_ptr_query[14..16].copy_from_slice(&QTYPE_A.to_be_bytes());
        hdr_ptr_query[16..18].copy_from_slice(&QCLASS_IN.to_be_bytes());
        assert_eq!(parse_query(&hdr_ptr_query), Err(EdgeDnsError::MalformedName));

        // Query with QNAME pointer jumping forward into trailing EDNS0/additional bytes must be rejected
        // so `build_sinkhole_reply` can never echo a dangling pointer with ARCOUNT=0.
        let mut fwd_qname_query = Vec::new();
        fwd_qname_query.extend_from_slice(&0x5678_u16.to_be_bytes());
        fwd_qname_query.extend_from_slice(&0x0100_u16.to_be_bytes());
        fwd_qname_query.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
        fwd_qname_query.extend_from_slice(&0_u16.to_be_bytes());
        fwd_qname_query.extend_from_slice(&0_u16.to_be_bytes());
        fwd_qname_query.extend_from_slice(&1_u16.to_be_bytes()); // ARCOUNT=1
        fwd_qname_query.extend_from_slice(b"\x03ads\xC0\x16"); // offset 12..18, points forward to 22
        fwd_qname_query.extend_from_slice(&QTYPE_A.to_be_bytes()); // 18..20
        fwd_qname_query.extend_from_slice(&QCLASS_IN.to_be_bytes()); // 20..22
        fwd_qname_query.extend_from_slice(b"\x07example\x03com\x00"); // 22..35
        assert_eq!(parse_query(&fwd_qname_query), Err(EdgeDnsError::MalformedName));

        // `decode_name` directly rejects forward pointers (`target > pos`), self pointers (`target == pos`),
        // and pointers into the 12-byte header (`target < 12`), while accepting backward pointers.
        assert_eq!(
            decode_name(&fwd_qname_query, DNS_HEADER_LEN),
            Err(EdgeDnsError::MalformedName)
        );
        assert_eq!(
            decode_name(&hdr_ptr_query, DNS_HEADER_LEN),
            Err(EdgeDnsError::MalformedName)
        );

        let filter = DomainFilterBuilder::new().build();
        let ctx = InspectContext {
            filter: &filter,
            enabled_mask: CategoryBits::PRIVACY_MASK.union(CategoryBits::SECURITY_MASK),
            paused_privacy: false,
            mesh4: IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0)), 24).unwrap(),
            mesh6_ula: IpNet::new(IpAddr::V6("fd5e:1c2b:3a49::".parse().unwrap()), 48).unwrap(),
            rebind_allow_suffixes: &[],
        };

        // Upstream response whose CNAME RDATA uses a forward compression pointer must be rejected.
        let mut fwd_resp = make_query(0x8888, &[b"alias", b"example"], QTYPE_A);
        fwd_resp[2..4].copy_from_slice(&[0x81, 0x80]);
        fwd_resp[7] = 1; // ANCOUNT=1
        // Answer RR starts at `fwd_resp.len()`; RDATA starts 12 B later
        // (`owner(2) + type(2) + class(2) + ttl(4) + rdlen(2)`).
        let rdata_pos = fwd_resp.len() + 12;
        let forward_target = u16::try_from(rdata_pos + 2).unwrap();
        let ptr_bytes = (0xC000_u16 | forward_target).to_be_bytes();
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&ptr_bytes); // at `rdata_pos`, points forward to `rdata_pos + 2`!
        rdata.extend_from_slice(b"\x06target\x07example\x00");
        append_rr(&mut fwd_resp, QTYPE_CNAME, &rdata);
        assert_eq!(
            inspect_upstream_response(
                &fwd_resp,
                ExpectedResponse {
                    txid: 0x8888,
                    qname: "alias.example",
                    qtype: QTYPE_A,
                },
                &ctx,
            ),
            Err(EdgeDnsError::MalformedName)
        );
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
                let _r = inspect_upstream_response(
                    &bytes,
                    ExpectedResponse {
                        txid: 0,
                        qname: "probe.example.net",
                        qtype: QTYPE_A,
                    },
                    &ctx,
                );
            }
        }
    }
}
