//! Pure safe L3/L4 packet parsing and UDP/IP reply construction for the userspace filter and DNS responder.
//!
//! Every parser operates strictly on borrowed slices with checked chunk splits and length guards so
//! truncated, malformed, or hostile IP packets can never panic or trigger out-of-bounds reads.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Minimum IPv4 header length in bytes (IHL = 5, 20 bytes).
const IPV4_MIN_HEADER_LEN: usize = 20;
/// Fixed IPv6 header length in bytes (RFC 8200).
const IPV6_HEADER_LEN: usize = 40;
/// UDP header length in bytes (RFC 768).
const UDP_HEADER_LEN: usize = 8;
/// Minimum TCP header length in bytes (data offset >= 5, 20 bytes).
const TCP_MIN_HEADER_LEN: usize = 20;
/// Minimum ICMP / `ICMPv6` header length needed for type, code, checksum, identifier, and sequence.
const ICMP_MIN_HEADER_LEN: usize = 8;
/// IPv4 Flags+Fragment-Offset mask covering the More Fragments bit (`0x2000`) and 13-bit offset (`0x1FFF`).
/// Any non-zero masked value is a fragmented packet (initial or non-initial) and is rejected fail-closed.
const IPV4_FRAG_MASK: u16 = 0x3FFF;
/// IPv6 Hop-by-Hop Options extension header number (RFC 8200 section 4.3).
const IPV6_EXT_HOP_BY_HOP: u8 = 0;
/// IPv6 Fragment extension header number (RFC 8200 section 4.5); always rejected fail-closed.
const IPV6_EXT_FRAGMENT: u8 = 44;
/// IPv6 Destination Options extension header number (RFC 8200 section 4.6).
const IPV6_EXT_DEST_OPTS: u8 = 60;
/// Maximum number of IPv6 extension headers walked before failing closed (caps parser work on hostile input).
const MAX_IPV6_EXT_HEADERS: usize = 4;

/// IP protocol number for `ICMPv4` (RFC 792).
pub(crate) const PROTO_ICMP: u8 = 1;
/// IP protocol number for TCP (RFC 9293).
pub(crate) const PROTO_TCP: u8 = 6;
/// IP protocol number for UDP (RFC 768).
pub(crate) const PROTO_UDP: u8 = 17;
/// IP next-header number for `ICMPv6` (RFC 4443).
pub(crate) const PROTO_ICMPV6: u8 = 58;

/// Default TTL / Hop Limit written into locally synthesized DNS reply packets.
const REPLY_TTL: u8 = 64;

/// Decoded L4 protocol summary of an IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum L4Info<'a> {
    /// TCP segment with source port, destination port, and flags byte.
    Tcp { src_port: u16, dst_port: u16, flags: u8 },
    /// UDP datagram with source port, destination port, and payload slice.
    Udp {
        src_port: u16,
        dst_port: u16,
        payload: &'a [u8],
    },
    /// `ICMPv4` message with type, code, and echo identifier (when applicable).
    IcmpV4 { icmp_type: u8, code: u8, id: u16 },
    /// `ICMPv6` message with type, code, and echo identifier (when applicable).
    IcmpV6 { icmp_type: u8, code: u8, id: u16 },
    /// Any other IP protocol number (always denied by Hopak's allow-only policy).
    Other(u8),
}

/// Decoded L3 + L4 header fields of an IPv4 or IPv6 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedPacket<'a> {
    /// Source IP address.
    pub(crate) src: IpAddr,
    /// Destination IP address.
    pub(crate) dst: IpAddr,
    /// Decoded L4 protocol summary.
    pub(crate) l4: L4Info<'a>,
}

/// Parses an IPv4 or IPv6 packet into its source/destination addresses and L4 header summary.
///
/// Returns `None` for empty, truncated, malformed, or fragmented packets (both IPv4 `MF != 0` /
/// `frag_offset != 0` and IPv6 Fragment extension header 44), or packets exceeding [`MAX_IPV6_EXT_HEADERS`]
/// chained IPv6 extension headers.
pub(crate) fn parse_ip_packet(packet: &[u8]) -> Option<ParsedPacket<'_>> {
    let &first = packet.first()?;
    let version = first >> 4;
    match version {
        4 => parse_ipv4(packet),
        6 => parse_ipv6(packet),
        _ => None,
    }
}

fn parse_ipv4(packet: &[u8]) -> Option<ParsedPacket<'_>> {
    let (hdr, _) = packet.split_first_chunk::<IPV4_MIN_HEADER_LEN>()?;
    let ihl_words = usize::from(hdr[0] & 0x0F);
    let hdr_len = ihl_words.checked_mul(4)?;
    if hdr_len < IPV4_MIN_HEADER_LEN || hdr_len > packet.len() {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    if total_len < hdr_len || total_len > packet.len() {
        return None;
    }
    // Reject ALL IPv4 fragments (both initial MF=1 and non-initial frag_offset!=0): Hopak enforces
    // MTU 1280 + PMTU/MSS clamping inside the mesh so fragmented packets cannot split L4 headers.
    let frag_field = u16::from_be_bytes([hdr[6], hdr[7]]);
    if frag_field & IPV4_FRAG_MASK != 0 {
        return None;
    }
    let proto = hdr[9];
    let src = IpAddr::V4(Ipv4Addr::new(hdr[12], hdr[13], hdr[14], hdr[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(hdr[16], hdr[17], hdr[18], hdr[19]));
    let payload = packet.get(hdr_len..total_len)?;
    let l4 = parse_l4(proto, payload, false)?;
    Some(ParsedPacket { src, dst, l4 })
}

fn parse_ipv6(packet: &[u8]) -> Option<ParsedPacket<'_>> {
    let (hdr, rest) = packet.split_first_chunk::<IPV6_HEADER_LEN>()?;
    let payload_len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
    let mut payload = rest.get(..payload_len)?;
    let mut next_hdr = hdr[6];
    let src_bytes: [u8; 16] = hdr.get(8..24)?.try_into().ok()?;
    let dst_bytes: [u8; 16] = hdr.get(24..40)?.try_into().ok()?;
    let src = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst = IpAddr::V6(Ipv6Addr::from(dst_bytes));

    // Walk bounded Hop-by-Hop (0) and Destination Options (60) headers so an unprivileged sender
    // cannot hide a TCP/UDP L4 header behind extension headers; reject Fragment (44) fail-closed.
    let mut ext_hops = 0_usize;
    loop {
        match next_hdr {
            IPV6_EXT_FRAGMENT => return None,
            IPV6_EXT_HOP_BY_HOP | IPV6_EXT_DEST_OPTS => {
                if ext_hops >= MAX_IPV6_EXT_HEADERS {
                    return None;
                }
                let (ext_hdr, _) = payload.split_first_chunk::<2>()?;
                let next = ext_hdr[0];
                let ext_len = usize::from(ext_hdr[1]).checked_add(1)?.checked_mul(8)?;
                payload = payload.get(ext_len..)?;
                next_hdr = next;
                ext_hops = ext_hops.saturating_add(1);
            }
            _ => break,
        }
    }

    let l4 = parse_l4(next_hdr, payload, true)?;
    Some(ParsedPacket { src, dst, l4 })
}

fn parse_l4(proto: u8, payload: &[u8], is_v6: bool) -> Option<L4Info<'_>> {
    match proto {
        PROTO_TCP => {
            let (tcp, _) = payload.split_first_chunk::<TCP_MIN_HEADER_LEN>()?;
            let data_offset_words = usize::from(tcp[12] >> 4);
            let tcp_len = data_offset_words.checked_mul(4)?;
            if tcp_len < TCP_MIN_HEADER_LEN || tcp_len > payload.len() {
                return None;
            }
            let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
            let flags = tcp[13];
            Some(L4Info::Tcp {
                src_port,
                dst_port,
                flags,
            })
        }
        PROTO_UDP => {
            let (udp, udp_rest) = payload.split_first_chunk::<UDP_HEADER_LEN>()?;
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
            let data_len = udp_len.checked_sub(UDP_HEADER_LEN)?;
            let data = udp_rest.get(..data_len)?;
            Some(L4Info::Udp {
                src_port,
                dst_port,
                payload: data,
            })
        }
        PROTO_ICMP if !is_v6 => {
            let (icmp, _) = payload.split_first_chunk::<ICMP_MIN_HEADER_LEN>()?;
            Some(L4Info::IcmpV4 {
                icmp_type: icmp[0],
                code: icmp[1],
                id: u16::from_be_bytes([icmp[4], icmp[5]]),
            })
        }
        PROTO_ICMPV6 if is_v6 => {
            let (icmp, _) = payload.split_first_chunk::<ICMP_MIN_HEADER_LEN>()?;
            Some(L4Info::IcmpV6 {
                icmp_type: icmp[0],
                code: icmp[1],
                id: u16::from_be_bytes([icmp[4], icmp[5]]),
            })
        }
        other => Some(L4Info::Other(other)),
    }
}

/// Builds a complete IPv4 or IPv6 + UDP packet with valid header and UDP checksums.
///
/// Returns `None` if `src` and `dst` have mismatched IP families or if the resulting packet exceeds
/// `u16::MAX` bytes.
pub(crate) fn build_udp_ip_packet(
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => build_udp_ipv4(s, src_port, d, dst_port, payload),
        (IpAddr::V6(s), IpAddr::V6(d)) => build_udp_ipv6(s, src_port, d, dst_port, payload),
        _ => None,
    }
}

fn build_udp_ipv4(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(UDP_HEADER_LEN.checked_add(payload.len())?).ok()?;
    let total_len = u16::try_from(IPV4_MIN_HEADER_LEN.checked_add(usize::from(udp_len))?).ok()?;

    let mut out = Vec::with_capacity(usize::from(total_len));
    // IPv4 header (20 bytes, checksum filled after construction).
    let mut ip_hdr = [0_u8; IPV4_MIN_HEADER_LEN];
    ip_hdr[0] = 0x45; // Version 4, IHL 5.
    ip_hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip_hdr[8] = REPLY_TTL;
    ip_hdr[9] = PROTO_UDP;
    ip_hdr[12..16].copy_from_slice(&src.octets());
    ip_hdr[16..20].copy_from_slice(&dst.octets());
    let hdr_cksum = finalize_checksum(ones_complement_sum(&ip_hdr));
    ip_hdr[10..12].copy_from_slice(&hdr_cksum.to_be_bytes());

    let mut udp_hdr = [0_u8; UDP_HEADER_LEN];
    udp_hdr[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp_hdr[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp_hdr[4..6].copy_from_slice(&udp_len.to_be_bytes());

    let mut sum = 0_u32;
    sum = sum.wrapping_add(ones_complement_sum(&src.octets()));
    sum = sum.wrapping_add(ones_complement_sum(&dst.octets()));
    sum = sum.wrapping_add(u32::from(PROTO_UDP));
    sum = sum.wrapping_add(u32::from(udp_len));
    sum = sum.wrapping_add(ones_complement_sum(&udp_hdr));
    sum = sum.wrapping_add(ones_complement_sum(payload));
    let mut udp_cksum = finalize_checksum(sum);
    if udp_cksum == 0 {
        udp_cksum = 0xFFFF;
    }
    udp_hdr[6..8].copy_from_slice(&udp_cksum.to_be_bytes());

    out.extend_from_slice(&ip_hdr);
    out.extend_from_slice(&udp_hdr);
    out.extend_from_slice(payload);
    Some(out)
}

fn build_udp_ipv6(
    src: Ipv6Addr,
    src_port: u16,
    dst: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(UDP_HEADER_LEN.checked_add(payload.len())?).ok()?;
    let total_len = IPV6_HEADER_LEN.checked_add(usize::from(udp_len))?;

    let mut out = Vec::with_capacity(total_len);
    let mut ip_hdr = [0_u8; IPV6_HEADER_LEN];
    ip_hdr[0] = 0x60; // Version 6.
    ip_hdr[4..6].copy_from_slice(&udp_len.to_be_bytes());
    ip_hdr[6] = PROTO_UDP;
    ip_hdr[7] = REPLY_TTL;
    ip_hdr[8..24].copy_from_slice(&src.octets());
    ip_hdr[24..40].copy_from_slice(&dst.octets());

    let mut udp_hdr = [0_u8; UDP_HEADER_LEN];
    udp_hdr[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp_hdr[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp_hdr[4..6].copy_from_slice(&udp_len.to_be_bytes());

    // RFC 8200 section 8.1: IPv6 UDP checksum is mandatory over pseudo-header + UDP header + payload.
    let mut sum = 0_u32;
    sum = sum.wrapping_add(ones_complement_sum(&src.octets()));
    sum = sum.wrapping_add(ones_complement_sum(&dst.octets()));
    sum = sum.wrapping_add(u32::from(udp_len));
    sum = sum.wrapping_add(u32::from(PROTO_UDP));
    sum = sum.wrapping_add(ones_complement_sum(&udp_hdr));
    sum = sum.wrapping_add(ones_complement_sum(payload));
    let mut udp_cksum = finalize_checksum(sum);
    if udp_cksum == 0 {
        udp_cksum = 0xFFFF;
    }
    udp_hdr[6..8].copy_from_slice(&udp_cksum.to_be_bytes());

    out.extend_from_slice(&ip_hdr);
    out.extend_from_slice(&udp_hdr);
    out.extend_from_slice(payload);
    Some(out)
}

fn ones_complement_sum(bytes: &[u8]) -> u32 {
    let mut sum = 0_u32;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for &pair in chunks {
        let word = u16::from_be_bytes(pair);
        sum = sum.wrapping_add(u32::from(word));
    }
    if let Some(&last) = remainder.first() {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([last, 0])));
    }
    sum
}

fn finalize_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF).wrapping_add(sum >> 16);
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the loop above folded all upper bits into the low 16 bits"
    )]
    {
        !(sum as u16)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ipv4_and_ipv6_udp_packets() {
        let payload = b"hello-mesh";
        let v4 = build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(100, 80, 7, 2)),
            5353,
            IpAddr::V4(Ipv4Addr::new(100, 80, 7, 1)),
            53,
            payload,
        )
        .expect("valid v4 packet");
        let parsed = parse_ip_packet(&v4).expect("parse v4");
        assert_eq!(parsed.src, IpAddr::V4(Ipv4Addr::new(100, 80, 7, 2)));
        assert_eq!(parsed.dst, IpAddr::V4(Ipv4Addr::new(100, 80, 7, 1)));
        assert_eq!(
            parsed.l4,
            L4Info::Udp {
                src_port: 5353,
                dst_port: 53,
                payload,
            }
        );

        let s6: Ipv6Addr = "fd5e:1c2b:3a49::2".parse().expect("v6");
        let d6: Ipv6Addr = "fd5e:1c2b:3a49:ffff::53".parse().expect("v6");
        let v6 =
            build_udp_ip_packet(IpAddr::V6(s6), 44444, IpAddr::V6(d6), 53, payload).expect("valid v6 packet");
        let parsed6 = parse_ip_packet(&v6).expect("parse v6");
        assert_eq!(parsed6.src, IpAddr::V6(s6));
        assert_eq!(parsed6.dst, IpAddr::V6(d6));
        assert_eq!(
            parsed6.l4,
            L4Info::Udp {
                src_port: 44444,
                dst_port: 53,
                payload,
            }
        );
    }

    #[test]
    fn rejects_malformed_and_truncated_packets() {
        assert!(parse_ip_packet(&[]).is_none());
        assert!(parse_ip_packet(&[0x45, 0x00, 0x00]).is_none());
        assert!(parse_ip_packet(&[0x60, 0x00, 0x00]).is_none());
        assert!(parse_ip_packet(&[0x30; 40]).is_none());
    }

    #[test]
    fn rejects_all_ipv4_fragments_but_accepts_df_flag() {
        let mut v4 = build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(100, 80, 7, 2)),
            5353,
            IpAddr::V4(Ipv4Addr::new(100, 80, 7, 1)),
            53,
            b"ok",
        )
        .expect("valid v4");

        // DF=1, MF=0, offset=0 must pass.
        v4[6] = 0x40;
        v4[7] = 0x00;
        assert!(parse_ip_packet(&v4).is_some());

        // Initial fragment (MF=1, offset=0) must be rejected.
        v4[6] = 0x20;
        v4[7] = 0x00;
        assert!(parse_ip_packet(&v4).is_none());

        // Non-initial fragment (MF=0, offset=1) must be rejected.
        v4[6] = 0x00;
        v4[7] = 0x01;
        assert!(parse_ip_packet(&v4).is_none());

        // Middle fragment (MF=1, offset=8) must be rejected.
        v4[6] = 0x20;
        v4[7] = 0x08;
        assert!(parse_ip_packet(&v4).is_none());
    }

    #[test]
    fn walks_bounded_ipv6_ext_headers_and_rejects_fragments() {
        let s6: Ipv6Addr = "fd5e:1c2b:3a49::2".parse().expect("v6");
        let d6: Ipv6Addr = "fd5e:1c2b:3a49::1".parse().expect("v6");

        let build_v6_with_exts = |exts: &[(u8, u8)], final_next: u8, l4: &[u8]| -> Vec<u8> {
            let mut body = Vec::new();
            for (idx, &(_, hdr_ext_len)) in exts.iter().enumerate() {
                let next = exts.get(idx + 1).map(|&(nh, _)| nh).unwrap_or(final_next);
                let len = (usize::from(hdr_ext_len) + 1) * 8;
                body.push(next);
                body.push(hdr_ext_len);
                body.resize(body.len() + len - 2, 0);
            }
            body.extend_from_slice(l4);

            let first_next = exts.first().map(|&(nh, _)| nh).unwrap_or(final_next);
            let mut pkt = vec![0_u8; IPV6_HEADER_LEN];
            pkt[0] = 0x60;
            let plen = u16::try_from(body.len()).expect("fits u16");
            pkt[4..6].copy_from_slice(&plen.to_be_bytes());
            pkt[6] = first_next;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s6.octets());
            pkt[24..40].copy_from_slice(&d6.octets());
            pkt.extend_from_slice(&body);
            pkt
        };

        // 20-byte TCP segment targeting control port 8765.
        let mut tcp = [0_u8; 20];
        tcp[0..2].copy_from_slice(&44000_u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&8765_u16.to_be_bytes());
        tcp[12] = 0x50; // data offset = 5 words
        tcp[13] = 0x02; // SYN

        // Destination Options (60) -> TCP is walked so L4 TCP dst_port=8765 is exposed.
        let pkt_dest_opt = build_v6_with_exts(&[(IPV6_EXT_DEST_OPTS, 0)], PROTO_TCP, &tcp);
        let parsed = parse_ip_packet(&pkt_dest_opt).expect("walk 1 ext header");
        assert_eq!(
            parsed.l4,
            L4Info::Tcp {
                src_port: 44000,
                dst_port: 8765,
                flags: 0x02,
            }
        );

        // Chaining 4 Hop-by-Hop / DestOpts headers succeeds (at MAX_IPV6_EXT_HEADERS).
        let pkt_4 = build_v6_with_exts(
            &[
                (IPV6_EXT_HOP_BY_HOP, 0),
                (IPV6_EXT_DEST_OPTS, 1),
                (IPV6_EXT_DEST_OPTS, 0),
                (IPV6_EXT_DEST_OPTS, 0),
            ],
            PROTO_TCP,
            &tcp,
        );
        assert!(matches!(
            parse_ip_packet(&pkt_4).map(|p| p.l4),
            Some(L4Info::Tcp { dst_port: 8765, .. })
        ));

        // 5 chained extension headers exceed MAX_IPV6_EXT_HEADERS and fail closed.
        let pkt_5 = build_v6_with_exts(
            &[
                (IPV6_EXT_HOP_BY_HOP, 0),
                (IPV6_EXT_DEST_OPTS, 0),
                (IPV6_EXT_DEST_OPTS, 0),
                (IPV6_EXT_DEST_OPTS, 0),
                (IPV6_EXT_DEST_OPTS, 0),
            ],
            PROTO_TCP,
            &tcp,
        );
        assert!(parse_ip_packet(&pkt_5).is_none());

        // IPv6 Fragment header (44) directly or after Hop-by-Hop is rejected.
        let pkt_frag_direct = build_v6_with_exts(&[(IPV6_EXT_FRAGMENT, 0)], PROTO_TCP, &tcp);
        assert!(parse_ip_packet(&pkt_frag_direct).is_none());

        let pkt_frag_nested = build_v6_with_exts(
            &[(IPV6_EXT_HOP_BY_HOP, 0), (IPV6_EXT_FRAGMENT, 0)],
            PROTO_TCP,
            &tcp,
        );
        assert!(parse_ip_packet(&pkt_frag_nested).is_none());

        // Truncated extension header length fails closed without panicking.
        let mut truncated = build_v6_with_exts(&[(IPV6_EXT_DEST_OPTS, 0)], PROTO_TCP, &tcp);
        truncated[IPV6_HEADER_LEN + 1] = 20; // claims 168 bytes of ext header
        assert!(parse_ip_packet(&truncated).is_none());
    }
}
