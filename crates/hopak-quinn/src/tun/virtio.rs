//! Pure-Rust Linux `virtio_net_hdr` (`IFF_VNET_HDR`) parsing, RFC 1071 checksum completion, and
//! TCP/IPv4 + TCP/IPv6 GSO segmentation for [`crate::tun::Framing::VirtioNetV1`].

use bytes::Bytes;

use crate::slab::BytesSlabPool;

/// Size in bytes of Linux's legacy `struct virtio_net_hdr` (`IFF_VNET_HDR` default).
pub const VIRTIO_NET_HDR_LEN: usize = 10;
/// `virtio_net_hdr.flags`: transport layer requires checksum completion (`CHECKSUM_PARTIAL`).
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
/// `virtio_net_hdr.flags`: checksum was already validated by the device.
pub const VIRTIO_NET_HDR_F_DATA_VALID: u8 = 2;
/// `virtio_net_hdr.gso_type`: non-GSO single IP packet.
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
/// `virtio_net_hdr.gso_type`: IPv4 TCP Segmentation Offload (`TSO`).
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
/// `virtio_net_hdr.gso_type`: IPv4 UDP Fragmentation Offload (`UFO`).
pub const VIRTIO_NET_HDR_GSO_UDP: u8 = 3;
/// `virtio_net_hdr.gso_type`: IPv6 TCP Segmentation Offload (`TSO`).
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
/// `virtio_net_hdr.gso_type` high flag bit indicating TCP ECN (`CWR`) on the first segment.
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

/// Maximum TUN read buffer capacity for [`crate::tun::Framing::VirtioNetV1`] (`10 + 65536`).
pub(crate) const VIRTIO_READ_BUF_LEN: usize = VIRTIO_NET_HDR_LEN + 65_536;

pub(crate) const IPPROTO_TCP: u8 = 6;
pub(crate) const IPPROTO_UDP: u8 = 17;
pub(crate) const IPV4_MIN_HDR_LEN: usize = 20;
pub(crate) const IPV6_HDR_LEN: usize = 40;
pub(crate) const TCP_MIN_HDR_LEN: usize = 20;
pub(crate) const TCP_CSUM_OFFSET: u16 = 16;

pub(crate) const TCP_FIN: u8 = 0x01;
pub(crate) const TCP_SYN: u8 = 0x02;
pub(crate) const TCP_RST: u8 = 0x04;
pub(crate) const TCP_PSH: u8 = 0x08;
pub(crate) const TCP_URG: u8 = 0x20;
pub(crate) const TCP_CWR: u8 = 0x80;
/// TCP flags placed strictly on the final segment of a GSO/GRO super-packet.
pub(crate) const TCP_TERMINAL_FLAGS: u8 = TCP_FIN | TCP_PSH;

/// Linux 10-byte `struct virtio_net_hdr` (`IFF_VNET_HDR`, host native byte order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioNetHdr {
    /// Offload flag bits (`VIRTIO_NET_HDR_F_*`).
    pub flags: u8,
    /// Segmentation offload type (`VIRTIO_NET_HDR_GSO_*`, optionally OR'd with `ECN`).
    pub gso_type: u8,
    /// Combined IP + transport header length in bytes.
    pub hdr_len: u16,
    /// Maximum transport payload length per segment (TCP MSS).
    pub gso_size: u16,
    /// Byte offset from the start of the IP packet where partial checksumming starts.
    pub csum_start: u16,
    /// Byte offset from `csum_start` to the 16-bit checksum field.
    pub csum_offset: u16,
}

impl VirtioNetHdr {
    /// Zeroed `GSO_NONE` header for ordinary non-offloaded IP packets.
    pub const NONE: Self = Self {
        flags: 0,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 0,
        csum_offset: 0,
    };

    /// Parses a 10-byte `virtio_net_hdr` from the front of `raw`.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let [flags, gso_type, h0, h1, g0, g1, s0, s1, o0, o1]: [u8; VIRTIO_NET_HDR_LEN] =
            raw.get(..VIRTIO_NET_HDR_LEN)?.try_into().ok()?;
        Some(Self {
            flags,
            gso_type,
            hdr_len: u16::from_ne_bytes([h0, h1]),
            gso_size: u16::from_ne_bytes([g0, g1]),
            csum_start: u16::from_ne_bytes([s0, s1]),
            csum_offset: u16::from_ne_bytes([o0, o1]),
        })
    }

    /// Encodes this header into its 10-byte host-endian wire representation.
    pub fn to_bytes(self) -> [u8; VIRTIO_NET_HDR_LEN] {
        let [h0, h1] = self.hdr_len.to_ne_bytes();
        let [g0, g1] = self.gso_size.to_ne_bytes();
        let [s0, s1] = self.csum_start.to_ne_bytes();
        let [o0, o1] = self.csum_offset.to_ne_bytes();
        [self.flags, self.gso_type, h0, h1, g0, g1, s0, s1, o0, o1]
    }
}

/// Computes the un-folded RFC 1071 ones'-complement sum of 16-bit big-endian words in `bytes`.
pub(crate) fn checksum_add(bytes: &[u8]) -> u32 {
    let mut sum = 0_u32;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for &[hi, lo] in chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([hi, lo])));
    }
    if let [odd] = *remainder {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([odd, 0])));
    }
    sum
}

/// Folds a 32-bit ones'-complement accumulator down to 16 bits without inverting.
pub(crate) fn checksum_fold_raw(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    #[expect(clippy::cast_possible_truncation, reason = "folded sum is strictly <= 0xFFFF")]
    let folded = sum as u16;
    folded
}

/// Folds and bitwise-inverts a 32-bit ones'-complement accumulator into an RFC 1071 checksum.
pub(crate) fn checksum_fold(sum: u32) -> u16 {
    !checksum_fold_raw(sum)
}

/// Computes the RFC 791 IPv4 header checksum (treating bytes `10..12` as zero).
pub(crate) fn ipv4_header_checksum(ip_hdr: &[u8]) -> u16 {
    let before = ip_hdr.get(..10).unwrap_or(&[]);
    let after = ip_hdr.get(12..).unwrap_or(&[]);
    checksum_fold(checksum_add(before).wrapping_add(checksum_add(after)))
}

/// Walks standard RFC 8200 IPv6 extension headers (Hop-by-Hop `0` and Destination Options `60`)
/// to locate `target_proto`, excluding Routing Header (`43`, whose RFC 8200 §8.1 final destination
/// alters the upper-layer pseudo-header, `CRYPTO-08`), Fragment (`44`), and malformed chains, and
/// bounding traversal to at most 8 extension headers.
pub(crate) fn find_ipv6_proto_offset(payload: &[u8], pkt_len: usize, target_proto: u8) -> Option<usize> {
    const MAX_IPV6_EXT_HEADERS: usize = 8;
    let mut next_hdr = *payload.get(6)?;
    let mut offset = IPV6_HDR_LEN;
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        if next_hdr == target_proto {
            return Some(offset);
        }
        match next_hdr {
            0 | 60 => {
                let nh = *payload.get(offset)?;
                let ext_len = (usize::from(*payload.get(offset.checked_add(1)?)?) + 1) * 8;
                offset = offset.checked_add(ext_len)?;
                if offset > pkt_len {
                    return None;
                }
                next_hdr = nh;
            }
            _ => return None,
        }
    }
    None
}

/// Finalizes a Linux `VIRTIO_NET_HDR_F_NEEDS_CSUM` (`CHECKSUM_PARTIAL`) checksum in place.
///
/// The kernel pre-populates `pkt[csum_start + csum_offset .. +2]` with the un-inverted pseudo-header
/// sum; summing `pseudo_seed + pkt[csum_start..]` (with the checksum slot zeroed) produces the exact
/// RFC 1071 transport checksum for TCP, UDP, and `ICMPv6`.
pub fn finalize_partial_checksum(pkt: &mut [u8], csum_start: usize, csum_offset: usize) -> bool {
    let Some(csum_pos) = csum_start.checked_add(csum_offset) else {
        return false;
    };
    let Some(csum_end) = csum_pos.checked_add(2) else {
        return false;
    };
    if csum_start >= pkt.len() || csum_end > pkt.len() {
        return false;
    }

    let is_udp = is_udp_packet(pkt, csum_start, csum_offset);
    let Some(seed_bytes) = pkt.get(csum_pos..csum_end) else {
        return false;
    };
    let Ok(seed_arr) = <[u8; 2]>::try_from(seed_bytes) else {
        return false;
    };
    let pseudo_seed = u32::from(u16::from_be_bytes(seed_arr));

    if let Some(slot) = pkt.get_mut(csum_pos..csum_end) {
        slot.copy_from_slice(&[0, 0]);
    }
    let Some(l4) = pkt.get(csum_start..) else {
        return false;
    };
    let mut csum = checksum_fold(pseudo_seed.wrapping_add(checksum_add(l4)));
    if is_udp && csum == 0 {
        csum = 0xFFFF;
    }
    if let Some(slot) = pkt.get_mut(csum_pos..csum_end) {
        slot.copy_from_slice(&csum.to_be_bytes());
    }
    true
}

fn is_udp_packet(pkt: &[u8], csum_start: usize, csum_offset: usize) -> bool {
    if csum_offset != 6 {
        return false;
    }
    match pkt.first().map(|b| b >> 4) {
        Some(4) => pkt.get(9).copied() == Some(IPPROTO_UDP) && csum_start >= IPV4_MIN_HDR_LEN,
        Some(6) => find_ipv6_proto_offset(pkt, pkt.len(), IPPROTO_UDP) == Some(csum_start),
        _ => false,
    }
}

/// Decodes a `Framing::VirtioNetV1` frame (`[virtio_net_hdr(10B) || IP packet]`), completing partial
/// checksums and segmenting `GSO_TCPV4` / `GSO_TCPV6` super-packets into MTU-sized L3 IP packets.
pub fn decode_virtio_frame(raw: &[u8], emit: &mut impl FnMut(Bytes)) {
    let mut pool = BytesSlabPool::new(raw.len().max(4096), 2);
    decode_virtio_frame_with_pool(raw, &mut pool, emit);
}

pub(crate) fn decode_virtio_frame_with_pool(
    raw: &[u8],
    pool: &mut BytesSlabPool,
    emit: &mut impl FnMut(Bytes),
) {
    let Some(hdr) = VirtioNetHdr::parse(raw) else {
        return;
    };
    let Some(payload) = raw.get(VIRTIO_NET_HDR_LEN..) else {
        return;
    };
    if payload.is_empty() {
        return;
    }

    let base_gso = hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
    let has_ecn = (hdr.gso_type & VIRTIO_NET_HDR_GSO_ECN) != 0;
    let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;

    match base_gso {
        VIRTIO_NET_HDR_GSO_TCPV4 => segment_tcp_v4(payload, hdr, has_ecn, pool, emit),
        VIRTIO_NET_HDR_GSO_TCPV6 => segment_tcp_v6(payload, hdr, has_ecn, pool, emit),
        // `VIRTIO_NET_HDR_GSO_NONE` and any non-TCP offload types pass through with partial checksum
        // completion when requested.
        _ => emit_non_gso(payload, hdr, needs_csum, pool, emit),
    }
}

fn emit_non_gso(
    payload: &[u8],
    hdr: VirtioNetHdr,
    needs_csum: bool,
    pool: &mut BytesSlabPool,
    emit: &mut impl FnMut(Bytes),
) {
    if !needs_csum {
        emit(pool.copy_slice(payload));
        return;
    }
    let pkt = pool.alloc_and_patch(payload.len(), |buf| {
        buf.extend_from_slice(payload);
        let _ok = finalize_partial_checksum(buf, usize::from(hdr.csum_start), usize::from(hdr.csum_offset));
    });
    emit(pkt);
}

struct TcpGsoParts<'a> {
    base_headers: &'a [u8],
    tcp_data: &'a [u8],
    tcp_offset: usize,
    tcp_hdr_len: usize,
    base_ip_id: u16,
    base_seq: u32,
    orig_flags: u8,
    pseudo_base: u32,
}

fn parse_tcp_gso_v4(payload: &[u8]) -> Option<TcpGsoParts<'_>> {
    let ver_ihl = *payload.first()?;
    if (ver_ihl >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ver_ihl & 0x0F) * 4;
    if ihl < IPV4_MIN_HDR_LEN
        || payload.len() < ihl + TCP_MIN_HDR_LEN
        || payload.get(9).copied() != Some(IPPROTO_TCP)
    {
        return None;
    }
    let ip_total = usize::from(u16::from_be_bytes(payload.get(2..4)?.try_into().ok()?));
    let pkt_len = if ip_total == 0 {
        payload.len()
    } else if ip_total >= ihl + TCP_MIN_HDR_LEN && ip_total <= payload.len() {
        ip_total
    } else {
        return None;
    };
    let base_ip_id = u16::from_be_bytes(payload.get(4..6)?.try_into().ok()?);
    let pseudo_base = checksum_add(payload.get(12..20)?).wrapping_add(u32::from(IPPROTO_TCP));
    parse_tcp_gso_common(payload, pkt_len, ihl, base_ip_id, pseudo_base)
}

fn parse_tcp_gso_v6(payload: &[u8]) -> Option<TcpGsoParts<'_>> {
    if (*payload.first()? >> 4) != 6 || payload.len() < IPV6_HDR_LEN + TCP_MIN_HDR_LEN {
        return None;
    }
    let v6_pay = usize::from(u16::from_be_bytes(payload.get(4..6)?.try_into().ok()?));
    let pkt_len = if v6_pay == 0 {
        payload.len()
    } else if let Some(total) = IPV6_HDR_LEN.checked_add(v6_pay)
        && total >= IPV6_HDR_LEN + TCP_MIN_HDR_LEN
        && total <= payload.len()
    {
        total
    } else {
        return None;
    };
    let tcp_offset = find_ipv6_proto_offset(payload, pkt_len, IPPROTO_TCP)?;
    let pseudo_base = checksum_add(payload.get(8..40)?).wrapping_add(u32::from(IPPROTO_TCP));
    parse_tcp_gso_common(payload, pkt_len, tcp_offset, 0, pseudo_base)
}

fn parse_tcp_gso_common(
    payload: &[u8],
    pkt_len: usize,
    tcp_offset: usize,
    base_ip_id: u16,
    pseudo_base: u32,
) -> Option<TcpGsoParts<'_>> {
    let tcp_hdr_len = usize::from(*payload.get(tcp_offset.checked_add(12)?)? >> 4) * 4;
    let headers_len = tcp_offset.checked_add(tcp_hdr_len)?;
    if tcp_hdr_len < TCP_MIN_HDR_LEN || headers_len > pkt_len {
        return None;
    }
    let base_seq = u32::from_be_bytes(payload.get(tcp_offset + 4..tcp_offset + 8)?.try_into().ok()?);
    let orig_flags = *payload.get(tcp_offset + 13)?;
    Some(TcpGsoParts {
        base_headers: payload.get(..headers_len)?,
        tcp_data: payload.get(headers_len..pkt_len)?,
        tcp_offset,
        tcp_hdr_len,
        base_ip_id,
        base_seq,
        orig_flags,
        pseudo_base,
    })
}

fn segment_flags(orig_flags: u8, is_first: bool, is_last: bool, has_ecn: bool) -> u8 {
    let mut flags = orig_flags;
    if !is_last {
        flags &= !TCP_TERMINAL_FLAGS;
    }
    if !is_first && (has_ecn || (orig_flags & TCP_CWR) != 0) {
        flags &= !TCP_CWR;
    }
    flags
}

fn segment_tcp_v4(
    payload: &[u8],
    hdr: VirtioNetHdr,
    has_ecn: bool,
    pool: &mut BytesSlabPool,
    emit: &mut impl FnMut(Bytes),
) {
    let Some(parts) = parse_tcp_gso_v4(payload) else {
        return;
    };
    let gso_size = usize::from(hdr.gso_size);
    if gso_size == 0 || parts.tcp_data.len() <= gso_size {
        emit_single_tcp_v4(
            &parts,
            parts.tcp_data,
            parts.base_ip_id,
            parts.base_seq,
            parts.orig_flags,
            pool,
            emit,
        );
        return;
    }
    let num_segs = parts.tcp_data.len().div_ceil(gso_size);
    for (seg_idx, chunk) in parts.tcp_data.chunks(gso_size).enumerate() {
        let seg_idx_u16 = u16::try_from(seg_idx).unwrap_or(0);
        let data_offset = u32::try_from(seg_idx.saturating_mul(gso_size)).unwrap_or(0);
        let flags = segment_flags(parts.orig_flags, seg_idx == 0, seg_idx + 1 == num_segs, has_ecn);
        emit_single_tcp_v4(
            &parts,
            chunk,
            parts.base_ip_id.wrapping_add(seg_idx_u16),
            parts.base_seq.wrapping_add(data_offset),
            flags,
            pool,
            emit,
        );
    }
}

fn emit_single_tcp_v4(
    parts: &TcpGsoParts<'_>,
    chunk: &[u8],
    ip_id: u16,
    seq: u32,
    flags: u8,
    pool: &mut BytesSlabPool,
    emit: &mut impl FnMut(Bytes),
) {
    let seg_len = parts.base_headers.len().saturating_add(chunk.len());
    let Ok(total_u16) = u16::try_from(seg_len) else {
        return;
    };
    let Ok(tcp_len_u16) = u16::try_from(parts.tcp_hdr_len.saturating_add(chunk.len())) else {
        return;
    };
    let pkt = pool.alloc_and_patch(seg_len, |buf| {
        buf.extend_from_slice(parts.base_headers);
        buf.extend_from_slice(chunk);
        if let Some(len_slot) = buf.get_mut(2..4) {
            len_slot.copy_from_slice(&total_u16.to_be_bytes());
        }
        if let Some(id_slot) = buf.get_mut(4..6) {
            id_slot.copy_from_slice(&ip_id.to_be_bytes());
        }
        if let Some(ip_hdr) = buf.get_mut(..parts.tcp_offset) {
            let ip_csum = ipv4_header_checksum(ip_hdr);
            if let Some(csum_slot) = ip_hdr.get_mut(10..12) {
                csum_slot.copy_from_slice(&ip_csum.to_be_bytes());
            }
        }
        patch_tcp_header(buf, parts.tcp_offset, seq, flags, parts.pseudo_base, tcp_len_u16);
    });
    emit(pkt);
}

fn segment_tcp_v6(
    payload: &[u8],
    hdr: VirtioNetHdr,
    has_ecn: bool,
    pool: &mut BytesSlabPool,
    emit: &mut impl FnMut(Bytes),
) {
    let Some(parts) = parse_tcp_gso_v6(payload) else {
        return;
    };
    let gso_size = usize::from(hdr.gso_size);
    if gso_size == 0 || parts.tcp_data.len() <= gso_size {
        emit_single_tcp_v6(
            &parts,
            parts.tcp_data,
            parts.base_seq,
            parts.orig_flags,
            pool,
            emit,
        );
        return;
    }
    let num_segs = parts.tcp_data.len().div_ceil(gso_size);
    for (seg_idx, chunk) in parts.tcp_data.chunks(gso_size).enumerate() {
        let data_offset = u32::try_from(seg_idx.saturating_mul(gso_size)).unwrap_or(0);
        let flags = segment_flags(parts.orig_flags, seg_idx == 0, seg_idx + 1 == num_segs, has_ecn);
        emit_single_tcp_v6(
            &parts,
            chunk,
            parts.base_seq.wrapping_add(data_offset),
            flags,
            pool,
            emit,
        );
    }
}

fn emit_single_tcp_v6(
    parts: &TcpGsoParts<'_>,
    chunk: &[u8],
    seq: u32,
    flags: u8,
    pool: &mut BytesSlabPool,
    emit: &mut impl FnMut(Bytes),
) {
    let seg_len = parts.base_headers.len().saturating_add(chunk.len());
    let Ok(v6_pay_u16) = u16::try_from(seg_len.saturating_sub(IPV6_HDR_LEN)) else {
        return;
    };
    let Ok(tcp_len_u16) = u16::try_from(parts.tcp_hdr_len.saturating_add(chunk.len())) else {
        return;
    };
    let pkt = pool.alloc_and_patch(seg_len, |buf| {
        buf.extend_from_slice(parts.base_headers);
        buf.extend_from_slice(chunk);
        if let Some(len_slot) = buf.get_mut(4..6) {
            len_slot.copy_from_slice(&v6_pay_u16.to_be_bytes());
        }
        patch_tcp_header(buf, parts.tcp_offset, seq, flags, parts.pseudo_base, tcp_len_u16);
    });
    emit(pkt);
}

fn patch_tcp_header(
    buf: &mut [u8],
    tcp_offset: usize,
    seq: u32,
    flags: u8,
    pseudo_base: u32,
    tcp_len_u16: u16,
) {
    if let Some(seq_slot) = buf.get_mut(tcp_offset + 4..tcp_offset + 8) {
        seq_slot.copy_from_slice(&seq.to_be_bytes());
    }
    if let Some(flag_slot) = buf.get_mut(tcp_offset + 13) {
        *flag_slot = flags;
    }
    if let Some(csum_slot) = buf.get_mut(tcp_offset + 16..tcp_offset + 18) {
        csum_slot.copy_from_slice(&[0, 0]);
    }
    if let Some(tcp_slice) = buf.get(tcp_offset..) {
        let sum = pseudo_base
            .wrapping_add(u32::from(tcp_len_u16))
            .wrapping_add(checksum_add(tcp_slice));
        let tcp_csum = checksum_fold(sum);
        if let Some(csum_slot) = buf.get_mut(tcp_offset + 16..tcp_offset + 18) {
            csum_slot.copy_from_slice(&tcp_csum.to_be_bytes());
        }
    }
}
