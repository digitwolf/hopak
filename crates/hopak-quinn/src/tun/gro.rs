//! Bounded TCP Generic Receive Offload (GRO) coalescer for [`crate::tun::Framing::VirtioNetV1`].
//!
//! Merges consecutive in-order same-flow IPv4/IPv6 TCP data segments into single `<= 64 KiB`
//! `VIRTIO_NET_HDR_GSO_TCPV4` / `VIRTIO_NET_HDR_GSO_TCPV6` super-packets written in one `write()`
//! syscall while strictly preserving per-flow FIFO packet ordering and bounded peak memory.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::virtio::{
    IPPROTO_TCP, IPV4_MIN_HDR_LEN, IPV6_HDR_LEN, TCP_CSUM_OFFSET, TCP_CWR, TCP_MIN_HDR_LEN, TCP_RST, TCP_SYN,
    TCP_TERMINAL_FLAGS, TCP_URG, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_LEN, VirtioNetHdr, checksum_add, checksum_fold,
    checksum_fold_raw, find_ipv6_proto_offset, ipv4_header_checksum,
};

/// Maximum total IP packet size produced by [`GroCoalescer`] (fits IPv4 `u16` total length).
pub const GRO_MAX_PACKET_LEN: usize = 65_535;
/// Default bounded flow table depth for [`GroCoalescer`] (at most 8 concurrent active flows).
pub const DEFAULT_MAX_GRO_FLOWS: usize = 8;

/// TCP control flags that disqualify a segment from participating in GRO coalescing.
const TCP_DISQUALIFY_GRO_FLAGS: u8 = TCP_SYN | TCP_RST | TCP_URG | TCP_CWR;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroFlowKey {
    V4 {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
    },
    V6 {
        src: Ipv6Addr,
        dst: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpIdMode {
    Unknown,
    Incrementing,
    FixedZero,
}

struct ParsedTcp<'a> {
    key: GroFlowKey,
    tcp_offset: usize,
    hdr_len: usize,
    payload: &'a [u8],
    seq: u32,
    flags: u8,
    ipv4_id: u16,
    ipv4_df: bool,
    coalesceable: bool,
}

/// Verifies both the RFC 791 IPv4 header checksum and the full RFC 1071 TCP checksum before
/// permitting GRO coalescing into a `VIRTIO_NET_HDR_F_NEEDS_CSUM` super-packet (`CRYPTO-08`).
fn verify_ipv4_and_tcp_checksums(pkt: &[u8], ihl: usize) -> bool {
    let Some(ip_hdr) = pkt.get(..ihl) else {
        return false;
    };
    if checksum_fold(checksum_add(ip_hdr)) != 0 {
        return false;
    }
    let Ok(tcp_len) = u16::try_from(pkt.len().saturating_sub(ihl)) else {
        return false;
    };
    let Some(addrs) = pkt.get(12..20) else {
        return false;
    };
    let Some(tcp_seg) = pkt.get(ihl..) else {
        return false;
    };
    let sum = checksum_add(addrs)
        .wrapping_add(u32::from(IPPROTO_TCP))
        .wrapping_add(u32::from(tcp_len))
        .wrapping_add(checksum_add(tcp_seg));
    checksum_fold(sum) == 0
}

/// Verifies the full RFC 1071 / RFC 8200 §8.1 IPv6 TCP checksum before permitting GRO coalescing
/// into a `VIRTIO_NET_HDR_F_NEEDS_CSUM` super-packet (`CRYPTO-08`).
fn verify_ipv6_tcp_checksum(pkt: &[u8], tcp_offset: usize) -> bool {
    let Ok(tcp_len) = u32::try_from(pkt.len().saturating_sub(tcp_offset)) else {
        return false;
    };
    let Some(addrs) = pkt.get(8..40) else {
        return false;
    };
    let Some(tcp_seg) = pkt.get(tcp_offset..) else {
        return false;
    };
    let sum = checksum_add(addrs)
        .wrapping_add(checksum_add(&tcp_len.to_be_bytes()))
        .wrapping_add(u32::from(IPPROTO_TCP))
        .wrapping_add(checksum_add(tcp_seg));
    checksum_fold(sum) == 0
}

fn parse_tcp_for_gro(pkt: &[u8]) -> Option<ParsedTcp<'_>> {
    let ver = pkt.first()? >> 4;
    let (key_base, tcp_offset, ipv4_id, ipv4_df, ip_framing_ok) = match ver {
        4 => {
            if pkt.len() < IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN {
                return None;
            }
            let ihl = usize::from(pkt.first()? & 0x0F) * 4;
            if ihl < IPV4_MIN_HDR_LEN || pkt.len() < ihl + TCP_MIN_HDR_LEN {
                return None;
            }
            if pkt.get(9).copied()? != IPPROTO_TCP {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes(pkt.get(2..4)?.try_into().ok()?));
            let ip_id = u16::from_be_bytes(pkt.get(4..6)?.try_into().ok()?);
            let frag = u16::from_be_bytes(pkt.get(6..8)?.try_into().ok()?);
            let is_fragmented = (frag & 0x3FFF) != 0;
            let df = (frag & 0x4000) != 0;
            let src = Ipv4Addr::from(<[u8; 4]>::try_from(pkt.get(12..16)?).ok()?);
            let dst = Ipv4Addr::from(<[u8; 4]>::try_from(pkt.get(16..20)?).ok()?);
            let framing_ok = !is_fragmented && total_len == pkt.len();
            ((Some((src, dst)), None), ihl, ip_id, df, framing_ok)
        }
        6 => {
            if pkt.len() < IPV6_HDR_LEN + TCP_MIN_HDR_LEN {
                return None;
            }
            let pay_len = usize::from(u16::from_be_bytes(pkt.get(4..6)?.try_into().ok()?));
            let tcp_offset = find_ipv6_proto_offset(pkt, pkt.len(), IPPROTO_TCP)?;
            if tcp_offset.checked_add(TCP_MIN_HDR_LEN)? > pkt.len() {
                return None;
            }
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(pkt.get(8..24)?).ok()?);
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(pkt.get(24..40)?).ok()?);
            let framing_ok = IPV6_HDR_LEN.checked_add(pay_len) == Some(pkt.len());
            ((None, Some((src, dst))), tcp_offset, 0, false, framing_ok)
        }
        _ => return None,
    };

    let src_port = u16::from_be_bytes(pkt.get(tcp_offset..tcp_offset + 2)?.try_into().ok()?);
    let dst_port = u16::from_be_bytes(pkt.get(tcp_offset + 2..tcp_offset + 4)?.try_into().ok()?);
    let key = match key_base {
        (Some((src, dst)), None) => GroFlowKey::V4 {
            src,
            dst,
            src_port,
            dst_port,
        },
        (None, Some((src, dst))) => GroFlowKey::V6 {
            src,
            dst,
            src_port,
            dst_port,
        },
        _ => return None,
    };

    let tcp_hdr_len = usize::from(pkt.get(tcp_offset + 12)? >> 4) * 4;
    let hdr_len = tcp_offset.checked_add(tcp_hdr_len)?;
    if tcp_hdr_len < TCP_MIN_HDR_LEN || hdr_len > pkt.len() {
        return None;
    }
    let seq = u32::from_be_bytes(pkt.get(tcp_offset + 4..tcp_offset + 8)?.try_into().ok()?);
    let flags = *pkt.get(tcp_offset + 13)?;
    let payload = pkt.get(hdr_len..)?;
    // Evaluate cheap structural disqualifiers (pure ACKs, SYN/RST/URG/CWR, length) BEFORE running
    // full IPv4/TCP RFC 1071 checksum verification. Every segment that enters GRO coalescing
    // (`VIRTIO_NET_HDR_F_NEEDS_CSUM`) is still 100% checksum-verified (`CRYPTO-08`).
    let maybe_coalesceable = ip_framing_ok
        && !payload.is_empty()
        && pkt.len() <= GRO_MAX_PACKET_LEN
        && (flags & TCP_DISQUALIFY_GRO_FLAGS) == 0;
    let coalesceable = maybe_coalesceable
        && match key {
            GroFlowKey::V4 { .. } => verify_ipv4_and_tcp_checksums(pkt, tcp_offset),
            GroFlowKey::V6 { .. } => verify_ipv6_tcp_checksum(pkt, tcp_offset),
        };

    Some(ParsedTcp {
        key,
        tcp_offset,
        hdr_len,
        payload,
        seq,
        flags,
        ipv4_id,
        ipv4_df,
        coalesceable,
    })
}

#[derive(Debug)]
struct GroSlot {
    active: bool,
    order: u64,
    key: GroFlowKey,
    tcp_offset: usize,
    hdr_len: usize,
    gso_size: usize,
    next_seq: u32,
    seg_count: u16,
    first_ip_id: u16,
    ip_id_mode: IpIdMode,
    /// Reusable buffer storing `[VirtioNetHdr(10B) || IP+TCP headers || coalesced TCP payloads]`.
    buf: Vec<u8>,
}

impl GroSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            order: 0,
            key: GroFlowKey::V4 {
                src: Ipv4Addr::UNSPECIFIED,
                dst: Ipv4Addr::UNSPECIFIED,
                src_port: 0,
                dst_port: 0,
            },
            tcp_offset: 0,
            hdr_len: 0,
            gso_size: 0,
            next_seq: 0,
            seg_count: 0,
            first_ip_id: 0,
            ip_id_mode: IpIdMode::Unknown,
            buf: Vec::new(),
        }
    }

    fn init(&mut self, pkt: &[u8], parsed: &ParsedTcp<'_>, order: u64) {
        self.active = true;
        self.order = order;
        self.key = parsed.key;
        self.tcp_offset = parsed.tcp_offset;
        self.hdr_len = parsed.hdr_len;
        self.gso_size = parsed.payload.len();
        self.next_seq = parsed
            .seq
            .wrapping_add(u32::try_from(parsed.payload.len()).unwrap_or(0));
        self.seg_count = 1;
        self.first_ip_id = parsed.ipv4_id;
        self.ip_id_mode = IpIdMode::Unknown;
        self.buf.clear();
        self.buf.reserve(VIRTIO_NET_HDR_LEN + pkt.len());
        self.buf.extend_from_slice(&[0_u8; VIRTIO_NET_HDR_LEN]);
        self.buf.extend_from_slice(pkt);
    }

    fn can_coalesce(&self, pkt: &[u8], parsed: &ParsedTcp<'_>) -> Option<IpIdMode> {
        if !self.active
            || self.key != parsed.key
            || self.tcp_offset != parsed.tcp_offset
            || self.hdr_len != parsed.hdr_len
            || parsed.seq != self.next_seq
            || parsed.payload.len() > self.gso_size
            || self.seg_count == u16::MAX
        {
            return None;
        }
        let new_ip_len = self
            .buf
            .len()
            .saturating_sub(VIRTIO_NET_HDR_LEN)
            .checked_add(parsed.payload.len())?;
        if new_ip_len > GRO_MAX_PACKET_LEN {
            return None;
        }

        let cur_ip = self
            .buf
            .get(VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + self.hdr_len)?;
        let new_ip = pkt.get(..self.hdr_len)?;

        let next_id_mode = match self.key {
            GroFlowKey::V4 { .. } => {
                if cur_ip.get(..2) != new_ip.get(..2)
                    || cur_ip.get(6..10) != new_ip.get(6..10)
                    || cur_ip.get(12..self.tcp_offset) != new_ip.get(12..self.tcp_offset)
                {
                    return None;
                }
                let expected_inc = self.first_ip_id.wrapping_add(self.seg_count);
                match self.ip_id_mode {
                    IpIdMode::Incrementing => {
                        (parsed.ipv4_id == expected_inc).then_some(IpIdMode::Incrementing)?
                    }
                    IpIdMode::FixedZero => {
                        (parsed.ipv4_df && parsed.ipv4_id == 0).then_some(IpIdMode::FixedZero)?
                    }
                    IpIdMode::Unknown => {
                        if parsed.ipv4_id == expected_inc {
                            IpIdMode::Incrementing
                        } else if parsed.ipv4_df && self.first_ip_id == 0 && parsed.ipv4_id == 0 {
                            IpIdMode::FixedZero
                        } else {
                            return None;
                        }
                    }
                }
            }
            GroFlowKey::V6 { .. } => {
                if cur_ip.get(..4) != new_ip.get(..4)
                    || cur_ip.get(6..self.tcp_offset) != new_ip.get(6..self.tcp_offset)
                {
                    return None;
                }
                IpIdMode::Unknown
            }
        };

        let t = self.tcp_offset;
        if cur_ip.get(t + 8..t + 13) != new_ip.get(t + 8..t + 13)
            || cur_ip.get(t + 14..t + 16) != new_ip.get(t + 14..t + 16)
            || cur_ip.get(t + 18..self.hdr_len) != new_ip.get(t + 18..self.hdr_len)
        {
            return None;
        }
        let cur_flags = *cur_ip.get(t + 13)?;
        if (cur_flags & !TCP_TERMINAL_FLAGS) != (parsed.flags & !TCP_TERMINAL_FLAGS) {
            return None;
        }
        Some(next_id_mode)
    }

    fn append(&mut self, parsed: &ParsedTcp<'_>, next_id_mode: IpIdMode) {
        self.buf.extend_from_slice(parsed.payload);
        self.next_seq = self
            .next_seq
            .wrapping_add(u32::try_from(parsed.payload.len()).unwrap_or(0));
        self.seg_count = self.seg_count.saturating_add(1);
        self.ip_id_mode = next_id_mode;
        if (parsed.flags & TCP_TERMINAL_FLAGS) != 0
            && let Some(flag_slot) = self.buf.get_mut(VIRTIO_NET_HDR_LEN + self.tcp_offset + 13)
        {
            *flag_slot |= parsed.flags & TCP_TERMINAL_FLAGS;
        }
    }

    fn flush(&mut self, emit: &mut impl FnMut(&[u8])) {
        if !self.active {
            return;
        }
        self.active = false;
        if self.seg_count > 1 {
            self.finalize_gso_headers();
        }
        emit(&self.buf);
        self.buf.clear();
    }

    fn finalize_gso_headers(&mut self) {
        let ip_len = self.buf.len().saturating_sub(VIRTIO_NET_HDR_LEN);
        let (Ok(hdr_len_u16), Ok(gso_size_u16), Ok(csum_start_u16)) = (
            u16::try_from(self.hdr_len),
            u16::try_from(self.gso_size),
            u16::try_from(self.tcp_offset),
        ) else {
            return;
        };

        let gso_type = match self.key {
            GroFlowKey::V4 { .. } => VIRTIO_NET_HDR_GSO_TCPV4,
            GroFlowKey::V6 { .. } => VIRTIO_NET_HDR_GSO_TCPV6,
        };
        let vhdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type,
            hdr_len: hdr_len_u16,
            gso_size: gso_size_u16,
            csum_start: csum_start_u16,
            csum_offset: TCP_CSUM_OFFSET,
        };
        if let Some(hdr_slot) = self.buf.get_mut(..VIRTIO_NET_HDR_LEN) {
            hdr_slot.copy_from_slice(&vhdr.to_bytes());
        }

        let Some(ip_pkt) = self.buf.get_mut(VIRTIO_NET_HDR_LEN..) else {
            return;
        };
        let pseudo_zero_len = match self.key {
            GroFlowKey::V4 { .. } => {
                if let (Ok(total_u16), Some(len_slot)) = (u16::try_from(ip_len), ip_pkt.get_mut(2..4)) {
                    len_slot.copy_from_slice(&total_u16.to_be_bytes());
                }
                if let Some(ip_hdr) = ip_pkt.get_mut(..self.tcp_offset) {
                    let ip_csum = ipv4_header_checksum(ip_hdr);
                    if let Some(csum_slot) = ip_hdr.get_mut(10..12) {
                        csum_slot.copy_from_slice(&ip_csum.to_be_bytes());
                    }
                }
                ip_pkt
                    .get(12..20)
                    .map(|addrs| checksum_fold_raw(checksum_add(addrs).wrapping_add(u32::from(IPPROTO_TCP))))
                    .unwrap_or(0)
            }
            GroFlowKey::V6 { .. } => {
                let v6_pay = ip_len.saturating_sub(IPV6_HDR_LEN);
                if let (Ok(pay_u16), Some(len_slot)) = (u16::try_from(v6_pay), ip_pkt.get_mut(4..6)) {
                    len_slot.copy_from_slice(&pay_u16.to_be_bytes());
                }
                ip_pkt
                    .get(8..40)
                    .map(|addrs| checksum_fold_raw(checksum_add(addrs).wrapping_add(u32::from(IPPROTO_TCP))))
                    .unwrap_or(0)
            }
        };

        // Linux `VIRTIO_NET_HDR_F_NEEDS_CSUM` + GSO expects the TCP checksum field seeded with the
        // un-inverted pseudo-header checksum with length = 0 (`~tcp_v4_check(0, ...)`).
        if let Some(csum_slot) = ip_pkt.get_mut(self.tcp_offset + 16..self.tcp_offset + 18) {
            csum_slot.copy_from_slice(&pseudo_zero_len.to_be_bytes());
        }
    }
}

/// Bounded TCP Generic Receive Offload (GRO) coalescer for [`crate::tun::Framing::VirtioNetV1`].
///
/// Merges consecutive in-order same-flow IPv4/IPv6 TCP data segments into single `<= 64 KiB`
/// `VIRTIO_NET_HDR_GSO_TCPV4` / `VIRTIO_NET_HDR_GSO_TCPV6` frames written in one `write()` syscall.
/// Intended to be flushed via [`Self::flush_all`] at the end of every ingress receive batch.
#[derive(Debug)]
pub struct GroCoalescer {
    slots: Vec<GroSlot>,
    next_order: u64,
    single_buf: Vec<u8>,
}

impl Default for GroCoalescer {
    fn default() -> Self {
        Self::new()
    }
}

impl GroCoalescer {
    /// Creates a bounded GRO coalescer with [`DEFAULT_MAX_GRO_FLOWS`] concurrent flow slots.
    pub fn new() -> Self {
        Self::with_max_flows(DEFAULT_MAX_GRO_FLOWS)
    }

    /// Creates a bounded GRO coalescer holding at most `max_flows` concurrent TCP flows.
    pub fn with_max_flows(max_flows: usize) -> Self {
        let count = max_flows.max(1);
        let mut slots = Vec::with_capacity(count);
        for _ in 0..count {
            slots.push(GroSlot::empty());
        }
        Self {
            slots,
            next_order: 1,
            single_buf: Vec::new(),
        }
    }

    /// Returns the number of currently buffered TCP flows waiting to be flushed.
    pub fn active_flows(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    /// Feeds one decrypted L3 IP packet into the coalescer, invoking `emit` with complete
    /// `[virtio_net_hdr(10B) || IP packet]` frames whenever a packet bypasses GRO or a flow flushes.
    pub fn push(&mut self, packet: &[u8], emit: &mut impl FnMut(&[u8])) {
        let Some(parsed) = parse_tcp_for_gro(packet) else {
            self.emit_single(packet, emit);
            return;
        };

        let matching_idx = self
            .slots
            .iter()
            .position(|slot| slot.active && slot.key == parsed.key);

        if !parsed.coalesceable {
            // Preserve strict per-flow FIFO ordering: flush any pending data for this 4-tuple first.
            if let Some(idx) = matching_idx
                && let Some(slot) = self.slots.get_mut(idx)
            {
                slot.flush(emit);
            }
            self.emit_single(packet, emit);
            return;
        }

        let is_terminal = (parsed.flags & TCP_TERMINAL_FLAGS) != 0;

        if let Some(idx) = matching_idx {
            let mut reinit = false;
            if let Some(slot) = self.slots.get_mut(idx) {
                if let Some(next_id_mode) = slot.can_coalesce(packet, &parsed) {
                    let is_short = parsed.payload.len() < slot.gso_size;
                    slot.append(&parsed, next_id_mode);
                    if is_terminal || is_short {
                        slot.flush(emit);
                    }
                    return;
                }
                slot.flush(emit);
                reinit = !is_terminal;
            }
            if is_terminal {
                self.emit_single(packet, emit);
            } else if reinit {
                let order = self.alloc_order();
                if let Some(slot) = self.slots.get_mut(idx) {
                    slot.init(packet, &parsed, order);
                }
            }
            return;
        }

        if is_terminal {
            self.emit_single(packet, emit);
            return;
        }

        let target_idx = self.slots.iter().position(|slot| !slot.active).or_else(|| {
            self.slots
                .iter()
                .enumerate()
                .min_by_key(|(_, slot)| slot.order)
                .map(|(i, _)| i)
        });

        if let Some(idx) = target_idx {
            let order = self.alloc_order();
            if let Some(slot) = self.slots.get_mut(idx) {
                if slot.active {
                    slot.flush(emit);
                }
                slot.init(packet, &parsed, order);
            }
        } else {
            self.emit_single(packet, emit);
        }
    }

    /// Flushes all pending coalesced flows in FIFO arrival order.
    pub fn flush_all(&mut self, emit: &mut impl FnMut(&[u8])) {
        loop {
            let oldest = self
                .slots
                .iter()
                .enumerate()
                .filter(|(_, slot)| slot.active)
                .min_by_key(|(_, slot)| slot.order)
                .map(|(i, _)| i);
            let Some(idx) = oldest else {
                break;
            };
            if let Some(slot) = self.slots.get_mut(idx) {
                slot.flush(emit);
            }
        }
    }

    fn alloc_order(&mut self) -> u64 {
        let current = self.next_order;
        self.next_order = self.next_order.saturating_add(1);
        current
    }

    fn emit_single(&mut self, packet: &[u8], emit: &mut impl FnMut(&[u8])) {
        self.single_buf.clear();
        self.single_buf.reserve(VIRTIO_NET_HDR_LEN + packet.len());
        self.single_buf.extend_from_slice(&[0_u8; VIRTIO_NET_HDR_LEN]);
        self.single_buf.extend_from_slice(packet);
        emit(&self.single_buf);
    }
}
