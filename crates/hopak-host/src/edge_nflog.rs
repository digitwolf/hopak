//! `NETLINK_NETFILTER` (`NFNL_SUBSYS_ULOG`) group `89` telemetry listener and pure L3/L4 header decoder
//! for `table inet hopak-edge` (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §6.1).
//!
//! Decodes `hpk:edge-*` / `hpk:mon-edge-*` packets into [`EdgeNflogEvent`]s carrying `(signal, monitor,
//! src_ip, dst_ip, dst_port)` for TCP, UDP, and ICMP over both IPv4 and IPv6, ready to feed directly into
//! Ring-1 [`hopak_core::threat::ThreatMonitor`].

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hopak_core::threat::{EdgeKernelSignal, ThreatInput};
use rtnetlink::sys::protocols::NETLINK_NETFILTER;
use rtnetlink::sys::{AsyncSocket as _, AsyncSocketExt as _, SocketAddr, TokioSocket};

use crate::filter_edge::{EDGE_NFLOG_GROUP, EDGE_NFLOG_SNAPLEN};
use crate::nflog::{NflogError, encode_nflog_config_bind, encode_nflog_config_params, send_and_await_ack};
use crate::nft_batch::{NFGENMSG_LEN, NLA_TYPE_MASK, NLMSG_HDRLEN, next_nla, next_seq};

const NFNL_SUBSYS_ULOG: u8 = 4;
const NFULNL_MSG_PACKET: u16 = 0;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;
const MAX_EDGE_NFLOG_PACKET: usize = 64 * 1024;
const MAX_EDGE_NFLOG_BATCH: usize = 64;
const EDGE_NFLOG_RCVBUF_BYTES: usize = 256 * 1024;
const EDGE_NFLOG_FLUSHTIMEOUT_CENTISECS: u32 = 10;
const EDGE_NFLOG_QTHRESHOLD: u32 = 16;

const IPPROTO_HOPOPTS: u8 = 0;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ROUTING: u8 = 43;
const IPPROTO_FRAGMENT: u8 = 44;
const IPPROTO_DSTOPTS: u8 = 60;
/// Maximum IPv6 extension headers walked inside the 128-byte Edge Shield snaplen.
const MAX_EDGE_V6_EXT_HEADERS: usize = 8;
/// IPv4 13-bit fragment offset mask in bytes 6..8 (`Flags | Fragment Offset`, RFC 791).
const IPV4_FRAG_OFFSET_MASK: u16 = 0x1FFF;
/// IPv6 13-bit fragment offset mask in bytes 2..4 of a Fragment Header (RFC 8200 §4.5).
const IPV6_FRAG_OFFSET_MASK: u16 = 0xFFF8;

/// One decoded Edge Shield telemetry event from `nfnetlink_log` group `89`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EdgeNflogEvent {
    /// Threat signal class derived from `NFULA_PREFIX`.
    pub signal: EdgeKernelSignal,
    /// `true` when emitted in `EdgeMode::Monitor` (`"hpk:mon-edge-*"`).
    pub monitor: bool,
    /// Source IP extracted from L3 header.
    pub src: IpAddr,
    /// Destination IP extracted from L3 header.
    pub dst: IpAddr,
    /// Destination TCP/UDP port (`0` for ICMP or other protocols).
    pub dst_port: u16,
}

impl EdgeNflogEvent {
    /// Converts this event into a Ring-1 [`ThreatInput::Kernel`].
    #[inline]
    pub const fn into_threat_input(self) -> ThreatInput {
        ThreatInput::Kernel {
            signal: self.signal,
            src: self.src,
            dst: self.dst,
            dst_port: self.dst_port,
        }
    }
}

/// Async `NETLINK_NETFILTER` listener bound to Edge Shield `nflog` group `89`.
pub struct EdgeNflogReader {
    socket: TokioSocket,
    group: u16,
}

impl fmt::Debug for EdgeNflogReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeNflogReader")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl EdgeNflogReader {
    /// Binds [`EDGE_NFLOG_GROUP`] (`89`) with `snaplen = 128` and `256 KiB` socket buffer.
    ///
    /// # Errors
    ///
    /// Returns [`NflogError`] if no runtime is active, `CAP_NET_ADMIN` is missing, or `nfnetlink_log` is
    /// unavailable in the kernel.
    pub async fn bind_default() -> Result<Self, NflogError> {
        Self::bind(EDGE_NFLOG_GROUP).await
    }

    /// Binds an explicit `nfnetlink_log` group for Edge Shield telemetry.
    ///
    /// # Errors
    ///
    /// As [`Self::bind_default`].
    pub async fn bind(group: u16) -> Result<Self, NflogError> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(NflogError::NoRuntime);
        }
        let mut socket =
            TokioSocket::new(NETLINK_NETFILTER).map_err(|source| NflogError::Socket { source })?;
        socket
            .socket_mut()
            .bind_auto()
            .map_err(|source| NflogError::Socket { source })?;
        let _ignored = socket.socket_mut().set_rx_buf_sz(EDGE_NFLOG_RCVBUF_BYTES);
        let _ignored = socket.socket_mut().set_no_enobufs(true);
        socket
            .socket_mut()
            .connect(&SocketAddr::new(0, 0))
            .map_err(|source| NflogError::Socket { source })?;

        let mut seq = 1_u32;
        let bind_msg = encode_nflog_config_bind(group, seq)?;
        send_and_await_ack(&socket, &bind_msg, seq, group).await?;
        seq = next_seq(seq);

        let mode_msg = encode_nflog_config_params(
            group,
            EDGE_NFLOG_SNAPLEN,
            EDGE_NFLOG_FLUSHTIMEOUT_CENTISECS,
            EDGE_NFLOG_QTHRESHOLD,
            seq,
        )?;
        send_and_await_ack(&socket, &mode_msg, seq, group).await?;
        Ok(Self { socket, group })
    }

    /// Receives one netlink datagram from the kernel and decodes all recognized [`EdgeNflogEvent`]s.
    ///
    /// # Errors
    ///
    /// Returns [`NflogError::Io`] or [`NflogError::Protocol`].
    pub async fn recv_batch(&mut self) -> Result<Vec<EdgeNflogEvent>, NflogError> {
        loop {
            let (packet, sender) = self
                .socket
                .recv_from_full()
                .await
                .map_err(|source| NflogError::Io { source })?;
            if sender.port_number() != 0 {
                continue;
            }
            let events = parse_edge_nflog_packet(&packet)?;
            if !events.is_empty() {
                return Ok(events);
            }
        }
    }
}

/// Pure, panic-free decoder for raw `NETLINK_NETFILTER` group `89` datagrams.
///
/// # Errors
///
/// Returns [`NflogError::Protocol`] if outer netlink framing is invalid.
pub fn parse_edge_nflog_packet(buf: &[u8]) -> Result<Vec<EdgeNflogEvent>, NflogError> {
    if buf.is_empty() || buf.len() > MAX_EDGE_NFLOG_PACKET {
        return Err(NflogError::Protocol);
    }
    let packet_type = (u16::from(NFNL_SUBSYS_ULOG) << 8) | NFULNL_MSG_PACKET;
    let mut events = Vec::new();
    let mut offset: usize = 0;

    while offset < buf.len() && events.len() < MAX_EDGE_NFLOG_BATCH {
        let hdr = buf
            .get(offset..offset.saturating_add(NLMSG_HDRLEN))
            .ok_or(NflogError::Protocol)?;
        let len_bytes: [u8; 4] = hdr
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(NflogError::Protocol)?;
        let type_bytes: [u8; 2] = hdr
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .ok_or(NflogError::Protocol)?;
        let msg_len = usize::try_from(u32::from_ne_bytes(len_bytes)).map_err(|_ovf| NflogError::Protocol)?;
        let msg_type = u16::from_ne_bytes(type_bytes);
        if msg_len < NLMSG_HDRLEN || offset.saturating_add(msg_len) > buf.len() {
            return Err(NflogError::Protocol);
        }
        if msg_type == packet_type {
            let body = buf
                .get(offset.saturating_add(NLMSG_HDRLEN)..offset.saturating_add(msg_len))
                .ok_or(NflogError::Protocol)?;
            if let Some(attrs) = body.get(NFGENMSG_LEN..)
                && let Some(ev) = parse_edge_packet_attrs(attrs)
            {
                events.push(ev);
            }
        }
        let aligned = msg_len
            .checked_add(3)
            .map(|n| n & !3)
            .ok_or(NflogError::Protocol)?;
        offset = offset.checked_add(aligned).ok_or(NflogError::Protocol)?;
    }
    Ok(events)
}

fn parse_edge_packet_attrs(attrs: &[u8]) -> Option<EdgeNflogEvent> {
    let mut prefix: Option<&[u8]> = None;
    let mut payload: Option<&[u8]> = None;
    let mut offset: usize = 0;
    while offset < attrs.len() {
        let Ok((attr_type, data, next_offset)) = next_nla(attrs, offset) else {
            return None;
        };
        match attr_type & NLA_TYPE_MASK {
            NFULA_PREFIX => prefix = Some(data),
            NFULA_PAYLOAD => payload = Some(data),
            _ => {}
        }
        offset = next_offset;
    }
    let (signal, monitor) = parse_edge_prefix(prefix?)?;
    let (src, dst, dst_port) = parse_ip_l4(payload?)?;
    Some(EdgeNflogEvent {
        signal,
        monitor,
        src,
        dst,
        dst_port,
    })
}

fn parse_edge_prefix(raw: &[u8]) -> Option<(EdgeKernelSignal, bool)> {
    let trimmed = match raw.iter().position(|&b| b == 0) {
        Some(pos) => raw.get(..pos)?,
        None => raw,
    };
    let text = std::str::from_utf8(trimmed).ok()?;
    match text {
        "hpk:edge-wan " => Some((EdgeKernelSignal::WanDrop, false)),
        "hpk:mon-edge-wan " => Some((EdgeKernelSignal::WanDrop, true)),
        "hpk:edge-threat " => Some((EdgeKernelSignal::ThreatIpHit, false)),
        "hpk:mon-edge-threat " => Some((EdgeKernelSignal::ThreatIpHit, true)),
        "hpk:edge-quar " => Some((EdgeKernelSignal::QuarantineHit, false)),
        "hpk:mon-edge-quar " => Some((EdgeKernelSignal::QuarantineHit, true)),
        "hpk:edge-egress " => Some((EdgeKernelSignal::EgressDrop, false)),
        "hpk:mon-edge-egress " => Some((EdgeKernelSignal::EgressDrop, true)),
        "hpk:edge-scan " => Some((EdgeKernelSignal::PortScanTrip, false)),
        "hpk:edge-ks " => Some((EdgeKernelSignal::KillSwitchReject, false)),
        "hpk:mon-edge-ks " => Some((EdgeKernelSignal::KillSwitchReject, true)),
        _ => None,
    }
}

fn parse_ip_l4(pkt: &[u8]) -> Option<(IpAddr, IpAddr, u16)> {
    let version = (*pkt.first()?) >> 4;
    match version {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from((*pkt.first()?) & 0x0F).saturating_mul(4);
            if ihl < 20 || ihl > pkt.len() {
                return None;
            }
            let frag_bytes: [u8; 2] = pkt.get(6..8)?.try_into().ok()?;
            if (u16::from_be_bytes(frag_bytes) & IPV4_FRAG_OFFSET_MASK) != 0 {
                return None;
            }
            let proto = *pkt.get(9)?;
            let src_b: [u8; 4] = pkt.get(12..16)?.try_into().ok()?;
            let dst_b: [u8; 4] = pkt.get(16..20)?.try_into().ok()?;
            let dst_port = extract_l4_dport(proto, pkt.get(ihl..)?);
            Some((
                IpAddr::V4(Ipv4Addr::from(src_b)),
                IpAddr::V4(Ipv4Addr::from(dst_b)),
                dst_port,
            ))
        }
        6 => parse_ipv6_l4(pkt),
        _ => None,
    }
}

fn parse_ipv6_l4(pkt: &[u8]) -> Option<(IpAddr, IpAddr, u16)> {
    if pkt.len() < 40 {
        return None;
    }
    let src_b: [u8; 16] = pkt.get(8..24)?.try_into().ok()?;
    let dst_b: [u8; 16] = pkt.get(24..40)?.try_into().ok()?;
    let mut next_hdr = *pkt.get(6)?;
    let mut offset: usize = 40;

    for _ in 0..MAX_EDGE_V6_EXT_HEADERS {
        match next_hdr {
            IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS => {
                let ext = pkt.get(offset..offset.checked_add(2)?)?;
                next_hdr = *ext.first()?;
                let hdr_ext_len = usize::from(*ext.get(1)?);
                let ext_bytes = hdr_ext_len.checked_add(1)?.checked_mul(8)?;
                let next_offset = offset.checked_add(ext_bytes)?;
                if next_offset > pkt.len() {
                    return None;
                }
                offset = next_offset;
            }
            IPPROTO_FRAGMENT => {
                let frag_hdr = pkt.get(offset..offset.checked_add(8)?)?;
                let frag_off_flags = u16::from_be_bytes(frag_hdr.get(2..4)?.try_into().ok()?);
                if (frag_off_flags & IPV6_FRAG_OFFSET_MASK) != 0 {
                    return None;
                }
                next_hdr = *frag_hdr.first()?;
                offset = offset.checked_add(8)?;
            }
            _ => {
                let dst_port = extract_l4_dport(next_hdr, pkt.get(offset..)?);
                return Some((
                    IpAddr::V6(Ipv6Addr::from(src_b)),
                    IpAddr::V6(Ipv6Addr::from(dst_b)),
                    dst_port,
                ));
            }
        }
    }

    if matches!(
        next_hdr,
        IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_FRAGMENT | IPPROTO_DSTOPTS
    ) {
        return None;
    }
    let dst_port = extract_l4_dport(next_hdr, pkt.get(offset..)?);
    Some((
        IpAddr::V6(Ipv6Addr::from(src_b)),
        IpAddr::V6(Ipv6Addr::from(dst_b)),
        dst_port,
    ))
}

fn extract_l4_dport(proto: u8, l4: &[u8]) -> u16 {
    if matches!(proto, IPPROTO_TCP | IPPROTO_UDP)
        && let Some(bytes) = l4.get(2..4)
        && let Ok(arr) = <[u8; 2]>::try_from(bytes)
    {
        return u16::from_be_bytes(arr);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nft_batch::push_nla;

    #[test]
    fn decodes_ipv4_tcp_threat_hit_nflog_packet() {
        let mut ip_tcp = vec![0_u8; 24];
        ip_tcp[0] = 0x45; // IPv4, IHL=20
        ip_tcp[9] = IPPROTO_TCP;
        ip_tcp[12..16].copy_from_slice(&[192, 168, 50, 42]);
        ip_tcp[16..20].copy_from_slice(&[198, 51, 100, 99]);
        ip_tcp[22..24].copy_from_slice(&443_u16.to_be_bytes());

        let mut attrs = Vec::new();
        push_nla(&mut attrs, NFULA_PREFIX, b"hpk:edge-threat \0").unwrap();
        push_nla(&mut attrs, NFULA_PAYLOAD, &ip_tcp).unwrap();

        let msg_type = (u16::from(NFNL_SUBSYS_ULOG) << 8) | NFULNL_MSG_PACKET;
        let total_len = u32::try_from(NLMSG_HDRLEN + NFGENMSG_LEN + attrs.len()).unwrap();
        let mut nl = Vec::new();
        nl.extend_from_slice(&total_len.to_ne_bytes());
        nl.extend_from_slice(&msg_type.to_ne_bytes());
        nl.extend_from_slice(&0_u16.to_ne_bytes());
        nl.extend_from_slice(&1_u32.to_ne_bytes());
        nl.extend_from_slice(&0_u32.to_ne_bytes());
        nl.extend_from_slice(&[2, 0, 0, 89]); // nfgenmsg
        nl.extend_from_slice(&attrs);

        let events = parse_edge_nflog_packet(&nl).unwrap();
        assert_eq!(
            events,
            vec![EdgeNflogEvent {
                signal: EdgeKernelSignal::ThreatIpHit,
                monitor: false,
                src: IpAddr::V4(Ipv4Addr::new(192, 168, 50, 42)),
                dst: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
                dst_port: 443,
            }]
        );
    }

    fn wrap_edge_nflog(prefix: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut attrs = Vec::new();
        push_nla(&mut attrs, NFULA_PREFIX, prefix).unwrap();
        push_nla(&mut attrs, NFULA_PAYLOAD, payload).unwrap();

        let msg_type = (u16::from(NFNL_SUBSYS_ULOG) << 8) | NFULNL_MSG_PACKET;
        let total_len = u32::try_from(NLMSG_HDRLEN + NFGENMSG_LEN + attrs.len()).unwrap();
        let mut nl = Vec::new();
        nl.extend_from_slice(&total_len.to_ne_bytes());
        nl.extend_from_slice(&msg_type.to_ne_bytes());
        nl.extend_from_slice(&0_u16.to_ne_bytes());
        nl.extend_from_slice(&1_u32.to_ne_bytes());
        nl.extend_from_slice(&0_u32.to_ne_bytes());
        nl.extend_from_slice(&[2, 0, 0, 89]);
        nl.extend_from_slice(&attrs);
        nl
    }

    #[test]
    fn walks_ipv6_extension_headers_and_rejects_non_initial_fragments() {
        // Non-initial IPv4 fragment (offset = 185) is rejected so payload bytes are not misread as ports.
        let mut v4_mid = vec![0_u8; 24];
        v4_mid[0] = 0x45;
        v4_mid[6..8].copy_from_slice(&(0x2000_u16 | 0x00B9).to_be_bytes());
        v4_mid[9] = IPPROTO_TCP;
        v4_mid[12..16].copy_from_slice(&[192, 168, 50, 42]);
        v4_mid[16..20].copy_from_slice(&[198, 51, 100, 99]);
        v4_mid[22..24].copy_from_slice(&8443_u16.to_be_bytes());
        assert_eq!(
            parse_edge_nflog_packet(&wrap_edge_nflog(b"hpk:edge-threat \0", &v4_mid)).unwrap(),
            []
        );

        // IPv6 packet with Hop-by-Hop (8 B) -> Routing (8 B) -> DestOpts (8 B) -> initial Fragment (8 B)
        // -> UDP dst_port 853.
        let src6: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
        let dst6: Ipv6Addr = "2001:db8:2::53".parse().unwrap();
        let mut v6_ext = vec![0_u8; 40 + 32 + 8];
        v6_ext[0] = 0x60;
        v6_ext[6] = IPPROTO_HOPOPTS;
        v6_ext[8..24].copy_from_slice(&src6.octets());
        v6_ext[24..40].copy_from_slice(&dst6.octets());
        // HopOpts at 40..48 -> Routing
        v6_ext[40] = IPPROTO_ROUTING;
        v6_ext[41] = 0;
        // Routing at 48..56 -> DestOpts
        v6_ext[48] = IPPROTO_DSTOPTS;
        v6_ext[49] = 0;
        // DestOpts at 56..64 -> Fragment
        v6_ext[56] = IPPROTO_FRAGMENT;
        v6_ext[57] = 0;
        // Fragment at 64..72 -> UDP, offset = 0, M = 1 (0x0001)
        v6_ext[64] = IPPROTO_UDP;
        v6_ext[66..68].copy_from_slice(&0x0001_u16.to_be_bytes());
        // UDP at 72..80 -> dport = 853
        v6_ext[74..76].copy_from_slice(&853_u16.to_be_bytes());

        let events = parse_edge_nflog_packet(&wrap_edge_nflog(b"hpk:edge-egress \0", &v6_ext)).unwrap();
        assert_eq!(
            events,
            vec![EdgeNflogEvent {
                signal: EdgeKernelSignal::EgressDrop,
                monitor: false,
                src: IpAddr::V6(src6),
                dst: IpAddr::V6(dst6),
                dst_port: 853,
            }]
        );

        // Non-initial IPv6 fragment (`(185 << 3) | 1`) is rejected.
        let mut v6_mid = v6_ext;
        v6_mid[66..68].copy_from_slice(&((185_u16 << 3) | 1).to_be_bytes());
        assert_eq!(
            parse_edge_nflog_packet(&wrap_edge_nflog(b"hpk:edge-egress \0", &v6_mid)).unwrap(),
            []
        );

        // Chained extension headers exceeding MAX_EDGE_V6_EXT_HEADERS (9 DestOpts headers) are rejected.
        let mut too_many = vec![0_u8; 40 + 9 * 8 + 8];
        too_many[0] = 0x60;
        too_many[6] = IPPROTO_DSTOPTS;
        too_many[8..24].copy_from_slice(&src6.octets());
        too_many[24..40].copy_from_slice(&dst6.octets());
        for idx in 0..9 {
            let base = 40 + idx * 8;
            too_many[base] = if idx == 8 { IPPROTO_TCP } else { IPPROTO_DSTOPTS };
            too_many[base + 1] = 0;
        }
        too_many[40 + 9 * 8 + 2..40 + 9 * 8 + 4].copy_from_slice(&443_u16.to_be_bytes());
        assert_eq!(
            parse_edge_nflog_packet(&wrap_edge_nflog(b"hpk:edge-threat \0", &too_many)).unwrap(),
            []
        );
    }

    mod properties {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                failure_persistence: None,
                cases: if cfg!(miri) { 8 } else { 256 },
                ..proptest::test_runner::Config::default()
            })]

            #[test]
            fn arbitrary_edge_nflog_bytes_never_panic(
                bytes in prop::collection::vec(any::<u8>(), 0..512),
            ) {
                let _res = parse_edge_nflog_packet(&bytes);
            }
        }
    }
}
