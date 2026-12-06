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

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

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
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let next_hdr = *pkt.get(6)?;
            let src_b: [u8; 16] = pkt.get(8..24)?.try_into().ok()?;
            let dst_b: [u8; 16] = pkt.get(24..40)?.try_into().ok()?;
            let dst_port = extract_l4_dport(next_hdr, pkt.get(40..)?);
            Some((
                IpAddr::V6(Ipv6Addr::from(src_b)),
                IpAddr::V6(Ipv6Addr::from(dst_b)),
                dst_port,
            ))
        }
        _ => None,
    }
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
