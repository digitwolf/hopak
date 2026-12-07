//! Rate-limited `NETLINK_NETFILTER` (`NFNL_SUBSYS_ULOG = 4`) listener and pure packet decoder for
//! kernel `nftables` UDP defense telemetry (`designs/udp-port-defense-firewall.md` §2.4, §3.2).
//!
//! When kernel `raw_prerouting` auto-bans an unknown source or trips the per-port global unknown-source
//! ceiling, helper chains emit rate-limited `log prefix "hpk:..." group 88 snaplen 64` messages.
//! [`NflogReader`] binds group `88` over safe `rtnetlink::sys::TokioSocket` (`NETLINK_NETFILTER`) with
//! `NETLINK_NO_ENOBUFS = 1` and a `256 KiB` receive buffer, and [`parse_nflog_packet`] extracts the
//! `(prefix, src_ip, src_port, dst_port)` tuple with bounded, panic-free decoding.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use hopak_core::defense::{BanKey, DefenseEvent, RejectReason};
use rtnetlink::sys::protocols::NETLINK_NETFILTER;
use rtnetlink::sys::{AsyncSocket as _, AsyncSocketExt as _, SocketAddr, TokioSocket};

use crate::error::EPERM;
use crate::nft_batch::{
    ENOENT, NFGENMSG_LEN, NLA_TYPE_MASK, NLM_F_ACK, NLM_F_REQUEST, NLMSG_ERROR, NLMSG_HDRLEN, next_nla,
    next_seq, push_nla,
};

/// Default `nfnetlink_log` multicast/instance group used by `inet hopak` defense rules (§3.2).
pub const NFLOG_GROUP: u16 = 88;

/// Packet header snapshot length requested from `nfnetlink_log` (64 B covers IPv4/IPv6 + UDP header).
pub const NFLOG_SNAPLEN: u32 = 64;

/// Maximum single netlink datagram accepted by [`parse_nflog_packet`] (`64 KiB` safety bound).
const MAX_NFLOG_PACKET: usize = 64 * 1024;

/// Maximum `NFULNL_MSG_PACKET` entries decoded from one netlink datagram (matches `qthreshold` with margin).
const MAX_NFLOG_BATCH: usize = 64;

/// Kernel `nfnetlink_log` batch queue threshold (packets coalesced before wakeup).
const NFLOG_QTHRESHOLD: u32 = 16;

/// Kernel `nfnetlink_log` flush timeout in `1/100 s` units (`10` = 100 ms).
const NFLOG_FLUSHTIMEOUT_CENTISECS: u32 = 10;

/// Socket receive buffer size (`256 KiB`) keeping worst-case memory bounded (§4).
const NFLOG_RCVBUF_BYTES: usize = 256 * 1024;

/// Maximum wait for the kernel's `NFULNL_MSG_CONFIG` bind acknowledgement.
const NFLOG_CONFIG_TIMEOUT: Duration = Duration::from_secs(2);

// Linux UAPI `<linux/netfilter/nfnetlink.h>` and `<linux/netfilter/nfnetlink_log.h>` constants.
const NFNL_SUBSYS_ULOG: u8 = 4;
const NFULNL_MSG_PACKET: u16 = 0;
const NFULNL_MSG_CONFIG: u16 = 1;
const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_COPY_PACKET: u8 = 2;

const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;

const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULA_CFG_TIMEOUT: u16 = 4;
const NFULA_CFG_QTHRESH: u16 = 5;

/// IPv4/IPv6 transport protocol number for UDP.
const IPPROTO_UDP: u8 = 17;
/// IPv6 Hop-by-Hop extension header.
const IPPROTO_HOPOPTS: u8 = 0;
/// IPv6 Routing extension header.
const IPPROTO_ROUTING: u8 = 43;
/// IPv6 Fragment extension header.
const IPPROTO_FRAGMENT: u8 = 44;
/// IPv6 Destination Options extension header.
const IPPROTO_DSTOPTS: u8 = 60;
/// Maximum IPv6 extension headers walked inside a 64-byte snaplen before bailing out.
const MAX_V6_EXT_HEADERS: usize = 4;
/// IPv4 13-bit fragment offset mask in bytes 6..8 (`Flags | Fragment Offset`, RFC 791).
const IPV4_FRAG_OFFSET_MASK: u16 = 0x1FFF;
/// IPv6 13-bit fragment offset mask in bytes 2..4 of a Fragment Header (RFC 8200 §4.5).
const IPV6_FRAG_OFFSET_MASK: u16 = 0xFFF8;

/// Linux errno `EOPNOTSUPP` (95) / `EPROTONOSUPPORT` (93) when `nfnetlink_log` is absent.
const EPROTONOSUPPORT: i32 = 93;
const EOPNOTSUPP: i32 = 95;

/// Which `inet hopak` defense rule emitted an `nflog` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NflogKind {
    /// Kernel auto-banned an IPv4 `/32` source (`"hpk:ban4 "` or `"hpk:mon-ban4 "`).
    AutobanV4,
    /// Kernel auto-banned an IPv6 `/128` source (`"hpk:ban6 "` or `"hpk:mon-ban6 "`).
    AutobanV6,
    /// Kernel auto-banned an IPv6 `/64` prefix (`"hpk:ban6n "` or `"hpk:mon-ban6n "`).
    AutobanV6Net,
    /// Per-port global unknown-source safety ceiling tripped (`"hpk:flood "` or `"hpk:mon-flood "`).
    FloodSignal,
}

/// One decoded UDP defense telemetry event delivered by `nfnetlink_log` group 88.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NflogEvent {
    /// Rule class identified from `NFULA_PREFIX`.
    pub kind: NflogKind,
    /// `true` when emitted in `DefenseMode::Monitor` (`"hpk:mon-*"` prefix).
    pub monitor: bool,
    /// Outer source IP address from the captured IPv4/IPv6 header.
    pub src_ip: IpAddr,
    /// Outer UDP source port.
    pub src_port: u16,
    /// Protected local UDP destination port (`51820`–`51823`).
    pub dst_port: u16,
}

impl NflogEvent {
    /// Converts this kernel `nflog` event into the corresponding Ring-1 [`DefenseEvent`].
    pub const fn to_defense_event(self) -> DefenseEvent {
        match self.kind {
            NflogKind::AutobanV4 | NflogKind::AutobanV6 => DefenseEvent::KernelAutoban {
                key: BanKey::from_ip(self.src_ip),
                local_port: self.dst_port,
            },
            NflogKind::AutobanV6Net => match self.src_ip {
                IpAddr::V6(v6) => DefenseEvent::KernelAutoban {
                    key: BanKey::v6_net(v6),
                    local_port: self.dst_port,
                },
                IpAddr::V4(v4) => DefenseEvent::KernelAutoban {
                    key: BanKey::V4(v4),
                    local_port: self.dst_port,
                },
            },
            NflogKind::FloodSignal => DefenseEvent::Reject {
                src_ip: self.src_ip,
                src_port: self.src_port,
                local_port: self.dst_port,
                reason: RejectReason::KernelGlobalCap,
                count: 1,
            },
        }
    }
}

/// Why binding or reading from `nfnetlink_log` failed.
#[derive(Debug, thiserror::Error)]
pub enum NflogError {
    /// Opened outside a Tokio runtime, where `AsyncFd` cannot register the socket.
    #[error("opening the nflog socket requires an active Tokio runtime")]
    NoRuntime,
    /// Opening, binding, configuring, or connecting the `NETLINK_NETFILTER` socket failed.
    #[error("opening NETLINK_NETFILTER nflog socket")]
    Socket {
        /// The OS error.
        #[source]
        source: io::Error,
    },
    /// Sending a config request or receiving a datagram failed.
    #[error("talking to NETLINK_NETFILTER nflog socket")]
    Io {
        /// The OS error.
        #[source]
        source: io::Error,
    },
    /// The kernel did not acknowledge `NFULNL_MSG_CONFIG` within 2 s.
    #[error("nfnetlink_log config did not answer within {ms} ms", ms = NFLOG_CONFIG_TIMEOUT.as_millis())]
    Timeout,
    /// The process lacks `CAP_NET_ADMIN` in the network namespace.
    #[error("binding nflog group {group}: not permitted")]
    Permission {
        /// Requested nflog group.
        group: u16,
    },
    /// Kernel lacks `nfnetlink_log` support (`ENOENT` / `EOPNOTSUPP` / `EPROTONOSUPPORT`).
    #[error("nfnetlink_log group {group} is unavailable in this kernel")]
    Unavailable {
        /// Requested nflog group.
        group: u16,
    },
    /// Kernel refused `NFULNL_MSG_CONFIG` with another errno.
    #[error("nfnetlink_log refused config with {os}", os = io::Error::from_raw_os_error(*errno))]
    Kernel {
        /// Positive Linux errno.
        errno: i32,
    },
    /// Received netlink datagram was empty, oversized, truncated, or structurally invalid.
    #[error("malformed nfnetlink_log packet")]
    Protocol,
}

/// Async listener bound to an `nfnetlink_log` group (default [`NFLOG_GROUP`] = `88`) over safe
/// `rtnetlink::sys::TokioSocket` (`NETLINK_NETFILTER`).
pub struct NflogReader {
    socket: TokioSocket,
    group: u16,
}

impl fmt::Debug for NflogReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NflogReader")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl NflogReader {
    /// Binds the default Hopak UDP defense `nflog` group ([`NFLOG_GROUP`] = `88`).
    ///
    /// # Errors
    ///
    /// [`NflogError::NoRuntime`], [`NflogError::Permission`], [`NflogError::Unavailable`],
    /// [`NflogError::Timeout`], or [`NflogError::Socket`] / [`NflogError::Io`].
    pub async fn bind_default() -> Result<Self, NflogError> {
        Self::bind(NFLOG_GROUP).await
    }

    /// Opens a `NETLINK_NETFILTER` socket, configures `SO_RCVBUF = 256 KiB` and `NETLINK_NO_ENOBUFS = 1`,
    /// binds `group` via `NFULNL_MSG_CONFIG` (`NFULNL_COPY_PACKET`, `snaplen = 64`), and awaits kernel
    /// acknowledgement.
    ///
    /// # Errors
    ///
    /// [`NflogError::NoRuntime`], [`NflogError::Permission`], [`NflogError::Unavailable`],
    /// [`NflogError::Timeout`], or [`NflogError::Socket`] / [`NflogError::Io`].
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
        if let Err(err) = socket.socket_mut().set_rx_buf_sz(NFLOG_RCVBUF_BYTES) {
            tracing::debug!(error = %err, bytes = NFLOG_RCVBUF_BYTES, "could not tune nflog SO_RCVBUF");
        }
        if let Err(err) = socket.socket_mut().set_no_enobufs(true) {
            tracing::debug!(error = %err, "could not enable NETLINK_NO_ENOBUFS on nflog socket");
        }
        // Connect to pid 0 (the kernel) so unprivileged processes cannot spoof nflog events.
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
            NFLOG_SNAPLEN,
            NFLOG_FLUSHTIMEOUT_CENTISECS,
            NFLOG_QTHRESHOLD,
            seq,
        )?;
        send_and_await_ack(&socket, &mode_msg, seq, group).await?;

        Ok(Self { socket, group })
    }

    /// The `nfnetlink_log` group bound by this reader.
    #[inline]
    pub const fn group(&self) -> u16 {
        self.group
    }

    /// Receives one netlink datagram from the kernel and decodes all recognized Hopak UDP defense
    /// [`NflogEvent`]s inside it.
    ///
    /// Unrecognized prefixes and non-kernel senders are skipped cleanly.
    ///
    /// # Errors
    ///
    /// [`NflogError::Io`] on socket failure or [`NflogError::Protocol`] on malformed kernel framing.
    pub async fn recv_batch(&mut self) -> Result<Vec<NflogEvent>, NflogError> {
        loop {
            let (packet, sender) = self
                .socket
                .recv_from_full()
                .await
                .map_err(|source| NflogError::Io { source })?;
            if sender.port_number() != 0 {
                continue;
            }
            let events = parse_nflog_packet(&packet)?;
            if !events.is_empty() {
                return Ok(events);
            }
        }
    }
}

pub(crate) async fn send_and_await_ack(
    socket: &TokioSocket,
    msg: &[u8],
    expected_seq: u32,
    group: u16,
) -> Result<(), NflogError> {
    let work = async {
        let sent = socket
            .send(msg)
            .await
            .map_err(|source| NflogError::Io { source })?;
        if sent != msg.len() {
            return Err(NflogError::Io {
                source: io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short send on NETLINK_NETFILTER nflog socket",
                ),
            });
        }
        loop {
            let (packet, sender) = socket
                .recv_from_full()
                .await
                .map_err(|source| NflogError::Io { source })?;
            if sender.port_number() != 0 {
                continue;
            }
            if parse_config_ack(&packet, expected_seq, group)? {
                return Ok(());
            }
        }
    };
    tokio::time::timeout(NFLOG_CONFIG_TIMEOUT, work)
        .await
        .map_err(|_elapsed| NflogError::Timeout)?
}

/// Encodes `NFULNL_MSG_CONFIG` with `NFULA_CFG_CMD = NFULNL_CFG_CMD_BIND` for `group`.
pub(crate) fn encode_nflog_config_bind(group: u16, seq: u32) -> Result<Vec<u8>, NflogError> {
    let mut attrs = Vec::with_capacity(16);
    push_nla(&mut attrs, NFULA_CFG_CMD, &[NFULNL_CFG_CMD_BIND]).map_err(|_err| NflogError::Protocol)?;
    encode_ulog_config_msg(group, seq, &attrs)
}

/// Encodes `NFULNL_MSG_CONFIG` setting copy mode (`NFULNL_COPY_PACKET`, `snaplen`), flush timeout, and
/// queue threshold for `group`.
pub(crate) fn encode_nflog_config_params(
    group: u16,
    snaplen: u32,
    flush_centisecs: u32,
    qthreshold: u32,
    seq: u32,
) -> Result<Vec<u8>, NflogError> {
    let mut attrs = Vec::with_capacity(40);
    // struct nfulnl_msg_config_mode { __be32 copy_range; __u8 copy_mode; __u8 _pad; } (6 bytes packed).
    let mut mode = [0_u8; 6];
    let (range_dst, rest) = mode.split_at_mut(4);
    range_dst.copy_from_slice(&snaplen.to_be_bytes());
    if let Some(first) = rest.first_mut() {
        *first = NFULNL_COPY_PACKET;
    }
    push_nla(&mut attrs, NFULA_CFG_MODE, &mode).map_err(|_err| NflogError::Protocol)?;
    push_nla(&mut attrs, NFULA_CFG_TIMEOUT, &flush_centisecs.to_be_bytes())
        .map_err(|_err| NflogError::Protocol)?;
    push_nla(&mut attrs, NFULA_CFG_QTHRESH, &qthreshold.to_be_bytes())
        .map_err(|_err| NflogError::Protocol)?;
    encode_ulog_config_msg(group, seq, &attrs)
}

fn encode_ulog_config_msg(group: u16, seq: u32, attrs: &[u8]) -> Result<Vec<u8>, NflogError> {
    let unaligned_len = NLMSG_HDRLEN
        .checked_add(NFGENMSG_LEN)
        .and_then(|n| n.checked_add(attrs.len()))
        .ok_or(NflogError::Protocol)?;
    let total_len = u32::try_from(unaligned_len).map_err(|_overflow| NflogError::Protocol)?;
    let msg_type = (u16::from(NFNL_SUBSYS_ULOG) << 8) | NFULNL_MSG_CONFIG;
    let flags = NLM_F_REQUEST | NLM_F_ACK;

    let mut out = Vec::with_capacity(unaligned_len.saturating_add(4));
    out.extend_from_slice(&total_len.to_ne_bytes());
    out.extend_from_slice(&msg_type.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0_u32.to_ne_bytes());
    // nfgenmsg: family = AF_UNSPEC (0), version = NFNETLINK_V0 (0), res_id = group (be16).
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&group.to_be_bytes());
    out.extend_from_slice(attrs);
    let pad = (4 - (unaligned_len % 4)) % 4;
    out.resize(out.len().saturating_add(pad), 0);
    Ok(out)
}

fn parse_config_ack(buf: &[u8], expected_seq: u32, group: u16) -> Result<bool, NflogError> {
    if buf.is_empty() || buf.len() > MAX_NFLOG_PACKET {
        return Err(NflogError::Protocol);
    }
    let mut offset: usize = 0;
    while offset < buf.len() {
        let header = buf
            .get(offset..offset.saturating_add(NLMSG_HDRLEN))
            .ok_or(NflogError::Protocol)?;
        let len_bytes: [u8; 4] = header
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(NflogError::Protocol)?;
        let type_bytes: [u8; 2] = header
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .ok_or(NflogError::Protocol)?;
        let seq_bytes: [u8; 4] = header
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .ok_or(NflogError::Protocol)?;
        let msg_len =
            usize::try_from(u32::from_ne_bytes(len_bytes)).map_err(|_overflow| NflogError::Protocol)?;
        let msg_type = u16::from_ne_bytes(type_bytes);
        let seq = u32::from_ne_bytes(seq_bytes);

        if msg_len < NLMSG_HDRLEN || offset.saturating_add(msg_len) > buf.len() {
            return Err(NflogError::Protocol);
        }
        if msg_type == NLMSG_ERROR && seq == expected_seq {
            let body = buf
                .get(offset.saturating_add(NLMSG_HDRLEN)..offset.saturating_add(msg_len))
                .ok_or(NflogError::Protocol)?;
            let err_bytes: [u8; 4] = body
                .get(0..4)
                .and_then(|s| s.try_into().ok())
                .ok_or(NflogError::Protocol)?;
            let code = i32::from_ne_bytes(err_bytes);
            return match code.saturating_abs() {
                0 => Ok(true),
                EPERM => Err(NflogError::Permission { group }),
                ENOENT | EPROTONOSUPPORT | EOPNOTSUPP => Err(NflogError::Unavailable { group }),
                errno => Err(NflogError::Kernel { errno }),
            };
        }
        let aligned = msg_len
            .checked_add(3)
            .map(|n| n & !3)
            .ok_or(NflogError::Protocol)?;
        offset = offset.checked_add(aligned).ok_or(NflogError::Protocol)?;
    }
    Ok(false)
}

/// Pure, bounded decoder for one `NETLINK_NETFILTER` (`NFNL_SUBSYS_ULOG`) datagram containing one or
/// more `NFULNL_MSG_PACKET` messages (`designs/udp-port-defense-firewall.md` §3.2).
///
/// Extracts `NFULA_PREFIX` and `NFULA_PAYLOAD` (IPv4/IPv6 + UDP header), ignoring messages with
/// unrecognized prefixes or non-UDP payloads without panicking.
///
/// # Errors
///
/// [`NflogError::Protocol`] if the datagram is empty, exceeds 64 KiB, or has truncated netlink framing.
pub fn parse_nflog_packet(buf: &[u8]) -> Result<Vec<NflogEvent>, NflogError> {
    if buf.is_empty() || buf.len() > MAX_NFLOG_PACKET {
        return Err(NflogError::Protocol);
    }
    let packet_msg_type = (u16::from(NFNL_SUBSYS_ULOG) << 8) | NFULNL_MSG_PACKET;
    let mut events = Vec::new();
    let mut offset: usize = 0;
    let mut seen_msgs: usize = 0;

    while offset < buf.len() {
        if seen_msgs >= MAX_NFLOG_BATCH {
            break;
        }
        seen_msgs = seen_msgs.saturating_add(1);

        let header = buf
            .get(offset..offset.saturating_add(NLMSG_HDRLEN))
            .ok_or(NflogError::Protocol)?;
        let len_bytes: [u8; 4] = header
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(NflogError::Protocol)?;
        let type_bytes: [u8; 2] = header
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .ok_or(NflogError::Protocol)?;
        let msg_len =
            usize::try_from(u32::from_ne_bytes(len_bytes)).map_err(|_overflow| NflogError::Protocol)?;
        let msg_type = u16::from_ne_bytes(type_bytes);

        if msg_len < NLMSG_HDRLEN || offset.saturating_add(msg_len) > buf.len() {
            return Err(NflogError::Protocol);
        }
        if msg_type == packet_msg_type {
            let body = buf
                .get(offset.saturating_add(NLMSG_HDRLEN)..offset.saturating_add(msg_len))
                .ok_or(NflogError::Protocol)?;
            let attrs = body.get(NFGENMSG_LEN..).ok_or(NflogError::Protocol)?;
            if let Some(event) = parse_ulog_packet_attrs(attrs)? {
                events.push(event);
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

fn parse_ulog_packet_attrs(attrs: &[u8]) -> Result<Option<NflogEvent>, NflogError> {
    let mut prefix: Option<&[u8]> = None;
    let mut payload: Option<&[u8]> = None;
    let mut offset: usize = 0;
    while offset < attrs.len() {
        let (attr_type, data, next_offset) = next_nla(attrs, offset).map_err(|_err| NflogError::Protocol)?;
        match attr_type & NLA_TYPE_MASK {
            NFULA_PREFIX => prefix = Some(data),
            NFULA_PAYLOAD => payload = Some(data),
            _ => {}
        }
        offset = next_offset;
    }

    let (Some(prefix_bytes), Some(ip_packet)) = (prefix, payload) else {
        return Ok(None);
    };
    let Some((kind, monitor)) = parse_prefix(prefix_bytes) else {
        return Ok(None);
    };
    let Some((src_ip, src_port, dst_port)) = parse_ip_udp_header(ip_packet) else {
        return Ok(None);
    };
    // Ensure IP address family agrees with family-specific ban prefixes.
    let family_matches = match (kind, src_ip) {
        (NflogKind::AutobanV4, IpAddr::V4(_))
        | (NflogKind::AutobanV6 | NflogKind::AutobanV6Net, IpAddr::V6(_))
        | (NflogKind::FloodSignal, _) => true,
        (NflogKind::AutobanV4, IpAddr::V6(_))
        | (NflogKind::AutobanV6 | NflogKind::AutobanV6Net, IpAddr::V4(_)) => false,
    };
    if !family_matches {
        return Ok(None);
    }
    Ok(Some(NflogEvent {
        kind,
        monitor,
        src_ip,
        src_port,
        dst_port,
    }))
}

fn parse_prefix(raw: &[u8]) -> Option<(NflogKind, bool)> {
    // Strip trailing NUL terminator(s) written by nfnetlink_log.
    let trimmed = raw
        .iter()
        .position(|&b| b == 0)
        .and_then(|pos| raw.get(..pos))
        .unwrap_or(raw);
    let text = std::str::from_utf8(trimmed).ok()?;
    match text {
        "hpk:ban4 " => Some((NflogKind::AutobanV4, false)),
        "hpk:ban6 " => Some((NflogKind::AutobanV6, false)),
        "hpk:ban6n " => Some((NflogKind::AutobanV6Net, false)),
        "hpk:flood " => Some((NflogKind::FloodSignal, false)),
        "hpk:mon-ban4 " => Some((NflogKind::AutobanV4, true)),
        "hpk:mon-ban6 " => Some((NflogKind::AutobanV6, true)),
        "hpk:mon-ban6n " => Some((NflogKind::AutobanV6Net, true)),
        "hpk:mon-flood " => Some((NflogKind::FloodSignal, true)),
        _ => None,
    }
}

/// Parses an IPv4 or IPv6 + UDP header from an `NFULA_PAYLOAD` snapshot (typically 64 bytes).
fn parse_ip_udp_header(pkt: &[u8]) -> Option<(IpAddr, u16, u16)> {
    let first = *pkt.first()?;
    match first >> 4 {
        4 => parse_ipv4_udp(pkt),
        6 => parse_ipv6_udp(pkt),
        _ => None,
    }
}

fn parse_ipv4_udp(pkt: &[u8]) -> Option<(IpAddr, u16, u16)> {
    let b0 = *pkt.first()?;
    let ihl = usize::from(b0 & 0x0F).checked_mul(4)?;
    if ihl < 20 {
        return None;
    }
    let frag_bytes: [u8; 2] = pkt.get(6..8)?.try_into().ok()?;
    if (u16::from_be_bytes(frag_bytes) & IPV4_FRAG_OFFSET_MASK) != 0 {
        return None;
    }
    let proto = *pkt.get(9)?;
    if proto != IPPROTO_UDP {
        return None;
    }
    let src_bytes: [u8; 4] = pkt.get(12..16)?.try_into().ok()?;
    let udp = pkt.get(ihl..ihl.checked_add(8)?)?;
    let sport = u16::from_be_bytes(udp.get(0..2)?.try_into().ok()?);
    let dport = u16::from_be_bytes(udp.get(2..4)?.try_into().ok()?);
    Some((IpAddr::V4(Ipv4Addr::from(src_bytes)), sport, dport))
}

fn parse_ipv6_udp(pkt: &[u8]) -> Option<(IpAddr, u16, u16)> {
    if pkt.len() < 48 {
        return None;
    }
    let src_bytes: [u8; 16] = pkt.get(8..24)?.try_into().ok()?;
    let mut next_hdr = *pkt.get(6)?;
    let mut offset: usize = 40;

    for _ in 0..MAX_V6_EXT_HEADERS {
        if next_hdr == IPPROTO_UDP {
            let udp = pkt.get(offset..offset.checked_add(8)?)?;
            let sport = u16::from_be_bytes(udp.get(0..2)?.try_into().ok()?);
            let dport = u16::from_be_bytes(udp.get(2..4)?.try_into().ok()?);
            return Some((IpAddr::V6(Ipv6Addr::from(src_bytes)), sport, dport));
        }
        match next_hdr {
            IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS => {
                let ext = pkt.get(offset..offset.checked_add(2)?)?;
                next_hdr = *ext.first()?;
                let hdr_ext_len = usize::from(*ext.get(1)?);
                let ext_bytes = hdr_ext_len.checked_add(1)?.checked_mul(8)?;
                offset = offset.checked_add(ext_bytes)?;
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
            _ => return None,
        }
    }

    if next_hdr == IPPROTO_UDP {
        let udp = pkt.get(offset..offset.checked_add(8)?)?;
        let sport = u16::from_be_bytes(udp.get(0..2)?.try_into().ok()?);
        let dport = u16::from_be_bytes(udp.get(2..4)?.try_into().ok()?);
        return Some((IpAddr::V6(Ipv6Addr::from(src_bytes)), sport, dport));
    }
    None
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<NflogError>();
    assert!(size_of::<NflogError>() <= 128, "keep NflogError compact");
};

const _: fn() = || {
    fn sendable<T: Send>() {}
    sendable::<NflogReader>();
};

#[cfg(test)]
mod tests {
    use super::*;

    fn craft_ipv4_udp(src: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut pkt = vec![0_u8; 28];
        pkt[0] = 0x45; // IPv4, IHL = 5 (20 B)
        pkt[2..4].copy_from_slice(&28_u16.to_be_bytes());
        pkt[9] = IPPROTO_UDP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 1).octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..26].copy_from_slice(&8_u16.to_be_bytes());
        pkt
    }

    fn craft_ipv6_udp(src: Ipv6Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut pkt = vec![0_u8; 48];
        pkt[0] = 0x60; // IPv6
        pkt[4..6].copy_from_slice(&8_u16.to_be_bytes());
        pkt[6] = IPPROTO_UDP;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt[44..46].copy_from_slice(&8_u16.to_be_bytes());
        pkt
    }

    fn craft_nflog_msg(prefix: &str, payload: &[u8]) -> Vec<u8> {
        let mut attrs = Vec::new();
        let mut pfx = prefix.as_bytes().to_vec();
        pfx.push(0);
        push_nla(&mut attrs, NFULA_PREFIX, &pfx).unwrap();
        push_nla(&mut attrs, NFULA_PAYLOAD, payload).unwrap();

        let unaligned_len = NLMSG_HDRLEN + NFGENMSG_LEN + attrs.len();
        let total_len = u32::try_from(unaligned_len).unwrap();
        let msg_type = (u16::from(NFNL_SUBSYS_ULOG) << 8) | NFULNL_MSG_PACKET;
        let mut out = Vec::with_capacity(unaligned_len + 4);
        out.extend_from_slice(&total_len.to_ne_bytes());
        out.extend_from_slice(&msg_type.to_ne_bytes());
        out.extend_from_slice(&0_u16.to_ne_bytes());
        out.extend_from_slice(&0_u32.to_ne_bytes());
        out.extend_from_slice(&0_u32.to_ne_bytes());
        // nfgenmsg
        out.extend_from_slice(&[2, 0, 0, 88]);
        out.extend_from_slice(&attrs);
        let pad = (4 - (unaligned_len % 4)) % 4;
        out.resize(out.len() + pad, 0);
        out
    }

    #[test]
    fn parses_ipv4_ipv6_slash64_monitor_and_batched_nflog_messages() {
        let v4 = Ipv4Addr::new(198, 51, 100, 77);
        let v6: Ipv6Addr = "2001:db8:cafe:1::42".parse().unwrap();

        let mut batch = Vec::new();
        batch.extend_from_slice(&craft_nflog_msg("hpk:ban4 ", &craft_ipv4_udp(v4, 41_000, 51_821)));
        batch.extend_from_slice(&craft_nflog_msg("hpk:ban6 ", &craft_ipv6_udp(v6, 42_000, 51_821)));
        batch.extend_from_slice(&craft_nflog_msg(
            "hpk:mon-ban6n ",
            &craft_ipv6_udp(v6, 43_000, 51_822),
        ));
        batch.extend_from_slice(&craft_nflog_msg(
            "hpk:flood ",
            &craft_ipv4_udp(v4, 44_000, 51_820),
        ));
        // Unrelated prefix is ignored without failing the batch.
        batch.extend_from_slice(&craft_nflog_msg("other:drop ", &craft_ipv4_udp(v4, 1234, 51_821)));

        let events = parse_nflog_packet(&batch).unwrap();
        assert_eq!(
            events,
            [
                NflogEvent {
                    kind: NflogKind::AutobanV4,
                    monitor: false,
                    src_ip: IpAddr::V4(v4),
                    src_port: 41_000,
                    dst_port: 51_821,
                },
                NflogEvent {
                    kind: NflogKind::AutobanV6,
                    monitor: false,
                    src_ip: IpAddr::V6(v6),
                    src_port: 42_000,
                    dst_port: 51_821,
                },
                NflogEvent {
                    kind: NflogKind::AutobanV6Net,
                    monitor: true,
                    src_ip: IpAddr::V6(v6),
                    src_port: 43_000,
                    dst_port: 51_822,
                },
                NflogEvent {
                    kind: NflogKind::FloodSignal,
                    monitor: false,
                    src_ip: IpAddr::V4(v4),
                    src_port: 44_000,
                    dst_port: 51_820,
                },
            ]
        );

        assert_eq!(
            events[2].to_defense_event(),
            DefenseEvent::KernelAutoban {
                key: BanKey::v6_net(v6),
                local_port: 51_822,
            }
        );
        assert_eq!(
            events[3].to_defense_event(),
            DefenseEvent::Reject {
                src_ip: IpAddr::V4(v4),
                src_port: 44_000,
                local_port: 51_820,
                reason: RejectReason::KernelGlobalCap,
                count: 1,
            }
        );
    }

    #[test]
    fn parses_ipv6_with_hop_by_hop_extension_header_and_rejects_mismatched_family() {
        let v6: Ipv6Addr = "2001:db8:cafe:2::9".parse().unwrap();
        let mut pkt = vec![0_u8; 56];
        pkt[0] = 0x60;
        pkt[6] = IPPROTO_HOPOPTS;
        pkt[8..24].copy_from_slice(&v6.octets());
        // 8-byte Hop-by-Hop option header followed by UDP.
        pkt[40] = IPPROTO_UDP;
        pkt[41] = 0; // (0 + 1) * 8 = 8 bytes
        pkt[48..50].copy_from_slice(&55_001_u16.to_be_bytes());
        pkt[50..52].copy_from_slice(&51_821_u16.to_be_bytes());

        let msg = craft_nflog_msg("hpk:ban6 ", &pkt);
        let events = parse_nflog_packet(&msg).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].src_ip, IpAddr::V6(v6));
        assert_eq!(events[0].src_port, 55_001);
        assert_eq!(events[0].dst_port, 51_821);

        // Family mismatch (IPv6 packet under hpk:ban4) is ignored.
        let mismatch = craft_nflog_msg("hpk:ban4 ", &pkt);
        assert_eq!(parse_nflog_packet(&mismatch).unwrap(), []);
    }

    #[test]
    fn rejects_non_initial_ipv4_and_ipv6_fragments_while_accepting_initial_fragments() {
        let v4 = Ipv4Addr::new(198, 51, 100, 88);
        let mut v4_first_frag = craft_ipv4_udp(v4, 45_000, 51_821);
        // MF = 1 (0x2000), fragment offset = 0: carries UDP header and must decode.
        v4_first_frag[6..8].copy_from_slice(&0x2000_u16.to_be_bytes());
        assert_eq!(
            parse_nflog_packet(&craft_nflog_msg("hpk:ban4 ", &v4_first_frag))
                .unwrap()
                .len(),
            1
        );

        // Non-zero fragment offset (185 * 8 = 1480 B): payload bytes are not a UDP header.
        let mut v4_mid_frag = craft_ipv4_udp(v4, 0xDEAD, 0xBEEF);
        v4_mid_frag[6..8].copy_from_slice(&(0x2000_u16 | 0x00B9).to_be_bytes());
        assert_eq!(
            parse_nflog_packet(&craft_nflog_msg("hpk:ban4 ", &v4_mid_frag)).unwrap(),
            []
        );

        let v6: Ipv6Addr = "2001:db8:cafe:3::7".parse().unwrap();
        let mut v6_first_frag = vec![0_u8; 56];
        v6_first_frag[0] = 0x60;
        v6_first_frag[6] = IPPROTO_FRAGMENT;
        v6_first_frag[8..24].copy_from_slice(&v6.octets());
        // Fragment header at 40..48: next_hdr = UDP, offset = 0, M = 1 (0x0001).
        v6_first_frag[40] = IPPROTO_UDP;
        v6_first_frag[42..44].copy_from_slice(&0x0001_u16.to_be_bytes());
        v6_first_frag[48..50].copy_from_slice(&50_001_u16.to_be_bytes());
        v6_first_frag[50..52].copy_from_slice(&51_821_u16.to_be_bytes());
        let events = parse_nflog_packet(&craft_nflog_msg("hpk:ban6 ", &v6_first_frag)).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!((events[0].src_port, events[0].dst_port), (50_001, 51_821));

        // Non-zero IPv6 fragment offset (`(185 << 3) | 1`): rejected cleanly.
        let mut v6_mid_frag = v6_first_frag;
        v6_mid_frag[42..44].copy_from_slice(&((185_u16 << 3) | 1).to_be_bytes());
        assert_eq!(
            parse_nflog_packet(&craft_nflog_msg("hpk:ban6 ", &v6_mid_frag)).unwrap(),
            []
        );
    }

    #[test]
    fn config_messages_are_aligned_and_empty_or_truncated_packets_fail_cleanly() {
        let bind = encode_nflog_config_bind(NFLOG_GROUP, 1).unwrap();
        assert_eq!(bind.len() % 4, 0);
        let params = encode_nflog_config_params(NFLOG_GROUP, NFLOG_SNAPLEN, 10, 16, 2).unwrap();
        assert_eq!(params.len() % 4, 0);

        assert!(matches!(parse_nflog_packet(&[]), Err(NflogError::Protocol)));
        assert!(matches!(
            parse_nflog_packet(&[0_u8; 8]),
            Err(NflogError::Protocol)
        ));
    }

    mod properties {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                failure_persistence: None,
                cases: if cfg!(miri) { 8 } else { 512 },
                ..proptest::test_runner::Config::default()
            })]

            #[test]
            fn arbitrary_nflog_bytes_never_panic(
                bytes in proptest::collection::vec(any::<u8>(), 0..512),
            ) {
                let _result = parse_nflog_packet(&bytes);
            }
        }
    }
}
