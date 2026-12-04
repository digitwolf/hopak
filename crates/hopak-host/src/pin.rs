//! Direct `nf_tables` netlink client for the `@pinned` set in table `inet hopak` (DESIGN.md section 6.4).
//!
//! During a direct-path upgrade exchange, the agent pins a peer's relay transport addresses so the kernel
//! drops relayed WireGuard/QUIC datagrams before the tunnel socket. Spawning `nft` would outlast the 2 ms
//! settle window, so elements are written directly over `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) inside
//! a single atomic batch transaction with a dead-man timeout (`DEFAULT_PIN_TTL = 2 s`).
//!
//! Wire encoding and ACK parsing are pure functions of bytes so they can be verified without a kernel.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::net::Ipv6Addr;
use std::time::Duration;

use rtnetlink::sys::protocols::NETLINK_NETFILTER;
use rtnetlink::sys::{AsyncSocket as _, AsyncSocketExt as _, SocketAddr, TokioSocket};

use crate::error::EPERM;
use crate::filter::PINNED_SET;

/// Default dead-man timeout for pinned transport addresses (DESIGN.md section 6.4).
pub const DEFAULT_PIN_TTL: Duration = Duration::from_secs(2);

/// Maximum number of IPv6 addresses written in a single `nf_tables` netlink batch.
///
/// 64 elements * ~48 bytes + headers fits well within a single 4 KiB page and far below the `u16`
/// netlink attribute length limit (`65535`).
pub const MAX_PIN_BATCH_ADDRS: usize = 64;

/// Maximum time a single `nf_tables` netlink round-trip may wait for the kernel's ACK.
const PIN_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Default table name inside family `inet` (`TABLE` without the `"inet "` prefix).
const DEFAULT_TABLE_NAME: &str = "hopak";

/// Netlink errno for a missing table or set (`ENOENT`).
const ENOENT: i32 = 2;

// Linux UAPI `<linux/netlink.h>` constants.
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_CREATE: u16 = 0x0400;
const NLMSG_ERROR: u16 = 2;
const NLMSG_HDRLEN: usize = 16;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_HDRLEN: usize = 4;

// Linux UAPI `<linux/netfilter.h>` and `<linux/netfilter/nfnetlink.h>` constants.
const NFPROTO_INET: u8 = 1;
const NFNL_SUBSYS_NFTABLES: u8 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x0010;
const NFNL_MSG_BATCH_END: u16 = 0x0011;
const NFGENMSG_LEN: usize = 4;

// Linux UAPI `<linux/netfilter/nf_tables.h>` constants.
const NFT_MSG_NEWSETELEM: u16 = 12;
const NFT_MSG_DESTROYSETELEM: u16 = 30;
const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_TIMEOUT: u16 = 4;
const NFTA_DATA_VALUE: u16 = 1;

/// Why a `@pinned` set update over `nf_tables` netlink failed (DESIGN.md section 6.4).
#[derive(Debug, thiserror::Error)]
pub enum PinError {
    /// Opened outside a Tokio runtime, where `AsyncFd` cannot register the socket.
    #[error("opening the pin socket requires an active Tokio runtime")]
    NoRuntime,
    /// The table or set name is empty, too long, or contains a NUL byte.
    #[error("invalid nf_tables table or set name")]
    InvalidName,
    /// The requested timeout is zero or exceeds the netlink millisecond range.
    #[error("pin timeout must be at least 1 ms and fit in u64 milliseconds")]
    InvalidTtl,
    /// The caller passed more addresses in one batch than [`MAX_PIN_BATCH_ADDRS`].
    #[error("pin batch of {count} addresses exceeds limit of {MAX_PIN_BATCH_ADDRS}")]
    TooManyAddresses {
        /// Number of addresses supplied.
        count: usize,
    },
    /// Opening, binding, or connecting the `NETLINK_NETFILTER` socket failed.
    #[error("opening NETLINK_NETFILTER socket")]
    Socket {
        /// The OS error.
        #[source]
        source: io::Error,
    },
    /// Sending a batch or receiving the kernel's ACK failed.
    #[error("talking to NETLINK_NETFILTER")]
    Io {
        /// The OS error.
        #[source]
        source: io::Error,
    },
    /// The kernel did not acknowledge the netlink batch before the I/O time-out (2 s).
    #[error("NETLINK_NETFILTER did not answer within {ms} ms", ms = PIN_IO_TIMEOUT.as_millis())]
    Timeout,
    /// The process lacks `CAP_NET_ADMIN` in the network namespace.
    #[error("updating @{set} in inet {table}: not permitted")]
    Permission {
        /// The table name.
        table: String,
        /// The set name.
        set: String,
    },
    /// Table `inet <table>` or set `<set>` does not exist in the kernel ruleset.
    #[error("set @{set} in table inet {table} does not exist")]
    SetMissing {
        /// The table name.
        table: String,
        /// The set name.
        set: String,
    },
    /// The kernel rejected the netlink batch with another errno.
    #[error("nf_tables refused pin update with {os}", os = io::Error::from_raw_os_error(*errno))]
    Kernel {
        /// Positive Linux errno.
        errno: i32,
    },
    /// The kernel returned a truncated or malformed netlink message.
    #[error("malformed NETLINK_NETFILTER reply")]
    Protocol,
}

/// Async handle for adding and removing elements in the `inet hopak` `pinned` set over `nf_tables`
/// netlink (DESIGN.md section 6.4).
///
/// Each operation runs as one atomic `nf_tables` batch transaction and waits for the kernel's ACK under a
/// 2 s I/O time-out. Adding an address issues `NFT_MSG_DESTROYSETELEM` followed by `NFT_MSG_NEWSETELEM`
/// in the same batch so re-pinning an already-pinned address refreshes its timeout cleanly without failing
/// when the element is absent. Removing an address issues `NFT_MSG_DESTROYSETELEM`, which is idempotent
/// when the element has already expired or been deleted.
pub struct PinHandle {
    socket: TokioSocket,
    table: String,
    set: String,
    seq: u32,
}

impl fmt::Debug for PinHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinHandle")
            .field("table", &self.table)
            .field("set", &self.set)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl PinHandle {
    /// Opens a `NETLINK_NETFILTER` socket targeting set `pinned` in table `inet hopak`.
    ///
    /// Must be called inside a Tokio runtime with I/O enabled.
    ///
    /// # Errors
    ///
    /// [`PinError::NoRuntime`] outside a Tokio runtime, or [`PinError::Socket`] if the netlink socket
    /// cannot be opened, bound, or connected to the kernel.
    pub fn open() -> Result<Self, PinError> {
        Self::open_for(DEFAULT_TABLE_NAME, PINNED_SET)
    }

    /// Opens a `NETLINK_NETFILTER` socket targeting `set` inside `inet <table>`.
    ///
    /// # Errors
    ///
    /// [`PinError::InvalidName`] for an empty, overlong, or NUL-containing name; [`PinError::NoRuntime`]
    /// outside a Tokio runtime; [`PinError::Socket`] on socket setup failure.
    pub fn open_for(table: impl Into<String>, set: impl Into<String>) -> Result<Self, PinError> {
        let table = table.into();
        let set = set.into();
        validate_name(&table)?;
        validate_name(&set)?;
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(PinError::NoRuntime);
        }
        let mut socket = TokioSocket::new(NETLINK_NETFILTER).map_err(|source| PinError::Socket { source })?;
        socket
            .socket_mut()
            .bind_auto()
            .map_err(|source| PinError::Socket { source })?;
        // Connect to pid 0 (the kernel) so no other process can inject spoofed netlink ACKs.
        socket
            .socket_mut()
            .connect(&SocketAddr::new(0, 0))
            .map_err(|source| PinError::Socket { source })?;
        Ok(Self {
            socket,
            table,
            set,
            seq: 1,
        })
    }

    /// The `inet` table name this handle targets.
    #[inline]
    pub fn table(&self) -> &str {
        &self.table
    }

    /// The set name this handle targets.
    #[inline]
    pub fn set(&self) -> &str {
        &self.set
    }

    /// Pins a single transport IPv6 address in `@pinned` with timeout `ttl` (typically
    /// [`DEFAULT_PIN_TTL`]).
    ///
    /// # Errors
    ///
    /// [`PinError::InvalidTtl`], [`PinError::Permission`], [`PinError::SetMissing`], [`PinError::Timeout`],
    /// or [`PinError::Io`] / [`PinError::Kernel`].
    pub async fn pin_add(&mut self, addr: Ipv6Addr, ttl: Duration) -> Result<(), PinError> {
        self.pin_add_many(&[addr], ttl).await
    }

    /// Pins up to [`MAX_PIN_BATCH_ADDRS`] transport IPv6 addresses in `@pinned` with timeout `ttl` inside
    /// a single atomic `nf_tables` batch transaction. An empty slice is a no-op.
    ///
    /// # Errors
    ///
    /// As [`Self::pin_add`], plus [`PinError::TooManyAddresses`] if `addrs.len() > MAX_PIN_BATCH_ADDRS`.
    pub async fn pin_add_many(&mut self, addrs: &[Ipv6Addr], ttl: Duration) -> Result<(), PinError> {
        if addrs.is_empty() {
            return Ok(());
        }
        let (batch, ack_seqs, next_seq) = encode_pin_add_batch(&self.table, &self.set, addrs, ttl, self.seq)?;
        self.seq = next_seq;
        self.execute_batch(&batch, &ack_seqs).await
    }

    /// Removes a single transport IPv6 address from `@pinned`. Idempotent if already absent or expired.
    ///
    /// # Errors
    ///
    /// [`PinError::Permission`], [`PinError::SetMissing`], [`PinError::Timeout`], or [`PinError::Io`] /
    /// [`PinError::Kernel`].
    pub async fn pin_del(&mut self, addr: Ipv6Addr) -> Result<(), PinError> {
        self.pin_del_many(&[addr]).await
    }

    /// Removes up to [`MAX_PIN_BATCH_ADDRS`] transport IPv6 addresses from `@pinned` inside one atomic
    /// batch. Idempotent when elements are already absent or expired; an empty slice is a no-op.
    ///
    /// # Errors
    ///
    /// As [`Self::pin_del`], plus [`PinError::TooManyAddresses`] if `addrs.len() > MAX_PIN_BATCH_ADDRS`.
    pub async fn pin_del_many(&mut self, addrs: &[Ipv6Addr]) -> Result<(), PinError> {
        if addrs.is_empty() {
            return Ok(());
        }
        let (batch, ack_seqs, next_seq) = encode_pin_del_batch(&self.table, &self.set, addrs, self.seq)?;
        self.seq = next_seq;
        self.execute_batch(&batch, &ack_seqs).await
    }

    async fn execute_batch(&self, batch: &[u8], ack_seqs: &[u32]) -> Result<(), PinError> {
        let work = async {
            let sent = self
                .socket
                .send(batch)
                .await
                .map_err(|source| PinError::Io { source })?;
            if sent != batch.len() {
                return Err(PinError::Io {
                    source: io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short send on NETLINK_NETFILTER socket",
                    ),
                });
            }
            let mut pending: BTreeSet<u32> = ack_seqs.iter().copied().collect();
            let mut first_error: Option<PinError> = None;
            while !pending.is_empty() {
                let (packet, sender) = self
                    .socket
                    .recv_from_full()
                    .await
                    .map_err(|source| PinError::Io { source })?;
                // Only accept replies originating from the kernel (port_number == 0).
                if sender.port_number() != 0 {
                    continue;
                }
                if let Err(err) = parse_netlink_acks(&packet, &mut pending, &self.table, &self.set)
                    && first_error.is_none()
                {
                    first_error = Some(err);
                }
            }
            match first_error {
                Some(err) => Err(err),
                None => Ok(()),
            }
        };
        tokio::time::timeout(PIN_IO_TIMEOUT, work)
            .await
            .map_err(|_elapsed| PinError::Timeout)?
    }
}

/// Validates a netfilter table or set name (1..=255 bytes, no embedded NUL).
fn validate_name(name: &str) -> Result<(), PinError> {
    if name.is_empty() || name.len() > 255 || name.as_bytes().contains(&0) {
        return Err(PinError::InvalidName);
    }
    Ok(())
}

/// Advances a netlink sequence number, wrapping past 0 (reserved for unsolicited kernel notifications).
fn next_seq(seq: u32) -> u32 {
    match seq.wrapping_add(1) {
        0 => 1,
        next => next,
    }
}

/// Converts a `Duration` timeout into `u64` milliseconds required by `NFTA_SET_ELEM_TIMEOUT`.
fn ttl_to_millis(ttl: Duration) -> Result<u64, PinError> {
    let millis = ttl.as_millis();
    if millis == 0 {
        return Err(PinError::InvalidTtl);
    }
    u64::try_from(millis).map_err(|_overflow| PinError::InvalidTtl)
}

/// Encodes an atomic `nf_tables` batch that destroys any stale entries for `addrs` and inserts fresh ones
/// with timeout `ttl`. Returns `(wire_bytes, ack_seqs, next_seq)`.
pub(crate) fn encode_pin_add_batch(
    table: &str,
    set: &str,
    addrs: &[Ipv6Addr],
    ttl: Duration,
    seq_start: u32,
) -> Result<(Vec<u8>, Vec<u32>, u32), PinError> {
    validate_name(table)?;
    validate_name(set)?;
    if addrs.len() > MAX_PIN_BATCH_ADDRS {
        return Err(PinError::TooManyAddresses { count: addrs.len() });
    }
    let timeout_ms = ttl_to_millis(ttl)?;
    let mut seq = if seq_start == 0 { 1 } else { seq_start };
    let mut out = Vec::with_capacity(256 + addrs.len().saturating_mul(96));

    push_batch_marker(&mut out, NFNL_MSG_BATCH_BEGIN, seq);
    seq = next_seq(seq);

    let destroy_seq = seq;
    let destroy_attrs = encode_elem_list(table, set, addrs, None)?;
    push_nft_msg(
        &mut out,
        NFT_MSG_DESTROYSETELEM,
        NLM_F_REQUEST | NLM_F_ACK,
        destroy_seq,
        &destroy_attrs,
    )?;
    seq = next_seq(seq);

    let add_seq = seq;
    let add_attrs = encode_elem_list(table, set, addrs, Some(timeout_ms))?;
    push_nft_msg(
        &mut out,
        NFT_MSG_NEWSETELEM,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
        add_seq,
        &add_attrs,
    )?;
    seq = next_seq(seq);

    push_batch_marker(&mut out, NFNL_MSG_BATCH_END, seq);
    seq = next_seq(seq);

    Ok((out, vec![destroy_seq, add_seq], seq))
}

/// Encodes an atomic `nf_tables` batch that removes `addrs` with `NFT_MSG_DESTROYSETELEM` (no error when
/// already absent). Returns `(wire_bytes, ack_seqs, next_seq)`.
pub(crate) fn encode_pin_del_batch(
    table: &str,
    set: &str,
    addrs: &[Ipv6Addr],
    seq_start: u32,
) -> Result<(Vec<u8>, Vec<u32>, u32), PinError> {
    validate_name(table)?;
    validate_name(set)?;
    if addrs.len() > MAX_PIN_BATCH_ADDRS {
        return Err(PinError::TooManyAddresses { count: addrs.len() });
    }
    let mut seq = if seq_start == 0 { 1 } else { seq_start };
    let mut out = Vec::with_capacity(192 + addrs.len().saturating_mul(48));

    push_batch_marker(&mut out, NFNL_MSG_BATCH_BEGIN, seq);
    seq = next_seq(seq);

    let destroy_seq = seq;
    let destroy_attrs = encode_elem_list(table, set, addrs, None)?;
    push_nft_msg(
        &mut out,
        NFT_MSG_DESTROYSETELEM,
        NLM_F_REQUEST | NLM_F_ACK,
        destroy_seq,
        &destroy_attrs,
    )?;
    seq = next_seq(seq);

    push_batch_marker(&mut out, NFNL_MSG_BATCH_END, seq);
    seq = next_seq(seq);

    Ok((out, vec![destroy_seq], seq))
}

fn push_batch_marker(out: &mut Vec<u8>, msg_type: u16, seq: u32) {
    let total_len: u32 = 20; // 16-byte nlmsghdr + 4-byte nfgenmsg.
    out.extend_from_slice(&total_len.to_ne_bytes());
    out.extend_from_slice(&msg_type.to_ne_bytes());
    out.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0_u32.to_ne_bytes()); // pid = 0 (kernel)
    // nfgenmsg: family = AF_UNSPEC (0), version = NFNETLINK_V0 (0), res_id = NFNL_SUBSYS_NFTABLES (be16).
    out.push(0);
    out.push(0);
    out.extend_from_slice(&u16::from(NFNL_SUBSYS_NFTABLES).to_be_bytes());
}

fn push_nft_msg(out: &mut Vec<u8>, nft_cmd: u16, flags: u16, seq: u32, attrs: &[u8]) -> Result<(), PinError> {
    let unaligned_len = NLMSG_HDRLEN
        .checked_add(NFGENMSG_LEN)
        .and_then(|n| n.checked_add(attrs.len()))
        .ok_or(PinError::Protocol)?;
    let total_len = u32::try_from(unaligned_len).map_err(|_overflow| PinError::Protocol)?;
    let msg_type = (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | nft_cmd;
    out.extend_from_slice(&total_len.to_ne_bytes());
    out.extend_from_slice(&msg_type.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0_u32.to_ne_bytes());
    // nfgenmsg: family = NFPROTO_INET (1), version = 0, res_id = 0.
    out.push(NFPROTO_INET);
    out.push(0);
    out.extend_from_slice(&0_u16.to_be_bytes());
    out.extend_from_slice(attrs);
    let pad = (4 - (unaligned_len % 4)) % 4;
    for _ in 0..pad {
        out.push(0);
    }
    Ok(())
}

fn encode_elem_list(
    table: &str,
    set: &str,
    addrs: &[Ipv6Addr],
    timeout_ms: Option<u64>,
) -> Result<Vec<u8>, PinError> {
    let mut elements = Vec::with_capacity(addrs.len().saturating_mul(48));
    for addr in addrs {
        let mut elem_attrs = Vec::with_capacity(36);
        let mut key_val = Vec::with_capacity(20);
        push_nla(&mut key_val, NFTA_DATA_VALUE, &addr.octets())?;
        push_nla(&mut elem_attrs, NFTA_SET_ELEM_KEY | NLA_F_NESTED, &key_val)?;
        if let Some(ms) = timeout_ms {
            push_nla(&mut elem_attrs, NFTA_SET_ELEM_TIMEOUT, &ms.to_be_bytes())?;
        }
        push_nla(&mut elements, NFTA_LIST_ELEM | NLA_F_NESTED, &elem_attrs)?;
    }
    let mut table_nul = Vec::with_capacity(table.len() + 1);
    table_nul.extend_from_slice(table.as_bytes());
    table_nul.push(0);
    let mut set_nul = Vec::with_capacity(set.len() + 1);
    set_nul.extend_from_slice(set.as_bytes());
    set_nul.push(0);

    let mut list = Vec::with_capacity(table_nul.len() + set_nul.len() + elements.len() + 24);
    push_nla(&mut list, NFTA_SET_ELEM_LIST_TABLE, &table_nul)?;
    push_nla(&mut list, NFTA_SET_ELEM_LIST_SET, &set_nul)?;
    push_nla(&mut list, NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED, &elements)?;
    Ok(list)
}

fn push_nla(out: &mut Vec<u8>, attr_type: u16, payload: &[u8]) -> Result<(), PinError> {
    let len = NLA_HDRLEN
        .checked_add(payload.len())
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(PinError::Protocol)?;
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&attr_type.to_ne_bytes());
    out.extend_from_slice(payload);
    let pad = (4 - (payload.len() % 4)) % 4;
    for _ in 0..pad {
        out.push(0);
    }
    Ok(())
}

/// Parses one `recv` buffer of netlink messages, removing acknowledged sequence numbers from `pending`
/// and mapping any non-zero kernel error into a typed [`PinError`].
pub(crate) fn parse_netlink_acks(
    buf: &[u8],
    pending: &mut BTreeSet<u32>,
    table: &str,
    set: &str,
) -> Result<(), PinError> {
    if buf.is_empty() {
        return Err(PinError::Protocol);
    }
    let mut offset: usize = 0;
    let mut first_error: Option<PinError> = None;
    while offset < buf.len() {
        let header = buf
            .get(offset..offset.saturating_add(NLMSG_HDRLEN))
            .ok_or(PinError::Protocol)?;
        let len_bytes: [u8; 4] = header
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(PinError::Protocol)?;
        let type_bytes: [u8; 2] = header
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .ok_or(PinError::Protocol)?;
        let seq_bytes: [u8; 4] = header
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .ok_or(PinError::Protocol)?;
        let msg_len =
            usize::try_from(u32::from_ne_bytes(len_bytes)).map_err(|_overflow| PinError::Protocol)?;
        let msg_type = u16::from_ne_bytes(type_bytes);
        let seq = u32::from_ne_bytes(seq_bytes);

        if msg_len < NLMSG_HDRLEN || offset.saturating_add(msg_len) > buf.len() {
            return Err(PinError::Protocol);
        }
        if msg_type == NLMSG_ERROR {
            let body = buf
                .get(offset.saturating_add(NLMSG_HDRLEN)..offset.saturating_add(msg_len))
                .ok_or(PinError::Protocol)?;
            let err_bytes: [u8; 4] = body
                .get(0..4)
                .and_then(|s| s.try_into().ok())
                .ok_or(PinError::Protocol)?;
            let code = i32::from_ne_bytes(err_bytes);
            if pending.remove(&seq) && code != 0 && first_error.is_none() {
                first_error = Some(classify_errno(code.saturating_abs(), table, set));
            }
        }
        let aligned = msg_len.checked_add(3).map(|n| n & !3).ok_or(PinError::Protocol)?;
        offset = offset.checked_add(aligned).ok_or(PinError::Protocol)?;
    }
    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn classify_errno(errno: i32, table: &str, set: &str) -> PinError {
    match errno {
        EPERM => PinError::Permission {
            table: table.to_owned(),
            set: set.to_owned(),
        },
        ENOENT => PinError::SetMissing {
            table: table.to_owned(),
            set: set.to_owned(),
        },
        other => PinError::Kernel { errno: other },
    }
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<PinError>();
    assert!(size_of::<PinError>() <= 128, "keep PinError compact");
};

// `PinHandle` lives inside `LinuxHost` in the agent's task.
const _: fn() = || {
    fn sendable<T: Send>() {}
    sendable::<PinHandle>();
};

#[cfg(test)]
mod tests {
    use super::*;

    fn nlmsg_error(seq: u32, err: i32) -> Vec<u8> {
        let mut msg = Vec::with_capacity(36);
        let len: u32 = 36;
        msg.extend_from_slice(&len.to_ne_bytes());
        msg.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        msg.extend_from_slice(&0_u16.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0_u32.to_ne_bytes());
        msg.extend_from_slice(&err.to_ne_bytes());
        // Original 16-byte nlmsghdr echo (zeros are fine for unit tests).
        msg.extend_from_slice(&[0_u8; 16]);
        msg
    }

    #[test]
    fn pin_add_batch_encodes_begin_destroy_new_end_with_big_endian_timeout() {
        let addr: Ipv6Addr = "fd63:dcd:2966:1001::3".parse().unwrap();
        let (bytes, seqs, next) =
            encode_pin_add_batch("hopak", "pinned", &[addr], DEFAULT_PIN_TTL, 10).unwrap();
        assert_eq!(seqs, [11, 12]);
        assert_eq!(next, 14);
        assert_eq!(bytes.len() % 4, 0);

        // Walk the 4 top-level netlink messages and verify headers and message types.
        let mut offset = 0;
        let mut seen = Vec::new();
        while offset < bytes.len() {
            let len = u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            let ty = u16::from_ne_bytes(bytes[offset + 4..offset + 6].try_into().unwrap());
            let flags = u16::from_ne_bytes(bytes[offset + 6..offset + 8].try_into().unwrap());
            let seq = u32::from_ne_bytes(bytes[offset + 8..offset + 12].try_into().unwrap());
            seen.push((ty, flags, seq, &bytes[offset + 16..offset + len]));
            offset += (len + 3) & !3;
        }
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[0].0, NFNL_MSG_BATCH_BEGIN);
        assert_eq!(seen[0].2, 10);
        assert_eq!(seen[0].3, &[0, 0, 0, NFNL_SUBSYS_NFTABLES]);

        assert_eq!(
            seen[1].0,
            (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | NFT_MSG_DESTROYSETELEM
        );
        assert_eq!(seen[1].1, NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(seen[1].2, 11);
        assert_eq!(seen[1].3[0], NFPROTO_INET);
        assert!(seen[1].3.windows(16).any(|w| w == addr.octets()));

        assert_eq!(
            seen[2].0,
            (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | NFT_MSG_NEWSETELEM
        );
        assert_eq!(seen[2].1, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE);
        assert_eq!(seen[2].2, 12);
        assert!(seen[2].3.windows(16).any(|w| w == addr.octets()));
        // 2000 ms encoded as big-endian u64 inside NFTA_SET_ELEM_TIMEOUT.
        let timeout_be = 2000_u64.to_be_bytes();
        assert!(seen[2].3.windows(8).any(|w| w == timeout_be));

        assert_eq!(seen[3].0, NFNL_MSG_BATCH_END);
        assert_eq!(seen[3].2, 13);
        assert_eq!(seen[3].3, &[0, 0, 0, NFNL_SUBSYS_NFTABLES]);
    }

    #[test]
    fn pin_del_batch_encodes_begin_destroy_end_and_wraps_sequence_past_zero() {
        let addr: Ipv6Addr = "fd63:dcd:2966:1001::4".parse().unwrap();
        let (bytes, seqs, next) = encode_pin_del_batch("hopak", "pinned", &[addr], u32::MAX).unwrap();
        // BEGIN = u32::MAX, DESTROY = 1 (wrapped past 0), END = 2, next = 3.
        assert_eq!(seqs, [1]);
        assert_eq!(next, 3);
        assert_eq!(bytes.len() % 4, 0);
        // Should contain the address but no timeout attribute.
        assert!(bytes.windows(16).any(|w| w == addr.octets()));
    }

    #[test]
    fn validation_rejects_bad_names_zero_ttl_and_oversized_batches() {
        let addr: Ipv6Addr = "fd00::1".parse().unwrap();
        assert!(matches!(
            encode_pin_add_batch("", "pinned", &[addr], DEFAULT_PIN_TTL, 1),
            Err(PinError::InvalidName)
        ));
        assert!(matches!(
            encode_pin_add_batch("hop\0ak", "pinned", &[addr], DEFAULT_PIN_TTL, 1),
            Err(PinError::InvalidName)
        ));
        assert!(matches!(
            encode_pin_add_batch("hopak", "", &[addr], DEFAULT_PIN_TTL, 1),
            Err(PinError::InvalidName)
        ));
        assert!(matches!(
            encode_pin_add_batch("hopak", "pinned", &[addr], Duration::ZERO, 1),
            Err(PinError::InvalidTtl)
        ));
        assert!(matches!(
            encode_pin_add_batch("hopak", "pinned", &[addr], Duration::from_micros(500), 1),
            Err(PinError::InvalidTtl)
        ));
        let too_many = vec![addr; MAX_PIN_BATCH_ADDRS + 1];
        assert!(matches!(
            encode_pin_add_batch("hopak", "pinned", &too_many, DEFAULT_PIN_TTL, 1),
            Err(PinError::TooManyAddresses { count }) if count == MAX_PIN_BATCH_ADDRS + 1
        ));
        assert!(matches!(
            encode_pin_del_batch("hopak", "pinned", &too_many, 1),
            Err(PinError::TooManyAddresses { count }) if count == MAX_PIN_BATCH_ADDRS + 1
        ));
    }

    #[test]
    fn parse_netlink_acks_classifies_ok_eperm_enoent_and_malformed_packets() {
        let mut pending = BTreeSet::from([11_u32, 12_u32]);
        let mut ok_buf = nlmsg_error(11, 0);
        ok_buf.extend_from_slice(&nlmsg_error(12, 0));
        parse_netlink_acks(&ok_buf, &mut pending, "hopak", "pinned").unwrap();
        assert!(pending.is_empty(), "{pending:?}");

        let mut pending = BTreeSet::from([21_u32]);
        let err = parse_netlink_acks(&nlmsg_error(21, -EPERM), &mut pending, "hopak", "pinned").unwrap_err();
        assert!(matches!(err, PinError::Permission { .. }), "{err:?}");
        assert!(pending.is_empty(), "{pending:?}");

        let mut pending = BTreeSet::from([22_u32]);
        let err = parse_netlink_acks(&nlmsg_error(22, -ENOENT), &mut pending, "hopak", "pinned").unwrap_err();
        assert!(matches!(err, PinError::SetMissing { .. }), "{err:?}");

        let mut pending = BTreeSet::from([23_u32]);
        let err = parse_netlink_acks(&nlmsg_error(23, -22), &mut pending, "hopak", "pinned").unwrap_err();
        assert!(matches!(err, PinError::Kernel { errno: 22 }), "{err:?}");

        // Truncated and empty buffers fail with Protocol without panicking.
        let mut pending = BTreeSet::from([30_u32]);
        assert!(matches!(
            parse_netlink_acks(&[], &mut pending, "hopak", "pinned"),
            Err(PinError::Protocol)
        ));
        assert!(matches!(
            parse_netlink_acks(&[0_u8; 8], &mut pending, "hopak", "pinned"),
            Err(PinError::Protocol)
        ));
    }

    #[test]
    fn opening_pin_handle_outside_a_tokio_runtime_returns_no_runtime_error() {
        let err = PinHandle::open().unwrap_err();
        assert!(matches!(err, PinError::NoRuntime), "{err:?}");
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
            fn arbitrary_netlink_ack_bytes_never_panic(
                bytes in proptest::collection::vec(any::<u8>(), 0..256),
            ) {
                let mut pending = BTreeSet::from([1_u32, 2_u32]);
                let _result = parse_netlink_acks(&bytes, &mut pending, "hopak", "pinned");
            }
        }
    }
}
