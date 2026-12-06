//! Generalized `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) atomic set-batch codec and [`BanHandle`]
//! (`designs/udp-port-defense-firewall.md` §3.2).
//!
//! Both `@pinned` ([`crate::PinHandle`]) and the UDP defense dynamic sets (`@udp_ban_v4`, `@udp_ban_v6`,
//! `@udp_ban_v6_net`, `@known_peer_ep_v4`/`v6`, `@known_peer_v4`/`v6`, `@flood_ports`) share this wire
//! codec and connected `TokioSocket` (`pid = 0`, 2 s ACK timeout, `MAX_BAN_BATCH = 64`). [`BanHandle`]
//! also reads named `nf_tables` counter objects (`defense_flood_drop_<port>`, `defense_ban_drop_*`, etc.)
//! directly via `NFT_MSG_GETOBJ` with zero subprocess spawns.
//!
//! All wire encoding and decoding functions are pure functions of bytes so they can be verified without a
//! kernel and property-tested against arbitrary inputs.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr as IpSocketAddr};
use std::time::Duration;

use hopak_core::defense::{BanKey, DefenseAction};
use rtnetlink::sys::protocols::NETLINK_NETFILTER;
use rtnetlink::sys::{AsyncSocket as _, AsyncSocketExt as _, SocketAddr, TokioSocket};

use crate::error::EPERM;

/// Maximum number of set elements written in a single `nf_tables` netlink batch.
///
/// 64 elements * ~56 bytes + headers stays well inside a single 4 KiB page and far below the `u16`
/// netlink attribute length limit (`65535`).
pub const MAX_BAN_BATCH: usize = 64;

/// Maximum time a single `nf_tables` netlink round-trip may wait for the kernel's reply or ACK.
pub(crate) const NFT_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Default `inet` table name (`TABLE` without the `"inet "` prefix).
pub(crate) const DEFAULT_TABLE_NAME: &str = "hopak";

/// Defense kernel set name for banned IPv4 `/32` sources.
pub const UDP_BAN_V4_SET: &str = "udp_ban_v4";
/// Defense kernel set name for banned IPv6 `/128` sources.
pub const UDP_BAN_V6_SET: &str = "udp_ban_v6";
/// Defense kernel set name for banned IPv6 `/64` network prefixes.
pub const UDP_BAN_V6_NET_SET: &str = "udp_ban_v6_net";
/// Defense kernel set name for Tier-1 exact IPv4 `(ip, port)` authenticated peer endpoints.
pub const KNOWN_PEER_EP_V4_SET: &str = "known_peer_ep_v4";
/// Defense kernel set name for Tier-1 exact IPv6 `(ip, port)` authenticated peer endpoints.
pub const KNOWN_PEER_EP_V6_SET: &str = "known_peer_ep_v6";
/// Defense kernel set name for Tier-2 known IPv4 peer addresses (CGNAT-safe ban immunity).
pub const KNOWN_PEER_V4_SET: &str = "known_peer_v4";
/// Defense kernel set name for Tier-2 known IPv6 peer addresses (CGNAT-safe ban immunity).
pub const KNOWN_PEER_V6_SET: &str = "known_peer_v6";
/// Defense kernel set name for ports currently armed in Flood Mode.
pub const FLOOD_PORTS_SET: &str = "flood_ports";

/// Netlink errno for a missing table, set, or stateful object (`ENOENT`).
pub(crate) const ENOENT: i32 = 2;

// Linux UAPI `<linux/netlink.h>` constants.
pub(crate) const NLM_F_REQUEST: u16 = 0x0001;
pub(crate) const NLM_F_ACK: u16 = 0x0004;
pub(crate) const NLM_F_CREATE: u16 = 0x0400;
pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_HDRLEN: usize = 16;
pub(crate) const NLA_F_NESTED: u16 = 0x8000;
pub(crate) const NLA_TYPE_MASK: u16 = 0x3FFF;
pub(crate) const NLA_HDRLEN: usize = 4;

// Linux UAPI `<linux/netfilter.h>` and `<linux/netfilter/nfnetlink.h>` constants.
const NFPROTO_INET: u8 = 1;
const NFNL_SUBSYS_NFTABLES: u8 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x0010;
const NFNL_MSG_BATCH_END: u16 = 0x0011;
pub(crate) const NFGENMSG_LEN: usize = 4;

// Linux UAPI `<linux/netfilter/nf_tables.h>` constants.
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_GETCHAIN: u16 = 4;
const NFT_MSG_NEWSETELEM: u16 = 12;
const NFT_MSG_NEWOBJ: u16 = 18;
const NFT_MSG_GETOBJ: u16 = 19;
const NFT_MSG_DESTROYSETELEM: u16 = 30;
const NFT_OBJECT_COUNTER: u32 = 1;

const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;

const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_TIMEOUT: u16 = 4;
const NFTA_DATA_VALUE: u16 = 1;

const NFTA_OBJ_TABLE: u16 = 1;
const NFTA_OBJ_NAME: u16 = 2;
const NFTA_OBJ_TYPE: u16 = 3;
const NFTA_OBJ_DATA: u16 = 4;
const NFTA_COUNTER_BYTES: u16 = 1;
const NFTA_COUNTER_PACKETS: u16 = 2;

/// Returns the canonical named kernel counter for per-port Flood Mode drops (`defense_flood_drop_<port>`).
pub fn flood_drop_counter_name(port: u16) -> String {
    format!("defense_flood_drop_{port}")
}

/// Fixed-width `nf_tables` set element key encoded inside `NFTA_SET_ELEM_KEY -> NFTA_DATA_VALUE`
/// (`designs/udp-port-defense-firewall.md` §3.2).
///
/// Concatenated keys follow Linux `nf_tables` 4-byte (`NFT_REG32_SIZE = 4`) register alignment: each
/// component is padded to a 4-byte boundary (`ipv4_addr . inet_service` = 8 bytes;
/// `ipv6_addr . inet_service` = 20 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NfSetKey {
    /// 4-byte IPv4 address (`udp_ban_v4`, `known_peer_v4`).
    Ipv4(Ipv4Addr),
    /// 16-byte IPv6 address (`pinned`, `udp_ban_v6`, `udp_ban_v6_net`, `known_peer_v6`).
    Ipv6(Ipv6Addr),
    /// 8-byte concat key: `ipv4_addr (4 B) || port.to_be_bytes() (2 B) || 0x00, 0x00 (2 B)`
    /// (`known_peer_ep_v4`).
    Ipv4Port(Ipv4Addr, u16),
    /// 20-byte concat key: `ipv6_addr (16 B) || port.to_be_bytes() (2 B) || 0x00, 0x00 (2 B)`
    /// (`known_peer_ep_v6`).
    Ipv6Port(Ipv6Addr, u16),
    /// 2-byte big-endian `inet_service` (`flood_ports`).
    Port(u16),
}

impl NfSetKey {
    /// Wire payload length inside `NFTA_DATA_VALUE`, before NLA 4-byte alignment padding.
    #[inline]
    pub const fn wire_len(self) -> usize {
        match self {
            Self::Ipv4(_) => 4,
            Self::Ipv6(_) => 16,
            Self::Ipv4Port(_, _) => 8,
            Self::Ipv6Port(_, _) => 20,
            Self::Port(_) => 2,
        }
    }

    /// Encodes this key into `buf` and returns the initialized prefix slice.
    pub fn encode_into(self, buf: &mut [u8; 20]) -> &[u8] {
        *buf = [0_u8; 20];
        let len = self.wire_len();
        match self {
            Self::Ipv4(addr) => {
                let (dst, _) = buf.split_at_mut(4);
                dst.copy_from_slice(&addr.octets());
            }
            Self::Ipv6(addr) => {
                let (dst, _) = buf.split_at_mut(16);
                dst.copy_from_slice(&addr.octets());
            }
            Self::Ipv4Port(addr, port) => {
                let (ip_dst, rest) = buf.split_at_mut(4);
                let (port_dst, _) = rest.split_at_mut(2);
                ip_dst.copy_from_slice(&addr.octets());
                port_dst.copy_from_slice(&port.to_be_bytes());
            }
            Self::Ipv6Port(addr, port) => {
                let (ip_dst, rest) = buf.split_at_mut(16);
                let (port_dst, _) = rest.split_at_mut(2);
                ip_dst.copy_from_slice(&addr.octets());
                port_dst.copy_from_slice(&port.to_be_bytes());
            }
            Self::Port(port) => {
                let (dst, _) = buf.split_at_mut(2);
                dst.copy_from_slice(&port.to_be_bytes());
            }
        }
        buf.get(..len).unwrap_or(buf.as_slice())
    }
}

/// Why a defense `nf_tables` netlink batch or counter query failed
/// (`designs/udp-port-defense-firewall.md` §3.2).
#[derive(Debug, thiserror::Error)]
pub enum BanError {
    /// Opened outside a Tokio runtime, where `AsyncFd` cannot register the socket.
    #[error("opening the defense netlink socket requires an active Tokio runtime")]
    NoRuntime,
    /// The table, set, or counter name is empty, too long, or contains a NUL byte.
    #[error("invalid nf_tables table, set, or object name")]
    InvalidName,
    /// The requested timeout is zero or exceeds the netlink millisecond range.
    #[error("element timeout must be at least 1 ms and fit in u64 milliseconds")]
    InvalidTtl,
    /// The caller passed more keys in one batch than [`MAX_BAN_BATCH`].
    #[error("batch of {count} elements exceeds limit of {MAX_BAN_BATCH}")]
    TooManyElements {
        /// Number of elements supplied.
        count: usize,
    },
    /// Opening, binding, or connecting the `NETLINK_NETFILTER` socket failed.
    #[error("opening NETLINK_NETFILTER socket")]
    Socket {
        /// The OS error.
        #[source]
        source: io::Error,
    },
    /// Sending a netlink request or receiving the kernel's reply failed.
    #[error("talking to NETLINK_NETFILTER")]
    Io {
        /// The OS error.
        #[source]
        source: io::Error,
    },
    /// The kernel did not acknowledge or reply within the 2 s I/O time-out.
    #[error("NETLINK_NETFILTER did not answer within {ms} ms", ms = NFT_IO_TIMEOUT.as_millis())]
    Timeout,
    /// The process lacks `CAP_NET_ADMIN` in the network namespace.
    #[error("accessing {target} in inet {table}: not permitted")]
    Permission {
        /// The table name.
        table: String,
        /// The set or object name.
        target: String,
    },
    /// Table `inet <table>` or set `<set>` does not exist in the kernel ruleset.
    #[error("set @{set} in table inet {table} does not exist")]
    SetMissing {
        /// The table name.
        table: String,
        /// The set name.
        set: String,
    },
    /// The kernel rejected the netlink message with another errno.
    #[error("nf_tables refused request with {os}", os = io::Error::from_raw_os_error(*errno))]
    Kernel {
        /// Positive Linux errno.
        errno: i32,
    },
    /// The kernel returned a truncated or malformed netlink message.
    #[error("malformed NETLINK_NETFILTER reply")]
    Protocol,
}

/// Shared connected `NETLINK_NETFILTER` socket used by both [`BanHandle`] and [`crate::PinHandle`].
pub(crate) struct NftSetSocket {
    socket: TokioSocket,
    table: String,
    seq: u32,
}

impl fmt::Debug for NftSetSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NftSetSocket")
            .field("table", &self.table)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl NftSetSocket {
    pub(crate) fn open(table: impl Into<String>) -> Result<Self, BanError> {
        let table = table.into();
        validate_name(&table)?;
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(BanError::NoRuntime);
        }
        let mut socket = TokioSocket::new(NETLINK_NETFILTER).map_err(|source| BanError::Socket { source })?;
        socket
            .socket_mut()
            .bind_auto()
            .map_err(|source| BanError::Socket { source })?;
        // Connect to pid 0 (the kernel) so no other process can inject spoofed netlink ACKs.
        socket
            .socket_mut()
            .connect(&SocketAddr::new(0, 0))
            .map_err(|source| BanError::Socket { source })?;
        Ok(Self {
            socket,
            table,
            seq: 1,
        })
    }

    #[inline]
    pub(crate) fn table(&self) -> &str {
        &self.table
    }

    pub(crate) async fn upsert_elements(
        &mut self,
        set: &str,
        keys: &[NfSetKey],
        ttl: Duration,
    ) -> Result<(), BanError> {
        if keys.is_empty() {
            return Ok(());
        }
        let (batch, ack_seqs, next) = encode_upsert_batch(&self.table, set, keys, ttl, self.seq)?;
        self.seq = next;
        self.execute_batch(&batch, &ack_seqs, set).await
    }

    pub(crate) async fn delete_elements(&mut self, set: &str, keys: &[NfSetKey]) -> Result<(), BanError> {
        if keys.is_empty() {
            return Ok(());
        }
        let (batch, ack_seqs, next) = encode_delete_batch(&self.table, set, keys, self.seq)?;
        self.seq = next;
        self.execute_batch(&batch, &ack_seqs, set).await
    }

    pub(crate) async fn read_counter(&mut self, name: &str) -> Result<Option<(u64, u64)>, BanError> {
        let req_seq = if self.seq == 0 { 1 } else { self.seq };
        let (msg, next) = encode_get_counter_obj(&self.table, name, req_seq)?;
        self.seq = next;
        let table = &self.table;
        let work = async {
            let sent = self
                .socket
                .send(&msg)
                .await
                .map_err(|source| BanError::Io { source })?;
            if sent != msg.len() {
                return Err(BanError::Io {
                    source: io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short send on NETLINK_NETFILTER socket",
                    ),
                });
            }
            loop {
                let (packet, sender) = self
                    .socket
                    .recv_from_full()
                    .await
                    .map_err(|source| BanError::Io { source })?;
                if sender.port_number() != 0 {
                    continue;
                }
                match parse_get_counter_reply(&packet, req_seq, table, name)? {
                    CounterReply::Pending => {}
                    CounterReply::Missing => return Ok(None),
                    CounterReply::Value { packets, bytes } => return Ok(Some((packets, bytes))),
                }
            }
        };
        tokio::time::timeout(NFT_IO_TIMEOUT, work)
            .await
            .map_err(|_elapsed| BanError::Timeout)?
    }

    async fn execute_batch(&self, batch: &[u8], ack_seqs: &[u32], set: &str) -> Result<(), BanError> {
        let work = async {
            let written = self
                .socket
                .send(batch)
                .await
                .map_err(|source| BanError::Io { source })?;
            if written != batch.len() {
                return Err(BanError::Io {
                    source: io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short send on NETLINK_NETFILTER socket",
                    ),
                });
            }
            let mut pending: BTreeSet<u32> = ack_seqs.iter().copied().collect();
            let mut first_error: Option<BanError> = None;
            while !pending.is_empty() {
                let (packet, sender) = self
                    .socket
                    .recv_from_full()
                    .await
                    .map_err(|source| BanError::Io { source })?;
                // Only accept replies originating from the kernel (port_number == 0).
                if sender.port_number() != 0 {
                    continue;
                }
                if let Err(err) = parse_netlink_acks(&packet, &mut pending, &self.table, set)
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
        tokio::time::timeout(NFT_IO_TIMEOUT, work)
            .await
            .map_err(|_elapsed| BanError::Timeout)?
    }
}

/// Async handle for atomic updates to the UDP defense dynamic sets in table `inet hopak` and zero-fork
/// named counter reads (`NFT_MSG_GETOBJ`) over `NETLINK_NETFILTER`
/// (`designs/udp-port-defense-firewall.md` §3.2).
///
/// Every mutation runs as one atomic `nf_tables` batch transaction (at most [`MAX_BAN_BATCH`] keys per
/// batch) under a 2 s ACK time-out. Upserts issue `NFT_MSG_DESTROYSETELEM` followed by `NFT_MSG_NEWSETELEM`
/// so refreshing an existing ban or peer TTL never fails with `EEXIST`, and deletes issue
/// `NFT_MSG_DESTROYSETELEM` so already-expired elements succeed idempotently.
#[derive(Debug)]
pub struct BanHandle {
    sock: NftSetSocket,
}

impl BanHandle {
    /// Opens a `NETLINK_NETFILTER` socket targeting table `inet hopak`.
    ///
    /// Must be called inside a Tokio runtime with I/O enabled.
    ///
    /// # Errors
    ///
    /// [`BanError::NoRuntime`] outside a Tokio runtime, or [`BanError::Socket`] if the netlink socket
    /// cannot be opened, bound, or connected to the kernel.
    pub fn open() -> Result<Self, BanError> {
        Self::open_for(DEFAULT_TABLE_NAME)
    }

    /// Opens a `NETLINK_NETFILTER` socket targeting `inet <table>`.
    ///
    /// # Errors
    ///
    /// [`BanError::InvalidName`], [`BanError::NoRuntime`], or [`BanError::Socket`].
    pub fn open_for(table: impl Into<String>) -> Result<Self, BanError> {
        Ok(Self {
            sock: NftSetSocket::open(table)?,
        })
    }

    /// The `inet` table name this handle targets.
    #[inline]
    pub fn table(&self) -> &str {
        self.sock.table()
    }

    /// Atomically inserts or refreshes up to [`MAX_BAN_BATCH`] elements in `@<set>` with timeout `ttl`.
    /// An empty `keys` slice is a no-op.
    ///
    /// # Errors
    ///
    /// [`BanError::InvalidName`], [`BanError::InvalidTtl`], [`BanError::TooManyElements`],
    /// [`BanError::Permission`], [`BanError::SetMissing`], [`BanError::Timeout`], or [`BanError::Io`] /
    /// [`BanError::Kernel`].
    pub async fn upsert_elements(
        &mut self,
        set: &str,
        keys: &[NfSetKey],
        ttl: Duration,
    ) -> Result<(), BanError> {
        self.sock.upsert_elements(set, keys, ttl).await
    }

    /// Atomically removes up to [`MAX_BAN_BATCH`] elements from `@<set>`. Idempotent when elements are
    /// already absent or expired; an empty `keys` slice is a no-op.
    ///
    /// # Errors
    ///
    /// [`BanError::InvalidName`], [`BanError::TooManyElements`], [`BanError::Permission`],
    /// [`BanError::SetMissing`], [`BanError::Timeout`], or [`BanError::Io`] / [`BanError::Kernel`].
    pub async fn delete_elements(&mut self, set: &str, keys: &[NfSetKey]) -> Result<(), BanError> {
        self.sock.delete_elements(set, keys).await
    }

    /// Installs or refreshes a ban in `@udp_ban_v4`, `@udp_ban_v6`, or `@udp_ban_v6_net`.
    ///
    /// # Errors
    ///
    /// As [`Self::upsert_elements`].
    pub async fn install_ban(&mut self, key: BanKey, ttl: Duration) -> Result<(), BanError> {
        let (set, nf_key) = ban_key_to_set(key);
        self.upsert_elements(set, &[nf_key], ttl).await
    }

    /// Removes a ban from `@udp_ban_v4`, `@udp_ban_v6`, or `@udp_ban_v6_net`. Idempotent when absent.
    ///
    /// # Errors
    ///
    /// As [`Self::delete_elements`].
    pub async fn remove_ban(&mut self, key: BanKey) -> Result<(), BanError> {
        let (set, nf_key) = ban_key_to_set(key);
        self.delete_elements(set, &[nf_key]).await
    }

    /// Inserts or refreshes an authenticated peer endpoint in `@known_peer_ep_v4`/`v6` and, when
    /// `ip_ttl` is `Some`, its IP in `@known_peer_v4`/`v6`.
    ///
    /// # Errors
    ///
    /// As [`Self::upsert_elements`].
    pub async fn upsert_known_peer(
        &mut self,
        endpoint: IpSocketAddr,
        ep_ttl: Duration,
        ip_ttl: Option<Duration>,
    ) -> Result<(), BanError> {
        let (ep_set, ep_key, ip_set, ip_key) = endpoint_to_sets(endpoint);
        self.upsert_elements(ep_set, &[ep_key], ep_ttl).await?;
        if let Some(ttl) = ip_ttl {
            self.upsert_elements(ip_set, &[ip_key], ttl).await?;
        }
        Ok(())
    }

    /// Removes a peer endpoint from `@known_peer_ep_v4`/`v6` and, when `remove_ip` is `true`, its IP
    /// from `@known_peer_v4`/`v6`.
    ///
    /// # Errors
    ///
    /// As [`Self::delete_elements`].
    pub async fn remove_known_peer(
        &mut self,
        endpoint: IpSocketAddr,
        remove_ip: bool,
    ) -> Result<(), BanError> {
        let (ep_set, ep_key, ip_set, ip_key) = endpoint_to_sets(endpoint);
        self.delete_elements(ep_set, &[ep_key]).await?;
        if remove_ip {
            self.delete_elements(ip_set, &[ip_key]).await?;
        }
        Ok(())
    }

    /// Arms or refreshes Flood Mode on `local_port` in `@flood_ports` with dead-man timeout `ttl`.
    ///
    /// # Errors
    ///
    /// As [`Self::upsert_elements`].
    pub async fn set_flood_port(&mut self, local_port: u16, ttl: Duration) -> Result<(), BanError> {
        self.upsert_elements(FLOOD_PORTS_SET, &[NfSetKey::Port(local_port)], ttl)
            .await
    }

    /// Disarms Flood Mode on `local_port` by removing it from `@flood_ports`.
    ///
    /// # Errors
    ///
    /// As [`Self::delete_elements`].
    pub async fn clear_flood_port(&mut self, local_port: u16) -> Result<(), BanError> {
        self.delete_elements(FLOOD_PORTS_SET, &[NfSetKey::Port(local_port)])
            .await
    }

    /// Applies one Ring-1 [`DefenseAction`] directly to the kernel `inet hopak` defense sets.
    ///
    /// # Errors
    ///
    /// As the underlying set mutation method.
    pub async fn apply_action(&mut self, action: &DefenseAction) -> Result<(), BanError> {
        match *action {
            DefenseAction::InstallBan { key, ttl, .. } => self.install_ban(key, ttl).await,
            DefenseAction::RemoveBan { key } => self.remove_ban(key).await,
            DefenseAction::UpsertKnownPeer {
                endpoint,
                ep_ttl,
                ip_ttl,
            } => self.upsert_known_peer(endpoint, ep_ttl, ip_ttl).await,
            DefenseAction::RemoveKnownPeer { endpoint, remove_ip } => {
                self.remove_known_peer(endpoint, remove_ip).await
            }
            DefenseAction::SetFloodPort { local_port, ttl } => self.set_flood_port(local_port, ttl).await,
            DefenseAction::ClearFloodPort { local_port } => self.clear_flood_port(local_port).await,
        }
    }

    /// Reads one named `nf_tables` counter object via `NFT_MSG_GETOBJ` (`NFT_OBJECT_COUNTER = 1`) with
    /// zero subprocess spawns, returning `Ok(Some((packets, bytes)))`, or `Ok(None)` if the counter or
    /// table does not exist (`ENOENT`).
    ///
    /// # Errors
    ///
    /// [`BanError::InvalidName`], [`BanError::Permission`], [`BanError::Timeout`], [`BanError::Io`],
    /// [`BanError::Kernel`], or [`BanError::Protocol`].
    pub async fn read_counter(&mut self, name: &str) -> Result<Option<(u64, u64)>, BanError> {
        self.sock.read_counter(name).await
    }

    /// Reads named `nf_tables` counter objects via `NFT_MSG_GETOBJ` (zero fork) and returns
    /// `(name, packets, bytes)` for each counter present in the kernel table. Missing counters (`ENOENT`)
    /// are omitted cleanly.
    ///
    /// # Errors
    ///
    /// As [`Self::read_counter`].
    pub async fn read_counters(&mut self, names: &[&str]) -> Result<Vec<(String, u64, u64)>, BanError> {
        let mut out = Vec::with_capacity(names.len());
        for &name in names {
            if let Some((packets, bytes)) = self.sock.read_counter(name).await? {
                out.push((name.to_owned(), packets, bytes));
            }
        }
        Ok(out)
    }
}

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) into native IPv4 so dual-stack
/// sockets always target the IPv4 `nf_tables` sets (`@udp_ban_v4`, `@known_peer_*_v4`).
fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
    }
}

fn ban_key_to_set(key: BanKey) -> (&'static str, NfSetKey) {
    match key.normalized() {
        BanKey::V4(addr) => (UDP_BAN_V4_SET, NfSetKey::Ipv4(addr)),
        BanKey::V6(addr) => match addr.to_ipv4_mapped() {
            Some(v4) => (UDP_BAN_V4_SET, NfSetKey::Ipv4(v4)),
            None => (UDP_BAN_V6_SET, NfSetKey::Ipv6(addr)),
        },
        BanKey::V6Net(prefix) => (UDP_BAN_V6_NET_SET, NfSetKey::Ipv6(prefix)),
    }
}

fn endpoint_to_sets(endpoint: IpSocketAddr) -> (&'static str, NfSetKey, &'static str, NfSetKey) {
    match canonicalize_ip(endpoint.ip()) {
        IpAddr::V4(addr) => (
            KNOWN_PEER_EP_V4_SET,
            NfSetKey::Ipv4Port(addr, endpoint.port()),
            KNOWN_PEER_V4_SET,
            NfSetKey::Ipv4(addr),
        ),
        IpAddr::V6(addr) => (
            KNOWN_PEER_EP_V6_SET,
            NfSetKey::Ipv6Port(addr, endpoint.port()),
            KNOWN_PEER_V6_SET,
            NfSetKey::Ipv6(addr),
        ),
    }
}

/// Validates a netfilter table, set, or object name (1..=255 bytes, no embedded NUL).
pub(crate) fn validate_name(name: &str) -> Result<(), BanError> {
    if name.is_empty() || name.len() > 255 || name.as_bytes().contains(&0) {
        return Err(BanError::InvalidName);
    }
    Ok(())
}

/// Advances a netlink sequence number, wrapping past 0 (reserved for unsolicited kernel notifications).
pub(crate) fn next_seq(seq: u32) -> u32 {
    match seq.wrapping_add(1) {
        0 => 1,
        next => next,
    }
}

/// Converts a `Duration` timeout into `u64` milliseconds required by `NFTA_SET_ELEM_TIMEOUT`.
fn ttl_to_millis(ttl: Duration) -> Result<u64, BanError> {
    let millis = ttl.as_millis();
    if millis == 0 {
        return Err(BanError::InvalidTtl);
    }
    u64::try_from(millis).map_err(|_overflow| BanError::InvalidTtl)
}

/// Encodes an atomic `nf_tables` batch that destroys any stale entries for `keys` and inserts fresh ones
/// with timeout `ttl`. Returns `(wire_bytes, ack_seqs, next_seq)`.
pub(crate) fn encode_upsert_batch(
    table: &str,
    set: &str,
    keys: &[NfSetKey],
    ttl: Duration,
    seq_start: u32,
) -> Result<(Vec<u8>, Vec<u32>, u32), BanError> {
    validate_name(table)?;
    validate_name(set)?;
    if keys.len() > MAX_BAN_BATCH {
        return Err(BanError::TooManyElements { count: keys.len() });
    }
    let timeout_ms = ttl_to_millis(ttl)?;
    let mut seq = if seq_start == 0 { 1 } else { seq_start };
    let mut out = Vec::with_capacity(256 + keys.len().saturating_mul(112));

    push_batch_marker(&mut out, NFNL_MSG_BATCH_BEGIN, seq);
    seq = next_seq(seq);

    let destroy_seq = seq;
    let destroy_attrs = encode_elem_list(table, set, keys, None)?;
    push_nft_msg(
        &mut out,
        NFT_MSG_DESTROYSETELEM,
        NLM_F_REQUEST | NLM_F_ACK,
        destroy_seq,
        &destroy_attrs,
    )?;
    seq = next_seq(seq);

    let add_seq = seq;
    let add_attrs = encode_elem_list(table, set, keys, Some(timeout_ms))?;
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

/// Encodes an atomic `nf_tables` batch that removes `keys` with `NFT_MSG_DESTROYSETELEM` (idempotent when
/// already absent). Returns `(wire_bytes, ack_seqs, next_seq)`.
pub(crate) fn encode_delete_batch(
    table: &str,
    set: &str,
    keys: &[NfSetKey],
    seq_start: u32,
) -> Result<(Vec<u8>, Vec<u32>, u32), BanError> {
    validate_name(table)?;
    validate_name(set)?;
    if keys.len() > MAX_BAN_BATCH {
        return Err(BanError::TooManyElements { count: keys.len() });
    }
    let mut seq = if seq_start == 0 { 1 } else { seq_start };
    let mut out = Vec::with_capacity(192 + keys.len().saturating_mul(56));

    push_batch_marker(&mut out, NFNL_MSG_BATCH_BEGIN, seq);
    seq = next_seq(seq);

    let destroy_seq = seq;
    let destroy_attrs = encode_elem_list(table, set, keys, None)?;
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

/// Probes whether chain `chain` exists in table `inet <table>` via a single `NFT_MSG_GETCHAIN`
/// netlink request with zero `nft` subprocess spawns.
pub(crate) async fn chain_exists(table: &str, chain: &str) -> Result<bool, BanError> {
    let mut sock = NftSetSocket::open(table)?;
    let req_seq = if sock.seq == 0 { 1 } else { sock.seq };
    let (msg, next) = encode_get_chain(table, chain, req_seq)?;
    sock.seq = next;
    let work = async {
        let written = sock
            .socket
            .send(&msg)
            .await
            .map_err(|source| BanError::Io { source })?;
        if written != msg.len() {
            return Err(BanError::Io {
                source: io::Error::new(io::ErrorKind::WriteZero, "short send on NETLINK_NETFILTER socket"),
            });
        }
        loop {
            let (packet, sender) = sock
                .socket
                .recv_from_full()
                .await
                .map_err(|source| BanError::Io { source })?;
            if sender.port_number() != 0 {
                continue;
            }
            match parse_get_chain_reply(&packet, req_seq, table, chain)? {
                ChainReply::Pending => {}
                ChainReply::Present => return Ok(true),
                ChainReply::Missing => return Ok(false),
            }
        }
    };
    tokio::time::timeout(NFT_IO_TIMEOUT, work)
        .await
        .map_err(|_elapsed| BanError::Timeout)?
}

fn encode_get_chain(table: &str, chain: &str, seq: u32) -> Result<(Vec<u8>, u32), BanError> {
    validate_name(table)?;
    validate_name(chain)?;
    let seq = if seq == 0 { 1 } else { seq };
    let mut attrs = Vec::with_capacity(table.len() + chain.len() + 24);
    push_nul_string_nla(&mut attrs, NFTA_CHAIN_TABLE, table)?;
    push_nul_string_nla(&mut attrs, NFTA_CHAIN_NAME, chain)?;
    let mut out = Vec::with_capacity(NLMSG_HDRLEN + NFGENMSG_LEN + attrs.len() + 4);
    push_nft_msg(&mut out, NFT_MSG_GETCHAIN, NLM_F_REQUEST, seq, &attrs)?;
    Ok((out, next_seq(seq)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainReply {
    Pending,
    Present,
    Missing,
}

fn parse_get_chain_reply(
    buf: &[u8],
    expected_seq: u32,
    table: &str,
    chain: &str,
) -> Result<ChainReply, BanError> {
    if buf.is_empty() {
        return Err(BanError::Protocol);
    }
    let newchain_type = (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | NFT_MSG_NEWCHAIN;
    let mut offset: usize = 0;
    while offset < buf.len() {
        let header = buf
            .get(offset..offset.saturating_add(NLMSG_HDRLEN))
            .ok_or(BanError::Protocol)?;
        let len_bytes: [u8; 4] = header
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(BanError::Protocol)?;
        let type_bytes: [u8; 2] = header
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .ok_or(BanError::Protocol)?;
        let seq_bytes: [u8; 4] = header
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .ok_or(BanError::Protocol)?;
        let msg_len =
            usize::try_from(u32::from_ne_bytes(len_bytes)).map_err(|_overflow| BanError::Protocol)?;
        let msg_type = u16::from_ne_bytes(type_bytes);
        let seq = u32::from_ne_bytes(seq_bytes);

        if msg_len < NLMSG_HDRLEN || offset.saturating_add(msg_len) > buf.len() {
            return Err(BanError::Protocol);
        }
        if seq == expected_seq {
            if msg_type == newchain_type {
                return Ok(ChainReply::Present);
            }
            if msg_type == NLMSG_ERROR {
                let body = buf
                    .get(offset.saturating_add(NLMSG_HDRLEN)..offset.saturating_add(msg_len))
                    .ok_or(BanError::Protocol)?;
                let err_bytes: [u8; 4] = body
                    .get(0..4)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(BanError::Protocol)?;
                let code = i32::from_ne_bytes(err_bytes);
                if code != 0 {
                    return match code.saturating_abs() {
                        ENOENT => Ok(ChainReply::Missing),
                        EPERM => Err(BanError::Permission {
                            table: table.to_owned(),
                            target: chain.to_owned(),
                        }),
                        other => Err(BanError::Kernel { errno: other }),
                    };
                }
            }
        }
        let aligned = msg_len.checked_add(3).map(|n| n & !3).ok_or(BanError::Protocol)?;
        offset = offset.checked_add(aligned).ok_or(BanError::Protocol)?;
    }
    Ok(ChainReply::Pending)
}

/// Encodes an `NFT_MSG_GETOBJ` request for named counter `name` inside `inet <table>`.
/// Returns `(wire_bytes, next_seq)`.
pub(crate) fn encode_get_counter_obj(table: &str, name: &str, seq: u32) -> Result<(Vec<u8>, u32), BanError> {
    validate_name(table)?;
    validate_name(name)?;
    let seq = if seq == 0 { 1 } else { seq };
    let mut attrs = Vec::with_capacity(table.len() + name.len() + 32);
    push_nul_string_nla(&mut attrs, NFTA_OBJ_TABLE, table)?;
    push_nul_string_nla(&mut attrs, NFTA_OBJ_NAME, name)?;
    push_nla(&mut attrs, NFTA_OBJ_TYPE, &NFT_OBJECT_COUNTER.to_be_bytes())?;

    let mut out = Vec::with_capacity(NLMSG_HDRLEN + NFGENMSG_LEN + attrs.len() + 4);
    push_nft_msg(&mut out, NFT_MSG_GETOBJ, NLM_F_REQUEST, seq, &attrs)?;
    Ok((out, next_seq(seq)))
}

/// Decoded status of one `recv` buffer in response to `NFT_MSG_GETOBJ`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CounterReply {
    /// No message in this datagram carried the expected sequence number yet.
    Pending,
    /// Kernel answered `ENOENT`: the table or counter does not exist.
    Missing,
    /// Kernel returned `NFT_MSG_NEWOBJ` with the counter's `(packets, bytes)`.
    Value { packets: u64, bytes: u64 },
}

/// Parses one `recv` buffer for a reply to `NFT_MSG_GETOBJ` matching `expected_seq`.
pub(crate) fn parse_get_counter_reply(
    buf: &[u8],
    expected_seq: u32,
    table: &str,
    name: &str,
) -> Result<CounterReply, BanError> {
    if buf.is_empty() {
        return Err(BanError::Protocol);
    }
    let newobj_type = (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | NFT_MSG_NEWOBJ;
    let mut offset: usize = 0;
    while offset < buf.len() {
        let header = buf
            .get(offset..offset.saturating_add(NLMSG_HDRLEN))
            .ok_or(BanError::Protocol)?;
        let len_bytes: [u8; 4] = header
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(BanError::Protocol)?;
        let type_bytes: [u8; 2] = header
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .ok_or(BanError::Protocol)?;
        let seq_bytes: [u8; 4] = header
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .ok_or(BanError::Protocol)?;
        let msg_len =
            usize::try_from(u32::from_ne_bytes(len_bytes)).map_err(|_overflow| BanError::Protocol)?;
        let msg_type = u16::from_ne_bytes(type_bytes);
        let seq = u32::from_ne_bytes(seq_bytes);

        if msg_len < NLMSG_HDRLEN || offset.saturating_add(msg_len) > buf.len() {
            return Err(BanError::Protocol);
        }
        let body = buf
            .get(offset.saturating_add(NLMSG_HDRLEN)..offset.saturating_add(msg_len))
            .ok_or(BanError::Protocol)?;
        if seq == expected_seq {
            if msg_type == NLMSG_ERROR {
                let err_bytes: [u8; 4] = body
                    .get(0..4)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(BanError::Protocol)?;
                let code = i32::from_ne_bytes(err_bytes);
                if code != 0 {
                    let errno = code.saturating_abs();
                    return match errno {
                        ENOENT => Ok(CounterReply::Missing),
                        EPERM => Err(BanError::Permission {
                            table: table.to_owned(),
                            target: name.to_owned(),
                        }),
                        other => Err(BanError::Kernel { errno: other }),
                    };
                }
            } else if msg_type == newobj_type {
                let attrs = body.get(NFGENMSG_LEN..).ok_or(BanError::Protocol)?;
                let (packets, bytes) = parse_counter_obj_attrs(attrs)?;
                return Ok(CounterReply::Value { packets, bytes });
            }
        }
        let aligned = msg_len.checked_add(3).map(|n| n & !3).ok_or(BanError::Protocol)?;
        offset = offset.checked_add(aligned).ok_or(BanError::Protocol)?;
    }
    Ok(CounterReply::Pending)
}

/// Walks the top-level attributes of an `NFT_MSG_NEWOBJ` reply and extracts `(packets, bytes)` from
/// `NFTA_OBJ_DATA`.
fn parse_counter_obj_attrs(attrs: &[u8]) -> Result<(u64, u64), BanError> {
    let mut offset: usize = 0;
    while offset < attrs.len() {
        let (attr_type, payload, next_offset) = next_nla(attrs, offset)?;
        if (attr_type & NLA_TYPE_MASK) == NFTA_OBJ_DATA {
            return parse_counter_data_attrs(payload);
        }
        offset = next_offset;
    }
    Err(BanError::Protocol)
}

fn parse_counter_data_attrs(attrs: &[u8]) -> Result<(u64, u64), BanError> {
    let mut packets: Option<u64> = None;
    let mut bytes: Option<u64> = None;
    let mut offset: usize = 0;
    while offset < attrs.len() {
        let (attr_type, payload, next_offset) = next_nla(attrs, offset)?;
        match attr_type & NLA_TYPE_MASK {
            NFTA_COUNTER_BYTES => {
                let raw: [u8; 8] = payload.try_into().map_err(|_err| BanError::Protocol)?;
                bytes = Some(u64::from_be_bytes(raw));
            }
            NFTA_COUNTER_PACKETS => {
                let raw: [u8; 8] = payload.try_into().map_err(|_err| BanError::Protocol)?;
                packets = Some(u64::from_be_bytes(raw));
            }
            _ => {}
        }
        offset = next_offset;
    }
    match (packets, bytes) {
        (Some(p), Some(b)) => Ok((p, b)),
        _ => Err(BanError::Protocol),
    }
}

/// Parses one `nlattr` starting at `offset`, returning `(attr_type, payload, next_aligned_offset)`.
pub(crate) fn next_nla(buf: &[u8], offset: usize) -> Result<(u16, &[u8], usize), BanError> {
    let hdr = buf
        .get(offset..offset.saturating_add(NLA_HDRLEN))
        .ok_or(BanError::Protocol)?;
    let len_bytes: [u8; 2] = hdr
        .get(0..2)
        .and_then(|s| s.try_into().ok())
        .ok_or(BanError::Protocol)?;
    let type_bytes: [u8; 2] = hdr
        .get(2..4)
        .and_then(|s| s.try_into().ok())
        .ok_or(BanError::Protocol)?;
    let nla_len = usize::from(u16::from_ne_bytes(len_bytes));
    let nla_type = u16::from_ne_bytes(type_bytes);
    if nla_len < NLA_HDRLEN || offset.saturating_add(nla_len) > buf.len() {
        return Err(BanError::Protocol);
    }
    let payload = buf
        .get(offset.saturating_add(NLA_HDRLEN)..offset.saturating_add(nla_len))
        .ok_or(BanError::Protocol)?;
    let aligned = nla_len.checked_add(3).map(|n| n & !3).ok_or(BanError::Protocol)?;
    let next_offset = offset.checked_add(aligned).ok_or(BanError::Protocol)?;
    // Linux netlink permits omitting trailing alignment padding on the very last attribute.
    let next_offset = next_offset.min(buf.len());
    Ok((nla_type, payload, next_offset))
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

fn push_nft_msg(out: &mut Vec<u8>, nft_cmd: u16, flags: u16, seq: u32, attrs: &[u8]) -> Result<(), BanError> {
    let unaligned_len = NLMSG_HDRLEN
        .checked_add(NFGENMSG_LEN)
        .and_then(|n| n.checked_add(attrs.len()))
        .ok_or(BanError::Protocol)?;
    let total_len = u32::try_from(unaligned_len).map_err(|_overflow| BanError::Protocol)?;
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
    keys: &[NfSetKey],
    timeout_ms: Option<u64>,
) -> Result<Vec<u8>, BanError> {
    let mut elements = Vec::with_capacity(keys.len().saturating_mul(56));
    let mut key_buf = [0_u8; 20];
    for &key in keys {
        let mut elem_attrs = Vec::with_capacity(44);
        let mut key_val = Vec::with_capacity(24);
        let key_bytes = key.encode_into(&mut key_buf);
        push_nla(&mut key_val, NFTA_DATA_VALUE, key_bytes)?;
        push_nla(&mut elem_attrs, NFTA_SET_ELEM_KEY | NLA_F_NESTED, &key_val)?;
        if let Some(ms) = timeout_ms {
            push_nla(&mut elem_attrs, NFTA_SET_ELEM_TIMEOUT, &ms.to_be_bytes())?;
        }
        push_nla(&mut elements, NFTA_LIST_ELEM | NLA_F_NESTED, &elem_attrs)?;
    }
    let mut list = Vec::with_capacity(table.len() + set.len() + elements.len() + 28);
    push_nul_string_nla(&mut list, NFTA_SET_ELEM_LIST_TABLE, table)?;
    push_nul_string_nla(&mut list, NFTA_SET_ELEM_LIST_SET, set)?;
    push_nla(&mut list, NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED, &elements)?;
    Ok(list)
}

fn push_nul_string_nla(out: &mut Vec<u8>, attr_type: u16, s: &str) -> Result<(), BanError> {
    let mut nul = Vec::with_capacity(s.len().saturating_add(1));
    nul.extend_from_slice(s.as_bytes());
    nul.push(0);
    push_nla(out, attr_type, &nul)
}

pub(crate) fn push_nla(out: &mut Vec<u8>, attr_type: u16, payload: &[u8]) -> Result<(), BanError> {
    let len = NLA_HDRLEN
        .checked_add(payload.len())
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(BanError::Protocol)?;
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
/// and mapping any non-zero kernel error into a typed [`BanError`].
pub(crate) fn parse_netlink_acks(
    buf: &[u8],
    pending: &mut BTreeSet<u32>,
    table: &str,
    set: &str,
) -> Result<(), BanError> {
    if buf.is_empty() {
        return Err(BanError::Protocol);
    }
    let mut offset: usize = 0;
    let mut first_error: Option<BanError> = None;
    while offset < buf.len() {
        let header = buf
            .get(offset..offset.saturating_add(NLMSG_HDRLEN))
            .ok_or(BanError::Protocol)?;
        let len_bytes: [u8; 4] = header
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(BanError::Protocol)?;
        let type_bytes: [u8; 2] = header
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .ok_or(BanError::Protocol)?;
        let seq_bytes: [u8; 4] = header
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .ok_or(BanError::Protocol)?;
        let msg_len =
            usize::try_from(u32::from_ne_bytes(len_bytes)).map_err(|_overflow| BanError::Protocol)?;
        let msg_type = u16::from_ne_bytes(type_bytes);
        let seq = u32::from_ne_bytes(seq_bytes);

        if msg_len < NLMSG_HDRLEN || offset.saturating_add(msg_len) > buf.len() {
            return Err(BanError::Protocol);
        }
        if msg_type == NLMSG_ERROR {
            let body = buf
                .get(offset.saturating_add(NLMSG_HDRLEN)..offset.saturating_add(msg_len))
                .ok_or(BanError::Protocol)?;
            let err_bytes: [u8; 4] = body
                .get(0..4)
                .and_then(|s| s.try_into().ok())
                .ok_or(BanError::Protocol)?;
            let code = i32::from_ne_bytes(err_bytes);
            if pending.remove(&seq) && code != 0 && first_error.is_none() {
                first_error = Some(classify_errno(code.saturating_abs(), table, set));
            }
        }
        let aligned = msg_len.checked_add(3).map(|n| n & !3).ok_or(BanError::Protocol)?;
        offset = offset.checked_add(aligned).ok_or(BanError::Protocol)?;
    }
    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn classify_errno(errno: i32, table: &str, set: &str) -> BanError {
    match errno {
        EPERM => BanError::Permission {
            table: table.to_owned(),
            target: format!("@{set}"),
        },
        ENOENT => BanError::SetMissing {
            table: table.to_owned(),
            set: set.to_owned(),
        },
        other => BanError::Kernel { errno: other },
    }
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<BanError>();
    assert!(size_of::<BanError>() <= 128, "keep BanError compact");
};

const _: fn() = || {
    fn sendable<T: Send>() {}
    sendable::<BanHandle>();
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
        msg.extend_from_slice(&[0_u8; 16]);
        msg
    }

    fn nlmsg_newobj_counter(seq: u32, name: &str, packets: u64, bytes: u64) -> Vec<u8> {
        let mut counter_data = Vec::new();
        push_nla(&mut counter_data, NFTA_COUNTER_BYTES, &bytes.to_be_bytes()).unwrap();
        push_nla(&mut counter_data, NFTA_COUNTER_PACKETS, &packets.to_be_bytes()).unwrap();

        let mut attrs = Vec::new();
        push_nul_string_nla(&mut attrs, NFTA_OBJ_TABLE, "hopak").unwrap();
        push_nul_string_nla(&mut attrs, NFTA_OBJ_NAME, name).unwrap();
        push_nla(&mut attrs, NFTA_OBJ_TYPE, &NFT_OBJECT_COUNTER.to_be_bytes()).unwrap();
        push_nla(&mut attrs, NFTA_OBJ_DATA | NLA_F_NESTED, &counter_data).unwrap();

        let mut msg = Vec::new();
        push_nft_msg(&mut msg, NFT_MSG_NEWOBJ, 0, seq, &attrs).unwrap();
        msg
    }

    #[test]
    fn nf_set_key_concat_encoding_follows_4_byte_register_alignment() {
        let mut buf = [0xAA_u8; 20];
        let v4 = Ipv4Addr::new(198, 51, 100, 42);
        assert_eq!(NfSetKey::Ipv4(v4).encode_into(&mut buf), &[198, 51, 100, 42]);
        assert_eq!(NfSetKey::Ipv4(v4).wire_len(), 4);

        let v4_port = NfSetKey::Ipv4Port(v4, 51_821);
        assert_eq!(v4_port.wire_len(), 8);
        assert_eq!(
            v4_port.encode_into(&mut buf),
            &[198, 51, 100, 42, 0xCA, 0x6D, 0x00, 0x00]
        );

        let v6: Ipv6Addr = "2001:db8:cafe:1::42".parse().unwrap();
        let v6_port = NfSetKey::Ipv6Port(v6, 51_822);
        assert_eq!(v6_port.wire_len(), 20);
        let mut expected_v6_port = [0_u8; 20];
        expected_v6_port[..16].copy_from_slice(&v6.octets());
        expected_v6_port[16..18].copy_from_slice(&51_822_u16.to_be_bytes());
        expected_v6_port[18..20].copy_from_slice(&[0, 0]);
        assert_eq!(v6_port.encode_into(&mut buf), &expected_v6_port);

        assert_eq!(NfSetKey::Port(51_820).wire_len(), 2);
        assert_eq!(NfSetKey::Port(51_820).encode_into(&mut buf), &[0xCA, 0x6C]);
    }

    #[test]
    fn upsert_batch_encodes_all_five_key_variants_cleanly() {
        let keys = [
            NfSetKey::Ipv4(Ipv4Addr::new(203, 0, 113, 7)),
            NfSetKey::Ipv6("2001:db8::7".parse().unwrap()),
            NfSetKey::Ipv4Port(Ipv4Addr::new(198, 51, 100, 9), 41_928),
            NfSetKey::Ipv6Port("2001:db8::9".parse().unwrap(), 41_929),
            NfSetKey::Port(51_821),
        ];
        for key in keys {
            let (bytes, seqs, next) =
                encode_upsert_batch("hopak", "udp_ban_v4", &[key], Duration::from_secs(60), 100).unwrap();
            assert_eq!(seqs, [101, 102]);
            assert_eq!(next, 104);
            assert_eq!(bytes.len() % 4, 0);
            let mut key_buf = [0_u8; 20];
            let encoded = key.encode_into(&mut key_buf);
            assert!(
                bytes.windows(encoded.len()).any(|w| w == encoded),
                "encoded key missing for {key:?}"
            );
            let timeout_be = 60_000_u64.to_be_bytes();
            assert!(bytes.windows(8).any(|w| w == timeout_be));
        }
    }

    #[test]
    fn get_counter_obj_encodes_request_and_decodes_newobj_and_errors() {
        let (req, next) = encode_get_counter_obj("hopak", "defense_flood_drop_51821", 7).unwrap();
        assert_eq!(next, 8);
        assert_eq!(req.len() % 4, 0);
        let msg_type = u16::from_ne_bytes(req[4..6].try_into().unwrap());
        assert_eq!(msg_type, (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | NFT_MSG_GETOBJ);
        assert!(
            req.windows(b"defense_flood_drop_51821\0".len())
                .any(|w| w == b"defense_flood_drop_51821\0")
        );
        assert!(req.windows(4).any(|w| w == NFT_OBJECT_COUNTER.to_be_bytes()));

        let reply = nlmsg_newobj_counter(7, "defense_flood_drop_51821", 12_345, 987_654);
        assert_eq!(
            parse_get_counter_reply(&reply, 7, "hopak", "defense_flood_drop_51821").unwrap(),
            CounterReply::Value {
                packets: 12_345,
                bytes: 987_654,
            }
        );
        // Different sequence number stays pending.
        assert_eq!(
            parse_get_counter_reply(&reply, 99, "hopak", "defense_flood_drop_51821").unwrap(),
            CounterReply::Pending
        );
        // ENOENT maps cleanly to Missing.
        assert_eq!(
            parse_get_counter_reply(&nlmsg_error(7, -ENOENT), 7, "hopak", "defense_flood_drop_51821")
                .unwrap(),
            CounterReply::Missing
        );
        // EPERM maps to Permission.
        assert!(matches!(
            parse_get_counter_reply(&nlmsg_error(7, -EPERM), 7, "hopak", "defense_flood_drop_51821"),
            Err(BanError::Permission { .. })
        ));
    }

    #[test]
    fn ban_handle_outside_runtime_returns_no_runtime() {
        let err = BanHandle::open().unwrap_err();
        assert!(matches!(err, BanError::NoRuntime), "{err:?}");
    }

    #[test]
    fn ipv4_mapped_ipv6_canonicalizes_to_ipv4_sets() {
        let mapped: Ipv6Addr = "::ffff:198.51.100.9".parse().unwrap();
        let expected_v4 = Ipv4Addr::new(198, 51, 100, 9);

        let (set, key) = ban_key_to_set(BanKey::V6(mapped));
        assert_eq!(set, UDP_BAN_V4_SET);
        assert_eq!(key, NfSetKey::Ipv4(expected_v4));

        let (ep_set, ep_key, ip_set, ip_key) =
            endpoint_to_sets(IpSocketAddr::new(IpAddr::V6(mapped), 51_821));
        assert_eq!(ep_set, KNOWN_PEER_EP_V4_SET);
        assert_eq!(ep_key, NfSetKey::Ipv4Port(expected_v4, 51_821));
        assert_eq!(ip_set, KNOWN_PEER_V4_SET);
        assert_eq!(ip_key, NfSetKey::Ipv4(expected_v4));

        // Native global IPv6 stays in IPv6 sets.
        let native_v6: Ipv6Addr = "2001:db8::9".parse().unwrap();
        let (set6, key6) = ban_key_to_set(BanKey::V6(native_v6));
        assert_eq!(set6, UDP_BAN_V6_SET);
        assert_eq!(key6, NfSetKey::Ipv6(native_v6));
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
            fn arbitrary_counter_reply_bytes_never_panic(
                bytes in proptest::collection::vec(any::<u8>(), 0..256),
                seq in any::<u32>(),
            ) {
                let _result = parse_get_counter_reply(&bytes, seq, "hopak", "defense_flood_drop_51821");
            }

            #[test]
            fn concat_ipv4_port_and_ipv6_port_preserve_fields_and_zero_pad(
                v4_octets in any::<[u8; 4]>(),
                v6_octets in any::<[u8; 16]>(),
                port in any::<u16>(),
            ) {
                let mut buf = [0xFF_u8; 20];
                let enc4 = NfSetKey::Ipv4Port(Ipv4Addr::from(v4_octets), port).encode_into(&mut buf);
                prop_assert_eq!(enc4.len(), 8);
                prop_assert_eq!(&enc4[0..4], &v4_octets);
                prop_assert_eq!(&enc4[4..6], &port.to_be_bytes());
                prop_assert_eq!(&enc4[6..8], &[0, 0]);

                let enc6 = NfSetKey::Ipv6Port(Ipv6Addr::from(v6_octets), port).encode_into(&mut buf);
                prop_assert_eq!(enc6.len(), 20);
                prop_assert_eq!(&enc6[0..16], &v6_octets);
                prop_assert_eq!(&enc6[16..18], &port.to_be_bytes());
                prop_assert_eq!(&enc6[18..20], &[0, 0]);
            }

            #[test]
            fn counter_reply_round_trips_arbitrary_u64_values(
                packets in any::<u64>(),
                bytes in any::<u64>(),
                seq in 1_u32..u32::MAX,
            ) {
                let wire = nlmsg_newobj_counter(seq, "defense_flood_drop_51821", packets, bytes);
                let decoded = parse_get_counter_reply(&wire, seq, "hopak", "defense_flood_drop_51821")
                    .unwrap();
                prop_assert_eq!(decoded, CounterReply::Value { packets, bytes });
            }
        }
    }
}
