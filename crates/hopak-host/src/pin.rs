//! Direct `nf_tables` netlink client for the `@pinned` set in table `inet hopak` (DESIGN.md section 6.4).
//!
//! During a direct-path upgrade exchange, the agent pins a peer's relay transport addresses so the kernel
//! drops relayed WireGuard/QUIC datagrams before the tunnel socket. Spawning `nft` would outlast the 2 ms
//! settle window, so elements are written directly over `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) inside
//! a single atomic batch transaction with a dead-man timeout (`DEFAULT_PIN_TTL = 2 s`).
//!
//! This module is a thin source-compatible wrapper over [`crate::nft_batch`].

use std::fmt;
use std::io;
use std::net::Ipv6Addr;
use std::time::Duration;

use crate::filter::PINNED_SET;
use crate::nft_batch::{
    BanError, DEFAULT_TABLE_NAME, MAX_BAN_BATCH, NFT_IO_TIMEOUT, NfSetKey, NftSetSocket, validate_name,
};

/// Default dead-man timeout for pinned transport addresses (DESIGN.md section 6.4).
pub const DEFAULT_PIN_TTL: Duration = Duration::from_secs(2);

/// Maximum number of IPv6 addresses written in a single `nf_tables` netlink batch.
///
/// 64 elements * ~48 bytes + headers fits well within a single 4 KiB page and far below the `u16`
/// netlink attribute length limit (`65535`).
pub const MAX_PIN_BATCH_ADDRS: usize = MAX_BAN_BATCH;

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
    #[error("NETLINK_NETFILTER did not answer within {ms} ms", ms = NFT_IO_TIMEOUT.as_millis())]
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

impl PinError {
    fn from_batch(err: BanError, set: &str) -> Self {
        match err {
            BanError::NoRuntime => Self::NoRuntime,
            BanError::InvalidName => Self::InvalidName,
            BanError::InvalidTtl => Self::InvalidTtl,
            BanError::TooManyElements { count } => Self::TooManyAddresses { count },
            BanError::Socket { source } => Self::Socket { source },
            BanError::Io { source } => Self::Io { source },
            BanError::Timeout => Self::Timeout,
            BanError::Permission { table, .. } => Self::Permission {
                table,
                set: set.to_owned(),
            },
            BanError::SetMissing { table, set } => Self::SetMissing { table, set },
            BanError::Kernel { errno } => Self::Kernel { errno },
            BanError::Protocol => Self::Protocol,
        }
    }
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
    sock: NftSetSocket,
    set: String,
}

impl fmt::Debug for PinHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinHandle")
            .field("table", &self.sock.table())
            .field("set", &self.set)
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
        let set = set.into();
        validate_name(&set).map_err(|err| PinError::from_batch(err, &set))?;
        let sock = NftSetSocket::open(table).map_err(|err| PinError::from_batch(err, &set))?;
        Ok(Self { sock, set })
    }

    /// The `inet` table name this handle targets.
    #[inline]
    pub fn table(&self) -> &str {
        self.sock.table()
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
        let keys: Vec<NfSetKey> = addrs.iter().copied().map(NfSetKey::Ipv6).collect();
        self.sock
            .upsert_elements(&self.set, &keys, ttl)
            .await
            .map_err(|err| PinError::from_batch(err, &self.set))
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
        let keys: Vec<NfSetKey> = addrs.iter().copied().map(NfSetKey::Ipv6).collect();
        self.sock
            .delete_elements(&self.set, &keys)
            .await
            .map_err(|err| PinError::from_batch(err, &self.set))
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
    use std::collections::BTreeSet;

    use super::*;
    use crate::error::EPERM;
    use crate::nft_batch::{
        ENOENT, NLMSG_ERROR, encode_delete_batch, encode_upsert_batch, parse_netlink_acks,
    };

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

    #[test]
    fn pin_add_and_del_batches_encode_expected_ipv6_frames_and_errors() {
        let addr: Ipv6Addr = "fd63:dcd:2966:1001::3".parse().unwrap();
        let (bytes, seqs, next) =
            encode_upsert_batch("hopak", "pinned", &[NfSetKey::Ipv6(addr)], DEFAULT_PIN_TTL, 10).unwrap();
        assert_eq!(seqs, [11, 12]);
        assert_eq!(next, 14);
        assert_eq!(bytes.len() % 4, 0);
        assert!(bytes.windows(16).any(|w| w == addr.octets()));
        assert!(bytes.windows(8).any(|w| w == 2000_u64.to_be_bytes()));

        let (del_bytes, del_seqs, del_next) =
            encode_delete_batch("hopak", "pinned", &[NfSetKey::Ipv6(addr)], u32::MAX).unwrap();
        assert_eq!(del_seqs, [1]);
        assert_eq!(del_next, 3);
        assert!(del_bytes.windows(16).any(|w| w == addr.octets()));

        let too_many = vec![NfSetKey::Ipv6(addr); MAX_PIN_BATCH_ADDRS + 1];
        let err = PinError::from_batch(
            encode_upsert_batch("hopak", "pinned", &too_many, DEFAULT_PIN_TTL, 1).unwrap_err(),
            "pinned",
        );
        assert!(matches!(
            err,
            PinError::TooManyAddresses { count } if count == MAX_PIN_BATCH_ADDRS + 1
        ));
    }

    #[test]
    fn ack_errors_map_cleanly_into_pin_error() {
        let mut pending = BTreeSet::from([21_u32]);
        let err = PinError::from_batch(
            parse_netlink_acks(&nlmsg_error(21, -EPERM), &mut pending, "hopak", "pinned").unwrap_err(),
            "pinned",
        );
        assert!(matches!(err, PinError::Permission { .. }), "{err:?}");

        let mut pending = BTreeSet::from([22_u32]);
        let err = PinError::from_batch(
            parse_netlink_acks(&nlmsg_error(22, -ENOENT), &mut pending, "hopak", "pinned").unwrap_err(),
            "pinned",
        );
        assert!(matches!(err, PinError::SetMissing { .. }), "{err:?}");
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
