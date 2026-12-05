//! Pre-GMAC [`FastDropCache`] and non-blocking coalesced [`DefenseTelemetry`] for `hopak-quinn`
//! (`designs/udp-port-defense-firewall.md` §2.3, §4).
//!
//! # Guarantees
//!
//! - **Zero-blocking hot path:** [`DefenseTelemetry`] strictly uses
//!   `tokio::sync::mpsc::Sender::try_send` and counts dropped events atomically when the bounded
//!   channel fills under volumetric floods.
//! - **Single read-lock per batch:** [`FastDropCache`] wraps bounded `BTreeSet`s for IPv4 `/32`,
//!   IPv6 `/128`, and IPv6 `/64` prefixes inside `Arc<std::sync::RwLock<FastDropTable>>`.
//!   `PeerMuxSocket` acquires one read guard per `poll_recv` batch to drop banned sources in
//!   `O(log B)` before acquiring `PeerMuxState` or computing AES-256-GMAC tags.
//! - **Zero heap allocation during batch coalescing:** `RejectBatchCoalescer` aggregates per-batch
//!   rejections by `(IpAddr, u16, RejectReason)` in a fixed-size stack array matching `MAX_RX_BATCH`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};

use hopak_core::defense::{BanKey, DefenseAction, DefenseEvent, MAX_ACTIVE_BANS, RejectReason};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

/// Default maximum entries stored in [`FastDropCache`] on Linux servers
/// (`designs/udp-port-defense-firewall.md` §4: `~96 KiB` combined budget). Mobile callers should
/// construct [`FastDropCache::with_capacity`] with `MOBILE_MAX_ACTIVE_BANS` (`256`).
pub const DEFAULT_FAST_DROP_CAP: usize = 1024;

/// Default bounded capacity of the [`DefenseTelemetry`] channel (`designs/udp-port-defense-firewall.md`
/// §2.3, §4). Absorbs bursty coalesced batches while bounding worst-case heap footprint.
pub const DEFAULT_DEFENSE_CHANNEL_CAPACITY: usize = 512;

/// Stack-allocated batch coalescing slots matching `MAX_RX_BATCH` (`32`) in `PeerMuxSocket::poll_recv`
/// so a single drained batch never overflows the scratch array even under random-source-IP floods.
pub(crate) const MAX_COALESCE_SLOTS: usize = 32;

/// RFC 9000 QUIC v1 version identifier.
const QUIC_VERSION_1: u32 = 0x0000_0001;
/// RFC 9369 QUIC v2 version identifier.
const QUIC_VERSION_2: u32 = 0x6B33_43CF;
/// Maximum QUIC Connection ID length permitted by RFC 9000 §17.2.
const MAX_QUIC_CID_LEN: usize = 20;
/// Minimum byte length of a QUIC 1-RTT Short-Header packet: 1 flags byte + 1 packet number byte +
/// 16-byte AEAD authentication tag.
const MIN_QUIC_SHORT_HEADER_LEN: usize = 18;

/// Extracts the canonical upper 64 bits of an IPv6 address (`/64` prefix).
#[inline]
const fn ipv6_prefix_u64(addr: Ipv6Addr) -> u64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = addr.octets();
    u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

/// Bounded ban-lookup sets guarded by [`FastDropCache`]'s `RwLock`.
#[derive(Debug)]
pub(crate) struct FastDropTable {
    max_entries: usize,
    v4: BTreeSet<Ipv4Addr>,
    v6: BTreeSet<Ipv6Addr>,
    v6_net: BTreeSet<u64>,
}

impl FastDropTable {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(1, MAX_ACTIVE_BANS),
            v4: BTreeSet::new(),
            v6: BTreeSet::new(),
            v6_net: BTreeSet::new(),
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty() && self.v6_net.is_empty()
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.v4
            .len()
            .saturating_add(self.v6.len())
            .saturating_add(self.v6_net.len())
    }

    #[inline]
    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        if self.is_empty() {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => self.v4.contains(&v4),
            IpAddr::V6(v6) => self.v6.contains(&v6) || self.v6_net.contains(&ipv6_prefix_u64(v6)),
        }
    }

    fn contains_key(&self, key: BanKey) -> bool {
        match key.normalized() {
            BanKey::V4(v4) => self.v4.contains(&v4),
            BanKey::V6(v6) => self.v6.contains(&v6),
            BanKey::V6Net(prefix) => self.v6_net.contains(&ipv6_prefix_u64(prefix)),
        }
    }

    fn evict_one(&mut self) {
        if self.v4.pop_first().is_some() {
            return;
        }
        if self.v6.pop_first().is_some() {
            return;
        }
        let _ = self.v6_net.pop_first();
    }

    fn insert(&mut self, key: BanKey) -> bool {
        let key = key.normalized();
        if self.contains_key(key) {
            return false;
        }
        while self.len() >= self.max_entries {
            self.evict_one();
        }
        match key {
            BanKey::V4(v4) => self.v4.insert(v4),
            BanKey::V6(v6) => self.v6.insert(v6),
            BanKey::V6Net(prefix) => self.v6_net.insert(ipv6_prefix_u64(prefix)),
        }
    }

    fn remove(&mut self, key: BanKey) -> bool {
        match key.normalized() {
            BanKey::V4(v4) => self.v4.remove(&v4),
            BanKey::V6(v6) => self.v6.remove(&v6),
            BanKey::V6Net(prefix) => self.v6_net.remove(&ipv6_prefix_u64(prefix)),
        }
    }

    fn clear(&mut self) {
        self.v4.clear();
        self.v6.clear();
        self.v6_net.clear();
    }

    fn replace_all(&mut self, keys: impl IntoIterator<Item = BanKey>) {
        self.clear();
        for key in keys {
            if self.len() >= self.max_entries {
                break;
            }
            let _ = self.insert(key);
        }
    }
}

/// Shared, bounded pre-GMAC drop cache read-locked once per `poll_recv` batch in `PeerMuxSocket`.
///
/// Cloning a [`FastDropCache`] shares the same underlying `RwLock` table and atomic drop counter.
#[derive(Debug, Clone)]
pub struct FastDropCache {
    table: Arc<RwLock<FastDropTable>>,
    dropped: Arc<AtomicU64>,
}

impl Default for FastDropCache {
    fn default() -> Self {
        Self::new()
    }
}

impl FastDropCache {
    /// Creates an empty cache with [`DEFAULT_FAST_DROP_CAP`] capacity (`1024`).
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_FAST_DROP_CAP)
    }

    /// Creates an empty cache bounded to `max_entries` (clamped to `1..=MAX_ACTIVE_BANS`).
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            table: Arc::new(RwLock::new(FastDropTable::new(max_entries))),
            dropped: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Inserts a `/32`, `/128`, or `/64` ban key into the cache, returning `true` if newly added.
    pub fn insert(&self, key: BanKey) -> bool {
        self.table
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key)
    }

    /// Removes `key` from the cache, returning `true` if it was present.
    pub fn remove(&self, key: BanKey) -> bool {
        self.table
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key)
    }

    /// Synchronizes a [`DefenseAction`] emitted by `UdpDefense` into this cache (`InstallBan` and
    /// `RemoveBan`; all other actions are ignored).
    pub fn apply_action(&self, action: &DefenseAction) {
        match action {
            DefenseAction::InstallBan { key, .. } => {
                let _ = self.insert(*key);
            }
            DefenseAction::RemoveBan { key } => {
                let _ = self.remove(*key);
            }
            DefenseAction::UpsertKnownPeer { .. }
            | DefenseAction::RemoveKnownPeer { .. }
            | DefenseAction::SetFloodPort { .. }
            | DefenseAction::ClearFloodPort { .. } => {}
        }
    }

    /// Replaces the entire cache contents with `active_keys` (used to purge expired bans after
    /// `UdpDefense` sweeps on `Tick`).
    pub fn sync_active_bans(&self, active_keys: impl IntoIterator<Item = BanKey>) {
        self.table
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .replace_all(active_keys);
    }

    /// Clears all entries from the cache without resetting the cumulative drop counter.
    pub fn clear(&self) {
        self.table.write().unwrap_or_else(PoisonError::into_inner).clear();
    }

    /// Returns `true` if `ip` matches any banned `/32`, `/128`, or `/64` entry in the cache.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.table
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(ip)
    }

    /// Returns the total number of entries currently stored across `/32`, `/128`, and `/64` sets.
    pub fn len(&self) -> usize {
        self.table.read().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Returns `true` when the cache contains no active ban entries.
    pub fn is_empty(&self) -> bool {
        self.table
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// Returns the cumulative number of inbound datagrams dropped by this cache before GMAC.
    pub fn dropped_total(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub(crate) fn read_table(&self) -> RwLockReadGuard<'_, FastDropTable> {
        self.table.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn record_drops(&self, count: u64) {
        if count > 0 {
            self.dropped.fetch_add(count, Ordering::Relaxed);
        }
    }
}

/// Non-blocking bounded telemetry sender for `hopak-quinn` UDP defense events.
///
/// Never awaits or blocks on the UDP hot path; when the bounded channel is full, events are
/// dropped silently and counted in [`Self::dropped_total`].
#[derive(Debug, Clone)]
pub struct DefenseTelemetry {
    tx: mpsc::Sender<DefenseEvent>,
    dropped: Arc<AtomicU64>,
}

/// Receiving half paired with [`DefenseTelemetry::channel`].
#[derive(Debug)]
pub struct DefenseTelemetryReceiver {
    rx: mpsc::Receiver<DefenseEvent>,
}

impl DefenseTelemetryReceiver {
    /// Attempts to receive the next queued [`DefenseEvent`] without awaiting.
    pub fn try_recv(&mut self) -> Option<DefenseEvent> {
        self.rx.try_recv().ok()
    }

    /// Awaits the next [`DefenseEvent`], returning `None` when all senders have been dropped.
    pub async fn recv(&mut self) -> Option<DefenseEvent> {
        self.rx.recv().await
    }

    /// Unwraps the underlying `tokio::sync::mpsc::Receiver` for direct `select!` integration.
    pub fn into_inner(self) -> mpsc::Receiver<DefenseEvent> {
        self.rx
    }
}

impl DefenseTelemetry {
    /// Wraps an existing bounded `tokio::sync::mpsc::Sender<DefenseEvent>`.
    pub fn new(tx: mpsc::Sender<DefenseEvent>) -> Self {
        Self {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Creates a bounded [`DefenseTelemetry`] sender and [`DefenseTelemetryReceiver`] pair with
    /// capacity clamped to at least `1`.
    pub fn channel(capacity: usize) -> (Self, DefenseTelemetryReceiver) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (Self::new(tx), DefenseTelemetryReceiver { rx })
    }

    /// Attempts to enqueue `event` without blocking, returning `true` on success.
    ///
    /// If the bounded channel is full, increments [`Self::dropped_total`] and returns `false`.
    pub fn try_send(&self, event: DefenseEvent) -> bool {
        match self.tx.try_send(event) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
            Err(TrySendError::Closed(_)) => false,
        }
    }

    /// Emits an immediate [`DefenseEvent::PeerAuthenticated`] notification on handshake completion
    /// or authenticated roam confirmation.
    pub fn emit_peer_authenticated(&self, endpoint: SocketAddr, local_port: u16) -> bool {
        self.try_send(DefenseEvent::PeerAuthenticated { endpoint, local_port })
    }

    /// Emits a coalesced [`DefenseEvent::Reject`] batch for `(src_ip, src_port, reason)`.
    pub fn emit_reject(
        &self,
        src_ip: IpAddr,
        src_port: u16,
        local_port: u16,
        reason: RejectReason,
        count: u32,
    ) -> bool {
        if count == 0 {
            return false;
        }
        self.try_send(DefenseEvent::Reject {
            src_ip,
            src_port,
            local_port,
            reason,
            count,
        })
    }

    /// Returns the cumulative number of defense telemetry events dropped due to a full channel.
    pub fn dropped_total(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub(crate) fn record_dropped(&self, count: u64) {
        if count > 0 {
            self.dropped.fetch_add(count, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CoalescedReject {
    src_ip: IpAddr,
    src_port: u16,
    reason: RejectReason,
    count: u32,
}

impl CoalescedReject {
    const EMPTY: Self = Self {
        src_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        src_port: 0,
        reason: RejectReason::SizeViolation,
        count: 0,
    };
}

/// Zero-allocation stack scratchpad coalescing rejected packets by `(IpAddr, u16, RejectReason)`
/// across one `PeerMuxSocket::poll_recv` batch.
#[derive(Debug)]
pub(crate) struct RejectBatchCoalescer {
    entries: [CoalescedReject; MAX_COALESCE_SLOTS],
    len: usize,
    overflow_dropped: u64,
}

impl RejectBatchCoalescer {
    pub(crate) const fn new() -> Self {
        Self {
            entries: [CoalescedReject::EMPTY; MAX_COALESCE_SLOTS],
            len: 0,
            overflow_dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, src_ip: IpAddr, src_port: u16, reason: RejectReason) {
        if let Some(active) = self.entries.get_mut(..self.len) {
            for entry in active {
                if entry.src_ip == src_ip && entry.src_port == src_port && entry.reason == reason {
                    entry.count = entry.count.saturating_add(1);
                    return;
                }
            }
        }
        if let Some(slot) = self.entries.get_mut(self.len) {
            *slot = CoalescedReject {
                src_ip,
                src_port,
                reason,
                count: 1,
            };
            self.len += 1;
        } else {
            self.overflow_dropped = self.overflow_dropped.saturating_add(1);
        }
    }

    pub(crate) fn flush(&mut self, telemetry: &DefenseTelemetry, local_port: u16) {
        if self.overflow_dropped > 0 {
            telemetry.record_dropped(self.overflow_dropped);
        }
        for entry in self.entries.iter().take(self.len) {
            telemetry.emit_reject(
                entry.src_ip,
                entry.src_port,
                local_port,
                entry.reason,
                entry.count,
            );
        }
        self.len = 0;
        self.overflow_dropped = 0;
    }
}

/// Decodes a QUIC RFC 9000 §16 variable-length integer without panicking.
fn read_quic_varint(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let &first = bytes.first()?;
    let len = 1_usize << (first >> 6);
    let (head, rest) = bytes.split_at_checked(len)?;
    let mut val = u64::from(first & 0x3F);
    for &byte in head.get(1..)? {
        val = (val << 8) | u64::from(byte);
    }
    Some((val, rest))
}

/// Pre-`quinn` structural sanity check run on decrypted/stealth-verified QUIC datagrams inside
/// `PeerMuxSocket` (where `src_addr` is known) to classify malformed Long-Header / Initial packets
/// as [`RejectReason::MalformedInitial`] before handing them to `quinn`.
pub(crate) fn validate_quic_header(quic_payload: &[u8]) -> bool {
    let Some(&first) = quic_payload.first() else {
        return false;
    };
    if (first & 0x80) == 0 {
        return quic_payload.len() >= MIN_QUIC_SHORT_HEADER_LEN;
    }

    // RFC 9287 (`grease_quic_bit`, enabled by default in `quinn`) allows peers to clear the Fixed
    // Bit (`0x40`) on Long-Header Handshake packets once transport parameters are negotiated, so
    // we validate version, CID lengths, and Initial varint framing without requiring bit `0x40`.
    let Some(ver_bytes) = quic_payload.get(1..5) else {
        return false;
    };
    let Ok(ver_arr): Result<[u8; 4], _> = ver_bytes.try_into() else {
        return false;
    };
    let version = u32::from_be_bytes(ver_arr);
    if version != QUIC_VERSION_1 && version != QUIC_VERSION_2 {
        return false;
    }

    let Some(&dcid_len_u8) = quic_payload.get(5) else {
        return false;
    };
    let dcid_len = usize::from(dcid_len_u8);
    if dcid_len > MAX_QUIC_CID_LEN {
        return false;
    }
    let scid_len_off = 6_usize.saturating_add(dcid_len);
    let Some(&scid_len_u8) = quic_payload.get(scid_len_off) else {
        return false;
    };
    let scid_len = usize::from(scid_len_u8);
    if scid_len > MAX_QUIC_CID_LEN {
        return false;
    }
    let after_cids = scid_len_off.saturating_add(1).saturating_add(scid_len);
    let Some(rest) = quic_payload.get(after_cids..) else {
        return false;
    };

    // For Initial packets (v1 type 0x00, v2 type 0x01), validate Token Length and Length varints.
    let pkt_type = (first & 0x30) >> 4;
    let is_initial =
        (version == QUIC_VERSION_1 && pkt_type == 0) || (version == QUIC_VERSION_2 && pkt_type == 1);
    if is_initial {
        let Some((token_len_u64, after_token_len)) = read_quic_varint(rest) else {
            return false;
        };
        let Ok(token_len) = usize::try_from(token_len_u64) else {
            return false;
        };
        let Some(after_token) = after_token_len.get(token_len..) else {
            return false;
        };
        let Some((payload_len_u64, payload_tail)) = read_quic_varint(after_token) else {
            return false;
        };
        let Ok(payload_len) = usize::try_from(payload_len_u64) else {
            return false;
        };
        if payload_len == 0 || payload_len > payload_tail.len() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use hopak_core::defense::BanOrigin;

    use super::*;

    #[test]
    fn fast_drop_cache_handles_v4_v6_and_v6_slash64_with_bounded_capacity() {
        let cache = FastDropCache::with_capacity(3);
        let v4 = Ipv4Addr::new(198, 51, 100, 10);
        let v6_host = Ipv6Addr::new(0x2001, 0x0DB8, 0x0001, 0x0001, 0, 0, 0, 1);
        let v6_net_host_a = Ipv6Addr::new(0x2001, 0x0DB8, 0xCAFE, 0x0001, 0, 0, 0, 0xAA);
        let v6_net_host_b = Ipv6Addr::new(0x2001, 0x0DB8, 0xCAFE, 0x0001, 0x1234, 0x5678, 0, 0xBB);
        let v6_other_net = Ipv6Addr::new(0x2001, 0x0DB8, 0xCAFE, 0x0002, 0, 0, 0, 0xAA);

        assert!(cache.is_empty());
        assert!(cache.insert(BanKey::V4(v4)));
        assert!(!cache.insert(BanKey::V4(v4)), "duplicate insert returns false");
        assert!(cache.insert(BanKey::V6(v6_host)));
        assert!(cache.insert(BanKey::v6_net(v6_net_host_a)));
        assert_eq!(cache.len(), 3);

        assert!(cache.contains(IpAddr::V4(v4)));
        assert!(!cache.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))));
        assert!(cache.contains(IpAddr::V6(v6_host)));
        assert!(cache.contains(IpAddr::V6(v6_net_host_a)));
        assert!(cache.contains(IpAddr::V6(v6_net_host_b)));
        assert!(!cache.contains(IpAddr::V6(v6_other_net)));

        // Inserting a 4th entry must keep total entries bounded to capacity 3.
        let extra = Ipv4Addr::new(203, 0, 113, 9);
        assert!(cache.insert(BanKey::V4(extra)));
        assert_eq!(cache.len(), 3);
        assert!(cache.contains(IpAddr::V4(extra)));

        // Action sync removes entries cleanly.
        cache.apply_action(&DefenseAction::RemoveBan {
            key: BanKey::v6_net(v6_net_host_b),
        });
        assert!(!cache.contains(IpAddr::V6(v6_net_host_a)));
        cache.apply_action(&DefenseAction::InstallBan {
            key: BanKey::V4(v4),
            ttl: Duration::from_secs(60),
            origin: BanOrigin::QuinnCrypto,
        });
        assert!(cache.contains(IpAddr::V4(v4)));

        cache.record_drops(7);
        assert_eq!(cache.dropped_total(), 7);
    }

    #[test]
    fn telemetry_coalesces_per_tuple_and_drops_without_blocking_when_full() {
        let (telemetry, mut rx) = DefenseTelemetry::channel(2);
        let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5));
        let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 6));

        let mut coalescer = RejectBatchCoalescer::new();
        for _ in 0..10 {
            coalescer.push(ip_a, 4000, RejectReason::BadStealthTag);
        }
        coalescer.push(ip_a, 4001, RejectReason::BadStealthTag);
        coalescer.push(ip_b, 4000, RejectReason::SizeViolation);
        coalescer.flush(&telemetry, 51_822);

        // Channel capacity is 2: first two coalesced events enqueue, third drops non-blockingly.
        assert_eq!(telemetry.dropped_total(), 1);
        assert_eq!(
            rx.try_recv(),
            Some(DefenseEvent::Reject {
                src_ip: ip_a,
                src_port: 4000,
                local_port: 51_822,
                reason: RejectReason::BadStealthTag,
                count: 10,
            })
        );
        assert_eq!(
            rx.try_recv(),
            Some(DefenseEvent::Reject {
                src_ip: ip_a,
                src_port: 4001,
                local_port: 51_822,
                reason: RejectReason::BadStealthTag,
                count: 1,
            })
        );
        assert_eq!(rx.try_recv(), None);
    }

    #[test]
    fn validate_quic_header_accepts_valid_and_rejects_malformed_initials() {
        // Minimal valid QUIC v1 Initial:
        // flags=0xC0, ver=1, dcid_len=8, scid_len=8, token_len=0, len=4, 4 payload bytes.
        let mut valid_v1 = vec![0xC0, 0x00, 0x00, 0x00, 0x01, 8];
        valid_v1.extend_from_slice(&[0xAA; 8]);
        valid_v1.push(8);
        valid_v1.extend_from_slice(&[0xBB; 8]);
        valid_v1.push(0); // token_len = 0
        valid_v1.push(4); // payload_len = 4
        valid_v1.extend_from_slice(&[0x11; 4]);
        assert!(validate_quic_header(&valid_v1));

        // Unsupported version
        let mut bad_ver = valid_v1.clone();
        bad_ver[1..5].copy_from_slice(&0xDEAD_BEEF_u32.to_be_bytes());
        assert!(!validate_quic_header(&bad_ver));

        // DCID length > 20
        let mut bad_dcid = valid_v1.clone();
        bad_dcid[5] = 21;
        assert!(!validate_quic_header(&bad_dcid));

        // Truncated Initial payload (claims 100 bytes, only 4 present)
        let mut truncated = valid_v1.clone();
        let len_idx = truncated.len() - 5;
        truncated[len_idx] = 0x40; // 2-byte varint >= 64
        assert!(!validate_quic_header(&truncated));

        // Truncated Long Header (fewer than 7 bytes)
        assert!(!validate_quic_header(&[0xC0, 0x00, 0x00, 0x00, 0x01]));

        // Valid 1-RTT Short Header (>= 18 B) vs truncated Short Header (< 18 B)
        assert!(validate_quic_header(&[0x40; 32]));
        assert!(!validate_quic_header(&[0x40; 10]));
    }
}
