//! Userspace mobile `FastDropCache` and `UdpDefense` helpers for `hopak-engine`
//! (`designs/udp-port-defense-firewall.md` §2.5, §4).
//!
//! Keeps total mobile defense memory bounded (`256` active bans by default, `< 16 KiB`) and runs
//! with `#![forbid(unsafe_code)]` and zero OS-specific dependencies so `hopak-ffi` remains 100%
//! Miri-clean.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use hopak_core::defense::{BanKey, DefenseAction, DefenseCounters, MAX_ACTIVE_BANS, MOBILE_MAX_ACTIVE_BANS};

/// Extracts the canonical upper 64 bits of an IPv6 address (`/64` prefix).
#[inline]
const fn ipv6_prefix_u64(addr: Ipv6Addr) -> u64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = addr.octets();
    u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

#[derive(Debug)]
struct FastDropTable {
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

    fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty() && self.v6_net.is_empty()
    }

    fn len(&self) -> usize {
        self.v4
            .len()
            .saturating_add(self.v6.len())
            .saturating_add(self.v6_net.len())
    }

    fn contains(&self, ip: IpAddr) -> bool {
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

/// Shared, mobile-bounded pre-queue drop cache synchronized from [`hopak_core::defense::UdpDefense`].
///
/// Positioned ahead of userspace WireGuard (GotaTun) or custom UDP receivers so banned sources drop
/// in `O(log B)` before buffer copies or cryptographic checks.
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
    /// Creates an empty mobile-profile cache (`256` max entries, `< 16 KiB`).
    pub fn new() -> Self {
        Self::with_capacity(MOBILE_MAX_ACTIVE_BANS)
    }

    /// Creates an empty cache bounded to `max_entries` (clamped to `1..=MAX_ACTIVE_BANS`).
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            table: Arc::new(RwLock::new(FastDropTable::new(max_entries))),
            dropped: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Checks whether `ip` is banned; if so, increments [`Self::dropped_total`] and returns `true`.
    pub fn should_drop(&self, ip: IpAddr) -> bool {
        let hit = self
            .table
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(ip);
        if hit {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Pure lookup returning `true` if `ip` matches an active ban without incrementing the drop counter.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.table
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(ip)
    }

    /// Inserts a ban key into the cache, returning `true` if newly inserted.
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

    /// Applies `InstallBan` / `RemoveBan` actions from [`hopak_core::defense::UdpDefense`].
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

    /// Replaces the cache contents with `active_keys` (used after natural ban expiry on `Tick`).
    pub fn sync_active_bans(&self, active_keys: impl IntoIterator<Item = BanKey>) {
        self.table
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .replace_all(active_keys);
    }

    /// Removes all entries without resetting [`Self::dropped_total`].
    pub fn clear(&self) {
        self.table.write().unwrap_or_else(PoisonError::into_inner).clear();
    }

    /// Returns the number of entries currently in the cache.
    pub fn len(&self) -> usize {
        self.table.read().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Returns `true` when the cache has no active ban entries.
    pub fn is_empty(&self) -> bool {
        self.table
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// Returns the cumulative number of datagrams dropped by [`Self::should_drop`].
    pub fn dropped_total(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Sums all per-reason invalid datagram rejection counters from [`DefenseCounters`].
pub(crate) const fn sum_reject_counters(counters: &DefenseCounters) -> u64 {
    counters
        .rejects_size_violation
        .saturating_add(counters.rejects_bad_stealth_tag)
        .saturating_add(counters.rejects_replay)
        .saturating_add(counters.rejects_malformed_initial)
        .saturating_add(counters.rejects_unknown_peer)
        .saturating_add(counters.rejects_kernel_autoban)
        .saturating_add(counters.rejects_kernel_global_cap)
}
