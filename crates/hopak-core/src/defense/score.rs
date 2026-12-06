//! Integer-only score decay, bounded source tracking, IPv6 `/64` prefix escalation, and strike
//! memory tables for [`UdpDefense`](super::UdpDefense) (`designs/udp-port-defense-firewall.md` §3.1).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::ops::Bound;
use std::time::Duration;

use super::types::BanKey;
use crate::Mono;

/// Bitmask keeping the upper 64 bits (network prefix) of an IPv6 address.
const V6_NET64_MASK: u128 = !0_u128 << 64;

/// Bitmask keeping the upper 48 bits (site prefix) of an IPv6 address for bugreport redaction.
const V6_NET48_MASK: u128 = !0_u128 << 80;

/// Returns the canonical `/64` network address for `addr` (lower 64 interface-ID bits zeroed).
#[inline]
pub const fn ipv6_net64(addr: Ipv6Addr) -> Ipv6Addr {
    Ipv6Addr::from_bits(addr.to_bits() & V6_NET64_MASK)
}

/// Returns the canonical `/48` prefix address for `addr` (lower 80 bits zeroed).
#[inline]
pub(super) const fn ipv6_net48(addr: Ipv6Addr) -> Ipv6Addr {
    Ipv6Addr::from_bits(addr.to_bits() & V6_NET48_MASK)
}

/// Applies exact integer half-life right-shift decay to `score` from `last_seen` to `now`.
///
/// Never uses floating point, never divides by zero, and saturates cleanly even across huge
/// monotonic jumps (such as wake-from-sleep) or non-monotonic inputs.
pub(crate) fn decay_score(score: u32, last_seen: Mono, now: Mono, halflife: Duration) -> (u32, Mono) {
    if score == 0 {
        return (0, last_seen);
    }
    let halflife_ms = halflife.as_millis().max(1);
    let elapsed_ms = now.since(last_seen).as_millis();
    let shifts = elapsed_ms / halflife_ms;
    if shifts == 0 {
        return (score, last_seen);
    }
    if shifts >= 32 {
        return (0, now);
    }
    // `shifts` is strictly in `1..32`, so conversion to `u32` always succeeds.
    let shift_u32 = u32::try_from(shifts).unwrap_or(32);
    let decayed = score.checked_shr(shift_u32).unwrap_or(0);
    let advanced = last_seen.saturating_add(halflife.saturating_mul(shift_u32));
    (decayed, advanced)
}

/// Per-source offending score entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SourceEntry {
    score: u32,
    last_seen: Mono,
    hits: u64,
}

/// Number of entries sampled per eviction when `SourceTable` is at capacity.
/// Bounded `k = 8` rotating sampling eliminates double `O(N)` full-table scans on every spoofed
/// source packet while still reliably preserving high-score attackers against low-score sprays.
const EVICTION_SAMPLE_SIZE: usize = 8;

/// Fixed-capacity deterministic table of tracked offending source IPs.
#[derive(Debug, Default)]
pub(crate) struct SourceTable {
    entries: BTreeMap<IpAddr, SourceEntry>,
    /// Rotating cursor for bounded `k = 8` eviction sampling.
    evict_cursor: Option<IpAddr>,
}

impl SourceTable {
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn remove(&mut self, ip: IpAddr) {
        self.entries.remove(&ip);
    }

    /// Adds `delta` (from `count` rejected packets) to `ip`, enforcing `cap` with deterministic
    /// lowest-`(score, last_seen, ip)` eviction.
    ///
    /// Returns `(new_score, cumulative_hits, evicted_count)`. If the table is completely filled
    /// with higher-score attackers, a lower-score newcomer is dropped rather than evicting an
    /// active high-score attacker.
    pub(crate) fn record(
        &mut self,
        ip: IpAddr,
        delta: u32,
        count: u32,
        now: Mono,
        halflife: Duration,
        cap: usize,
    ) -> (u32, u64, u64) {
        if let Some(entry) = self.entries.get_mut(&ip) {
            let (decayed, _) = decay_score(entry.score, entry.last_seen, now, halflife);
            entry.score = decayed.saturating_add(delta);
            entry.last_seen = now;
            entry.hits = entry.hits.saturating_add(u64::from(count));
            return (entry.score, entry.hits, 0);
        }

        let mut evicted = 0_u64;
        if self.entries.len() >= cap {
            let mut expired = [None; EVICTION_SAMPLE_SIZE];
            let mut expired_len = 0_usize;
            let mut best_victim: Option<((u32, Mono, IpAddr), u32)> = None;
            let mut last_sampled: Option<IpAddr> = None;

            let tail = match self.evict_cursor {
                Some(cursor) => self.entries.range((Bound::Excluded(cursor), Bound::Unbounded)),
                None => self.entries.range(..),
            };
            let head = self.entries.range(..);
            let sample_limit = EVICTION_SAMPLE_SIZE.min(self.entries.len());
            for (&addr, entry) in tail.chain(head).take(sample_limit) {
                last_sampled = Some(addr);
                let (decayed, _) = decay_score(entry.score, entry.last_seen, now, halflife);
                if decayed == 0 {
                    if let Some(slot) = expired.get_mut(expired_len) {
                        *slot = Some(addr);
                        expired_len += 1;
                    }
                } else {
                    let order = (decayed, entry.last_seen, addr);
                    if best_victim.is_none_or(|(best_order, _)| order < best_order) {
                        best_victim = Some((order, decayed));
                    }
                }
            }
            self.evict_cursor = last_sampled;

            for addr in expired.into_iter().take(expired_len).flatten() {
                self.entries.remove(&addr);
            }
            if self.entries.len() >= cap
                && let Some(((_, _, victim_ip), victim_score)) = best_victim
            {
                if delta < victim_score {
                    return (delta, u64::from(count), 0);
                }
                self.entries.remove(&victim_ip);
                evicted = 1;
            }
        }

        if self.entries.len() < cap {
            let entry = SourceEntry {
                score: delta,
                last_seen: now,
                hits: u64::from(count),
            };
            self.entries.insert(ip, entry);
            (entry.score, entry.hits, evicted)
        } else {
            (delta, u64::from(count), evicted)
        }
    }

    /// Removes entries whose decayed score has reached zero.
    pub(crate) fn sweep_expired(&mut self, now: Mono, halflife: Duration) {
        self.entries
            .retain(|_, entry| decay_score(entry.score, entry.last_seen, now, halflife).0 > 0);
    }

    /// Drops lowest-priority entries until `len() <= limit` (for `ShedMemory`).
    pub(crate) fn shed_to(&mut self, limit: usize, now: Mono, halflife: Duration) {
        self.sweep_expired(now, halflife);
        while self.entries.len() > limit {
            let victim = self
                .entries
                .iter()
                .map(|(&addr, entry)| {
                    let (decayed, _) = decay_score(entry.score, entry.last_seen, now, halflife);
                    (decayed, entry.last_seen, addr)
                })
                .min();
            if let Some((_, _, victim_ip)) = victim {
                self.entries.remove(&victim_ip);
            } else {
                break;
            }
        }
    }
}

/// Sliding-window tracker of distinct offending `/128` sources inside one IPv6 `/64`.
#[derive(Debug, Default)]
struct PrefixTracker {
    offenders: BTreeMap<Ipv6Addr, Mono>,
    last_seen: Mono,
}

/// Fixed-capacity table tracking IPv6 `/64` prefix escalation buckets.
#[derive(Debug, Default)]
pub(crate) struct PrefixTable {
    prefixes: BTreeMap<Ipv6Addr, PrefixTracker>,
}

impl PrefixTable {
    pub(crate) fn len(&self) -> usize {
        self.prefixes.len()
    }

    /// Records an offending `/128` inside its `/64` prefix. Returns `Some((prefix, members))`
    /// when `threshold` distinct `/128`s have offended within `window`, consuming the bucket so
    /// the caller can fold individual `/128` bans into a single `/64` ban.
    pub(crate) fn record_offender(
        &mut self,
        addr: Ipv6Addr,
        now: Mono,
        window: Duration,
        threshold: u8,
        cap: usize,
    ) -> Option<(Ipv6Addr, Vec<Ipv6Addr>)> {
        let prefix = ipv6_net64(addr);
        if !self.prefixes.contains_key(&prefix) && self.prefixes.len() >= cap {
            self.sweep_expired(now, window);
            if self.prefixes.len() >= cap
                && let Some(oldest_prefix) = self
                    .prefixes
                    .iter()
                    .min_by_key(|(prefix, tracker)| (tracker.last_seen, **prefix))
                    .map(|(prefix, _)| *prefix)
            {
                self.prefixes.remove(&oldest_prefix);
            }
        }
        if !self.prefixes.contains_key(&prefix) && self.prefixes.len() >= cap {
            return None;
        }

        let tracker = self.prefixes.entry(prefix).or_default();
        tracker.offenders.retain(|_, &mut seen| now.since(seen) <= window);
        tracker.offenders.insert(addr, now);
        tracker.last_seen = now;

        if tracker.offenders.len() >= usize::from(threshold) {
            let removed = self.prefixes.remove(&prefix);
            let members = removed
                .map(|t| t.offenders.into_keys().collect())
                .unwrap_or_default();
            Some((prefix, members))
        } else {
            None
        }
    }

    /// Removes stale `/128` timestamps and empty `/64` buckets.
    pub(crate) fn sweep_expired(&mut self, now: Mono, window: Duration) {
        self.prefixes.retain(|_, tracker| {
            tracker.offenders.retain(|_, &mut seen| now.since(seen) <= window);
            !tracker.offenders.is_empty()
        });
    }

    /// Shrinks tracked prefixes down to `limit` most recent entries (for `ShedMemory`).
    pub(crate) fn shed_to(&mut self, limit: usize, now: Mono, window: Duration) {
        self.sweep_expired(now, window);
        while self.prefixes.len() > limit {
            if let Some(oldest_prefix) = self
                .prefixes
                .iter()
                .min_by_key(|(prefix, tracker)| (tracker.last_seen, **prefix))
                .map(|(prefix, _)| *prefix)
            {
                self.prefixes.remove(&oldest_prefix);
            } else {
                break;
            }
        }
    }
}

/// Remembered repeat-offender strike level for exponential ban TTL backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StrikeRecord {
    /// Next escalation tier index (`0 -> 60s`, `1 -> 300s`, `2 -> 1800s`).
    next_tier: u8,
    last_ban_at: Mono,
}

/// Bounded table remembering repeat offenders across ban expirations for `strike_memory` (`1 h`).
#[derive(Debug, Default)]
pub(crate) struct StrikeTable {
    entries: BTreeMap<BanKey, StrikeRecord>,
}

impl StrikeTable {
    /// Advances the strike record for `key` and returns `(ban_ttl, display_strikes)`.
    ///
    /// First strike returns `(ttls[0], 1)`, second returns `(ttls[1], 2)`, and third or later
    /// within `strike_memory` returns `(ttls[2], 3)`. Silence longer than `strike_memory` resets
    /// back to `(ttls[0], 1)`.
    pub(crate) fn escalate(
        &mut self,
        key: BanKey,
        now: Mono,
        ttls: [Duration; 3],
        strike_memory: Duration,
        cap: usize,
    ) -> (Duration, u8) {
        let tier = match self.entries.get(&key) {
            Some(rec) if now.since(rec.last_ban_at) <= strike_memory => rec.next_tier.min(2),
            _ => 0,
        };
        let [first_ttl, second_ttl, third_ttl] = ttls;
        let ttl = match tier {
            0 => first_ttl,
            1 => second_ttl,
            _ => third_ttl,
        };
        let display_strikes = tier.saturating_add(1);
        let next_tier = tier.saturating_add(1).min(2);

        if !self.entries.contains_key(&key) && self.entries.len() >= cap {
            self.sweep_expired(now, strike_memory);
            if self.entries.len() >= cap
                && let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(entry_key, rec)| (rec.last_ban_at, **entry_key))
                    .map(|(entry_key, _)| *entry_key)
            {
                self.entries.remove(&oldest_key);
            }
        }
        if self.entries.contains_key(&key) || self.entries.len() < cap {
            self.entries.insert(
                key,
                StrikeRecord {
                    next_tier,
                    last_ban_at: now,
                },
            );
        }
        (ttl, display_strikes)
    }

    /// Removes strike records older than `strike_memory`.
    pub(crate) fn sweep_expired(&mut self, now: Mono, strike_memory: Duration) {
        self.entries
            .retain(|_, rec| now.since(rec.last_ban_at) <= strike_memory);
    }

    /// Retains all strikes whose keys are in `keep`, plus at most `extra_limit` most recent
    /// non-active strikes (for `ShedMemory`).
    pub(crate) fn shed_keeping<F>(&mut self, extra_limit: usize, now: Mono, strike_memory: Duration, keep: F)
    where
        F: Fn(&BanKey) -> bool,
    {
        self.sweep_expired(now, strike_memory);
        let non_active = self.entries.keys().filter(|k| !keep(k)).count();
        let mut to_drop = non_active.saturating_sub(extra_limit);
        while to_drop > 0 {
            let victim = self
                .entries
                .iter()
                .filter(|(entry_key, _)| !keep(entry_key))
                .min_by_key(|(entry_key, rec)| (rec.last_ban_at, **entry_key))
                .map(|(entry_key, _)| *entry_key);
            if let Some(victim_key) = victim {
                self.entries.remove(&victim_key);
                to_drop -= 1;
            } else {
                break;
            }
        }
    }
}
