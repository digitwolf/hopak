//! Bounded ban storage, expiry/eviction, and IPv6 `/64` host folding for
//! [`UdpDefense`](super::UdpDefense) (`designs/udp-port-defense-firewall.md` §3.1).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use super::config::DefenseConfig;
use super::peers::is_ban_key_allowlisted;
use super::score::ipv6_net64;
use super::snapshot::{ActiveBanSummary, DefenseCounters};
use super::types::{BanKey, BanOrigin, DefenseAction};
use crate::Mono;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BanEntry {
    origin: BanOrigin,
    strikes: u8,
    hits: u64,
    expires_at: Mono,
}

/// Fixed-capacity deterministic map of active `/32`, `/128`, and `/64` bans.
#[derive(Debug, Default)]
pub(crate) struct BanTable {
    entries: BTreeMap<BanKey, BanEntry>,
}

impl BanTable {
    pub(crate) fn contains_key(&self, key: &BanKey) -> bool {
        self.entries.contains_key(key)
    }

    pub(crate) fn next_deadline(&self) -> Option<Mono> {
        self.entries.values().map(|b| b.expires_at).min()
    }

    pub(crate) fn prior_hits(&self, key: &BanKey) -> u64 {
        self.entries.get(key).map(|b| b.hits).unwrap_or(0)
    }

    pub(crate) fn matching_active_key(&self, ip: IpAddr, now: Mono) -> Option<BanKey> {
        let host_key = BanKey::from_ip(ip);
        if self.entries.get(&host_key).is_some_and(|b| now < b.expires_at) {
            return Some(host_key);
        }
        if let IpAddr::V6(v6) = ip {
            let net_key = BanKey::v6_net(v6);
            if self.entries.get(&net_key).is_some_and(|b| now < b.expires_at) {
                return Some(net_key);
            }
        }
        None
    }

    pub(crate) fn bump_active_hits(&mut self, key: BanKey, hits: u64, now: Mono) -> bool {
        if let Some(entry) = self.entries.get_mut(&key)
            && now < entry.expires_at
        {
            entry.hits = entry.hits.saturating_add(hits);
            return true;
        }
        false
    }

    pub(crate) fn remove(&mut self, key: &BanKey) -> bool {
        self.entries.remove(key).is_some()
    }

    /// Removes `key` only if it is an automatic ban (never clears [`BanOrigin::Manual`]).
    pub(crate) fn remove_if_auto(&mut self, key: &BanKey) -> bool {
        let is_auto = self
            .entries
            .get(key)
            .is_some_and(|entry| entry.origin != BanOrigin::Manual);
        if is_auto {
            self.entries.remove(key);
            true
        } else {
            false
        }
    }

    /// Returns `true` if `ip` (or its IPv6 `/64`) is currently subject to an active operator
    /// [`BanOrigin::Manual`] ban at `now`.
    pub(crate) fn is_manually_banned(&self, ip: IpAddr, now: Mono) -> bool {
        let host_key = BanKey::from_ip(ip);
        if self
            .entries
            .get(&host_key)
            .is_some_and(|b| b.origin == BanOrigin::Manual && now < b.expires_at)
        {
            return true;
        }
        if let IpAddr::V6(v6) = ip {
            let net_key = BanKey::v6_net(v6);
            if self
                .entries
                .get(&net_key)
                .is_some_and(|b| b.origin == BanOrigin::Manual && now < b.expires_at)
            {
                return true;
            }
        }
        false
    }

    pub(crate) fn sweep_expired(&mut self, now: Mono, counters: &mut DefenseCounters) {
        let before = self.entries.len();
        self.entries.retain(|_, entry| now < entry.expires_at);
        let expired = before.saturating_sub(self.entries.len());
        counters.bans_expired = counters
            .bans_expired
            .saturating_add(u64::try_from(expired).unwrap_or(u64::MAX));
    }

    pub(crate) fn remove_allowlisted(&mut self, cfg: &DefenseConfig, actions: &mut Vec<DefenseAction>) {
        let to_remove: Vec<BanKey> = self
            .entries
            .keys()
            .copied()
            .filter(|&key| is_ban_key_allowlisted(key, cfg))
            .collect();
        for key in to_remove {
            self.entries.remove(&key);
            actions.push(DefenseAction::RemoveBan { key });
        }
    }

    /// Removes and returns all individual `/128` host bans inside `prefix` so their slots are
    /// freed before inserting the replacement `/64` ban, while letting the caller emit the
    /// corresponding [`DefenseAction::RemoveBan`] actions after `InstallBan` (zero-gap fold).
    pub(crate) fn take_v6_hosts(&mut self, prefix: Ipv6Addr) -> Vec<BanKey> {
        let to_fold: Vec<BanKey> = self
            .entries
            .keys()
            .copied()
            .filter(|&k| matches!(k, BanKey::V6(addr) if ipv6_net64(addr) == prefix))
            .collect();
        for &key in &to_fold {
            self.entries.remove(&key);
        }
        to_fold
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper bundling ban metadata without a single-use wrapper struct"
    )]
    pub(crate) fn insert(
        &mut self,
        key: BanKey,
        ttl: Duration,
        origin: BanOrigin,
        strikes: u8,
        hits: u64,
        now: Mono,
        max_active_bans: usize,
        counters: &mut DefenseCounters,
        actions: &mut Vec<DefenseAction>,
    ) {
        let key = key.normalized();
        if !self.entries.contains_key(&key) && self.entries.len() >= max_active_bans {
            self.sweep_expired(now, counters);
            if self.entries.len() >= max_active_bans {
                let victim = self
                    .entries
                    .iter()
                    .filter(|(_, entry)| origin == BanOrigin::Manual || entry.origin != BanOrigin::Manual)
                    .min_by_key(|(entry_key, entry)| (entry.expires_at, **entry_key))
                    .map(|(entry_key, _)| *entry_key);
                if let Some(evicted_key) = victim {
                    self.entries.remove(&evicted_key);
                    counters.bans_evicted = counters.bans_evicted.saturating_add(1);
                    actions.push(DefenseAction::RemoveBan { key: evicted_key });
                } else {
                    return;
                }
            }
        }

        let expires_at = now.saturating_add(ttl);
        self.entries.insert(
            key,
            BanEntry {
                origin,
                strikes,
                hits,
                expires_at,
            },
        );
        match key {
            BanKey::V4(_) => counters.bans_installed_v4 = counters.bans_installed_v4.saturating_add(1),
            BanKey::V6(_) => counters.bans_installed_v6 = counters.bans_installed_v6.saturating_add(1),
            BanKey::V6Net(_) => {
                counters.bans_installed_v6_net = counters.bans_installed_v6_net.saturating_add(1);
            }
        }
        actions.push(DefenseAction::InstallBan { key, ttl, origin });
    }

    pub(crate) fn summarize_all(&self, now: Mono) -> (Vec<ActiveBanSummary>, usize, usize, usize) {
        let mut list = Vec::new();
        let mut count_v4 = 0_usize;
        let mut count_v6 = 0_usize;
        let mut count_v6_net = 0_usize;

        for (&key, entry) in &self.entries {
            if now >= entry.expires_at {
                continue;
            }
            match key {
                BanKey::V4(_) => count_v4 += 1,
                BanKey::V6(_) => count_v6 += 1,
                BanKey::V6Net(_) => count_v6_net += 1,
            }
            list.push(ActiveBanSummary {
                key,
                origin: entry.origin,
                strikes: entry.strikes,
                hits: entry.hits,
                remaining: entry.expires_at.since(now),
                expires_at: entry.expires_at,
            });
        }
        (list, count_v4, count_v6, count_v6_net)
    }

    pub(crate) fn summarize_page(&self, now: Mono, limit: usize) -> Vec<ActiveBanSummary> {
        self.entries
            .iter()
            .filter(|(_, entry)| now < entry.expires_at)
            .take(limit)
            .map(|(&key, entry)| ActiveBanSummary {
                key,
                origin: entry.origin,
                strikes: entry.strikes,
                hits: entry.hits,
                remaining: entry.expires_at.since(now),
                expires_at: entry.expires_at,
            })
            .collect()
    }
}
