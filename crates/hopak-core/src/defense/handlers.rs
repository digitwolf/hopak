//! Internal event handlers for [`UdpDefense`]: rejection scoring, kernel `nflog` auto-ban
//! escalation, IPv6 `/64` prefix folding, allowlist updates, and operator manual ban/unban.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use super::UdpDefense;
use super::config::{DefenseProfile, MAX_ALLOWLIST_ENTRIES, MAX_MANUAL_BAN_TTL, MIN_TIMER_DURATION};
use super::peers::is_ban_key_allowlisted;
use super::types::{BanKey, BanOrigin, DefenseAction, RejectReason};
use crate::{IpNet, Mono};

impl UdpDefense {
    pub(super) fn unban_host_for_peer(
        &mut self,
        ip: IpAddr,
        clear_v6_net: bool,
        actions: &mut Vec<DefenseAction>,
    ) {
        self.tracked.remove(ip);
        let host_key = BanKey::from_ip(ip);
        if self.bans.remove_if_auto(&host_key) {
            actions.push(DefenseAction::RemoveBan { key: host_key });
        }
        if clear_v6_net && let IpAddr::V6(v6) = ip {
            let net_key = BanKey::v6_net(v6);
            if self.bans.remove_if_auto(&net_key) {
                actions.push(DefenseAction::RemoveBan { key: net_key });
            }
        }
    }

    pub(super) fn sweep_expired(&mut self, now: Mono) {
        self.bans.sweep_expired(now, &mut self.counters);
        self.peers.sweep_expired(now);
        self.tracked.sweep_expired(now, self.config.score_halflife);
        self.v6_prefixes
            .sweep_expired(now, self.config.v6_net_escalation_window);
        self.strikes.sweep_expired(now, self.config.strike_memory);
    }

    pub(super) fn handle_reject(
        &mut self,
        src_ip: IpAddr,
        local_port: u16,
        reason: RejectReason,
        count: u32,
        now: Mono,
        actions: &mut Vec<DefenseAction>,
    ) {
        if count == 0 {
            return;
        }
        self.counters.record_reject(reason, u64::from(count));

        if reason == RejectReason::KernelGlobalCap {
            self.flood.record_kernel_drops(
                local_port,
                u64::from(count),
                now,
                &self.config,
                &mut self.counters,
                actions,
            );
            return;
        }
        if reason == RejectReason::KernelAutoBan {
            self.apply_kernel_autoban(
                BanKey::from_ip(src_ip),
                local_port,
                u64::from(count),
                now,
                actions,
            );
            return;
        }

        if self.is_allowlisted(src_ip) {
            self.counters.allowlist_reject_ignored = self.counters.allowlist_reject_ignored.saturating_add(1);
            return;
        }
        if self.is_known_peer_ip(src_ip, now) {
            self.counters.known_peer_reject_ignored =
                self.counters.known_peer_reject_ignored.saturating_add(1);
            return;
        }
        if let Some(active_key) = self.bans.matching_active_key(src_ip, now) {
            let _ = self.bans.bump_active_hits(active_key, u64::from(count), now);
            return;
        }

        self.flood
            .record_unknown_source(local_port, src_ip, now, &self.config, &mut self.counters, actions);
        let delta = reason.weight().saturating_mul(count);
        let (new_score, hits, evicted) = self.tracked.record(
            src_ip,
            delta,
            count,
            now,
            self.config.score_halflife,
            self.config.max_tracked_sources,
        );
        self.counters.tracked_sources_evicted = self.counters.tracked_sources_evicted.saturating_add(evicted);

        if new_score >= self.config.ban_score_threshold {
            self.tracked.remove(src_ip);
            if !self.flood.is_port_flooding(local_port) {
                let origin = match self.config.profile {
                    DefenseProfile::LinuxServer => BanOrigin::QuinnCrypto,
                    DefenseProfile::MobileConstrained => BanOrigin::EngineUserspace,
                };
                self.ban_or_escalate_ip(src_ip, hits, origin, now, actions);
            }
        }
    }

    pub(super) fn apply_kernel_autoban(
        &mut self,
        key: BanKey,
        local_port: u16,
        hits: u64,
        now: Mono,
        actions: &mut Vec<DefenseAction>,
    ) {
        let key = key.normalized();
        if is_ban_key_allowlisted(key, &self.config) {
            self.counters.allowlist_reject_ignored = self.counters.allowlist_reject_ignored.saturating_add(1);
            return;
        }
        match key {
            BanKey::V4(v4) => {
                self.apply_kernel_host_autoban(IpAddr::V4(v4), local_port, hits, now, actions);
            }
            BanKey::V6(v6) => {
                self.apply_kernel_host_autoban(IpAddr::V6(v6), local_port, hits, now, actions);
            }
            BanKey::V6Net(prefix) => {
                if self.peers.has_known_ip_in_v6_net(prefix, now) {
                    self.counters.known_peer_reject_ignored =
                        self.counters.known_peer_reject_ignored.saturating_add(1);
                    return;
                }
                if self.bans.bump_active_hits(key, hits, now) {
                    return;
                }
                if !self.flood.is_port_flooding(local_port) {
                    let folded = self.bans.take_v6_hosts(prefix);
                    self.install_escalated_ban(key, hits, BanOrigin::KernelMeter, now, actions);
                    for host_key in folded {
                        actions.push(DefenseAction::RemoveBan { key: host_key });
                    }
                }
            }
        }
    }

    fn apply_kernel_host_autoban(
        &mut self,
        ip: IpAddr,
        local_port: u16,
        hits: u64,
        now: Mono,
        actions: &mut Vec<DefenseAction>,
    ) {
        if self.is_known_peer_ip(ip, now) {
            self.counters.known_peer_reject_ignored =
                self.counters.known_peer_reject_ignored.saturating_add(1);
            return;
        }
        if let Some(active_key) = self.bans.matching_active_key(ip, now) {
            let _ = self.bans.bump_active_hits(active_key, hits, now);
            return;
        }
        self.flood
            .record_unknown_source(local_port, ip, now, &self.config, &mut self.counters, actions);
        if !self.flood.is_port_flooding(local_port) {
            self.ban_or_escalate_ip(ip, hits, BanOrigin::KernelMeter, now, actions);
        }
    }

    fn ban_or_escalate_ip(
        &mut self,
        ip: IpAddr,
        hits: u64,
        origin: BanOrigin,
        now: Mono,
        actions: &mut Vec<DefenseAction>,
    ) {
        if let IpAddr::V6(v6) = ip
            && let Some((prefix, members)) = self.v6_prefixes.record_offender(
                v6,
                now,
                self.config.v6_net_escalation_window,
                self.config.v6_net_escalation_count,
                self.config.max_tracked_sources,
            )
        {
            let net_key = BanKey::V6Net(prefix);
            if !is_ban_key_allowlisted(net_key, &self.config)
                && !self.peers.has_known_ip_in_v6_net(prefix, now)
            {
                let folded = self.bans.take_v6_hosts(prefix);
                self.install_escalated_ban(net_key, hits, origin, now, actions);
                for host_key in folded {
                    actions.push(DefenseAction::RemoveBan { key: host_key });
                }
                for member in members {
                    self.tracked.remove(IpAddr::V6(member));
                }
                return;
            }
        }
        self.install_escalated_ban(BanKey::from_ip(ip), hits, origin, now, actions);
    }

    fn install_escalated_ban(
        &mut self,
        key: BanKey,
        hits: u64,
        origin: BanOrigin,
        now: Mono,
        actions: &mut Vec<DefenseAction>,
    ) {
        let strike_cap = self.config.max_active_bans.max(self.config.max_tracked_sources);
        let (ttl, strikes) = self.strikes.escalate(
            key,
            now,
            self.config.ban_ttls,
            self.config.strike_memory,
            strike_cap,
        );
        self.bans.insert(
            key,
            ttl,
            origin,
            strikes,
            hits,
            now,
            self.config.max_active_bans,
            &mut self.counters,
            actions,
        );
    }

    pub(super) fn handle_update_allowlist(&mut self, prefixes: Vec<IpNet>, actions: &mut Vec<DefenseAction>) {
        self.config.allowlist = dedup_and_cap_allowlist(prefixes);
        self.bans.remove_allowlisted(&self.config, actions);
    }

    pub(super) fn handle_manual_ban(
        &mut self,
        key: BanKey,
        ttl: Duration,
        now: Mono,
        actions: &mut Vec<DefenseAction>,
    ) {
        let key = key.normalized();
        if is_ban_key_allowlisted(key, &self.config) {
            self.counters.manual_bans_rejected = self.counters.manual_bans_rejected.saturating_add(1);
            return;
        }
        match key {
            BanKey::V4(v4) if self.is_known_peer_ip(IpAddr::V4(v4), now) => {
                self.counters.manual_bans_rejected = self.counters.manual_bans_rejected.saturating_add(1);
                return;
            }
            BanKey::V6(v6) if self.is_known_peer_ip(IpAddr::V6(v6), now) => {
                self.counters.manual_bans_rejected = self.counters.manual_bans_rejected.saturating_add(1);
                return;
            }
            BanKey::V6Net(prefix) if self.peers.has_known_ip_in_v6_net(prefix, now) => {
                self.counters.manual_bans_rejected = self.counters.manual_bans_rejected.saturating_add(1);
                return;
            }
            BanKey::V4(_) | BanKey::V6(_) | BanKey::V6Net(_) => {}
        }

        let clamped_ttl = ttl.clamp(MIN_TIMER_DURATION, MAX_MANUAL_BAN_TTL);
        let prior_hits = self.bans.prior_hits(&key);
        let folded = match key {
            BanKey::V6Net(prefix) => self.bans.take_v6_hosts(prefix),
            BanKey::V4(_) | BanKey::V6(_) => Vec::new(),
        };
        self.bans.insert(
            key,
            clamped_ttl,
            BanOrigin::Manual,
            1,
            prior_hits,
            now,
            self.config.max_active_bans,
            &mut self.counters,
            actions,
        );
        for host_key in folded {
            actions.push(DefenseAction::RemoveBan { key: host_key });
        }
    }

    pub(super) fn handle_manual_unban(&mut self, key: BanKey, actions: &mut Vec<DefenseAction>) {
        let key = key.normalized();
        if let BanKey::V4(v4) = key {
            self.tracked.remove(IpAddr::V4(v4));
        } else if let BanKey::V6(v6) = key {
            self.tracked.remove(IpAddr::V6(v6));
        }
        if self.bans.remove(&key) {
            actions.push(DefenseAction::RemoveBan { key });
        }
    }
}

/// Deduplicates `prefixes` preserving caller priority order (so pinned entries such as `mesh4` and
/// ULA `/48` placed at the front are never dropped by truncation), caps at [`MAX_ALLOWLIST_ENTRIES`],
/// and sorts the retained entries canonically.
pub(super) fn dedup_and_cap_allowlist(prefixes: Vec<IpNet>) -> Vec<IpNet> {
    let mut seen = BTreeSet::new();
    let mut kept = Vec::with_capacity(prefixes.len().min(MAX_ALLOWLIST_ENTRIES));
    for prefix in prefixes {
        if seen.insert(prefix) {
            kept.push(prefix);
            if kept.len() >= MAX_ALLOWLIST_ENTRIES {
                break;
            }
        }
    }
    kept.sort_unstable();
    kept
}
