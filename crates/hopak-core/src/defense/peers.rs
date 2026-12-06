//! Known-peer endpoint tracking (with CGNAT IP reference counting), probe-candidate grace
//! entries, and built-in/dynamic allowlist checks (`designs/udp-port-defense-firewall.md` §1.3, §1.4).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use super::config::DefenseConfig;
use super::score::ipv6_net64;
use super::types::{BanKey, DefenseAction};
use crate::{IpNet, Mono};

/// Upper 10 bits of IPv6 link-local unicast (`fe80::/10`).
const V6_LINK_LOCAL_PREFIX: u128 = 0b11_1111_1010;

/// Bounded, CGNAT-safe registry of confirmed authenticated peer endpoints, probe candidates, and
/// reference-counted peer IP immunity.
#[derive(Debug, Default)]
pub(crate) struct KnownPeers {
    /// Tier-1 confirmed authenticated peer `(ip, port)` endpoints (`180 s` TTL).
    endpoints: BTreeMap<SocketAddr, Mono>,
    /// Unconfirmed `PathManager` probe candidate endpoints (`15 s` grace, no IP-wide immunity).
    probe_candidates: BTreeMap<SocketAddr, Mono>,
    /// Reference-counted active confirmed endpoints per IP for CGNAT-safe revocation.
    ip_refs: BTreeMap<IpAddr, BTreeSet<SocketAddr>>,
    /// Tier-2 known-peer IP ban immunity (`900 s` TTL).
    ips: BTreeMap<IpAddr, Mono>,
}

impl KnownPeers {
    pub(crate) fn is_known_ip(&self, ip: IpAddr, now: Mono) -> bool {
        if self.ips.get(&ip).is_some_and(|&exp| now < exp) {
            return true;
        }
        self.ip_refs.get(&ip).is_some_and(|eps| {
            eps.iter()
                .any(|ep| self.endpoints.get(ep).is_some_and(|&exp| now < exp))
        })
    }

    /// Returns `true` if any active authenticated peer IP resides inside the IPv6 `/64` `prefix`.
    pub(crate) fn has_known_ip_in_v6_net(&self, prefix: Ipv6Addr, now: Mono) -> bool {
        let target = ipv6_net64(prefix);
        if self
            .ips
            .iter()
            .any(|(&ip, &exp)| now < exp && matches!(ip, IpAddr::V6(v6) if ipv6_net64(v6) == target))
        {
            return true;
        }
        self.ip_refs.iter().any(|(&ip, eps)| {
            matches!(ip, IpAddr::V6(v6) if ipv6_net64(v6) == target)
                && eps
                    .iter()
                    .any(|ep| self.endpoints.get(ep).is_some_and(|&exp| now < exp))
        })
    }

    pub(crate) fn active_endpoint_count(&self, now: Mono) -> usize {
        self.endpoints.values().filter(|&&exp| now < exp).count()
    }

    pub(crate) fn active_ip_count(&self, now: Mono) -> usize {
        self.ips.values().filter(|&&exp| now < exp).count()
    }

    pub(crate) fn next_deadline(&self) -> Option<Mono> {
        let ep_min = self.endpoints.values().copied().min();
        let probe_min = self.probe_candidates.values().copied().min();
        let ip_min = self.ips.values().copied().min();
        [ep_min, probe_min, ip_min].into_iter().flatten().min()
    }

    pub(crate) fn sweep_expired(&mut self, now: Mono) {
        let expired_eps: Vec<SocketAddr> = self
            .endpoints
            .iter()
            .filter(|(_, exp)| now >= **exp)
            .map(|(ep, _)| *ep)
            .collect();
        for ep in expired_eps {
            self.endpoints.remove(&ep);
            self.remove_ip_ref(ep);
        }
        self.probe_candidates.retain(|_, &mut exp| now < exp);
        self.ips.retain(|_, &mut exp| now < exp);
    }

    pub(crate) fn record_authenticated(
        &mut self,
        endpoint: SocketAddr,
        now: Mono,
        cfg: &DefenseConfig,
        actions: &mut Vec<DefenseAction>,
    ) {
        let ip = endpoint.ip();
        self.probe_candidates.remove(&endpoint);

        if !self.endpoints.contains_key(&endpoint) && self.endpoints.len() >= cfg.max_known_peers {
            self.sweep_expired(now);
            if self.endpoints.len() >= cfg.max_known_peers
                && let Some((oldest_ep, _)) = self
                    .endpoints
                    .iter()
                    .min_by_key(|(ep, exp)| (**exp, **ep))
                    .map(|(ep, exp)| (*ep, *exp))
            {
                self.endpoints.remove(&oldest_ep);
                self.remove_ip_ref(oldest_ep);
            }
        }

        let ep_ttl = cfg.known_peer_ep_ttl;
        let ip_ttl = cfg.known_peer_ip_ttl;
        if self.endpoints.contains_key(&endpoint) || self.endpoints.len() < cfg.max_known_peers {
            self.endpoints.insert(endpoint, now.saturating_add(ep_ttl));
            self.ip_refs.entry(ip).or_default().insert(endpoint);
        }

        if !self.ips.contains_key(&ip) && self.ips.len() >= cfg.max_known_peers {
            let unreferenced_oldest = self
                .ips
                .iter()
                .filter(|(candidate_ip, _)| !self.ip_refs.contains_key(*candidate_ip))
                .min_by_key(|(k, exp)| (**exp, **k))
                .map(|(k, _)| *k);
            let victim = unreferenced_oldest.or_else(|| {
                self.ips
                    .iter()
                    .min_by_key(|(k, exp)| (**exp, **k))
                    .map(|(k, _)| *k)
            });
            if let Some(oldest_ip) = victim {
                self.ips.remove(&oldest_ip);
            }
        }
        self.ips.insert(ip, now.saturating_add(ip_ttl));

        actions.push(DefenseAction::UpsertKnownPeer {
            endpoint,
            ep_ttl,
            ip_ttl: Some(ip_ttl),
        });
    }

    pub(crate) fn record_probe_candidate(
        &mut self,
        endpoint: SocketAddr,
        now: Mono,
        cfg: &DefenseConfig,
        actions: &mut Vec<DefenseAction>,
    ) {
        if self.endpoints.get(&endpoint).is_some_and(|&exp| now < exp) {
            return;
        }
        if !self.probe_candidates.contains_key(&endpoint)
            && self.probe_candidates.len() >= cfg.max_known_peers
        {
            self.probe_candidates.retain(|_, &mut exp| now < exp);
            if self.probe_candidates.len() >= cfg.max_known_peers
                && let Some(oldest_ep) = self
                    .probe_candidates
                    .iter()
                    .min_by_key(|(ep, exp)| (**exp, **ep))
                    .map(|(ep, _)| *ep)
            {
                self.probe_candidates.remove(&oldest_ep);
            }
        }
        if self.probe_candidates.contains_key(&endpoint) || self.probe_candidates.len() < cfg.max_known_peers
        {
            let ep_ttl = cfg.probe_candidate_ttl;
            self.probe_candidates.insert(endpoint, now.saturating_add(ep_ttl));
            actions.push(DefenseAction::UpsertKnownPeer {
                endpoint,
                ep_ttl,
                ip_ttl: None,
            });
        }
    }

    pub(crate) fn fail_probe_candidates(
        &mut self,
        endpoints: &[SocketAddr],
        actions: &mut Vec<DefenseAction>,
    ) {
        for &endpoint in endpoints {
            if self.endpoints.contains_key(&endpoint) {
                continue;
            }
            if self.probe_candidates.remove(&endpoint).is_some() {
                actions.push(DefenseAction::RemoveKnownPeer {
                    endpoint,
                    remove_ip: false,
                });
            }
        }
    }

    pub(crate) fn revoke_endpoints(
        &mut self,
        endpoints: &[SocketAddr],
        now: Mono,
        actions: &mut Vec<DefenseAction>,
    ) {
        for &endpoint in endpoints {
            let ip = endpoint.ip();
            self.probe_candidates.remove(&endpoint);
            self.endpoints.remove(&endpoint);
            self.remove_ip_ref(endpoint);

            let still_has_active_peer_on_ip = self.ip_refs.get(&ip).is_some_and(|eps| {
                eps.iter()
                    .any(|ep| self.endpoints.get(ep).is_some_and(|&exp| now < exp))
            });
            let remove_ip = !still_has_active_peer_on_ip;
            if remove_ip {
                self.ip_refs.remove(&ip);
                self.ips.remove(&ip);
            }
            actions.push(DefenseAction::RemoveKnownPeer { endpoint, remove_ip });
        }
    }

    fn remove_ip_ref(&mut self, endpoint: SocketAddr) {
        let ip = endpoint.ip();
        if let Some(set) = self.ip_refs.get_mut(&ip) {
            set.remove(&endpoint);
            if set.is_empty() {
                self.ip_refs.remove(&ip);
            }
        }
    }
}

pub(crate) const fn is_v6_link_local(addr: Ipv6Addr) -> bool {
    (addr.to_bits() >> 118) == V6_LINK_LOCAL_PREFIX
}

pub(crate) const fn is_ip_builtin_allowlisted(ip: IpAddr, allow_lan: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || (allow_lan && v4.is_private())
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || is_v6_link_local(v6)
                || (allow_lan && v6.is_unique_local())
        }
    }
}

pub(crate) fn is_ip_allowlisted(ip: IpAddr, cfg: &DefenseConfig) -> bool {
    if is_ip_builtin_allowlisted(ip, cfg.allow_lan) {
        return true;
    }
    cfg.allowlist.iter().any(|net| net.contains(ip))
}

pub(crate) fn is_ban_key_allowlisted(key: BanKey, cfg: &DefenseConfig) -> bool {
    match key.normalized() {
        BanKey::V4(v4) => is_ip_allowlisted(IpAddr::V4(v4), cfg),
        BanKey::V6(v6) => is_ip_allowlisted(IpAddr::V6(v6), cfg),
        BanKey::V6Net(prefix) => {
            if prefix == Ipv6Addr::UNSPECIFIED
                || is_v6_link_local(prefix)
                || (cfg.allow_lan && prefix.is_unique_local())
            {
                return true;
            }
            let Ok(net64) = IpNet::new(IpAddr::V6(prefix), 64) else {
                return true;
            };
            cfg.allowlist.iter().any(|allowed| allowed.overlaps(net64))
        }
    }
}
