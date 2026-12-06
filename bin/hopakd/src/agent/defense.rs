//! The agent's driver methods for adaptive UDP port defense
//! (`designs/udp-port-defense-firewall.md` §2.3, §2.4, §3.2, §3.3): feeding `PeerStats`,
//! `PathManager` probe candidates, roster revocations, `hopak-quinn` telemetry, `NflogReader`
//! events, and periodic `NFT_MSG_GETOBJ` counter polls into [`DefenseRuntime`](crate::DefenseRuntime),
//! building [`DefenseFilterConfig`], and serving local socket `Defense*` RPCs.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr as _;
use std::time::Duration;

use hopak_core::defense::{BanKey, DefenseEvent, DefenseMode, MAX_MANUAL_BAN_TTL, MIN_TIMER_DURATION};
use hopak_core::path::PathState;
use hopak_core::{DeviceId, IpNet, Netmap, PeerKind, PeerStats};
use hopak_host::{DefenseFilterConfig, FilterParams, LinuxHost};
use hopak_proto::wire::{self, MAX_DEFENSE_BANS_PAGE, local_reply::Reply};
use hopak_proto::{Endpoint, NodeId, Roles, WgPublicKey, chain};
use tokio::time::Instant;

use super::Agent;
use crate::control::{Connector, mono};
use crate::defense::DefenseBackend;
use crate::devices::Devices;
use crate::listen::notice;
use crate::metrics::Step;
use crate::path::PinDriver;
use crate::peers::PeerNet;
use crate::status::{self, DefenseView};

impl<C: Connector, P: PeerNet, D: PinDriver, F: DefenseBackend> Agent<C, P, D, F> {
    /// Earliest monotonic instant at which [`DefenseRuntime`] requires a tick or expiry sweep.
    pub(super) fn defense_wake(&self) -> Option<Instant> {
        self.defense.next_wake(self.origin)
    }

    /// Runs periodic defense counter polling, expiry sweeps, and gateway peer-auth observation when
    /// the defense timer is due.
    pub(super) async fn defense_timer(&mut self, now: Instant) {
        if self.defense_wake().is_none_or(|at| at > now) {
            return;
        }
        let at = mono(self.origin, now);
        if let Some(took) = self.defense.poll_tick(at, now).await {
            self.metrics.record(Step::DefenseApply, took);
        }
        // Keep gateway spoke endpoints refreshed in `@known_peer_ep_*` / `@known_peer_*` when this
        // node serves spokes on `hpk-gw0`.
        if self.netmap.as_deref().is_some_and(|nm| nm.gateway().is_some())
            && let Some(devices) = self.devices.as_mut()
        {
            match devices.gateway_stats().await {
                Ok(stats) => {
                    let gw_port = self.ports.gateway_port(self.tunnel.gw_backend);
                    self.defense_observe_stats(DeviceId::Gateway, gw_port, &stats)
                        .await;
                }
                Err(error) => {
                    tracing::debug!(
                        error = %chain(&error),
                        "hpk-gw0 snapshot failed for defense peer tracking"
                    );
                }
            }
        }
    }

    /// Feeds one asynchronous [`DefenseEvent`] (from `hopak-quinn`, `NflogReader`, or tests) into
    /// `UdpDefense` and executes all emitted actions.
    pub(super) async fn on_defense_event(&mut self, event: DefenseEvent) {
        let now = mono(self.origin, Instant::now());
        let (_, took) = self.defense.step_and_apply(now, event).await;
        if let Some(took) = took {
            self.metrics.record(Step::DefenseApply, took);
        }
    }

    /// Resolves active outer UDP ports, `notrack` policy (via `LinuxHost::detect_notrack_ports`),
    /// and allowlists into a [`DefenseFilterConfig`] for `HostState::from_netmap_with_defense`.
    pub(super) async fn defense_filter_config(
        &mut self,
        netmap: &Netmap,
        params: FilterParams,
    ) -> Option<DefenseFilterConfig> {
        let active_ports = active_outer_ports(params, netmap.gateway().is_some());
        if self.defense.mode() == DefenseMode::Off {
            self.defense.set_ports(active_ports, Vec::new());
            return None;
        }
        let notrack_ports =
            LinuxHost::detect_notrack_ports(self.defense.settings().notrack, &active_ports).await;
        self.defense.set_ports(active_ports, notrack_ports.clone());

        let (allow_v4, allow_v6) = self.split_extra_allowlist(netmap);
        let nflog_available = self
            .devices
            .as_ref()
            .and_then(Devices::host_nflog_available)
            .unwrap_or(true);
        Some(DefenseFilterConfig {
            mode: self.defense.mode(),
            notrack_ports,
            allow_lan: self.defense.settings().allow_lan,
            allow_v4,
            allow_v6,
            initial_ban_ttl_s: self.defense.settings().ban_ttl_s,
            nflog_available,
        })
    }

    /// Synchronizes dynamic allowlists (`mesh4`, ULA `/48`, verified Roster static peer IPs,
    /// operator CIDRs, own interface IPs) and revokes peers removed by a newly built `netmap`.
    pub(super) async fn defense_on_netmap(&mut self, netmap: &Netmap) {
        if self.defense.mode() == DefenseMode::Off {
            return;
        }
        let now = mono(self.origin, Instant::now());
        let plan = netmap.address_plan();
        let (infra_static_ips, member_static_ips) = self.collect_roster_static_ips(netmap);
        let mut prefixes = Vec::with_capacity(
            self.defense
                .settings()
                .allow
                .len()
                .saturating_add(infra_static_ips.len())
                .saturating_add(member_static_ips.len())
                .saturating_add(8),
        );
        // Pin `mesh4` and ULA `/48` first so truncation to `MAX_ALLOWLIST_ENTRIES` never drops them.
        prefixes.push(IpNet::from(plan.mesh4()));
        prefixes.push(IpNet::from(plan.ula().prefix()));
        prefixes.extend(infra_static_ips.into_iter().map(IpNet::host));
        prefixes.extend(self.defense.settings().allow.iter().copied());
        if let Some(given) = &self.given_interfaces {
            prefixes.extend(given.iter().copied().map(IpNet::host));
        }
        if let Some(seen) = &self.seen {
            prefixes.extend(seen.endpoints.iter().map(|ep| IpNet::host(ep.ip())));
        }
        prefixes.extend(member_static_ips.into_iter().map(IpNet::host));
        if let Some(took) = self.defense.update_allowlist(now, prefixes).await {
            self.metrics.record(Step::DefenseApply, took);
        }

        let mut current_peers: BTreeMap<(DeviceId, WgPublicKey), Vec<SocketAddr>> = BTreeMap::new();
        for device in [Some(netmap.mesh()), netmap.gateway()].into_iter().flatten() {
            let dev_id = device.id();
            for peer in device.peers() {
                let mut eps: Vec<SocketAddr> = peer
                    .static_endpoints()
                    .iter()
                    .filter_map(Endpoint::socket_addr)
                    .collect();
                if let PeerKind::Member(member) = peer.kind() {
                    eps.extend(member.local_endpoints().iter().copied());
                }
                eps.sort_unstable();
                eps.dedup();
                current_peers.insert((dev_id, peer.key()), eps);
            }
        }
        if let Some(took) = self.defense.sync_netmap_peers(now, current_peers).await {
            self.metrics.record(Step::DefenseApply, took);
        }
    }

    /// Feeds device [`PeerStats`] into `UdpDefense` so authenticated peers enter `@known_peer_ep_*`
    /// and `@known_peer_*`.
    pub(super) async fn defense_observe_stats(
        &mut self,
        device: DeviceId,
        local_port: u16,
        stats: &[PeerStats],
    ) {
        if self.defense.mode() == DefenseMode::Off || stats.is_empty() {
            return;
        }
        let now = mono(self.origin, Instant::now());
        if let Some(took) = self
            .defense
            .observe_peer_stats(now, device, local_port, stats)
            .await
        {
            self.metrics.record(Step::DefenseApply, took);
        }
    }

    /// Feeds sanitised candidate endpoints accepted by [`PathManager`](hopak_core::path::PathManager)
    /// for a new probe round into `UdpDefense`, granting a short probe grace window while preserving
    /// manual bans and evicting superseded candidates from prior rounds.
    pub(super) async fn defense_on_accepted_probe_candidates(
        &mut self,
        peer: NodeId,
        endpoints: Vec<SocketAddr>,
    ) {
        if self.defense.mode() == DefenseMode::Off {
            return;
        }
        let now = mono(self.origin, Instant::now());
        if let Some(took) = self.defense.note_probe_candidates(now, peer, endpoints).await {
            self.metrics.record(Step::DefenseApply, took);
        }
    }

    /// Detects peers that exited `PathState::Probing` without committing to `Direct` and evicts
    /// their unconfirmed probe candidates immediately (`ProbeCandidatesFailed`).
    pub(super) async fn defense_reconcile_probe_states(&mut self, prev_states: &[(NodeId, PathState)]) {
        if self.defense.mode() == DefenseMode::Off {
            return;
        }
        let now = mono(self.origin, Instant::now());
        for &(peer, prev) in prev_states {
            if !matches!(prev, PathState::Probing { .. }) {
                continue;
            }
            let current = self
                .path
                .manager
                .states()
                .find_map(|(id, state)| (id == peer).then_some(state));
            match current {
                Some(PathState::Probing { .. }) => {}
                Some(PathState::Direct | PathState::Static | PathState::Passive) => {
                    self.defense.clear_probe_candidates(peer);
                }
                Some(PathState::Relayed { .. } | PathState::Suspect | PathState::Unreachable) | None => {
                    if let Some(took) = self.defense.fail_probe_candidates(now, peer).await {
                        self.metrics.record(Step::DefenseApply, took);
                    }
                }
            }
        }
    }

    /// Handles `Req::DefenseStatus`: returns the `defense` status JSON document.
    pub(super) fn defense_status_reply(&self) -> wire::LocalReply {
        let view = self.defense_view();
        let json = status::defense_json(&view).to_string();
        wire::LocalReply::from(Reply::DefenseStatus(wire::DefenseStatusReply { json }))
    }

    /// Handles `Req::DefenseBans`: returns a bounded page (capped at `MAX_DEFENSE_BANS_PAGE = 256`)
    /// of active bans sorted deterministically by [`BanKey`].
    pub(super) fn defense_bans_reply(&self, req: wire::DefenseBans) -> wire::LocalReply {
        let now = mono(self.origin, Instant::now());
        let limit = if req.limit == 0 {
            MAX_DEFENSE_BANS_PAGE
        } else {
            usize::try_from(req.limit)
                .unwrap_or(MAX_DEFENSE_BANS_PAGE)
                .min(MAX_DEFENSE_BANS_PAGE)
        };
        let snap = self.defense.snapshot(now);
        let total_usize = snap
            .active_bans_v4
            .saturating_add(snap.active_bans_v6)
            .saturating_add(snap.active_bans_v6_net);
        let total = u32::try_from(total_usize).unwrap_or(u32::MAX);
        let bans = self
            .defense
            .active_bans(now, limit)
            .into_iter()
            .map(|entry| wire::DefenseBanEntry {
                key: entry.key.to_string(),
                origin: entry.origin.as_str().to_owned(),
                remaining_s: entry.remaining.as_secs(),
                strikes: u32::from(entry.strikes),
                hits: entry.hits,
                scope: entry.key.scope_str().to_owned(),
            })
            .collect();
        wire::LocalReply::from(Reply::DefenseBans(wire::DefenseBansReply { bans, total }))
    }

    /// Handles `Req::DefenseBan`: validates and installs an operator manual ban, refusing
    /// allowlisted or active known-peer IPs with a descriptive `Notice`.
    pub(super) async fn defense_ban_reply(&mut self, req: &wire::DefenseBan) -> wire::LocalReply {
        let key = match BanKey::from_str(&req.target) {
            Ok(key) => key,
            Err(error) => return notice(&error.to_string()),
        };
        let ttl = if req.ttl_s == 0 {
            Duration::from_secs(u64::from(self.defense.settings().ban_ttl_s))
        } else {
            Duration::from_secs(req.ttl_s).clamp(MIN_TIMER_DURATION, MAX_MANUAL_BAN_TTL)
        };
        let now = mono(self.origin, Instant::now());
        match self.defense.manual_ban(now, key, ttl).await {
            Ok((canonical, effective_ttl, took)) => {
                if let Some(took) = took {
                    self.metrics.record(Step::DefenseApply, took);
                }
                tracing::info!(
                    target = %canonical,
                    ttl_s = effective_ttl.as_secs(),
                    "manual UDP defense ban installed"
                );
                wire::LocalReply::from(Reply::DefenseBan(wire::DefenseBanReply {
                    target: canonical.to_string(),
                    ttl_s: effective_ttl.as_secs(),
                }))
            }
            Err(reason) => {
                let text = reason.to_string();
                tracing::warn!(target = %key, reason = %text, "manual UDP defense ban refused");
                notice(&text)
            }
        }
    }

    /// Handles `Req::DefenseUnban`: removes an active ban from userspace, `FastDropCache`, and
    /// kernel `@udp_ban_*` sets.
    pub(super) async fn defense_unban_reply(&mut self, req: &wire::DefenseUnban) -> wire::LocalReply {
        let key = match BanKey::from_str(&req.target) {
            Ok(key) => key,
            Err(error) => return notice(&error.to_string()),
        };
        let now = mono(self.origin, Instant::now());
        let (canonical, removed, took) = self.defense.manual_unban(now, key).await;
        if let Some(took) = took {
            self.metrics.record(Step::DefenseApply, took);
        }
        tracing::info!(target = %canonical, removed, "manual UDP defense unban processed");
        wire::LocalReply::from(Reply::DefenseUnban(wire::DefenseUnbanReply {
            target: canonical.to_string(),
            removed,
        }))
    }

    /// Builds the aggregate [`DefenseView`] embedded in `status --json` and `DefenseStatusReply`.
    pub(super) fn defense_view(&self) -> DefenseView {
        let now = mono(self.origin, Instant::now());
        let snapshot = self.defense.snapshot(now);
        let metrics = self.defense.metrics_snapshot(now, self.ports);
        DefenseView {
            mode: self.defense.mode(),
            notrack: self.defense.settings().notrack,
            notrack_effective: self.defense.notrack_ports().to_vec(),
            nflog_active: self.defense.nflog_active(),
            allow_lan: self.defense.settings().allow_lan,
            flood_ports: snapshot.flood_ports,
            known_peer_endpoints: snapshot.known_peer_endpoints,
            known_peer_ips: snapshot.known_peer_ips,
            metrics,
        }
    }

    /// Collects verified static IP addresses from the signed `Roster` (and `netmap` mesh peers),
    /// returning `(infra_ips, member_ips)` where `infra_ips` holds Coordinator and Relay static IPs
    /// prioritized ahead of general static members.
    fn collect_roster_static_ips(&self, netmap: &Netmap) -> (Vec<IpAddr>, Vec<IpAddr>) {
        let plan = netmap.address_plan();
        let mut infra = Vec::new();
        let mut members = Vec::new();
        let valid_ip = |ep: &Endpoint| -> Option<IpAddr> {
            let ip = ep.socket_addr()?.ip().to_canonical();
            if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || plan.contains(ip) {
                return None;
            }
            Some(ip)
        };
        if let Some(roster) = self.state.as_ref().and_then(|s| s.roster()) {
            for member in roster.object().members() {
                let is_infra =
                    member.roles().contains(Roles::COORDINATOR) || member.roles().contains(Roles::RELAY);
                let target = if is_infra { &mut infra } else { &mut members };
                for ep in member.static_endpoints() {
                    if let Some(ip) = valid_ip(ep) {
                        target.push(ip);
                    }
                }
            }
        }
        for peer in netmap.mesh().peers() {
            let is_relay = netmap.relays().iter().any(|r| r.node() == peer.node());
            let target = if is_relay { &mut infra } else { &mut members };
            for ep in peer.static_endpoints() {
                if let Some(ip) = valid_ip(ep) {
                    target.push(ip);
                }
            }
        }
        infra.sort_unstable();
        infra.dedup();
        members.sort_unstable();
        members.dedup();
        members.retain(|ip| !infra.contains(ip));
        (infra, members)
    }

    /// Splits extra operator CIDRs, verified Roster static peer IPs, and own local interface
    /// addresses into IPv4 and IPv6 slices for [`DefenseFilterConfig`].
    fn split_extra_allowlist(&self, netmap: &Netmap) -> (Vec<IpNet>, Vec<IpNet>) {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut push = |net: IpNet| match net.addr() {
            IpAddr::V4(_) => v4.push(net),
            IpAddr::V6(_) => v6.push(net),
        };
        let (infra_static_ips, member_static_ips) = self.collect_roster_static_ips(netmap);
        for ip in infra_static_ips.into_iter().chain(member_static_ips) {
            push(IpNet::host(ip));
        }
        for &net in &self.defense.settings().allow {
            push(net);
        }
        if let Some(given) = &self.given_interfaces {
            for &addr in given {
                push(IpNet::host(addr));
            }
        }
        if let Some(seen) = &self.seen {
            for ep in &seen.endpoints {
                push(IpNet::host(ep.ip()));
            }
        }
        v4.sort_unstable();
        v4.dedup();
        v6.sort_unstable();
        v6.dedup();
        (v4, v6)
    }
}

/// Computes the sorted, deduplicated active outer UDP tunnel ports from `params` and gateway role.
fn active_outer_ports(params: FilterParams, gateway: bool) -> Vec<u16> {
    let mut ports = Vec::with_capacity(4);
    if params.wg_port() != 0 {
        ports.push(params.wg_port());
    }
    if let Some(port) = params.quic_port()
        && port != 0
    {
        ports.push(port);
    }
    if gateway {
        if let Some(port) = params.gw_wg_port()
            && port != 0
        {
            ports.push(port);
        }
        if let Some(port) = params.gw_quic_port()
            && port != 0
        {
            ports.push(port);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}
