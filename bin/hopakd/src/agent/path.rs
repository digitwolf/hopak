//! The agent's driver methods for [`hopak_core::path::PathManager`] (DESIGN.md section 6, ISSUES #97):
//! feeding netmaps, snapshots, in-band datagrams, network changes, and DNS resolutions, and executing the
//! returned [`hopak_core::path::Action`]s in order.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use hopak_core::path::{Action, Event, LocalAddr, LocalNet, OwnPath, PathConfig, PathState};
use hopak_core::{DeviceId, Netmap, PeerKind, Seed};
use hopak_proto::{Endpoint, Host, InBand, NodeId, WgPublicKey, chain};
use tokio::time::Instant;

use super::Agent;
use crate::control::{Connector, mono};
use crate::defense::DefenseBackend;
use crate::path::{PIN_TTL, PathEvent, PinDriver, RESOLVE_TIMEOUT};
use crate::peers::PeerNet;
use crate::status::{PathPeerView, PathsView};

impl<C: Connector, P: PeerNet, D: PinDriver, F: DefenseBackend> Agent<C, P, D, F> {
    /// Reseeds the path manager from `self.random` and `self.wall` before the driver starts.
    pub(super) fn path_reseed(&mut self) {
        let mut bytes = [0_u8; Seed::LEN];
        let _ignored = self.random.fill(&mut bytes, "path manager seed");
        let seed = Seed::from_bytes(bytes);
        let now = mono(self.origin, Instant::now());
        self.path.reset_manager(&seed, now, self.wall.now().as_secs());
    }

    /// Feeds a freshly built `netmap` into [`PathManager`](hopak_core::path::PathManager) before the
    /// device lists are applied, returning the actions to execute once the peers exist on `hpk0`.
    pub(super) fn path_on_netmap(&mut self, netmap: &Netmap) -> Vec<Action> {
        self.path.set_address_plan(Some(netmap.address_plan()));
        let own = self.own_path();
        let config = PathConfig::from_netmap(netmap, own);
        let now = mono(self.origin, Instant::now());
        self.path.manager.step(now, Event::Peers(config))
    }

    /// Computes initial endpoints for creating `PeerOp::Upsert`s on `hpk0` from
    /// [`PathManager::initial_endpoint`](hopak_core::path::PathManager::initial_endpoint) (DESIGN.md
    /// section 6.1, case a).
    pub(super) fn path_initial_endpoints(&self, netmap: &Netmap) -> BTreeMap<WgPublicKey, SocketAddr> {
        let now = mono(self.origin, Instant::now());
        let mut out = BTreeMap::new();
        for peer in netmap.mesh().peers() {
            if !matches!(peer.kind(), PeerKind::Member(_)) {
                continue;
            }
            // A relay without static endpoints cannot be reached through a transport handle on itself.
            let is_non_static_relay = netmap.relays().iter().any(|relay| relay.node() == peer.node())
                && peer.static_endpoints().is_empty();
            if is_non_static_relay {
                continue;
            }
            if let Some(endpoint) = self.path.manager.initial_endpoint(now, peer.node()) {
                out.insert(peer.key(), endpoint);
            }
        }
        out
    }

    /// Builds [`OwnPath`] for this node from the active mesh port and the roster's static endpoints.
    fn own_path(&self) -> OwnPath {
        let statics = self
            .anchor
            .as_ref()
            .and_then(|anchor| self.state.as_ref()?.member(anchor.node))
            .map(|member| {
                member
                    .static_endpoints()
                    .iter()
                    .filter_map(Endpoint::socket_addr)
                    .collect()
            })
            .unwrap_or_default();
        OwnPath {
            wg_port: self.active_mesh_port(),
            mobile: false,
            statics,
        }
    }

    /// Handles a non-`Head` in-band datagram (`Probe`, `ProbeAck`, `PathOffer`, `PathAnswer`, `Commit`,
    /// `CommitAck`) by feeding it into the path manager and executing the returned actions in order.
    pub(super) async fn path_on_in_band(&mut self, from: NodeId, msg: InBand) {
        self.path.active = true;
        let offer_id = match &msg {
            InBand::PathOffer { offer_id, .. } | InBand::PathAnswer { offer_id, .. } => Some(*offer_id),
            InBand::Head { .. }
            | InBand::Probe { .. }
            | InBand::ProbeAck { .. }
            | InBand::Commit { .. }
            | InBand::CommitAck { .. } => None,
        };
        let prev_round = self.path.manager.peer_probe_candidates(from).map(|(id, _)| id);
        let prev_states: Vec<(NodeId, PathState)> = self.path.manager.states().collect();
        let now = mono(self.origin, Instant::now());
        let actions = self.path.manager.step(now, Event::InBand { from, msg });
        if let Some(offer_id) = offer_id
            && prev_round != Some(offer_id)
            && let Some((round_id, candidates)) = self.path.manager.peer_probe_candidates(from)
            && round_id == offer_id
        {
            let endpoints: Vec<SocketAddr> = candidates.iter().map(|c| c.addr).collect();
            self.defense_on_accepted_probe_candidates(from, endpoints).await;
        }
        self.path_execute(actions).await;
        self.defense_reconcile_probe_states(&prev_states).await;
    }

    /// Handles a background [`PathEvent`] (network change or completed hostname lookup).
    pub(super) async fn on_path_event(&mut self, event: PathEvent) {
        match event {
            PathEvent::NetChanged(net) => self.path_on_net_changed(net).await,
            PathEvent::Resolved { peer, addrs } => {
                self.path.resolving.remove(&peer);
                let now = mono(self.origin, Instant::now());
                let actions = self.path.manager.step(now, Event::Resolved { peer, addrs });
                self.path_execute(actions).await;
            }
        }
    }

    /// Feeds a [`LocalNet`] snapshot into the path manager.
    pub(super) async fn path_on_net_changed(&mut self, net: LocalNet) {
        self.path.active = true;
        let first = !self.path.has_local;
        self.path.has_local = true;
        let now = mono(self.origin, Instant::now());
        let actions = self.path.manager.step(now, Event::NetChanged(net));
        self.path_execute(actions).await;
        // `PathManager::step(Event::NetChanged)` stores the first `LocalNet` without recomputing
        // candidates until the next `Event::Peers` or debounced change; re-feed the active netmap so an
        // initial interface snapshot arriving after startup populates local candidates immediately.
        if first && let Some(netmap) = self.netmap.clone() {
            let actions = self.path_on_netmap(&netmap);
            self.path_execute(actions).await;
        }
    }

    /// Feeds host interface addresses discovered during a scan into the path manager as a [`LocalNet`].
    pub(super) async fn path_from_interfaces(&mut self, found: &[IpAddr]) {
        let net = LocalNet {
            addrs: found
                .iter()
                .map(|&addr| LocalAddr {
                    addr,
                    // DESIGN.md section 6.5 compares Local candidates on /24 (IPv4) or /64 (IPv6).
                    prefix_len: if addr.is_ipv4() { 24 } else { 64 },
                })
                .collect(),
            ..LocalNet::default()
        };
        if self.path.last_scanned_net.as_ref() == Some(&net) {
            return;
        }
        self.path.last_scanned_net = Some(net.clone());
        self.path_on_net_changed(net).await;
    }

    /// Next monotonic instant at which [`PathManager`](hopak_core::path::PathManager) needs an
    /// [`Event::Tick`].
    pub(super) fn path_wake(&self) -> Option<Instant> {
        if !self.path.active || self.netmap.is_none() {
            return None;
        }
        self.path
            .manager
            .next_deadline()
            .and_then(|at| self.origin.checked_add(at.since_origin()))
    }

    /// Delivers [`Event::Tick`] with a fresh snapshot of `hpk0` when the path manager's deadline is due.
    pub(super) async fn path_timer(&mut self, now: Instant) {
        if self.path_wake().is_none_or(|at| at > now) {
            return;
        }
        let stats = match (self.devices.as_mut(), &self.path.given_stats) {
            (Some(devices), _) => match devices.mesh_stats().await {
                Ok(stats) => stats,
                Err(error) => {
                    tracing::debug!(
                        error = %chain(&error),
                        "hpk0 snapshot failed for path manager tick"
                    );
                    Vec::new()
                }
            },
            (None, Some(given)) => given.borrow().clone(),
            (None, None) => Vec::new(),
        };
        let mesh_port = self.active_mesh_port();
        self.defense_observe_stats(DeviceId::Mesh, mesh_port, &stats)
            .await;
        let prev_states: Vec<(NodeId, PathState)> = self.path.manager.states().collect();
        let at = mono(self.origin, now);
        let actions = self.path.manager.step(at, Event::Tick(stats));
        self.path_execute(actions).await;
        self.defense_reconcile_probe_states(&prev_states).await;
    }

    /// Executes `actions` returned by one `PathManager::step` in strict order (DESIGN.md section 12.2).
    pub(super) async fn path_execute(&mut self, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::SetEndpoint { .. } | Action::SetEndpointIf { .. } | Action::SetKeepalive { .. } => {
                    if let Some(op) = action.peer_op() {
                        if let Some(devices) = self.devices.as_mut()
                            && let Err(error) = devices.apply_mesh_ops(std::slice::from_ref(&op)).await
                        {
                            tracing::debug!(
                                error = %chain(&error),
                                "path manager backend op failed"
                            );
                        }
                        if let Some(sink) = &self.path.ops_sink {
                            let _ignored = sink.try_send(op);
                        }
                    }
                }
                Action::Pin { peer } => {
                    let addrs = self.peer_transport_addrs(peer);
                    self.path.pinned.insert(peer, addrs.clone());
                    if let Err(error) = self.path.pin.pin(peer, &addrs, PIN_TTL).await {
                        tracing::warn!(%peer, error = %chain(&error), "pinning peer failed");
                    }
                }
                Action::Unpin { peer } => {
                    let addrs = self
                        .path
                        .pinned
                        .remove(&peer)
                        .unwrap_or_else(|| self.peer_transport_addrs(peer));
                    if let Err(error) = self.path.pin.unpin(peer, &addrs).await {
                        tracing::warn!(%peer, error = %chain(&error), "unpinning peer failed");
                    }
                }
                Action::SendInBand { to, msg } => {
                    self.send_in_band(to, &msg);
                }
                Action::Resolve { peer } => {
                    self.spawn_resolve(peer);
                }
            }
        }
    }

    /// Releases every active pin and aborts pending DNS lookups on shutdown or membership loss.
    pub(super) async fn path_stop(&mut self) {
        self.path.stop_resolving();
        let pinned = std::mem::take(&mut self.path.pinned);
        for (peer, addrs) in pinned {
            if let Err(error) = self.path.pin.unpin(peer, &addrs).await {
                tracing::debug!(%peer, error = %chain(&error), "unpinning peer on stop failed");
            }
        }
    }

    /// Computes every relayed transport IPv6 address of `peer` across the current netmap's relays.
    fn peer_transport_addrs(&self, peer: NodeId) -> Vec<Ipv6Addr> {
        let Some(netmap) = self.netmap.as_deref() else {
            return Vec::new();
        };
        let ula = netmap.address_plan().ula();
        netmap
            .relays()
            .iter()
            .filter_map(|relay| ula.transport(relay.node(), peer).ok())
            .collect()
    }

    /// Spawns a bounded, timed-out async hostname resolution for `peer`'s named static endpoints.
    fn spawn_resolve(&mut self, peer: NodeId) {
        let Some(netmap) = self.netmap.as_deref() else {
            return;
        };
        let names: Vec<(String, u16)> = netmap
            .mesh()
            .peer_of(peer)
            .map(|entry| {
                entry
                    .static_endpoints()
                    .iter()
                    .filter_map(|endpoint| match endpoint.host() {
                        Host::Name(name) => Some((name.as_str().to_owned(), endpoint.port())),
                        Host::Ip(_) => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        if names.is_empty() {
            return;
        }
        if let Some(prev) = self.path.resolving.remove(&peer) {
            prev.abort();
        }
        let tx = self.path.resolve_tx.clone();
        let handle = tokio::spawn(async move {
            let mut addrs = Vec::new();
            for (name, port) in names {
                let lookup =
                    tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((name.as_str(), port)))
                        .await;
                if let Ok(Ok(iter)) = lookup {
                    addrs.extend(iter);
                }
            }
            let _ignored = tx.send((peer, addrs)).await;
        });
        self.path.resolving.insert(peer, handle);
    }

    /// Builds the path-manager snapshot for `status::View`.
    pub(super) fn paths_view(&self) -> PathsView {
        let (epoch, candidates) = self.path.manager.candidates();
        let peers = self
            .path
            .manager
            .states()
            .map(|(node, state)| PathPeerView { node, state })
            .collect();
        PathsView {
            epoch,
            candidates: candidates.to_vec(),
            peers,
        }
    }
}
