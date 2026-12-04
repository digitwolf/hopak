//! The agent's path-manager adapter (DESIGN.md section 6, ISSUES #97): the [`PinDriver`] port for the
//! nftables `@pinned` set, the default [`NoopPinDriver`], and the internal `PathDriver` state container
//! that connects [`PathManager`] to the agent's driver loop.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use hopak_core::path::{LocalNet, PathManager, PathState};
use hopak_core::{Mono, PeerOp, PeerStats, Seed};
use hopak_proto::NodeId;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// Dead-man timeout applied to elements in the nftables `@pinned` set (DESIGN.md section 6.4).
pub const PIN_TTL: Duration = Duration::from_secs(2);

/// Bounded capacity of the async DNS resolution channel feeding [`hopak_core::path::Event::Resolved`].
const RESOLVE_QUEUE: usize = 32;

/// Timeout for one asynchronous static-endpoint hostname lookup triggered by
/// [`hopak_core::path::Action::Resolve`].
pub(crate) const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Port driving the per-peer relay-path pin (`@pinned` nftables set on Linux, DESIGN.md section 6.4).
///
/// Pinning a peer installs its relayed transport IPv6 addresses into `@pinned` with [`PIN_TTL`] so
/// relayed datagrams are dropped before WireGuard sees them during an upgrade exchange; unpinning
/// removes those addresses before writing a relay handle.
pub trait PinDriver: Send + 'static {
    /// Error returned when updating the pin set fails.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Installs `addrs` (the peer's relayed transport addresses) into the pin set with dead-man timeout
    /// `ttl`.
    fn pin(
        &mut self,
        peer: NodeId,
        addrs: &[Ipv6Addr],
        ttl: Duration,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Removes `addrs` (the peer's relayed transport addresses) from the pin set.
    fn unpin(
        &mut self,
        peer: NodeId,
        addrs: &[Ipv6Addr],
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// Default no-op [`PinDriver`] used until wired to `hopak-host`'s netlink `@pinned` set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoopPinDriver;

impl PinDriver for NoopPinDriver {
    type Error = std::io::Error;

    fn pin(
        &mut self,
        _peer: NodeId,
        _addrs: &[Ipv6Addr],
        _ttl: Duration,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        std::future::ready(Ok(()))
    }

    fn unpin(
        &mut self,
        _peer: NodeId,
        _addrs: &[Ipv6Addr],
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        std::future::ready(Ok(()))
    }
}

/// An asynchronous event emitted by the path driver's background helpers.
#[derive(Debug)]
pub(crate) enum PathEvent {
    /// A network-change notification carrying a fresh [`LocalNet`].
    NetChanged(LocalNet),
    /// A static peer's named endpoints finished resolving.
    Resolved {
        /// The static peer.
        peer: NodeId,
        /// The resolved socket addresses.
        addrs: Vec<SocketAddr>,
    },
}

/// Holds the sans-IO [`PathManager`], its [`PinDriver`], tracked pins, and bounded helper channels.
pub(crate) struct PathDriver<D: PinDriver> {
    /// The sans-IO path manager state machine.
    pub(crate) manager: PathManager,
    /// The pin driver (`@pinned` set adapter).
    pub(crate) pin: D,
    /// Transport addresses currently pinned per peer, so `Unpin` removes the exact addresses pinned.
    pub(crate) pinned: BTreeMap<NodeId, Vec<Ipv6Addr>>,
    /// Whether periodic `PathManager` ticks are active: always true with kernel/QUIC devices, or once a
    /// path in-band datagram, network change, or synthetic stats stream has been attached.
    pub(crate) active: bool,
    /// Whether `PathManager` has already received an initial `LocalNet` snapshot.
    pub(crate) has_local: bool,
    /// Last `LocalNet` derived from host interface scans, used to avoid redundant `NetChanged` feeds.
    pub(crate) last_scanned_net: Option<LocalNet>,
    /// Optional external stream of [`LocalNet`] updates (from `LinkMonitor` or tests).
    pub(crate) net_changes: Option<mpsc::Receiver<LocalNet>>,
    /// Optional synthetic `hpk0` peer statistics for tests without kernel devices.
    pub(crate) given_stats: Option<watch::Receiver<Vec<PeerStats>>>,
    /// Optional bounded observer of `PeerOp`s emitted by `PathManager` (for tests without devices).
    pub(crate) ops_sink: Option<mpsc::Sender<PeerOp>>,
    /// Channel carrying completed async DNS resolutions back to the driver loop.
    pub(crate) resolve_tx: mpsc::Sender<(NodeId, Vec<SocketAddr>)>,
    pub(crate) resolve_rx: mpsc::Receiver<(NodeId, Vec<SocketAddr>)>,
    /// Bounded in-flight hostname lookups (at most one per peer), aborted on stop.
    pub(crate) resolving: BTreeMap<NodeId, JoinHandle<()>>,
}

impl<D: PinDriver> fmt::Debug for PathDriver<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PathDriver")
            .field("manager", &self.manager)
            .field("active", &self.active)
            .field("pinned_peers", &self.pinned.len())
            .field("resolving", &self.resolving.len())
            .finish_non_exhaustive()
    }
}

impl<D: PinDriver> PathDriver<D> {
    /// Builds a new driver around `seed`, monotonic `now`, initial candidate `epoch`, and `pin`.
    pub(crate) fn new(seed: &Seed, now: Mono, epoch: u64, pin: D, active: bool) -> Self {
        let (resolve_tx, resolve_rx) = mpsc::channel(RESOLVE_QUEUE);
        Self {
            manager: PathManager::new(seed, now, epoch),
            pin,
            pinned: BTreeMap::new(),
            active,
            has_local: false,
            last_scanned_net: None,
            net_changes: None,
            given_stats: None,
            ops_sink: None,
            resolve_tx,
            resolve_rx,
            resolving: BTreeMap::new(),
        }
    }

    /// Swaps the [`PinDriver`], preserving all other fields.
    pub(crate) fn with_pin<D2: PinDriver>(self, pin: D2) -> PathDriver<D2> {
        PathDriver {
            manager: self.manager,
            pin,
            pinned: self.pinned,
            active: self.active,
            has_local: self.has_local,
            last_scanned_net: self.last_scanned_net,
            net_changes: self.net_changes,
            given_stats: self.given_stats,
            ops_sink: self.ops_sink,
            resolve_tx: self.resolve_tx,
            resolve_rx: self.resolve_rx,
            resolving: self.resolving,
        }
    }

    /// Re-initialises the underlying [`PathManager`] with a fresh seed and epoch before the driver starts.
    pub(crate) fn reset_manager(&mut self, seed: &Seed, now: Mono, epoch: u64) {
        self.manager = PathManager::new(seed, now, epoch);
        self.has_local = false;
    }

    /// Waits for the next background path event (network change or completed DNS lookup). Cancel-safe.
    pub(crate) async fn next_event(&mut self) -> PathEvent {
        let Self {
            net_changes,
            resolve_rx,
            ..
        } = self;
        tokio::select! {
            biased;
            Some((peer, addrs)) = resolve_rx.recv() => PathEvent::Resolved { peer, addrs },
            net = recv_net(net_changes) => PathEvent::NetChanged(net),
        }
    }

    /// Aborts every in-flight DNS resolution task.
    pub(crate) fn stop_resolving(&mut self) {
        for (_, handle) in std::mem::take(&mut self.resolving) {
            handle.abort();
        }
    }
}

/// Receives the next [`LocalNet`] change, or pends forever when no channel is attached or it closed.
async fn recv_net(rx: &mut Option<mpsc::Receiver<LocalNet>>) -> LocalNet {
    match rx {
        Some(receiver) => match receiver.recv().await {
            Some(net) => net,
            None => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
}

/// Canonical user-facing path state string for `status` JSON (`direct`, `relayed`, `probing`, `suspect`,
/// `unreachable`).
pub(crate) const fn path_state_label(state: PathState) -> &'static str {
    match state {
        PathState::Static | PathState::Passive | PathState::Direct => "direct",
        PathState::Relayed { .. } => "relayed",
        PathState::Probing { .. } => "probing",
        PathState::Suspect => "suspect",
        PathState::Unreachable => "unreachable",
    }
}

/// Exact [`PathState`] variant name for diagnostics in `status` JSON.
pub(crate) const fn path_state_detail(state: PathState) -> &'static str {
    match state {
        PathState::Static => "static",
        PathState::Passive => "passive",
        PathState::Direct => "direct",
        PathState::Relayed { .. } => "relayed",
        PathState::Probing { .. } => "probing",
        PathState::Suspect => "suspect",
        PathState::Unreachable => "unreachable",
    }
}

/// Relay node id carrying a `Relayed` or `Probing` path, if any.
pub(crate) const fn path_state_relay(state: PathState) -> Option<NodeId> {
    match state {
        PathState::Relayed { via } | PathState::Probing { via, .. } => Some(via),
        PathState::Static
        | PathState::Passive
        | PathState::Direct
        | PathState::Suspect
        | PathState::Unreachable => None,
    }
}

/// Active probe round id when `state` is [`PathState::Probing`].
pub(crate) const fn path_state_round(state: PathState) -> Option<u64> {
    match state {
        PathState::Probing { round, .. } => Some(round),
        PathState::Static
        | PathState::Passive
        | PathState::Relayed { .. }
        | PathState::Direct
        | PathState::Suspect
        | PathState::Unreachable => None,
    }
}
