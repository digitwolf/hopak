//! The agent's path-manager adapter (DESIGN.md section 6, ISSUES #97): the [`PinDriver`] port for the
//! nftables `@pinned` set, the real netlink [`NetlinkPinDriver`] (plus [`PinDriver`] for
//! [`hopak_host::LinuxHost`]), the default [`NoopPinDriver`], and the internal `PathDriver` state container
//! that connects [`PathManager`] and [`hopak_host::LinkMonitor`] to the agent's driver loop.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use hopak_core::path::{LocalNet, PathManager, PathState};
use hopak_core::{Mono, PeerOp, PeerStats, Seed};
use hopak_host::{LinkMonitor, LinuxHost, MAX_PIN_BATCH_ADDRS, PinError, PinHandle};
use hopak_proto::{AddressPlan, NodeId, chain};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// Dead-man timeout applied to elements in the nftables `@pinned` set (DESIGN.md section 6.4).
pub const PIN_TTL: Duration = Duration::from_secs(2);

/// Bounded capacity of the async DNS resolution channel feeding [`hopak_core::path::Event::Resolved`].
const RESOLVE_QUEUE: usize = 32;

/// Timeout for one asynchronous static-endpoint hostname lookup triggered by
/// [`hopak_core::path::Action::Resolve`].
pub(crate) const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Back-off after a transient [`LinkMonitor::next_change`] rtnetlink snapshot error so the driver loop
/// never busy-spins.
const MONITOR_RETRY_DELAY: Duration = Duration::from_secs(2);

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

/// Default no-op [`PinDriver`] used by tests and agents running without kernel devices.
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

/// Real Linux `nf_tables` netlink [`PinDriver`] driving `@pinned` elements in table `inet hopak`
/// (DESIGN.md section 6.4).
///
/// Opens its `NETLINK_NETFILTER` [`PinHandle`] lazily on the first non-empty pin/unpin batch and splits
/// batches exceeding [`MAX_PIN_BATCH_ADDRS`] automatically.
#[derive(Debug, Default)]
pub struct NetlinkPinDriver {
    handle: Option<PinHandle>,
}

impl NetlinkPinDriver {
    /// Creates an unopened netlink pin driver; the `NETLINK_NETFILTER` socket opens on first use.
    #[must_use]
    pub const fn new() -> Self {
        Self { handle: None }
    }

    fn handle(&mut self) -> Result<&mut PinHandle, PinError> {
        if self.handle.is_none() {
            self.handle = Some(PinHandle::open()?);
        }
        self.handle.as_mut().ok_or(PinError::NoRuntime)
    }
}

impl PinDriver for NetlinkPinDriver {
    type Error = PinError;

    async fn pin(&mut self, _peer: NodeId, addrs: &[Ipv6Addr], ttl: Duration) -> Result<(), Self::Error> {
        if addrs.is_empty() {
            return Ok(());
        }
        let handle = self.handle()?;
        for chunk in addrs.chunks(MAX_PIN_BATCH_ADDRS) {
            handle.pin_add_many(chunk, ttl).await?;
        }
        Ok(())
    }

    async fn unpin(&mut self, _peer: NodeId, addrs: &[Ipv6Addr]) -> Result<(), Self::Error> {
        if addrs.is_empty() {
            return Ok(());
        }
        let handle = self.handle()?;
        for chunk in addrs.chunks(MAX_PIN_BATCH_ADDRS) {
            handle.pin_del_many(chunk).await?;
        }
        Ok(())
    }
}

impl PinDriver for LinuxHost {
    type Error = PinError;

    async fn pin(&mut self, _peer: NodeId, addrs: &[Ipv6Addr], ttl: Duration) -> Result<(), Self::Error> {
        for &addr in addrs {
            self.pin_add(addr, ttl).await?;
        }
        Ok(())
    }

    async fn unpin(&mut self, _peer: NodeId, addrs: &[Ipv6Addr]) -> Result<(), Self::Error> {
        for &addr in addrs {
            self.pin_del(addr).await?;
        }
        Ok(())
    }
}

/// Aborts a background helper task when dropped so rtnetlink connections never outlive `Agent`.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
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
    /// Optional external stream of [`LocalNet`] updates (from tests or external monitors).
    pub(crate) net_changes: Option<mpsc::Receiver<LocalNet>>,
    /// Live rtnetlink link/address/route monitor feeding [`hopak_core::path::Event::NetChanged`]
    /// (DESIGN.md section 6.8).
    pub(crate) link_monitor: Option<LinkMonitor>,
    /// Spawned rtnetlink multicast connection backing `link_monitor`, aborted on drop.
    monitor_task: Option<AbortOnDrop>,
    /// Back-off deadline after a transient [`LinkMonitor::next_change`] error (cancel-safe).
    monitor_retry_at: Option<Instant>,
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
            .field("link_monitor", &self.link_monitor.is_some())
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
            link_monitor: None,
            monitor_task: None,
            monitor_retry_at: None,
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
            link_monitor: self.link_monitor,
            monitor_task: self.monitor_task,
            monitor_retry_at: self.monitor_retry_at,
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

    /// Attaches a live [`LinkMonitor`] and its spawned rtnetlink connection task.
    pub(crate) fn set_link_monitor(&mut self, monitor: LinkMonitor, connection: JoinHandle<()>) {
        self.link_monitor = Some(monitor);
        self.monitor_task = Some(AbortOnDrop(connection));
        self.monitor_retry_at = None;
        self.active = true;
    }

    /// Updates the mesh [`AddressPlan`] excluded by the attached [`LinkMonitor`], if any.
    pub(crate) fn set_address_plan(&mut self, plan: Option<AddressPlan>) {
        if let Some(monitor) = self.link_monitor.as_mut() {
            monitor.set_address_plan(plan);
        }
    }

    /// Waits for the next background path event (network change or completed DNS lookup). Cancel-safe.
    pub(crate) async fn next_event(&mut self) -> PathEvent {
        let Self {
            net_changes,
            link_monitor,
            monitor_retry_at,
            resolve_rx,
            ..
        } = self;
        tokio::select! {
            biased;
            Some((peer, addrs)) = resolve_rx.recv() => PathEvent::Resolved { peer, addrs },
            net = recv_net(net_changes) => PathEvent::NetChanged(net),
            net = recv_monitor(link_monitor, monitor_retry_at) => PathEvent::NetChanged(net),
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

/// Receives the next [`LocalNet`] change from a live [`LinkMonitor`], or pends forever when absent or
/// closed. Cancellation-safe: preserves both `retry_at` and [`LinkMonitor`]'s debounce deadline.
async fn recv_monitor(monitor: &mut Option<LinkMonitor>, retry_at: &mut Option<Instant>) -> LocalNet {
    loop {
        if let Some(at) = *retry_at {
            tokio::time::sleep_until(at).await;
            *retry_at = None;
        }
        let Some(active) = monitor.as_mut() else {
            return std::future::pending().await;
        };
        match active.next_change().await {
            Ok(Some(net)) => return net,
            Ok(None) => {
                tracing::warn!("rtnetlink link monitor stream closed");
                *monitor = None;
            }
            Err(error) => {
                tracing::warn!(
                    error = %chain(&error),
                    "rtnetlink link monitor read failed; retrying"
                );
                *retry_at = Some(Instant::now() + MONITOR_RETRY_DELAY);
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_pin_driver<T: PinDriver>() {}

    #[tokio::test]
    async fn netlink_pin_driver_ignores_empty_batches_and_linux_host_implements_pin_driver() {
        assert_pin_driver::<NetlinkPinDriver>();
        assert_pin_driver::<LinuxHost>();
        let mut driver = NetlinkPinDriver::new();
        let peer = NodeId::new(2).unwrap();
        driver.pin(peer, &[], PIN_TTL).await.unwrap();
        driver.unpin(peer, &[]).await.unwrap();
        assert!(driver.handle.is_none(), "empty batches do not open netlink");
    }
}
