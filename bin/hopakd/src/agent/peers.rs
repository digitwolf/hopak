//! The agent's side of gossip and peer sync (DESIGN.md sections 4.3, 4.6, 10.3 and 13.4; decision-log rows
//! 129 to 131): the in-band socket and the sync listener on the app address, the `Head`s that
//! `hopak_core::gossip` asks for, and the sync sessions it starts or a peer opens.
//!
//! - **Binding.** In the daemon both sockets are bound to `hpk0` once an apply left the netmap there, and
//!   again when `hpk0`'s index in the agent's network namespace, the app address or the roster's
//!   `sync_port` changes; an address that is not on `hpk0` yet is tried again after 2 s, and a port another
//!   socket holds is reported with its holder and tried again at each rebuild (ISSUES #65). An agent given a
//!   transport ([`Agent::with_peer_net`]) binds once it holds a netmap, to no device; any other agent without
//!   devices binds nothing.
//! - **Liveness.** Every 10 s, and after every rebuild, the agent reads the handshake ages of `hpk0`'s peers:
//!   a member with full access whose session is younger than 180 s is live (section 6.6). Without devices
//!   every such member counts as live.
//! - **Datagrams.** One is taken only from the app address of a member with full access and port 8766
//!   (section 13.4); any other is counted as ignored. One that does not decode is counted as rejected, and a
//!   type other than `Head` as unhandled: `Probe` and the rest wait for the path manager.
//! - **Sessions.** One outbound session per peer, when the gossip asks; inbound, one per peer, the newest
//!   ending the one before, from member peers alone, at most [`MAX_INBOUND`] at once. What a session brings
//!   enters through [`Agent::take`] with the peer as its origin, as an `Update` from the coordinator does.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use hopak_core::control::{ClientConfig, Form, Published, ServerConfig};
use hopak_core::gossip::{Gossip, GossipIn, GossipOut, PeerView, SESSION_LIMIT};
use hopak_core::{Access, DeviceId, PeerKind, PeerStats};
use hopak_proto::inband::{self, InBand, MAX_DATAGRAM_LEN};
use hopak_proto::{NodeId, NodeRecord, Ula, WallTime, WgPublicKey, chain, wire};
use hopak_trust::{Signed, TrustState};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{Agent, Hpk0, Origin, RETRY_AFTER_FAILURE};
use crate::control::{Connector, mono};
use crate::defense::DefenseBackend;
use crate::error::SyncError;
use crate::handover::{self, Holder};
use crate::path::PinDriver;
use crate::peer_sync::{self, Channel, Dir, SessionKey, Signer, Signers, SyncEvent, Taken};
use crate::peers::{self as transport, InBandSocket, PeerNet, SyncListener, SyncTarget};
use crate::record;
use crate::status::{GossipCounters, GossipPeerView, GossipView, LastSync, PeerLog};

/// How often the agent reads which sessions are live while its in-band socket is bound.
pub(crate) const LIVENESS_INTERVAL: Duration = Duration::from_secs(10);
/// The most inbound sync sessions at once, as the coordinator's established control streams (row 107).
pub(crate) const MAX_INBOUND: usize = 128;
/// The queue from the session tasks to the driver; a task waits while it is full.
const EVENT_QUEUE: usize = 64;

/// When the agent binds its peer sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerMode {
    /// On `hpk0`, once an apply left the netmap there; never without devices. The daemon's.
    Devices,
    /// Once the agent holds a netmap, to no device: a transport a test or the simulator gave.
    Given,
}

/// Where the peer sockets are bound: they are bound again when any of it changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Binding {
    app: Ipv6Addr,
    sync_port: u16,
    device: Option<&'static str>,
    /// `hpk0`'s interface index: a socket bound to a device that was deleted and created again hears
    /// nothing.
    ifindex: Option<u32>,
}

/// One session task, as the driver keeps it.
#[derive(Debug)]
struct Running {
    id: u64,
    task: JoinHandle<()>,
    established: bool,
    rosters: usize,
    records: usize,
    refused: usize,
    /// Whose objects changed the state in the session, for its repeats.
    signers: Signers,
}

/// What happened on the peer transports, for the driver loop.
pub(crate) enum PeerEvent<S> {
    /// A datagram arrived on the in-band socket, or reading failed.
    Datagram(io::Result<(usize, SocketAddrV6)>),
    /// The sync listener accepted a stream, or accepting failed.
    Accepted(io::Result<(S, SocketAddrV6)>),
    /// A session task said something.
    Sync(SyncEvent),
}

/// The agent's peer transports, its gossip and its sync sessions.
pub(crate) struct PeerState<P: PeerNet> {
    net: P,
    mode: PeerMode,
    binding: Option<Binding>,
    in_band: Option<(P::InBand, SocketAddrV6)>,
    listener: Option<(P::Listener, SocketAddrV6)>,
    in_band_error: Option<String>,
    in_band_holder: Option<String>,
    sync_error: Option<String>,
    sync_holder: Option<String>,
    gossip: Gossip,
    events: mpsc::Sender<SyncEvent>,
    received: mpsc::Receiver<SyncEvent>,
    /// The state the session tasks read, once one ran.
    snapshot: Option<watch::Sender<Arc<TrustState>>>,
    sessions: BTreeMap<(NodeId, Dir), Running>,
    next_id: u64,
    log: BTreeMap<NodeId, PeerLog>,
    counters: GossipCounters,
    /// When the agent started, for `status`: a `Head` received since is one of this run.
    pub(super) since: Option<WallTime>,
    buffer: Box<[u8; MAX_DATAGRAM_LEN + 1]>,
    live_at: Instant,
}

impl<P: PeerNet> fmt::Debug for PeerState<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerState")
            .field("mode", &self.mode)
            .field("binding", &self.binding)
            .field("in_band", &self.in_band.as_ref().map(|(_, at)| at))
            .field("listener", &self.listener.as_ref().map(|(_, at)| at))
            .field("gossip", &self.gossip)
            .field("sessions", &self.sessions)
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

impl<P: PeerNet> PeerState<P> {
    /// Nothing bound yet.
    pub(super) fn new(net: P, mode: PeerMode, now: Instant) -> Self {
        let (events, received) = mpsc::channel(EVENT_QUEUE);
        Self {
            net,
            mode,
            binding: None,
            in_band: None,
            listener: None,
            in_band_error: None,
            in_band_holder: None,
            sync_error: None,
            sync_holder: None,
            gossip: Gossip::new(),
            events,
            received,
            snapshot: None,
            sessions: BTreeMap::new(),
            next_id: 0,
            log: BTreeMap::new(),
            counters: GossipCounters::default(),
            since: None,
            buffer: Box::new([0; MAX_DATAGRAM_LEN + 1]),
            live_at: now,
        }
    }

    /// The next thing that happens on the transports or in a session; never, while nothing is bound and no
    /// session runs. Cancel-safe: a datagram, a connection and an event are taken only when ready. The order
    /// is fixed, so that a run on paused time repeats: a session's event first, since its task waits for the
    /// answer, then a datagram, then a connection.
    pub(super) async fn next_event(&mut self) -> PeerEvent<P::Stream> {
        let Self {
            in_band,
            listener,
            received,
            buffer,
            ..
        } = self;
        tokio::select! {
            biased;
            Some(event) = received.recv() => PeerEvent::Sync(event),
            datagram = recv(in_band, &mut buffer[..]) => PeerEvent::Datagram(datagram),
            accepted = accept(listener) => PeerEvent::Accepted(accepted),
        }
    }

    /// Ends every session task: the agent stops, or holds no netmap.
    pub(super) fn stop_sessions(&mut self) {
        for (_, running) in std::mem::take(&mut self.sessions) {
            running.task.abort();
        }
    }
}

/// The next datagram of the in-band socket, or never.
async fn recv<S: InBandSocket>(
    socket: &mut Option<(S, SocketAddrV6)>,
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddrV6)> {
    match socket {
        Some((socket, _)) => socket.recv_from(buffer).await,
        None => std::future::pending().await,
    }
}

/// The next connection of the sync listener, or never.
async fn accept<L: SyncListener>(
    listener: &mut Option<(L, SocketAddrV6)>,
) -> io::Result<(L::Stream, SocketAddrV6)> {
    match listener {
        Some((listener, _)) => listener.accept().await,
        None => std::future::pending().await,
    }
}

/// The node of an app address of the mesh `ula`, if it is one.
fn node_of(ula: Ula, addr: Ipv6Addr) -> Option<NodeId> {
    let last = *addr.segments().last()?;
    let node = NodeId::try_from(u32::from(last)).ok()?;
    (ula.app(node) == addr).then_some(node)
}

/// The protocol of a port whose holder is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proto {
    /// The in-band port, from `/proc/net/udp6`, which lists every bound socket.
    Udp,
    /// The sync port, from `/proc/net/tcp6`, which lists listening and connected sockets only.
    Tcp,
}

/// Who holds a port, as `status` and the log say it. For the sync port, [`Holder::Unseen`] says every case
/// it stands for: the kernel's table of TCP sockets lists no listening socket on the port, and the holder is
/// one bound without listening, which the table does not list, or a connected one bound to the port, which
/// it lists in another state; or the holder closed since, or the table could not be read.
fn holder_text(holder: Holder, proto: Proto) -> String {
    match (holder, proto) {
        (Holder::Own, _) => "a socket of the agent's own uid".to_owned(),
        (Holder::Other { uid }, _) => format!("uid {uid}"),
        (Holder::Unseen, Proto::Udp) => "unknown".to_owned(),
        (Holder::Unseen, Proto::Tcp) => UNSEEN_TCP.to_owned(),
    }
}

/// What `status` and the log say of the sync port's holder when the kernel's table shows no listening
/// socket on it ([`Holder::Unseen`]).
const UNSEEN_TCP: &str = "no listening socket in the kernel's table: one bound without listening, a \
                          connected one bound to the port, one closed since, or the table could not be read";

impl<C: Connector, P: PeerNet, D: PinDriver, F: DefenseBackend> Agent<C, P, D, F> {
    // ----- binding -----

    /// After every rebuild: binds or rebinds the peer sockets as the netmap and the devices now say, and
    /// tells the gossip which peers are live. An agent that binds nothing does nothing here.
    pub(super) async fn peers_after_rebuild(&mut self) {
        let wanted = self.peer_binding();
        if wanted != self.peers.binding {
            if self.peers.binding.is_some() {
                self.close_peers();
            }
            self.peers.binding = wanted;
        }
        let Some(binding) = wanted else {
            return;
        };
        self.bind_peers(binding).await;
        if self.peers.in_band.is_some() {
            self.feed_liveness().await;
        }
    }

    /// Where the peer sockets belong now, if anywhere.
    fn peer_binding(&self) -> Option<Binding> {
        let mut binding = self.peer_address()?;
        if let Some(device) = binding.device {
            binding.ifindex = transport::interface_index(device);
        }
        Some(binding)
    }

    /// The address, the port and the device of [`Self::peer_binding`], without `hpk0`'s index.
    fn peer_address(&self) -> Option<Binding> {
        let anchor = self.anchor.as_ref()?;
        let sync_port = self.state.as_ref()?.roster()?.object().params().sync_port();
        self.netmap.as_ref()?;
        let app = Ula::from_mesh_id(&anchor.mesh).app(anchor.node);
        let device = match self.peers.mode {
            PeerMode::Given => None,
            PeerMode::Devices => {
                let held = matches!(self.hpk0, Hpk0::Netmap { .. });
                if self.devices.is_none() || self.apply_error.is_some() || !held {
                    return None;
                }
                Some(DeviceId::Mesh.interface())
            }
        };
        Some(Binding {
            app,
            sync_port,
            device,
            ifindex: None,
        })
    }

    /// Binds what is not bound yet at `binding`.
    async fn bind_peers(&mut self, binding: Binding) {
        let now = Instant::now();
        if self.peers.in_band.is_none() {
            let at = SocketAddrV6::new(binding.app, inband::PORT, 0, 0);
            match self.peers.net.bind_in_band(at, binding.device) {
                Ok(socket) => {
                    tracing::info!(%at, "in-band socket bound");
                    self.peers.in_band = Some((socket, at));
                    self.peers.in_band_error = None;
                    self.peers.in_band_holder = None;
                    self.peers.live_at = now;
                }
                Err(error) => {
                    let text = chain(&error).to_string();
                    let holder = match (error.kind(), self.peers.mode) {
                        (io::ErrorKind::AddrInUse, PeerMode::Devices) => {
                            Some(holder_text(transport::udp_holder_of(at).await, Proto::Udp))
                        }
                        _ => None,
                    };
                    if self.peers.in_band_error.as_deref() != Some(text.as_str()) {
                        match &holder {
                            // Without the socket this node sends no `Head` and takes none, so it learns of
                            // no newer roster by gossip (ISSUES #65).
                            Some(holder) => tracing::error!(
                                %at,
                                error = text,
                                holder,
                                "in-band socket not bound: no gossip on this node; tried again at each \
                                 rebuild"
                            ),
                            None => {
                                tracing::warn!(%at, error = text, "in-band socket not bound; tried again");
                            }
                        }
                    }
                    if error.kind() == io::ErrorKind::AddrNotAvailable {
                        self.rebuild_at = self.rebuild_at.min(now + RETRY_AFTER_FAILURE);
                    }
                    self.peers.in_band_error = Some(text);
                    self.peers.in_band_holder = holder;
                }
            }
        }
        if self.peers.listener.is_none() {
            let at = SocketAddrV6::new(binding.app, binding.sync_port, 0, 0);
            match self.peers.net.listen_sync(at, binding.device) {
                Ok(listener) => {
                    tracing::info!(%at, "sync listener bound");
                    self.peers.listener = Some((listener, at));
                    self.peers.sync_error = None;
                    self.peers.sync_holder = None;
                }
                Err(error) => {
                    let text = chain(&error).to_string();
                    let holder = match (error.kind(), self.peers.mode) {
                        (io::ErrorKind::AddrInUse, PeerMode::Devices) => {
                            Some(holder_text(handover::holder_of(at).await, Proto::Tcp))
                        }
                        _ => None,
                    };
                    if self.peers.sync_error.as_deref() != Some(text.as_str()) {
                        tracing::error!(
                            %at,
                            error = text,
                            holder = holder.as_deref().unwrap_or("-"),
                            "sync listener not bound: peers cannot sync from this node; tried again at each \
                             rebuild"
                        );
                    }
                    if error.kind() == io::ErrorKind::AddrNotAvailable {
                        self.rebuild_at = self.rebuild_at.min(now + RETRY_AFTER_FAILURE);
                    }
                    self.peers.sync_error = Some(text);
                    self.peers.sync_holder = holder;
                }
            }
        }
    }

    /// Closes the peer sockets and every session: the netmap or the device they were bound for is gone.
    /// What a failed bind left for `status`, its error and the port's holder, goes too: it is about an
    /// address the agent no longer binds, and the next bind reports afresh.
    fn close_peers(&mut self) {
        if self.peers.in_band.take().is_some() | self.peers.listener.take().is_some() {
            tracing::info!("in-band socket and sync listener closed");
        }
        self.peers.in_band_error = None;
        self.peers.in_band_holder = None;
        self.peers.sync_error = None;
        self.peers.sync_holder = None;
        self.peers.stop_sessions();
        let state = self.state.as_ref();
        if let Some(state) = state {
            let now = mono(self.origin, Instant::now());
            // No peer is listed: the gossip forgets them all, and asks for nothing.
            let _ = self.peers.gossip.step(now, GossipIn::Peers(&[]), state);
        }
    }

    // ----- liveness and the gossip -----

    /// Reads which sessions are live and hands the gossip the list; peers that are no member peers any more
    /// lose their sessions and their log.
    async fn feed_liveness(&mut self) {
        self.peers.live_at = Instant::now() + LIVENESS_INTERVAL;
        let Some(netmap) = self.netmap.clone() else {
            return;
        };
        let full: Vec<(NodeId, WgPublicKey)> = netmap
            .mesh()
            .peers()
            .iter()
            .filter_map(|peer| match peer.kind() {
                PeerKind::Member(member) if member.access() == Access::Full => {
                    Some((peer.node(), peer.key()))
                }
                PeerKind::Member(_) | PeerKind::Spoke(_) | PeerKind::Invite => None,
            })
            .collect();
        let handshakes: Option<Vec<PeerStats>> = match (self.peers.mode, self.devices.as_mut()) {
            (PeerMode::Devices, Some(devices)) => match devices.mesh_stats().await {
                Ok(stats) => Some(stats),
                Err(error) => {
                    tracing::debug!(error = %chain(&error), "hpk0 not read; the sessions stay as they were");
                    return;
                }
            },
            (PeerMode::Devices, None) | (PeerMode::Given, _) => None,
        };
        if let Some(stats) = &handshakes {
            let mesh_port = self.active_mesh_port();
            self.defense_observe_stats(DeviceId::Mesh, mesh_port, stats).await;
        }
        let views: Vec<PeerView> = full
            .iter()
            .map(|(node, key)| PeerView {
                node: *node,
                live: handshakes.as_ref().is_none_or(|stats| {
                    stats
                        .iter()
                        .find(|stats| stats.key == *key)
                        .and_then(|stats| stats.handshake_age)
                        .is_some_and(|age| age < SESSION_LIMIT)
                }),
            })
            .collect();
        // Sessions and logs of nodes that are no member peers any more go.
        let members: Vec<NodeId> = netmap
            .mesh()
            .peers()
            .iter()
            .filter(|peer| matches!(peer.kind(), PeerKind::Member(_)))
            .map(hopak_core::Peer::node)
            .collect();
        self.peers.sessions.retain(|(node, _), running| {
            let keep = members.contains(node);
            if !keep {
                running.task.abort();
            }
            keep
        });
        self.peers.log.retain(|node, _| members.contains(node));
        let Some(state) = self.state.as_ref() else {
            return;
        };
        let now = mono(self.origin, Instant::now());
        let outs = self.peers.gossip.step(now, GossipIn::Peers(&views), state);
        self.run_gossip(outs);
    }

    /// After a change of the state: the session tasks see it, and the gossip sends a new head at once. A
    /// snapshot is taken only while a session runs; a new session takes its own ([`Self::channel`]).
    pub(super) fn peers_changed(&mut self) {
        if let (Some(sender), Some(state)) = (&self.peers.snapshot, &self.state)
            && sender.receiver_count() > 0
        {
            sender.send_replace(Arc::new(state.clone()));
        }
        if self.peers.in_band.is_none() {
            return;
        }
        let Some(state) = self.state.as_ref() else {
            return;
        };
        let now = mono(self.origin, Instant::now());
        let outs = self.peers.gossip.step(now, GossipIn::StateChanged, state);
        self.run_gossip(outs);
    }

    /// When the loop must wake for the gossip: the next liveness read or the gossip's deadline, while the
    /// in-band socket is bound.
    pub(super) fn peers_wake(&self) -> Option<Instant> {
        self.peers.in_band.as_ref()?;
        let gossip = self
            .peers
            .gossip
            .next_deadline()
            .and_then(|at| self.origin.checked_add(at.since_origin()));
        Some(
            gossip
                .map(|at| at.min(self.peers.live_at))
                .unwrap_or(self.peers.live_at),
        )
    }

    /// What is due at `now`: a liveness read, and the gossip's periodic heads and waiting syncs.
    pub(super) async fn peers_timer(&mut self, now: Instant) {
        if self.peers.in_band.is_none() {
            return;
        }
        if now >= self.peers.live_at {
            self.feed_liveness().await;
        }
        let due = self.peers_wake().is_some_and(|at| at <= now);
        if due && let Some(state) = self.state.as_ref() {
            let at = mono(self.origin, now);
            let outs = self.peers.gossip.step(at, GossipIn::Tick, state);
            self.run_gossip(outs);
        }
    }

    /// Executes what the gossip asked for, in order.
    fn run_gossip(&mut self, outs: Vec<GossipOut>) {
        for out in outs {
            match out {
                GossipOut::SendInBand { to, msg } => self.send_in_band(to, &msg),
                GossipOut::Sync { peer } => self.spawn_client(peer),
            }
        }
    }

    /// Sends one datagram to `to`'s app address and port 8766.
    pub(super) fn send_in_band(&mut self, to: NodeId, msg: &InBand) {
        let (Some(anchor), Some((socket, _))) = (self.anchor.as_ref(), self.peers.in_band.as_ref()) else {
            return;
        };
        let mut datagram = Vec::new();
        if let Err(error) = inband::encode(msg, &mut datagram) {
            tracing::error!(error = %chain(&error), "in-band datagram not encoded");
            return;
        }
        let at = SocketAddrV6::new(Ula::from_mesh_id(&anchor.mesh).app(to), inband::PORT, 0, 0);
        match socket.send_to(&datagram, at) {
            Ok(()) => {
                if let InBand::Head { serial, .. } = msg {
                    self.peers.counters.heads_sent = self.peers.counters.heads_sent.saturating_add(1);
                    let now = self.wall.now();
                    self.peers.log.entry(to).or_default().head_sent = Some((now, *serial));
                } else {
                    self.peers.counters.path_sent = self.peers.counters.path_sent.saturating_add(1);
                }
                tracing::debug!(peer = %to, kind = ?msg.kind(), "in-band datagram sent");
            }
            Err(error) => {
                self.peers.counters.send_errors = self.peers.counters.send_errors.saturating_add(1);
                tracing::debug!(peer = %to, error = %chain(&error), "in-band datagram not sent");
            }
        }
    }

    // ----- events -----

    /// What happened on the peer transports or in a session.
    pub(super) async fn on_peer(&mut self, event: PeerEvent<P::Stream>) {
        match event {
            PeerEvent::Datagram(Ok((len, from))) => self.on_datagram(len, from).await,
            PeerEvent::Datagram(Err(error)) => {
                tracing::warn!(error = %chain(&error), "in-band socket failed; bound again");
                self.peers.in_band = None;
                self.peers.in_band_error = Some(chain(&error).to_string());
                self.rebuild_at = self.rebuild_at.min(Instant::now() + RETRY_AFTER_FAILURE);
            }
            PeerEvent::Accepted(Ok((stream, from))) => self.on_accepted(stream, from),
            PeerEvent::Accepted(Err(error)) => {
                // A connection that failed before it was accepted is the peer's business; the listener
                // goes on.
                tracing::debug!(error = %chain(&error), "sync connection not accepted");
            }
            PeerEvent::Sync(event) => self.on_sync(event).await,
        }
    }

    /// A datagram on the in-band socket (DESIGN.md sections 6.3 and 13.4): `Head` goes to the gossip,
    /// while `Probe`, `ProbeAck`, `PathOffer`, `PathAnswer`, `Commit`, and `CommitAck` drive the path
    /// manager.
    async fn on_datagram(&mut self, len: usize, from: SocketAddrV6) {
        let peer = self.full_member_at(*from.ip());
        let counters = &mut self.peers.counters;
        counters.datagrams_in = counters.datagrams_in.saturating_add(1);
        let Some(node) = peer.filter(|_| from.port() == inband::PORT) else {
            counters.ignored = counters.ignored.saturating_add(1);
            return;
        };
        let datagram = self.peers.buffer.get(..len).unwrap_or_default();
        let msg = match inband::decode(datagram) {
            Ok(msg) => msg,
            Err(error) => {
                counters.rejected = counters.rejected.saturating_add(1);
                tracing::debug!(peer = %node, error = %chain(&error), "in-band datagram rejected");
                return;
            }
        };
        match msg {
            InBand::Head {
                serial, roster_hash, ..
            } => {
                let now = self.wall.now();
                self.peers.log.entry(node).or_default().head_received = Some((now, serial, roster_hash));
                tracing::debug!(peer = %node, serial = serial.get(), "head received");
                let Some(state) = self.state.as_ref() else {
                    return;
                };
                let at = mono(self.origin, Instant::now());
                let outs = self.peers.gossip.step(
                    at,
                    GossipIn::InBand {
                        from: node,
                        msg: &msg,
                    },
                    state,
                );
                self.run_gossip(outs);
            }
            InBand::Probe { .. }
            | InBand::ProbeAck { .. }
            | InBand::PathOffer { .. }
            | InBand::PathAnswer { .. }
            | InBand::Commit { .. }
            | InBand::CommitAck { .. } => {
                self.peers.counters.path_in = self.peers.counters.path_in.saturating_add(1);
                tracing::debug!(peer = %node, kind = ?msg.kind(), "path in-band datagram received");
                self.path_on_in_band(node, msg).await;
            }
        }
    }

    /// The member with full access whose app address is `addr`: the one source of in-band datagrams.
    fn full_member_at(&self, addr: Ipv6Addr) -> Option<NodeId> {
        self.member_at(addr)
            .filter(|(_, access)| *access == Access::Full)
            .map(|(node, _)| node)
    }

    /// The member peer whose app address is `addr`, with its access.
    fn member_at(&self, addr: Ipv6Addr) -> Option<(NodeId, Access)> {
        let anchor = self.anchor.as_ref()?;
        let node = node_of(Ula::from_mesh_id(&anchor.mesh), addr)?;
        match self.netmap.as_ref()?.mesh().peer_of(node)?.kind() {
            PeerKind::Member(member) => Some((node, member.access())),
            PeerKind::Spoke(_) | PeerKind::Invite => None,
        }
    }

    /// A stream a peer opened to the sync port: served when it comes from a member peer's app address.
    fn on_accepted(&mut self, stream: P::Stream, from: SocketAddrV6) {
        let Some((peer, _)) = self.member_at(*from.ip()) else {
            self.peers.counters.streams_refused = self.peers.counters.streams_refused.saturating_add(1);
            tracing::debug!(%from, "sync stream from no member peer closed");
            return;
        };
        let inbound = self
            .peers
            .sessions
            .keys()
            .filter(|(_, dir)| *dir == Dir::In)
            .count();
        let replaces = self.peers.sessions.remove(&(peer, Dir::In));
        if let Some(older) = &replaces {
            older.task.abort();
            tracing::debug!(%peer, "a newer sync stream of the peer replaces its older one");
        } else if inbound >= MAX_INBOUND {
            self.peers.counters.streams_refused = self.peers.counters.streams_refused.saturating_add(1);
            tracing::warn!(%peer, "sync stream closed: {MAX_INBOUND} sessions run");
            return;
        }
        let Some(anchor) = self.anchor.as_ref() else {
            return;
        };
        let config = ServerConfig {
            mesh: anchor.mesh,
            me: anchor.node,
            cap: record::CAP,
            peer,
        };
        let Some(channel) = self.channel(peer, Dir::In) else {
            return;
        };
        let key = channel.key;
        let task = tokio::spawn(peer_sync::server(channel, stream, config));
        self.peers.log.entry(peer).or_default().syncs_in += 1;
        self.peers.sessions.insert((peer, Dir::In), running(key.id, task));
        tracing::debug!(%peer, "sync stream accepted");
    }

    /// Opens a sync stream to `peer`, as the gossip asked.
    fn spawn_client(&mut self, peer: NodeId) {
        let (Some((mesh, node)), Some(binding)) =
            (self.anchor.as_ref().map(|a| (a.mesh, a.node)), self.peers.binding)
        else {
            self.sync_ended_now(peer, false);
            return;
        };
        if let Some(older) = self.peers.sessions.remove(&(peer, Dir::Out)) {
            older.task.abort();
        }
        let ula = Ula::from_mesh_id(&mesh);
        let destination = SocketAddrV6::new(ula.app(peer), binding.sync_port, 0, 0);
        let target = SyncTarget::new(peer, binding.app, destination, binding.device);
        let config = ClientConfig {
            mesh,
            node,
            cap: record::CAP,
            form: Form::Unauthenticated,
        };
        let Some(channel) = self.channel(peer, Dir::Out) else {
            self.sync_ended_now(peer, false);
            return;
        };
        let key = channel.key;
        let connecting = self.peers.net.connect_sync(&target);
        let task = tokio::spawn(peer_sync::client(channel, connecting, config));
        self.peers.log.entry(peer).or_default().syncs_out += 1;
        self.peers
            .sessions
            .insert((peer, Dir::Out), running(key.id, task));
        tracing::info!(%peer, address = %destination, "syncing with a peer");
    }

    /// Tells the gossip that a sync it asked for ended, and whether its stream `opened`: `false` for one
    /// that could not start, or whose connection was refused or timed out.
    fn sync_ended_now(&mut self, peer: NodeId, opened: bool) {
        if let Some(state) = self.state.as_ref() {
            let now = mono(self.origin, Instant::now());
            let outs = self
                .peers
                .gossip
                .step(now, GossipIn::SyncEnded { peer, opened }, state);
            self.run_gossip(outs);
        }
    }

    /// The channel of a new session: its key, and a snapshot of the state as it is now.
    fn channel(&mut self, peer: NodeId, dir: Dir) -> Option<Channel> {
        let state = Arc::new(self.state.as_ref()?.clone());
        let receiver = if let Some(sender) = &self.peers.snapshot {
            sender.send_replace(state);
            sender.subscribe()
        } else {
            let (sender, receiver) = watch::channel(state);
            self.peers.snapshot = Some(sender);
            receiver
        };
        self.peers.next_id = self.peers.next_id.wrapping_add(1);
        Some(Channel {
            key: SessionKey {
                peer,
                dir,
                id: self.peers.next_id,
            },
            events: self.peers.events.clone(),
            state: receiver,
            origin: self.origin,
        })
    }

    /// What a session task said.
    async fn on_sync(&mut self, event: SyncEvent) {
        match event {
            SyncEvent::Established(key) => {
                if let Some(running) = self.current(key) {
                    running.established = true;
                }
                tracing::debug!(peer = %key.peer, dir = key.dir.as_str(), "sync session established");
            }
            SyncEvent::Batch { key, batch, reply } => {
                let logged = self.current(key).map(|running| running.refused).unwrap_or(0);
                let origin = Origin::Peer { node: key.peer };
                let (taken, signers) = self.take_signed(batch, origin, logged).await;
                let taken = self.count(key, taken, signers);
                if reply.send(taken).is_err() {
                    tracing::debug!(peer = %key.peer, "the sync session ended before its answer");
                }
            }
            SyncEvent::Record { key, record, reply } => {
                let logged = self.current(key).map(|running| running.refused).unwrap_or(0);
                let (published, taken, signer) = self.take_peer_record(record, key.peer, logged).await;
                let taken = self.count(key, taken, signer);
                if reply.send((published, taken)).is_err() {
                    tracing::debug!(peer = %key.peer, "the sync session ended before its answer");
                }
            }
            SyncEvent::Ended { key, error } => self.sync_ended(key, error),
        }
    }

    /// The session of `key`, if it is the one that runs for its peer and direction.
    fn current(&mut self, key: SessionKey) -> Option<&mut Running> {
        self.peers
            .sessions
            .get_mut(&(key.peer, key.dir))
            .filter(|running| running.id == key.id)
    }

    /// Adds what a session brought to its count, with `signers`, those of the objects that changed the
    /// state, and returns `taken` with the repeats among them.
    fn count(
        &mut self,
        key: SessionKey,
        mut taken: Taken,
        signers: impl IntoIterator<Item = Signer>,
    ) -> Taken {
        if let Some(running) = self.current(key) {
            taken.repeated = running.signers.note(signers);
            running.rosters = running.rosters.saturating_add(taken.rosters);
            running.records = running.records.saturating_add(taken.records);
            running.refused = running.refused.saturating_add(taken.refused);
        }
        taken
    }

    /// A session ended: its log entry says how, and the gossip learns that its sync is over.
    fn sync_ended(&mut self, key: SessionKey, error: Option<SyncError>) {
        let Some(running) = self.peers.sessions.remove(&(key.peer, key.dir)) else {
            return;
        };
        if running.id != key.id {
            // An older session of the peer ended after a newer one replaced it.
            self.peers.sessions.insert((key.peer, key.dir), running);
            return;
        }
        // Nothing was read from a stream that never opened (row 129).
        let opened = !matches!(
            error,
            Some(SyncError::Connect { .. } | SyncError::ConnectTimedOut { .. })
        );
        let error = error.map(|error| chain(&error).to_string());
        let (peer, dir) = (key.peer, key.dir);
        match &error {
            None => tracing::info!(
                %peer,
                dir = dir.as_str(),
                rosters = running.rosters,
                records = running.records,
                refused = running.refused,
                "sync session done"
            ),
            Some(error) => tracing::info!(
                %peer,
                dir = dir.as_str(),
                rosters = running.rosters,
                records = running.records,
                refused = running.refused,
                established = running.established,
                error,
                "sync session ended"
            ),
        }
        let at = self.wall.now();
        self.peers.log.entry(peer).or_default().last_sync = Some(LastSync {
            at,
            dir: dir.as_str(),
            rosters: running.rosters,
            records: running.records,
            refused: running.refused,
            error,
        });
        if dir == Dir::Out {
            self.sync_ended_now(peer, opened);
        }
    }

    /// A peer's own record from a `PublishRecord` (decision-log row 102): applied as any record, and
    /// answered with `Ack` naming it once held, or `Notice` code 0 with the refusal. The signer comes back
    /// when the record changed the state.
    async fn take_peer_record(
        &mut self,
        record: wire::Signed,
        peer: NodeId,
        logged: usize,
    ) -> (Published, Taken, Option<Signer>) {
        let sig = record.sig.clone();
        let mut taken = Taken::default();
        let origin = Origin::Peer { node: peer };
        let refused = |text: String| Published::Refused { text };
        if !self.cache.is_accepting() {
            return (
                refused("the cache could not be read: this agent accepts nothing".into()),
                taken,
                None,
            );
        }
        let Some(state) = self.state.as_mut() else {
            return (refused("this agent has no mesh".into()), taken, None);
        };
        let applied = Signed::<NodeRecord>::from_wire(record)
            .map_err(|error| chain(&error).to_string())
            .and_then(|signed| {
                let key_id = signed.key_id();
                state
                    .apply_record(signed)
                    .map(|applied| (applied, key_id))
                    .map_err(|error| chain(&error).to_string())
            });
        match applied {
            Ok((applied, key_id)) => {
                let signer = applied.changed().map(|change| Signer::Record(change.node));
                taken.changed = signer.is_some();
                taken.records = usize::from(taken.changed);
                // The one held record that can be this one: that of the member whose identity key signed it,
                // looked up as the rules looked it up; they checked that the record is about its node.
                let held = state
                    .roster()
                    .and_then(|roster| roster.object().member_by_key_id(key_id))
                    .and_then(|member| state.record(member.node_id()))
                    .filter(|held| held.to_wire().sig == sig);
                let published = held.map_or_else(
                    || refused("the record is held out of force".into()),
                    |held| Published::Held {
                        node: held.object().node_id(),
                        seq: held.object().seq(),
                    },
                );
                if taken.changed {
                    tracing::info!(from = origin.source(), %peer, "node record taken");
                    self.after_change().await;
                }
                (published, taken, signer)
            }
            Err(text) => {
                taken.refused = 1;
                self.refused_by(origin, 1);
                super::log_refusal(origin, "record", &text, logged == 0);
                (refused(text), taken, None)
            }
        }
    }

    // ----- status -----

    /// What `status` shows of the gossip and the sync sessions.
    pub(super) fn gossip_view(&self) -> GossipView<'_> {
        let peers = self
            .peers
            .gossip
            .peers()
            .map(|(node, gossip)| {
                let log = self.peers.log.get(&node);
                GossipPeerView {
                    node,
                    live: gossip.live(),
                    syncing: gossip.syncing(),
                    failures: gossip.failures(),
                    claim: gossip.claim().map(|claim| claim.serial),
                    log,
                }
            })
            .collect();
        let sessions = |dir| self.peers.sessions.keys().filter(|(_, d)| *d == dir).count();
        GossipView {
            in_band: self.peers.in_band.as_ref().map(|(_, at)| *at),
            in_band_error: self.peers.in_band_error.as_deref(),
            in_band_holder: self.peers.in_band_holder.as_deref(),
            sync: self.peers.listener.as_ref().map(|(_, at)| *at),
            sync_error: self.peers.sync_error.as_deref(),
            sync_holder: self.peers.sync_holder.as_deref(),
            since: self.peers.since,
            peers,
            counters: self.peers.counters,
            sessions_in: sessions(Dir::In),
            sessions_out: sessions(Dir::Out),
        }
    }
}

/// A session task the driver keeps.
fn running(id: u64, task: JoinHandle<()>) -> Running {
    Running {
        id,
        task,
        established: false,
        rosters: 0,
        records: 0,
        refused: 0,
        signers: Signers::default(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hopak_proto::{MeshId, RecordSeq, Roles};
    use tokio::io::DuplexStream;

    use super::*;
    use crate::agent::{AgentConfig, AgentFiles, WallClock};
    use crate::cache;
    use crate::control::TcpConnector;
    use crate::record::Ports;
    use crate::state::{LocalAnchor, Random, StateDir};
    use crate::upstream::tests::{
        T0, apply_record, apply_roster, authority, empty, identity, mesh, node, record,
    };

    /// A transport that counts its binds and carries nothing.
    #[derive(Debug, Clone, Default)]
    struct Counting(Arc<AtomicUsize>);

    /// A socket and a listener that never hear anything.
    struct Silent;

    impl InBandSocket for Silent {
        async fn recv_from(&mut self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddrV6)> {
            std::future::pending().await
        }

        fn send_to(&self, _datagram: &[u8], _to: SocketAddrV6) -> io::Result<()> {
            Ok(())
        }
    }

    impl SyncListener for Silent {
        type Stream = DuplexStream;

        async fn accept(&mut self) -> io::Result<(DuplexStream, SocketAddrV6)> {
            std::future::pending().await
        }
    }

    impl PeerNet for Counting {
        type InBand = Silent;
        type Stream = DuplexStream;
        type Listener = Silent;

        fn bind_in_band(&self, _at: SocketAddrV6, _device: Option<&'static str>) -> io::Result<Silent> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(Silent)
        }

        fn listen_sync(&self, _at: SocketAddrV6, _device: Option<&'static str>) -> io::Result<Silent> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(Silent)
        }

        fn connect_sync(
            &self,
            _target: &SyncTarget,
        ) -> impl Future<Output = io::Result<DuplexStream>> + Send + 'static {
            std::future::ready(Err(io::ErrorKind::ConnectionRefused.into()))
        }
    }

    /// A transport whose two ports another socket holds.
    #[derive(Debug, Clone, Copy)]
    struct Held;

    impl PeerNet for Held {
        type InBand = Silent;
        type Stream = DuplexStream;
        type Listener = Silent;

        fn bind_in_band(&self, _at: SocketAddrV6, _device: Option<&'static str>) -> io::Result<Silent> {
            Err(io::ErrorKind::AddrInUse.into())
        }

        fn listen_sync(&self, _at: SocketAddrV6, _device: Option<&'static str>) -> io::Result<Silent> {
            Err(io::ErrorKind::AddrInUse.into())
        }

        fn connect_sync(
            &self,
            _target: &SyncTarget,
        ) -> impl Future<Output = io::Result<DuplexStream>> + Send + 'static {
            std::future::ready(Err(io::ErrorKind::ConnectionRefused.into()))
        }
    }

    /// The hub's state directory: keys from a constant source, its anchor, and a cache of roster 1 with
    /// the hub's and the box's records.
    fn hub_files(dir: &std::path::Path) -> AgentFiles {
        let state = StateDir::new(dir);
        state.ensure().unwrap();
        let anchor = LocalAnchor {
            mesh: mesh(),
            node: node(1),
            authority: authority().public_key(),
        };
        anchor.store(&state).unwrap();
        let mut trust = empty();
        apply_roster(&mut trust, 1, &[(1, Roles::ALL, &[]), (3, Roles::NONE, &[])]);
        apply_record(&mut trust, 1, &[]);
        apply_record(&mut trust, 3, &[]);
        cache::write(&state, &cache::encode(&trust.save()).unwrap()).unwrap();
        AgentFiles::load_with(state, &Random::from_fn(|bytes| bytes.fill(0x11))).unwrap()
    }

    /// The daemon's mode binds nothing without devices, so no test of an agent without devices opens a
    /// socket on this host; a transport of its own binds both sockets once a netmap is built.
    #[tokio::test(start_paused = true)]
    async fn only_an_agent_with_devices_or_a_transport_of_its_own_binds_its_peer_sockets() {
        for (mode, binds) in [(PeerMode::Devices, 0), (PeerMode::Given, 2)] {
            let dir = tempfile::tempdir().unwrap();
            let config = AgentConfig {
                state_dir: dir.path().to_owned(),
                coord_socket: dir.path().join("no-coordinator.sock"),
                ports: Ports::default(),
            };
            let counting = Counting::default();
            let files = hub_files(dir.path());
            let connector = TcpConnector::default();
            let mut agent = Agent::with_parts(files, &config, None, connector, counting.clone(), mode)
                .with_wall_clock(WallClock::from_fn(|| WallTime::from(T0 + 100)));
            agent.reconcile(true).await;
            assert!(agent.netmap.is_some(), "{mode:?}");
            assert_eq!(counting.0.load(Ordering::Relaxed), binds, "{mode:?}");
            // Again: nothing more is bound while nothing changed.
            agent.reconcile(true).await;
            assert_eq!(counting.0.load(Ordering::Relaxed), binds, "{mode:?}");
            assert_eq!(agent.peers_wake().is_some(), binds > 0, "{mode:?}");
        }
    }

    /// A bind that failed because another socket holds the port is in `status` while the agent tries it,
    /// and gone once the agent stops trying: here because the netmap went, as for a node that is no member,
    /// or in the daemon when an apply fails or `hpk0` leaves the netmap.
    #[tokio::test(start_paused = true)]
    async fn a_held_port_leaves_status_once_the_agent_stops_binding_it() {
        let dir = tempfile::tempdir().unwrap();
        let config = AgentConfig {
            state_dir: dir.path().to_owned(),
            coord_socket: dir.path().join("no-coordinator.sock"),
            ports: Ports::default(),
        };
        let files = hub_files(dir.path());
        let connector = TcpConnector::default();
        let mut agent = Agent::with_parts(files, &config, None, connector, Held, PeerMode::Given)
            .with_wall_clock(WallClock::from_fn(|| WallTime::from(T0 + 100)));
        agent.reconcile(true).await;
        let view = agent.gossip_view();
        assert!(view.in_band.is_none() && view.sync.is_none());
        assert!(view.in_band_error.is_some_and(|error| !error.is_empty()));
        assert!(view.sync_error.is_some_and(|error| !error.is_empty()));
        // The holders as the daemon finds them in the kernel's tables (ISSUES #65); this transport has none.
        agent.peers.in_band_holder = Some("uid 1000".to_owned());
        agent.peers.sync_holder = Some("uid 1000".to_owned());

        agent.netmap = None;
        agent.peers_after_rebuild().await;
        let view = agent.gossip_view();
        let left = (
            view.in_band_error,
            view.in_band_holder,
            view.sync_error,
            view.sync_holder,
        );
        assert_eq!(left, (None, None, None, None));
    }

    /// A record a peer publishes that the hub holds already is answered with `Ack` naming the record held for
    /// the member that signed it, whichever node that is, and changes nothing; one signed by a key no member
    /// holds is refused.
    #[tokio::test(start_paused = true)]
    async fn a_published_record_is_answered_with_the_record_held_for_its_signer() {
        let dir = tempfile::tempdir().unwrap();
        let config = AgentConfig {
            state_dir: dir.path().to_owned(),
            coord_socket: dir.path().join("no-coordinator.sock"),
            ports: Ports::default(),
        };
        let files = hub_files(dir.path());
        let connector = TcpConnector::default();
        let mut agent = Agent::with_parts(
            files,
            &config,
            None,
            connector,
            Counting::default(),
            PeerMode::Given,
        )
        .with_wall_clock(WallClock::from_fn(|| WallTime::from(T0 + 100)));
        for id in [3, 1] {
            let published = identity(id).sign(&record(id, &[])).into_wire();
            let answer = agent.take_peer_record(published, node(3), 0).await;
            let held = Published::Held {
                node: node(u16::from(id)),
                seq: RecordSeq::from(T0),
            };
            assert_eq!(answer, (held, Taken::default(), None), "node {id}");
        }
        let stranger = identity(9).sign(&record(3, &[])).into_wire();
        let (published, taken, signer) = agent.take_peer_record(stranger, node(3), 0).await;
        assert!(matches!(published, Published::Refused { .. }), "{published:?}");
        assert_eq!((taken.refused, signer), (1, None));
    }

    /// A sync port whose holder is no listening socket in `/proc/net/tcp6` is shown with every case that may
    /// hold it, not as an unknown holder (ISSUES #65).
    #[test]
    fn a_tcp_holder_the_table_shows_no_listener_for_is_named_by_every_case_it_may_be() {
        assert_eq!(
            holder_text(Holder::Unseen, Proto::Tcp),
            "no listening socket in the kernel's table: one bound without listening, a connected one bound \
             to the port, one closed since, or the table could not be read"
        );
        assert_eq!(holder_text(Holder::Unseen, Proto::Udp), "unknown");
        for proto in [Proto::Udp, Proto::Tcp] {
            assert_eq!(holder_text(Holder::Other { uid: 1000 }, proto), "uid 1000");
            assert_eq!(holder_text(Holder::Own, proto), "a socket of the agent's own uid");
        }
    }

    #[test]
    fn an_app_address_names_its_node_and_no_other_address_does() {
        let ula = Ula::from_mesh_id(&MeshId::from_bytes([7; 32]));
        let node = NodeId::try_from(42_u32).unwrap();
        assert_eq!(node_of(ula, ula.app(node)), Some(node));
        let other = Ula::from_mesh_id(&MeshId::from_bytes([8; 32]));
        assert_eq!(node_of(ula, other.app(node)), None, "another mesh");
        assert_eq!(node_of(ula, ula.dns_sentinel()), None, "another subnet");
        let zero = Ipv6Addr::from(u128::from(ula.app(node)) & !0xFFFF);
        assert_eq!(node_of(ula, zero), None, "node 0 is no node");
        assert_eq!(node_of(ula, Ipv6Addr::LOCALHOST), None);
    }
}
