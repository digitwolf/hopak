//! The path manager: per peer, whether traffic goes direct or through a relay, and the in-band exchange
//! that moves a pair from one to the other (DESIGN.md section 6, decision-log rows 101 and 150 to 156).
//!
//! A [`PathManager`] is one value per node, fed [`Event`]s with the monotonic time and answering with
//! [`Action`]s, as the control client and the gossip are. It reads no clock, opens no socket and draws its
//! ids from the [`Seed`] it was made with, so the agent, the iOS engine and the simulator `hopak-sim` run
//! the same code, and one seed of the simulator gives one trace. Its outputs come in the order of the
//! peers' node ids.
//!
//! # What it decides
//!
//! The path of a peer is the endpoint of its entry on the mesh device (section 6.1). WireGuard moves it to
//! the source of every authenticated packet; the path manager writes it in the six cases of section 6.1
//! and nowhere else, and reads it back from every snapshot. Per peer it keeps one [`PathState`]:
//!
//! - a **static** peer (one with a static endpoint: relays, gateways, the coordinator host) is always
//!   direct; its candidates are reselected by `Probe` when the network changes, after a long sleep and
//!   when it goes stale (section 6.6, "Static peers");
//! - a peer **without** a static endpoint, seen from a node that has one, is **passive**: its endpoint is
//!   learned by roaming and never written;
//! - between two nodes without static endpoints the pair starts **relayed**, on the relay handle, and an
//!   active pair runs **probe rounds** (section 6.5) whose upgrade exchange (section 6.4) makes it
//!   **direct** under a pin; a direct path that stops answering becomes **suspect** and returns to the
//!   relay; with no live relay the pair is **unreachable** and the cached candidates are tried in turn.
//!
//! # Driving it
//!
//! The driver rules of section 12.2 apply: the actions of one step are executed in order before the next
//! event is fed in, and at every [`PathManager::next_deadline`] the driver delivers [`Event::Tick`] with a
//! fresh snapshot of the mesh device, every 2 ms during an upgrade's hold. A failed backend operation or
//! in-band send is not reported: the next snapshot and the probe time-outs show it.
//!
//! Before a peer entry is created the driver asks [`PathManager::initial_endpoint`]: the differ leaves the
//! endpoint of a peer without a static address empty, and a relay handle is the path manager's to give
//! (section 6.1, case a).
//!
//! # The upgrade exchange, as built
//!
//! Section 6.4 with the corrections of row 101 and the choices of rows 151 to 153:
//!
//! - an attempt pins the peer, waits [`PIN_SETTLE`], writes `SetEndpointIf{expect: relay handle, endpoint:
//!   candidate}` and sends `Probe{txid, round, step}`; its hold ends once `tx_bytes` advanced and
//!   [`HOLD_MIN`] passed, or at [`HOLD_MAX`]; without a `Commit` it unpins and writes
//!   `SetEndpointIf{expect: candidate, endpoint: relay handle}`;
//! - a responder pins for `T_PIN` the first time a step reaches it and never renews that pin for a later
//!   `Probe` of the step; it answers each with a `Commit` while the pin runs;
//! - a responder whose pin ends without a `CommitAck` unpins, writes the relay handle and sends
//!   `Probe{txid: the prober's txid, round, step: 0}` through the relay, now and once more `T_PIN` later;
//!   the prober that receives it skips that step too.
//!
//! A `Probe` with a step, a `Commit` and a `CommitAck` leave only while the peer is pinned and the endpoint
//! is a real address, and a pin is always lifted before the relay handle is written.

mod config;
mod dynamic;
mod fixed;
mod peer;
mod plan;
mod rng;
mod round;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hopak_proto::{AddressPlan, Candidate, InBand, Ipv6Prefix, NodeId, WgPublicKey};

pub use self::config::{LocalAddr, LocalNet, OwnPath, PathConfig, PathPeer, PathRelay, SiteKey};
pub use self::plan::{MAX_STEPS, Step, plan};

use self::peer::{Kind, PeerPath};
use self::plan::own_candidates;
use self::rng::Rng;
use crate::backend::{PeerOp, PeerStats};
use crate::candidate::sanitise;
use crate::time::{Mono, Seed};

/// The snapshot interval while some peer carries traffic (DESIGN.md section 6.6, `STATS_TICK`).
pub const STATS_TICK_BUSY: Duration = Duration::from_secs(1);
/// The snapshot interval while no peer carries traffic.
pub const STATS_TICK_IDLE: Duration = Duration::from_secs(5);
/// How long a pin is in force before the write it protects (section 6.4).
pub const PIN_SETTLE: Duration = Duration::from_millis(2);
/// How often the hold of an attempt reads the device: the tick the driver delivers.
pub const HOLD_POLL: Duration = Duration::from_millis(2);
/// The shortest hold of an attempt.
pub const HOLD_MIN: Duration = Duration::from_millis(4);
/// The longest hold of an attempt.
pub const HOLD_MAX: Duration = Duration::from_millis(20);
/// The shortest `T_PIN`, the commit window.
pub const T_PIN_MIN: Duration = Duration::from_millis(300);
/// The longest `T_PIN`, and the one a side uses that has measured no round trip through the relay.
pub const T_PIN_MAX: Duration = Duration::from_secs(1);
/// How long an offer waits for its answer before it is sent again (`OFFER_TIMEOUT`).
pub const OFFER_TIMEOUT: Duration = Duration::from_secs(3);
/// How often an offer is sent before the round counts as failed.
pub const OFFER_TRIES: u8 = 3;
/// A node accepts one new offer per peer in this time.
pub const OFFER_PAUSE: Duration = Duration::from_secs(10);
/// The pause before the next round of an active relayed pair after each failure in a row
/// (`ROUND_BACKOFF`); the last value repeats.
pub const ROUND_BACKOFF: [Duration; 4] = [
    Duration::from_secs(30),
    Duration::from_secs(120),
    Duration::from_secs(600),
    Duration::from_secs(3600),
];
/// The pause before the next round after a `Suspect` peer fell back to the relay.
pub const SUSPECT_BACKOFF: Duration = Duration::from_secs(5);
/// How long one step of a round lasts.
pub const STEP_LEN: Duration = Duration::from_millis(1500);
/// When the attempts of a step are made, from the start of the step: the simultaneous open that
/// port-restricted NATs need.
pub const ATTEMPTS: [Duration; 4] = [
    Duration::ZERO,
    Duration::from_millis(300),
    Duration::from_millis(700),
    Duration::from_millis(1100),
];
/// How long a peer may go without `rx` while its `tx` advances by more than a keepalive per snapshot
/// (`TRUST`).
pub const TRUST: Duration = Duration::from_millis(6500);
/// The size of a keepalive: `tx` that advances by no more than this per snapshot is no traffic.
pub const KEEPALIVE_BYTES: u64 = 32;
/// How long a `Suspect` peer is probed before it falls back (`SUSPECT_WAIT`).
pub const SUSPECT_WAIT: Duration = Duration::from_millis(1500);
/// When a `Suspect` peer is probed the second time.
pub const SUSPECT_REPROBE: Duration = Duration::from_millis(500);
/// How long a static peer's candidate is given to answer, with a session (`PROBE_WAIT`).
pub const PROBE_WAIT: Duration = Duration::from_millis(1500);
/// How long a candidate is kept without a session, so that WireGuard's initiations reach it
/// (`HUB_ROTATE`).
pub const HUB_ROTATE: Duration = Duration::from_millis(5500);
/// A relay is live while `rx` from it advanced or a `ProbeAck` arrived within this time (`RELAY_LIVE`).
pub const RELAY_LIVE: Duration = Duration::from_secs(60);
/// A relay in use that has been silent this long is probed.
pub const RELAY_QUIET: Duration = Duration::from_secs(30);
/// A relayed pair that sends without receiving this long moves to the next live relay
/// (`RELAY_FAILOVER`: `TRUST` plus `SUSPECT_WAIT`).
pub const RELAY_FAILOVER: Duration = Duration::from_millis(8000);
/// A relayed pair without a first handshake this long after its handle was written moves on.
pub const FIRST_HANDSHAKE: Duration = Duration::from_millis(5500);
/// A phone's direct path without traffic this long returns to the relay (`IDLE`).
pub const IDLE: Duration = Duration::from_secs(45);
/// How long address and route events are gathered before they are judged (`NET_DEBOUNCE`).
pub const NET_DEBOUNCE: Duration = Duration::from_secs(1);
/// A sleep at least this long is treated as a network change (`WAKE_GAP`).
pub const WAKE_GAP: Duration = Duration::from_secs(10);
/// A reflexive address older than this is refreshed before a round.
pub const REFLEXIVE_AGE: Duration = Duration::from_secs(30);
/// A peer is active while a snapshot within [`ACTIVE_WINDOW`] showed it sending or receiving at least this
/// many bytes per second (row 152).
pub const ACTIVE_RATE: u64 = 1000;
/// How long a peer stays active after the last snapshot that showed [`ACTIVE_RATE`].
pub const ACTIVE_WINDOW: Duration = Duration::from_secs(10);
/// The most direct peers a phone keeps; further offers are declined (section 6.9).
pub const MAX_DIRECT_MOBILE: usize = 4;
/// A handshake older than this leaves no valid session (section 5.7).
pub const SESSION_LIMIT: Duration = Duration::from_secs(180);
/// The persistent keepalive of a direct path between two nodes that are not phones (section 5.7).
pub const DIRECT_KEEPALIVE_S: u16 = crate::netmap::KEEPALIVE_S;
/// An outstanding `Probe` is forgotten after this long.
const PROBE_FORGET: Duration = Duration::from_secs(10);

/// What happened, as the driver tells the path manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The mesh and the node's place in it, from a new netmap ([`PathConfig::from_netmap`]). It replaces
    /// the one before as a whole.
    Peers(PathConfig),
    /// A deadline the path manager named has come, or may have, with a fresh snapshot of the mesh device.
    Tick(Vec<PeerStats>),
    /// A datagram arrived from `from`'s app address and port 8766, decoded. `Head` is the gossip's and is
    /// ignored here.
    InBand {
        /// The peer it came from.
        from: NodeId,
        /// What it said.
        msg: InBand,
    },
    /// The host's network as it is now. Events within [`NET_DEBOUNCE`] are judged together, and only a
    /// value that differs from the one before is a change (section 6.8).
    NetChanged(LocalNet),
    /// The host woke from a sleep of this length, as the sleep-counting clock shows it.
    Wake {
        /// How long the host slept.
        slept: Duration,
    },
    /// What a static peer's names resolved to, after [`Action::Resolve`].
    Resolved {
        /// The peer.
        peer: NodeId,
        /// The addresses, with the port of each name.
        addrs: Vec<SocketAddr>,
    },
}

/// What the driver does, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Write the endpoint of an existing peer ([`PeerOp::SetEndpoint`]).
    SetEndpoint {
        /// The peer.
        peer: NodeId,
        /// Its key on the mesh device.
        key: WgPublicKey,
        /// The endpoint.
        endpoint: SocketAddr,
    },
    /// Write the endpoint only if it is `expect` now ([`PeerOp::SetEndpointIf`]).
    SetEndpointIf {
        /// The peer.
        peer: NodeId,
        /// Its key on the mesh device.
        key: WgPublicKey,
        /// The endpoint the peer must have.
        expect: SocketAddr,
        /// The endpoint to write.
        endpoint: SocketAddr,
    },
    /// Set the persistent keepalive ([`PeerOp::SetKeepalive`]).
    SetKeepalive {
        /// The peer.
        peer: NodeId,
        /// Its key on the mesh device.
        key: WgPublicKey,
        /// The interval in seconds; 0 turns it off.
        keepalive_s: u16,
    },
    /// Hide the relayed path from WireGuard for this peer: drop the nested datagrams from its transport
    /// addresses before the WireGuard socket (section 6.4). It stays until [`Action::Unpin`]; the
    /// driver's dead-man limit (2 s on Linux) is a safety net only.
    Pin {
        /// The peer.
        peer: NodeId,
    },
    /// Lift the pin of a peer.
    Unpin {
        /// The peer.
        peer: NodeId,
    },
    /// Send an in-band datagram to the peer's app address and port 8766.
    SendInBand {
        /// The peer.
        to: NodeId,
        /// The message.
        msg: InBand,
    },
    /// Resolve the names among the peer's static endpoints and feed [`Event::Resolved`].
    Resolve {
        /// The peer.
        peer: NodeId,
    },
}

impl Action {
    /// The backend operation of an action that writes the device, for the driver's `apply`.
    pub fn peer_op(&self) -> Option<PeerOp> {
        match *self {
            Self::SetEndpoint { key, endpoint, .. } => Some(PeerOp::SetEndpoint { key, endpoint }),
            Self::SetEndpointIf {
                key,
                expect,
                endpoint,
                ..
            } => Some(PeerOp::SetEndpointIf {
                key,
                expect,
                endpoint,
            }),
            Self::SetKeepalive { key, keepalive_s, .. } => Some(PeerOp::SetKeepalive { key, keepalive_s }),
            Self::Pin { .. } | Self::Unpin { .. } | Self::SendInBand { .. } | Self::Resolve { .. } => None,
        }
    }
}

/// The path of one peer, for `status` and for tests (DESIGN.md section 6.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathState {
    /// A static peer: always direct, its candidates reselected when needed.
    Static,
    /// A peer without a static endpoint seen from a node with one: its endpoint is learned by roaming.
    Passive,
    /// Through a relay handle.
    Relayed {
        /// The relay.
        via: NodeId,
    },
    /// Through a relay handle while a probe round runs.
    Probing {
        /// The relay.
        via: NodeId,
        /// The round, by its offer id.
        round: u64,
    },
    /// Direct, on a real address.
    Direct,
    /// On a real address that is being asked whether it still works.
    Suspect,
    /// No live relay and no confirmed direct path.
    Unreachable,
}

/// The path manager of one node (see the [module documentation](self)).
#[derive(Debug)]
pub struct PathManager {
    rng: Rng,
    config: Option<PathConfig>,
    local: Option<LocalNet>,
    /// Network events waiting for the debounce, and when it ends.
    pending_net: Option<(Mono, LocalNet)>,
    epoch: u64,
    candidates: Vec<Candidate>,
    relays: Vec<RelayState>,
    peers: BTreeMap<NodeId, PeerPath>,
    keys: BTreeMap<WgPublicKey, NodeId>,
    next_stats: Mono,
    /// A refresh of the reflexive address runs until this time; offers wait for it.
    refreshing: Option<Mono>,
    /// When the last refresh of the reflexive address started.
    last_refresh: Option<Mono>,
    /// The latest time a step was given.
    now: Mono,
}

/// What the path manager knows of one relay.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RelayState {
    node: NodeId,
    key: WgPublicKey,
    prefix: Option<Ipv6Prefix>,
    /// When `rx` from it last advanced or its last `ProbeAck` arrived.
    heard: Option<Mono>,
    /// When it was last probed.
    probed: Option<Mono>,
    /// What it last observed of this node, and when.
    observed: Option<(SocketAddr, Mono)>,
}

impl RelayState {
    fn live(&self, now: Mono) -> bool {
        self.heard.is_some_and(|heard| now.since(heard) < RELAY_LIVE)
    }
}

/// Where the reflexive address stands for an offer (section 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reflexive {
    /// A refresh runs; offers wait for it.
    Refreshing,
    /// Observed, or asked for, within [`REFLEXIVE_AGE`], or there is no relay to ask.
    Fresh,
    /// Older: an offer asks for a refresh first.
    Stale,
}

/// What one step's work on a peer needs from the rest of the manager.
struct Ctx<'a> {
    now: Mono,
    me: NodeId,
    plan: AddressPlan,
    own: &'a OwnPath,
    local: Option<&'a LocalNet>,
    relays: &'a [RelayState],
    candidates: &'a [Candidate],
    epoch: u64,
    /// Whether the reflexive address may go into an offer now.
    reflexive: Reflexive,
    direct_peers: usize,
    rng: &'a mut Rng,
    out: &'a mut Vec<Action>,
    /// Set by a peer that needs a live relay and found none.
    relay_needed: bool,
    /// Set by a peer whose fallback asks for a fresh reflexive address.
    refresh_wanted: bool,
}

impl Ctx<'_> {
    /// Whether the relay is live now.
    fn live(&self, relay: NodeId) -> bool {
        self.relays.iter().any(|r| r.node == relay && r.live(self.now))
    }

    /// The relay whose prefix holds `addr`, if any.
    fn relay_of(&self, addr: SocketAddr) -> Option<NodeId> {
        let IpAddr::V6(ip) = addr.ip() else {
            return None;
        };
        self.relays
            .iter()
            .find(|r| r.prefix.is_some_and(|prefix| prefix.contains(ip)))
            .map(|r| r.node)
    }

    /// Whether `addr` is a real address, not a relay handle or another mesh address.
    fn is_real(&self, addr: Option<SocketAddr>) -> bool {
        addr.is_some_and(|addr| !self.plan.contains(addr.ip().to_canonical()))
    }

    /// The relay a peer's handle goes through: the one WireGuard last roamed it to, if live, else the
    /// first live relay in roster order (section 6.7).
    fn pick_relay(&self, roamed: Option<SocketAddr>) -> Option<NodeId> {
        roamed
            .and_then(|addr| self.relay_of(addr))
            .filter(|relay| self.live(*relay))
            .or_else(|| self.relays.iter().find(|r| r.live(self.now)).map(|r| r.node))
    }

    /// The next live relay after `current` in roster order, wrapping; `None` when no other is live.
    fn next_live(&self, current: NodeId) -> Option<NodeId> {
        let at = self.relays.iter().position(|r| r.node == current)?;
        let count = self.relays.len();
        (1..count)
            .filter_map(|offset| self.relays.get((at + offset) % count))
            .find(|r| r.live(self.now))
            .map(|r| r.node)
    }

    /// The first relay of the roster, live or not.
    fn first_relay(&self) -> Option<NodeId> {
        self.relays.first().map(|r| r.node)
    }

    /// Queues an in-band message.
    fn send(&mut self, to: NodeId, msg: InBand) {
        self.out.push(Action::SendInBand { to, msg });
    }
}

/// The relay handle of a peer through a relay: its transport address in the relay's prefix, at the
/// peer's WireGuard port (section 2.3).
fn handle(plan: AddressPlan, relay: NodeId, peer: NodeId, port: u16) -> Option<SocketAddr> {
    let ip = plan.ula().transport(relay, peer).ok()?;
    Some(SocketAddr::new(IpAddr::V6(ip), port))
}

impl PathManager {
    /// A path manager with no peers yet. `epoch` is the generation of its first candidate set: the
    /// wall-clock second at which the agent started, so that it rises across restarts (section 6.3).
    pub fn new(seed: &Seed, now: Mono, epoch: u64) -> Self {
        Self {
            rng: Rng::new(seed),
            config: None,
            local: None,
            pending_net: None,
            epoch,
            candidates: Vec::new(),
            relays: Vec::new(),
            peers: BTreeMap::new(),
            keys: BTreeMap::new(),
            next_stats: now,
            refreshing: None,
            last_refresh: None,
            now,
        }
    }

    /// The path of a peer, or `None` for a node that is not one.
    pub fn state(&self, peer: NodeId) -> Option<PathState> {
        self.peers.get(&peer).map(PeerPath::state)
    }

    /// Every peer with its path, in the order of their node ids.
    pub fn states(&self) -> impl Iterator<Item = (NodeId, PathState)> + '_ {
        self.peers.iter().map(|(node, peer)| (*node, peer.state()))
    }

    /// Whether a relay is live (section 6.7).
    pub fn relay_live(&self, now: Mono, relay: NodeId) -> bool {
        self.relays.iter().any(|r| r.node == relay && r.live(now))
    }

    /// The candidates this node offers now, and their generation.
    pub fn candidates(&self) -> (u64, &[Candidate]) {
        (self.epoch, &self.candidates)
    }

    /// The active probe round id and sanitised candidates accepted from `peer`, when a dynamic probe
    /// round is running.
    pub fn peer_probe_candidates(&self, peer: NodeId) -> Option<(u64, &[Candidate])> {
        self.peers.get(&peer).and_then(PeerPath::round_peer_candidates)
    }

    /// The endpoint a peer entry is created with (section 6.1, case a): the first static candidate of a
    /// static peer, and for a peer without one the relay handle through the relay a pair would use now,
    /// or through the first relay of the roster before any is live. `None` for a passive peer, whose
    /// endpoint is learned by roaming, and for a node that is not a peer.
    pub fn initial_endpoint(&self, now: Mono, peer: NodeId) -> Option<SocketAddr> {
        let config = self.config.as_ref()?;
        let path = self.peers.get(&peer)?;
        match &path.kind {
            Kind::Fixed(_) => path.base.cfg.statics.first().copied(),
            Kind::Passive => None,
            Kind::Dynamic(_) => {
                let relay = self
                    .relays
                    .iter()
                    .find(|r| r.live(now))
                    .or_else(|| self.relays.first())?;
                handle(config.plan, relay.node, peer, path.base.cfg.wg_port)
            }
        }
    }

    /// The latest time at which the driver delivers [`Event::Tick`]; `None` before the first
    /// [`Event::Peers`].
    pub fn next_deadline(&self) -> Option<Mono> {
        self.config.as_ref()?;
        let peers = self.peers.values().filter_map(|peer| peer.deadline(self.now));
        let net = self.pending_net.as_ref().map(|(at, _)| *at);
        let relays = self
            .relays
            .iter()
            .filter_map(|relay| self.relay_due(self.now, relay));
        peers
            .chain(net)
            .chain(self.refreshing)
            .chain(relays)
            .chain([self.next_stats])
            .min()
    }

    /// Takes one event at `now` and gives what the driver does, in order.
    pub fn step(&mut self, now: Mono, event: Event) -> Vec<Action> {
        let mut out = Vec::new();
        self.now = self.now.max(now);
        match event {
            Event::Peers(config) => self.configure(now, config, &mut out),
            Event::Tick(stats) => self.tick(now, &stats, &mut out),
            Event::InBand { from, msg } => self.in_band(now, from, &msg, &mut out),
            Event::NetChanged(net) => {
                if self.local.is_none() {
                    self.set_local(net);
                } else {
                    self.pending_net = Some((now.saturating_add(NET_DEBOUNCE), net));
                }
            }
            Event::Wake { slept } => self.wake(now, slept, &mut out),
            Event::Resolved { peer, addrs } => self.resolved(now, peer, &addrs, &mut out),
        }
        out
    }

    /// Runs `f` on every peer with a context, then probes relays a peer asked for.
    fn each_peer(
        &mut self,
        now: Mono,
        out: &mut Vec<Action>,
        mut f: impl FnMut(&mut PeerPath, &mut Ctx<'_>),
    ) {
        let Some(config) = self.config.as_ref() else {
            return;
        };
        let direct_peers = self
            .peers
            .values()
            .filter(|peer| peer.state() == PathState::Direct)
            .count();
        let mut ctx = Ctx {
            now,
            me: config.me,
            plan: config.plan,
            own: &config.own,
            local: self.local.as_ref(),
            relays: &self.relays,
            candidates: &self.candidates,
            epoch: self.epoch,
            reflexive: if self.refreshing.is_some() {
                Reflexive::Refreshing
            } else if self.reflexive_fresh(now) {
                Reflexive::Fresh
            } else {
                Reflexive::Stale
            },
            direct_peers,
            rng: &mut self.rng,
            out,
            relay_needed: false,
            refresh_wanted: false,
        };
        for peer in self.peers.values_mut() {
            f(peer, &mut ctx);
        }
        let (needed, refresh) = (ctx.relay_needed, ctx.refresh_wanted);
        if refresh {
            self.refresh(now, out);
        } else if needed {
            self.probe_relays(now, true, out);
        }
    }

    /// Takes a new configuration.
    fn configure(&mut self, now: Mono, config: PathConfig, out: &mut Vec<Action>) {
        let plan = config.plan;
        self.relays = config
            .relays
            .iter()
            .map(|relay| {
                let known = self.relays.iter().find(|r| r.node == relay.node);
                RelayState {
                    node: relay.node,
                    key: relay.key,
                    prefix: plan.ula().transport_prefix(relay.node).ok(),
                    heard: known.and_then(|r| r.heard),
                    probed: known.and_then(|r| r.probed),
                    observed: known.and_then(|r| r.observed),
                }
            })
            .collect();
        let me_static = !config.own.statics.is_empty();
        let mut peers = BTreeMap::new();
        for cfg in &config.peers {
            if cfg.node == config.me {
                continue;
            }
            let cfg = sanitised(plan, cfg);
            let kind_now = Kind::for_peer(&cfg, me_static);
            let peer = match self.peers.remove(&cfg.node) {
                Some(mut known) if known.base.cfg.key == cfg.key && known.kind.same_kind(&kind_now) => {
                    known.base.cfg = cfg;
                    known
                }
                Some(mut gone) => {
                    gone.forget(out);
                    PeerPath::new(cfg, kind_now, now)
                }
                None => PeerPath::new(cfg, kind_now, now),
            };
            peers.insert(peer.base.cfg.node, peer);
        }
        for (_, mut gone) in std::mem::take(&mut self.peers) {
            gone.forget(out);
        }
        self.keys = peers
            .values()
            .map(|peer| (peer.base.cfg.key, peer.base.cfg.node))
            .collect();
        self.peers = peers;
        self.config = Some(config);
        self.update_candidates(now);
        self.each_peer(now, out, PeerPath::start);
    }

    /// Takes a snapshot and runs every timer that is due.
    fn tick(&mut self, now: Mono, stats: &[PeerStats], out: &mut Vec<Action>) {
        for stat in stats {
            if let Some(peer) = self.keys.get(&stat.key).and_then(|node| self.peers.get_mut(node)) {
                peer.base.seen.observe(now, stat);
            }
        }
        let stats_due = now >= self.next_stats;
        if stats_due {
            for relay in &mut self.relays {
                if self
                    .peers
                    .get(&relay.node)
                    .is_some_and(|peer| peer.base.seen.rx_advanced())
                {
                    relay.heard = Some(now);
                }
            }
            let mut busy = false;
            for peer in self.peers.values_mut() {
                busy |= peer.base.seen.account(now);
            }
            let interval = if busy { STATS_TICK_BUSY } else { STATS_TICK_IDLE };
            self.next_stats = now.saturating_add(interval);
        }
        if let Some((at, _)) = &self.pending_net
            && *at <= now
            && let Some((_, net)) = self.pending_net.take()
            && self.local.as_ref() != Some(&net)
        {
            self.network_changed(now, net, out);
        }
        if self.refreshing.is_some_and(|until| until <= now) {
            self.refreshing = None;
        }
        self.each_peer(now, out, |peer, ctx| peer.tick(ctx, stats_due));
        self.probe_relays(now, false, out);
    }

    /// When a relay is probed next by [`Self::probe_relays`]: a relay in use once it has been silent for
    /// [`RELAY_QUIET`], a relay that is needed once it is not live, each at most once per [`PROBE_WAIT`].
    fn relay_due(&self, now: Mono, relay: &RelayState) -> Option<Mono> {
        let in_use = self
            .peers
            .values()
            .any(|peer| peer.relay_in_use(now) == Some(relay.node));
        let needed = self.peers.values().any(PeerPath::needs_relay);
        let heard = |after: Duration| {
            relay
                .heard
                .map(|heard| heard.saturating_add(after))
                .unwrap_or(Mono::ZERO)
        };
        let quiet = in_use.then(|| heard(RELAY_QUIET));
        let lapsed = needed.then(|| heard(RELAY_LIVE));
        let due = quiet.into_iter().chain(lapsed).min()?;
        let again = relay
            .probed
            .map(|at| at.saturating_add(PROBE_WAIT))
            .unwrap_or(Mono::ZERO);
        Some(due.max(again))
    }

    /// Probes the relays that are due ([`Self::relay_due`]); with `all`, every relay that is not live, at
    /// most once per [`PROBE_WAIT`].
    fn probe_relays(&mut self, now: Mono, all: bool, out: &mut Vec<Action>) {
        let due: Vec<NodeId> = self
            .relays
            .iter()
            .filter(|relay| {
                let recent = relay.probed.is_some_and(|at| now.since(at) < PROBE_WAIT);
                if all {
                    !relay.live(now) && !recent
                } else {
                    self.relay_due(now, relay).is_some_and(|at| at <= now)
                }
            })
            .map(|relay| relay.node)
            .collect();
        for node in due {
            if let (Some(relay), Some(peer)) = (
                self.relays.iter_mut().find(|r| r.node == node),
                self.peers.get_mut(&node),
            ) {
                relay.probed = Some(now);
                peer.base.probe(now, &mut self.rng, out);
            }
        }
    }

    /// Probes every relay for a fresh reflexive address, and holds offers back until the answers arrive
    /// or [`PROBE_WAIT`] passed.
    fn refresh(&mut self, now: Mono, out: &mut Vec<Action>) {
        for relay in &mut self.relays {
            if relay.probed.is_some_and(|at| now.since(at) < PROBE_WAIT) {
                continue;
            }
            if let Some(peer) = self.peers.get_mut(&relay.node) {
                relay.probed = Some(now);
                peer.base.probe(now, &mut self.rng, out);
            }
        }
        if !self.relays.is_empty() {
            self.refreshing = Some(now.saturating_add(PROBE_WAIT));
            self.last_refresh = Some(now);
        }
    }

    /// Whether the reflexive address may go into an offer as it is: there is no relay to ask, a relay
    /// observed this node within [`REFLEXIVE_AGE`], or a refresh was asked for within it.
    fn reflexive_fresh(&self, now: Mono) -> bool {
        let recent = |at: Mono| now.since(at) < REFLEXIVE_AGE;
        self.relays.is_empty()
            || self.last_refresh.is_some_and(recent)
            || self
                .relays
                .iter()
                .any(|r| r.observed.is_some_and(|(_, at)| recent(at)))
    }

    /// Takes an in-band message.
    fn in_band(&mut self, now: Mono, from: NodeId, msg: &InBand, out: &mut Vec<Action>) {
        if !self.peers.contains_key(&from) {
            return;
        }
        if let InBand::ProbeAck { txid, observed } = *msg
            && let Some(relay) = self.relays.iter_mut().find(|r| r.node == from)
            && self
                .peers
                .get(&from)
                .is_some_and(|peer| peer.base.probes.contains_key(&txid))
        {
            relay.heard = Some(now);
            if let Some(observed) = observed {
                let hairpin = self.peers.get(&from).is_some_and(|relay_peer| {
                    let local = self.local.as_ref();
                    relay_peer
                        .base
                        .cfg
                        .locals
                        .iter()
                        .any(|l| local.is_some_and(|net| net.on_link(l.ip())))
                });
                let plan = self.config.as_ref().map(|c| c.plan);
                let valid = plan
                    .and_then(|plan| sanitise(plan, hopak_proto::CandidateClass::Reflexive, observed).ok());
                relay.observed = valid.filter(|_| !hairpin).map(|addr| (addr, now));
            }
            self.update_candidates(now);
            if self.refreshing.is_some()
                && self
                    .relays
                    .iter()
                    .all(|r| r.observed.is_some_and(|(_, at)| at == now))
            {
                self.refreshing = None;
            }
        }
        let mut msg = Some(msg);
        self.each_peer(now, out, |peer, ctx| {
            if peer.base.cfg.node == from
                && let Some(msg) = msg.take()
            {
                peer.in_band(ctx, msg);
            }
        });
    }

    /// Judges a network that differs from the one before (section 6.8).
    fn network_changed(&mut self, now: Mono, net: LocalNet, out: &mut Vec<Action>) {
        self.set_local(net);
        self.update_candidates(now);
        self.each_peer(now, out, PeerPath::network_changed);
        self.refresh(now, out);
    }

    /// Takes a wake from sleep (section 6.8).
    fn wake(&mut self, now: Mono, slept: Duration, out: &mut Vec<Action>) {
        if slept >= WAKE_GAP {
            let net = self
                .pending_net
                .take()
                .map(|(_, net)| net)
                .or_else(|| self.local.clone());
            if let Some(net) = net {
                self.network_changed(now, net, out);
            }
        } else {
            let slept_at = Mono::from_origin(now.since_origin().saturating_sub(slept));
            self.each_peer(now, out, |peer, ctx| peer.woke(ctx, slept_at));
        }
    }

    /// Takes what a static peer's names resolved to.
    fn resolved(&mut self, now: Mono, peer: NodeId, addrs: &[SocketAddr], out: &mut Vec<Action>) {
        let Some(plan) = self.config.as_ref().map(|c| c.plan) else {
            return;
        };
        let addrs: Vec<SocketAddr> = addrs
            .iter()
            .filter_map(|addr| sanitise(plan, hopak_proto::CandidateClass::Static, *addr).ok())
            .collect();
        self.each_peer(now, out, |path, ctx| {
            if path.base.cfg.node == peer {
                path.resolved(ctx, &addrs);
            }
        });
    }

    fn set_local(&mut self, net: LocalNet) {
        self.local = Some(net);
    }

    /// Recomputes the node's own candidates; a change starts a new epoch.
    fn update_candidates(&mut self, _now: Mono) {
        let Some(config) = self.config.as_ref() else {
            return;
        };
        let reflexive: Vec<SocketAddr> = self
            .relays
            .iter()
            .filter_map(|r| r.observed.map(|(addr, _)| addr))
            .collect();
        let fresh = own_candidates(config.plan, &config.own, self.local.as_ref(), &reflexive);
        if fresh != self.candidates {
            self.candidates = fresh;
            self.epoch = self.epoch.saturating_add(1);
        }
    }
}

/// A peer's configuration with every candidate through the sanitiser, so that whatever built it, nothing
/// that section 6.2 drops is ever written.
fn sanitised(plan: AddressPlan, cfg: &PathPeer) -> PathPeer {
    use hopak_proto::CandidateClass as C;
    let mut cfg = cfg.clone();
    cfg.statics
        .retain(|addr| sanitise(plan, C::Static, *addr).is_ok());
    cfg.locals.retain(|addr| sanitise(plan, C::Local, *addr).is_ok());
    cfg
}
