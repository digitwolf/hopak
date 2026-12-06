//! One peer of the path manager: what the snapshots say about it, its pin, its outstanding probes, and which
//! of the three kinds of path it has (DESIGN.md section 6.6).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use hopak_proto::{InBand, NodeId};

use super::config::PathPeer;
use super::dynamic::DynPath;
use super::fixed::FixedPath;
use super::rng::Rng;
use super::{
    ACTIVE_RATE, ACTIVE_WINDOW, Action, Ctx, KEEPALIVE_BYTES, PIN_SETTLE, PROBE_FORGET, PathState,
    SESSION_LIMIT, TRUST,
};
use crate::backend::PeerStats;
use crate::time::Mono;

/// One peer.
#[derive(Debug)]
pub(super) struct PeerPath {
    pub(super) base: Base,
    pub(super) kind: Kind,
}

/// What every kind of peer has.
#[derive(Debug)]
pub(super) struct Base {
    pub(super) cfg: PathPeer,
    pub(super) seen: Seen,
    pub(super) pin: Pin,
    /// `Probe`s with step 0 this node sent and has had no answer to, by txid.
    pub(super) probes: BTreeMap<u64, Sent>,
    /// The persistent keepalive this node last set; the differ creates such a peer with 0.
    pub(super) keepalive: u16,
    /// The last round trip measured through the relay: an offer and its answer, or a `Probe` and its
    /// `ProbeAck` while the pair was relayed.
    pub(super) relay_rtt: Option<Duration>,
    /// Whether the peer has been classified since it was added.
    pub(super) started: bool,
    /// The txids of `Probe`s to answer at the next tick, and since when they wait.
    pub(super) answers: Vec<u64>,
    pub(super) answer_at: Option<Mono>,
}

/// The most `ProbeAck`s that wait for one tick; a peer that probes faster is answered for the first ones.
const MAX_ANSWERS: usize = 8;

/// An outstanding `Probe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Sent {
    /// When it was sent.
    pub(super) at: Mono,
    /// The endpoint the peer had then, as far as this node knows: the candidate a static peer's
    /// reselection had just written.
    pub(super) written: Option<SocketAddr>,
}

/// The pin of a peer (section 6.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Pin {
    /// Whether it is in force.
    pub(super) on: bool,
    /// Whether an attempt's hold keeps it, without an end.
    pub(super) hold: bool,
    /// When it ends, once it runs for `T_PIN`.
    pub(super) until: Option<Mono>,
    /// When it is in force: [`PIN_SETTLE`] after it was set, once the datagrams already past the filter
    /// have drained.
    pub(super) settled: Mono,
}

/// What the snapshots say about a peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Seen {
    /// Whether a snapshot listed the peer before.
    listed: bool,
    /// When the last snapshot that listed the peer was taken.
    pub(super) at: Option<Mono>,
    /// The endpoint in the last snapshot.
    pub(super) endpoint: Option<SocketAddr>,
    /// When its last handshake completed, as the last snapshot puts it.
    pub(super) handshake: Option<Mono>,
    /// Whether a handshake completed since the last stats tick.
    pub(super) new_handshake: bool,
    /// The counters of the last snapshot.
    pub(super) rx: u64,
    /// The counters of the last snapshot.
    pub(super) tx: u64,
    /// The time and the counters of the last stats tick.
    base: Option<(Mono, u64, u64)>,
    /// When `rx` last advanced, at a stats tick.
    pub(super) last_rx_at: Option<Mono>,
    /// The start of the stretch in which `tx` advanced by more than a keepalive per stats tick and `rx`
    /// did not.
    pub(super) unanswered_since: Option<Mono>,
    /// The last stats tick at which more than a keepalive went either way.
    pub(super) last_traffic: Option<Mono>,
    /// The last stats tick at which the peer moved at least [`ACTIVE_RATE`] bytes per second either way.
    pub(super) last_active: Option<Mono>,
}

impl Seen {
    /// Takes a snapshot of the peer.
    pub(super) fn observe(&mut self, now: Mono, stat: &PeerStats) {
        self.at = Some(now);
        self.endpoint = stat.endpoint;
        self.rx = stat.rx_bytes;
        self.tx = stat.tx_bytes;
        let at = stat
            .handshake_age
            .map(|age| Mono::from_origin(now.since_origin().saturating_sub(age)));
        // A handshake is new when its time moved past the one seen before by more than the kernel's
        // one-second stamp; the first snapshot of a peer shows no new handshake, only the one it had.
        if let Some(at) = at
            && self.listed
            && self
                .handshake
                .is_none_or(|known| at > known.saturating_add(Duration::from_secs(1)))
        {
            self.new_handshake = true;
        }
        self.handshake = at;
        self.listed = true;
    }

    /// Whether `rx` advanced since the last stats tick.
    pub(super) fn rx_advanced(&self) -> bool {
        self.base.is_some_and(|(_, rx, _)| self.rx > rx)
    }

    /// The stats tick: what the counters did since the last one. Gives whether the peer carried traffic.
    pub(super) fn account(&mut self, now: Mono) -> bool {
        let Some((at, rx0, tx0)) = self.base.replace((now, self.rx, self.tx)) else {
            return false;
        };
        // A counter that went down belongs to a peer entry made again: count what it holds.
        let delta = |now: u64, then: u64| if now >= then { now - then } else { now };
        let (drx, dtx) = (delta(self.rx, rx0), delta(self.tx, tx0));
        if drx > 0 {
            self.last_rx_at = Some(now);
            self.unanswered_since = None;
        } else if dtx > KEEPALIVE_BYTES && self.unanswered_since.is_none() {
            self.unanswered_since = Some(at);
        }
        let traffic = drx > KEEPALIVE_BYTES || dtx > KEEPALIVE_BYTES;
        if traffic {
            self.last_traffic = Some(now);
        }
        let millis = u64::try_from(now.since(at).as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        if drx.max(dtx).saturating_mul(1000) / millis >= ACTIVE_RATE {
            self.last_active = Some(now);
        }
        traffic
    }

    /// Whether `TRUST` has lapsed: `tx` advanced without `rx` for that long.
    pub(super) fn trust_lapsed(&self, now: Mono) -> bool {
        self.unanswered_since
            .is_some_and(|since| now.since(since) >= TRUST)
    }

    /// Whether the peer is active (row 152).
    pub(super) fn active(&self, now: Mono) -> bool {
        self.last_active.is_some_and(|at| now.since(at) < ACTIVE_WINDOW)
    }

    /// Whether the peer has a valid session: a handshake less than [`SESSION_LIMIT`] ago.
    pub(super) fn session(&self, now: Mono) -> bool {
        self.handshake.is_some_and(|at| now.since(at) < SESSION_LIMIT)
    }
}

/// The three kinds of path.
#[derive(Debug)]
pub(super) enum Kind {
    /// A static peer.
    Fixed(FixedPath),
    /// A peer without a static endpoint seen from a node with one.
    Passive,
    /// A pair of nodes without static endpoints.
    Dynamic(Box<DynPath>),
}

impl Kind {
    /// The kind of path to a peer: static if it has a static endpoint, passive if this node has one and it
    /// has none, dynamic otherwise (row 150).
    pub(super) fn for_peer(cfg: &PathPeer, me_static: bool) -> Self {
        if cfg.is_static() {
            Self::Fixed(FixedPath::new())
        } else if me_static {
            Self::Passive
        } else {
            Self::Dynamic(Box::new(DynPath::new()))
        }
    }

    /// Whether two values are of one kind.
    pub(super) fn same_kind(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (Self::Fixed(_), Self::Fixed(_))
                | (Self::Passive, Self::Passive)
                | (Self::Dynamic(_), Self::Dynamic(_))
        )
    }
}

impl Base {
    /// Queues an in-band message to the peer.
    pub(super) fn send(&self, ctx: &mut Ctx<'_>, msg: InBand) {
        ctx.send(self.cfg.node, msg);
    }

    /// Sends a `Probe` with step 0 and remembers it.
    pub(super) fn probe(&mut self, now: Mono, rng: &mut Rng, out: &mut Vec<Action>) -> u64 {
        let txid = rng.id();
        self.probes.insert(
            txid,
            Sent {
                at: now,
                written: self.seen.endpoint,
            },
        );
        out.push(Action::SendInBand {
            to: self.cfg.node,
            msg: InBand::Probe {
                txid,
                round: 0,
                step: 0,
            },
        });
        txid
    }

    /// Sends a `Probe` with step 0 from a context.
    pub(super) fn probe_now(&mut self, ctx: &mut Ctx<'_>) -> u64 {
        self.probe(ctx.now, ctx.rng, ctx.out)
    }

    /// Puts the pin in force; gives whether it is new.
    pub(super) fn pin(&mut self, ctx: &mut Ctx<'_>) -> bool {
        if self.pin.on {
            return false;
        }
        self.pin = Pin {
            on: true,
            hold: false,
            until: None,
            settled: ctx.now.saturating_add(PIN_SETTLE),
        };
        ctx.out.push(Action::Pin { peer: self.cfg.node });
        true
    }

    /// Lifts the pin, if it is in force.
    pub(super) fn unpin(&mut self, ctx: &mut Ctx<'_>) {
        if self.pin.on {
            ctx.out.push(Action::Unpin { peer: self.cfg.node });
        }
        self.pin = Pin::default();
    }

    /// Writes the endpoint. A write of a relay handle lifts the pin first (section 6.4).
    pub(super) fn set_endpoint(&mut self, ctx: &mut Ctx<'_>, endpoint: SocketAddr) {
        if !ctx.is_real(Some(endpoint)) {
            self.unpin(ctx);
        }
        ctx.out.push(Action::SetEndpoint {
            peer: self.cfg.node,
            key: self.cfg.key,
            endpoint,
        });
    }

    /// Writes the endpoint if it is `expect` now. A write of a relay handle lifts the pin first.
    pub(super) fn set_endpoint_if(&mut self, ctx: &mut Ctx<'_>, expect: SocketAddr, endpoint: SocketAddr) {
        if expect == endpoint {
            return;
        }
        if !ctx.is_real(Some(endpoint)) {
            self.unpin(ctx);
        }
        ctx.out.push(Action::SetEndpointIf {
            peer: self.cfg.node,
            key: self.cfg.key,
            expect,
            endpoint,
        });
    }

    /// Sets the persistent keepalive, if it differs from what was set last.
    pub(super) fn set_keepalive(&mut self, ctx: &mut Ctx<'_>, keepalive_s: u16) {
        if self.keepalive != keepalive_s {
            self.keepalive = keepalive_s;
            ctx.out.push(Action::SetKeepalive {
                peer: self.cfg.node,
                key: self.cfg.key,
                keepalive_s,
            });
        }
    }

    /// The peer's relay handle through `relay`.
    pub(super) fn handle(&self, ctx: &Ctx<'_>, relay: NodeId) -> Option<SocketAddr> {
        super::handle(ctx.plan, relay, self.cfg.node, self.cfg.wg_port)
    }

    /// Takes a `ProbeAck`: gives the probe it answers, if this node sent it.
    pub(super) fn acked(&mut self, txid: u64) -> Option<Sent> {
        self.probes.remove(&txid)
    }

    /// Answers a `Probe` with step 0, or one this node cannot place, at the next tick: the `ProbeAck`
    /// names the endpoint for the peer in the snapshot of that tick, if it is a real address, so that a
    /// relay reports what its WireGuard saw last and not what it saw at its last stats tick (section 6.2,
    /// row 152).
    pub(super) fn answer_probe(&mut self, ctx: &Ctx<'_>, txid: u64) {
        if self.answers.len() < MAX_ANSWERS {
            self.answers.push(txid);
        }
        self.answer_at.get_or_insert(ctx.now);
    }

    /// Sends the `ProbeAck`s that wait for a snapshot.
    pub(super) fn send_answers(&mut self, ctx: &mut Ctx<'_>) {
        if self.answer_at.take().is_none() {
            return;
        }
        let observed = self.seen.endpoint.filter(|addr| ctx.is_real(Some(*addr)));
        for txid in std::mem::take(&mut self.answers) {
            ctx.send(self.cfg.node, InBand::ProbeAck { txid, observed });
        }
    }
}

impl PeerPath {
    /// A peer just added.
    pub(super) fn new(cfg: PathPeer, kind: Kind, _now: Mono) -> Self {
        Self {
            base: Base {
                cfg,
                seen: Seen::default(),
                pin: Pin::default(),
                probes: BTreeMap::new(),
                keepalive: 0,
                relay_rtt: None,
                started: false,
                answers: Vec::new(),
                answer_at: None,
            },
            kind,
        }
    }

    /// The peer's path.
    pub(super) fn state(&self) -> PathState {
        match &self.kind {
            Kind::Fixed(_) => PathState::Static,
            Kind::Passive => PathState::Passive,
            Kind::Dynamic(path) => path.state(),
        }
    }

    /// The active probe round id and sanitised peer candidates for a dynamic peer, if a round is running.
    pub(super) fn round_peer_candidates(&self) -> Option<(u64, &[hopak_proto::Candidate])> {
        match &self.kind {
            Kind::Dynamic(path) => path.round_peer_candidates(),
            Kind::Fixed(_) | Kind::Passive => None,
        }
    }

    /// The earliest deadline of the peer.
    pub(super) fn deadline(&self, now: Mono) -> Option<Mono> {
        let own = match &self.kind {
            Kind::Fixed(path) => path.deadline(),
            Kind::Passive => None,
            Kind::Dynamic(path) => path.deadline(&self.base, now),
        };
        own.into_iter().chain(self.base.answer_at).min()
    }

    /// The relay a dynamic pair uses for traffic or signalling, if it is in use (section 6.6,
    /// `RELAY_LIVE`).
    pub(super) fn relay_in_use(&self, now: Mono) -> Option<NodeId> {
        match &self.kind {
            Kind::Dynamic(path) => path.relay_in_use(&self.base, now),
            Kind::Fixed(_) | Kind::Passive => None,
        }
    }

    /// Whether the pair needs a live relay and has none.
    pub(super) fn needs_relay(&self) -> bool {
        match &self.kind {
            Kind::Dynamic(path) => path.needs_relay(),
            Kind::Fixed(_) | Kind::Passive => false,
        }
    }

    /// The peer left the configuration, or changed its kind: its pin is lifted.
    pub(super) fn forget(&mut self, out: &mut Vec<Action>) {
        if self.base.pin.on {
            out.push(Action::Unpin {
                peer: self.base.cfg.node,
            });
        }
        self.base.pin = Pin::default();
    }

    /// Classifies a peer just added.
    pub(super) fn start(&mut self, ctx: &mut Ctx<'_>) {
        if std::mem::replace(&mut self.base.started, true) {
            return;
        }
        if let Kind::Dynamic(path) = &mut self.kind {
            path.start(&mut self.base, ctx);
        }
    }

    /// A tick: the stats rules if `stats` and the timers that are due.
    pub(super) fn tick(&mut self, ctx: &mut Ctx<'_>, stats: bool) {
        let now = ctx.now;
        if stats {
            self.base
                .probes
                .retain(|_, sent| now.since(sent.at) < PROBE_FORGET);
        }
        self.base.send_answers(ctx);
        match &mut self.kind {
            Kind::Fixed(path) => path.tick(&mut self.base, ctx, stats),
            Kind::Passive => {}
            Kind::Dynamic(path) => path.tick(&mut self.base, ctx, stats),
        }
        if stats {
            self.base.seen.new_handshake = false;
        }
    }

    /// Takes an in-band message from the peer.
    pub(super) fn in_band(&mut self, ctx: &mut Ctx<'_>, msg: &InBand) {
        match (&mut self.kind, msg) {
            (_, InBand::Head { .. }) => {}
            (Kind::Fixed(_) | Kind::Passive, InBand::Probe { txid, .. })
            | (
                Kind::Dynamic(_),
                InBand::Probe {
                    txid,
                    round: 0,
                    step: 0,
                },
            ) => self.base.answer_probe(ctx, *txid),
            (Kind::Dynamic(path), _) => path.in_band(&mut self.base, ctx, msg),
            (Kind::Fixed(path), InBand::ProbeAck { txid, .. }) => {
                if let Some(sent) = self.base.acked(*txid) {
                    path.acked(&mut self.base, ctx, sent);
                }
            }
            (
                Kind::Fixed(_) | Kind::Passive,
                InBand::ProbeAck { .. }
                | InBand::PathOffer { .. }
                | InBand::PathAnswer { .. }
                | InBand::Commit { .. }
                | InBand::CommitAck { .. },
            ) => {}
        }
    }

    /// The host's network changed (section 6.8).
    pub(super) fn network_changed(&mut self, ctx: &mut Ctx<'_>) {
        match &mut self.kind {
            Kind::Fixed(path) => path.reselect(&mut self.base, ctx),
            Kind::Passive => {}
            Kind::Dynamic(path) => path.network_changed(&mut self.base, ctx),
        }
    }

    /// The host woke from a sleep shorter than `WAKE_GAP` that began at `slept_at` (section 6.8): a
    /// `Probe` to a static peer and to a peer that was active before the sleep.
    pub(super) fn woke(&mut self, ctx: &mut Ctx<'_>, slept_at: Mono) {
        match &mut self.kind {
            Kind::Fixed(path) => path.check(&mut self.base, ctx),
            Kind::Passive => {}
            Kind::Dynamic(_) => {
                if self.base.seen.active(slept_at) {
                    self.base.probe_now(ctx);
                }
            }
        }
    }

    /// What the peer's names resolved to.
    pub(super) fn resolved(&mut self, ctx: &mut Ctx<'_>, addrs: &[SocketAddr]) {
        if let Kind::Fixed(path) = &mut self.kind {
            path.resolved(&mut self.base, ctx, addrs);
        }
    }

    /// The `T_PIN` this side uses with the peer: twice the round trip through the relay, from 300 ms to
    /// 1 s, and 1 s while none was measured.
    pub(super) fn t_pin(base: &Base) -> Duration {
        base.relay_rtt
            .map(|rtt| rtt.saturating_mul(2).clamp(super::T_PIN_MIN, super::T_PIN_MAX))
            .unwrap_or(super::T_PIN_MAX)
    }
}
