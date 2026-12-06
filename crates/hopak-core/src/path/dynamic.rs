//! The path between two nodes without static endpoints: relayed, probing, direct, suspect or unreachable
//! (DESIGN.md section 6.6, its timer table, and sections 6.7 to 6.9).
//!
//! The rules here follow the endpoint: each stats tick reads the snapshot and moves the state where the
//! endpoint shows it went. The probe rounds and the upgrade exchange are in `round.rs`.

use std::net::SocketAddr;

use hopak_proto::{Candidate, CandidateClass, InBand, NodeId};

use super::peer::Base;
use super::round::{Attempt, OfferOut, Pending, Round};
use super::{
    Ctx, DIRECT_KEEPALIVE_S, FIRST_HANDSHAKE, HUB_ROTATE, IDLE, PathState, RELAY_FAILOVER, ROUND_BACKOFF,
    SUSPECT_BACKOFF, SUSPECT_REPROBE, SUSPECT_WAIT,
};
use crate::candidate::sanitise;
use crate::time::Mono;

/// Where a dynamic pair stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Relayed,
    Probing,
    Direct,
    Suspect,
    Unreachable,
}

/// The `Suspect` question (section 6.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Suspect {
    /// When the peer became suspect: answers to probes sent from then on count.
    pub(super) since: Mono,
    /// When the second `Probe` goes out.
    pub(super) reprobe: Option<Mono>,
    /// Whether a `ProbeAck` arrived: the next tick judges the endpoint.
    pub(super) acked: bool,
}

/// The rotation through cached candidates while no relay is live (section 6.1, case f).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Rotate {
    pub(super) index: usize,
    pub(super) until: Mono,
}

/// The path of a dynamic pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DynPath {
    pub(super) mode: Mode,
    /// The relay of the handle, while relayed or probing.
    pub(super) via: Option<NodeId>,
    /// When the handle through `via` was taken.
    pub(super) via_since: Mono,
    pub(super) round: Option<Round>,
    pub(super) attempt: Option<Attempt>,
    pub(super) pending: Option<Pending>,
    pub(super) offer: Option<OfferOut>,
    /// The last offer this side answered: its id and the answer, sent again for a retry.
    pub(super) answered: Option<(u64, InBand)>,
    /// When this side last accepted a new offer from the peer.
    pub(super) accepted_at: Option<Mono>,
    /// The epoch and the candidates of the peer's last offer or answer.
    pub(super) peer_epoch: Option<u64>,
    pub(super) peer_candidates: Vec<Candidate>,
    /// The two lists of the last round, this side's first.
    pub(super) last_lists: Option<(Vec<Candidate>, Vec<Candidate>)>,
    /// Rounds in a row that found no direct path.
    pub(super) failures: u32,
    /// The earliest time of the next round of an active relayed pair.
    pub(super) next_round: Option<Mono>,
    /// Whether the peer's new candidates already shortened the current back-off.
    pub(super) shortened: bool,
    pub(super) suspect: Option<Suspect>,
    /// The second `Probe` of a fallback: when, its txid and its round.
    pub(super) second_probe: Option<(Mono, u64, u64)>,
    pub(super) rotate: Option<Rotate>,
    /// The endpoint the pair had when it became unreachable: only a roam away from it is news.
    pub(super) unreachable_at: Option<SocketAddr>,
}

impl DynPath {
    pub(super) fn new() -> Self {
        Self {
            mode: Mode::Unreachable,
            via: None,
            via_since: Mono::ZERO,
            round: None,
            attempt: None,
            pending: None,
            offer: None,
            answered: None,
            accepted_at: None,
            peer_epoch: None,
            peer_candidates: Vec::new(),
            last_lists: None,
            failures: 0,
            next_round: None,
            shortened: false,
            suspect: None,
            second_probe: None,
            rotate: None,
            unreachable_at: None,
        }
    }

    pub(super) fn state(&self) -> PathState {
        let via = self.via;
        match (self.mode, via) {
            (Mode::Relayed, Some(via)) => PathState::Relayed { via },
            (Mode::Probing, Some(via)) => PathState::Probing {
                via,
                round: self.round.as_ref().map(|round| round.id).unwrap_or(0),
            },
            (Mode::Direct, _) => PathState::Direct,
            (Mode::Suspect, _) => PathState::Suspect,
            (Mode::Unreachable | Mode::Relayed | Mode::Probing, _) => PathState::Unreachable,
        }
    }

    /// The earliest deadline: every timer that makes progress when it comes. The back-off counts only
    /// while it lies ahead of `now`: once it has passed, an offer that waits waits for something with a
    /// deadline of its own, the end of a refresh or the stats tick that finds the pair active.
    pub(super) fn deadline(&self, base: &Base, now: Mono) -> Option<Mono> {
        let suspect = self.suspect.and_then(|s| {
            if s.acked {
                Some(s.since)
            } else {
                [s.reprobe, Some(s.since.saturating_add(SUSPECT_WAIT))]
                    .into_iter()
                    .flatten()
                    .min()
            }
        });
        let pin = base.pin.until.filter(|_| base.pin.on && !base.pin.hold);
        let offer = self.offer.as_ref().map(OfferOut::deadline);
        let next_round = self.next_round.filter(|at| *at > now && self.wants_round(base));
        [
            suspect,
            pin,
            offer,
            next_round,
            self.pending.as_ref().map(Pending::at),
            self.attempt.as_ref().map(Attempt::deadline),
            self.round.as_ref().and_then(Round::deadline),
            self.second_probe.map(|(at, _, _)| at),
            self.rotate.map(|r| r.until),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The relay the pair uses for traffic or signalling: an active relayed pair, a round, an offer.
    pub(super) fn relay_in_use(&self, base: &Base, now: Mono) -> Option<NodeId> {
        let busy = match self.mode {
            Mode::Relayed => base.seen.active(now) || self.offer.is_some(),
            Mode::Probing => true,
            Mode::Direct | Mode::Suspect | Mode::Unreachable => false,
        };
        self.via.filter(|_| busy)
    }

    pub(super) fn needs_relay(&self) -> bool {
        matches!(self.mode, Mode::Unreachable | Mode::Suspect)
    }

    /// The first classification: relayed if a relay is live, unreachable otherwise (section 6.6).
    pub(super) fn start(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        match ctx.pick_relay(base.seen.endpoint) {
            Some(via) => self.relayed(base, ctx, via, false),
            None => self.unreachable(base, ctx),
        }
    }

    /// A tick: the rules of the stats tick, then the timers.
    pub(super) fn tick(&mut self, base: &mut Base, ctx: &mut Ctx<'_>, stats: bool) {
        if stats {
            self.follow(base, ctx);
        }
        self.round_tick(base, ctx);
        self.suspect_tick(base, ctx);
        self.rotate_tick(base, ctx);
    }

    /// The stats rules: the state follows the endpoint and the counters.
    fn follow(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        let now = ctx.now;
        let endpoint = base.seen.endpoint;
        let roamed_relay = endpoint.and_then(|addr| ctx.relay_of(addr));
        match self.mode {
            Mode::Relayed => self.follow_relayed(base, ctx),
            Mode::Direct if !base.pin.on => {
                if let Some(relay) = roamed_relay {
                    // The peer fell back, and its relayed traffic moved the endpoint.
                    self.relayed(base, ctx, relay, false);
                    self.next_round = Some(now.saturating_add(SUSPECT_BACKOFF));
                } else if base.seen.trust_lapsed(now) {
                    self.suspect(base, ctx);
                } else if ctx.own.mobile
                    && base.seen.last_traffic.is_none_or(|at| now.since(at) >= IDLE)
                    && let Some(relay) = ctx.pick_relay(None)
                {
                    // A phone's idle direct path returns to the relay, and one `Probe` through the relay
                    // tells the peer (section 6.9).
                    self.relayed(base, ctx, relay, true);
                    base.probe_now(ctx);
                    self.next_round = None;
                }
            }
            Mode::Unreachable => {
                if let Some(relay) = ctx.pick_relay(endpoint) {
                    let write = roamed_relay != Some(relay);
                    self.relayed(base, ctx, relay, write);
                } else if base.seen.new_handshake && ctx.is_real(endpoint) {
                    // A handshake that completed on a real address crossed the direct path both ways.
                    self.direct(base, ctx);
                } else if ctx.is_real(endpoint) && endpoint != self.unreachable_at {
                    self.suspect(base, ctx);
                } else {
                    ctx.relay_needed = true;
                }
            }
            Mode::Direct | Mode::Probing | Mode::Suspect => {}
        }
    }

    /// The stats rules of a relayed pair.
    fn follow_relayed(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        let now = ctx.now;
        let Some(via) = self.via else {
            self.unreachable(base, ctx);
            return;
        };
        if !ctx.live(via) {
            match ctx.pick_relay(None) {
                Some(next) => self.relayed(base, ctx, next, true),
                None => self.unreachable(base, ctx),
            }
            return;
        }
        let endpoint = base.seen.endpoint;
        if ctx.is_real(endpoint) {
            // A real address outside a round: a late direct packet, or a restart beside a live session.
            self.suspect(base, ctx);
            return;
        }
        if let Some(endpoint) = endpoint
            && Some(endpoint) != base.handle(ctx, via)
        {
            match ctx.relay_of(endpoint).filter(|relay| ctx.live(*relay)) {
                Some(relay) if base.handle(ctx, relay) == Some(endpoint) => {
                    self.via = Some(relay);
                    self.via_since = now;
                }
                Some(_) | None => {
                    if let Some(handle) = base.handle(ctx, via) {
                        base.set_endpoint_if(ctx, endpoint, handle);
                    }
                }
            }
            return;
        }
        let silent = base
            .seen
            .unanswered_since
            .is_some_and(|since| now.since(since.max(self.via_since)) >= RELAY_FAILOVER);
        let no_session = base.seen.handshake.is_none()
            && base.seen.unanswered_since.is_some()
            && now.since(self.via_since) >= FIRST_HANDSHAKE;
        if (silent || no_session)
            && let Some(next) = ctx.next_live(via)
        {
            self.relayed(base, ctx, next, true);
        }
    }

    /// Moves the pair to the relay handle through `via`, written with `SetEndpoint` if `write` (case d).
    pub(super) fn relayed(&mut self, base: &mut Base, ctx: &mut Ctx<'_>, via: NodeId, write: bool) {
        if write && let Some(handle) = base.handle(ctx, via) {
            base.set_endpoint(ctx, handle);
            base.seen.endpoint = Some(handle);
        }
        if self.via != Some(via) || self.mode != Mode::Relayed {
            self.via_since = ctx.now;
        }
        self.mode = Mode::Relayed;
        self.via = Some(via);
        self.suspect = None;
        self.rotate = None;
        base.set_keepalive(ctx, 0);
    }

    /// The pair is direct: the round is over, the back-off is reset, and the keepalive follows the path.
    pub(super) fn direct(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        self.mode = Mode::Direct;
        self.round = None;
        self.attempt = None;
        self.pending = None;
        self.offer = None;
        self.suspect = None;
        self.rotate = None;
        self.failures = 0;
        self.next_round = None;
        base.pin.hold = false;
        base.seen.unanswered_since = None;
        let keepalive = if ctx.own.mobile || base.cfg.mobile {
            0
        } else {
            DIRECT_KEEPALIVE_S
        };
        base.set_keepalive(ctx, keepalive);
    }

    /// The pair becomes suspect: a `Probe` now and one after [`SUSPECT_REPROBE`].
    pub(super) fn suspect(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        self.mode = Mode::Suspect;
        self.rotate = None;
        self.suspect = Some(Suspect {
            since: ctx.now,
            reprobe: Some(ctx.now.saturating_add(SUSPECT_REPROBE)),
            acked: false,
        });
        base.seen.unanswered_since = None;
        base.probe_now(ctx);
        // The fallback needs a live relay in `SUSPECT_WAIT`: one that is not live is asked now.
        if ctx.pick_relay(None).is_none() {
            ctx.relay_needed = true;
        }
    }

    /// No live relay and no confirmed direct path: the endpoint is kept, and the relays are probed.
    pub(super) fn unreachable(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        self.mode = Mode::Unreachable;
        self.suspect = None;
        self.unreachable_at = base.seen.endpoint;
        ctx.relay_needed = true;
    }

    /// The `Suspect` timers: the second probe, the answer, and the fallback.
    fn suspect_tick(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        let now = ctx.now;
        let Some(suspect) = self.suspect.as_mut() else {
            return;
        };
        if suspect.acked {
            // A `ProbeAck` arrived and the snapshot after it shows where it came from.
            let endpoint = base.seen.endpoint;
            if ctx.is_real(endpoint) {
                self.direct(base, ctx);
            } else if let Some(relay) = endpoint.and_then(|addr| ctx.relay_of(addr)) {
                self.relayed(base, ctx, relay, false);
            } else {
                suspect.acked = false;
            }
            return;
        }
        if suspect.reprobe.is_some_and(|at| at <= now) {
            suspect.reprobe = None;
            base.probe_now(ctx);
        }
        if now.since(suspect.since) < SUSPECT_WAIT {
            return;
        }
        // The next round waits `SUSPECT_BACKOFF`, also when the relay is reached only from `Unreachable`.
        self.next_round = Some(now.saturating_add(SUSPECT_BACKOFF));
        if let Some(relay) = ctx.pick_relay(None) {
            self.relayed(base, ctx, relay, true);
            base.probe_now(ctx);
            ctx.refresh_wanted = true;
        } else {
            self.unreachable(base, ctx);
        }
    }

    /// A `ProbeAck` from the peer.
    pub(super) fn probe_acked(&mut self, base: &mut Base, ctx: &mut Ctx<'_>, txid: u64) {
        let Some(sent) = base.acked(txid) else {
            return;
        };
        if self.mode == Mode::Relayed {
            base.relay_rtt = Some(ctx.now.since(sent.at));
        }
        if let Some(suspect) = self.suspect.as_mut()
            && sent.at >= suspect.since
        {
            suspect.acked = true;
            suspect.since = ctx.now;
        }
    }

    /// The rotation through cached candidates while no relay is live (case f).
    fn rotate_tick(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        let now = ctx.now;
        if self.mode != Mode::Unreachable || ctx.pick_relay(None).is_some() || base.seen.session(now) {
            self.rotate = None;
            return;
        }
        if self.rotate.is_some_and(|r| r.until > now) {
            return;
        }
        let cached = self.cached(base, ctx);
        if cached.is_empty() {
            return;
        }
        let index = self.rotate.map(|r| (r.index + 1) % cached.len()).unwrap_or(0);
        if let Some(candidate) = cached.get(index).copied() {
            base.set_endpoint(ctx, candidate);
            base.seen.endpoint = Some(candidate);
            self.unreachable_at = Some(candidate);
            base.probe_now(ctx);
        }
        self.rotate = Some(Rotate {
            index,
            until: now.saturating_add(HUB_ROTATE),
        });
    }

    pub(super) fn round_peer_candidates(&self) -> Option<(u64, &[Candidate])> {
        self.round
            .as_ref()
            .map(|round| (round.id, self.peer_candidates.as_slice()))
    }

    /// The candidates the no-relay rotation tries: the peer's static, global and on-link local ones, from
    /// its record and its last offer.
    fn cached(&self, base: &Base, ctx: &Ctx<'_>) -> Vec<SocketAddr> {
        let on_link = |addr: SocketAddr| ctx.local.is_some_and(|net| net.on_link(addr.ip()));
        let from_offer = self.peer_candidates.iter().filter_map(|c| match c.class {
            CandidateClass::Static | CandidateClass::Global | CandidateClass::Portmapped => {
                Some((c.class, c.addr))
            }
            CandidateClass::Local if on_link(c.addr) => Some((c.class, c.addr)),
            CandidateClass::Local | CandidateClass::Reflexive => None,
        });
        let from_record = base
            .cfg
            .locals
            .iter()
            .copied()
            .filter(|addr| on_link(*addr))
            .map(|addr| (CandidateClass::Local, addr));
        let mut out: Vec<SocketAddr> = Vec::new();
        for (class, addr) in from_record.chain(from_offer) {
            if let Ok(addr) = sanitise(ctx.plan, class, addr)
                && !ctx.local.is_some_and(|net| net.is_own(addr.ip()))
                && !out.contains(&addr)
            {
                out.push(addr);
            }
        }
        out
    }

    /// The host's network changed (section 6.8): a round ends, a direct pair returns to the relay with a
    /// `Probe` through it, or asks on its current path when no relay is live; the back-off is reset.
    pub(super) fn network_changed(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        if self.mode == Mode::Probing {
            self.abort_round(base, ctx);
        }
        self.offer = None;
        self.failures = 0;
        self.shortened = false;
        self.next_round = Some(ctx.now);
        if self.mode == Mode::Direct {
            match ctx.pick_relay(None) {
                Some(relay) => {
                    self.relayed(base, ctx, relay, true);
                    base.probe_now(ctx);
                }
                None => self.suspect(base, ctx),
            }
        }
    }

    /// Records a failed round: the back-off grows.
    pub(super) fn round_failed(&mut self, now: Mono) {
        self.failures = self.failures.saturating_add(1);
        let index = usize::try_from(self.failures.saturating_sub(1)).unwrap_or(usize::MAX);
        let pause = ROUND_BACKOFF
            .get(index)
            .or(ROUND_BACKOFF.last())
            .copied()
            .unwrap_or_default();
        self.next_round = Some(now.saturating_add(pause));
        self.shortened = false;
    }
}
