//! Probe rounds and the upgrade exchange of a dynamic pair (DESIGN.md sections 6.3 to 6.5, decision-log rows
//! 101 and 151 to 153).
//!
//! A round starts on each side when the `PathAnswer` is sent, respectively received; both sides compute one
//! plan ([`plan`](super::plan)) and attempt each step at the same instants. Each side is prober and
//! responder at once:
//!
//! - **attempt**: pin, wait [`PIN_SETTLE`], `SetEndpointIf{expect: relay handle, endpoint: candidate}`,
//!   `Probe{txid, round, step}`, hold until `tx_bytes` advanced and [`HOLD_MIN`] passed or [`HOLD_MAX`];
//!   without a `Commit` meanwhile, unpin and `SetEndpointIf{expect: candidate, endpoint: relay handle}`;
//! - **respond**: on a `Probe` of the round, pin (for the step's first `Probe` only, for `T_PIN`), write the
//!   step's candidate with `SetEndpointIf{expect: relay handle}`, send `Commit`; with no candidate, send it
//!   only if the snapshot after the pin shows a real endpoint;
//! - **commit**: on a `Commit` for an own `Probe`, pin, write the candidate the same way, become direct and
//!   send `CommitAck`; on a `CommitAck` while pinned, become direct;
//! - **fallback**: a pin that ends without a `CommitAck` writes the relay handle and sends
//!   `Probe{txid: the prober's txid, round, step: 0}` through the relay, now and after `T_PIN`; the prober
//!   skips the step when it receives it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use hopak_proto::{Candidate, CandidateClass, InBand};

use super::dynamic::{DynPath, Mode};
use super::peer::{Base, PeerPath};
use super::plan::{Step, plan_with_classes};
use super::{
    ATTEMPTS, Ctx, HOLD_MAX, HOLD_MIN, HOLD_POLL, MAX_DIRECT_MOBILE, OFFER_PAUSE, OFFER_TIMEOUT, OFFER_TRIES,
    PIN_SETTLE, Reflexive, STEP_LEN,
};
use crate::candidate::sanitise;
use crate::time::Mono;

/// The most distinct probe txids retained per responder commitment during a single `T_PIN` window.
/// A legitimate peer sends at most 4 attempts per step; 16 allows retries while capping heap growth and
/// `Commit` reflection from a hostile peer flooding stepped probes.
const MAX_COMMIT_TXIDS: usize = 16;

/// One round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Round {
    /// The offer id that names it.
    pub(super) id: u64,
    pub(super) start: Mono,
    pub(super) steps: Vec<Step>,
    /// The [`CandidateClass`] corresponding to each step's `to_peer` candidate.
    step_classes: Vec<Option<CandidateClass>>,
    /// The steps that are skipped for the rest of the round, by bit (step 1 is bit 0).
    skipped: u8,
    /// Whether this side attempts: false for a direct side that answers without leaving `Direct`.
    pub(super) attempting: bool,
    /// The index of the next attempt instant: four per step.
    next: usize,
    /// This side's stepped probes, by txid, with their step.
    probes: BTreeMap<u64, u32>,
    /// This side's commits as responder.
    commits: Vec<Commitment>,
    pub(super) t_pin: Duration,
    /// Whether the last step has ended; the round is over once no pin of it runs.
    over: bool,
}

/// A `Commit` this side sent for a step, as responder.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Commitment {
    step: u32,
    /// The txids of the prober's `Probe`s it answered; the first names the fallback.
    txids: Vec<u64>,
    /// When the pin of its first `Commit` ends.
    until: Mono,
}

/// An attempt in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Attempt {
    /// Pinned, waiting for [`PIN_SETTLE`].
    Settle {
        until: Mono,
        step: u32,
        candidate: SocketAddr,
    },
    /// The candidate is written and the `Probe` sent: the hold.
    Hold {
        since: Mono,
        poll: Mono,
        tx: u64,
        step: u32,
        candidate: SocketAddr,
    },
}

/// Work that waits for [`PIN_SETTLE`] after a new pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pending {
    /// The prober's half of a commit.
    Commit { at: Mono, txid: u64, step: u32 },
    /// The responder's answer to a `Probe`.
    Respond { at: Mono, txid: u64, step: u32 },
}

/// An offer this side sent and has no answer to yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OfferOut {
    id: u64,
    epoch: u64,
    candidates: Vec<Candidate>,
    sent: Mono,
    tries: u8,
}

impl OfferOut {
    pub(super) fn deadline(&self) -> Mono {
        self.sent.saturating_add(OFFER_TIMEOUT)
    }

    fn message(&self) -> InBand {
        InBand::PathOffer {
            offer_id: self.id,
            epoch: self.epoch,
            candidates: self.candidates.clone(),
        }
    }
}

impl Attempt {
    pub(super) fn deadline(&self) -> Mono {
        match *self {
            Self::Settle { until, .. } => until,
            Self::Hold { poll, .. } => poll,
        }
    }
}

impl Pending {
    pub(super) fn at(&self) -> Mono {
        match *self {
            Self::Commit { at, .. } | Self::Respond { at, .. } => at,
        }
    }
}

impl Round {
    fn new(
        id: u64,
        start: Mono,
        planned: Vec<(Step, Option<CandidateClass>)>,
        attempting: bool,
        t_pin: Duration,
    ) -> Self {
        let (steps, step_classes) = planned.into_iter().unzip();
        Self {
            id,
            start,
            steps,
            step_classes,
            skipped: 0,
            attempting,
            next: 0,
            probes: BTreeMap::new(),
            commits: Vec::new(),
            t_pin,
            over: false,
        }
    }

    /// When the last step ends.
    fn end(&self) -> Mono {
        let steps = u32::try_from(self.steps.len()).unwrap_or(u32::MAX);
        self.start.saturating_add(STEP_LEN.saturating_mul(steps))
    }

    /// The time of attempt instant `index`.
    fn instant(&self, index: usize) -> Option<Mono> {
        let step = u32::try_from(index / ATTEMPTS.len()).ok()?;
        let offset = ATTEMPTS.get(index % ATTEMPTS.len())?;
        Some(
            self.start
                .saturating_add(STEP_LEN.saturating_mul(step))
                .saturating_add(*offset),
        )
    }

    pub(super) fn deadline(&self) -> Option<Mono> {
        if self.over {
            return None;
        }
        let attempt = self
            .attempting
            .then(|| self.instant(self.next))
            .flatten()
            .filter(|_| self.next < self.steps.len() * ATTEMPTS.len());
        attempt.into_iter().chain([self.end()]).min()
    }

    fn step(&self, step: u32) -> Option<&Step> {
        self.steps.get(usize::try_from(step).ok()?.checked_sub(1)?)
    }

    fn peer_candidate(&self, step: u32) -> Option<Candidate> {
        let idx = usize::try_from(step).ok()?.checked_sub(1)?;
        let addr = self.steps.get(idx)?.to_peer?;
        let class = self.step_classes.get(idx).copied().flatten()?;
        Some(Candidate { class, addr })
    }

    fn skipped(&self, step: u32) -> bool {
        step.checked_sub(1)
            .and_then(|bit| 1_u8.checked_shl(bit))
            .is_none_or(|mask| self.skipped & mask != 0)
    }

    fn skip(&mut self, step: u32) {
        if let Some(mask) = step.checked_sub(1).and_then(|bit| 1_u8.checked_shl(bit)) {
            self.skipped |= mask;
        }
    }
}

impl DynPath {
    /// Whether an offer would go out once the back-off allows: an active relayed pair with no round.
    pub(super) fn wants_round(&self, base: &Base) -> bool {
        self.mode == Mode::Relayed
            && self.round.is_none()
            && self.offer.is_none()
            && self.via.is_some()
            && base.seen.last_active.is_some()
    }

    /// The round timers, in order: work after a settle, the attempt, a new attempt, the pin, the end of
    /// the round, the second fallback probe, the offer.
    pub(super) fn round_tick(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        self.pending_tick(base, ctx);
        self.attempt_tick(base, ctx);
        self.next_attempt(base, ctx);
        self.pin_tick(base, ctx);
        self.end_tick(base, ctx);
        if let Some((at, txid, round)) = self.second_probe
            && at <= ctx.now
        {
            self.second_probe = None;
            base.send(ctx, InBand::Probe { txid, round, step: 0 });
        }
        self.offer_tick(base, ctx);
    }

    /// The relay handle the round restores, through the pair's relay.
    fn round_handle(&self, base: &Base, ctx: &Ctx<'_>) -> Option<SocketAddr> {
        let via = self.via.or_else(|| ctx.first_relay())?;
        base.handle(ctx, via)
    }

    /// What a write of the candidate expects to replace: the relay handle the snapshot shows, which may lie
    /// through another relay than the round's if the peer moved to it, or else the round's handle. The
    /// snapshot is one taken after the pin settled, so the endpoint has since moved to real addresses
    /// only, and a write that expected a relay handle leaves a real endpoint either way (section 6.4).
    fn written_over(&self, base: &Base, ctx: &Ctx<'_>) -> Option<SocketAddr> {
        base.seen
            .endpoint
            .filter(|endpoint| !ctx.is_real(Some(*endpoint)))
            .or_else(|| self.round_handle(base, ctx))
    }

    fn pending_tick(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        let Some(pending) = self.pending.filter(|p| p.at() <= ctx.now) else {
            return;
        };
        self.pending = None;
        match pending {
            Pending::Commit { txid, step, .. } => self.finish_commit(base, ctx, txid, step),
            Pending::Respond { txid, step, .. } => self.respond(base, ctx, txid, step),
        }
    }

    fn attempt_tick(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        let now = ctx.now;
        let Some(attempt) = self.attempt else {
            return;
        };
        let Some(handle) = self.round_handle(base, ctx) else {
            return;
        };
        match attempt {
            Attempt::Settle {
                until,
                step,
                candidate,
            } => {
                if until > now {
                    return;
                }
                let Some(round) = self.round.as_mut() else {
                    self.attempt = None;
                    return;
                };
                let txid = ctx.rng.id();
                round.probes.insert(txid, step);
                let round_id = round.id;
                let expect = base
                    .seen
                    .endpoint
                    .filter(|endpoint| !ctx.is_real(Some(*endpoint)))
                    .unwrap_or(handle);
                base.set_endpoint_if(ctx, expect, candidate);
                base.send(
                    ctx,
                    InBand::Probe {
                        txid,
                        round: round_id,
                        step,
                    },
                );
                self.attempt = Some(Attempt::Hold {
                    since: now,
                    poll: now.saturating_add(HOLD_POLL),
                    tx: base.seen.tx,
                    step,
                    candidate,
                });
            }
            Attempt::Hold {
                since,
                tx,
                step,
                candidate,
                ..
            } => {
                let held = now.since(since);
                if (base.seen.tx > tx && held >= HOLD_MIN) || held >= HOLD_MAX {
                    self.attempt = None;
                    base.pin.hold = false;
                    if base.pin.until.is_none() {
                        base.unpin(ctx);
                        base.set_endpoint_if(ctx, candidate, handle);
                    }
                } else {
                    self.attempt = Some(Attempt::Hold {
                        since,
                        poll: now.saturating_add(HOLD_POLL),
                        tx,
                        step,
                        candidate,
                    });
                }
            }
        }
    }

    /// Starts the attempt of the latest instant that is due, if the step can be attempted.
    fn next_attempt(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        let now = ctx.now;
        let Some(round) = self.round.as_mut() else {
            return;
        };
        if !round.attempting || round.over {
            return;
        }
        let total = round.steps.len() * ATTEMPTS.len();
        let mut due = None;
        while round.next < total && round.instant(round.next).is_some_and(|at| at <= now) {
            due = Some(round.next);
            round.next += 1;
        }
        let Some(index) = due else {
            return;
        };
        let Ok(step) = u32::try_from(index / ATTEMPTS.len() + 1) else {
            return;
        };
        let busy = self.attempt.is_some() || self.pending.is_some() || base.pin.until.is_some();
        if busy || self.mode != Mode::Probing || round.skipped(step) {
            return;
        }
        let Some(cand) = round.peer_candidate(step) else {
            return;
        };
        let Some(candidate) = usable_candidate(ctx, cand) else {
            return;
        };
        base.pin(ctx);
        base.pin.hold = true;
        self.attempt = Some(Attempt::Settle {
            until: now.saturating_add(PIN_SETTLE),
            step,
            candidate,
        });
    }

    /// The end of a timed pin: lifted once the pair is direct; a fallback for every `Commit` that no
    /// `CommitAck` answered (section 6.4 and row 101).
    fn pin_tick(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        let now = ctx.now;
        if !base.pin.on {
            // Maintain `pin.until.is_some() ==> pin.on` so probing can never wedge on a stale deadline.
            base.pin.until = None;
            return;
        }
        if base.pin.hold || base.pin.until.is_none_or(|until| until > now) {
            return;
        }
        // Without a `Commit` that waits for its `CommitAck`, the pin protected a commit of this side's own
        // and the pair is direct.
        if self.round.as_ref().is_none_or(|round| round.commits.is_empty()) {
            base.unpin(ctx);
            return;
        }
        if self.via.is_none() {
            self.via = ctx.pick_relay(None).or_else(|| ctx.first_relay());
        }
        let handle = self.round_handle(base, ctx);
        // A side that answered the round from `Direct` falls back too: the peer is not direct, and this
        // side's `Commit` or the peer's `CommitAck` did not cross the direct path.
        if self.mode == Mode::Direct {
            self.mode = Mode::Relayed;
            self.via_since = now;
            base.set_keepalive(ctx, 0);
        }
        let Some(round) = self.round.as_mut() else {
            base.unpin(ctx);
            return;
        };
        let commits = std::mem::take(&mut round.commits);
        let (round_id, t_pin) = (round.id, round.t_pin);
        for commit in &commits {
            round.skip(commit.step);
        }
        base.unpin(ctx);
        if let Some(handle) = handle {
            base.set_endpoint(ctx, handle);
            base.seen.endpoint = Some(handle);
        }
        for commit in &commits {
            if let Some(txid) = commit.txids.first().copied() {
                base.send(
                    ctx,
                    InBand::Probe {
                        txid,
                        round: round_id,
                        step: 0,
                    },
                );
                self.second_probe = Some((now.saturating_add(t_pin), txid, round_id));
            }
        }
    }

    /// The end of a round: past its last step and with no pin of it left, a failed round puts the pair
    /// back on the relay with the back-off.
    fn end_tick(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        let now = ctx.now;
        let Some(round) = self.round.as_mut() else {
            return;
        };
        if round.end() <= now {
            round.over = true;
        }
        if !round.over || base.pin.on || self.attempt.is_some() || self.pending.is_some() {
            return;
        }
        let attempting = round.attempting;
        self.round = None;
        if attempting && self.mode == Mode::Probing {
            self.mode = Mode::Relayed;
            self.round_failed(now);
        }
    }

    /// Ends a round before its time (a network change, a newer offer): the pin is lifted and the relay
    /// handle restored.
    pub(super) fn abort_round(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        let handle = self.round_handle(base, ctx);
        let held = match self.attempt {
            Some(Attempt::Hold { candidate, .. }) => Some(candidate),
            Some(Attempt::Settle { .. }) | None => None,
        };
        let committed = self.round.as_ref().is_some_and(|round| !round.commits.is_empty());
        base.unpin(ctx);
        if let Some(handle) = handle {
            if committed {
                base.set_endpoint(ctx, handle);
            } else if let Some(candidate) = held {
                base.set_endpoint_if(ctx, candidate, handle);
            }
        }
        self.attempt = None;
        self.pending = None;
        self.round = None;
        if self.mode == Mode::Probing {
            self.mode = Mode::Relayed;
        }
    }

    fn offer_tick(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        let now = ctx.now;
        if let Some(offer) = self.offer.as_mut() {
            if offer.deadline() > now {
                return;
            }
            if offer.tries < OFFER_TRIES {
                offer.tries += 1;
                offer.sent = now;
                let message = offer.message();
                base.send(ctx, message);
            } else {
                self.offer = None;
                self.round_failed(now);
            }
            return;
        }
        let due = self.next_round.is_none_or(|at| at <= now);
        if !due || !self.wants_round(base) || !base.seen.active(now) || ctx.reflexive == Reflexive::Refreshing
        {
            return;
        }
        if ctx.reflexive == Reflexive::Stale {
            // The reflexive address is refreshed by a `Probe` to the relays before a round (section 6.2).
            ctx.refresh_wanted = true;
            return;
        }
        let offer = OfferOut {
            id: ctx.rng.id(),
            epoch: ctx.epoch,
            candidates: ctx.candidates.to_vec(),
            sent: now,
            tries: 1,
        };
        base.send(ctx, offer.message());
        self.offer = Some(offer);
    }

    /// Takes an in-band message other than a `Head` and a plain `Probe`.
    pub(super) fn in_band(&mut self, base: &mut Base, ctx: &mut Ctx<'_>, msg: &InBand) {
        match msg {
            InBand::Probe { txid, round, step: 0 } => {
                self.fallback_seen(*txid, *round);
                base.answer_probe(ctx, *txid);
            }
            InBand::Probe { txid, round, step } => self.stepped_probe(base, ctx, *txid, *round, *step),
            InBand::ProbeAck { txid, .. } => self.probe_acked(base, ctx, *txid),
            InBand::PathOffer {
                offer_id,
                epoch,
                candidates,
            } => self.offered(base, ctx, *offer_id, *epoch, candidates),
            InBand::PathAnswer {
                offer_id,
                epoch,
                candidates,
                declined,
            } => self.answered(base, ctx, *offer_id, *epoch, candidates, *declined),
            InBand::Commit { txid } => self.commit_received(base, ctx, *txid),
            InBand::CommitAck { txid } => self.commit_acked(base, ctx, *txid),
            InBand::Head { .. } => {}
        }
    }

    /// A fallback `Probe` names a probe of this side's round: the peer gave up the step, so this side
    /// skips it too (row 101).
    fn fallback_seen(&mut self, txid: u64, round_id: u64) {
        if let Some(round) = self.round.as_mut().filter(|round| round.id == round_id)
            && let Some(step) = round.probes.get(&txid).copied()
        {
            round.skip(step);
        }
    }

    /// A `Probe` with a step: this side is the responder.
    fn stepped_probe(&mut self, base: &mut Base, ctx: &mut Ctx<'_>, txid: u64, round_id: u64, step: u32) {
        let now = ctx.now;
        let Some(round) = self.round.as_mut().filter(|round| round.id == round_id) else {
            // A step of a round this side does not know proves nothing (section 6.4).
            base.answer_probe(ctx, txid);
            return;
        };
        if round.step(step).is_none() || round.skipped(step) {
            return;
        }
        if let Some(commit) = round.commits.iter_mut().find(|commit| commit.step == step) {
            // A later `Probe` of a step already answered: answered again while the first pin runs, and the
            // pin is not renewed (row 101).
            if commit.until > now && base.pin.on {
                if !commit.txids.contains(&txid) {
                    if commit.txids.len() >= MAX_COMMIT_TXIDS {
                        return;
                    }
                    commit.txids.push(txid);
                }
                base.send(ctx, InBand::Commit { txid });
            }
            return;
        }
        if self.pending.is_some() {
            return;
        }
        base.pin(ctx);
        // The answer reads a snapshot taken once the pin is in force, also when the pin is an attempt's
        // that is still settling: before that a relayed datagram may have moved the endpoint, to another
        // relay's handle too. A step without a candidate for the prober reads one taken after this `Probe`
        // arrived, which shows where WireGuard roamed: the next tick's.
        let candidate = round.step(step).is_some_and(|s| s.to_peer.is_some());
        let fresh = candidate && base.seen.at.is_some_and(|at| at >= base.pin.settled);
        if fresh {
            self.respond(base, ctx, txid, step);
        } else {
            let at = now.max(base.pin.settled);
            self.pending = Some(Pending::Respond { at, txid, step });
        }
    }

    /// The responder's answer, once the pin settled: the step's candidate is written and `Commit` sent; a
    /// step without one is answered only when the snapshot shows a real endpoint.
    fn respond(&mut self, base: &mut Base, ctx: &mut Ctx<'_>, txid: u64, step: u32) {
        let handle = self.written_over(base, ctx);
        let Some(round) = self.round.as_mut() else {
            return;
        };
        let to_peer = round.peer_candidate(step);
        match (to_peer, handle) {
            (Some(cand), Some(handle)) => {
                let Some(candidate) = usable_candidate(ctx, cand) else {
                    if !base.pin.hold && base.pin.until.is_none() {
                        base.unpin(ctx);
                    }
                    return;
                };
                base.set_endpoint_if(ctx, handle, candidate);
            }
            (None, _) if ctx.is_real(base.seen.endpoint) => {}
            (Some(_) | None, _) => {
                if !base.pin.hold && base.pin.until.is_none() {
                    base.unpin(ctx);
                }
                return;
            }
        }
        let until = ctx.now.saturating_add(round.t_pin);
        round.commits.push(Commitment {
            step,
            txids: vec![txid],
            until,
        });
        if base.pin.on {
            base.pin.until = Some(base.pin.until.map(|known| known.max(until)).unwrap_or(until));
        }
        // An attempt in progress stops: this side keeps its endpoint until its pin ends.
        if let Some(Attempt::Settle { .. } | Attempt::Hold { .. }) = self.attempt.take() {
            base.pin.hold = false;
        }
        base.send(ctx, InBand::Commit { txid });
    }

    /// A `Commit` for one of this side's `Probe`s: the prober's half of the commit.
    fn commit_received(&mut self, base: &mut Base, ctx: &mut Ctx<'_>, txid: u64) {
        let Some(round) = self.round.as_ref() else {
            return;
        };
        let Some(step) = round.probes.get(&txid).copied() else {
            return;
        };
        if round.skipped(step) || matches!(self.pending, Some(Pending::Commit { .. })) {
            return;
        }
        base.pin(ctx);
        if base.seen.at.is_some_and(|at| at >= base.pin.settled) {
            self.finish_commit(base, ctx, txid, step);
        } else {
            self.pending = Some(Pending::Commit {
                at: ctx.now.max(base.pin.settled),
                txid,
                step,
            });
        }
    }

    /// The prober commits: the candidate is written with `SetEndpointIf{expect: relay handle}`, the pair is
    /// direct, and `CommitAck` goes out under a pin that runs for `T_PIN`.
    fn finish_commit(&mut self, base: &mut Base, ctx: &mut Ctx<'_>, txid: u64, step: u32) {
        let handle = self.written_over(base, ctx);
        let Some(round) = self.round.as_ref() else {
            return;
        };
        let (peer_cand, t_pin) = (round.peer_candidate(step), round.t_pin);
        if let Some(cand) = peer_cand {
            let Some(candidate) = usable_candidate(ctx, cand) else {
                if !base.pin.hold && base.pin.until.is_none() {
                    base.unpin(ctx);
                }
                return;
            };
            if let Some(handle) = handle {
                base.set_endpoint_if(ctx, handle, candidate);
            }
        }
        let until = ctx.now.saturating_add(t_pin);
        if base.pin.on {
            base.pin.until = Some(base.pin.until.map(|known| known.max(until)).unwrap_or(until));
        }
        self.direct(base, ctx);
        base.send(ctx, InBand::CommitAck { txid });
    }

    /// A `CommitAck` for one of this side's `Commit`s while the pin runs: the pair is direct.
    fn commit_acked(&mut self, base: &mut Base, ctx: &mut Ctx<'_>, txid: u64) {
        let acked = self
            .round
            .as_ref()
            .is_some_and(|round| round.commits.iter().any(|commit| commit.txids.contains(&txid)));
        if acked && base.pin.on {
            self.direct(base, ctx);
        }
    }

    /// A `PathOffer` from the peer (sections 6.3 and 6.5).
    fn offered(
        &mut self,
        base: &mut Base,
        ctx: &mut Ctx<'_>,
        offer_id: u64,
        epoch: u64,
        theirs: &[Candidate],
    ) {
        let now = ctx.now;
        if self.peer_epoch.is_some_and(|known| epoch < known) {
            return;
        }
        if let Some((answered, answer)) = &self.answered
            && *answered == offer_id
        {
            let answer = answer.clone();
            base.send(ctx, answer);
            return;
        }
        if self.offer.is_some() && ctx.me < base.cfg.node {
            // Both offered at once: the offer of the lower node id stands.
            return;
        }
        if self.accepted_at.is_some_and(|at| now.since(at) < OFFER_PAUSE) {
            return;
        }
        self.offer = None;
        self.accepted_at = Some(now);
        let theirs = sanitise_candidates(ctx, theirs);
        self.learn(epoch, &theirs);
        let declined = ctx.first_relay().is_none()
            || (ctx.own.mobile
                && (!base.seen.active(now)
                    || (self.mode != Mode::Direct && ctx.direct_peers >= MAX_DIRECT_MOBILE)));
        let mine = ctx.candidates.to_vec();
        let answer = InBand::PathAnswer {
            offer_id,
            epoch: ctx.epoch,
            candidates: mine.clone(),
            declined,
        };
        base.send(ctx, answer.clone());
        self.answered = Some((offer_id, answer));
        if declined {
            return;
        }
        // A side that is still direct answers the round without leaving `Direct`: it responds to the
        // peer's attempts and makes none (row 151).
        let direct = self.mode == Mode::Direct && ctx.is_real(base.seen.endpoint);
        if !direct {
            if self.round.is_some() {
                self.abort_round(base, ctx);
            }
            if self.mode == Mode::Direct
                && let Some(relay) = base.seen.endpoint.and_then(|addr| ctx.relay_of(addr))
            {
                self.relayed(base, ctx, relay, false);
            }
        }
        self.start_round(base, ctx, offer_id, (mine, theirs), !direct);
    }

    /// A `PathAnswer` to this side's offer.
    fn answered(
        &mut self,
        base: &mut Base,
        ctx: &mut Ctx<'_>,
        offer_id: u64,
        epoch: u64,
        theirs: &[Candidate],
        declined: bool,
    ) {
        let now = ctx.now;
        let Some(offer) = self.offer.take_if(|offer| offer.id == offer_id) else {
            return;
        };
        base.relay_rtt = Some(now.since(offer.sent));
        let theirs = sanitise_candidates(ctx, theirs);
        self.learn(epoch, &theirs);
        if declined || self.mode != Mode::Relayed {
            // The offerer waits for the other side to offer (section 6.5).
            self.round_failed(now);
            return;
        }
        self.start_round(base, ctx, offer_id, (offer.candidates, theirs), true);
    }

    /// Takes the peer's candidates; new ones shorten the back-off by one step, once per step.
    fn learn(&mut self, epoch: u64, theirs: &[Candidate]) {
        let new = self.peer_epoch != Some(epoch) || self.peer_candidates != theirs;
        self.peer_epoch = Some(epoch);
        self.peer_candidates = theirs.to_vec();
        if new && !self.shortened && self.failures > 0 {
            self.failures -= 1;
            self.shortened = true;
        }
    }

    /// Starts round `id` from the two lists, this side's first; the first attempt instant is now.
    fn start_round(
        &mut self,
        base: &mut Base,
        ctx: &mut Ctx<'_>,
        id: u64,
        (mine, theirs): (Vec<Candidate>, Vec<Candidate>),
        attempting: bool,
    ) {
        let t_pin = PeerPath::t_pin(base);
        let planned = plan_with_classes(ctx.me, base.cfg.node, &mine, &theirs);
        self.last_lists = Some((mine, theirs));
        if attempting {
            if self.via.is_none() {
                self.via = ctx.pick_relay(base.seen.endpoint).or_else(|| ctx.first_relay());
            }
            self.mode = Mode::Probing;
            self.suspect = None;
        }
        self.round = Some(Round::new(id, ctx.now, planned, attempting, t_pin));
        self.next_attempt(base, ctx);
    }
}

/// Validates a peer candidate under its declared [`CandidateClass`] and rejects addresses belonging to
/// this node's own local interfaces.
fn usable_candidate(ctx: &Ctx<'_>, cand: Candidate) -> Option<SocketAddr> {
    let addr = sanitise(ctx.plan, cand.class, cand.addr).ok()?;
    if ctx.local.is_some_and(|net| net.is_own(addr.ip())) {
        return None;
    }
    Some(addr)
}

/// Filters incoming peer candidates on ingestion using each candidate's declared class plus `!is_own()`.
fn sanitise_candidates(ctx: &Ctx<'_>, theirs: &[Candidate]) -> Vec<Candidate> {
    theirs
        .iter()
        .filter_map(|&cand| {
            let addr = usable_candidate(ctx, cand)?;
            Some(Candidate {
                class: cand.class,
                addr,
            })
        })
        .collect()
}
