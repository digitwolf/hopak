//! The path to a static peer: always direct, and reselected among its candidates by `Probe` when the network
//! changes, after a long sleep and when the peer goes stale (DESIGN.md section 6.6, "Static peers", case e
//! of section 6.1).

use std::collections::BTreeMap;
use std::net::SocketAddr;

use super::config::SiteKey;
use super::peer::{Base, Sent};
use super::plan::is_private;
use super::{Action, Ctx, HUB_ROTATE, PROBE_WAIT};
use crate::time::Mono;

/// A static peer's path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FixedPath {
    phase: Phase,
    /// The candidate that answered last, per site.
    winners: BTreeMap<SiteKey, SocketAddr>,
}

/// Where a static peer's reselection stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// Nothing to do.
    Settled,
    /// A `Probe` asks whether the current endpoint still works, until then.
    Check { until: Mono },
    /// The candidates are tried in `order`; `index` is written, until `until`.
    Reselect {
        order: Vec<SocketAddr>,
        index: usize,
        /// Whether a whole pass went unanswered or there is no session: each candidate is kept for
        /// [`HUB_ROTATE`], so that WireGuard's own initiations reach it.
        rotate: bool,
        until: Mono,
    },
}

impl FixedPath {
    pub(super) fn new() -> Self {
        Self {
            phase: Phase::Settled,
            winners: BTreeMap::new(),
        }
    }

    pub(super) fn deadline(&self) -> Option<Mono> {
        match &self.phase {
            Phase::Settled => None,
            Phase::Check { until } | Phase::Reselect { until, .. } => Some(*until),
        }
    }

    /// The stale check when `TRUST` lapses, and the timers.
    pub(super) fn tick(&mut self, base: &mut Base, ctx: &mut Ctx<'_>, stats: bool) {
        let now = ctx.now;
        match &mut self.phase {
            Phase::Settled => {
                if stats && base.seen.trust_lapsed(now) {
                    base.seen.unanswered_since = None;
                    self.check(base, ctx);
                }
            }
            Phase::Check { until } => {
                if *until <= now {
                    self.reselect(base, ctx);
                }
            }
            Phase::Reselect {
                order,
                index,
                rotate,
                until,
            } => {
                if *until > now {
                    return;
                }
                *index += 1;
                if *index >= order.len() {
                    *index = 0;
                    *rotate = true;
                }
                let (candidate, rotate) = (order.get(*index).copied(), *rotate);
                self.try_candidate(base, ctx, candidate, rotate);
            }
        }
    }

    /// Asks with a `Probe` whether the current endpoint still works (a short wake, a lapsed `TRUST`).
    pub(super) fn check(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        if matches!(self.phase, Phase::Reselect { .. }) {
            return;
        }
        base.probe_now(ctx);
        self.phase = Phase::Check {
            until: ctx.now.saturating_add(PROBE_WAIT),
        };
    }

    /// Starts a reselection: the candidates in order, the first written at once (section 6.6).
    pub(super) fn reselect(&mut self, base: &mut Base, ctx: &mut Ctx<'_>) {
        if base.cfg.named {
            ctx.out.push(Action::Resolve { peer: base.cfg.node });
        }
        let order = self.order(base, ctx);
        let rotate = !base.seen.session(ctx.now);
        let first = order.first().copied();
        self.phase = Phase::Reselect {
            order,
            index: 0,
            rotate,
            until: ctx.now,
        };
        self.try_candidate(base, ctx, first, rotate);
    }

    /// Writes a candidate and probes it.
    fn try_candidate(
        &mut self,
        base: &mut Base,
        ctx: &mut Ctx<'_>,
        candidate: Option<SocketAddr>,
        rotate: bool,
    ) {
        let wait = if rotate { HUB_ROTATE } else { PROBE_WAIT };
        if let Phase::Reselect { until, .. } = &mut self.phase {
            *until = ctx.now.saturating_add(wait);
        }
        let Some(candidate) = candidate else {
            return;
        };
        base.set_endpoint(ctx, candidate);
        base.seen.endpoint = Some(candidate);
        base.probe_now(ctx);
    }

    /// The candidates in the order of section 6.6: the winner remembered for this site, on-link local
    /// addresses, static endpoints, global addresses, the other local addresses.
    fn order(&self, base: &Base, ctx: &Ctx<'_>) -> Vec<SocketAddr> {
        let site = ctx.local.and_then(|net| net.site);
        let on_link = |addr: &SocketAddr| ctx.local.is_some_and(|net| net.on_link(addr.ip()));
        let locals = &base.cfg.locals;
        let winner = site.and_then(|site| self.winners.get(&site).copied());
        let mut order: Vec<SocketAddr> = Vec::new();
        let candidates = winner
            .into_iter()
            .chain(
                locals
                    .iter()
                    .filter(|a| is_private(a.ip()) && on_link(a))
                    .copied(),
            )
            .chain(base.cfg.statics.iter().copied())
            .chain(locals.iter().filter(|a| !is_private(a.ip())).copied())
            .chain(
                locals
                    .iter()
                    .filter(|a| is_private(a.ip()) && !on_link(a))
                    .copied(),
            );
        for candidate in candidates {
            if !order.contains(&candidate) {
                order.push(candidate);
            }
        }
        order
    }

    /// A `ProbeAck` answered one of this node's probes.
    pub(super) fn acked(&mut self, base: &mut Base, ctx: &mut Ctx<'_>, sent: Sent) {
        match &self.phase {
            Phase::Settled => {}
            Phase::Check { .. } => self.phase = Phase::Settled,
            Phase::Reselect { order, .. } => {
                // The candidate that was written when the answered probe left is the winner; an answer to
                // a probe from before the reselection proves nothing about the candidates.
                let Some(winner) = sent.written.filter(|written| order.contains(written)) else {
                    return;
                };
                if let Some(site) = ctx.local.and_then(|net| net.site) {
                    self.winners.insert(site, winner);
                }
                base.seen.unanswered_since = None;
                self.phase = Phase::Settled;
            }
        }
    }

    /// What the peer's names resolved to: the static candidates from now on, and a reselection that runs
    /// starts again with them.
    pub(super) fn resolved(&mut self, base: &mut Base, ctx: &mut Ctx<'_>, addrs: &[SocketAddr]) {
        base.cfg.statics = addrs.to_vec();
        if let Phase::Reselect { rotate, .. } = &self.phase {
            let rotate = *rotate;
            let order = self.order(base, ctx);
            let first = order.first().copied();
            self.phase = Phase::Reselect {
                order,
                index: 0,
                rotate,
                until: ctx.now,
            };
            self.try_candidate(base, ctx, first, rotate);
        }
    }
}
