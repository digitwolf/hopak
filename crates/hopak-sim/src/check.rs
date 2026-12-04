//! What a run must show, judged from the model and never from what the path managers report (DESIGN.md
//! sections 6.4 to 6.6 and 16.2, M3 exit criteria 3 and 6).
//!
//! - [`Check::Rules`], always: no breach of the pin rules of section 6.4, and the run did not get stuck.
//! - [`Check::Converged`], when the pair has traffic: both ways, 90 % of what was sent from 10 s to 1 s
//!   before the end arrived; where the direct path works one way only at the end, less what one round costs
//!   there, a `T_PIN` and half a second of dead candidates, since the back-off's rounds go on (section 6.4).
//! - [`Check::IdleRelayed`], when the pair is idle: both endpoints are relay handles at the end.
//! - [`Check::EasyDirect`], with traffic, NATs that allow a direct path, and no cut at the end: both
//!   endpoints are real addresses at the end.
//! - [`Check::HardRelayed`], with traffic and NATs that allow none: both endpoints are relay handles at the
//!   end.
//! - [`Check::LanLocal`], with traffic, one LAN and no cut at the end: each endpoint is the other's LAN
//!   address at the end.
//! - [`Check::CutFallsBack`], when the direct path of a pair with traffic is cut: both endpoints are relay
//!   handles 10 s later, and 80 % of the next 2 s arrives (M3 exit criterion 3).
//! - [`Check::BulkDirect`], with bulk traffic, NATs that allow a direct path and a path that works both
//!   ways: both endpoints are real addresses before the bulk traffic ends, 37 s after it started (M3 exit
//!   criterion 3, "direct at both ends within one round", with the rounds that loss may cost).
//! - [`Check::OneWayCost`], with traffic on a path that works one way only: no flow loses more than 1.5 s of
//!   datagrams in a row, that is one `T_PIN` with its margin (row 101).
//! - [`Check::LossBound`], for the first upgrade of a pair with traffic, without link loss, on a direct
//!   path open both ways: it lost at most 2 x (what was in flight through the relay + the traffic of
//!   `PIN_SETTLE` + the traffic of the direct round trip beyond the shortest hold) + 1 datagram.
//!
//! The loss bound is spike S2's (row 101), and holds where S2 measured it: a direct path that lets the
//! first datagram in either way. Behind a filtering NAT the first attempt of a round may be dropped, and
//! what its hold costs is the cost of a dead candidate (section 6.4), which the bound does not cover. S2
//! ran unshaped, where the `Commit` returns inside the hold; where the direct round trip is longer, the
//! prober restores the relay handle before the `Commit` arrives, and what it sends through the relay until
//! then meets the responder's pin (row 156).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use hopak_core::Mono;
use hopak_core::path::{HOLD_MIN, PIN_SETTLE, T_PIN_MAX};

use crate::net::{Attach, LAN_DELAY};
use crate::scenario::{
    A, B, BULK_UNTIL, CUT_AT, END, Layout, MOVE_AT, ONE_WAY_UNTIL, RELAY, Scenario, TRAFFIC_START, Traffic,
};
use crate::world::World;

/// How long both endpoints must stay real for a direct span to count as an upgrade, and not as the
/// moment of an attempt.
const UPGRADE_LASTS: Duration = Duration::from_secs(2);

/// The checks of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Check {
    /// The pin rules held and the run did not get stuck.
    Rules,
    /// Traffic flows at the end.
    Converged,
    /// An idle pair stays on the relay.
    IdleRelayed,
    /// A pair the NATs allow goes direct.
    EasyDirect,
    /// A pair the NATs keep apart stays relayed.
    HardRelayed,
    /// A pair on one LAN goes direct on its local addresses.
    LanLocal,
    /// A cut direct path falls back to the relay within 10 s.
    CutFallsBack,
    /// An upgrade keeps S2's loss bound.
    LossBound,
    /// A pair with bulk traffic goes direct.
    BulkDirect,
    /// A path that works one way only costs one `T_PIN` per step.
    OneWayCost,
}

impl Check {
    /// Every check.
    pub const ALL: [Self; 10] = [
        Self::Rules,
        Self::Converged,
        Self::IdleRelayed,
        Self::EasyDirect,
        Self::HardRelayed,
        Self::LanLocal,
        Self::CutFallsBack,
        Self::LossBound,
        Self::BulkDirect,
        Self::OneWayCost,
    ];
}

/// What a run showed.
#[derive(Debug, Clone)]
pub struct Report {
    /// The scenario.
    pub scenario: Scenario,
    /// The checks that applied.
    pub applied: BTreeSet<Check>,
    /// What failed, one line each, beginning with the check.
    pub failures: Vec<String>,
    /// The run's trace.
    pub trace: String,
    /// When the pair first became direct on both ends, if it did.
    pub upgraded_at: Option<Mono>,
    /// What share of each flow arrived, per 10 s of the run, for a look at one run.
    pub deliveries: String,
}

/// Judges a finished run.
pub fn judge(scenario: &Scenario, world: &World) -> Report {
    let mut report = Report {
        scenario: scenario.clone(),
        applied: BTreeSet::new(),
        failures: Vec::new(),
        trace: world.trace.clone(),
        upgraded_at: world
            .direct_spans
            .iter()
            .find(|(start, end)| end.unwrap_or(END).since(*start) >= UPGRADE_LASTS)
            .map(|(at, _)| *at),
        deliveries: deliveries(world),
    };
    report.applied.insert(Check::Rules);
    for violation in &world.violations {
        report.fail(Check::Rules, violation);
    }
    let judge = Judge { scenario, world };
    judge.at_the_end(&mut report);
    judge.cut(&mut report);
    judge.bulk_and_one_way(&mut report);
    loss_bound(scenario, world, &mut report);
    report
}

impl Report {
    fn fail(&mut self, check: Check, why: impl std::fmt::Display) {
        self.failures.push(format!("{check:?}: {why}"));
    }
}

/// A run and its scenario, for the checks.
struct Judge<'a> {
    scenario: &'a Scenario,
    world: &'a World,
}

/// The endpoints of the pair at a sample: A's endpoint for B and B's for A.
type Pair = (Option<SocketAddr>, Option<SocketAddr>);

impl Judge<'_> {
    fn sample(&self, name: &str) -> Pair {
        self.world.samples.get(name).copied().unwrap_or_default()
    }

    fn relayed(&self, (a, b): Pair) -> bool {
        a.is_some() && b.is_some() && !self.world.is_real(a) && !self.world.is_real(b)
    }

    fn direct(&self, (a, b): Pair) -> bool {
        self.world.is_real(a) && self.world.is_real(b)
    }

    fn busy(&self) -> bool {
        self.scenario.traffic != Traffic::Idle
    }

    /// Converged or idle on the relay, and where the pair ends against what the NATs allow.
    fn at_the_end(&self, report: &mut Report) {
        let (scenario, world) = (self.scenario, self.world);
        let end = self.sample("end");
        if self.busy() {
            report.applied.insert(Check::Converged);
            let from = END.saturating_sub_duration(Duration::from_secs(10));
            let to = END.saturating_sub_duration(Duration::from_secs(1));
            // A one-way path at the end is still tried at the back-off, and a round costs a `T_PIN` and
            // its dead candidates' holds (section 6.4).
            let one_way_at_end = scenario.cut.is_some_and(|cut| cut.oneway && !cut.heals);
            let round_cost = T_PIN_MAX.saturating_add(Duration::from_millis(500)).as_secs_f64()
                / to.since(from).as_secs_f64();
            let least = if one_way_at_end { 0.9 - round_cost } else { 0.9 };
            for flow in world.flows.iter().filter(|flow| flow.stop >= END) {
                let share = flow.delivered(from, to).unwrap_or(0.0);
                if share < least {
                    let why = format!("n{}->n{} delivered {share:.2} at the end", flow.from, flow.to);
                    report.fail(Check::Converged, why);
                }
            }
        } else {
            report.applied.insert(Check::IdleRelayed);
            if !self.relayed(end) {
                report.fail(Check::IdleRelayed, format!("idle pair ends on {end:?}"));
            }
        }
        // A path that worked one way only leaves the back-off at 2 min when it is repaired, past the end.
        let cut_at_end = scenario.cut.is_some_and(|cut| !cut.heals) || scenario.one_way;
        if self.busy() && !cut_at_end {
            if scenario.direct_possible() {
                report.applied.insert(Check::EasyDirect);
                if !self.direct(end) {
                    report.fail(Check::EasyDirect, format!("pair ends on {end:?}"));
                }
            }
            if let Layout::SameLan(_) = scenario.layout {
                report.applied.insert(Check::LanLocal);
                let lan = |node| world.net.attach.get(&node).copied().map(Attach::local);
                if end != (lan(B), lan(A)) {
                    report.fail(Check::LanLocal, format!("pair ends on {end:?}, not on its LAN"));
                }
            }
        }
        if self.busy() && !scenario.direct_possible() {
            report.applied.insert(Check::HardRelayed);
            if !self.relayed(end) {
                report.fail(Check::HardRelayed, format!("pair ends on {end:?}"));
            }
        }
    }

    /// A cut direct path falls back to the relay (M3 exit criterion 3).
    fn cut(&self, report: &mut Report) {
        if !self.busy() || self.scenario.cut.is_none() || !self.direct(self.sample("cut")) {
            return;
        }
        report.applied.insert(Check::CutFallsBack);
        let later = self.sample("cut+10s");
        if !self.relayed(later) {
            report.fail(
                Check::CutFallsBack,
                format!("10 s after the cut the pair is on {later:?}"),
            );
        }
        let from = CUT_AT.saturating_add(Duration::from_secs(10));
        let to = from.saturating_add(Duration::from_secs(2));
        for flow in &self.world.flows {
            if let Some(share) = flow.delivered(from, to)
                && share < 0.8
            {
                let why = format!(
                    "n{}->n{} delivered {share:.2} after the fallback",
                    flow.from, flow.to
                );
                report.fail(Check::CutFallsBack, why);
            }
        }
    }

    /// Bulk traffic goes direct; a path that works one way only costs one `T_PIN` at a time.
    fn bulk_and_one_way(&self, report: &mut Report) {
        let scenario = self.scenario;
        if scenario.traffic == Traffic::Bulk && scenario.direct_possible_at_start() && !scenario.one_way {
            report.applied.insert(Check::BulkDirect);
            let bulk = self.sample("bulk");
            if !self.direct(bulk) {
                report.fail(
                    Check::BulkDirect,
                    format!("under bulk traffic the pair is on {bulk:?}"),
                );
            }
        }
        if self.busy() && scenario.one_way {
            report.applied.insert(Check::OneWayCost);
            for flow in &self.world.flows {
                let (gap, at) = flow.longest_loss(TRAFFIC_START, ONE_WAY_UNTIL);
                if gap > Duration::from_millis(1500) {
                    let why = format!("n{}->n{} lost {gap:?} in a row from {at}", flow.from, flow.to);
                    report.fail(Check::OneWayCost, why);
                }
            }
        }
    }
}

/// What share of each flow arrived, per 10 s.
fn deliveries(world: &World) -> String {
    let mut out = String::new();
    for flow in &world.flows {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write on String is infallible"
        )]
        let _ = write!(out, "n{}->n{}:", flow.from, flow.to);
        for tens in 0..12_u64 {
            let from = Mono::from_millis(tens * 10_000);
            match flow.delivered(from, from.saturating_add(Duration::from_secs(10))) {
                Some(share) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "fmt::Write on String is infallible"
                    )]
                    let _ = write!(out, " {share:.2}");
                }
                None => out.push_str(" -"),
            }
        }
        out.push('\n');
    }
    out
}

/// The loss of the first upgrade against S2's bound.
fn loss_bound(scenario: &Scenario, world: &World, report: &mut Report) {
    let Some(at) = report.upgraded_at else {
        return;
    };
    let before_events = at < CUT_AT && (scenario.moves.is_none() || at < MOVE_AT) && !scenario.one_way;
    if scenario.traffic == Traffic::Idle
        || scenario.loss_ppm != 0
        || !scenario.direct_open()
        || !before_events
    {
        return;
    }
    report.applied.insert(Check::LossBound);
    let from = Mono::from_origin(at.since_origin().saturating_sub(Duration::from_millis(250)));
    let to = at.saturating_add(Duration::from_millis(1300));
    let lost: usize = world.flows.iter().map(|flow| flow.lost(from, to)).sum();
    let rate = if scenario.traffic == Traffic::Bulk && at < BULK_UNTIL {
        200.0
    } else {
        10.0
    };
    let relay = |x, y| {
        world
            .net
            .delay(x, RELAY)
            .saturating_add(world.net.delay(RELAY, y))
    };
    let in_flight = rate * (relay(A, B).as_secs_f64() + relay(B, A).as_secs_f64());
    let settle = rate * PIN_SETTLE.as_secs_f64() * 2.0;
    let direct_rtt = if world.net.same_lan(A, B) {
        LAN_DELAY.saturating_mul(2)
    } else {
        world.net.delay(A, B).saturating_add(world.net.delay(B, A))
    };
    let overrun = rate * direct_rtt.saturating_sub(HOLD_MIN).as_secs_f64();
    let bound = 2.0 * (in_flight + settle + overrun) + 1.0;
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of datagrams in a second and a half"
    )]
    let lost_f = lost as f64;
    if lost_f > bound {
        let why = format!("the upgrade at {at} lost {lost} datagrams, bound {bound:.1}");
        report.fail(
            Check::LossBound,
            format!("{why} (in flight {in_flight:.1}, overrun {overrun:.1})"),
        );
    }
}

/// Time before a moment, saturating at the origin.
trait Before {
    fn saturating_sub_duration(self, earlier: Duration) -> Self;
}

impl Before for Mono {
    fn saturating_sub_duration(self, earlier: Duration) -> Self {
        Self::from_origin(self.since_origin().saturating_sub(earlier))
    }
}
