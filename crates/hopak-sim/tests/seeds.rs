//! The simulator's seeds (DESIGN.md section 14, M3 exit criterion 6): a few dozen in every test run, ten
//! thousand on request, the seeds that once failed, by name, and the same seed twice giving one trace.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration test"
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use hopak_sim::{Check, run};

/// How many seeds a plain `cargo test` runs.
const DEFAULT_SEEDS: u64 = 64;
/// The variable that asks for more.
const SEEDS_VAR: &str = "HOPAK_SIM_SEEDS";
/// The variable that names a file for the summary of a run of many seeds.
const SUMMARY_VAR: &str = "HOPAK_SIM_SUMMARY";

/// Runs one seed and fails with its report if a check failed.
fn passes(seed: u64) -> hopak_sim::Report {
    let report = run(seed);
    assert!(
        report.failures.is_empty(),
        "seed {seed} {:?}: {:?}",
        report.scenario,
        report.failures
    );
    report
}

#[test]
fn many_seeds() {
    let count = std::env::var(SEEDS_VAR)
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(DEFAULT_SEEDS);
    let mut applied: BTreeMap<Check, u64> = Check::ALL.iter().map(|check| (*check, 0)).collect();
    let mut failed = String::new();
    let mut failures = 0_u64;
    for seed in 1..=count {
        let report = run(seed);
        for check in &report.applied {
            *applied.entry(*check).or_default() += 1;
        }
        if !report.failures.is_empty() {
            failures += 1;
            if failures <= 20 {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fmt::Write on String is infallible"
                )]
                let _ = writeln!(failed, "seed {seed} {:?}: {:?}", report.scenario, report.failures);
            }
        }
    }
    let mut summary = format!("{count} seeds, {failures} failed\n");
    for (check, seeds) in &applied {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write on String is infallible"
        )]
        let _ = writeln!(summary, "{check:?}: applied to {seeds} seeds");
    }
    if let Ok(path) = std::env::var(SUMMARY_VAR) {
        std::fs::write(path, format!("{summary}{failed}")).unwrap();
    }
    assert!(failed.is_empty(), "{summary}{failed}");
    if count >= DEFAULT_SEEDS {
        // Every check must have had something to judge, or the scenarios stopped exercising it.
        let idle: Vec<&Check> = applied
            .iter()
            .filter(|(_, seeds)| **seeds == 0)
            .map(|(check, _)| check)
            .collect();
        assert_eq!(idle, Vec::<&Check>::new(), "{summary}");
    }
}

#[test]
fn one_seed_gives_one_trace_byte_for_byte() {
    for seed in [3, 23, 65] {
        let (first, second) = (run(seed), run(seed));
        assert_ne!(first.trace, "");
        assert!(first.trace == second.trace, "seed {seed} gave two traces");
        assert_eq!(first.deliveries, second.deliveries);
    }
    assert_ne!(run(3).trace, run(4).trace);
}

/// The relays answered before any snapshot showed them the node, so offers carried no reflexive address,
/// and no refresh ran before a round (`ProbeAck`s now wait for a tick; offers wait for a refresh).
#[test]
fn seed_7_offers_carry_a_reflexive_address() {
    let report = passes(7);
    assert!(report.trace.contains("class: Reflexive"), "{}", report.trace);
}

/// An offer held back by a refresh kept a deadline in the past, and the driver spun.
#[test]
fn seed_21_an_offer_held_back_keeps_no_deadline_in_the_past() {
    passes(21);
}

/// A one-way cut: the fallback found no live relay and went through `Unreachable` without the pause
/// before the next round, and a side that answered from `Direct` kept its direct endpoint.
#[test]
fn seed_23_a_one_way_cut_falls_back_within_10_s() {
    let report = passes(23);
    assert!(report.applied.contains(&Check::CutFallsBack));
}

/// The model answered a nested handshake initiation through no relay: the depth of a received message
/// was taken for the depth of its answer.
#[test]
fn seed_65_a_relayed_pair_behind_a_hard_nat_carries_traffic() {
    let report = passes(65);
    assert!(report.applied.contains(&Check::Converged));
}

/// A one-way path whose first handshake was lost: the first handshake's outage is not the cost of a
/// round.
#[test]
fn seed_999_the_first_handshake_is_no_round_outage() {
    let report = passes(999);
    assert!(report.applied.contains(&Check::OneWayCost));
}

#[test]
fn seed_2739_a_round_on_a_one_way_path_at_the_end_costs_one_t_pin() {
    let report = passes(2739);
    assert!(report.applied.contains(&Check::Converged));
}

#[test]
fn seed_3723_an_upgrade_whose_direct_round_trip_outlasts_the_hold_loses_what_the_prober_relays_meanwhile() {
    let report = passes(3723);
    assert!(report.applied.contains(&Check::LossBound));
}

/// Writes the trace of the seed in `HOPAK_SIM_SEED` to the file in `HOPAK_SIM_TRACE`, for a look at one run.
#[test]
fn one_seed_trace() {
    let (Ok(seed), Ok(path)) = (std::env::var("HOPAK_SIM_SEED"), std::env::var("HOPAK_SIM_TRACE")) else {
        return;
    };
    let report = run(seed.parse().unwrap());
    let text = format!(
        "{:?}\n{:?}\n{}\n{}",
        report.scenario, report.failures, report.deliveries, report.trace
    );
    std::fs::write(path, text).unwrap();
}
