//! The deterministic simulator of the path manager (DESIGN.md sections 6 and 14, M3 exit criterion 6).
//!
//! A run is one seed: a pair of nodes without static endpoints and a relay, each node a real
//! `hopak_core::path::PathManager` that drives a model WireGuard device ([`wg`]) the way the agent drives
//! the kernel, joined by an underlay of public addresses, NATs, LANs, delays, loss and cuts ([`net`]), on one
//! virtual clock ([`world`]). The seed chooses the scenario ([`scenario`]): where the pair sits, its NATs,
//! its traffic, whether its direct path is cut, whether a node moves. When the run ends, [`check`] judges
//! it from the model alone: the endpoints the devices hold and the datagrams that arrived.
//!
//! Nothing in a run reads a clock, a socket or the operating system's randomness, and every collection that
//! reaches an output is ordered, so a seed gives one trace, byte for byte ([`Report::trace`]).
//!
//! # Running seeds
//!
//! `cargo test -p hopak-sim` runs a few dozen seeds and the named regressions. The exit criterion's ten
//! thousand run with
//!
//! ```text
//! HOPAK_SIM_SEEDS=10000 cargo test -p hopak-sim --release --test seeds -- --nocapture many_seeds
//! ```
//!
//! which reports how many seeds each check applied to, and fails with the seeds that broke one. A seed that
//! failed becomes a named test in `tests/seeds.rs`, and the fault is fixed in the code, never by another
//! seed.
//!
//! # What the model leaves out
//!
//! Real kernels and real NATs: the namespace rig covers them (M3 exit criteria 1 to 5). The model moves
//! WireGuard messages, not bytes; it has no MTU, no IPv6 underlay, no port mapping and no second relay,
//! and a NAT never allocates a port that clashes with a flow another inside host opened, which is how
//! spike S2 saw row 101's third correction; ISSUES #95 lists what a fuller model needs.
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "unit tests"
    )
)]

pub mod check;
pub mod net;
pub mod rand;
pub mod scenario;
pub mod wg;
pub mod world;

pub use check::{Check, Report};
pub use scenario::Scenario;

/// Runs the scenario of `seed` to its end and judges it.
pub fn run(seed: u64) -> Report {
    let scenario = Scenario::from_seed(seed);
    let Some(mut world) = scenario.build() else {
        return Report {
            scenario,
            applied: std::collections::BTreeSet::new(),
            failures: vec!["the scenario has no address plan".into()],
            trace: String::new(),
            upgraded_at: None,
            deliveries: String::new(),
        };
    };
    world.run(scenario::END);
    check::judge(&scenario, &world)
}
