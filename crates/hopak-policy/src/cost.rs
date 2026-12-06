//! Complexity bounds and step counting for the policy compiler (DESIGN.md section 8.2).
//!
//! - [`MergeBudget`] is always active (in production and test builds) and aborts compilation cleanly with
//!   [`PolicyError::TooComplex`] if port-union merges exceed [`MAX_MERGE_STEPS`], preventing CPU/memory
//!   amplification from adversarial rosters with thousands of distinct rule combinations.
//! - [`add`] / `take` count fine-grained steps in test builds only so unit tests can guard against quadratic
//!   regressions without reading a wall clock.

use std::cell::Cell;

use crate::error::PolicyError;

/// Hard ceiling on total port-range merge steps performed while compiling, checking, or computing
/// reachability for one roster.
///
/// Chosen to hard-cap cumulative merged ranges at <= 32 MiB and keep compilation latency tightly bounded on
/// memory-constrained devices (such as iOS `NEPacketTunnelProvider`'s 50 MiB limit) while leaving ~5x
/// headroom above dense honest rosters at the 128 KiB size limit (~1.6M merge steps).
pub const MAX_MERGE_STEPS: u64 = 8_000_000;

/// Deterministic, per-compilation budget tracking port-union merge steps in production builds.
#[derive(Debug)]
pub(crate) struct MergeBudget {
    used: Cell<u64>,
    limit: u64,
}

impl MergeBudget {
    /// Starts a fresh budget with ceiling `limit`.
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            used: Cell::new(0),
            limit,
        }
    }

    /// Charges `steps` merge steps against the budget, failing with [`PolicyError::TooComplex`] once
    /// [`Self::limit`] is exceeded.
    pub(crate) fn charge(&self, steps: usize) -> Result<(), PolicyError> {
        let delta = u64::try_from(steps).unwrap_or(u64::MAX);
        let next = self.used.get().saturating_add(delta);
        self.used.set(next);
        if next > self.limit {
            return Err(PolicyError::TooComplex {
                steps: next,
                limit: self.limit,
            });
        }
        Ok(())
    }
}

/// Counts `steps` steps of work: nothing outside tests.
#[cfg(not(test))]
#[inline(always)]
pub(crate) fn add(_steps: usize) {}

#[cfg(test)]
pub(crate) use counted::{add, take};

#[cfg(test)]
mod counted {
    use std::cell::Cell;

    std::thread_local! {
        /// The steps counted on this thread. Each test runs on a thread of its own.
        static STEPS: Cell<u64> = const { Cell::new(0) };
    }

    /// Counts `steps` steps of work.
    pub(crate) fn add(steps: usize) {
        let steps = u64::try_from(steps).unwrap_or(u64::MAX);
        STEPS.with(|count| count.set(count.get().saturating_add(steps)));
    }

    /// The steps counted on this thread since the last call, which starts the count again.
    pub(crate) fn take() -> u64 {
        STEPS.with(|count| count.replace(0))
    }
}
