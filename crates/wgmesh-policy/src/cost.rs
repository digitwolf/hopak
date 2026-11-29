//! A count of the work the compiler does, kept in test builds only.
//!
//! The tests of this crate may read no clock, so a guard against work that grows with the square of a list
//! counts steps instead of measuring time: every selector asked about an end, every word of two rule sets
//! compared and every port range put in order or cut. A unit test compiles a roster at its size limit and
//! holds the count under a bound (`compile.rs`). Outside tests the function does nothing and costs nothing.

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
