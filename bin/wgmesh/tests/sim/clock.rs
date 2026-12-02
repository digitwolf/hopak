//! The simulation's one clock: paused Tokio time, and a wall clock counted from it that the coordinator's
//! store, both agents and the command line read, each through its own clock type of one shape.
//!
//! The hosts still talk over Unix sockets (the command line to the agents and the coordinator, the hub's
//! agent to the coordinator), and paused time moves on to the next timer whenever the runtime has no task
//! to run. That does not cut a request short: in Tokio 1.54 a task that the I/O driver wakes while the
//! runtime parks marks the time driver woken (`current_thread::Handle::schedule` calls
//! `Driver::unpark_self`), and then the clock is not advanced in that park; a write to a Unix stream makes
//! its peer readable before the write returns, so the bytes are seen in that same park; and a blocking task
//! (SQLite, a file sync) holds the clock still while it runs. A run with a timer kept due every millisecond
//! gave the same trace as a run without one.
// The test crate's exemption block (`sim.rs`), repeated for the edit hook, which reads one file at a time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::time::Instant;
use wgmesh::runner::Clock;
use wgmesh_proto::WallTime;
use wgmeshd::WallClock;

/// The wall clock of every simulated host: `start` seconds at the instant `origin` of paused Tokio time, then
/// Tokio's time from there, in whole seconds as the product reads it, plus every step taken with
/// [`Self::step`].
#[derive(Debug, Clone)]
pub(crate) struct SimClock {
    origin: Instant,
    start: u64,
    stepped: Arc<AtomicU64>,
}

impl SimClock {
    /// A clock that reads `start` now.
    pub(crate) fn new(start: u64) -> Self {
        Self {
            origin: Instant::now(),
            start,
            stepped: Arc::default(),
        }
    }

    /// The wall clock now.
    pub(crate) fn now(&self) -> WallTime {
        let stepped = self.stepped.load(Ordering::Relaxed);
        WallTime::from(self.start + stepped + self.origin.elapsed().as_secs())
    }

    /// Moves every host's wall clock on by `secs` at once, as a day spent suspended, or a step of the
    /// clocks, would: the monotonic timers keep their time, and every rule judged by the wall clock sees
    /// the step at its next look. The way a scenario reaches the coordinator's 24 hours without a day of
    /// timers.
    pub(crate) fn step(&self, secs: u64) {
        self.stepped.fetch_add(secs, Ordering::Relaxed);
    }

    /// Simulated milliseconds since the run started: the time stamp of the trace.
    pub(crate) fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap()
    }

    /// The clock an agent reads.
    pub(crate) fn agent(&self) -> WallClock {
        let clock = self.clone();
        WallClock::from_fn(move || clock.now())
    }

    /// The clock the command line reads.
    pub(crate) fn cli(&self) -> Clock {
        let clock = self.clone();
        Clock::from_fn(move || clock.now())
    }

    /// The clock the coordinator's store and its control streams read.
    pub(crate) fn coordinator(&self) -> wgmesh_coord::Clock {
        let clock = self.clone();
        wgmesh_coord::Clock::from_fn(move || clock.now())
    }
}
