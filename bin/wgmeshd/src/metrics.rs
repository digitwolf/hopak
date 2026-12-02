//! The agent's measurements of its own work (DESIGN.md section 15.5, decision-log row 137): how often each
//! step of the control plane ran and how long it took, and a few counts, for `wgmesh status --json`,
//! `wgmesh metrics` (Prometheus' text format) and the dashboard's Performance tab.
//!
//! Nothing leaves the host: the numbers are a part of the status document on the agent's root-only socket,
//! and only what asks for the status reads them. Names are fixed and labels are closed sets (the device),
//! so no name, address or key of a member or device appears in them.
//!
//! A [`Timing`] keeps a count, a sum, the last and the largest duration, and a histogram of 26 buckets whose
//! upper bounds are powers of two in microseconds, from 1 µs to 2^24 µs (about 16.8 s), then one for
//! anything longer. The durations are measured on Tokio's clock, so a simulation under paused time sees
//! the same numbers on every run.

use std::fmt;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::Instant;

use crate::devices::{Applied, Took};

/// How many bounded buckets a [`Timing`] has: 2^0 to 2^24 µs.
pub const BOUNDED: usize = 25;

/// The upper bounds of the bounded buckets, in microseconds; a last bucket holds anything longer.
pub fn bounds_us() -> [u64; BOUNDED] {
    std::array::from_fn(|power| 1_u64 << power)
}

/// The step a duration was measured for. The set is closed: a new step is a new variant, with its name in
/// [`Step::name`] and its words in [`Step::about`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// One rebuild: the netmap, both devices and the host, as `build_and_apply` does it.
    Apply,
    /// The netmap from the verified state.
    NetmapBuild,
    /// `wgm0` brought to the netmap: configure, read when needed, and the peer operations.
    MeshDevice,
    /// `wgm-gw0` brought to the netmap.
    GatewayDevice,
    /// The host adapter: addresses, routes, forwarding flags and the nftables table.
    Host,
    /// Signed objects verified and applied to the state, one batch.
    Take,
    /// The cache encoded and written, with its previous generation kept.
    CacheWrite,
    /// The status document, with fresh reads of both devices.
    Status,
    /// A `Hello` to the coordinator until its answer.
    CoordinatorHello,
    /// A request on the agent's socket, but `status`: from its arrival to its answer.
    LocalRequest,
}

impl Step {
    /// Every step, in the order the document lists them.
    pub const ALL: [Self; 10] = [
        Self::Apply,
        Self::NetmapBuild,
        Self::MeshDevice,
        Self::GatewayDevice,
        Self::Host,
        Self::Take,
        Self::CacheWrite,
        Self::Status,
        Self::CoordinatorHello,
        Self::LocalRequest,
    ];

    /// The step's name in the document and in Prometheus' text format.
    pub fn name(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::NetmapBuild => "netmap_build",
            Self::MeshDevice => "mesh_device",
            Self::GatewayDevice => "gateway_device",
            Self::Host => "host",
            Self::Take => "take",
            Self::CacheWrite => "cache_write",
            Self::Status => "status",
            Self::CoordinatorHello => "coordinator_hello",
            Self::LocalRequest => "local_request",
        }
    }

    /// What the step is, in words a user reads.
    pub fn about(self) -> &'static str {
        match self {
            Self::Apply => "bring this computer to the roster (all of it)",
            Self::NetmapBuild => "work out the peers from the roster",
            Self::MeshDevice => "update the mesh interface wgm0",
            Self::GatewayDevice => "update the devices' interface wgm-gw0",
            Self::Host => "update addresses, routes and the firewall",
            Self::Take => "check and take signed changes",
            Self::CacheWrite => "save the roster to disk",
            Self::Status => "answer a status request",
            Self::CoordinatorHello => "round trip to the coordinator",
            Self::LocalRequest => "answer an admin command",
        }
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|step| *step == self).unwrap_or(0)
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A count the agent keeps. The set is closed, as [`Step`]'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Count {
    /// Rebuilds whose devices or host were not brought to the netmap.
    ApplyFailed,
    /// Peer operations sent to the two devices.
    PeerOps,
    /// Rebuilds that changed something on the host.
    HostChanged,
    /// Cache writes that failed.
    CacheWriteFailed,
    /// Rosters and records that changed the state.
    ObjectsTaken,
}

impl Count {
    /// Every count, in the order the document lists them.
    pub const ALL: [Self; 5] = [
        Self::ApplyFailed,
        Self::PeerOps,
        Self::HostChanged,
        Self::CacheWriteFailed,
        Self::ObjectsTaken,
    ];

    /// The count's name in the document and in Prometheus' text format.
    pub fn name(self) -> &'static str {
        match self {
            Self::ApplyFailed => "apply_failed",
            Self::PeerOps => "peer_ops",
            Self::HostChanged => "host_changed",
            Self::CacheWriteFailed => "cache_write_failed",
            Self::ObjectsTaken => "objects_taken",
        }
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|count| *count == self).unwrap_or(0)
    }
}

/// The durations of one step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Timing {
    count: u64,
    sum_us: u64,
    max_us: u64,
    last_us: u64,
    /// One per bounded bucket, then the one for anything longer; not cumulative.
    buckets: [u64; BOUNDED + 1],
}

impl Timing {
    /// Adds one duration.
    pub fn record(&mut self, took: Duration) {
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        self.count = self.count.saturating_add(1);
        self.sum_us = self.sum_us.saturating_add(us);
        self.max_us = self.max_us.max(us);
        self.last_us = us;
        let bucket = bounds_us()
            .iter()
            .position(|bound| us <= *bound)
            .unwrap_or(BOUNDED);
        if let Some(slot) = self.buckets.get_mut(bucket) {
            *slot = slot.saturating_add(1);
        }
    }

    /// How many durations were recorded.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The upper bound, in microseconds, of the bucket that holds the `per_mille`th duration in order
    /// (500 for the median, 950 for the 95th percentile); `None` before any, and for the last bucket the
    /// largest duration seen.
    pub fn quantile_us(&self, per_mille: u64) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        // The rank of the duration asked for, from 1: the ceiling of count * per_mille / 1000.
        let rank = self
            .count
            .saturating_mul(per_mille.min(1000))
            .div_ceil(1000)
            .max(1);
        let mut seen = 0_u64;
        for (index, bucket) in self.buckets.iter().enumerate() {
            seen = seen.saturating_add(*bucket);
            if seen >= rank {
                return Some(bounds_us().get(index).copied().unwrap_or(self.max_us));
            }
        }
        Some(self.max_us)
    }

    fn to_json(&self) -> Value {
        json!({
            "count": self.count,
            "sum_us": self.sum_us,
            "max_us": self.max_us,
            "last_us": self.last_us,
            "p50_us": self.quantile_us(500),
            "p95_us": self.quantile_us(950),
            "buckets": self.buckets.to_vec(),
        })
    }
}

/// The agent's timings and counts since it started.
#[derive(Debug, Clone)]
pub struct Metrics {
    started: Instant,
    /// On the heap: about 2.4 KiB that would otherwise sit in the agent's future.
    timings: Box<[Timing; Step::ALL.len()]>,
    counts: [u64; Count::ALL.len()],
}

impl Metrics {
    /// Empty, from `started`.
    pub fn new(started: Instant) -> Self {
        Self {
            started,
            timings: Box::new(std::array::from_fn(|_| Timing::default())),
            counts: [0; Count::ALL.len()],
        }
    }

    /// Records that `step` took from `since` until now.
    pub fn since(&mut self, step: Step, since: Instant) {
        self.record(step, Instant::now().saturating_duration_since(since));
    }

    /// Records that `step` took `took`.
    pub fn record(&mut self, step: Step, took: Duration) {
        if let Some(timing) = self.timings.get_mut(step.index()) {
            timing.record(took);
        }
    }

    /// Adds `by` to `count`.
    pub fn add(&mut self, count: Count, by: u64) {
        if let Some(value) = self.counts.get_mut(count.index()) {
            *value = value.saturating_add(by);
        }
    }

    /// Records one apply of the devices: the parts that ran, as [`Devices::took`](crate::Devices::took)
    /// gives them, the whole rebuild from `started`, and what it did: its peer operations and whether the
    /// host changed, or, with no `applied`, a failure.
    pub(crate) fn apply(&mut self, started: Instant, took: Took, applied: Option<&Applied>) {
        for (step, took) in [
            (Step::MeshDevice, took.mesh),
            (Step::GatewayDevice, took.gateway),
            (Step::Host, took.host),
        ] {
            if let Some(took) = took {
                self.record(step, took);
            }
        }
        self.since(Step::Apply, started);
        match applied {
            Some(applied) => {
                let [mesh, gateway] = applied.ops;
                let ops = u64::try_from(mesh.saturating_add(gateway)).unwrap_or(u64::MAX);
                self.add(Count::PeerOps, ops);
                self.add(Count::HostChanged, u64::from(applied.host_changed));
            }
            None => self.add(Count::ApplyFailed, 1),
        }
    }

    /// The durations of `step`.
    pub fn timing(&self, step: Step) -> &Timing {
        static EMPTY: Timing = Timing {
            count: 0,
            sum_us: 0,
            max_us: 0,
            last_us: 0,
            buckets: [0; BOUNDED + 1],
        };
        self.timings.get(step.index()).unwrap_or(&EMPTY)
    }

    /// The value of `count`.
    pub fn count(&self, count: Count) -> u64 {
        self.counts.get(count.index()).copied().unwrap_or(0)
    }

    /// The `metrics` object of the status document.
    pub fn to_json(&self) -> Value {
        let timings: serde_json::Map<String, Value> = Step::ALL
            .iter()
            .map(|step| {
                let mut timing = self.timing(*step).to_json();
                if let Some(object) = timing.as_object_mut() {
                    object.insert("about".to_owned(), step.about().into());
                }
                (step.name().to_owned(), timing)
            })
            .collect();
        let counts: serde_json::Map<String, Value> = Count::ALL
            .iter()
            .map(|count| (count.name().to_owned(), self.count(*count).into()))
            .collect();
        json!({
            "uptime_s": Instant::now().saturating_duration_since(self.started).as_secs(),
            "bounds_us": bounds_us().to_vec(),
            "timings": timings,
            "counts": counts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn us(micros: u64) -> Duration {
        Duration::from_micros(micros)
    }

    #[test]
    fn a_duration_lands_in_the_first_bucket_whose_bound_holds_it() {
        let mut timing = Timing::default();
        for micros in [0, 1, 2, 3, 1000, 1024, 1025, 20_000_000] {
            timing.record(us(micros));
        }
        // 0 and 1 in the 1 µs bucket, 2 in 2, 3 in 4, 1000 and 1024 in 1024, 1025 in 2048, and 20 s past
        // them all.
        assert_eq!(timing.buckets[0], 2);
        assert_eq!(timing.buckets[1], 1);
        assert_eq!(timing.buckets[2], 1);
        assert_eq!(timing.buckets[10], 2);
        assert_eq!(timing.buckets[11], 1);
        assert_eq!(timing.buckets[BOUNDED], 1);
        assert_eq!(timing.count(), 8);
        assert_eq!(timing.max_us, 20_000_000);
        assert_eq!(timing.last_us, 20_000_000);
        assert_eq!(timing.sum_us, 20_003_055);
    }

    #[test]
    fn quantiles_name_the_bound_of_their_bucket() {
        let mut timing = Timing::default();
        assert_eq!(timing.quantile_us(500), None);
        for _ in 0..19 {
            timing.record(us(300));
        }
        timing.record(us(5000));
        assert_eq!(timing.quantile_us(500), Some(512));
        assert_eq!(timing.quantile_us(950), Some(512), "19 of 20 are at most 512 µs");
        assert_eq!(timing.quantile_us(1000), Some(8192));
        timing.record(us(60_000_000));
        assert_eq!(
            timing.quantile_us(1000),
            Some(60_000_000),
            "past the last bound: the largest"
        );
    }

    #[test]
    fn nothing_overflows() {
        let mut timing = Timing::default();
        timing.record(Duration::MAX);
        timing.record(Duration::MAX);
        assert_eq!(timing.sum_us, u64::MAX);
        assert_eq!(timing.quantile_us(500), Some(u64::MAX));
        let mut metrics = Metrics::new(Instant::now());
        metrics.add(Count::PeerOps, u64::MAX);
        metrics.add(Count::PeerOps, 1);
        assert_eq!(metrics.count(Count::PeerOps), u64::MAX);
    }

    #[tokio::test(start_paused = true)]
    async fn the_document_names_every_step_and_count_and_measures_on_tokios_clock() {
        let mut metrics = Metrics::new(Instant::now());
        let since = Instant::now();
        tokio::time::advance(Duration::from_millis(3)).await;
        metrics.since(Step::Apply, since);
        metrics.add(Count::PeerOps, 4);
        tokio::time::advance(Duration::from_secs(10)).await;
        let doc = metrics.to_json();
        assert_eq!(doc["uptime_s"], 10);
        assert_eq!(doc["bounds_us"].as_array().map(Vec::len), Some(BOUNDED));
        assert_eq!(doc["timings"]["apply"]["count"], 1);
        assert_eq!(doc["timings"]["apply"]["last_us"], 3000);
        assert_eq!(doc["timings"]["apply"]["p50_us"], 4096);
        assert_eq!(doc["timings"]["host"]["count"], 0);
        assert_eq!(doc["timings"]["host"]["p50_us"], Value::Null);
        assert_eq!(doc["counts"]["peer_ops"], 4);
        let names: Vec<&str> = Step::ALL.iter().map(|step| step.name()).collect();
        let keys: Vec<&str> = doc["timings"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for name in names {
            assert!(keys.contains(&name), "{name}");
        }
    }
}
