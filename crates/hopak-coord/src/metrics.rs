//! Coordinator observability metrics and Prometheus text exposition (DESIGN.md section 15.5, ISSUES #80).
//!
//! All measurements use lock-free bounded atomics and fixed-cardinality label sets:
//!
//! - **Store transactions** ([`StoreOp`]): count, latency histogram (25 power-of-two microsecond buckets
//!   from 1 µs to 2^24 µs plus `+Inf`, matching `hopakd::metrics`), max duration, and error count.
//! - **Store queue wait**: latency histogram of time requests spend queued before the store owner runs
//!   them.
//! - **Snapshot publishes**: counter incremented whenever the store owner publishes a new
//!   [`crate::Snapshot`].
//! - **Sessions** ([`SessionKind`]): active gauge (maintained via RAII [`SessionGuard`]) and total started
//!   counter across `admin`, `agent`, and `control` sessions.
//! - **Stored state gauges**: current roster serial (0 before the first roster), records in force, freshness
//!   statements held, and redemptions held.
//! - **Rejected / forged objects** ([`RejectedKind`]): counters by kind (`roster`, `record`, `freshness`,
//!   `enrolment`, `forged_row`).
//!
//! No unbounded identifiers (node IDs, keys, IP addresses, paths) ever appear as metric labels.

use std::fmt::{self, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::store::Store;

/// Prefix shared by every Prometheus metric rendered by the coordinator (ISSUES #80).
pub const PROMETHEUS_PREFIX: &str = "hopak_coordinator";

/// Number of bounded power-of-two microsecond buckets (`2^0` µs through `2^24` µs ≈ 16.78 s), matching
/// `hopakd::metrics::BOUNDED`. One additional bucket holds all observations above `2^24` µs.
pub const BOUNDED_BUCKETS: usize = 25;

/// Upper bounds of the bounded histogram buckets in microseconds (`1, 2, 4, ..., 16_777_216`).
pub fn bounds_us() -> [u64; BOUNDED_BUCKETS] {
    std::array::from_fn(|power| 1_u64 << power)
}

/// Closed set of coordinator store transaction kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StoreOp {
    /// `submit_roster`.
    Roster,
    /// `publish_record`.
    Record,
    /// `publish_freshness`.
    Freshness,
    /// `init_mesh`.
    Init,
    /// `enrol`.
    Enrol,
    /// Periodic or post-roster redemption `sweep`.
    Sweep,
    /// `submit_crl`.
    Crl,
    /// Batched `apply_update` transaction.
    Update,
}

impl StoreOp {
    /// Every store operation kind, in stable exposition order.
    pub const ALL: [Self; 8] = [
        Self::Roster,
        Self::Record,
        Self::Freshness,
        Self::Init,
        Self::Enrol,
        Self::Sweep,
        Self::Crl,
        Self::Update,
    ];

    /// Prometheus `op` label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Roster => "roster",
            Self::Record => "record",
            Self::Freshness => "freshness",
            Self::Init => "init",
            Self::Enrol => "enrol",
            Self::Sweep => "sweep",
            Self::Crl => "crl",
            Self::Update => "update",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Roster => 0,
            Self::Record => 1,
            Self::Freshness => 2,
            Self::Init => 3,
            Self::Enrol => 4,
            Self::Sweep => 5,
            Self::Crl => 6,
            Self::Update => 7,
        }
    }
}

impl fmt::Display for StoreOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed set of coordinator session kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SessionKind {
    /// Local admin Unix socket (`/run/hopak-coord/admin.sock`).
    Admin,
    /// Local agent Unix socket (`/run/hopak-coord/agent.sock`).
    Agent,
    /// TCP control stream handed over by the agent.
    Control,
}

impl SessionKind {
    /// Every session kind, in stable exposition order.
    pub const ALL: [Self; 3] = [Self::Admin, Self::Agent, Self::Control];

    /// Prometheus `kind` label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Agent => "agent",
            Self::Control => "control",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Admin => 0,
            Self::Agent => 1,
            Self::Control => 2,
        }
    }
}

impl fmt::Display for SessionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed set of rejected/forged object counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RejectedKind {
    /// Rejected rosters (from clients or rebuilds).
    Roster,
    /// Rejected node records (from clients or rebuilds).
    Record,
    /// Rejected freshness statements (from clients or rebuilds).
    Freshness,
    /// Rejected enrolments/redemptions.
    Enrolment,
    /// Forged or unverified rows found in the SQLite database during rebuilds.
    ForgedRow,
    /// Rejected mesh CRLs.
    Crl,
}

impl RejectedKind {
    /// Every rejected kind, in stable exposition order.
    pub const ALL: [Self; 6] = [
        Self::Roster,
        Self::Record,
        Self::Freshness,
        Self::Enrolment,
        Self::ForgedRow,
        Self::Crl,
    ];

    /// Prometheus `kind` label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Roster => "roster",
            Self::Record => "record",
            Self::Freshness => "freshness",
            Self::Enrolment => "enrolment",
            Self::ForgedRow => "forged_row",
            Self::Crl => "crl",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Roster => 0,
            Self::Record => 1,
            Self::Freshness => 2,
            Self::Enrolment => 3,
            Self::ForgedRow => 4,
            Self::Crl => 5,
        }
    }
}

impl fmt::Display for RejectedKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lock-free, saturating, bounded microsecond latency histogram.
#[derive(Debug)]
pub struct AtomicHistogram {
    count: AtomicU64,
    sum_us: AtomicU64,
    max_us: AtomicU64,
    /// Non-cumulative per-bucket counts; index `BOUNDED_BUCKETS` holds observations above `2^24` µs.
    buckets: [AtomicU64; BOUNDED_BUCKETS + 1],
}

impl Default for AtomicHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicHistogram {
    /// Creates an empty histogram.
    pub fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
            max_us: AtomicU64::new(0),
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Records a single duration observation using saturating atomic updates.
    pub fn record(&self, took: Duration) {
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        saturating_add(&self.count, 1);
        saturating_add(&self.sum_us, us);
        self.max_us.fetch_max(us, Ordering::Relaxed);
        let bucket = bounds_us()
            .iter()
            .position(|bound| us <= *bound)
            .unwrap_or(BOUNDED_BUCKETS);
        if let Some(slot) = self.buckets.get(bucket) {
            saturating_add(slot, 1);
        }
    }

    /// Captures a point-in-time snapshot of this histogram.
    pub fn snapshot(&self) -> HistogramSnapshot {
        let buckets = std::array::from_fn(|index| {
            self.buckets
                .get(index)
                .map(|slot| slot.load(Ordering::Relaxed))
                .unwrap_or(0)
        });
        let bucket_sum = buckets.iter().copied().fold(0_u64, u64::saturating_add);
        // Ensure `count` is never smaller than the sum of observed buckets if read concurrently with a
        // recording thread.
        let count = self.count.load(Ordering::Relaxed).max(bucket_sum);
        HistogramSnapshot {
            count,
            sum_us: self.sum_us.load(Ordering::Relaxed),
            max_us: self.max_us.load(Ordering::Relaxed),
            buckets,
        }
    }
}

/// Point-in-time value snapshot of an [`AtomicHistogram`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistogramSnapshot {
    /// Total observations recorded.
    pub count: u64,
    /// Sum of observed durations in microseconds (saturating).
    pub sum_us: u64,
    /// Maximum single duration observed in microseconds.
    pub max_us: u64,
    /// Non-cumulative per-bucket counts (25 bounded buckets + 1 overflow bucket).
    pub buckets: [u64; BOUNDED_BUCKETS + 1],
}

impl HistogramSnapshot {
    /// Upper bound in microseconds of the bucket holding the `per_mille`-th observation (500 = p50,
    /// 950 = p95), or `None` if no observations were recorded.
    pub fn quantile_us(&self, per_mille: u64) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        let rank = self
            .count
            .saturating_mul(per_mille.min(1000))
            .div_ceil(1000)
            .max(1);
        let bounds = bounds_us();
        let mut seen = 0_u64;
        for (index, bucket) in self.buckets.iter().enumerate() {
            seen = seen.saturating_add(*bucket);
            if seen >= rank {
                return Some(bounds.get(index).copied().unwrap_or(self.max_us));
            }
        }
        Some(self.max_us)
    }
}

/// Shared, bounded, lock-free coordinator metrics.
#[derive(Debug)]
pub struct CoordMetrics {
    tx: [AtomicHistogram; StoreOp::ALL.len()],
    tx_errors: [AtomicU64; StoreOp::ALL.len()],
    queue_wait: AtomicHistogram,
    snapshot_publishes: AtomicU64,
    active_sessions: [AtomicU64; SessionKind::ALL.len()],
    sessions_total: [AtomicU64; SessionKind::ALL.len()],
    roster_serial: AtomicU64,
    record_count: AtomicU64,
    freshness_count: AtomicU64,
    redemption_count: AtomicU64,
    rejected: [AtomicU64; RejectedKind::ALL.len()],
}

impl Default for CoordMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl CoordMetrics {
    /// Creates a zero-initialized coordinator metrics registry.
    pub fn new() -> Self {
        Self {
            tx: std::array::from_fn(|_| AtomicHistogram::new()),
            tx_errors: std::array::from_fn(|_| AtomicU64::new(0)),
            queue_wait: AtomicHistogram::new(),
            snapshot_publishes: AtomicU64::new(0),
            active_sessions: std::array::from_fn(|_| AtomicU64::new(0)),
            sessions_total: std::array::from_fn(|_| AtomicU64::new(0)),
            roster_serial: AtomicU64::new(0),
            record_count: AtomicU64::new(0),
            freshness_count: AtomicU64::new(0),
            redemption_count: AtomicU64::new(0),
            rejected: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Records a store transaction of kind `op` lasting `took`, incrementing the error counter if `failed`.
    pub fn record_tx(&self, op: StoreOp, took: Duration, failed: bool) {
        if let Some(hist) = self.tx.get(op.index()) {
            hist.record(took);
        }
        if failed && let Some(counter) = self.tx_errors.get(op.index()) {
            saturating_add(counter, 1);
        }
    }

    /// Records how long a store request waited in the bounded owner queue before executing.
    pub fn record_queue_wait(&self, wait: Duration) {
        self.queue_wait.record(wait);
    }

    /// Records that the store owner published a new [`crate::Snapshot`].
    pub fn record_snapshot_publish(&self) {
        saturating_add(&self.snapshot_publishes, 1);
    }

    /// Enters an active session of `kind`, incrementing active and total counters; dropping the returned
    /// [`SessionGuard`] decrements the active gauge.
    pub fn enter_session(self: &Arc<Self>, kind: SessionKind) -> SessionGuard {
        if let Some(active) = self.active_sessions.get(kind.index()) {
            saturating_add(active, 1);
        }
        if let Some(total) = self.sessions_total.get(kind.index()) {
            saturating_add(total, 1);
        }
        SessionGuard {
            metrics: Arc::clone(self),
            kind,
        }
    }

    /// Updates gauges and rejection counters from the current verified state of `store`.
    pub fn update_store_state(&self, store: &Store) {
        let serial = store
            .state()
            .and_then(hopak_trust::TrustState::serial)
            .map(u64::from)
            .unwrap_or(0);
        let records = store.state().map(|state| state.records().count()).unwrap_or(0);
        let freshness = store.state().map(|state| state.statements().count()).unwrap_or(0);
        let redemptions = store.redemptions().count();
        self.roster_serial.store(serial, Ordering::Relaxed);
        self.record_count
            .store(u64::try_from(records).unwrap_or(u64::MAX), Ordering::Relaxed);
        self.freshness_count
            .store(u64::try_from(freshness).unwrap_or(u64::MAX), Ordering::Relaxed);
        self.redemption_count
            .store(u64::try_from(redemptions).unwrap_or(u64::MAX), Ordering::Relaxed);

        let rejected = store.rejected();
        self.set_rejected(RejectedKind::Roster, rejected.rosters);
        self.set_rejected(RejectedKind::Record, rejected.records);
        self.set_rejected(RejectedKind::Freshness, rejected.freshness);
        self.set_rejected(RejectedKind::Enrolment, rejected.enrolments);
        self.set_rejected(RejectedKind::ForgedRow, store.forged_rows());
        self.set_rejected(RejectedKind::Crl, rejected.crls);
    }

    /// Sets a rejected counter directly (monotonically raising it to `value`).
    pub fn set_rejected(&self, kind: RejectedKind, value: u64) {
        if let Some(slot) = self.rejected.get(kind.index()) {
            slot.fetch_max(value, Ordering::Relaxed);
        }
    }

    /// Increments a rejected counter by `delta`.
    pub fn inc_rejected(&self, kind: RejectedKind, delta: u64) {
        if let Some(slot) = self.rejected.get(kind.index()) {
            saturating_add(slot, delta);
        }
    }

    /// Snapshot of a store operation's latency histogram.
    pub fn tx_histogram(&self, op: StoreOp) -> HistogramSnapshot {
        self.tx
            .get(op.index())
            .map_or_else(HistogramSnapshot::default, AtomicHistogram::snapshot)
    }

    /// Error count for a store operation kind.
    pub fn tx_errors(&self, op: StoreOp) -> u64 {
        self.tx_errors
            .get(op.index())
            .map(|slot| slot.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Snapshot of the store queue-wait histogram.
    pub fn queue_wait_histogram(&self) -> HistogramSnapshot {
        self.queue_wait.snapshot()
    }

    /// Number of snapshots published since startup.
    pub fn snapshot_publishes(&self) -> u64 {
        self.snapshot_publishes.load(Ordering::Relaxed)
    }

    /// Active sessions gauge for `kind`.
    pub fn active_sessions(&self, kind: SessionKind) -> u64 {
        self.active_sessions
            .get(kind.index())
            .map(|slot| slot.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Total sessions started for `kind`.
    pub fn sessions_total(&self, kind: SessionKind) -> u64 {
        self.sessions_total
            .get(kind.index())
            .map(|slot| slot.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Current stored roster serial (0 if no roster is stored yet).
    pub fn roster_serial(&self) -> u64 {
        self.roster_serial.load(Ordering::Relaxed)
    }

    /// Current number of stored node records in force.
    pub fn record_count(&self) -> u64 {
        self.record_count.load(Ordering::Relaxed)
    }

    /// Current number of stored freshness statements.
    pub fn freshness_count(&self) -> u64 {
        self.freshness_count.load(Ordering::Relaxed)
    }

    /// Current number of held redemptions.
    pub fn redemption_count(&self) -> u64 {
        self.redemption_count.load(Ordering::Relaxed)
    }

    /// Count of rejected/forged objects of `kind`.
    pub fn rejected(&self, kind: RejectedKind) -> u64 {
        self.rejected
            .get(kind.index())
            .map(|slot| slot.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Renders all coordinator metrics in Prometheus text exposition format (version 0.0.4).
    pub fn render_prometheus(&self) -> String {
        let mut text = String::with_capacity(4096);
        let _infallible = self.write_prometheus(&mut text);
        text
    }

    /// Writes all coordinator metrics in Prometheus text exposition format (version 0.0.4) to `out`.
    pub fn write_prometheus(&self, out: &mut impl fmt::Write) -> fmt::Result {
        let bounds = bounds_us();
        self.write_tx_metrics(out, &bounds)?;
        self.write_queue_and_snapshot_metrics(out, &bounds)?;
        self.write_session_metrics(out)?;
        self.write_state_and_rejection_metrics(out)
    }

    /// Writes store transaction latency histograms, max gauges, and error counters.
    fn write_tx_metrics(&self, out: &mut impl fmt::Write, bounds: &[u64; BOUNDED_BUCKETS]) -> fmt::Result {
        let tx_name = format!("{PROMETHEUS_PREFIX}_store_tx_seconds");
        writeln!(
            out,
            "# HELP {tx_name} Duration of coordinator SQLite store transactions by operation."
        )?;
        writeln!(out, "# TYPE {tx_name} histogram")?;
        let snapshots: [(StoreOp, HistogramSnapshot); StoreOp::ALL.len()] = std::array::from_fn(|index| {
            let op = StoreOp::ALL.get(index).copied().unwrap_or(StoreOp::Roster);
            (op, self.tx_histogram(op))
        });
        for (op, snap) in &snapshots {
            let label = op.as_str();
            let mut cumulative = 0_u64;
            for (bound, bucket) in bounds.iter().zip(&snap.buckets) {
                cumulative = cumulative.saturating_add(*bucket);
                writeln!(
                    out,
                    "{tx_name}_bucket{{op=\"{label}\",le=\"{}\"}} {cumulative}",
                    format_seconds(*bound)
                )?;
            }
            writeln!(
                out,
                "{tx_name}_bucket{{op=\"{label}\",le=\"+Inf\"}} {}",
                snap.count
            )?;
            writeln!(
                out,
                "{tx_name}_sum{{op=\"{label}\"}} {}",
                format_seconds(snap.sum_us)
            )?;
            writeln!(out, "{tx_name}_count{{op=\"{label}\"}} {}", snap.count)?;
        }

        let tx_max = format!("{PROMETHEUS_PREFIX}_store_tx_max_seconds");
        writeln!(
            out,
            "# HELP {tx_max} Longest coordinator store transaction duration observed by operation."
        )?;
        writeln!(out, "# TYPE {tx_max} gauge")?;
        for (op, snap) in &snapshots {
            writeln!(
                out,
                "{tx_max}{{op=\"{}\"}} {}",
                op.as_str(),
                format_seconds(snap.max_us)
            )?;
        }

        let tx_err = format!("{PROMETHEUS_PREFIX}_store_tx_errors_total");
        writeln!(
            out,
            "# HELP {tx_err} Failed coordinator store transactions by operation."
        )?;
        writeln!(out, "# TYPE {tx_err} counter")?;
        for op in StoreOp::ALL {
            writeln!(out, "{tx_err}{{op=\"{}\"}} {}", op.as_str(), self.tx_errors(op))?;
        }
        Ok(())
    }

    /// Writes queue-wait histogram and snapshot publish counter.
    fn write_queue_and_snapshot_metrics(
        &self,
        out: &mut impl fmt::Write,
        bounds: &[u64; BOUNDED_BUCKETS],
    ) -> fmt::Result {
        let queue_name = format!("{PROMETHEUS_PREFIX}_store_queue_wait_seconds");
        let queue_snap = self.queue_wait_histogram();
        writeln!(
            out,
            "# HELP {queue_name} Time requests waited in the coordinator store queue before running."
        )?;
        writeln!(out, "# TYPE {queue_name} histogram")?;
        let mut cumulative = 0_u64;
        for (bound, bucket) in bounds.iter().zip(&queue_snap.buckets) {
            cumulative = cumulative.saturating_add(*bucket);
            writeln!(
                out,
                "{queue_name}_bucket{{le=\"{}\"}} {cumulative}",
                format_seconds(*bound)
            )?;
        }
        writeln!(out, "{queue_name}_bucket{{le=\"+Inf\"}} {}", queue_snap.count)?;
        writeln!(out, "{queue_name}_sum {}", format_seconds(queue_snap.sum_us))?;
        writeln!(out, "{queue_name}_count {}", queue_snap.count)?;

        let pub_name = format!("{PROMETHEUS_PREFIX}_snapshot_publishes_total");
        writeln!(
            out,
            "# HELP {pub_name} Verified state snapshots published to subscribed coordinator sessions."
        )?;
        writeln!(out, "# TYPE {pub_name} counter")?;
        writeln!(out, "{pub_name} {}", self.snapshot_publishes())
    }

    /// Writes active and cumulative session metrics by socket/stream kind.
    fn write_session_metrics(&self, out: &mut impl fmt::Write) -> fmt::Result {
        let active_name = format!("{PROMETHEUS_PREFIX}_sessions_active");
        writeln!(
            out,
            "# HELP {active_name} Currently active coordinator sessions by socket/stream kind."
        )?;
        writeln!(out, "# TYPE {active_name} gauge")?;
        for kind in SessionKind::ALL {
            writeln!(
                out,
                "{active_name}{{kind=\"{}\"}} {}",
                kind.as_str(),
                self.active_sessions(kind)
            )?;
        }

        let total_name = format!("{PROMETHEUS_PREFIX}_sessions_total");
        writeln!(
            out,
            "# HELP {total_name} Total coordinator sessions accepted since startup by kind."
        )?;
        writeln!(out, "# TYPE {total_name} counter")?;
        for kind in SessionKind::ALL {
            writeln!(
                out,
                "{total_name}{{kind=\"{}\"}} {}",
                kind.as_str(),
                self.sessions_total(kind)
            )?;
        }
        Ok(())
    }

    /// Writes stored state gauges and rejected/forged object counters.
    fn write_state_and_rejection_metrics(&self, out: &mut impl fmt::Write) -> fmt::Result {
        write_gauge(
            out,
            "roster_serial",
            "Serial of the verified roster currently in force (0 if none).",
            self.roster_serial(),
        )?;
        write_gauge(
            out,
            "records",
            "Number of verified node records currently in force.",
            self.record_count(),
        )?;
        write_gauge(
            out,
            "freshness_statements",
            "Number of verified freshness statements currently held.",
            self.freshness_count(),
        )?;
        write_gauge(
            out,
            "redemptions",
            "Number of verified pending or waiting redemptions currently held.",
            self.redemption_count(),
        )?;

        let rej_name = format!("{PROMETHEUS_PREFIX}_objects_rejected_total");
        writeln!(
            out,
            "# HELP {rej_name} Signed objects or stored rows rejected by the coordinator, by kind."
        )?;
        writeln!(out, "# TYPE {rej_name} counter")?;
        for kind in RejectedKind::ALL {
            writeln!(
                out,
                "{rej_name}{{kind=\"{}\"}} {}",
                kind.as_str(),
                self.rejected(kind)
            )?;
        }

        Ok(())
    }
}

/// RAII guard for an active session; dropping it decrements the session gauge.
#[derive(Debug)]
pub struct SessionGuard {
    metrics: Arc<CoordMetrics>,
    kind: SessionKind,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Some(active) = self.metrics.active_sessions.get(self.kind.index()) {
            let _prev = active.update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.saturating_sub(1)
            });
        }
    }
}

/// Saturating atomic addition without deprecated `fetch_update` (MSRV 1.95 `AtomicU64::update`).
fn saturating_add(counter: &AtomicU64, delta: u64) {
    let _prev = counter.update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        value.saturating_add(delta)
    });
}

/// Formats microseconds as an exact decimal number of seconds for Prometheus text exposition.
fn format_seconds(us: u64) -> String {
    let whole = us / 1_000_000;
    let fraction = us % 1_000_000;
    if fraction == 0 {
        whole.to_string()
    } else {
        let mut text = String::new();
        let _infallible = write!(text, "{whole}.{fraction:06}");
        text.trim_end_matches('0').to_owned()
    }
}

/// Writes one unlabelled Prometheus gauge.
fn write_gauge(out: &mut impl fmt::Write, suffix: &str, help: &str, value: u64) -> fmt::Result {
    writeln!(out, "# HELP {PROMETHEUS_PREFIX}_{suffix} {help}")?;
    writeln!(out, "# TYPE {PROMETHEUS_PREFIX}_{suffix} gauge")?;
    writeln!(out, "{PROMETHEUS_PREFIX}_{suffix} {value}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_places_observations_in_expected_power_of_two_buckets() {
        let hist = AtomicHistogram::new();
        for us in [0, 1, 2, 3, 1000, 1024, 1025, 20_000_000] {
            hist.record(Duration::from_micros(us));
        }
        let snap = hist.snapshot();
        assert_eq!(snap.count, 8);
        assert_eq!(snap.sum_us, 20_003_055);
        assert_eq!(snap.max_us, 20_000_000);
        assert_eq!(snap.buckets[0], 2); // 0 and 1 <= 1 us
        assert_eq!(snap.buckets[1], 1); // 2 <= 2 us
        assert_eq!(snap.buckets[2], 1); // 3 <= 4 us
        assert_eq!(snap.buckets[10], 2); // 1000 and 1024 <= 1024 us
        assert_eq!(snap.buckets[11], 1); // 1025 <= 2048 us
        assert_eq!(snap.buckets[BOUNDED_BUCKETS], 1); // 20s > 2^24 us
        assert_eq!(snap.quantile_us(500), Some(4));
        assert_eq!(snap.quantile_us(1000), Some(20_000_000));
    }

    #[test]
    fn histogram_and_counters_saturate_without_overflow() {
        let hist = AtomicHistogram::new();
        hist.record(Duration::MAX);
        hist.record(Duration::MAX);
        let snap = hist.snapshot();
        assert_eq!(snap.count, 2);
        assert_eq!(snap.sum_us, u64::MAX);
        assert_eq!(snap.max_us, u64::MAX);

        let metrics = Arc::new(CoordMetrics::new());
        metrics.inc_rejected(RejectedKind::ForgedRow, u64::MAX);
        metrics.inc_rejected(RejectedKind::ForgedRow, 5);
        assert_eq!(metrics.rejected(RejectedKind::ForgedRow), u64::MAX);
    }

    #[test]
    fn session_guard_tracks_active_and_total_across_kinds() {
        let metrics = Arc::new(CoordMetrics::new());
        let g_admin = metrics.enter_session(SessionKind::Admin);
        let g_agent = metrics.enter_session(SessionKind::Agent);
        let g_ctrl1 = metrics.enter_session(SessionKind::Control);
        let g_ctrl2 = metrics.enter_session(SessionKind::Control);

        assert_eq!(metrics.active_sessions(SessionKind::Admin), 1);
        assert_eq!(metrics.active_sessions(SessionKind::Agent), 1);
        assert_eq!(metrics.active_sessions(SessionKind::Control), 2);
        assert_eq!(metrics.sessions_total(SessionKind::Control), 2);

        drop(g_ctrl1);
        assert_eq!(metrics.active_sessions(SessionKind::Control), 1);
        assert_eq!(metrics.sessions_total(SessionKind::Control), 2);

        drop((g_admin, g_agent, g_ctrl2));
        for kind in SessionKind::ALL {
            assert_eq!(metrics.active_sessions(kind), 0);
        }
    }

    #[test]
    fn prometheus_renderer_outputs_valid_cumulative_exposition() {
        let metrics = Arc::new(CoordMetrics::new());
        metrics.record_tx(StoreOp::Roster, Duration::from_micros(3), false);
        metrics.record_tx(StoreOp::Roster, Duration::from_millis(2), true);
        metrics.record_queue_wait(Duration::from_micros(50));
        metrics.record_snapshot_publish();
        metrics.inc_rejected(RejectedKind::Roster, 2);
        metrics.inc_rejected(RejectedKind::ForgedRow, 1);
        let _guard = metrics.enter_session(SessionKind::Admin);

        let text = metrics.render_prometheus();
        for expected in [
            "# TYPE hopak_coordinator_store_tx_seconds histogram",
            "hopak_coordinator_store_tx_seconds_bucket{op=\"roster\",le=\"0.000001\"} 0",
            "hopak_coordinator_store_tx_seconds_bucket{op=\"roster\",le=\"0.000004\"} 1",
            "hopak_coordinator_store_tx_seconds_bucket{op=\"roster\",le=\"0.002048\"} 2",
            "hopak_coordinator_store_tx_seconds_bucket{op=\"roster\",le=\"+Inf\"} 2",
            "hopak_coordinator_store_tx_seconds_sum{op=\"roster\"} 0.002003",
            "hopak_coordinator_store_tx_seconds_count{op=\"roster\"} 2",
            "hopak_coordinator_store_tx_max_seconds{op=\"roster\"} 0.002",
            "hopak_coordinator_store_tx_errors_total{op=\"roster\"} 1",
            "hopak_coordinator_store_queue_wait_seconds_bucket{le=\"+Inf\"} 1",
            "hopak_coordinator_store_queue_wait_seconds_count 1",
            "hopak_coordinator_snapshot_publishes_total 1",
            "hopak_coordinator_sessions_active{kind=\"admin\"} 1",
            "hopak_coordinator_sessions_active{kind=\"agent\"} 0",
            "hopak_coordinator_sessions_active{kind=\"control\"} 0",
            "hopak_coordinator_sessions_total{kind=\"admin\"} 1",
            "hopak_coordinator_roster_serial 0",
            "hopak_coordinator_records 0",
            "hopak_coordinator_objects_rejected_total{kind=\"roster\"} 2",
            "hopak_coordinator_objects_rejected_total{kind=\"forged_row\"} 1",
        ] {
            assert!(
                text.lines().any(|line| line == expected),
                "missing line {expected:?} in:\n{text}"
            );
        }

        // Every non-comment line must have strictly `<metric>[{labels}] <value>`.
        for line in text
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
        {
            assert_eq!(line.split(' ').count(), 2, "bad metric line: {line:?}");
        }
    }

    #[test]
    fn format_seconds_produces_exact_decimals() {
        assert_eq!(format_seconds(0), "0");
        assert_eq!(format_seconds(1), "0.000001");
        assert_eq!(format_seconds(2_000_000), "2");
        assert_eq!(format_seconds(1_500_002), "1.500002");
        assert_eq!(format_seconds(u64::MAX), "18446744073709.551615");
    }
}
