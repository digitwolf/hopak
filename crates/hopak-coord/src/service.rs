//! The one task that owns the store, and the handle sessions use to reach it (DESIGN.md section 12.4).
//!
//! The store is SQLite, which blocks, so the owner runs every request on `spawn_blocking`, one at a time:
//! it moves the store into the blocking closure and gets it back with the verdict. Sessions send requests
//! through a bounded queue and wait for the verdict on a `oneshot`, under a time-out. After every request
//! that changed the state the owner publishes a new [`Snapshot`] to a `watch` channel, the one latest-wins
//! slot that every subscribed session reads (section 4.3), and only then sends the verdict, so that what a
//! client was told is stored is in every snapshot read after the answer.
//!
//! The owner also keeps the store's clock-driven duty: when a held redemption's 24 hours are over, or the
//! store has read redemptions back, it runs [`Store::sweep`] (DESIGN.md section 3.4). It looks at the clock
//! after every request and at least every [`SWEEP_INTERVAL`], so a step of the wall clock is noticed within
//! that time. A sweep that fails is tried again after [`SWEEP_INTERVAL`]; requests are served meanwhile.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use hopak_proto::{MeshId, NodeId, WallTime, wire};
use hopak_trust::Anchor;
use tokio::sync::{mpsc, oneshot, watch};

use crate::control::MAX_CONTROL_SESSIONS;
use crate::error::{ServiceError, chain};
use crate::listen::MAX_LOCAL_SESSIONS;
use crate::metrics::{CoordMetrics, StoreOp};
use crate::snapshot::Snapshot;
use crate::store::{
    CrlVerdict, EnrolVerdict, FreshnessVerdict, Origin, RecordVerdict, RosterVerdict, Store, UpdateOutcome,
};

/// The longest the owner goes without looking at the clock for redemptions to drop.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// How many requests may wait for the store. A session that finds the queue full answers
/// `Notice{overload}` at once and ends; nothing waits for room (DESIGN.md section 13.3).
///
/// Every session waits for the verdict of its request before it sends the next, so the queue holds one per
/// session at most, and it has room for every session the daemon serves: [`MAX_LOCAL_SESSIONS`] on each
/// local socket and [`MAX_CONTROL_SESSIONS`] established control streams; a stream in its handshake asks
/// the store nothing. Only requests left behind by a time-out, of sessions that have ended, can fill it.
pub const REQUEST_QUEUE: usize = 256;

const _: () = assert!(REQUEST_QUEUE >= 2 * MAX_LOCAL_SESSIONS + MAX_CONTROL_SESSIONS);

/// The coordinator's wall clock, read where a store request is run and where a control stream judges a
/// `Hello`: the system's in the daemon ([`Self::system`]), a test's or a simulation's elsewhere
/// ([`Self::from_fn`]), such as one that counts paused Tokio time from a chosen start. It has the shape of
/// the agent's and the command line's clocks (`hopakd::WallClock`, `hopak::runner::Clock`), so that one
/// simulated clock can drive all three; any `Fn() -> WallTime + Send + Sync` converts into it.
///
/// ```
/// use std::sync::Arc;
/// use std::sync::atomic::{AtomicU64, Ordering};
///
/// use hopak_coord::Clock;
/// use hopak_proto::WallTime;
///
/// // A clock the test moves by hand.
/// let seconds = Arc::new(AtomicU64::new(1_800_000_000));
/// let read = Arc::clone(&seconds);
/// let clock = Clock::from_fn(move || WallTime::from(read.load(Ordering::Relaxed)));
/// seconds.fetch_add(3600, Ordering::Relaxed);
/// assert_eq!(clock.now(), WallTime::from(1_800_003_600));
/// ```
#[derive(Clone)]
pub struct Clock(Arc<dyn Fn() -> WallTime + Send + Sync>);

impl Clock {
    /// The system's clock: [`system_clock`].
    pub fn system() -> Self {
        Self(Arc::new(system_clock))
    }

    /// A clock that reads `read`.
    pub fn from_fn(read: impl Fn() -> WallTime + Send + Sync + 'static) -> Self {
        Self(Arc::new(read))
    }

    /// The time now, in whole seconds since 1970.
    pub fn now(&self) -> WallTime {
        (self.0)()
    }
}

impl Default for Clock {
    /// The system's clock.
    fn default() -> Self {
        Self::system()
    }
}

impl<F: Fn() -> WallTime + Send + Sync + 'static> From<F> for Clock {
    fn from(read: F) -> Self {
        Self::from_fn(read)
    }
}

impl fmt::Debug for Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Clock")
    }
}

/// The system's wall clock, in whole seconds. A clock before 1970 reads as 0.
pub fn system_clock() -> WallTime {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    WallTime::from(since.map_or(0, |since| since.as_secs()))
}

/// One queued request with its enqueue timestamp so queue wait can be measured (ISSUES #80).
#[derive(Debug)]
struct QueuedRequest {
    enqueued: tokio::time::Instant,
    request: Request,
}

/// One request to the store, with the channel its verdict goes back on.
#[derive(Debug)]
enum Request {
    Roster {
        signed: wire::Signed,
        origin: Origin,
        reply: oneshot::Sender<Result<RosterVerdict, ServiceError>>,
    },
    Record {
        signed: wire::Signed,
        origin: Origin,
        reply: oneshot::Sender<Result<RecordVerdict, ServiceError>>,
    },
    Freshness {
        signed: wire::Signed,
        origin: Origin,
        reply: oneshot::Sender<Result<FreshnessVerdict, ServiceError>>,
    },
    Init {
        mesh: MeshId,
        anchor: Anchor,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    Enrol {
        invite: NodeId,
        redemption: wire::Signed,
        record: wire::Signed,
        reply: oneshot::Sender<Result<EnrolVerdict, ServiceError>>,
    },
    Crl {
        signed: wire::Signed,
        origin: Origin,
        reply: oneshot::Sender<Result<CrlVerdict, ServiceError>>,
    },
    Update {
        update: wire::Update,
        origin: Origin,
        max_refusals: Option<usize>,
        reply: oneshot::Sender<Result<UpdateOutcome, ServiceError>>,
    },
}

impl Request {
    /// The metric operation label for this request.
    const fn op(&self) -> StoreOp {
        match self {
            Self::Roster { .. } => StoreOp::Roster,
            Self::Record { .. } => StoreOp::Record,
            Self::Freshness { .. } => StoreOp::Freshness,
            Self::Init { .. } => StoreOp::Init,
            Self::Enrol { .. } => StoreOp::Enrol,
            Self::Crl { .. } => StoreOp::Crl,
            Self::Update { .. } => StoreOp::Update,
        }
    }

    /// Runs the request on the store. Returns the [`Answer`] and whether the store returned an error.
    fn run(self, store: &mut Store, now: WallTime) -> (Answer, bool) {
        match self {
            Self::Roster {
                signed,
                origin,
                reply,
            } => {
                let verdict = store.submit_roster(signed, origin, now);
                let failed = verdict.is_err();
                (Answer::Roster(reply, verdict.map_err(ServiceError::from)), failed)
            }
            Self::Record {
                signed,
                origin,
                reply,
            } => {
                let verdict = store.publish_record(signed, origin, now);
                let failed = verdict.is_err();
                (Answer::Record(reply, verdict.map_err(ServiceError::from)), failed)
            }
            Self::Freshness {
                signed,
                origin,
                reply,
            } => {
                let verdict = store.publish_freshness(signed, origin, now);
                let failed = verdict.is_err();
                (
                    Answer::Freshness(reply, verdict.map_err(ServiceError::from)),
                    failed,
                )
            }
            Self::Init { mesh, anchor, reply } => {
                let done = store.init_mesh(mesh, anchor, now);
                let failed = done.is_err();
                (Answer::Init(reply, done.map_err(ServiceError::from)), failed)
            }
            Self::Enrol {
                invite,
                redemption,
                record,
                reply,
            } => {
                let verdict = store.enrol(invite, redemption, record, now);
                let failed = verdict.is_err();
                (Answer::Enrol(reply, verdict.map_err(ServiceError::from)), failed)
            }
            Self::Crl {
                signed,
                origin,
                reply,
            } => {
                let verdict = store.submit_crl(signed, origin, now);
                let failed = verdict.is_err();
                (Answer::Crl(reply, verdict.map_err(ServiceError::from)), failed)
            }
            Self::Update {
                update,
                origin,
                max_refusals,
                reply,
            } => {
                let verdict = store.apply_update(update, origin, max_refusals, now);
                let failed = verdict.is_err();
                (Answer::Update(reply, verdict.map_err(ServiceError::from)), failed)
            }
        }
    }
}

/// A verdict on its way back to the requester.
#[derive(Debug)]
enum Answer {
    Roster(
        oneshot::Sender<Result<RosterVerdict, ServiceError>>,
        Result<RosterVerdict, ServiceError>,
    ),
    Record(
        oneshot::Sender<Result<RecordVerdict, ServiceError>>,
        Result<RecordVerdict, ServiceError>,
    ),
    Freshness(
        oneshot::Sender<Result<FreshnessVerdict, ServiceError>>,
        Result<FreshnessVerdict, ServiceError>,
    ),
    Init(
        oneshot::Sender<Result<(), ServiceError>>,
        Result<(), ServiceError>,
    ),
    Enrol(
        oneshot::Sender<Result<EnrolVerdict, ServiceError>>,
        Result<EnrolVerdict, ServiceError>,
    ),
    Crl(
        oneshot::Sender<Result<CrlVerdict, ServiceError>>,
        Result<CrlVerdict, ServiceError>,
    ),
    Update(
        oneshot::Sender<Result<UpdateOutcome, ServiceError>>,
        Result<UpdateOutcome, ServiceError>,
    ),
}

impl Answer {
    /// Sends the verdict. A requester that gave up is no error.
    fn send(self) {
        match self {
            Self::Roster(reply, verdict) => drop(reply.send(verdict)),
            Self::Record(reply, verdict) => drop(reply.send(verdict)),
            Self::Freshness(reply, verdict) => drop(reply.send(verdict)),
            Self::Init(reply, done) => drop(reply.send(done)),
            Self::Enrol(reply, verdict) => drop(reply.send(verdict)),
            Self::Crl(reply, verdict) => drop(reply.send(verdict)),
            Self::Update(reply, verdict) => drop(reply.send(verdict)),
        }
    }
}

/// The handle through which sessions reach the store. Cloning it is cheap.
#[derive(Debug, Clone)]
pub struct StoreService {
    requests: mpsc::Sender<QueuedRequest>,
    snapshots: watch::Receiver<Arc<Snapshot>>,
    metrics: Arc<CoordMetrics>,
    timeout: Duration,
    clock: Clock,
}

/// The task that owns the store. [`StoreOwner::run`] serves requests until every [`StoreService`] is
/// dropped, then returns the store.
#[derive(Debug)]
pub struct StoreOwner {
    store: Store,
    requests: mpsc::Receiver<QueuedRequest>,
    snapshots: watch::Sender<Arc<Snapshot>>,
    metrics: Arc<CoordMetrics>,
    clock: Clock,
}

impl StoreService {
    /// The handle and the owner of `store`, on the wall clock `clock`: a [`Clock`] or a plain function that
    /// reads one. Every request waits at most `timeout` for its verdict.
    pub fn new(store: Store, clock: impl Into<Clock>, timeout: Duration) -> (Self, StoreOwner) {
        Self::new_with_metrics(store, clock, timeout, Arc::new(CoordMetrics::new()))
    }

    /// Like [`Self::new`], attaching a caller-owned [`CoordMetrics`] registry.
    pub fn new_with_metrics(
        store: Store,
        clock: impl Into<Clock>,
        timeout: Duration,
        metrics: Arc<CoordMetrics>,
    ) -> (Self, StoreOwner) {
        let clock = clock.into();
        metrics.update_store_state(&store);
        let (requests, inbox) = mpsc::channel(REQUEST_QUEUE);
        let (snapshots, watching) = watch::channel(Arc::new(snapshot_of(&store)));
        let service = Self {
            requests,
            snapshots: watching,
            metrics: Arc::clone(&metrics),
            timeout,
            clock: clock.clone(),
        };
        let owner = StoreOwner {
            store,
            requests: inbox,
            snapshots,
            metrics,
            clock,
        };
        (service, owner)
    }

    /// The shared coordinator metrics updated by the store owner and active sessions.
    pub fn metrics(&self) -> &Arc<CoordMetrics> {
        &self.metrics
    }

    /// The wall-clock time by the store's clock: the `server_time` of an `Update`.
    pub fn now(&self) -> WallTime {
        self.clock.now()
    }

    /// A receiver of the snapshots, starting at the current one.
    pub fn subscribe(&self) -> watch::Receiver<Arc<Snapshot>> {
        self.snapshots.clone()
    }

    /// The snapshot published last.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.snapshots.borrow())
    }

    /// Submits a roster (DESIGN.md section 4.6, step 3).
    pub async fn submit_roster(
        &self,
        signed: wire::Signed,
        origin: Origin,
    ) -> Result<RosterVerdict, ServiceError> {
        let (reply, verdict) = oneshot::channel();
        self.ask(
            Request::Roster {
                signed,
                origin,
                reply,
            },
            verdict,
        )
        .await
    }

    /// Publishes a node record.
    pub async fn publish_record(
        &self,
        signed: wire::Signed,
        origin: Origin,
    ) -> Result<RecordVerdict, ServiceError> {
        let (reply, verdict) = oneshot::channel();
        self.ask(
            Request::Record {
                signed,
                origin,
                reply,
            },
            verdict,
        )
        .await
    }

    /// Publishes a freshness statement.
    pub async fn publish_freshness(
        &self,
        signed: wire::Signed,
        origin: Origin,
    ) -> Result<FreshnessVerdict, ServiceError> {
        let (reply, verdict) = oneshot::channel();
        self.ask(
            Request::Freshness {
                signed,
                origin,
                reply,
            },
            verdict,
        )
        .await
    }

    /// Submits an authority-signed mesh CRL (DESIGN.md section 3.6).
    pub async fn submit_crl(&self, signed: wire::Signed, origin: Origin) -> Result<CrlVerdict, ServiceError> {
        let (reply, verdict) = oneshot::channel();
        self.ask(
            Request::Crl {
                signed,
                origin,
                reply,
            },
            verdict,
        )
        .await
    }

    /// Applies an entire `wire::Update` batch inside a single SQLite transaction (`1` `fsync`, CORE-07).
    pub async fn apply_update(
        &self,
        update: wire::Update,
        origin: Origin,
        max_refusals: Option<usize>,
    ) -> Result<UpdateOutcome, ServiceError> {
        let (reply, verdict) = oneshot::channel();
        self.ask(
            Request::Update {
                update,
                origin,
                max_refusals,
                reply,
            },
            verdict,
        )
        .await
    }

    /// Records the mesh and the anchor its first roster is judged by: the `Init` of `hopak admin init` on
    /// the admin socket (DESIGN.md section 15.1, ISSUES #27). It succeeds while the store holds no mesh, and
    /// again for the mesh and anchor it holds, so that a client whose answer was lost can ask once more; any
    /// other mesh or anchor is [`StoreError::OtherMesh`](crate::StoreError::OtherMesh).
    pub async fn init(&self, mesh: MeshId, anchor: Anchor) -> Result<(), ServiceError> {
        let (reply, done) = oneshot::channel();
        self.ask(Request::Init { mesh, anchor, reply }, done).await
    }

    /// Judges the `Enrol` of a control stream that authenticated as invite `invite` (DESIGN.md section
    /// 3.4).
    pub async fn enrol(
        &self,
        invite: NodeId,
        redemption: wire::Signed,
        record: wire::Signed,
    ) -> Result<EnrolVerdict, ServiceError> {
        let (reply, verdict) = oneshot::channel();
        self.ask(
            Request::Enrol {
                invite,
                redemption,
                record,
                reply,
            },
            verdict,
        )
        .await
    }

    /// Queues a request without waiting for room, then waits for its verdict under the time-out.
    async fn ask<T>(
        &self,
        request: Request,
        verdict: oneshot::Receiver<Result<T, ServiceError>>,
    ) -> Result<T, ServiceError> {
        let queued = QueuedRequest {
            enqueued: tokio::time::Instant::now(),
            request,
        };
        self.requests.try_send(queued).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => ServiceError::Busy,
            mpsc::error::TrySendError::Closed(_) => ServiceError::Stopped,
        })?;
        match tokio::time::timeout(self.timeout, verdict).await {
            Ok(Ok(verdict)) => verdict,
            Ok(Err(_)) => Err(ServiceError::Stopped),
            Err(_) => Err(ServiceError::TimedOut),
        }
    }
}

impl StoreOwner {
    /// Serves requests, one at a time, each on `spawn_blocking`, until every handle is dropped, and sweeps
    /// the redemptions when the clock says so. Returns the store, for a caller that wants to close it in
    /// order.
    pub async fn run(self) -> Result<Store, ServiceError> {
        let Self {
            mut store,
            mut requests,
            snapshots,
            metrics,
            clock,
        } = self;
        // A sweep that failed waits this long before the next try, so a store that cannot be written is
        // not retried in a loop; requests are served all the while.
        let mut sweep_after = tokio::time::Instant::now();
        loop {
            let now = clock.now();
            let wait = if store.sweep_due(now) {
                sweep_after.saturating_duration_since(tokio::time::Instant::now())
            } else {
                store
                    .next_drop()
                    .map(|at| {
                        let secs = at.as_secs().saturating_sub(now.as_secs());
                        Duration::from_secs(secs).min(SWEEP_INTERVAL)
                    })
                    .unwrap_or(SWEEP_INTERVAL)
            };
            // The queue is looked at on every turn, also when a sweep is due: a request that waits is taken
            // first.
            let queued = match tokio::time::timeout(wait, requests.recv()).await {
                Ok(Some(queued)) => Some(queued),
                Ok(None) => break,
                Err(_) => None,
            };
            let dequeued = tokio::time::Instant::now();
            let (request, op) = match queued {
                Some(queued) => {
                    metrics.record_queue_wait(dequeued.saturating_duration_since(queued.enqueued));
                    let op = queued.request.op();
                    (Some(queued.request), Some(op))
                }
                None => (None, None),
            };
            let before = store.revision();
            let now = clock.now();
            let sweep_now = store.sweep_due(now) && dequeued >= sweep_after;
            let tx_started = tokio::time::Instant::now();
            let (returned, answer, tx_failed, swept) = tokio::task::spawn_blocking(move || {
                let (answer, tx_failed) = match request {
                    Some(request) => {
                        let (answer, failed) = request.run(&mut store, now);
                        (Some(answer), failed)
                    }
                    None => (None, false),
                };
                let swept = !sweep_now || sweep(&mut store, now);
                (store, answer, tx_failed, swept)
            })
            .await
            .map_err(|source| ServiceError::Lost { source })?;
            let tx_elapsed = tokio::time::Instant::now().saturating_duration_since(tx_started);
            store = returned;
            if let Some(op) = op {
                metrics.record_tx(op, tx_elapsed, tx_failed);
            }
            if sweep_now {
                metrics.record_tx(StoreOp::Sweep, tx_elapsed, !swept);
            }
            metrics.update_store_state(&store);
            if !swept {
                sweep_after = tokio::time::Instant::now() + SWEEP_INTERVAL;
            }
            // The snapshot first, then the verdict: a client told that its object is stored finds it in
            // what the coordinator serves from then on.
            if store.revision() != before {
                snapshots.send_replace(Arc::new(snapshot_of(&store)));
                metrics.record_snapshot_publish();
            }
            if let Some(answer) = answer {
                answer.send();
            }
        }
        Ok(store)
    }
}

/// Runs [`Store::sweep`], and says whether it succeeded. A failure is logged: the store keeps the
/// redemptions, and the owner tries again after [`SWEEP_INTERVAL`].
fn sweep(store: &mut Store, now: WallTime) -> bool {
    match store.sweep(now) {
        Ok(settled) => {
            if !settled.is_empty() {
                tracing::info!(count = settled.len(), "redemptions settled");
            }
            true
        }
        Err(error) => {
            tracing::error!(error = %chain(&error), "sweeping redemptions failed");
            false
        }
    }
}

/// The snapshot of what a store serves.
fn snapshot_of(store: &Store) -> Snapshot {
    store.state().map_or_else(Snapshot::empty, |state| {
        Snapshot::of(state).with_enrolment(store.history(), store.redemptions())
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    const T0: u64 = 1_800_000_000;

    /// What the plain function of the test reads.
    static SECONDS: AtomicU64 = AtomicU64::new(T0);

    fn fixed() -> WallTime {
        WallTime::from(T0)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_store_reads_the_clock_it_is_given_a_closure_or_a_function() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("coord.db"), fixed()).unwrap();
        // A closure that holds its state: the shape of the agent's and the command line's clocks.
        let seconds = Arc::new(AtomicU64::new(T0));
        let read = Arc::clone(&seconds);
        let clock = Clock::from_fn(move || WallTime::from(read.load(Ordering::Relaxed)));
        let (service, owner) = StoreService::new(store, clock, Duration::from_secs(1));
        assert_eq!(service.now(), WallTime::from(T0));
        seconds.store(T0 + 86_400, Ordering::Relaxed);
        assert_eq!(service.now(), WallTime::from(T0 + 86_400));
        drop((service, owner));

        // A plain function converts, as the tests' clocks do.
        let store = Store::open(dir.path().join("other.db"), fixed()).unwrap();
        let (service, _owner) = StoreService::new(
            store,
            || WallTime::from(SECONDS.load(Ordering::Relaxed)),
            Duration::from_secs(1),
        );
        SECONDS.store(T0 + 7, Ordering::Relaxed);
        assert_eq!(service.now(), WallTime::from(T0 + 7));
        // The system's clock, which the daemon takes, reads what `system_clock` reads.
        let before = system_clock();
        let system = Clock::system().now();
        assert!(system >= before && system <= system_clock(), "{system:?}");
        assert_eq!(format!("{:?}", Clock::default()), "Clock");
    }
}
