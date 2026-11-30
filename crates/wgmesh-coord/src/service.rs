//! The one task that owns the store, and the handle sessions use to reach it (DESIGN.md section 12.4).
//!
//! The store is SQLite, which blocks, so the owner runs every request on `spawn_blocking`, one at a time:
//! it moves the store into the blocking closure and gets it back with the verdict. Sessions send requests
//! through a bounded queue and wait for the verdict on a `oneshot`, under a time-out. After every request
//! that changed the state the owner publishes a new [`Snapshot`] to a `watch` channel, the one latest-wins
//! slot that every subscribed session reads (section 4.3).

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use wgmesh_proto::{MeshId, WallTime, wire};
use wgmesh_trust::Anchor;

use crate::error::ServiceError;
use crate::snapshot::Snapshot;
use crate::store::{FreshnessVerdict, Origin, RecordVerdict, RosterVerdict, Store};

/// How many requests may wait for the store. A session that finds the queue full answers
/// `Notice{overload}` at once; nothing waits for room (DESIGN.md section 13.3).
pub const REQUEST_QUEUE: usize = 64;

/// The wall clock, read where a store request is run. Production passes [`system_clock`]; tests pass a
/// fixed time.
pub type Clock = fn() -> WallTime;

/// The system's wall clock, in whole seconds. A clock before 1970 reads as 0.
pub fn system_clock() -> WallTime {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    WallTime::from(since.map_or(0, |since| since.as_secs()))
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
}

impl Request {
    /// Runs the request on the store and sends the verdict. A requester that gave up is no error.
    fn run(self, store: &mut Store, now: WallTime) {
        match self {
            Self::Roster {
                signed,
                origin,
                reply,
            } => {
                let verdict = store
                    .submit_roster(signed, origin, now)
                    .map_err(ServiceError::from);
                drop(reply.send(verdict));
            }
            Self::Record {
                signed,
                origin,
                reply,
            } => {
                let verdict = store
                    .publish_record(signed, origin, now)
                    .map_err(ServiceError::from);
                drop(reply.send(verdict));
            }
            Self::Freshness {
                signed,
                origin,
                reply,
            } => {
                let verdict = store
                    .publish_freshness(signed, origin, now)
                    .map_err(ServiceError::from);
                drop(reply.send(verdict));
            }
            Self::Init { mesh, anchor, reply } => {
                let done = store.init_mesh(mesh, anchor, now).map_err(ServiceError::from);
                drop(reply.send(done));
            }
        }
    }
}

/// The handle through which sessions reach the store. Cloning it is cheap.
#[derive(Debug, Clone)]
pub struct StoreService {
    requests: mpsc::Sender<Request>,
    snapshots: watch::Receiver<Arc<Snapshot>>,
    timeout: Duration,
    clock: Clock,
}

/// The task that owns the store. [`StoreOwner::run`] serves requests until every [`StoreService`] is
/// dropped, then returns the store.
#[derive(Debug)]
pub struct StoreOwner {
    store: Store,
    requests: mpsc::Receiver<Request>,
    snapshots: watch::Sender<Arc<Snapshot>>,
    clock: Clock,
}

impl StoreService {
    /// The handle and the owner of `store`. Every request waits at most `timeout` for its verdict.
    pub fn new(store: Store, clock: Clock, timeout: Duration) -> (Self, StoreOwner) {
        let (requests, inbox) = mpsc::channel(REQUEST_QUEUE);
        let (snapshots, watching) = watch::channel(Arc::new(snapshot_of(&store)));
        let service = Self {
            requests,
            snapshots: watching,
            timeout,
            clock,
        };
        let owner = StoreOwner {
            store,
            requests: inbox,
            snapshots,
            clock,
        };
        (service, owner)
    }

    /// The wall-clock time by the store's clock: the `server_time` of an `Update`.
    pub fn now(&self) -> WallTime {
        (self.clock)()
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

    /// Records the mesh and the anchor its first roster is judged by: the `Init` of `wgmesh admin init` on
    /// the admin socket (DESIGN.md section 15.1, ISSUES #27). It succeeds while the store holds no mesh, and
    /// again for the mesh and anchor it holds, so that a client whose answer was lost can ask once more; any
    /// other mesh or anchor is [`StoreError::OtherMesh`](crate::StoreError::OtherMesh).
    pub async fn init(&self, mesh: MeshId, anchor: Anchor) -> Result<(), ServiceError> {
        let (reply, done) = oneshot::channel();
        self.ask(Request::Init { mesh, anchor, reply }, done).await
    }

    /// Queues a request without waiting for room, then waits for its verdict under the time-out.
    async fn ask<T>(
        &self,
        request: Request,
        verdict: oneshot::Receiver<Result<T, ServiceError>>,
    ) -> Result<T, ServiceError> {
        self.requests.try_send(request).map_err(|error| match error {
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
    /// Serves requests, one at a time, each on `spawn_blocking`, until every handle is dropped. Returns
    /// the store, for a caller that wants to close it in order.
    pub async fn run(self) -> Result<Store, ServiceError> {
        let Self {
            mut store,
            mut requests,
            snapshots,
            clock,
        } = self;
        while let Some(request) = requests.recv().await {
            let before = store.revision();
            let now = clock();
            store = tokio::task::spawn_blocking(move || {
                request.run(&mut store, now);
                store
            })
            .await
            .map_err(|source| ServiceError::Lost { source })?;
            if store.revision() != before {
                snapshots.send_replace(Arc::new(snapshot_of(&store)));
            }
        }
        Ok(store)
    }
}

/// The snapshot of what a store serves.
fn snapshot_of(store: &Store) -> Snapshot {
    store.state().map_or_else(Snapshot::empty, Snapshot::of)
}
