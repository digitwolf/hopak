//! The agent's driver (DESIGN.md sections 4.4, 4.6, 9.1, 11.1 and 12.2): the one task that owns the
//! verified state and executes what follows from it.
//!
//! What it does, in the order of a start:
//!
//! 1. It reads its keys, its anchor, its cache and its spoke keys ([`AgentFiles::load`]), rebuilds the
//!    signed state from the cache by verifying every object again, and applies the netmap of that state to
//!    the devices before it contacts anyone, so a restart with the coordinator down brings the tunnels back
//!    from the cache (section 4.4).
//! 2. It serves the command line's requests ([`LocalCall`]): `init`, the signed state, a roster from the
//!    admin tool, which it verifies, applies and caches before it answers (section 4.6), a spoke's
//!    preshared key, which it keeps only if it matches a verified commitment (section 9.1), and the status.
//! 3. It holds a stream to the coordinator on the same host, fetches and subscribes with `Hello`, applies
//!    every `Update` through the trust rules, and sends what the coordinator lacks, its own record among it.
//! 4. It rebuilds the netmap at the earliest expiry, at least every 60 s and after every change, and drives
//!    each device through its `DeviceSync`. A node that is no member empties its devices; a contested one
//!    keeps the netmap it applied last (section 12.2).
//!
//! Nothing it receives makes it exit: a refused object, request or frame is logged and counted (section
//! 12.4). It signs its own node record and nothing else; it never sees the authority key (section 4.6).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use wgmesh_core::{Netmap, NetmapBuilder, NetmapError};
use wgmesh_host::FilterParams;
use wgmesh_proto::wire::{self, envelope::Msg, local_reply::Reply, local_request::Req};
use wgmesh_proto::{MeshId, NodeId, NodeRecord, NoticeCode, Roster, Serial, SigPublicKey, WallTime, chain};
use wgmesh_trust::{Anchor, Batch, Psk, RosterRejection, Signed, TrustState, Verified, check_signature_key};
use zeroize::Zeroize;

use crate::cache::{self, Generation, Loaded};
use crate::coord::{self, CoordLink, LinkError};
use crate::devices::Devices;
use crate::error::{AgentError, CacheError};
use crate::listen::{LocalCall, notice};
use crate::notify::{self, Notifier};
use crate::psk::PskStore;
use crate::record::{self, Ports};
use crate::state::{LocalAnchor, NodeKeys, StateDir, random};
use crate::status;

/// The longest the driver waits before it rebuilds the netmap (DESIGN.md section 12.2).
pub(crate) const REBUILD_INTERVAL: Duration = Duration::from_secs(60);
/// The shortest wait for an expiry.
const MIN_WAKE: Duration = Duration::from_secs(1);
/// How soon a device that failed to apply is tried again.
pub(crate) const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(2);
/// How long a `status` request waits for the coordinator's answer to the `Hello` it sends, so that the
/// status shows what the coordinator holds now; after it the status shows the heads of its last answer.
pub(crate) const STATUS_WAIT: Duration = Duration::from_secs(2);
/// How many `status` requests may wait for that answer at once; one more is answered at once. The listener
/// serves at most 16 connections, each with one request at a time.
const MAX_STATUS_WAITERS: usize = 16;

/// The wall clock in whole seconds; a clock before 1970 reads as 0.
pub fn wall_now() -> WallTime {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    WallTime::from(since.map_or(0, |since| since.as_secs()))
}

/// What the agent is configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentConfig {
    /// The state directory.
    pub state_dir: PathBuf,
    /// The coordinator's agent socket.
    pub coord_socket: PathBuf,
    /// The ports of the two devices, which the node record announces.
    pub ports: Ports,
}

/// How the cache stood when the agent started, and since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheStatus {
    /// No generation existed: a node that has applied no roster.
    Absent,
    /// The state was rebuilt from a generation; `refused` objects in it did not verify.
    Restored {
        /// Which generation.
        from: Generation,
        /// Why the newest was not used, if the previous one was.
        newest_error: Option<String>,
        /// How many stored objects did not verify again.
        refused: usize,
    },
    /// No generation could be read: the agent keeps the kernel's state and accepts nothing (section 4.4).
    Unreadable {
        /// What was wrong.
        text: String,
    },
}

impl CacheStatus {
    /// Whether the agent takes new signed objects.
    pub fn is_accepting(&self) -> bool {
        !matches!(self, Self::Unreadable { .. })
    }
}

/// The newest cache generation on disk, as far as the agent knows: the one it restored at start, or the
/// one it wrote last. `status` shows it, because [`CacheStatus`] says only how the cache stood at start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CacheFile {
    /// The file that holds it.
    pub(crate) generation: Generation,
    /// The serial of the roster in force in it, if it holds a roster.
    pub(crate) serial: Option<Serial>,
    /// When the agent wrote it; `None` for a generation restored at start and not written since.
    pub(crate) written_at: Option<WallTime>,
    /// Whether the write kept the generation it replaced as `cache.bin.prev`; `None` before a write, and
    /// `false` when it replaced none it could read (see [`cache::write`]).
    pub(crate) previous_kept: Option<bool>,
}

impl CacheFile {
    /// The generation restored at start, with the serial of the state rebuilt from it.
    fn restored(cache: &CacheStatus, state: Option<&TrustState>) -> Option<Self> {
        match cache {
            CacheStatus::Restored { from, .. } => Some(Self {
                generation: *from,
                serial: state.and_then(TrustState::serial),
                written_at: None,
                previous_kept: None,
            }),
            CacheStatus::Absent | CacheStatus::Unreadable { .. } => None,
        }
    }
}

/// What the agent reads from its state directory at start. Reading blocks; call it before the runtime
/// serves anything, or on `spawn_blocking`.
#[derive(Debug)]
pub struct AgentFiles {
    dir: StateDir,
    keys: NodeKeys,
    anchor: Option<LocalAnchor>,
    loaded: Loaded,
    psks: BTreeMap<NodeId, Psk>,
}

impl AgentFiles {
    /// Reads the keys, creating those that are absent, the anchor, the cache and the spoke keys.
    pub fn load(dir: StateDir) -> Result<Self, AgentError> {
        dir.ensure()?;
        let (keys, created) = NodeKeys::load_or_create(&dir)?;
        for what in created {
            tracing::info!(key = what, "key created");
        }
        let anchor = LocalAnchor::load(&dir)?;
        let loaded = if anchor.is_some() {
            cache::read(&dir)
        } else {
            Loaded::Absent
        };
        let psks = PskStore::new(dir.spokes()).load()?;
        Ok(Self {
            dir,
            keys,
            anchor,
            loaded,
            psks,
        })
    }
}

/// The state of the stream to the coordinator, for the driver and for `status`.
#[derive(Debug)]
struct CoordState {
    path: PathBuf,
    link: Option<CoordLink>,
    /// What the coordinator said it holds, in its last `Hello`.
    heads: Option<wire::Heads>,
    /// When that `Hello` arrived.
    heads_at: Option<WallTime>,
    /// `Hello`s sent on this stream that the coordinator has not answered yet; it answers them in order.
    hellos_out: u32,
    /// `status` requests waiting for the answer to the last `Hello`.
    status_wait: Option<StatusWait>,
    connected_at: Option<WallTime>,
    last_error: Option<String>,
    last_notice: Option<String>,
    backoff: Duration,
    retry_at: Instant,
    last_sent: Instant,
}

/// `status` requests that wait for the coordinator's heads (see [`STATUS_WAIT`]).
#[derive(Debug)]
struct StatusWait {
    replies: Vec<oneshot::Sender<wire::LocalReply>>,
    until: Instant,
    /// Every `Hello` sent before or for these requests is answered.
    answered: bool,
}

/// The agent's driver.
#[derive(Debug)]
pub struct Agent {
    dir: StateDir,
    keys: NodeKeys,
    ports: Ports,
    anchor: Option<LocalAnchor>,
    state: Option<TrustState>,
    builder: Option<NetmapBuilder>,
    /// The record signed at `init`, before the roster that makes it verifiable arrived.
    own_record: Option<wire::Signed>,
    psks: BTreeMap<NodeId, Psk>,
    psk_store: PskStore,
    cache: CacheStatus,
    cache_file: Option<CacheFile>,
    cache_error: Option<String>,
    devices: Option<Devices>,
    netmap: Option<Arc<Netmap>>,
    netmap_error: Option<NetmapError>,
    apply_error: Option<String>,
    next_expiry: Option<WallTime>,
    rebuild_at: Instant,
    coord: CoordState,
    /// Signed objects refused since start, from any source.
    refused: u64,
}

/// One event of the driver loop.
enum Event {
    Stop,
    Call(LocalCall),
    Link(Result<Msg, LinkError>),
    Timer,
}

impl Agent {
    /// The driver for what [`AgentFiles::load`] read. `devices` are the kernel devices and the host adapter;
    /// without them the agent keeps and serves its signed state and configures nothing, which is how the
    /// tests of the admin sequence run it without root.
    pub fn new(files: AgentFiles, config: &AgentConfig, devices: Option<Devices>) -> Self {
        let AgentFiles {
            dir,
            keys,
            anchor,
            loaded,
            psks,
        } = files;
        let (state, cache): (Option<TrustState>, CacheStatus) = match anchor {
            None => (None, CacheStatus::Absent),
            Some(anchor) => {
                let trust = Anchor::AuthorityKey {
                    key: anchor.authority,
                };
                match loaded {
                    Loaded::Absent => (Some(TrustState::new(anchor.mesh, trust)), CacheStatus::Absent),
                    Loaded::Read { batch, from, newest } => {
                        let (state, report) = TrustState::restore(anchor.mesh, trust, batch);
                        let refused = report.refused();
                        if refused > 0 {
                            tracing::warn!(refused, "cached objects did not verify again and were dropped");
                        }
                        let newest_error = newest.map(|error| chain(&error).to_string());
                        if let Some(error) = &newest_error {
                            tracing::warn!(
                                error,
                                "newest cache generation unreadable; the previous one is used"
                            );
                        }
                        (
                            Some(state),
                            CacheStatus::Restored {
                                from,
                                newest_error,
                                refused,
                            },
                        )
                    }
                    Loaded::Unreadable { newest, previous } => {
                        let text = [newest, previous]
                            .iter()
                            .flatten()
                            .map(|error: &CacheError| chain(error).to_string())
                            .collect::<Vec<_>>()
                            .join("; ");
                        tracing::error!(
                            error = text,
                            "no cache generation can be read: the agent accepts nothing"
                        );
                        (
                            Some(TrustState::new(anchor.mesh, trust)),
                            CacheStatus::Unreadable { text },
                        )
                    }
                }
            }
        };
        let cache_file = CacheFile::restored(&cache, state.as_ref());
        let now = Instant::now();
        Self {
            psk_store: PskStore::new(dir.spokes()),
            dir,
            keys,
            ports: config.ports,
            builder: anchor.map(|anchor| NetmapBuilder::new(anchor.node)),
            anchor,
            state,
            own_record: None,
            psks,
            cache,
            cache_file,
            cache_error: None,
            devices,
            netmap: None,
            netmap_error: None,
            apply_error: None,
            next_expiry: None,
            rebuild_at: now,
            coord: CoordState {
                path: config.coord_socket.clone(),
                link: None,
                heads: None,
                heads_at: None,
                hellos_out: 0,
                status_wait: None,
                connected_at: None,
                last_error: None,
                last_notice: None,
                backoff: coord::MIN_BACKOFF,
                retry_at: now,
                last_sent: now,
            },
            refused: 0,
        }
    }

    /// The node's id, once it has an anchor.
    pub fn node(&self) -> Option<NodeId> {
        self.anchor.map(|anchor| anchor.node)
    }

    /// The verified state, once the agent has an anchor.
    pub fn state(&self) -> Option<&TrustState> {
        self.state.as_ref()
    }

    /// Runs until `stop` turns true or its sender is dropped, or every sender of `calls` is gone. It first
    /// applies the cached state to the devices and then tells systemd it is ready.
    pub async fn run(
        mut self,
        mut calls: mpsc::Receiver<LocalCall>,
        mut stop: watch::Receiver<bool>,
        notifier: Option<Notifier>,
        watchdog: Option<Duration>,
    ) -> Self {
        self.refresh_record();
        self.reconcile(true).await;
        tell(notifier.as_ref(), notify::READY);
        tracing::info!(
            node = ?self.node(),
            serial = ?self.state.as_ref().and_then(TrustState::serial),
            cache = ?self.cache,
            "agent ready"
        );
        let mut watchdog_at = Instant::now();
        if *stop.borrow_and_update() {
            return self;
        }
        loop {
            let mut wake = self.next_wake();
            if let Some(interval) = watchdog {
                if Instant::now() >= watchdog_at {
                    tell(notifier.as_ref(), notify::WATCHDOG);
                    watchdog_at = Instant::now() + interval;
                }
                wake = wake.min(watchdog_at);
            }
            let event = tokio::select! {
                biased;
                _ = stop.changed() => Event::Stop,
                call = calls.recv() => call.map_or(Event::Stop, Event::Call),
                msg = next_msg(&mut self.coord.link) => Event::Link(msg),
                () = tokio::time::sleep_until(wake) => Event::Timer,
            };
            match event {
                Event::Stop => break,
                Event::Call(call) => self.on_call(call).await,
                Event::Link(msg) => self.on_link(msg).await,
                Event::Timer => self.on_timer().await,
            }
            self.answer_status_waiters(false).await;
        }
        self.answer_status_waiters(true).await;
        tell(notifier.as_ref(), notify::STOPPING);
        self
    }

    /// When the loop must wake next without an event.
    fn next_wake(&self) -> Instant {
        let coord = match (&self.coord.link, self.anchor) {
            (Some(_), _) => self.coord.last_sent + coord::PING_INTERVAL,
            (None, Some(_)) => self.coord.retry_at,
            (None, None) => self.rebuild_at,
        };
        let status = self
            .coord
            .status_wait
            .as_ref()
            .map_or(self.rebuild_at, |wait| wait.until);
        self.rebuild_at.min(coord).min(status)
    }

    async fn on_timer(&mut self) {
        let now = Instant::now();
        if self.coord.link.is_none() && self.anchor.is_some() && now >= self.coord.retry_at {
            self.connect().await;
        } else if self.coord.link.is_some() && now >= self.coord.last_sent + coord::PING_INTERVAL {
            self.send(Msg::Ping(wire::Ping {})).await;
        }
        if now >= self.rebuild_at {
            if self.refresh_record() {
                self.persist().await;
                self.hello().await;
            }
            self.reconcile(true).await;
        }
    }

    // ----- the coordinator -----

    async fn connect(&mut self) {
        match CoordLink::connect(&self.coord.path).await {
            Ok(link) => {
                self.coord.link = Some(link);
                self.coord.hellos_out = 0;
                self.coord.connected_at = Some(wall_now());
                self.coord.backoff = coord::MIN_BACKOFF;
                tracing::info!(socket = %self.coord.path.display(), "connected to the coordinator");
                self.hello().await;
            }
            Err(error) => self.link_failed(&error),
        }
    }

    /// Sends `Hello` with the heads the agent holds: the fetch and the subscription in one (section 4.6).
    /// `true` when it was sent; the coordinator answers it with its own heads.
    async fn hello(&mut self) -> bool {
        let (Some(state), Some(anchor)) = (&self.state, self.anchor) else {
            return false;
        };
        let hello = wire::Hello {
            cap: record::CAP,
            mesh_id: anchor.mesh.into(),
            node_id: anchor.node.into(),
            heads: Some(coord::heads(state)),
            nonce_c: Vec::new(),
        };
        let sent = self.send(Msg::Hello(hello)).await;
        if sent {
            self.coord.hellos_out = self.coord.hellos_out.saturating_add(1);
        }
        sent
    }

    /// Sends one message; `true` when it was written.
    async fn send(&mut self, msg: Msg) -> bool {
        let Some(link) = self.coord.link.as_mut() else {
            return false;
        };
        match link.send(msg).await {
            Ok(()) => {
                self.coord.last_sent = Instant::now();
                true
            }
            Err(error) => {
                self.link_failed(&error);
                false
            }
        }
    }

    fn link_failed(&mut self, error: &LinkError) {
        if self.coord.link.take().is_some() || self.coord.last_error.is_none() {
            tracing::warn!(error = %chain(error), "no stream to the coordinator; retrying");
        }
        self.coord.last_error = Some(chain(error).to_string());
        self.coord.connected_at = None;
        self.coord.heads = None;
        self.coord.heads_at = None;
        self.coord.hellos_out = 0;
        let backoff = self.coord.backoff;
        self.coord.retry_at = Instant::now() + backoff + jitter(backoff / 4);
        self.coord.backoff = backoff.saturating_mul(2).min(coord::MAX_BACKOFF);
    }

    async fn on_link(&mut self, msg: Result<Msg, LinkError>) {
        match msg {
            Err(error) => self.link_failed(&error),
            Ok(Msg::Hello(hello)) => self.on_hello_answer(hello).await,
            Ok(Msg::Update(update)) => {
                let batch = Batch {
                    rosters: update.roster_path,
                    records: update.records,
                    freshness: update.freshness,
                };
                self.take(batch, "coordinator").await;
            }
            Ok(Msg::Notice(notice)) => {
                tracing::warn!(code = notice.code, text = %notice.text, "notice from the coordinator");
                self.coord.last_notice = Some(notice.text);
            }
            Ok(Msg::Conflict(_)) => tracing::warn!("the coordinator holds another roster at that serial"),
            Ok(Msg::Ack(ack)) => tracing::debug!(?ack, "the coordinator stored an object"),
            Ok(Msg::Pong(_)) => {}
            Ok(
                Msg::Challenge(_)
                | Msg::Auth(_)
                | Msg::Enrol(_)
                | Msg::PublishRecord(_)
                | Msg::SubmitRoster(_)
                | Msg::Ping(_)
                | Msg::Init(_),
            ) => tracing::debug!("message the agent does not take from the coordinator, skipped"),
        }
    }

    /// The coordinator's answer to a `Hello`: its heads at that moment, which `status` shows, and the cue to
    /// send what they lack. Once every `Hello` sent is answered, the waiting `status` requests are due.
    async fn on_hello_answer(&mut self, hello: wire::Hello) {
        self.coord.hellos_out = self.coord.hellos_out.saturating_sub(1);
        if let Some(anchor) = self.anchor
            && !hello.mesh_id.is_empty()
            && hello.mesh_id.as_slice() != anchor.mesh.as_bytes()
        {
            tracing::warn!("the coordinator serves another mesh");
        } else {
            self.coord.heads = hello.heads;
            self.coord.heads_at = Some(wall_now());
            // A coordinator without a mesh judges nothing; it learns the mesh from `wgmesh admin init`.
            if !hello.mesh_id.is_empty() {
                self.publish_missing().await;
            }
        }
        if self.coord.hellos_out == 0
            && let Some(wait) = self.coord.status_wait.as_mut()
        {
            wait.answered = true;
        }
    }

    /// Sends the coordinator what its last heads lack: rosters and records with an `Update`, the node's own
    /// record with `PublishRecord`.
    async fn publish_missing(&mut self) {
        let (Some(state), Some(anchor), Some(theirs)) = (&self.state, self.anchor, &self.coord.heads) else {
            return;
        };
        let update = coord::missing(state, theirs, anchor.node);
        let own = state.record(anchor.node).and_then(|record| {
            let ours = record.object().seq();
            coord::seq_in(theirs, anchor.node)
                .is_none_or(|theirs| theirs < ours)
                .then(|| record.to_wire())
        });
        if !update.roster_path.is_empty() || !update.records.is_empty() {
            self.send(Msg::Update(update)).await;
        }
        if let Some(record) = own {
            self.send(Msg::PublishRecord(wire::PublishRecord { record: Some(record) }))
                .await;
        }
    }

    /// Applies signed objects through the trust rules, and everything that follows from a change.
    async fn take(&mut self, batch: Batch, from: &'static str) {
        let Some(state) = self.state.as_mut() else {
            return;
        };
        if !self.cache.is_accepting() {
            tracing::warn!(from, "signed objects ignored: the cache could not be read");
            return;
        }
        let report = state.apply_batch(batch);
        for rejection in report.rosters.iter().filter_map(|outcome| outcome.as_ref().err()) {
            tracing::warn!(from, kind = "roster", error = %chain(rejection), "signed object refused");
        }
        for rejection in report.records.iter().filter_map(|outcome| outcome.as_ref().err()) {
            tracing::warn!(from, kind = "record", error = %chain(rejection), "signed object refused");
        }
        for rejection in report
            .freshness
            .iter()
            .filter_map(|outcome| outcome.as_ref().err())
        {
            tracing::warn!(from, kind = "freshness", error = %chain(rejection), "signed object refused");
        }
        for alarm in report.alarms() {
            tracing::warn!(from, ?alarm, "alarm");
        }
        self.refused = self
            .refused
            .saturating_add(u64::try_from(report.refused()).unwrap_or(u64::MAX));
        if report.is_changed() {
            self.after_change().await;
        }
    }

    /// What follows from a change of the signed state: the own record, the spoke keys that no roster can
    /// use any more, the cache, the devices, and the coordinator.
    async fn after_change(&mut self) {
        self.refresh_record();
        self.drop_tombstoned_psks().await;
        self.persist().await;
        self.reconcile(false).await;
        self.hello().await;
    }

    /// Takes the node's own record into the state when the roster lists the node and its record is missing,
    /// 7 days old, or names keys or ports it no longer has. `true` when the state changed.
    fn refresh_record(&mut self) -> bool {
        let (Some(state), Some(anchor)) = (self.state.as_mut(), self.anchor) else {
            return false;
        };
        if state.member(anchor.node).is_none() || !self.cache.is_accepting() {
            return false;
        }
        let now = wall_now();
        let held = state.record(anchor.node).map(Verified::object);
        if !record::needs_new(held, &self.keys, self.ports, now) {
            return false;
        }
        let last = held.map(NodeRecord::seq);
        // The record signed at `init` is used if the node holds none yet and it is still current.
        let signed = match self.own_record.take().filter(|_| last.is_none()) {
            Some(signed) => Signed::from_wire(signed).map_err(|error| chain(&error).to_string()),
            None => record::sign(&self.keys, anchor.mesh, anchor.node, self.ports, last, now)
                .map_err(|error| chain(&error).to_string()),
        };
        let applied = signed.map(|signed: Signed<NodeRecord>| state.apply_record(signed));
        match applied {
            Ok(Ok(applied)) => {
                tracing::info!(node = %anchor.node, "own node record signed");
                applied.is_changed()
            }
            Ok(Err(rejection)) => {
                tracing::error!(error = %chain(&rejection), "own node record refused");
                false
            }
            Err(error) => {
                tracing::error!(error, "own node record not signed");
                false
            }
        }
    }

    /// Removes the keys of spokes whose ids the roster has tombstoned: no entry can ever use them again.
    async fn drop_tombstoned_psks(&mut self) {
        let Some(roster) = self.state.as_ref().and_then(TrustState::roster) else {
            return;
        };
        let dead: Vec<NodeId> = self
            .psks
            .keys()
            .copied()
            .filter(|node| roster.object().is_tombstoned(*node))
            .collect();
        for node in dead {
            self.psks.remove(&node);
            let store = self.psk_store.clone();
            match tokio::task::spawn_blocking(move || store.remove(node)).await {
                Ok(Ok(())) => tracing::info!(spoke = %node, "key of a removed spoke deleted"),
                Ok(Err(error)) => {
                    tracing::warn!(error = %chain(&error), "key of a removed spoke not deleted");
                }
                Err(error) => tracing::warn!(error = %chain(&error), "key of a removed spoke not deleted"),
            }
        }
    }

    /// Writes the cache: every signed object the state holds (section 4.4).
    async fn persist(&mut self) {
        let Some(state) = self.state.as_ref() else {
            return;
        };
        if !self.cache.is_accepting() {
            return;
        }
        let bytes = match cache::encode(&state.save()) {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::error!(error = %chain(&error), "cache not written");
                self.cache_error = Some(chain(&error).to_string());
                return;
            }
        };
        let serial = state.serial();
        let dir = self.dir.clone();
        let written = tokio::task::spawn_blocking(move || cache::write(&dir, &bytes)).await;
        let failed = match written {
            Ok(Ok(previous_kept)) => {
                self.cache_file = Some(CacheFile {
                    generation: Generation::Newest,
                    serial,
                    written_at: Some(wall_now()),
                    previous_kept: Some(previous_kept),
                });
                None
            }
            Ok(Err(error)) => Some(chain(&error).to_string()),
            Err(error) => Some(chain(&error).to_string()),
        };
        if let Some(text) = &failed {
            tracing::error!(error = text, "cache not written");
        }
        self.cache_error = failed;
    }

    // ----- the netmap and the devices -----

    /// Rebuilds the netmap and brings the devices to it. With `snapshot`, each device is read first.
    async fn reconcile(&mut self, snapshot: bool) {
        self.rebuild_at = Instant::now() + REBUILD_INTERVAL;
        let (Some(state), Some(builder)) = (self.state.as_ref(), self.builder.as_mut()) else {
            return;
        };
        let now = wall_now();
        match builder.build(state, &self.psks, now) {
            Ok((netmap, next)) => {
                self.netmap_error = None;
                self.next_expiry = next;
                if let Some(next) = next {
                    self.rebuild_at = self.rebuild_at.min(instant_at(next));
                }
                let netmap = Arc::new(netmap);
                self.netmap = Some(Arc::clone(&netmap));
                let params = state
                    .roster()
                    .map(|roster| FilterParams::new(roster.object().params(), self.ports.wg));
                if let (Some(devices), Some(params)) = (self.devices.as_mut(), params) {
                    match devices
                        .apply(&netmap, &self.keys, self.ports, params, snapshot)
                        .await
                    {
                        Ok(applied) => {
                            if self.apply_error.take().is_some()
                                || applied.ops != [0, 0]
                                || applied.host_changed
                            {
                                tracing::info!(
                                    mesh_ops = applied.ops[0],
                                    gateway_ops = applied.ops[1],
                                    host = applied.host_changed,
                                    "devices brought to the netmap"
                                );
                            }
                        }
                        Err(error) => {
                            let text = chain(&error).to_string();
                            tracing::warn!(error = text, "devices not brought to the netmap; trying again");
                            self.apply_error = Some(text);
                            self.rebuild_at = self.rebuild_at.min(Instant::now() + RETRY_AFTER_FAILURE);
                        }
                    }
                }
            }
            Err(NetmapError::NoRoster) => {}
            Err(error @ NetmapError::NotAMember { .. }) => {
                tracing::warn!(error = %chain(&error), "no member: the devices are emptied");
                self.netmap = None;
                self.netmap_error = Some(error);
                if let Some(devices) = self.devices.as_mut()
                    && let Err(error) = devices.empty().await
                {
                    let text = chain(&error).to_string();
                    tracing::warn!(error = text, "devices not emptied; trying again");
                    self.apply_error = Some(text);
                    self.rebuild_at = self.rebuild_at.min(Instant::now() + RETRY_AFTER_FAILURE);
                }
            }
            Err(error @ NetmapError::Contested { .. }) => {
                if self.netmap_error != Some(error) {
                    tracing::warn!(error = %chain(&error), "own entry contested: the last netmap stays");
                }
                self.netmap_error = Some(error);
            }
            Err(error @ NetmapError::Address { .. }) => {
                tracing::error!(error = %chain(&error), "no netmap");
                self.netmap_error = Some(error);
            }
        }
    }

    // ----- the local socket -----

    async fn on_call(&mut self, call: LocalCall) {
        let LocalCall { request, reply } = call;
        let answer = match request.req {
            Some(Req::Init(init)) => self.init(&init).await,
            Some(Req::Fetch(_)) => self.fetch(),
            Some(Req::SubmitRoster(submit)) => self.submit(submit).await,
            Some(Req::SpokePsk(spoke)) => self.spoke_psk(spoke).await,
            Some(Req::Status(_)) => {
                // The status waits for the coordinator's answer to a `Hello`, so that it shows what the
                // coordinator holds now; `answer_status_waiters` sends it.
                self.wait_for_heads(reply).await;
                return;
            }
            None => notice("the agent knows no such request"),
        };
        drop(reply.send(answer));
    }

    /// Queues a `status` reply until the coordinator has answered a `Hello` sent now, or answers it at once
    /// when there is no stream, no `Hello` can be sent, or too many wait.
    async fn wait_for_heads(&mut self, reply: oneshot::Sender<wire::LocalReply>) {
        if self.coord.status_wait.is_none() && self.coord.link.is_some() && self.hello().await {
            self.coord.status_wait = Some(StatusWait {
                replies: Vec::new(),
                until: Instant::now() + STATUS_WAIT,
                answered: false,
            });
        }
        match self.coord.status_wait.as_mut() {
            Some(wait) if wait.replies.len() < MAX_STATUS_WAITERS => wait.replies.push(reply),
            Some(_) | None => {
                let answer = self.status().await;
                drop(reply.send(answer));
            }
        }
    }

    /// Answers the waiting `status` requests once the coordinator has answered, the stream is gone or the
    /// wait is over; with `now`, at once.
    async fn answer_status_waiters(&mut self, now: bool) {
        let due = self.coord.status_wait.as_ref().is_some_and(|wait| {
            now || wait.answered || self.coord.link.is_none() || Instant::now() >= wait.until
        });
        if !due {
            return;
        }
        let Some(wait) = self.coord.status_wait.take() else {
            return;
        };
        let answer = self.status().await;
        for reply in wait.replies {
            drop(reply.send(answer.clone()));
        }
    }

    /// `init`: records the mesh, the node id and the authority key, once, and answers with the identity key
    /// and a node record for the roster the admin tool is about to sign (DESIGN.md section 15.1).
    async fn init(&mut self, init: &wire::LocalInit) -> wire::LocalReply {
        let parsed = (|| {
            let mesh =
                MeshId::try_from(init.mesh_id.as_slice()).map_err(|error| chain(&error).to_string())?;
            let node = NodeId::try_from(init.node_id).map_err(|error| chain(&error).to_string())?;
            let authority = SigPublicKey::try_from(init.authority_pub.as_slice())
                .map_err(|error| chain(&error).to_string())?;
            check_signature_key(authority).map_err(|error| chain(&error).to_string())?;
            Ok::<_, String>(LocalAnchor {
                mesh,
                node,
                authority,
            })
        })();
        let wanted = match parsed {
            Ok(wanted) => wanted,
            Err(text) => return notice(&text),
        };
        match self.anchor {
            Some(held) if held == wanted => {}
            Some(held) => {
                return notice(&format!(
                    "this agent belongs to mesh {} as node {} already",
                    held.mesh, held.node
                ));
            }
            None => {
                let dir = self.dir.clone();
                let stored = tokio::task::spawn_blocking(move || wanted.store(&dir)).await;
                let failed = match stored {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(chain(&error).to_string()),
                    Err(error) => Some(chain(&error).to_string()),
                };
                if let Some(text) = failed {
                    tracing::error!(error = text, "anchor not written");
                    return notice(&format!("the anchor could not be written: {text}"));
                }
                tracing::info!(mesh = %wanted.mesh, node = %wanted.node, "anchor recorded");
                self.anchor = Some(wanted);
                self.state = Some(TrustState::new(
                    wanted.mesh,
                    Anchor::AuthorityKey {
                        key: wanted.authority,
                    },
                ));
                self.builder = Some(NetmapBuilder::new(wanted.node));
                self.coord.retry_at = Instant::now();
            }
        }
        let held = self.state.as_ref().and_then(|state| state.record(wanted.node));
        let record = match (held, &self.own_record) {
            (Some(record), _) => record.to_wire(),
            (None, Some(signed)) => signed.clone(),
            (None, None) => {
                match record::sign(&self.keys, wanted.mesh, wanted.node, self.ports, None, wall_now()) {
                    Ok(signed) => {
                        let signed = signed.into_wire();
                        self.own_record = Some(signed.clone());
                        signed
                    }
                    Err(error) => return notice(&chain(&error).to_string()),
                }
            }
        };
        wire::LocalReply::from(Reply::InitDone(wire::LocalInitDone {
            identity_pub: self.keys.identity.public_key().to_wire(),
            record: Some(record),
        }))
    }

    /// The signed state: the base of every admin change (section 4.6, step 1).
    fn fetch(&self) -> wire::LocalReply {
        let (mesh_id, node_id, update) = match (&self.state, self.anchor) {
            (Some(state), Some(anchor)) => (
                anchor.mesh.into(),
                anchor.node.into(),
                wire::Update {
                    roster_path: state
                        .rosters_since(Serial::from(0))
                        .map(Verified::to_wire)
                        .collect(),
                    records: state.records().map(Verified::to_wire).collect(),
                    freshness: Vec::new(),
                    presence: None,
                    server_time: 0,
                },
            ),
            _ => (Vec::new(), 0, wire::Update::default()),
        };
        wire::LocalReply::from(Reply::State(wire::LocalState {
            mesh_id,
            node_id,
            update: Some(update),
        }))
    }

    /// A roster from the admin tool: verified, applied and cached before the answer (section 4.6, step 2).
    async fn submit(&mut self, submit: wire::SubmitRoster) -> wire::LocalReply {
        let Some(signed) = submit.roster else {
            return notice("SubmitRoster holds no roster");
        };
        if !self.cache.is_accepting() {
            return notice(
                "the cache could not be read: this agent accepts nothing until a restore or a new join",
            );
        }
        let Some(state) = self.state.as_mut() else {
            return notice("this agent has no mesh yet: run wgmesh admin init");
        };
        let signed: Signed<Roster> = match Signed::from_wire(signed) {
            Ok(signed) => signed,
            Err(error) => return notice(&chain(&error).to_string()),
        };
        match state.apply_roster(signed) {
            Ok(applied) => {
                let serial = state.serial().map_or(0, Serial::get);
                if applied.is_changed() {
                    tracing::info!(serial, from = "admin", "roster applied");
                    self.after_change().await;
                    // `Ack` says the roster is cached (row 93): a roster held in memory alone is gone at
                    // the next start, so a cache that could not be written is reported, as the coordinator
                    // reports a store it cannot write (section 4.5).
                    if let Some(error) = &self.cache_error {
                        return wire::LocalReply::from(Reply::Notice(wire::Notice {
                            code: u32::from(NoticeCode::StoreUnwritable),
                            retry_after_s: 0,
                            text: format!(
                                "roster {serial} is applied, but the cache could not be written, so the \
                                 agent loses it when it restarts: {error}"
                            ),
                        }));
                    }
                }
                wire::LocalReply::from(Reply::Ack(wire::Ack {
                    stored: Some(wire::ack::Stored::RosterSerial(serial)),
                }))
            }
            Err(rejection) => {
                self.refused = self.refused.saturating_add(1);
                let error = chain(&rejection);
                tracing::warn!(from = "admin", kind = "roster", %error, "signed object refused");
                let code = matches!(rejection, RosterRejection::UpgradeRequired { .. })
                    .then_some(NoticeCode::UpgradeRequired);
                wire::LocalReply::from(Reply::Notice(wire::Notice {
                    code: code.map_or(0, u32::from),
                    retry_after_s: 0,
                    text: chain(&rejection).to_string(),
                }))
            }
        }
    }

    /// A spoke's preshared key: kept only if it matches the commitment of a verified spoke entry that names
    /// this node as its gateway (section 9.1, step 3).
    async fn spoke_psk(&mut self, mut spoke: wire::SpokePsk) -> wire::LocalReply {
        let psk = Psk::try_from(spoke.psk.as_slice());
        spoke.psk.zeroize();
        let Ok(psk) = psk else {
            return notice("a preshared key is 32 bytes");
        };
        let Ok(node) = NodeId::try_from(spoke.node_id) else {
            return notice("no such node id");
        };
        let (Some(state), Some(anchor)) = (&self.state, self.anchor) else {
            return notice("this agent has no mesh yet: run wgmesh admin init");
        };
        if let Err(refusal) = state.admit_spoke(anchor.node, node, &psk, wall_now()) {
            tracing::warn!(spoke = %node, error = %chain(&refusal), "spoke key refused");
            return notice(&chain(&refusal).to_string());
        }
        let store = self.psk_store.clone();
        let copy = Psk::from_bytes(psk.expose_bytes());
        match tokio::task::spawn_blocking(move || store.store(node, &copy)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return notice(&chain(&error).to_string()),
            Err(error) => return notice(&chain(&error).to_string()),
        }
        tracing::info!(spoke = %node, "spoke key stored");
        self.psks.insert(node, psk);
        self.reconcile(false).await;
        wire::LocalReply::from(Reply::Ack(wire::Ack { stored: None }))
    }

    async fn status(&mut self) -> wire::LocalReply {
        let snapshots = match self.devices.as_mut() {
            Some(devices) => Some(devices.snapshots().await),
            None => None,
        };
        let view = status::View {
            keys: &self.keys,
            ports: self.ports,
            anchor: self.anchor,
            state: self.state.as_ref(),
            netmap: self.netmap.as_deref(),
            netmap_error: self.netmap_error.as_ref(),
            apply_error: self.apply_error.as_deref(),
            cache: &self.cache,
            cache_file: self.cache_file,
            cache_error: self.cache_error.as_deref(),
            psks: &self.psks,
            coord_path: &self.coord.path,
            coord_connected_at: self.coord.link.as_ref().and(self.coord.connected_at),
            coord_heads: self.coord.heads.as_ref(),
            coord_heads_at: self.coord.heads_at,
            coord_error: self.coord.last_error.as_deref(),
            coord_notice: self.coord.last_notice.as_deref(),
            snapshots: snapshots.as_ref(),
            refused: self.refused,
            next_expiry: self.next_expiry,
            now: wall_now(),
        };
        wire::LocalReply::from(Reply::Status(wire::LocalStatusReply {
            json: status::render(&view).to_string(),
        }))
    }
}

/// The next message of the coordinator's stream, or never when there is none.
async fn next_msg(link: &mut Option<CoordLink>) -> Result<Msg, LinkError> {
    match link {
        Some(link) => link.next().await,
        None => std::future::pending().await,
    }
}

/// Sends a state line to systemd, if it listens.
fn tell(notifier: Option<&Notifier>, state: &'static str) {
    if let Some(notifier) = notifier
        && let Err(error) = notifier.notify(state)
    {
        tracing::warn!(state, error = %chain(&error), "systemd not notified");
    }
}

/// A random pause of up to `max`, so that reconnects do not fall into step.
fn jitter(max: Duration) -> Duration {
    let mut bytes = [0_u8; 2];
    if random(&mut bytes, "jitter").is_err() {
        return Duration::ZERO;
    }
    let max_ms = u64::try_from(max.as_millis()).unwrap_or(u64::MAX);
    let ms = max_ms.saturating_mul(u64::from(u16::from_be_bytes(bytes))) / u64::from(u16::MAX);
    Duration::from_millis(ms)
}

/// The monotonic instant at which the wall clock reads `at`, a little after, so that the netmap built then
/// is built at `at` or later; at least a second and at most [`REBUILD_INTERVAL`] from now, so that an expiry
/// in the past cannot make the loop spin. The wall clock can jump; the netmap is rebuilt every 60 s whatever
/// it does.
fn instant_at(at: WallTime) -> Instant {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis());
    let at_ms = u128::from(at.as_secs()).saturating_mul(1000).saturating_add(10);
    let wait = u64::try_from(at_ms.saturating_sub(now_ms)).unwrap_or(u64::MAX);
    Instant::now() + Duration::from_millis(wait).clamp(MIN_WAKE, REBUILD_INTERVAL)
}
