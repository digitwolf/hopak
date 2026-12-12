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
//! 3. It talks to the coordinator host the roster in force names (section 4.2): on that host over the
//!    coordinator's agent socket, where it fetches and subscribes with `Hello`, applies every `Update`
//!    through the trust rules, sends what the coordinator lacks, its own record among it, and hands the
//!    coordinator the TCP control listener once `hpk0` carries the node's app address; on any other host over
//!    the TCP control stream, a `hopak_core::control::ControlClient` in the member form. Before a roster it
//!    talks to no coordinator.
//! 4. It rebuilds the netmap at the earliest expiry, at least every 60 s and after every change, and drives
//!    each device through its `DeviceSync`. A node that is no member empties its devices and clears the
//!    uplink flags it owns; a contested one keeps the netmap it applied last (section 12.2). A relay, a
//!    gateway or the coordinator host publishes the addresses of its interfaces in its record (section
//!    13.2). A gateway's forwarding flags are read at every apply, so at least every 60 s, which is the idle
//!    tick of section 6.7: one reset behind the agent is set again, logged, counted and shown by `status`
//!    and `doctor`. A gateway whose netmap lists an exit spoke reads the uplinks of the internet exit, the
//!    interfaces of the default route, at every build, so a moved route is followed within 60 s; without
//!    one it reads nothing (section 9.2, decision-log row 138).
//! 5. A node that belongs to no mesh takes a join token (`LocalJoin`, section 3.4, row 106): it makes its
//!    keys, writes them and the join file, holds the invite's keys in memory, brings `hpk0` to the bootstrap
//!    tunnel and enrols over the control stream ([`crate::join`]), then switches to its mesh key and joins
//!    as a member once the owner confirms it. A join that no roster confirmed by its deadline, 25 hours
//!    after the invite lapsed ([`crate::join_deadline`]), fails there, or, if the owner may have confirmed
//!    it, at the end of a last call of five more minutes of attempts ([`crate::LAST_CALL`]).
//!
//! Nothing it receives makes it exit: a refused object, request or frame is logged and counted (section
//! 12.4). It signs its own node record, the hello of its control stream and, while it enrols, its
//! redemption and the hello of its enrolment stream with the invite's credential key, and nothing else; it
//! never sees the authority key (section 4.6). Every wall-clock read goes through its [`WallClock`].

mod defense;
mod dns;
mod enrol;
mod path;
mod peers;
mod remote;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hopak_core::defense::DefenseEvent;
use hopak_core::path::LocalNet;
use hopak_core::{BackendKind, DeviceId, Mono, Netmap, NetmapBuilder, NetmapError, PeerOp, PeerStats, Seed};
use hopak_host::{FilterParams, IfName, LinkMonitor, Resolvectl};
use hopak_proto::wire::{self, envelope::Msg, local_reply::Reply, local_request::Req};
use hopak_proto::{
    AddressPlan, KEY_MAX_LIFETIME_SECS, KEY_ROTATION_SECS, MeshId, NodeId, NodeRecord, NoticeCode,
    QuicSpkiCommit, RevocationList, Roles, Roster, Serial, SigPublicKey, Ula, WallTime, WgPublicKey, chain,
};
use hopak_trust::{
    Anchor, Applied, Batch, FreshnessVerdict, Psk, RosterRejection, Signed, TrustState, Verified,
    WgSecretKey, check_signature_key,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use zeroize::Zeroize;

use crate::cache::{self, Generation, Loaded};
use crate::control::{Connector, ControlLink, LinkEvent, TcpConnector, mono};
use crate::coord::{self, Asked, CoordLink, LinkError, Unanswered};
use crate::defense::{DefenseBackend, DefenseRuntime, DefenseSettings, NoopDefenseBackend};
use crate::devices::{Beside, Devices};
use crate::edge::EdgeRuntime;
use crate::endpoints;
use crate::error::{AgentError, CacheError, StateError};
use crate::freshness;
use crate::handover::{self, Bound, HandOver, Holder, ListenerBinding};
use crate::join::{self, Bootstrap, Enrolment, JoinPhase, KeyInUse};
use crate::listen::{LocalCall, notice};
use crate::metrics::{Count, Metrics, Step};
use crate::notify::{self, Notifier};
use crate::path::{NoopPinDriver, PathDriver, PathEvent, PinDriver};
use crate::peer_sync::{Signer, Taken};
use crate::peers::{KernelPeers, PeerNet};
use crate::prepare::{self, Look, PENDING_GONE, PENDING_INSTALLED, PENDING_WAITING, Prepared};
use crate::psk::PskStore;
use crate::record::{self, EndpointPace, Ports};
use crate::state::{
    JoinAnchor, JoinProgress, LocalAnchor, NodeKeys, Random, StateDir, load_mesh_key_issued_at,
    load_next_mesh_key, replace_mesh_key, store_mesh_key_issued_at, store_next_mesh_key,
};
#[cfg(feature = "backend-quinn")]
use crate::state::{load_or_create_quic_seed, load_quic_seed};
use crate::status::{self, UplinkScan};
use crate::text;
use crate::tunnel::TunnelSettings;
use crate::upstream::{self, Upstream};

pub(crate) use self::dns::{BindFault, LinkDns};
use self::dns::{DnsEvent, DnsMode, DnsState};
use self::peers::{PeerEvent, PeerMode, PeerState};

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

/// The agent's wall clock: the system's by default ([`Self::system`]), or one a simulation gives
/// ([`Agent::with_wall_clock`]), so that lapses, expiries and late confirmations run on paused time
/// (DESIGN.md section 12.2). Every wall-clock read of the agent goes through it.
///
/// ```
/// use std::sync::Arc;
/// use std::sync::atomic::{AtomicU64, Ordering};
///
/// use hopak_proto::WallTime;
/// use hopakd::WallClock;
///
/// // A clock the test moves by hand.
/// let seconds = Arc::new(AtomicU64::new(1_800_000_000));
/// let read = Arc::clone(&seconds);
/// let clock = WallClock::from_fn(move || WallTime::from(read.load(Ordering::Relaxed)));
/// seconds.fetch_add(900, Ordering::Relaxed);
/// assert_eq!(clock.now(), WallTime::from(1_800_000_900));
/// ```
#[derive(Clone)]
pub struct WallClock(Arc<dyn Fn() -> WallTime + Send + Sync>);

impl WallClock {
    /// The system's clock: [`wall_now`].
    pub fn system() -> Self {
        Self(Arc::new(wall_now))
    }

    /// A clock that reads `read`: for a test or a simulation, such as one that counts paused Tokio time
    /// from a chosen start.
    pub fn from_fn(read: impl Fn() -> WallTime + Send + Sync + 'static) -> Self {
        Self(Arc::new(read))
    }

    /// The time now, in whole seconds since 1970.
    pub fn now(&self) -> WallTime {
        (self.0)()
    }
}

impl Default for WallClock {
    /// The system's clock.
    fn default() -> Self {
        Self::system()
    }
}

impl std::fmt::Debug for WallClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WallClock")
    }
}

/// What the agent believes without a signature, whichever way it got it: the mesh, its node id there and
/// the anchor its state is judged from, an authority key from `init` or the roster a join token pins
/// (DESIGN.md sections 3.2 and 4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Anchored {
    mesh: MeshId,
    node: NodeId,
    trust: Anchor,
}

impl Anchored {
    /// The anchor `init` wrote.
    fn of_init(anchor: LocalAnchor) -> Self {
        Self {
            mesh: anchor.mesh,
            node: anchor.node,
            trust: Anchor::AuthorityKey {
                key: anchor.authority,
            },
        }
    }

    /// The anchor `join` wrote.
    fn of_join(anchor: &JoinAnchor) -> Self {
        Self {
            mesh: anchor.mesh,
            node: anchor.node,
            trust: anchor.trust(),
        }
    }
}

/// What `hpk0` holds after the last apply that succeeded, as far as the control stream cares: the key a
/// stream through it leaves with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hpk0 {
    /// Nothing applied, or the last apply failed.
    Unknown,
    /// The netmap, with the mesh key.
    Netmap {
        /// The mesh key's public half.
        key: WgPublicKey,
    },
    /// A newcomer's bootstrap tunnel, with the key in use (DESIGN.md section 3.4).
    Bootstrap {
        /// The public half of the key in use.
        key: WgPublicKey,
    },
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
    #[cfg(feature = "backend-quinn")]
    quic_seed: Option<hopak_quinn::QuicIdentitySeed>,
    mesh_key_issued_at: Option<WallTime>,
    next_mesh_key: Option<WgSecretKey>,
    anchor: Option<LocalAnchor>,
    join: Option<JoinAnchor>,
    loaded: Loaded,
    psks: BTreeMap<NodeId, Psk>,
}

impl AgentFiles {
    /// Reads the keys (including the independent `0600` CSPRNG `quic.key` for PQC QUIC), creating
    /// those that are absent from the operating system's random source, the anchor or the join file,
    /// the cache and the spoke keys.
    pub fn load(dir: StateDir) -> Result<Self, AgentError> {
        #[cfg(feature = "backend-quinn")]
        let mut files = Self::load_with(dir, &Random::system())?;
        #[cfg(not(feature = "backend-quinn"))]
        let files = Self::load_with(dir, &Random::system())?;
        #[cfg(feature = "backend-quinn")]
        if files.quic_seed.is_none() {
            let (seed, created) = load_or_create_quic_seed(&files.dir, &Random::system())?;
            if created {
                tracing::info!(key = "QUIC identity key", "key created");
            }
            files.quic_seed = Some(seed);
        }
        Ok(files)
    }

    /// [`Self::load`], with the keys that are absent created from `random`: the seam of the tests and the
    /// simulator, which give the agent the same source with [`Agent::with_random`].
    pub fn load_with(dir: StateDir, random: &Random) -> Result<Self, AgentError> {
        dir.ensure()?;
        let (keys, created) = NodeKeys::load_or_create(&dir, random)?;
        for what in &created {
            tracing::info!(key = *what, "key created");
        }
        #[cfg(feature = "backend-quinn")]
        let quic_seed = load_quic_seed(&dir)?;
        let mesh_key_issued_at = load_mesh_key_issued_at(&dir)?;
        let next_mesh_key = load_next_mesh_key(&dir)?;
        let anchor = LocalAnchor::load(&dir)?;
        let join = JoinAnchor::load(&dir)?;
        if anchor.is_some() && join.is_some() {
            let dir = dir.root().to_owned();
            return Err(StateError::TwoAnchors { dir }.into());
        }
        let loaded = if anchor.is_some() || join.is_some() {
            cache::read(&dir)
        } else {
            Loaded::Absent
        };
        let psks = PskStore::new(dir.spokes()).load()?;
        Ok(Self {
            dir,
            keys,
            #[cfg(feature = "backend-quinn")]
            quic_seed,
            mesh_key_issued_at,
            next_mesh_key,
            anchor,
            join,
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
    /// The requests sent on this stream that the coordinator has not answered yet; it answers them in
    /// order, so an answer that does not say what it answers is the oldest one's.
    asked: Unanswered,
    /// `status` requests waiting for the answer to the last `Hello`.
    status_wait: Option<StatusWait>,
    /// When the oldest `Hello` that has no answer yet was sent, for [`Step::CoordinatorHello`].
    hello_sent: Option<Instant>,
    connected_at: Option<WallTime>,
    last_error: Option<String>,
    last_notice: Option<String>,
    backoff: Duration,
    retry_at: Instant,
    last_sent: Instant,
    /// The `(roster_serial, time)` of this node's own witness freshness statement last published on the
    /// current stream to the local coordinator.
    published_freshness: Option<(Serial, WallTime)>,
}

impl CoordState {
    fn new(path: PathBuf, now: Instant) -> Self {
        Self {
            path,
            link: None,
            heads: None,
            heads_at: None,
            asked: Unanswered::default(),
            status_wait: None,
            hello_sent: None,
            connected_at: None,
            last_error: None,
            last_notice: None,
            backoff: coord::MIN_BACKOFF,
            retry_at: now,
            last_sent: now,
            published_freshness: None,
        }
    }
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
///
/// `C` opens the TCP control stream to a coordinator host on another node: [`TcpConnector`] in the daemon,
/// an in-process stream in the tests and the simulator ([`Agent::with_connector`], [`Connector`]). `P`
/// opens the in-band socket, the sync listener and the sync streams to other agents: [`KernelPeers`] in
/// the daemon, in-process transports in the tests ([`Agent::with_peer_net`], [`PeerNet`]).
#[derive(Debug)]
pub struct Agent<
    C: Connector = TcpConnector,
    P: PeerNet = KernelPeers,
    D: PinDriver = NoopPinDriver,
    F: DefenseBackend = NoopDefenseBackend,
> {
    dir: StateDir,
    keys: NodeKeys,
    /// Independent post-quantum `ML-DSA` identity seed persisted at `quic.key` (`CRYPTO-01`).
    #[cfg(feature = "backend-quinn")]
    quic_seed: Option<hopak_quinn::QuicIdentitySeed>,
    /// Cached `(wg_pub, pq_sig, quic_spki_commit)` avoiding repeated ML-DSA key derivation on ticks.
    #[cfg(feature = "backend-quinn")]
    cached_spki_commit: Option<(WgPublicKey, hopak_core::PqSig, QuicSpkiCommit)>,
    /// Cached `(gw_pub, pq_sig, gw_quic_spki_commit)` for `hpk-gw0` spoke gateway certificates.
    #[cfg(feature = "backend-quinn")]
    cached_gw_spki_commit: Option<(WgPublicKey, hopak_core::PqSig, QuicSpkiCommit)>,
    /// When `keys.mesh` was issued (`mesh.key.meta`), enforcing 90-day soft rotation / 360-day hard expiry.
    mesh_key_issued_at: Option<WallTime>,
    /// Optional staged next `mesh.key` (`next_mesh.key`) for two-phase (`announce` -> `commit`) rotation.
    next_mesh_key: Option<WgSecretKey>,
    ports: Ports,
    anchor: Option<Anchored>,
    /// The join file of a node that joined with a token: the coordinator host the token names, whose key
    /// the bootstrap tunnel and the member stream use while the node holds no record of it and the join is
    /// not over (ISSUES #43), and how far the join went.
    join_anchor: Option<JoinAnchor>,
    /// Whether the join file on disk holds `join_anchor` as it is: `false` after the join went further and
    /// before the write succeeded, which is tried again at the next change and the next rebuild.
    join_saved: bool,
    /// Rotation index into [`JoinAnchor::endpoint_candidates`] used for the bootstrap tunnel peer.
    /// Advances on failed control-stream connection attempts (without an established session) so a
    /// newcomer on a non-hairpinning LAN automatically falls over from a static WAN IP to a local LAN IP.
    bootstrap_endpoint_index: usize,
    /// The join that runs, or how it ended since the agent started (DESIGN.md section 3.4).
    enrolment: Option<Enrolment>,
    /// The wall clock ([`Self::with_wall_clock`]).
    wall: WallClock,
    /// Where the join's keys, the hello nonces and the back-off jitter come from ([`Self::with_random`]).
    random: Random,
    /// What `hpk0` holds after the last apply that succeeded.
    hpk0: Hpk0,
    state: Option<TrustState>,
    builder: Option<NetmapBuilder>,
    /// The record signed at `init`, before the roster that makes it verifiable arrived.
    own_record: Option<wire::Signed>,
    psks: BTreeMap<NodeId, Psk>,
    psk_store: PskStore,
    /// The devices prepared here for the authority machine to sign, with their preshared keys in memory
    /// (DESIGN.md section 9.1, shape 2).
    prepared: Prepared,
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
    /// Which coordinator the state points to: the stream above, the TCP stream below, or none.
    upstream: Upstream,
    /// The hand-over of the control listener on the stream to the coordinator of this host.
    handover: HandOver,
    /// Where the control listener was bound and handed over, including `hpk0`'s interface index, so a
    /// recreated `hpk0` triggers a fresh bind and hand-over (ISSUES #78).
    handover_binding: Option<ListenerBinding>,
    /// Optional caller-supplied `hpk0` interface index for testing listener re-handover (ISSUES #78).
    given_ifindex: Option<watch::Receiver<Option<u32>>>,
    /// The TCP control stream to a coordinator host on another node.
    control: ControlLink<C::Stream>,
    connector: C,
    /// The instant at which the control client's monotonic time is zero.
    origin: Instant,
    /// The host's interface addresses as a caller gave them ([`Self::with_interface_addresses`]); `None`
    /// has the agent read them from the host adapter.
    given_interfaces: Option<Vec<IpAddr>>,
    /// The local endpoints the last scan of the interfaces found, and since when the scans have found that
    /// set; `None` until a scan succeeded.
    seen: Option<Seen>,
    /// The uplinks of the internet exit as a caller gives them ([`Self::with_uplinks`]); `None` has the
    /// agent read them through the host adapter.
    given_uplinks: Option<watch::Receiver<Vec<String>>>,
    /// The uplinks the last build of a netmap with an exit spoke was given or read, for the apply and
    /// `status`; `None` while the netmap lists no exit spoke, when nothing is read (DESIGN.md section 9.2,
    /// decision-log row 138).
    uplinks: Option<UplinkScan>,
    /// Whether the roles in force made the node publish local endpoints when its record was last checked;
    /// a change of it is signed at once ([`record::EndpointPace`]). It starts from the restored state, so
    /// that a start signs at once only what a roster changed.
    publishing: bool,
    /// Where the control listener is bound.
    listener_at: ListenerAt,
    /// Signed objects refused since start, from the network and the admin socket.
    refused: u64,
    /// The same, by where they came from.
    refused_from: Refusals,
    /// Where the roster in force came from, and when it was taken (decision-log row 131).
    roster_from: Option<RosterFrom>,
    /// When the driver last saw the host adapter find a forwarding flag reset (DESIGN.md section 6.7).
    resets: status::ResetLog,
    /// The in-band socket, the sync listener, the gossip and the sync sessions.
    peers: PeerState<P>,
    /// The M3 path manager, pin driver, and background path helpers (DESIGN.md section 6, ISSUES #97).
    path: PathDriver<D>,
    /// Last logged freshness verdict, so transitions between `Fresh`, `Stale`, and `CutDown` log once.
    last_freshness: Option<FreshnessVerdict>,
    /// How long the agent's steps take, and its counts (decision-log row 137).
    metrics: Metrics,
    /// The DNS responder and what systemd-resolved was told (DESIGN.md section 7.4).
    dns: DnsState,
    /// Active tunnel backend and post-quantum certificate settings reported in `status`.
    tunnel: TunnelSettings,
    /// Adaptive UDP port defense state machine, kernel netlink driver, and telemetry channels.
    defense: DefenseRuntime<F>,
    /// Home Edge Shield supervisor (exit routing, Edge DNS ad-blocking, behavioral threat monitor).
    edge: EdgeRuntime,
}

/// Where a signed object came from, for the log, the refusal counters and `status` (decision-log row 131).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// The command line, on the agent's socket.
    Admin,
    /// The coordinator: on this host over its agent socket, or another node's over the control stream.
    Coordinator {
        /// Which stream.
        via: Via,
        /// The coordinator host, when it is another node.
        host: Option<NodeId>,
    },
    /// Another agent, over a sync stream either way.
    Peer {
        /// The peer.
        node: NodeId,
    },
    /// The cache, at start.
    Cache,
}

/// Which stream to the coordinator an object came over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Via {
    /// The coordinator's agent socket on this host.
    AgentSock,
    /// The TCP control stream.
    Control,
}

impl Origin {
    /// The source, as the log's `from` field and `status` name it.
    pub(crate) const fn source(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Coordinator { .. } => "coordinator",
            Self::Peer { .. } => "peer",
            Self::Cache => "cache",
        }
    }

    /// The stream, as `status` names it.
    pub(crate) const fn via(self) -> Option<&'static str> {
        match self {
            Self::Coordinator {
                via: Via::AgentSock, ..
            } => Some("agent.sock"),
            Self::Coordinator {
                via: Via::Control, ..
            } => Some("control"),
            Self::Peer { .. } => Some("sync"),
            Self::Admin | Self::Cache => None,
        }
    }

    /// The node it came from, when it is another: the peer, or the coordinator host.
    pub(crate) const fn node(self) -> Option<NodeId> {
        match self {
            Self::Peer { node } => Some(node),
            Self::Coordinator { host, .. } => host,
            Self::Admin | Self::Cache => None,
        }
    }
}

/// Where the roster in force came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RosterFrom {
    pub(crate) origin: Origin,
    /// When the agent took it; `None` for the cache's.
    pub(crate) at: Option<WallTime>,
}

/// Signed objects refused since start, by where they came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Refusals {
    pub(crate) admin: u64,
    pub(crate) coordinator: u64,
    pub(crate) peers: u64,
}

/// The local endpoints the scans of the interfaces found, and since when they have found that set.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    endpoints: Vec<SocketAddr>,
    since: Instant,
}

/// Where the agent binds the control listener it hands to the coordinator of its host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListenerAt {
    /// The node's app address and the roster's `control_port`, bound to `hpk0`, once an apply put the
    /// address there (DESIGN.md section 4.2).
    Hpk0,
    /// A given address, bound to no device, which counts as present at once
    /// ([`Agent::with_control_listener`]).
    Given(SocketAddrV6),
}

/// One event of the driver loop.
enum Event<S, T> {
    Stop,
    Call(LocalCall),
    Link(Result<Msg, LinkError>),
    Control(LinkEvent<S>),
    Peer(PeerEvent<T>),
    Path(PathEvent),
    Defense(DefenseEvent),
    EdgeThreat(hopak_core::threat::ThreatInput),
    IfIndex,
    Dns(DnsEvent),
    Timer,
}

impl Agent<TcpConnector> {
    /// The daemon's driver for what [`AgentFiles::load`] read, whose TCP control stream is a kernel socket.
    /// `devices` are the kernel devices and the host adapter; without them the agent keeps and serves its
    /// signed state and configures nothing, which is how the tests of the admin sequence run it without root.
    pub fn new(files: AgentFiles, config: &AgentConfig, devices: Option<Devices>) -> Self {
        Self::with_connector(files, config, devices, TcpConnector::default())
    }
}

impl<C: Connector> Agent<C> {
    /// The driver for what [`AgentFiles::load`] read, which opens its TCP control stream through `connector`
    /// (see [`Connector`]): the seam of the tests and of the simulator, which run the agent without devices.
    /// Its peer sockets are kernel sockets on `hpk0`, bound once an apply of `devices` left the netmap
    /// there; without devices it binds none ([`crate::peers`]).
    pub fn with_connector(
        files: AgentFiles,
        config: &AgentConfig,
        devices: Option<Devices>,
        connector: C,
    ) -> Self {
        Self::with_parts(files, config, devices, connector, KernelPeers, PeerMode::Devices)
    }
}

impl<C: Connector, P: PeerNet> Agent<C, P, NoopPinDriver, NoopDefenseBackend> {
    /// [`Agent::with_connector`], with the in-band socket, the sync listener and the sync streams opened
    /// through `peers` (see [`PeerNet`]): the seam of the tests and the simulator. Such an agent binds its
    /// peer sockets as soon as it holds a netmap, at its app address and to no device, also without
    /// devices.
    pub fn with_peer_net(
        files: AgentFiles,
        config: &AgentConfig,
        devices: Option<Devices>,
        connector: C,
        peers: P,
    ) -> Self {
        Self::with_parts(files, config, devices, connector, peers, PeerMode::Given)
    }

    fn with_parts(
        files: AgentFiles,
        config: &AgentConfig,
        mut devices: Option<Devices>,
        connector: C,
        peers: P,
        mode: PeerMode,
    ) -> Self {
        let AgentFiles {
            dir,
            keys,
            #[cfg(feature = "backend-quinn")]
            quic_seed,
            mesh_key_issued_at,
            next_mesh_key,
            anchor,
            join,
            loaded,
            psks,
        } = files;
        let anchored = anchor
            .map(Anchored::of_init)
            .or_else(|| join.as_ref().map(Anchored::of_join));
        let (state, cache) = restore(anchored.as_ref(), loaded);
        let cache_file = CacheFile::restored(&cache, state.as_ref());
        let roster_from = state.as_ref().and_then(TrustState::roster).map(|_| RosterFrom {
            origin: Origin::Cache,
            at: None,
        });
        // A node restarted before a roster listed it still joins, now without the invite's keys (row 103), as
        // far as its join file says it went; a joined node does not.
        let identity = keys.identity.public_key();
        let enrolment = join
            .as_ref()
            .filter(|join| !lists_member(state.as_ref(), join.node, &identity))
            .and_then(|join| Enrolment::restored(join, &identity));
        let now = Instant::now();
        let wall = WallClock::system();
        let random = Random::system();
        let path = init_path_driver(&random, &wall, devices.is_some());
        let defense = init_defense(&mut devices, now);
        let edge = EdgeRuntime::load(dir.root().to_path_buf());
        let mut agent = Self {
            psk_store: PskStore::new(dir.spokes()),
            prepared: Prepared::default(),
            dir,
            keys,
            #[cfg(feature = "backend-quinn")]
            quic_seed,
            #[cfg(feature = "backend-quinn")]
            cached_spki_commit: None,
            #[cfg(feature = "backend-quinn")]
            cached_gw_spki_commit: None,
            mesh_key_issued_at,
            next_mesh_key,
            ports: config.ports,
            builder: anchored.as_ref().map(|anchor| {
                NetmapBuilder::new(anchor.node).with_gateway_backend(TunnelSettings::default().gw_backend)
            }),
            anchor: anchored,
            join_anchor: join,
            join_saved: true,
            bootstrap_endpoint_index: 0,
            enrolment,
            wall,
            random,
            hpk0: Hpk0::Unknown,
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
            coord: CoordState::new(config.coord_socket.clone(), now),
            upstream: Upstream::NoRoster,
            handover: HandOver::Pending,
            handover_binding: None,
            given_ifindex: None,
            control: ControlLink::new(now),
            connector,
            origin: now,
            given_interfaces: None,
            seen: None,
            given_uplinks: None,
            uplinks: None,
            publishing: false,
            listener_at: ListenerAt::Hpk0,
            refused: 0,
            refused_from: Refusals::default(),
            roster_from,
            resets: status::ResetLog::default(),
            peers: PeerState::new(peers, mode, now),
            path,
            last_freshness: None,
            metrics: Metrics::new(Instant::now()),
            dns: DnsState::new(),
            tunnel: TunnelSettings::default(),
            defense,
            edge,
        };
        agent.publishing = agent.publishes();
        agent.follow_upstream();
        agent
    }
}

impl<C: Connector, P: PeerNet, D: PinDriver, F: DefenseBackend> Agent<C, P, D, F> {
    /// Installs a custom [`PinDriver`] (for example, a `hopak-host` netlink `@pinned` adapter or a test
    /// spy) in place of [`NoopPinDriver`] (DESIGN.md section 6.4, ISSUES #97).
    #[must_use]
    pub fn with_pin_driver<D2: PinDriver>(self, pin: D2) -> Agent<C, P, D2, F> {
        Agent {
            dir: self.dir,
            keys: self.keys,
            #[cfg(feature = "backend-quinn")]
            quic_seed: self.quic_seed,
            #[cfg(feature = "backend-quinn")]
            cached_spki_commit: self.cached_spki_commit,
            #[cfg(feature = "backend-quinn")]
            cached_gw_spki_commit: self.cached_gw_spki_commit,
            mesh_key_issued_at: self.mesh_key_issued_at,
            next_mesh_key: self.next_mesh_key,
            ports: self.ports,
            anchor: self.anchor,
            join_anchor: self.join_anchor,
            join_saved: self.join_saved,
            bootstrap_endpoint_index: self.bootstrap_endpoint_index,
            enrolment: self.enrolment,
            wall: self.wall,
            random: self.random,
            hpk0: self.hpk0,
            state: self.state,
            builder: self.builder,
            own_record: self.own_record,
            psks: self.psks,
            psk_store: self.psk_store,
            prepared: self.prepared,
            cache: self.cache,
            cache_file: self.cache_file,
            cache_error: self.cache_error,
            devices: self.devices,
            netmap: self.netmap,
            netmap_error: self.netmap_error,
            apply_error: self.apply_error,
            next_expiry: self.next_expiry,
            rebuild_at: self.rebuild_at,
            coord: self.coord,
            upstream: self.upstream,
            handover: self.handover,
            handover_binding: self.handover_binding,
            given_ifindex: self.given_ifindex,
            control: self.control,
            connector: self.connector,
            origin: self.origin,
            given_interfaces: self.given_interfaces,
            seen: self.seen,
            given_uplinks: self.given_uplinks,
            uplinks: self.uplinks,
            publishing: self.publishing,
            listener_at: self.listener_at,
            refused: self.refused,
            refused_from: self.refused_from,
            roster_from: self.roster_from,
            resets: self.resets,
            peers: self.peers,
            path: self.path.with_pin(pin),
            last_freshness: self.last_freshness,
            metrics: self.metrics,
            dns: self.dns,
            tunnel: self.tunnel,
            defense: self.defense,
            edge: self.edge,
        }
    }

    /// Installs a custom [`DefenseBackend`] (for example, [`crate::NetlinkDefenseBackend`] in
    /// production or a recording spy in tests) in place of [`NoopDefenseBackend`].
    #[must_use]
    pub fn with_defense_backend<F2: DefenseBackend>(self, backend: F2) -> Agent<C, P, D, F2> {
        let periodic = self.devices.is_some();
        Agent {
            dir: self.dir,
            keys: self.keys,
            #[cfg(feature = "backend-quinn")]
            quic_seed: self.quic_seed,
            #[cfg(feature = "backend-quinn")]
            cached_spki_commit: self.cached_spki_commit,
            #[cfg(feature = "backend-quinn")]
            cached_gw_spki_commit: self.cached_gw_spki_commit,
            mesh_key_issued_at: self.mesh_key_issued_at,
            next_mesh_key: self.next_mesh_key,
            ports: self.ports,
            anchor: self.anchor,
            join_anchor: self.join_anchor,
            join_saved: self.join_saved,
            bootstrap_endpoint_index: self.bootstrap_endpoint_index,
            enrolment: self.enrolment,
            wall: self.wall,
            random: self.random,
            hpk0: self.hpk0,
            state: self.state,
            builder: self.builder,
            own_record: self.own_record,
            psks: self.psks,
            psk_store: self.psk_store,
            prepared: self.prepared,
            cache: self.cache,
            cache_file: self.cache_file,
            cache_error: self.cache_error,
            devices: self.devices,
            netmap: self.netmap,
            netmap_error: self.netmap_error,
            apply_error: self.apply_error,
            next_expiry: self.next_expiry,
            rebuild_at: self.rebuild_at,
            coord: self.coord,
            upstream: self.upstream,
            handover: self.handover,
            handover_binding: self.handover_binding,
            given_ifindex: self.given_ifindex,
            control: self.control,
            connector: self.connector,
            origin: self.origin,
            given_interfaces: self.given_interfaces,
            seen: self.seen,
            given_uplinks: self.given_uplinks,
            uplinks: self.uplinks,
            publishing: self.publishing,
            listener_at: self.listener_at,
            refused: self.refused,
            refused_from: self.refused_from,
            roster_from: self.roster_from,
            resets: self.resets,
            peers: self.peers,
            path: self.path,
            last_freshness: self.last_freshness,
            metrics: self.metrics,
            dns: self.dns,
            tunnel: self.tunnel,
            defense: self.defense.with_backend(backend, periodic),
            edge: self.edge,
        }
    }

    /// Attaches a stream of synthetic [`DefenseEvent`]s (for tests driving UDP defense without
    /// kernel devices).
    #[must_use]
    pub fn with_defense_events(mut self, events: mpsc::Receiver<DefenseEvent>) -> Self {
        self.defense.set_external_events(events);
        self
    }

    /// Overrides the active [`DefenseSettings`] directly (for tests and programmatic setup).
    #[must_use]
    pub fn with_defense_settings(mut self, settings: DefenseSettings) -> Self {
        let now = mono(self.origin, Instant::now());
        self.tunnel.defense = settings.clone();
        self.defense.reconfigure(settings, now);
        self
    }

    /// Attaches a stream of [`LocalNet`] network-change notifications (from a link monitor or test) to
    /// drive [`hopak_core::path::Event::NetChanged`] (DESIGN.md section 6.8, ISSUES #97).
    #[must_use]
    pub fn with_net_changes(mut self, net_changes: mpsc::Receiver<LocalNet>) -> Self {
        self.path.net_changes = Some(net_changes);
        self.path.active = true;
        self
    }

    /// Attaches a live [`LinkMonitor`] and its spawned rtnetlink connection task so OS link, address, and
    /// route changes drive [`hopak_core::path::Event::NetChanged`] (DESIGN.md section 6.8, ISSUES #97).
    #[must_use]
    pub fn with_link_monitor(
        mut self,
        monitor: LinkMonitor,
        connection: tokio::task::JoinHandle<()>,
    ) -> Self {
        self.path.set_link_monitor(monitor, connection);
        self
    }

    /// The mesh [`AddressPlan`] of the roster currently in force, if any.
    pub fn address_plan(&self) -> Option<AddressPlan> {
        let anchor = self.anchor.as_ref()?;
        let roster = self.state.as_ref()?.roster()?;
        Some(AddressPlan::new(roster.object().params().mesh4(), &anchor.mesh))
    }

    /// Supplies synthetic `hpk0` [`PeerStats`] snapshots for driving `PathManager` ticks in tests without
    /// kernel devices (ISSUES #97).
    #[must_use]
    pub fn with_path_stats(mut self, stats: watch::Receiver<Vec<PeerStats>>) -> Self {
        self.path.given_stats = Some(stats);
        self.path.active = true;
        self
    }

    /// Attaches a bounded channel observing `PeerOp`s (`SetEndpoint`, `SetEndpointIf`, `SetKeepalive`)
    /// emitted by `PathManager` (for tests without kernel devices).
    #[must_use]
    pub fn with_path_ops(mut self, ops: mpsc::Sender<PeerOp>) -> Self {
        self.path.ops_sink = Some(ops);
        self
    }

    /// Records the active [`TunnelSettings`] (`kernel` vs. `quinn`, supported protocols, dedicated
    /// `quic_port`, `self-issued` vs. `owner-ca`) so `hpk0`, `NodeRecord`, `inet hopak`, and `status`
    /// stay aligned.
    #[must_use]
    pub fn with_tunnel_settings(mut self, tunnel: TunnelSettings) -> Self {
        let now = mono(self.origin, Instant::now());
        self.ports.quic = tunnel.quic_port;
        self.ports.gw_quic = tunnel.gw_quic_port;
        self.defense.reconfigure(tunnel.defense.clone(), now);
        if let Some(builder) = self.builder.as_mut() {
            builder.set_gateway_backend(tunnel.gw_backend);
        }
        self.tunnel = tunnel;
        self
    }

    /// Returns the active UDP port bound by `hpk0` (`ports.wg` for WireGuard, `ports.quic` for QUIC).
    const fn active_mesh_port(&self) -> u16 {
        self.ports.mesh_port(self.tunnel.backend)
    }

    /// Returns [`Ports`] with `wg` set to [`Self::active_mesh_port`] for `NodeRecord` signing.
    pub(super) const fn advertised_ports(&self) -> Ports {
        self.ports.advertised(self.tunnel.backend)
    }

    /// Computes (and caches) this node's `ML-DSA` SPKI commitment from its independent `quic.key`
    /// seed (`CRYPTO-01`, `CRYPTO-02`) for inclusion in its signed `NodeRecord`.
    #[cfg(feature = "backend-quinn")]
    pub(super) fn local_quic_spki_commit(&mut self, wg_pub: WgPublicKey) -> Option<QuicSpkiCommit> {
        if !self.tunnel.protocols.supports_quinn() {
            return None;
        }
        let quic_seed = self.quic_seed.as_ref()?;
        let sig = self.tunnel.pq_sig;
        if let Some((cached_pub, cached_sig, commit)) = self.cached_spki_commit
            && cached_pub == wg_pub
            && cached_sig == sig
        {
            return Some(commit);
        }
        match hopak_quinn::derive_participant_spki_from_seed(quic_seed, wg_pub, sig) {
            Ok(spki) => {
                let commit = QuicSpkiCommit::from(hopak_quinn::QuicSpkiCommit::compute(&spki));
                self.cached_spki_commit = Some((wg_pub, sig, commit));
                Some(commit)
            }
            Err(error) => {
                tracing::error!(error = %chain(&error), "failed to derive QUIC SPKI commitment");
                None
            }
        }
    }

    /// Computes this node's `ML-DSA` SPKI commitment (`None` when `backend-quinn` is not compiled in).
    #[cfg(not(feature = "backend-quinn"))]
    pub(super) const fn local_quic_spki_commit(&mut self, _wg_pub: WgPublicKey) -> Option<QuicSpkiCommit> {
        let _ = self;
        None
    }

    /// Computes (and caches) this node's spoke-gateway (`hpk-gw0`) `ML-DSA` SPKI commitment from its
    /// independent `quic.key` seed (`CRYPTO-01`, `CRYPTO-02`) for inclusion in its signed `NodeRecord`.
    #[cfg(feature = "backend-quinn")]
    pub(super) fn local_gw_quic_spki_commit(&mut self, gw_pub: WgPublicKey) -> Option<QuicSpkiCommit> {
        if !self.tunnel.protocols.supports_quinn() {
            return None;
        }
        let quic_seed = self.quic_seed.as_ref()?;
        let sig = self.tunnel.pq_sig;
        if let Some((cached_pub, cached_sig, commit)) = self.cached_gw_spki_commit
            && cached_pub == gw_pub
            && cached_sig == sig
        {
            return Some(commit);
        }
        match hopak_quinn::derive_participant_spki_from_seed(quic_seed, gw_pub, sig) {
            Ok(spki) => {
                let commit = QuicSpkiCommit::from(hopak_quinn::QuicSpkiCommit::compute(&spki));
                self.cached_gw_spki_commit = Some((gw_pub, sig, commit));
                Some(commit)
            }
            Err(error) => {
                tracing::error!(error = %chain(&error), "failed to derive gateway QUIC SPKI commitment");
                None
            }
        }
    }

    /// Computes this node's spoke-gateway `ML-DSA` SPKI commitment (`None` without `backend-quinn`).
    #[cfg(not(feature = "backend-quinn"))]
    pub(super) const fn local_gw_quic_spki_commit(&mut self, _gw_pub: WgPublicKey) -> Option<QuicSpkiCommit> {
        let _ = self;
        None
    }

    /// Takes the host's interface addresses from the caller, in place of the host adapter's: a relay, a
    /// gateway or the coordinator host publishes its local endpoints from them (DESIGN.md section 13.2).
    /// For an agent without devices, such as one of the simulator's, which has no host adapter to read them
    /// from.
    #[must_use]
    pub fn with_interface_addresses(mut self, addresses: Vec<IpAddr>) -> Self {
        self.given_interfaces = Some(addresses);
        self
    }

    /// Takes the uplinks of the internet exit from the caller, in place of the host adapter's reading of the
    /// default route (DESIGN.md section 9.2, decision-log row 138): the names `uplinks` holds whenever a
    /// netmap that lists an exit spoke is built, so at least every 60 s, as `status` shows them, with
    /// `uplinks_from` "given". A name that is no interface name the exit takes ([`IfName`]) is left out, with
    /// a warning. For an agent without devices, such as one of the simulator's, and for tests; with devices
    /// the names reach the host adapter as the read ones would.
    #[must_use]
    pub fn with_uplinks(mut self, uplinks: watch::Receiver<Vec<String>>) -> Self {
        self.given_uplinks = Some(uplinks);
        self
    }

    /// Reads the wall clock through `clock` from now on, in place of [`WallClock::system`]: the seam of a
    /// simulation that runs lapses and late confirmations on paused time (see [`crate::control`]). Every
    /// wall-clock read of the agent goes through it. Call it before [`Self::run`].
    #[must_use]
    pub fn with_wall_clock(mut self, clock: WallClock) -> Self {
        self.wall = clock;
        self.path_reseed();
        self
    }

    /// Draws the keys of a join, the nonce of every hello and the jitter of every back-off from `random`,
    /// in place of [`Random::system`]: the seam of a simulation that runs one seed again and again. Keys
    /// absent at start are made by [`AgentFiles::load_with`], which takes the same source. Call it before
    /// [`Self::run`].
    #[must_use]
    pub fn with_random(mut self, random: Random) -> Self {
        self.random = random;
        self.path_reseed();
        self
    }

    /// The wall clock now.
    pub(crate) fn wall(&self) -> WallTime {
        self.wall.now()
    }

    /// Binds the control listener that the agent of the coordinator host hands to its coordinator at
    /// `addr`, bound to no device, and counts that address as present at once, in place of the app address
    /// on `hpk0` after an apply (DESIGN.md section 4.2). For an agent without devices, such as a test's or
    /// the simulator's: without it such an agent hands over nothing.
    #[must_use]
    pub fn with_control_listener(mut self, addr: SocketAddrV6) -> Self {
        self.listener_at = ListenerAt::Given(addr);
        self
    }

    /// Overrides the interface index read for `hpk0` when checking whether the control listener must be
    /// re-bound and re-handed over (ISSUES #78), for tests without kernel devices.
    #[must_use]
    pub fn with_hpk0_index(mut self, index: watch::Receiver<Option<u32>>) -> Self {
        self.given_ifindex = Some(index);
        self
    }

    /// Has the agent tell systemd-resolved about its DNS responder through `resolvectl` (DESIGN.md section
    /// 7.4): once the responder is bound, its addresses become `hpk0`'s DNS servers for the mesh's names
    /// and reverse zones, and they are reverted when it closes and when the agent stops. Without it the
    /// agent runs no `resolvectl`, which is how every test and rig keeps the host's resolver untouched; the
    /// daemon calls it for `--resolvectl`, which its unit passes (decision-log row 148).
    #[must_use]
    pub fn with_resolvectl(mut self, resolvectl: Resolvectl) -> Self {
        self.dns.set_resolvectl(resolvectl);
        self
    }

    /// Binds the DNS responder at `at`, at most two addresses, in place of the app addresses on port 53,
    /// once the agent holds a netmap, also without devices: for tests, which may not bind port 53. Port 0
    /// binds a free port, which `status` shows in `dns.listen`.
    #[must_use]
    pub fn with_dns_at(mut self, at: Vec<SocketAddr>) -> Self {
        self.dns.set_mode(DnsMode::Given(at));
        self
    }

    /// The netmap the agent applied last, or built last when it has no devices.
    pub fn netmap(&self) -> Option<&Netmap> {
        self.netmap.as_deref()
    }

    /// The node's id, once it has an anchor.
    pub fn node(&self) -> Option<NodeId> {
        self.anchor.as_ref().map(|anchor| anchor.node)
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
        self.read_interfaces().await;
        self.refresh_record();
        self.refresh_freshness();
        // A restored state may show the join over already, by the agent's clock.
        self.check_joined();
        self.save_join().await;
        self.reconcile(true).await;
        if self.devices.is_some() {
            self.defense.start_nflog().await;
        }
        self.peers.since = Some(self.wall());
        tell(notifier.as_ref(), notify::READY);
        tracing::info!(
            node = ?self.node(),
            serial = ?self.state.as_ref().and_then(TrustState::serial),
            cache = ?self.cache,
            "agent ready"
        );
        let mut watchdog_at = Instant::now();
        if *stop.borrow_and_update() {
            self.defense.stop();
            self.edge.stop_workers();
            self.peers.stop_sessions();
            self.path_stop().await;
            self.dns_stop().await;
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
                call = calls.recv() => call.map(Event::Call).unwrap_or(Event::Stop),
                msg = next_msg(&mut self.coord.link) => Event::Link(msg),
                event = self.control.next_event() => Event::Control(event),
                event = self.peers.next_event() => Event::Peer(event),
                event = self.path.next_event() => Event::Path(event),
                event = self.defense.next_event() => Event::Defense(event),
                event = self.edge.next_threat_input() => Event::EdgeThreat(event),
                () = next_ifindex(&mut self.given_ifindex) => Event::IfIndex,
                event = self.dns.next_event() => Event::Dns(event),
                () = tokio::time::sleep_until(wake) => Event::Timer,
            };
            let timer = matches!(event, Event::Timer);
            match event {
                Event::Stop => break,
                Event::Call(call) => self.on_call(call).await,
                Event::Link(msg) => self.on_link(msg).await,
                Event::Control(event) => self.on_control(event).await,
                Event::Peer(event) => self.on_peer(event).await,
                Event::Path(event) => self.on_path_event(event).await,
                Event::Defense(event) => self.on_defense_event(event).await,
                Event::EdgeThreat(input) => {
                    self.edge
                        .on_threat_input(mono(self.origin, Instant::now()), input)
                        .await;
                }
                Event::IfIndex => self.try_hand_over().await,
                Event::Dns(event) => self.on_dns(event),
                Event::Timer => self.on_timer().await,
            }
            // A stream that is never quiet wins every `select!` above the timer, so what is due runs after
            // any event: rebuilds, expiries, retries and the client's deadlines are never held off.
            if !timer && Instant::now() >= self.next_wake() {
                self.on_timer().await;
            }
            self.flush_control().await;
            self.answer_status_waiters(false).await;
        }
        self.answer_status_waiters(true).await;
        self.defense.stop();
        self.edge.stop_workers();
        self.peers.stop_sessions();
        self.path_stop().await;
        self.dns_stop().await;
        tell(notifier.as_ref(), notify::STOPPING);
        self
    }

    /// When the loop must wake next without an event.
    fn next_wake(&self) -> Instant {
        let coord = match (&self.coord.link, &self.upstream) {
            (Some(_), _) => self.coord.last_sent + coord::PING_INTERVAL,
            (None, Upstream::Local) => self.coord.retry_at,
            (None, _) => self.rebuild_at,
        };
        let control = self.control.wake(self.origin).unwrap_or(self.rebuild_at);
        let status = self
            .coord
            .status_wait
            .as_ref()
            .map(|wait| wait.until)
            .unwrap_or(self.rebuild_at);
        let peers = self.peers_wake().unwrap_or(self.rebuild_at);
        let path = self.path_wake().unwrap_or(self.rebuild_at);
        let defense = self.defense_wake().unwrap_or(self.rebuild_at);
        let edge = self.edge.next_wake(Instant::now()).unwrap_or(self.rebuild_at);
        let prepared = self.prepared.next_wake().unwrap_or(self.rebuild_at);
        self.rebuild_at
            .min(coord)
            .min(control)
            .min(status)
            .min(peers)
            .min(path)
            .min(defense)
            .min(edge)
            .min(prepared)
    }

    async fn on_timer(&mut self) {
        // A join whose deadline or last call is over fails before anything else that is due, and its stream
        // goes, so that the control timer starts no attempt for it; its failure brings the rebuild forward,
        // which writes the join file and retires the tunnel.
        if self.check_join_deadline(self.wall()) {
            self.follow_upstream();
        }
        let now = Instant::now();
        if self.coord.link.is_none() && self.upstream == Upstream::Local && now >= self.coord.retry_at {
            self.connect().await;
        } else if self.coord.link.is_some() && now >= self.coord.last_sent + coord::PING_INTERVAL {
            self.send(Msg::Ping(wire::Ping {})).await;
        }
        self.control_timer(now).await;
        self.peers_timer(now).await;
        self.path_timer(now).await;
        self.defense_timer(now).await;
        if self.edge.mode() != hopak_core::edge::EdgeMode::Off {
            let mnow = mono(self.origin, now);
            self.edge_probe_hopak_exits(mnow, now).await;
            self.edge.on_tick(mnow, now).await;
            self.sync_edge_if_dirty().await;
        }
        for expired in self.prepared.expire(now) {
            if expired.timed_out {
                tracing::info!(device = %expired.name, "prepared device forgotten: its wait ran out");
            } else {
                tracing::info!(device = %expired.name, "prepared device forgotten: no command looks");
            }
        }
        if now >= self.rebuild_at {
            self.save_join().await;
            self.read_interfaces().await;
            let rotated = self.maybe_auto_rotate_mesh_key().await;
            let record_changed = self.refresh_record() || rotated;
            let freshness_changed = self.refresh_freshness();
            if record_changed || freshness_changed {
                self.persist().await;
                if record_changed {
                    self.hello().await;
                    self.control.dirty = true;
                }
                if freshness_changed {
                    self.publish_local_freshness().await;
                }
                self.peers_changed();
            }
            self.reconcile(true).await;
        }
    }

    // ----- the coordinator -----

    async fn connect(&mut self) {
        match CoordLink::connect(&self.coord.path).await {
            Ok(link) => {
                self.coord.link = Some(link);
                self.coord.asked.clear();
                self.coord.hello_sent = None;
                self.coord.published_freshness = None;
                self.coord.connected_at = Some(self.wall());
                self.coord.backoff = coord::MIN_BACKOFF;
                self.handover.on_new_stream();
                self.handover_binding = None;
                tracing::info!(socket = %self.coord.path.display(), "connected to the coordinator");
                self.hello().await;
                self.try_hand_over().await;
            }
            Err(error) => self.link_failed(&error),
        }
    }

    /// Hands the coordinator of this host the TCP control listener (DESIGN.md section 4.2, decision-log row
    /// 104), once per stream, as soon as `hpk0` carries the node's app address: after an apply of the
    /// devices that succeeded. An agent without devices configures no address and hands nothing over,
    /// unless it was given an address ([`Self::with_control_listener`]).
    async fn try_hand_over(&mut self) {
        if self.upstream != Upstream::Local || self.coord.link.is_none() {
            return;
        }
        let Some((addr, device)) = self.listener_address() else {
            return;
        };
        let ifindex = self.hpk0_index(device);
        let current = ListenerBinding { addr, ifindex };
        if self.handover.recheck_binding(&mut self.handover_binding, current) {
            tracing::warn!(
                %addr,
                ifindex = ?current.ifindex,
                "hpk0 interface index changed: re-binding and re-handing over the control listener"
            );
        }
        if !self.handover.is_due() {
            return;
        }
        let bound = handover::bind(addr, device);
        let was = self.handover;
        self.handover = HandOver::after_bind(&bound);
        match bound {
            Bound::Listener(listener) => {
                let Some(link) = self.coord.link.as_mut() else {
                    return;
                };
                match link.send_listener(listener).await {
                    Ok(()) => {
                        self.coord.last_sent = Instant::now();
                        self.handover_binding = Some(current);
                        self.ask(Asked::Listener);
                        tracing::info!(%addr, "control listener handed to the coordinator");
                    }
                    Err(error) => self.link_failed(&error),
                }
            }
            Bound::InUse => {
                let holder = handover::holder_of(addr).await;
                self.handover = HandOver::in_use(holder);
                match holder {
                    Holder::Own => {
                        self.handover_binding = Some(current);
                        tracing::info!(%addr, "the coordinator holds the control listener already");
                    }
                    Holder::Other { .. } if self.handover != was => tracing::error!(
                        %addr,
                        holder = %self.handover,
                        "the control port is taken by a process of another user: members reach no \
                         coordinator; tried again at each rebuild"
                    ),
                    Holder::Unseen if self.handover != was => tracing::error!(
                        %addr,
                        "the control port is in use and no listener of the agent's uid holds it: members \
                         may reach no coordinator; tried again at each rebuild"
                    ),
                    Holder::Other { .. } | Holder::Unseen => {}
                }
            }
            Bound::NotYet => {
                tracing::debug!(%addr, "the app address is not on hpk0 yet; the listener waits");
                self.rebuild_at = self.rebuild_at.min(Instant::now() + RETRY_AFTER_FAILURE);
            }
            Bound::Failed(error) => tracing::warn!(
                %addr,
                error = %chain(&error),
                "control listener not bound; tried again at the next stream to the coordinator"
            ),
        }
    }

    /// Reads `hpk0`'s current interface index for listener binding checks (ISSUES #78).
    fn hpk0_index(&self, device: Option<&'static str>) -> Option<u32> {
        if let Some(given) = &self.given_ifindex {
            return *given.borrow();
        }
        device.and_then(crate::peers::interface_index)
    }

    /// Where the control listener is bound now, and to which device: the app address on `hpk0` once an
    /// apply put it there, or the address the caller gave.
    fn listener_address(&self) -> Option<(SocketAddrV6, Option<&'static str>)> {
        match self.listener_at {
            ListenerAt::Given(addr) => Some((addr, None)),
            ListenerAt::Hpk0 => {
                if self.devices.is_none() || self.netmap.is_none() || self.apply_error.is_some() {
                    return None;
                }
                let anchor = self.anchor.as_ref()?;
                let roster = self.state.as_ref()?.roster()?;
                let app = Ula::from_mesh_id(&anchor.mesh).app(anchor.node);
                let port = roster.object().params().control_port();
                Some((
                    SocketAddrV6::new(app, port, 0, 0),
                    Some(DeviceId::Mesh.interface()),
                ))
            }
        }
    }

    /// Records a request that the coordinator answers; a coordinator that answers nothing at all loses the
    /// stream ([`coord::MAX_UNANSWERED`]).
    fn ask(&mut self, asked: Asked) {
        if !self.coord.asked.push(asked) {
            self.link_failed(&LinkError::Unanswered);
        }
    }

    /// Sends `Hello` with the heads the agent holds: the fetch and the subscription in one (section 4.6).
    /// `true` when it was sent; the coordinator answers it with its own heads.
    async fn hello(&mut self) -> bool {
        let (Some(state), Some(anchor)) = (&self.state, self.anchor.as_ref()) else {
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
            self.ask(Asked::Hello);
            self.coord.hello_sent.get_or_insert_with(Instant::now);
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
        self.coord.asked.clear();
        self.coord.hello_sent = None;
        self.coord.published_freshness = None;
        let backoff = self.coord.backoff;
        self.coord.retry_at = Instant::now() + backoff + jitter(&self.random, backoff / 4);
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
                    crls: update.crls,
                };
                let origin = Origin::Coordinator {
                    via: Via::AgentSock,
                    host: None,
                };
                self.take(batch, origin, 0).await;
            }
            Ok(Msg::Notice(notice)) => {
                // The coordinator answers in order, so a `Notice` answers the oldest request waiting.
                let what = match self.coord.asked.notice() {
                    Some(Asked::Listener) => {
                        self.handover.answered(false);
                        "the coordinator refused the control listener"
                    }
                    Some(Asked::Record) => "the coordinator refused the node record",
                    Some(Asked::Hello) => {
                        // A refusal is an answer too: the round trip ends here.
                        if let Some(sent) = self.coord.hello_sent.take() {
                            self.metrics.since(Step::CoordinatorHello, sent);
                        }
                        self.hellos_answered();
                        "the coordinator refused the hello"
                    }
                    None => "notice from the coordinator",
                };
                // The text is the coordinator's: kept short and clean (`text::shown`).
                let shown = text::shown(&notice.text);
                tracing::warn!(code = notice.code, text = %shown, "{what}");
                self.coord.last_notice = Some(shown);
            }
            Ok(Msg::Conflict(_)) => tracing::warn!("the coordinator holds another roster at that serial"),
            // On this stream only the hand-over is answered with an `Ack` without an object.
            Ok(Msg::Ack(wire::Ack { stored: None })) => {
                if self.coord.asked.answered(Asked::Listener) {
                    self.handover.answered(true);
                    tracing::info!("the coordinator took the control listener");
                } else {
                    tracing::debug!("an Ack without an object that answers nothing the agent asked");
                }
            }
            Ok(Msg::Ack(ack)) => {
                self.coord.asked.answered(Asked::Record);
                tracing::debug!(?ack, "the coordinator stored an object");
            }
            Ok(Msg::Pong(_)) => {}
            Ok(
                Msg::Challenge(_)
                | Msg::Auth(_)
                | Msg::Enrol(_)
                | Msg::PublishRecord(_)
                | Msg::SubmitRoster(_)
                | Msg::SubmitCrl(_)
                | Msg::Ping(_)
                | Msg::Init(_)
                | Msg::ControlListener(_),
            ) => tracing::debug!("message the agent does not take from the coordinator, skipped"),
        }
    }

    /// The coordinator's answer to a `Hello`: its heads at that moment, which `status` shows, and the cue to
    /// send what they lack. Once every `Hello` sent is answered, the waiting `status` requests are due.
    async fn on_hello_answer(&mut self, hello: wire::Hello) {
        self.coord.asked.answered(Asked::Hello);
        if let Some(sent) = self.coord.hello_sent.take() {
            self.metrics.since(Step::CoordinatorHello, sent);
        }
        if let Some(anchor) = self.anchor.as_ref()
            && !hello.mesh_id.is_empty()
            && hello.mesh_id.as_slice() != anchor.mesh.as_bytes()
        {
            tracing::warn!("the coordinator serves another mesh");
        } else {
            self.coord.heads = hello.heads;
            self.coord.heads_at = Some(self.wall());
            // A coordinator without a mesh judges nothing; it learns the mesh from `hopak admin init`.
            if !hello.mesh_id.is_empty() {
                self.publish_missing().await;
            }
        }
        self.hellos_answered();
    }

    /// Marks the waiting `status` requests due once every `Hello` sent is answered.
    fn hellos_answered(&mut self) {
        if self.coord.asked.hellos() == 0
            && let Some(wait) = self.coord.status_wait.as_mut()
        {
            wait.answered = true;
        }
    }

    /// Sends the coordinator what its last heads lack: rosters and records with an `Update`, the node's own
    /// record with `PublishRecord`.
    async fn publish_missing(&mut self) {
        let (Some(state), Some(anchor), Some(theirs)) =
            (&self.state, self.anchor.as_ref(), &self.coord.heads)
        else {
            return;
        };
        let update = coord::missing(state, theirs, anchor.node);
        let own = state.record(anchor.node).and_then(|record| {
            let ours = record.object().seq();
            coord::seq_in(theirs, anchor.node)
                .is_none_or(|theirs| theirs < ours)
                .then(|| record.to_wire())
        });
        if !update.roster_path.is_empty() || !update.records.is_empty() || !update.crls.is_empty() {
            self.send(Msg::Update(update)).await;
        }
        if let Some(record) = own
            && self
                .send(Msg::PublishRecord(wire::PublishRecord { record: Some(record) }))
                .await
        {
            self.ask(Asked::Record);
        }
        self.publish_local_freshness().await;
    }

    /// Publishes this node's own witness [`FreshnessStmt`](hopak_proto::FreshnessStmt) to the local
    /// coordinator when it has not yet been sent on this stream (DESIGN.md section 10.3).
    async fn publish_local_freshness(&mut self) {
        if self.coord.link.is_none() || self.coord.heads.is_none() {
            return;
        }
        let (Some(state), Some(anchor)) = (&self.state, self.anchor.as_ref()) else {
            return;
        };
        let Some(stmt) = freshness::own_statement(state, anchor.node) else {
            return;
        };
        let (serial, time) = (stmt.object().serial(), stmt.object().time());
        if self.coord.published_freshness == Some((serial, time)) {
            return;
        }
        let update = wire::Update {
            freshness: vec![stmt.to_wire()],
            ..wire::Update::default()
        };
        if self.send(Msg::Update(update)).await {
            self.coord.published_freshness = Some((serial, time));
            tracing::info!(
                serial = serial.get(),
                time = time.as_secs(),
                "witness freshness statement published to local coordinator"
            );
        }
    }

    /// Applies signed objects through the trust rules, and everything that follows from a change: the same
    /// path for an `Update` from the coordinator and for what a peer's sync stream brings. Each refusal is
    /// logged and counted by `origin`; a peer's session logs its first at WARN and the rest at DEBUG, as the
    /// coordinator does (decision-log row 107), and `logged` says how many it logged before. Returns what was
    /// taken.
    async fn take(&mut self, batch: Batch, origin: Origin, logged: usize) -> Taken {
        self.take_signed(batch, origin, logged).await.0
    }

    /// [`Self::take`], which also returns the signers of the records and statements that changed the state,
    /// in the batch's order, for a sync session's [`Signers`](crate::peer_sync::Signers).
    async fn take_signed(&mut self, batch: Batch, origin: Origin, logged: usize) -> (Taken, Vec<Signer>) {
        let mut taken = Taken::default();
        let from = origin.source();
        let now = self.wall();
        let Some(state) = self.state.as_mut() else {
            return (taken, Vec::new());
        };
        if !self.cache.is_accepting() {
            tracing::warn!(from, "signed objects ignored: the cache could not be read");
            return (taken, Vec::new());
        }
        let before = (state.serial(), state.hash());
        let started = Instant::now();
        let report = state.apply_batch_at(batch, now);
        self.metrics.since(Step::Take, started);
        let after = (state.serial(), state.hash());
        let mut refusals = logged;
        for rejection in report.rosters.iter().filter_map(|outcome| outcome.as_ref().err()) {
            log_refusal(origin, "roster", &chain(rejection), refusals == 0);
            refusals = refusals.saturating_add(1);
        }
        for rejection in report.records.iter().filter_map(|outcome| outcome.as_ref().err()) {
            log_refusal(origin, "record", &chain(rejection), refusals == 0);
            refusals = refusals.saturating_add(1);
        }
        for rejection in report
            .freshness
            .iter()
            .filter_map(|outcome| outcome.as_ref().err())
        {
            log_refusal(origin, "freshness", &chain(rejection), refusals == 0);
            refusals = refusals.saturating_add(1);
        }
        for rejection in report.crls.iter().filter_map(|outcome| outcome.as_ref().err()) {
            log_refusal(origin, "crl", &chain(rejection), refusals == 0);
            refusals = refusals.saturating_add(1);
        }
        for alarm in report.alarms() {
            tracing::warn!(from, ?alarm, "alarm");
        }
        taken.rosters = report
            .rosters
            .iter()
            .filter(|outcome| outcome.as_ref().is_ok_and(Applied::is_changed))
            .count();
        taken.records = report
            .records
            .iter()
            .filter(|outcome| outcome.as_ref().is_ok_and(Applied::is_changed))
            .count();
        taken.refused = report.refused();
        taken.changed = report.is_changed();
        let changed = taken.rosters.saturating_add(taken.records);
        self.metrics
            .add(Count::ObjectsTaken, u64::try_from(changed).unwrap_or(u64::MAX));
        let records = report.records.iter().filter_map(|outcome| match outcome {
            Ok(Applied::Changed(change)) => Some(Signer::Record(change.node)),
            Ok(Applied::Unchanged) | Err(_) => None,
        });
        let statements = report.freshness.iter().filter_map(|outcome| match outcome {
            Ok(Applied::Changed(change)) => Some(Signer::Statement(change.witness)),
            Ok(Applied::Unchanged) | Err(_) => None,
        });
        let signers = records.chain(statements).collect();
        self.refused_by(origin, taken.refused);
        if after != before {
            self.roster_taken(origin);
        }
        if taken.changed {
            self.after_change().await;
        }
        (taken, signers)
    }

    /// Counts refused objects by their origin.
    pub(crate) fn refused_by(&mut self, origin: Origin, count: usize) {
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        self.refused = self.refused.saturating_add(count);
        let counter = match origin {
            Origin::Admin => &mut self.refused_from.admin,
            Origin::Coordinator { .. } => &mut self.refused_from.coordinator,
            Origin::Peer { .. } => &mut self.refused_from.peers,
            // The cache's refusals are counted at start, in `CacheStatus`.
            Origin::Cache => return,
        };
        *counter = counter.saturating_add(count);
    }

    /// Notes that the roster in force, by serial or hash, came from `origin` now, and says so in the log.
    fn roster_taken(&mut self, origin: Origin) {
        let now = self.wall();
        self.roster_from = Some(RosterFrom {
            origin,
            at: Some(now),
        });
        let serial = self
            .state
            .as_ref()
            .and_then(TrustState::serial)
            .map(Serial::get)
            .unwrap_or(0);
        let (from, via) = (origin.source(), origin.via());
        if let Some(node) = origin.node() {
            tracing::info!(serial, from, via, %node, "roster applied");
        } else {
            tracing::info!(serial, from, via, "roster applied");
        }
    }

    /// What follows from a change of the signed state: the own record, the spoke keys that no roster can
    /// use any more, the cache, the devices, and the coordinator.
    async fn after_change(&mut self) {
        // A roster that makes the node a relay, a gateway or the coordinator host has it publish its
        // addresses at once.
        self.read_interfaces().await;
        self.refresh_record();
        self.refresh_freshness();
        self.drop_tombstoned_psks().await;
        // A roster entry may take a device prepared here (section 9.1, shape 2), which the reconcile below
        // then installs.
        self.install_prepared().await;
        self.persist().await;
        // A roster that lists a newcomer as a member ends its enrolment (section 3.4), and once the node
        // holds the coordinator host's record the token's part is over for good (ISSUES #43).
        self.check_confirmation();
        self.check_joined();
        self.save_join().await;
        self.reconcile(false).await;
        // A roster may move the coordinator role, and a record the coordinator host's key.
        self.follow_upstream();
        // Do not push uncached state to the coordinator when persistence failed: `submit` reports
        // `StoreUnwritable` so the CLI stops before submitting to the coordinator (DESIGN.md row 93).
        if self.cache_error.is_none() {
            self.hello().await;
            self.publish_local_freshness().await;
        }
        self.control.dirty = true;
        // The sync sessions see the new state, and a new head goes to the live peers at once (section 4.6).
        self.peers_changed();
    }

    /// Signs and applies a witness [`FreshnessStmt`](hopak_proto::FreshnessStmt) if this node holds the
    /// `WITNESS` role and either holds no statement for the current roster or an hour has elapsed since the
    /// last one (DESIGN.md section 10.3). Returns `true` when the state changed.
    fn refresh_freshness(&mut self) -> bool {
        let now = self.wall();
        let (Some(state), Some(anchor)) = (self.state.as_mut(), self.anchor.as_ref()) else {
            return false;
        };
        if !self.cache.is_accepting() || !freshness::needs_new(state, anchor.node, now) {
            return false;
        }
        let (Some(serial), Some(hash)) = (state.serial(), state.hash()) else {
            return false;
        };
        let signed = match freshness::sign(&self.keys, anchor.mesh, serial, hash, state.crl_number(), now) {
            Ok(signed) => signed,
            Err(error) => {
                tracing::error!(error = %chain(&error), "witness freshness statement not signed");
                return false;
            }
        };
        match state.apply_freshness_at(signed, now) {
            Ok(applied) => {
                if applied.is_changed() {
                    tracing::info!(
                        node = %anchor.node,
                        serial = serial.get(),
                        time = now.as_secs(),
                        "witness freshness statement signed"
                    );
                }
                applied.is_changed()
            }
            Err(rejection) => {
                tracing::error!(
                    error = %chain(&rejection),
                    "own witness freshness statement refused"
                );
                false
            }
        }
    }

    /// Logs transitions between `Fresh`, `Stale`, and `CutDown` once per transition (DESIGN.md §10.3).
    fn note_freshness_verdict(&mut self, now: WallTime) {
        let current = self.state.as_ref().and_then(|state| state.freshness(now));
        let verdict = current.map(|f| f.verdict);
        if verdict == self.last_freshness {
            return;
        }
        let previous = self.last_freshness;
        self.last_freshness = verdict;
        let Some(fresh) = current else {
            return;
        };
        match fresh.verdict {
            FreshnessVerdict::Fresh if previous.is_some() => tracing::info!(
                mode = freshness::mode_label(fresh.mode),
                witnesses = fresh.witnesses,
                quorum = fresh.quorum,
                "roster freshness restored"
            ),
            FreshnessVerdict::Fresh => {}
            FreshnessVerdict::Stale => tracing::warn!(
                mode = freshness::mode_label(fresh.mode),
                witnesses = fresh.witnesses,
                quorum = fresh.quorum,
                "roster is stale (warn mode): keeping existing peers"
            ),
            FreshnessVerdict::CutDown => tracing::warn!(
                mode = freshness::mode_label(fresh.mode),
                witnesses = fresh.witnesses,
                quorum = fresh.quorum,
                "roster is stale (enforce mode): cutting down to relays and coordinator host"
            ),
        }
    }

    /// Takes the node's own record into the state when the roster lists the node and its record is missing,
    /// 7 days old, names keys or ports it no longer has, or publishes other local endpoints than the node
    /// should (see [`record::needs_new`]). `true` when the state changed.
    fn refresh_record(&mut self) -> bool {
        let now = self.wall();
        let (wanted, seen_for) = self.wanted_endpoints();
        let publishing = self.publishes();
        let pace = if publishing == self.publishing {
            EndpointPace::Settled { seen_for }
        } else {
            EndpointPace::AtOnce
        };
        self.publishing = publishing;
        let (Some(state), Some(node)) = (self.state.as_mut(), self.anchor.as_ref().map(|a| a.node)) else {
            return false;
        };
        if state.member(node).is_none() || !self.cache.is_accepting() {
            return false;
        }
        let mut changed = false;
        // The record signed at `init` is taken first, once the roster lists the node and it holds none, so
        // that a newer one rises above it.
        if let Some(signed) = self.own_record.take()
            && state.record(node).is_none()
        {
            match Signed::from_wire(signed) {
                Ok(signed) => changed |= take_own_record(state, node, signed),
                Err(error) => tracing::error!(error = %chain(&error), "own node record not taken"),
            }
        }
        let held = state.record(node).map(Verified::object);
        let key_issued_at = if let Some(issued) = self.mesh_key_issued_at {
            issued
        } else {
            let adopted = held
                .filter(|r| r.wg_key() == self.keys.mesh.public_key())
                .map(NodeRecord::effective_key_issued_at)
                .unwrap_or(now);
            self.mesh_key_issued_at = Some(adopted);
            let _ignored = store_mesh_key_issued_at(&self.dir, adopted);
            adopted
        };
        let next_pub = self.next_mesh_key.as_ref().map(WgSecretKey::public_key);
        let advertised = self.ports.advertised(self.tunnel.backend);
        let quic_spki_commit = self.local_quic_spki_commit(self.keys.mesh.public_key());
        let gw_quic_spki_commit = self.local_gw_quic_spki_commit(self.keys.gateway.public_key());
        let (Some(state), Some(anchor)) = (self.state.as_mut(), self.anchor.as_ref()) else {
            return changed;
        };
        let held = state.record(anchor.node).map(Verified::object);
        if !record::needs_new_with_next(
            held,
            &self.keys,
            advertised,
            &wanted,
            pace,
            now,
            next_pub,
            quic_spki_commit,
            gw_quic_spki_commit,
        ) {
            return changed;
        }
        let last = held.map(NodeRecord::seq);
        let local = record::endpoints_to_sign(held, &wanted, pace, now).to_vec();
        let signed = record::sign_with_lifecycle(
            &self.keys,
            anchor.mesh,
            anchor.node,
            advertised,
            &local,
            last,
            now,
            Some(key_issued_at),
            next_pub,
            quic_spki_commit,
            gw_quic_spki_commit,
        );
        match signed {
            Ok(signed) => changed | take_own_record(state, anchor.node, signed),
            Err(error) => {
                tracing::error!(error = %chain(&error), "own node record not signed");
                changed
            }
        }
    }

    /// Automatically rotates `mesh.key` on the 90-day soft schedule, enforces the 360-day hard
    /// expiration cutoff, and immediately rotates away from any mesh key revoked by the active CRL.
    async fn maybe_auto_rotate_mesh_key(&mut self) -> bool {
        let now = self.wall();
        let (Some(state), Some(node)) = (&self.state, self.anchor.as_ref().map(|a| a.node)) else {
            return false;
        };
        if !self.cache.is_accepting() {
            return false;
        }
        let Some(member) = state.member(node) else {
            return false;
        };
        let own_pub = self.keys.mesh.public_key();
        let key_revoked = state.is_wg_key_revoked(own_pub);
        let roles = member.roles();
        let is_infra = roles.contains(Roles::RELAY)
            || roles.contains(Roles::GATEWAY)
            || roles.contains(Roles::COORDINATOR);
        let issued_at = self.mesh_key_issued_at.or_else(|| {
            state
                .record(node)
                .map(Verified::object)
                .filter(|r| r.wg_key() == own_pub)
                .and_then(NodeRecord::key_issued_at)
        });
        let age = issued_at.and_then(|t| now.secs_since(t)).unwrap_or(0);

        if key_revoked {
            tracing::warn!("local mesh key is listed in active CRL; rotating mesh.key immediately");
            return self.rotate_mesh_key_now(now).await.is_ok();
        }
        if age < KEY_ROTATION_SECS {
            return false;
        }
        if !is_infra || age >= KEY_MAX_LIFETIME_SECS {
            let reason = if age >= KEY_MAX_LIFETIME_SECS {
                "360-day mandatory key expiration reached"
            } else {
                "90-day periodic key rotation interval reached"
            };
            tracing::info!(age_secs = age, reason, "auto-rotating mesh.key");
            if let Some(staged) = self.next_mesh_key.take() {
                return self.install_mesh_key(staged, now).await.is_ok();
            }
            return self.rotate_mesh_key_now(now).await.is_ok();
        }
        // Infrastructure node in days 90..360: announce staged next_wg_pub once if not already staged.
        if self.next_mesh_key.is_none() {
            tracing::warn!(
                age_secs = age,
                "infrastructure mesh key reached 90-day rotation threshold; announcing next_wg_pub"
            );
            return self.stage_next_mesh_key_now().await.is_ok();
        }
        false
    }

    async fn rotate_mesh_key_now(&mut self, now: WallTime) -> Result<WgPublicKey, String> {
        let mut raw = zeroize::Zeroizing::new([0_u8; 32]);
        self.random
            .fill(raw.as_mut_slice(), "rotated mesh key")
            .map_err(|error| chain(&error).to_string())?;
        let new_key = WgSecretKey::from_bytes(&raw);
        self.install_mesh_key(new_key, now).await
    }

    async fn install_mesh_key(&mut self, new_key: WgSecretKey, now: WallTime) -> Result<WgPublicKey, String> {
        let dir = self.dir.clone();
        let disk_copy = WgSecretKey::from_bytes(new_key.expose_bytes());
        let stored = tokio::task::spawn_blocking(move || replace_mesh_key(&dir, &disk_copy, now)).await;
        match stored {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(chain(&error).to_string()),
            Err(error) => return Err(chain(&error).to_string()),
        }
        let pub_key = new_key.public_key();
        self.keys.mesh = new_key;
        self.mesh_key_issued_at = Some(now);
        self.next_mesh_key = None;
        Ok(pub_key)
    }

    async fn stage_next_mesh_key_now(&mut self) -> Result<WgPublicKey, String> {
        let mut raw = zeroize::Zeroizing::new([0_u8; 32]);
        self.random
            .fill(raw.as_mut_slice(), "staged next mesh key")
            .map_err(|error| chain(&error).to_string())?;
        let staged = WgSecretKey::from_bytes(&raw);
        let dir = self.dir.clone();
        let disk_copy = WgSecretKey::from_bytes(staged.expose_bytes());
        let stored = tokio::task::spawn_blocking(move || store_next_mesh_key(&dir, &disk_copy)).await;
        match stored {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(chain(&error).to_string()),
            Err(error) => return Err(chain(&error).to_string()),
        }
        let pub_key = staged.public_key();
        self.next_mesh_key = Some(staged);
        Ok(pub_key)
    }

    /// Whether the roles in force make the node publish local endpoints: a relay's, a gateway's or, until
    /// the path manager exists, the coordinator host's ([`endpoints::publishes`]).
    fn publishes(&self) -> bool {
        let (Some(state), Some(anchor)) = (self.state.as_ref(), self.anchor.as_ref()) else {
            return false;
        };
        state
            .member(anchor.node)
            .is_some_and(|member| endpoints::publishes(member.roles()))
    }

    /// The local endpoints the node's record should publish, and for how long the scans have shown them: on
    /// a node that publishes, what the scans of its interfaces found with the port of `hpk0` (DESIGN.md
    /// section 13.2), or what its record publishes while no scan has succeeded; on any other node none, for
    /// as long as it has not published.
    fn wanted_endpoints(&self) -> (Vec<SocketAddr>, Duration) {
        if !self.publishes() {
            return (Vec::new(), Duration::MAX);
        }
        if let Some(seen) = &self.seen {
            let seen_for = Instant::now().saturating_duration_since(seen.since);
            return (seen.endpoints.clone(), seen_for);
        }
        // No scan has told the set yet, as when the host adapter could not read the interfaces: the record
        // keeps what it publishes.
        let published = self.anchor.as_ref().and_then(|anchor| {
            let record = self.state.as_ref()?.record(anchor.node)?;
            Some(record.object().local_endpoints().to_vec())
        });
        (published.unwrap_or_default(), Duration::ZERO)
    }

    /// Reads the host's interface addresses through the host adapter, on a node that publishes or drives
    /// devices (for `PathManager` local candidates), unless the caller gave them
    /// ([`Self::with_interface_addresses`]), and notes when the set of local endpoints they give last
    /// changed. A scan that fails leaves what the last one found.
    async fn read_interfaces(&mut self) {
        let publishes = self.publishes();
        let feed_path = self.devices.is_some();
        if !publishes && !feed_path {
            return;
        }
        let (Some(state), Some(anchor)) = (self.state.as_ref(), self.anchor.as_ref()) else {
            return;
        };
        let Some(roster) = state.roster() else {
            return;
        };
        let plan = AddressPlan::new(roster.object().params().mesh4(), &anchor.mesh);
        let found = match (&self.given_interfaces, self.devices.as_ref()) {
            (Some(given), _) => given.clone(),
            (None, Some(devices)) => match devices.interface_addresses(plan).await {
                Ok(found) => found,
                Err(error) => {
                    tracing::warn!(error = %chain(&error), "interface addresses not read");
                    return;
                }
            },
            (None, None) => return,
        };
        if publishes {
            let endpoints = endpoints::local_endpoints(plan, &found, self.active_mesh_port());
            if self.seen.as_ref().is_none_or(|seen| seen.endpoints != endpoints) {
                self.seen = Some(Seen {
                    endpoints,
                    since: Instant::now(),
                });
            }
        }
        if feed_path && self.path.net_changes.is_none() && self.path.link_monitor.is_none() {
            self.path_from_interfaces(&found).await;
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
        let started = Instant::now();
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
        self.metrics.since(Step::CacheWrite, started);
        let now = self.wall();
        let failed = match written {
            Ok(Ok(previous_kept)) => {
                self.cache_file = Some(CacheFile {
                    generation: Generation::Newest,
                    serial,
                    written_at: Some(now),
                    previous_kept: Some(previous_kept),
                });
                None
            }
            Ok(Err(error)) => Some(chain(&error).to_string()),
            Err(error) => Some(chain(&error).to_string()),
        };
        if let Some(text) = &failed {
            tracing::error!(error = text, "cache not written");
            self.metrics.add(Count::CacheWriteFailed, 1);
        }
        self.cache_error = failed;
    }

    // ----- the netmap and the devices -----

    /// Rebuilds the netmap and brings the devices to it, then hands over the control listener if that is
    /// due and the address is now on `hpk0`. With `snapshot`, each device is read first.
    async fn reconcile(&mut self, snapshot: bool) {
        self.rebuild(snapshot).await;
        self.try_hand_over().await;
        self.peers_after_rebuild().await;
        self.dns_after_rebuild().await;
    }

    /// Rebuilds the netmap and brings the devices to it ([`Self::build_and_apply`]), then notes when the
    /// host adapter last found a forwarding flag reset behind the agent.
    async fn rebuild(&mut self, snapshot: bool) {
        self.build_and_apply(snapshot).await;
        let resets = self
            .devices
            .as_ref()
            .map(|devices| devices.forwarding().resets())
            .unwrap_or(0);
        let now = self.wall();
        self.resets.note(resets, now);
    }

    /// Resets `rebuild_at` to the earliest scheduled rebuild: periodic interval, next witness freshness
    /// signature, or pending enrolment deadline.
    fn schedule_rebuild(&mut self, now: WallTime) {
        self.rebuild_at = Instant::now() + REBUILD_INTERVAL;
        self.note_freshness_verdict(now);
        // A witness wakes promptly when its hourly freshness statement is due (DESIGN.md section 10.3).
        if let (Some(state), Some(anchor)) = (self.state.as_ref(), self.anchor.as_ref())
            && let Some(due) = freshness::next_due(state, anchor.node)
        {
            self.rebuild_at = self.rebuild_at.min(instant_at(due, now));
        }
        // A join that runs is looked at again at its deadline, and at the end of its last call (DESIGN.md
        // section 3.4), within a second.
        if let Some(at) = self.enrolment.as_ref().and_then(Enrolment::deadline_check_at) {
            self.rebuild_at = self.rebuild_at.min(instant_at(at, now));
        }
    }

    /// Rebuilds the netmap and brings the devices to it. A newcomer, which has no netmap, gets the bootstrap
    /// tunnel instead (DESIGN.md section 3.4); a member that holds no record of the coordinator host keeps
    /// the bootstrap peer beside its netmap until its join is over (ISSUES #43); after a failed join `hpk0`
    /// goes back to the mesh key, without peers, and the host holds nothing of the agent's.
    async fn build_and_apply(&mut self, snapshot: bool) {
        let now = self.wall();
        self.schedule_rebuild(now);
        let bootstrap = self.bootstrap();
        let (Some(state), Some(builder)) = (self.state.as_ref(), self.builder.as_mut()) else {
            return;
        };
        let started = Instant::now();
        let built = builder.build(state, &self.psks, now);
        self.metrics.since(Step::NetmapBuild, started);
        match built {
            Ok((mut netmap, next)) => {
                self.netmap_error = None;
                self.next_expiry = next;
                if let Some(next) = next {
                    self.rebuild_at = self.rebuild_at.min(instant_at(next, now));
                }
                if self.edge.mode() != hopak_core::edge::EdgeMode::Off {
                    edge_prepare_netmap(&mut self.edge, self.origin, &mut netmap).await;
                }
                let netmap = Arc::new(netmap);
                self.netmap = Some(Arc::clone(&netmap));
                let params = state.roster().map(|roster| self.filter_params(roster.object()));
                let (mut mesh_spki_pins, gateway_spki_pins) = collect_spki_pins(state, &netmap);
                if let Some(plan) = bootstrap.as_ref()
                    && let Some(commit) = plan.peer.spki_commit
                {
                    mesh_spki_pins.entry(plan.peer.key).or_insert(commit);
                }
                self.defense_on_netmap(&netmap).await;
                let defense_cfg = match (self.devices.is_some(), params) {
                    (true, Some(params)) => self.defense_filter_config(&netmap, params).await,
                    _ => None,
                };
                // Feed the new netmap to `PathManager` before applying ops so `initial_endpoint` is ready.
                let path_actions = self.path_on_netmap(&netmap);
                let initial_endpoints = self.path_initial_endpoints(&netmap);
                let uplinks = self.read_uplinks(&netmap).await;
                let edge_forward = self.edge.edge_forward_config();
                let beside = Beside {
                    bootstrap: bootstrap.as_ref(),
                    uplinks: uplinks.as_deref(),
                    initial_endpoints: Some(&initial_endpoints),
                    defense: defense_cfg.as_ref(),
                    edge_forward: edge_forward.as_ref(),
                    mesh_spki_pins: Some(&mesh_spki_pins),
                    gateway_spki_pins: Some(&gateway_spki_pins),
                };
                if let (Some(devices), Some(params)) = (self.devices.as_mut(), params) {
                    #[cfg(feature = "backend-quinn")]
                    if let Some(seed) = self.quic_seed.as_ref() {
                        devices.set_mesh_identity_seed(seed.clone_secret());
                    }
                    let outcome = devices
                        .apply_keeping(&netmap, &self.keys, self.ports, params, snapshot, beside)
                        .await;
                    self.metrics.apply(started, devices.took(), outcome.as_ref().ok());
                    let succeeded = record_apply_outcome(
                        &mut self.hpk0,
                        &mut self.apply_error,
                        &mut self.rebuild_at,
                        self.keys.mesh.public_key(),
                        outcome,
                    );
                    if succeeded && self.edge.mode() != hopak_core::edge::EdgeMode::Off {
                        edge_sync_after_apply(&mut self.edge, devices.host(), &netmap, params).await;
                    }
                }
                self.path_execute(path_actions).await;
            }
            // A newcomer: before its first roster, and while the roster lists it as an invite.
            Err(error @ (NetmapError::NoRoster | NetmapError::NotAMember { .. })) if bootstrap.is_some() => {
                self.netmap = None;
                self.uplinks = None;
                self.netmap_error = matches!(error, NetmapError::NotAMember { .. }).then_some(error);
                if let Some(plan) = bootstrap {
                    self.apply_bootstrap(&plan).await;
                }
            }
            Err(NetmapError::NoRoster) => {
                self.uplinks = None;
                self.retire_failed_join().await;
            }
            Err(error @ NetmapError::NotAMember { .. }) => self.no_member(error).await,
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

    /// A node that is no member, by `error` (DESIGN.md section 12.2): it holds no netmap, its devices are
    /// emptied, and the uplink flags it owns are cleared, while `hpk0` and `hpk-gw0` keep their flags
    /// (section 9.2, rows 118 and 138); then a failed join is retired.
    async fn no_member(&mut self, error: NetmapError) {
        tracing::warn!(error = %chain(&error), "no member: the devices are emptied");
        self.netmap = None;
        self.uplinks = None;
        self.netmap_error = Some(error);
        self.hpk0 = Hpk0::Unknown;
        self.path_stop().await;
        if let Some(devices) = self.devices.as_mut() {
            if let Err(error) = devices.empty().await {
                let text = chain(&error).to_string();
                tracing::warn!(error = text, "devices not emptied; trying again");
                self.apply_error = Some(text);
                self.rebuild_at = self.rebuild_at.min(Instant::now() + RETRY_AFTER_FAILURE);
            }
            // Whether or not the peers went: nothing a node that is no member forwards needs an uplink.
            devices.clear_uplinks().await;
        }
        self.retire_failed_join().await;
    }

    /// The uplinks of the internet exit for `netmap` (DESIGN.md section 9.2, decision-log row 138): none, and
    /// nothing read, unless it lists an exit spoke; then the names given ([`Self::with_uplinks`]), or those
    /// of the default route that the host adapter reads. A read that fails keeps the names of the last one
    /// that succeeded, with the error, for `status`. Before the first success, as after a restart, the
    /// uplinks are not known (`None`): the host then keeps the uplink flags it owns as they are, rather
    /// than clear them as for a host without a default route, and the read is tried again after
    /// [`RETRY_AFTER_FAILURE`]. An agent without devices and without given names knows none. The names
    /// come back for the host state, which keeps them only beside an exit spoke.
    async fn read_uplinks(&mut self, netmap: &Netmap) -> Option<Vec<IfName>> {
        if !hopak_host::netmap_has_any_exits(netmap) {
            self.uplinks = None;
            return Some(Vec::new());
        }
        let scan = match (&self.given_uplinks, self.devices.as_ref()) {
            (Some(given), _) => UplinkScan::given(given_names(&given.borrow())),
            (None, Some(devices)) => match devices.default_route_interfaces().await {
                Ok(names) => UplinkScan::read(names),
                Err(error) => {
                    let text = chain(&error).to_string();
                    let last = self.uplinks.as_ref().and_then(|last| last.error.as_deref());
                    if last != Some(text.as_str()) {
                        tracing::warn!(
                            error = text,
                            "uplinks of the internet exit not read; the last ones stay"
                        );
                    }
                    let scan = UplinkScan::failed(self.uplinks.as_ref(), text);
                    if scan.names.is_none() {
                        // No read has succeeded, as at a start, so the uplinks are not known: soon again.
                        self.rebuild_at = self.rebuild_at.min(Instant::now() + RETRY_AFTER_FAILURE);
                    }
                    scan
                }
            },
            (None, None) => {
                self.uplinks = None;
                return Some(Vec::new());
            }
        };
        let last = self.uplinks.as_ref().and_then(|last| last.names.as_ref());
        if let Some(names) = scan.names.as_ref().filter(|names| last != Some(*names)) {
            let names: Vec<&str> = names.iter().map(IfName::as_str).collect();
            tracing::info!(
                uplinks = names.join(" "),
                from = scan.from.as_str(),
                "uplinks of the internet exit"
            );
        }
        let names = scan.names.clone();
        self.uplinks = Some(scan);
        names
    }

    /// The bootstrap tunnel, while the node has a join file, holds no record of the coordinator host the
    /// token names, its join has not failed and is not over, and the roster in force, if any, lists it as
    /// its invite or a member ([`Bootstrap::wanted`]; DESIGN.md section 3.4, ISSUES #43).
    fn bootstrap(&self) -> Option<Bootstrap> {
        let anchor = self.join_anchor.as_ref()?;
        Bootstrap::wanted_at(
            anchor,
            self.state.as_ref(),
            self.join_failed(),
            self.bootstrap_endpoint_index,
        )
    }

    /// The mesh MTU of the roster in force, if the agent holds one.
    fn roster_mtu(&self) -> Option<u16> {
        self.state
            .as_ref()
            .and_then(TrustState::roster)
            .map(|roster| roster.object().params().mtu())
    }

    /// Whether the join of this run failed.
    fn join_failed(&self) -> bool {
        self.enrolment
            .as_ref()
            .is_some_and(|enrolment| enrolment.phase() == JoinPhase::Failed)
    }

    /// After a failed join, while no netmap governs `hpk0`: the device goes back to the mesh key, without
    /// peers, so that it holds nothing of the invite and stops calling the coordinator host, and the host
    /// loses the tunnel's address, route and filter, as an agent that holds no roster leaves it (DESIGN.md
    /// section 3.4, decision-log row 103). An agent without devices touches nothing; it reports the key in
    /// `status`.
    async fn retire_failed_join(&mut self) {
        if !self.join_failed() {
            return;
        }
        let mtu = join::device_mtu(self.roster_mtu());
        let Some(devices) = self.devices.as_mut() else {
            return;
        };
        self.hpk0 = Hpk0::Unknown;
        #[cfg(feature = "backend-quinn")]
        if let Some(seed) = self.quic_seed.as_ref() {
            devices.set_mesh_identity_seed(seed.clone_secret());
        }
        match devices
            .retire_bootstrap(&self.keys.mesh, self.ports.mesh_port(self.tunnel.backend), mtu)
            .await
        {
            Ok(applied) => {
                let [removed, _] = applied.ops;
                if self.apply_error.take().is_some() || removed != 0 || applied.host_changed {
                    tracing::info!(
                        removed,
                        host = applied.host_changed,
                        "hpk0 brought back to the mesh key, and the tunnel's address, route and filter \
                         taken away, after the failed join"
                    );
                }
            }
            Err(error) => {
                let text = chain(&error).to_string();
                if self.apply_error.as_deref() != Some(text.as_str()) {
                    tracing::warn!(
                        error = text,
                        "hpk0 not brought back after the failed join; trying again"
                    );
                }
                self.apply_error = Some(text);
                self.rebuild_at = self.rebuild_at.min(Instant::now() + RETRY_AFTER_FAILURE);
            }
        }
    }

    /// Records that the join is over ([`JoinProgress::Joined`]) the first time the roster in force lists the
    /// node as a member with its identity key and the node holds the record of the coordinator host that
    /// roster names, or is that host: from then on neither the bootstrap peer nor a member stream uses the
    /// token's key and endpoints of the coordinator host, even when that host's record leaves force later,
    /// as when the owner changes its identity key (ISSUES #43). [`Self::save_join`] writes it.
    fn check_joined(&mut self) {
        let Some((mesh, node)) = self.anchor.as_ref().map(|a| (a.mesh, a.node)) else {
            return;
        };
        // A join that is over or failed stays so.
        if self.join_anchor.as_ref().is_none_or(|join| {
            matches!(
                join.progress,
                JoinProgress::Joined { .. } | JoinProgress::Failed { .. }
            )
        }) {
            return;
        }
        let (identity, mesh_key) = (self.keys.identity.public_key(), self.keys.mesh.public_key());
        let state = self.state.as_ref();
        if !lists_member(state, node, &identity) {
            return;
        }
        let chosen = upstream::choose(state, node, mesh, mesh_key, identity);
        if !matches!(chosen, Upstream::Local | Upstream::Remote(_)) {
            return;
        }
        let now = self.wall();
        if let Some(join) = self.join_anchor.as_mut() {
            join.progress = JoinProgress::Joined { since: now };
            self.join_saved = false;
            tracing::info!(
                %node,
                "the join is over: the token's key of the coordinator host is not used again"
            );
        }
    }

    /// Writes the join file when the join went further than the file says (DESIGN.md section 4.4). A write
    /// that fails is logged and tried again at the next change of state and the next rebuild; until it
    /// succeeds, a restart takes the join up from the step before.
    async fn save_join(&mut self) {
        if self.join_saved {
            return;
        }
        let Some(file) = self.join_anchor.clone() else {
            self.join_saved = true;
            return;
        };
        let dir = self.dir.clone();
        let failed = match tokio::task::spawn_blocking(move || file.store(&dir)).await {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(chain(&error).to_string()),
            Err(error) => Some(chain(&error).to_string()),
        };
        match failed {
            None => self.join_saved = true,
            Some(text) => tracing::error!(error = text, "join file not written; trying again"),
        }
    }

    /// The key `hpk0` holds for the attempt of the join that runs or comes next: the invite's while it
    /// enrols, the mesh key otherwise.
    pub(crate) fn key_in_use(&self) -> KeyInUse {
        match &self.enrolment {
            Some(enrolment) if enrolment.invite().is_some() => enrolment.key(),
            Some(_) | None => KeyInUse::Mesh,
        }
    }

    /// Brings `hpk0` to the bootstrap tunnel `plan` with the key in use. An agent without devices touches
    /// nothing and reports the key in `status`.
    async fn apply_bootstrap(&mut self, plan: &Bootstrap) {
        let invite_keys = self.enrolment.as_ref().and_then(Enrolment::invite);
        let use_invite = self.key_in_use() == KeyInUse::Invite && invite_keys.is_some();
        let key: &WgSecretKey = match (use_invite, invite_keys) {
            (true, Some(keys)) => keys.wg(),
            _ => &self.keys.mesh,
        };
        #[cfg(feature = "backend-quinn")]
        let quic_seed = if let (true, Some(keys)) = (use_invite, invite_keys) {
            Some(hopak_quinn::QuicIdentitySeed::from_bytes(
                keys.quic_seed().expose_bytes(),
            ))
        } else {
            self.quic_seed
                .as_ref()
                .map(hopak_quinn::QuicIdentitySeed::clone_secret)
        };
        let public = key.public_key();
        let Some(devices) = self.devices.as_mut() else {
            return;
        };
        #[cfg(feature = "backend-quinn")]
        if let Some(seed) = quic_seed {
            devices.set_mesh_identity_seed(seed);
        }
        match devices
            .bootstrap(plan, key, self.ports.mesh_port(self.tunnel.backend))
            .await
        {
            Ok(applied) => {
                let held = Hpk0::Bootstrap { key: public };
                let switched = self.hpk0 != held;
                self.hpk0 = held;
                let [mesh_ops, _] = applied.ops;
                // Every apply gives the coordinator host's peer once more, declaratively: one operation
                // alone changed nothing, and is not logged at every rebuild.
                if self.apply_error.take().is_some() || switched || mesh_ops > 1 || applied.host_changed {
                    tracing::info!(
                        mesh_ops,
                        host = applied.host_changed,
                        key = self.key_in_use().as_str(),
                        "hpk0 brought to the bootstrap tunnel"
                    );
                }
            }
            Err(error) => {
                let text = chain(&error).to_string();
                // A failure that repeats is logged once, at its first try.
                if self.apply_error.as_deref() != Some(text.as_str()) {
                    tracing::warn!(
                        error = text,
                        "hpk0 not brought to the bootstrap tunnel; trying again"
                    );
                }
                self.hpk0 = Hpk0::Unknown;
                self.apply_error = Some(text);
                self.rebuild_at = self.rebuild_at.min(Instant::now() + RETRY_AFTER_FAILURE);
            }
        }
    }

    // ----- the local socket -----

    async fn on_call(&mut self, call: LocalCall) {
        let LocalCall { request, reply } = call;
        let started = Instant::now();
        let answer = match request.req {
            Some(Req::Init(init)) => self.init(&init).await,
            Some(Req::Fetch(_)) => self.fetch(),
            Some(Req::SubmitRoster(submit)) => self.submit(submit).await,
            Some(Req::SpokePsk(spoke)) => self.spoke_psk(spoke).await,
            // The preshared key is wiped when the request is dropped, whatever the answer.
            Some(Req::SpokePrepare(prepare)) => self.spoke_prepare(&prepare),
            Some(Req::SpokePending(pending)) => self.spoke_pending(&pending),
            Some(Req::Status(_)) => {
                // The status waits for the coordinator's answer to a `Hello`, so that it shows what the
                // coordinator holds now; `answer_status_waiters` sends it.
                self.wait_for_heads(reply).await;
                return;
            }
            // The token is wiped when the request is dropped, whatever the answer.
            Some(Req::Join(join)) => self.join(join).await,
            Some(Req::DefenseStatus(_)) => self.defense_status_reply(),
            Some(Req::DefenseBans(req)) => self.defense_bans_reply(req),
            Some(Req::DefenseBan(req)) => self.defense_ban_reply(&req).await,
            Some(Req::DefenseUnban(req)) => self.defense_unban_reply(&req).await,
            Some(Req::EdgeStatus(_)) => {
                let now = Instant::now();
                self.edge.handle_status(mono(self.origin, now), now)
            }
            Some(Req::EdgeThreats(req)) => self.edge.handle_threats(&req),
            Some(Req::EdgeClients(req)) => self.edge.handle_clients(mono(self.origin, Instant::now()), &req),
            Some(Req::EdgeExitSelect(req)) => {
                self.edge
                    .handle_exit_select(mono(self.origin, Instant::now()), &req)
                    .await
            }
            Some(Req::EdgeFailMode(req)) => {
                self.edge
                    .handle_fail_mode(mono(self.origin, Instant::now()), &req)
                    .await
            }
            Some(Req::EdgeDnsCmd(req)) => self.edge.handle_dns_cmd(Instant::now(), &req).await,
            Some(Req::EdgeQuarantine(req)) => {
                self.edge
                    .handle_quarantine(mono(self.origin, Instant::now()), &req)
                    .await
            }
            Some(Req::EdgeBypass(req)) => self.edge.handle_bypass(&req).await,
            Some(Req::EdgeFeedsCmd(req)) => self.edge.handle_feeds(&req).await,
            Some(Req::SubmitCrl(submit)) => self.submit_crl(submit).await,
            Some(Req::Rekey(req)) => self.rekey(&req).await,
            None => notice("the agent knows no such request"),
        };
        if self.edge.mode() != hopak_core::edge::EdgeMode::Off {
            self.sync_edge_if_dirty().await;
        }
        self.metrics.since(Step::LocalRequest, started);
        drop(reply.send(answer));
    }

    async fn sync_edge_if_dirty(&mut self) {
        if self.edge.take_netmap_dirty() {
            self.build_and_apply(false).await;
        } else if self.edge.take_host_dirty()
            && let (Some(devices), Some(netmap), Some(state)) =
                (self.devices.as_ref(), self.netmap.as_ref(), self.state.as_ref())
            && let Some(roster) = state.roster()
        {
            let params = self.filter_params(roster.object());
            let outer_ports = edge_outer_ports(params);
            self.edge
                .sync_host_plane(devices.host(), netmap, &outer_ports)
                .await;
        }
    }

    /// Probes authorized Hopak exit peers on `hpk0` (handshake freshness `<= 180 s`) and feeds
    /// liveness into [`crate::edge::EdgeRuntime::observe_hopak_exits`] (`CORE-01`).
    async fn edge_probe_hopak_exits(&mut self, mnow: hopak_core::Mono, now: Instant) {
        if !self.edge.take_hopak_probe_due(now) {
            return;
        }
        let Some(netmap) = self.netmap.as_ref() else {
            return;
        };
        let allowed = netmap.allowed_exits();
        if allowed.is_empty() {
            return;
        }
        let Some(devices) = self.devices.as_mut() else {
            return;
        };
        let Ok(stats) = devices.mesh_stats().await else {
            return;
        };
        let mut health = Vec::with_capacity(allowed.len());
        for &node in allowed {
            let ok = netmap
                .mesh()
                .peer_of(node)
                .and_then(|peer| stats.iter().find(|s| s.key == peer.key()))
                .and_then(|stat| stat.handshake_age)
                .is_some_and(|age| age <= crate::edge::HOPAK_EXIT_HANDSHAKE_MAX_AGE);
            health.push((node, ok, 1_u32));
        }
        self.edge.observe_hopak_exits(mnow, &health).await;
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
            check_signature_key(&authority).map_err(|error| chain(&error).to_string())?;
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
        let (wanted_mesh, wanted_node) = (wanted.mesh, wanted.node);
        match &self.anchor {
            Some(held) if *held == Anchored::of_init(wanted.clone()) => {}
            Some(held) => {
                return notice(&format!(
                    "this agent belongs to mesh {} as node {} already",
                    held.mesh, held.node
                ));
            }
            None => {
                let dir = self.dir.clone();
                let to_store = wanted.clone();
                let stored = tokio::task::spawn_blocking(move || to_store.store(&dir)).await;
                let failed = match stored {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(chain(&error).to_string()),
                    Err(error) => Some(chain(&error).to_string()),
                };
                if let Some(text) = failed {
                    tracing::error!(error = text, "anchor not written");
                    return notice(&format!("the anchor could not be written: {text}"));
                }
                tracing::info!(mesh = %wanted_mesh, node = %wanted_node, "anchor recorded");
                self.anchor = Some(Anchored::of_init(wanted.clone()));
                self.state = Some(TrustState::new(
                    wanted_mesh,
                    Anchor::AuthorityKey {
                        key: wanted.authority,
                    },
                ));
                self.builder =
                    Some(NetmapBuilder::new(wanted_node).with_gateway_backend(self.tunnel.gw_backend));
                self.follow_upstream();
            }
        }
        let now = self.wall();
        let existing_record = self
            .state
            .as_ref()
            .and_then(|state| state.record(wanted_node))
            .map(Verified::to_wire)
            .or_else(|| self.own_record.clone());
        let record = if let Some(signed) = existing_record {
            signed
        } else {
            // No roster gives the node roles yet, so the first record publishes no local endpoints.
            let quic_spki_commit = self.local_quic_spki_commit(self.keys.mesh.public_key());
            let gw_quic_spki_commit = self.local_gw_quic_spki_commit(self.keys.gateway.public_key());
            match record::sign_with_lifecycle(
                &self.keys,
                wanted_mesh,
                wanted_node,
                self.advertised_ports(),
                &[],
                None,
                now,
                Some(now),
                None,
                quic_spki_commit,
                gw_quic_spki_commit,
            ) {
                Ok(signed) => {
                    let signed = signed.into_wire();
                    self.own_record = Some(signed.clone());
                    signed
                }
                Err(error) => return notice(&chain(&error).to_string()),
            }
        };
        wire::LocalReply::from(Reply::InitDone(wire::LocalInitDone {
            identity_pub: self.keys.identity.public_key().to_wire(),
            record: Some(record),
        }))
    }

    /// The signed state: the base of every admin change (section 4.6, step 1).
    fn fetch(&self) -> wire::LocalReply {
        let (mesh_id, node_id, update) = match (&self.state, self.anchor.as_ref()) {
            (Some(state), Some(anchor)) => (
                anchor.mesh.into(),
                anchor.node.into(),
                wire::Update {
                    roster_path: state
                        .rosters_since(Serial::from(0))
                        .map(Verified::to_wire)
                        .collect(),
                    records: state.records().map(Verified::to_wire).collect(),
                    freshness: state.statements().map(Verified::to_wire).collect(),
                    presence: None,
                    server_time: 0,
                    crls: state.crl().map(Verified::to_wire).into_iter().collect(),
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
            return notice("this agent has no mesh yet: run hopak admin init");
        };
        let started = Instant::now();
        let signed: Signed<Roster> = match Signed::from_wire(signed) {
            Ok(signed) => signed,
            Err(error) => return notice(&chain(&error).to_string()),
        };
        let before = (state.serial(), state.hash());
        let applied = state.apply_roster(signed);
        self.metrics.since(Step::Take, started);
        match applied {
            Ok(applied) => {
                let serial = state.serial().map(Serial::get).unwrap_or(0);
                if applied.is_changed() {
                    self.metrics.add(Count::ObjectsTaken, 1);
                    if (state.serial(), state.hash()) != before {
                        let now = self.wall();
                        self.roster_from = Some(RosterFrom {
                            origin: Origin::Admin,
                            at: Some(now),
                        });
                    }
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
                self.refused_by(Origin::Admin, 1);
                let error = chain(&rejection);
                tracing::warn!(from = "admin", kind = "roster", %error, "signed object refused");
                let code = matches!(rejection, RosterRejection::UpgradeRequired { .. })
                    .then_some(NoticeCode::UpgradeRequired);
                wire::LocalReply::from(Reply::Notice(wire::Notice {
                    code: code.map(u32::from).unwrap_or(0),
                    retry_after_s: 0,
                    text: chain(&rejection).to_string(),
                }))
            }
        }
    }

    /// A signed mesh CRL from the admin tool: verified, applied, cached, and propagated.
    async fn submit_crl(&mut self, submit: wire::SubmitCrl) -> wire::LocalReply {
        let Some(signed_wire) = submit.crl else {
            return notice("SubmitCrl holds no CRL");
        };
        if !self.cache.is_accepting() {
            return notice(
                "the cache could not be read: this agent accepts nothing until a restore or a new join",
            );
        }
        let Some(state) = self.state.as_mut() else {
            return notice("this agent has no mesh yet: run hopak admin init");
        };
        let started = Instant::now();
        let signed: Signed<RevocationList> = match Signed::from_wire(signed_wire) {
            Ok(signed) => signed,
            Err(error) => return notice(&chain(&error).to_string()),
        };
        let applied = state.apply_crl(signed);
        self.metrics.since(Step::Take, started);
        match applied {
            Ok(outcome) => {
                let crl_number = state.crl_number().map(hopak_proto::CrlNumber::get).unwrap_or(0);
                if outcome.is_changed() {
                    self.metrics.add(Count::ObjectsTaken, 1);
                    tracing::info!(crl_number, from = "admin", "mesh CRL applied");
                    self.after_change().await;
                    if let Some(error) = &self.cache_error {
                        return wire::LocalReply::from(Reply::Notice(wire::Notice {
                            code: u32::from(NoticeCode::StoreUnwritable),
                            retry_after_s: 0,
                            text: format!(
                                "CRL {crl_number} is applied, but the cache could not be written: {error}"
                            ),
                        }));
                    }
                }
                wire::LocalReply::from(Reply::Ack(wire::Ack {
                    stored: Some(wire::ack::Stored::CrlNumber(crl_number)),
                }))
            }
            Err(rejection) => {
                self.refused_by(Origin::Admin, 1);
                tracing::warn!(error = %chain(&rejection), from = "admin", "CRL refused");
                notice(&chain(&rejection).to_string())
            }
        }
    }

    /// Rotates, stages, or commits this node's `hpk0` mesh WireGuard key on operator request.
    async fn rekey(&mut self, req: &wire::LocalRekey) -> wire::LocalReply {
        if !self.cache.is_accepting() {
            return notice(
                "the cache could not be read: this agent refuses key rotation until cache recovery",
            );
        }
        let Some(node) = self.anchor.as_ref().map(|a| a.node) else {
            return notice("this agent has no mesh yet: run hopak admin init or hopak join");
        };
        let now = self.wall();
        let old_wg_pub = self.keys.mesh.public_key();
        let is_infra = self.state.as_ref().and_then(|s| s.member(node)).is_some_and(|m| {
            let r = m.roles();
            r.contains(Roles::RELAY) || r.contains(Roles::GATEWAY) || r.contains(Roles::COORDINATOR)
        });
        let action_label = match req.mode {
            // 0 = rotate now (generate new mesh.key, persist, re-sign NodeRecord, reconfigure hpk0)
            0 => {
                if is_infra && !req.force {
                    return notice(
                        "this node is a relay, gateway, or coordinator: use `hopak rekey --announce` then \
                         `hopak rekey --commit` for zero-downtime rotation, or pass `--force` to rotate immediately",
                    );
                }
                if let Err(err) = self.rotate_mesh_key_now(now).await {
                    return notice(&format!("rotating mesh.key failed: {err}"));
                }
                "rotated"
            }
            // 1 = announce next_wg_pub (stage next_mesh.key and publish in NodeRecord)
            1 => {
                if let Err(err) = self.stage_next_mesh_key_now().await {
                    return notice(&format!("staging next_mesh.key failed: {err}"));
                }
                "announced"
            }
            // 2 = commit staged next_mesh.key into mesh.key
            2 => {
                let Some(staged) = self.next_mesh_key.take() else {
                    return notice("no staged next_mesh.key to commit; run `hopak rekey --announce` first");
                };
                if let Err(err) = self.install_mesh_key(staged, now).await {
                    return notice(&format!("committing next_mesh.key failed: {err}"));
                }
                "committed"
            }
            other => {
                return notice(&format!("unknown rekey mode {other}"));
            }
        };
        let changed = self.refresh_record();
        if changed {
            self.after_change().await;
        } else {
            self.reconcile(true).await;
        }
        let seq = self
            .state
            .as_ref()
            .and_then(|s| s.record(node))
            .map(|r| r.object().seq().get())
            .unwrap_or(0);
        let key_issued_at = self.mesh_key_issued_at.unwrap_or(now).as_secs();
        let next_wg_pub = self
            .next_mesh_key
            .as_ref()
            .map(|k| Vec::from(k.public_key()))
            .unwrap_or_default();
        wire::LocalReply::from(Reply::Rekey(wire::LocalRekeyReply {
            old_wg_pub: old_wg_pub.into(),
            active_wg_pub: self.keys.mesh.public_key().into(),
            next_wg_pub,
            key_issued_at,
            record_seq: seq,
            action: action_label.to_owned(),
        }))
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
        let (Some(state), Some(me_node)) = (&self.state, self.anchor.as_ref().map(|a| a.node)) else {
            return notice("this agent has no mesh yet: run hopak admin init");
        };
        if let Err(refusal) = state.admit_spoke(me_node, node, &psk, self.wall()) {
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

    /// A device to prepare on this gateway (section 9.1, shape 2; decision-log row 161): its preshared key
    /// is held in memory, bound to its public key, and the answer is the commitment the authority machine
    /// signs. The request wipes the key when it is dropped.
    fn spoke_prepare(&mut self, prepare: &wire::SpokePrepare) -> wire::LocalReply {
        let refusal = |refusal: &crate::error::PrepareRefusal| {
            tracing::warn!(error = %refusal, "device not prepared");
            notice(&refusal.to_string())
        };
        let (Some(state), Some(anchor)) = (&self.state, self.anchor.as_ref()) else {
            return refusal(&crate::error::PrepareRefusal::NoMesh);
        };
        if !self.cache.is_accepting() {
            return refusal(&crate::error::PrepareRefusal::NotAccepting);
        }
        let (name, key, psk) = match prepare::read_prepare(state, anchor.node, prepare) {
            Ok(read) => read,
            Err(error) => return refusal(&error),
        };
        let commit = psk.commit_to_key(anchor.mesh, key);
        let wall = self.wall();
        match self
            .prepared
            .prepare(Instant::now(), wall, name.clone(), key, psk)
        {
            Ok(waits) => {
                tracing::info!(device = %name, key = %key, "device prepared; waiting for its roster entry");
                wire::LocalReply::from(Reply::SpokePrepared(wire::SpokePrepared {
                    psk_commit: commit.into(),
                    expires_in_s: waits.as_secs(),
                }))
            }
            Err(error) => refusal(&error),
        }
    }

    /// The waiting command's look at a prepared device, or its cancellation.
    fn spoke_pending(&mut self, pending: &wire::SpokePending) -> wire::LocalReply {
        let state = |state, node: Option<NodeId>, serial: u64, expires: u64, text: String| {
            wire::LocalReply::from(Reply::SpokePendingState(wire::SpokePendingState {
                state,
                node_id: node.map(u32::from).unwrap_or(0),
                serial,
                expires_in_s: expires,
                text,
            }))
        };
        let key = match prepare::read_pending(pending) {
            Ok(key) => key,
            Err(error) => return notice(&error.to_string()),
        };
        if pending.cancel {
            if let Some(name) = self.prepared.cancel(key) {
                tracing::info!(device = %name, "prepared device cancelled; its preshared key is wiped");
            }
            return state(PENDING_GONE, None, 0, 0, "cancelled".to_owned());
        }
        match self.prepared.look(Instant::now(), key) {
            Look::Waiting { expires_in } => {
                state(PENDING_WAITING, None, 0, expires_in.as_secs(), String::new())
            }
            Look::Installed { node, serial } => {
                state(PENDING_INSTALLED, Some(node), serial.get(), 0, String::new())
            }
            Look::Gone(why) => state(PENDING_GONE, None, 0, 0, why),
        }
    }

    /// Keeps the preshared key of every prepared device whose roster entry the state in force holds, as that
    /// spoke's key: written crash-consistently first, as `spoke_psk` writes one (section 9.1, shape 2). A key
    /// that cannot be written ends that device's wait with the error.
    async fn install_prepared(&mut self) {
        let (Some(state), Some(node)) = (&self.state, self.anchor.as_ref().map(|a| a.node)) else {
            return;
        };
        let wall = self.wall();
        for found in self.prepared.take_matches(state, node, wall) {
            let store = self.psk_store.clone();
            let (node, copy) = (found.node, Psk::from_bytes(found.psk.expose_bytes()));
            let failed = match tokio::task::spawn_blocking(move || store.store(node, &copy)).await {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(chain(&error).to_string()),
                Err(error) => Some(chain(&error).to_string()),
            };
            if let Some(error) = failed {
                tracing::error!(device = %found.name, spoke = %node, %error, "prepared key not stored");
                self.prepared.fail(
                    found.key,
                    format!("its preshared key could not be written: {error}"),
                );
                continue;
            }
            tracing::info!(device = %found.name, spoke = %node, "prepared device's key stored");
            self.psks.insert(node, found.psk);
        }
    }

    async fn status(&mut self) -> wire::LocalReply {
        // The time this status took shows in the next one.
        let started = Instant::now();
        let snapshots = match self.devices.as_mut() {
            Some(devices) => Some(devices.snapshots().await),
            None => None,
        };
        if let Some(snaps) = &snapshots {
            for (device, outcome) in snaps {
                if let Ok(stats) = outcome {
                    let port = match device {
                        DeviceId::Mesh => self.active_mesh_port(),
                        DeviceId::Gateway => self.ports.gateway_port(self.tunnel.gw_backend),
                    };
                    self.defense_observe_stats(*device, port, stats).await;
                }
            }
        }
        let view = status::View {
            keys: &self.keys,
            mesh_key_issued_at: self.mesh_key_issued_at,
            next_mesh_key: self.next_mesh_key.as_ref().map(WgSecretKey::public_key),
            ports: self.ports,
            me: self.anchor.as_ref().map(|anchor| (anchor.mesh, anchor.node)),
            enrolment: self.enrolment.as_ref().map(Enrolment::view),
            bootstrap: self.bootstrap().map(|plan| (plan, self.key_in_use())),
            state: self.state.as_ref(),
            netmap: self.netmap.as_deref(),
            netmap_error: self.netmap_error.as_ref(),
            apply_error: self.apply_error.as_deref(),
            cache: &self.cache,
            cache_file: self.cache_file,
            cache_error: self.cache_error.as_deref(),
            psks: &self.psks,
            prepared: self.prepared.view(Instant::now()),
            coordinator: self.coord_view(),
            snapshots: snapshots.as_ref(),
            forwarding: status::ForwardingView {
                host: self.devices.as_ref().map(Devices::forwarding),
                last_reset_at: self.resets.last_at(),
            },
            exit: status::ExitView {
                uplinks: self.uplinks.as_ref(),
                host: self.devices.as_ref().map(Devices::uplinks),
            },
            refused: self.refused,
            refused_from: self.refused_from,
            cache_refused: match &self.cache {
                CacheStatus::Restored { refused, .. } => u64::try_from(*refused).unwrap_or(u64::MAX),
                CacheStatus::Absent | CacheStatus::Unreadable { .. } => 0,
            },
            roster_from: self.roster_from,
            gossip: self.gossip_view(),
            paths: self.paths_view(),
            next_expiry: self.next_expiry,
            now: self.wall(),
            metrics: &self.metrics,
            dns: self.dns_view(),
            tunnel: &self.tunnel,
            tcp_fallback: self.devices.as_ref().and_then(Devices::tcp_fallback_view),
            posture: self
                .devices
                .as_ref()
                .map(Devices::posture_view)
                .unwrap_or_default(),
            defense: self.defense_view(),
            edge: (self.edge.mode() != hopak_core::edge::EdgeMode::Off).then(|| {
                let now_inst = Instant::now();
                self.edge.status_json(mono(self.origin, now_inst), now_inst)
            }),
        };
        let json = status::render(&view).to_string();
        self.metrics.since(Step::Status, started);
        wire::LocalReply::from(Reply::Status(wire::LocalStatusReply { json }))
    }
}

impl<C: Connector, P: PeerNet, D: PinDriver, F: DefenseBackend> Agent<C, P, D, F> {
    /// Builds [`FilterParams`] for `inet hopak` from `roster` and this node's active backend ports.
    fn filter_params(&self, roster: &Roster) -> FilterParams {
        let wg_port = if self.tunnel.protocols.supports(BackendKind::Kernel) {
            self.ports.wg
        } else {
            0
        };
        let mut base = FilterParams::new(roster.params(), wg_port);
        if self.tunnel.protocols.supports_quinn() {
            base = base.with_quic_port(self.ports.quic);
        }
        if self.tunnel.gw_backend == BackendKind::Kernel
            && self.tunnel.protocols.supports(BackendKind::Kernel)
        {
            base = base.with_gw_wg_port(self.ports.gw);
        } else if self.tunnel.gw_backend == BackendKind::Quinn && self.tunnel.protocols.supports_quinn() {
            base = base.with_gw_quic_port(self.ports.gw_quic);
        }
        base
    }

    /// What `status` shows of the coordinator: the stream of this host's agent socket, the TCP control
    /// stream, or why there is none.
    fn coord_view(&self) -> status::CoordView<'_> {
        let mut view = status::CoordView {
            socket: &self.coord.path,
            transport: self.upstream.transport(),
            address: None,
            host: self.upstream.host(),
            connected_at: None,
            roster_serial: None,
            heads_at: None,
            server_time: None,
            reason: None,
            error: None,
            notice: None,
            listener: None,
        };
        match &self.upstream {
            Upstream::Local => {
                view.address = Some(self.coord.path.display().to_string());
                view.connected_at = self.coord.link.as_ref().and(self.coord.connected_at);
                view.roster_serial = self.coord.heads.as_ref().map(|heads| heads.roster_serial);
                view.heads_at = self.coord.heads_at;
                view.error = self.coord.last_error.as_deref();
                view.notice = self.coord.last_notice.as_deref();
                view.listener = Some(self.handover.to_string());
            }
            Upstream::Joining { .. } => {
                if let Some(target) = self.control.target() {
                    view.address = Some(target.target.destination().to_string());
                }
                view.connected_at = self.control.connected_at();
                view.roster_serial = self.control.server_serial().map(Serial::get);
                view.server_time = self.control.last_server_time();
                view.error = self.control.last_error();
                view.notice = self.control.last_notice();
            }
            Upstream::Remote(remote) => {
                view.address = Some(remote.target.destination().to_string());
                view.connected_at = self.control.connected_at();
                // The client's belief, kept from the server's heads and what went either way since; the
                // stream asks for no second `Hello` (decision-log row 102).
                view.roster_serial = self.control.server_serial().map(Serial::get);
                view.server_time = self.control.last_server_time();
                view.error = self.control.last_error();
                view.notice = self.control.last_notice();
            }
            Upstream::NoRoster | Upstream::NotAMember | Upstream::Unnamed | Upstream::NoRecord { .. } => {
                view.reason = Some(self.upstream.to_string());
            }
        }
        view
    }
}

/// Constructs the default [`DefenseRuntime`] and wires any `hopak-quinn` telemetry channel and
/// pre-GMAC `FastDropCache` handed off by `devices`.
fn init_defense(devices: &mut Option<Devices>, now: Instant) -> DefenseRuntime<NoopDefenseBackend> {
    #[cfg(feature = "backend-quinn")]
    {
        let mut defense = DefenseRuntime::new(
            DefenseSettings::default(),
            NoopDefenseBackend,
            Mono::ZERO,
            now,
            devices.is_some(),
        );
        if let Some(dev) = devices.as_mut()
            && let Some((tx, rx, cache)) = dev.take_quinn_defense()
        {
            defense.attach_quinn(tx, rx, cache);
        }
        defense
    }
    #[cfg(not(feature = "backend-quinn"))]
    {
        DefenseRuntime::new(
            DefenseSettings::default(),
            NoopDefenseBackend,
            Mono::ZERO,
            now,
            devices.is_some(),
        )
    }
}

/// The uplinks a caller gave ([`Agent::with_uplinks`]) as interface names the internet exit takes, in
/// rising order and without duplicates. A name that is none is left out, with a warning.
fn given_names(given: &[String]) -> Vec<IfName> {
    let mut names: Vec<IfName> = given
        .iter()
        .filter_map(|name| match IfName::new(name) {
            Ok(name) => Some(name),
            Err(error) => {
                tracing::warn!(
                    name = ?name,
                    %error,
                    "a given uplink is no interface name the internet exit takes: left out"
                );
                None
            }
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// The next message of the coordinator's stream, or never when there is none.
async fn next_msg(link: &mut Option<CoordLink>) -> Result<Msg, LinkError> {
    match link {
        Some(link) => link.next().await,
        None => std::future::pending().await,
    }
}

/// Wakes when a caller-supplied `hpk0` interface index changes, or pends forever when none is given.
async fn next_ifindex(rx: &mut Option<watch::Receiver<Option<u32>>>) {
    match rx {
        Some(receiver) => {
            if receiver.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// The state rebuilt from the cache that was read under `anchor`, and how the cache stood (DESIGN.md
/// section 4.4): every stored object is verified again, and a node whose cache cannot be read accepts
/// nothing.
fn restore(anchor: Option<&Anchored>, loaded: Loaded) -> (Option<TrustState>, CacheStatus) {
    match anchor {
        None => (None, CacheStatus::Absent),
        Some(anchor) => {
            let trust = anchor.trust.clone();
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
    }
}

/// Whether the roster in force of `state` lists `node` as a member with the identity key `identity`: what
/// ends a join (DESIGN.md section 3.4).
fn lists_member(state: Option<&TrustState>, node: NodeId, identity: &SigPublicKey) -> bool {
    state
        .and_then(|state| state.member(node))
        .is_some_and(|member| member.identity_key() == *identity)
}

/// Applies a record the node signed itself; `true` when the state changed.
fn take_own_record(state: &mut TrustState, node: NodeId, signed: Signed<NodeRecord>) -> bool {
    match state.apply_record(signed) {
        Ok(applied) => {
            tracing::info!(%node, "own node record signed");
            applied.is_changed()
        }
        Err(rejection) => {
            tracing::error!(error = %chain(&rejection), "own node record refused");
            false
        }
    }
}

/// Logs a refused object of `kind` from `origin`: at WARN, or at DEBUG for a peer's session that has logged
/// one already (`loud` false).
fn log_refusal(origin: Origin, kind: &'static str, error: &dyn std::fmt::Display, loud: bool) {
    let from = origin.source();
    match (origin, loud) {
        (Origin::Peer { node }, true) => {
            tracing::warn!(from, peer = %node, kind, %error, "signed object refused");
        }
        (Origin::Peer { node }, false) => {
            tracing::debug!(from, peer = %node, kind, %error, "signed object refused");
        }
        (Origin::Admin | Origin::Coordinator { .. } | Origin::Cache, _) => {
            tracing::warn!(from, kind, %error, "signed object refused");
        }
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

/// A pause of up to `max`, placed by `random`, so that reconnects do not fall into step.
fn jitter(random: &Random, max: Duration) -> Duration {
    let mut bytes = [0_u8; 2];
    if random.fill(&mut bytes, "jitter").is_err() {
        return Duration::ZERO;
    }
    let max_ms = u64::try_from(max.as_millis()).unwrap_or(u64::MAX);
    let ms = max_ms.saturating_mul(u64::from(u16::from_be_bytes(bytes))) / u64::from(u16::MAX);
    Duration::from_millis(ms)
}

/// The monotonic instant at which the wall clock, which reads `now`, reads `at`, a little after, so that the
/// netmap built then is built at `at` or later; at least a second and at most [`REBUILD_INTERVAL`] from now,
/// so that an expiry in the past cannot make the loop spin. The clock reads whole seconds and rounds down,
/// so the whole difference is waited. The wall clock can jump; the netmap is rebuilt every 60 s whatever it
/// does.
fn instant_at(at: WallTime, now: WallTime) -> Instant {
    let wait = Duration::from_secs(at.secs_since(now).unwrap_or(0)).saturating_add(Duration::from_millis(10));
    Instant::now() + wait.clamp(MIN_WAKE, REBUILD_INTERVAL)
}

async fn edge_prepare_netmap(edge: &mut crate::edge::EdgeRuntime, origin: Instant, netmap: &mut Netmap) {
    let mnow = mono(origin, Instant::now());
    edge.sync_authorized_exits(mnow, netmap.allowed_exits()).await;
    let _changed = netmap.set_active_exit(edge.active_hopak_exit(), edge.tunnel_ipv6());
    let _clear = edge.take_netmap_dirty();
}

async fn edge_sync_after_apply(
    edge: &mut crate::edge::EdgeRuntime,
    host: &hopak_host::LinuxHost,
    netmap: &Netmap,
    params: FilterParams,
) {
    let outer_ports = edge_outer_ports(params);
    edge.sync_host_plane(host, netmap, &outer_ports).await;
    let plan = netmap.address_plan();
    edge.start_workers(
        hopak_core::IpNet::from(plan.mesh4()),
        hopak_core::IpNet::from(plan.ula().prefix()),
    );
    let _clear = edge.take_host_dirty();
}

/// Collects verified peer `QuicSpkiCommit` pins from `TrustState` for active `hpk0` mesh peers
/// (`NodeRecord`) and `hpk-gw0` gateway spokes (`Roster::spokes`) (`CRYPTO-02`).
fn collect_spki_pins(
    state: &TrustState,
    netmap: &Netmap,
) -> (
    BTreeMap<WgPublicKey, QuicSpkiCommit>,
    BTreeMap<WgPublicKey, QuicSpkiCommit>,
) {
    let mut mesh_pins = BTreeMap::new();
    for verified in state.records() {
        let rec = verified.object();
        if let Some(commit) = rec.quic_spki_commit() {
            let wg_key = rec.wg_key();
            if netmap.mesh().peer(&wg_key).is_some() {
                mesh_pins.insert(wg_key, commit);
            }
        }
    }
    if let Some(roster) = state.roster() {
        for invite in roster.object().invites() {
            if let Some(commit) = invite.quic_spki_commit() {
                let wg_key = invite.wg_key();
                if netmap.mesh().peer(&wg_key).is_some() {
                    mesh_pins.insert(wg_key, commit);
                }
            }
        }
    }
    let mut gateway_pins = BTreeMap::new();
    if let (Some(roster), Some(gw_spec)) = (state.roster(), netmap.gateway()) {
        for spoke in roster.object().spokes() {
            if let Some(commit) = spoke.quic_spki_commit() {
                let wg_key = spoke.wg_key();
                if gw_spec.peer(&wg_key).is_some() {
                    gateway_pins.insert(wg_key, commit);
                }
            }
        }
    }
    (mesh_pins, gateway_pins)
}

/// Records the result of `Devices::apply_keeping`, returning `true` when the apply succeeded.
fn record_apply_outcome(
    hpk0: &mut Hpk0,
    apply_error: &mut Option<String>,
    rebuild_at: &mut Instant,
    mesh_key: WgPublicKey,
    outcome: Result<crate::devices::Applied, crate::error::DeviceError>,
) -> bool {
    match outcome {
        Ok(applied) => {
            *hpk0 = Hpk0::Netmap { key: mesh_key };
            if apply_error.take().is_some() || applied.ops != [0, 0] || applied.host_changed {
                tracing::info!(
                    mesh_ops = applied.ops[0],
                    gateway_ops = applied.ops[1],
                    host = applied.host_changed,
                    "devices brought to the netmap"
                );
            }
            true
        }
        Err(error) => {
            let text = chain(&error).to_string();
            tracing::warn!(error = text, "devices not brought to the netmap; trying again");
            *hpk0 = Hpk0::Unknown;
            *apply_error = Some(text);
            *rebuild_at = (*rebuild_at).min(Instant::now() + RETRY_AFTER_FAILURE);
            false
        }
    }
}

/// Initializes the default [`PathDriver`] seeded from `random`.
fn init_path_driver(random: &Random, wall: &WallClock, active: bool) -> PathDriver<NoopPinDriver> {
    let mut seed_bytes = [0_u8; Seed::LEN];
    let _ignored = random.fill(&mut seed_bytes, "path manager seed");
    PathDriver::new(
        &Seed::from_bytes(seed_bytes),
        Mono::ZERO,
        wall.now().as_secs(),
        NoopPinDriver,
        active,
    )
}

/// Collects active outer tunnel UDP ports from [`FilterParams`] for `table inet hopak-edge`.
fn edge_outer_ports(params: FilterParams) -> Vec<u16> {
    let mut ports = Vec::with_capacity(4);
    for p in [
        Some(params.wg_port()),
        params.quic_port(),
        params.gw_wg_port(),
        params.gw_quic_port(),
    ]
    .into_iter()
    .flatten()
    {
        if p != 0 && !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A source that gives `byte` in every position.
    fn constant(byte: u8) -> Random {
        Random::from_fn(move |bytes| bytes.fill(byte))
    }

    #[test]
    fn the_agent_takes_its_keys_and_its_jitter_from_the_source_it_is_given() {
        let dir = tempfile::tempdir().unwrap();
        let files = AgentFiles::load_with(StateDir::new(dir.path()), &constant(0x33)).unwrap();
        let expect = hopak_trust::IdentitySecretKey::from_bytes(&[0x33; 32]).public_key();
        assert_eq!(files.keys.identity.public_key(), expect);
        let config = AgentConfig {
            state_dir: dir.path().to_owned(),
            coord_socket: dir.path().join("coord-agent.sock"),
            ports: Ports::default(),
        };
        let agent = Agent::new(files, &config, None).with_random(constant(0xFF));
        let max = Duration::from_millis(1000);
        // The whole range at the top of the source's values, nothing at the bottom.
        assert_eq!(jitter(&agent.random, max), max);
        assert_eq!(jitter(&constant(0), max), Duration::ZERO);
        assert!(jitter(&Random::system(), max) <= max);
        // A restart reads the keys back and draws nothing.
        drop(agent);
        let again = AgentFiles::load_with(StateDir::new(dir.path()), &constant(0x44)).unwrap();
        assert_eq!(again.keys.identity.public_key(), expect);
    }

    mod netns {
        //! The agent on real devices inside a scratch user and network namespace (DESIGN.md section 9.2,
        //! decision-log row 138): the uplink of an internet exit read from the default route, its flag set
        //! and recorded, and cleared once the node is no member. Ignored by default; run, as the namespace
        //! tests of [`crate::devices`], by `bin/hopakd/netns-test.sh`, which needs no root. Every key is
        //! test data that configures a device inside that namespace alone.

        use hopak_host::Nft;
        use serde_json::{Value, json};

        use super::*;
        use crate::devices::tests::netns::{scratch_namespace, sh};
        use crate::devices::tests::{hub_state_with_a_spoke, phone_psk};
        use crate::upstream::tests::{T0, authority, mesh, node, roster};

        /// A sysctl's value in this namespace, by its path under `/proc/sys`.
        fn sysctl(path: &str) -> String {
            std::fs::read_to_string(format!("/proc/sys/{path}"))
                .unwrap()
                .trim()
                .to_owned()
        }

        /// The agent's status document.
        async fn status<C: Connector, P: PeerNet>(agent: &mut Agent<C, P>) -> Value {
            let Some(Reply::Status(status)) = agent.status().await.reply else {
                panic!("a status");
            };
            serde_json::from_str(&status.json).unwrap()
        }

        /// A hub whose roster grants its spoke the exit: once it holds the spoke's key, it reads the uplink
        /// from the default route, sets the flag it found off and records it, and `status` shows it; a
        /// roster that leaves the hub out clears the flag and removes the exit table, and the flags of
        /// `hpk0` and `hpk-gw0` stay on.
        #[test]
        #[ignore = "changes a network namespace: run by bin/hopakd/netns-test.sh"]
        fn an_exit_hub_reads_its_uplink_owns_its_flag_and_clears_it_once_no_member() {
            scratch_namespace();
            // A user namespace inherits the host's IPv4 flags, which may be on: start from a host that does
            // not forward, then make the uplink, which takes the `default` flags, and its default route.
            std::fs::write("/proc/sys/net/ipv4/conf/all/forwarding", "0").unwrap();
            sh(&["ip", "link", "add", "up0", "type", "veth", "peer", "name", "up1"]);
            sh(&["ip", "link", "set", "up1", "up"]);
            sh(&["ip", "link", "set", "up0", "up"]);
            sh(&["ip", "address", "add", "192.0.2.1/24", "dev", "up0"]);
            sh(&[
                "ip",
                "route",
                "add",
                "default",
                "via",
                "192.0.2.254",
                "dev",
                "up0",
            ]);
            let uplink = "net/ipv4/conf/up0/forwarding";
            assert_eq!(sysctl(uplink), "0");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let scratch = tempfile::tempdir().unwrap();
                let dir = StateDir::new(scratch.path());
                dir.ensure().unwrap();
                // The identity of node 1 in the fixtures, so that the hub's own record verifies.
                std::fs::write(dir.identity_key(), [0xB1; 32]).unwrap();
                let anchor = LocalAnchor {
                    mesh: mesh(),
                    node: node(1),
                    authority: authority().public_key(),
                };
                anchor.store(&dir).unwrap();
                let trust = hub_state_with_a_spoke(true);
                cache::write(&dir, &cache::encode(&trust.save()).unwrap()).unwrap();
                let files = AgentFiles::load_with(dir.clone(), &constant(0x11)).unwrap();
                let config = AgentConfig {
                    state_dir: scratch.path().to_owned(),
                    coord_socket: scratch.path().join("no-coordinator.sock"),
                    ports: Ports::default(),
                };
                let devices = Devices::open(Nft::default(), &dir).unwrap();
                let connector = TcpConnector::default();
                let mode = PeerMode::Devices;
                let mut agent =
                    Agent::with_parts(files, &config, Some(devices), connector, KernelPeers, mode)
                        .with_wall_clock(WallClock::from_fn(|| WallTime::from(T0 + 100)));
                agent.reconcile(true).await;
                let exit = status(&mut agent).await["exit"].clone();
                assert_eq!(exit["spokes"], json!([]), "the spoke's key is not held: {exit}");
                assert_eq!(exit["uplinks"], Value::Null, "nothing is read: {exit}");
                assert_eq!(sysctl(uplink), "0");

                let spoke = wire::SpokePsk {
                    node_id: 20,
                    psk: phone_psk().expose_bytes().to_vec(),
                };
                let reply = agent.spoke_psk(spoke).await;
                assert!(matches!(reply.reply, Some(Reply::Ack(_))), "{reply:?}");
                assert_eq!(sysctl(uplink), "1");
                let exit = status(&mut agent).await["exit"].clone();
                assert_eq!(exit["spokes"][0]["node_id"], 20, "{exit}");
                assert_eq!(exit["uplinks"], json!(["up0"]), "{exit}");
                assert_eq!(exit["uplinks_from"], "read", "{exit}");
                assert_eq!(exit["uplinks_error"], Value::Null, "{exit}");
                assert_eq!(exit["flags"]["owned"], json!(["up0"]), "{exit}");
                assert_eq!(exit["flags"]["found_on"], json!([]), "{exit}");
                assert_eq!(exit["flags"]["faults"], json!([]), "{exit}");
                assert_eq!(exit["flags"]["exit_table"], true, "{exit}");
                let record = std::fs::read_to_string(scratch.path().join("uplink-forwarding")).unwrap();
                assert!(record.lines().any(|line| line.starts_with("up0 ")), "{record}");

                // A roster without the hub: no member, so the uplink's flag goes with the exit table.
                let without = authority().sign(&roster(3, &[(3, Roles::NONE, &[])]));
                agent.state.as_mut().unwrap().apply_roster(without).unwrap();
                agent.reconcile(false).await;
                assert_eq!(sysctl(uplink), "0");
                let status = status(&mut agent).await;
                assert!(status["netmap"]["error"].is_string(), "{status}");
                let exit = &status["exit"];
                assert_eq!(exit["uplinks"], Value::Null, "{exit}");
                assert_eq!(exit["flags"]["owned"], json!([]), "{exit}");
                assert_eq!(exit["flags"]["exit_table"], false, "{exit}");
                assert!(!sh(&["nft", "list", "tables"]).contains("hopak-exit"));
                for own in [
                    "net/ipv4/conf/hpk0/forwarding",
                    "net/ipv4/conf/hpk-gw0/forwarding",
                ] {
                    assert_eq!(sysctl(own), "1", "{own}");
                }
            });
        }
    }
}
