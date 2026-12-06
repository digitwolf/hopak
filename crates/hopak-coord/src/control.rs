//! The TCP control stream: the coordinator's end of a member's or a newcomer's session (DESIGN.md sections
//! 4.2, 4.3 and 13.3).
//!
//! The listener is the one the agent on the coordinator host hands over ([`crate::handover`]); [`accept`]
//! serves it, one task per session, within the budgets of [`ControlLimits`] (see Limits below). Each
//! session is [`serve`], which takes any byte stream and the peer's address. That function is the seam for
//! a simulation of the whole join: it reads no clock but the store's ([`StoreService::now`], the
//! [`Clock`](crate::Clock) given to [`StoreService::new`]), draws its nonces from [`Nonces`], and waits only
//! on tokio's timers, so a test drives it over `tokio::io::duplex` with made-up peer addresses, chosen
//! nonces, a clock of its own and paused time.
//!
//! # The handshake
//!
//! ```text
//! client: Hello{cap, mesh_id, node_id, heads, nonce_c}
//! server: Challenge{nonce_s, server_time, heads}
//! client: Auth{sig over (coordinator node_id, client node_id, nonce_s, nonce_c, binding)}
//! server: Update{...}, at least one, then on every change
//! ```
//!
//! [`admit`] judges the `Hello` against the state in force at the store's clock: the mesh is the
//! coordinator's; the TCP source is the app IPv6 address of the node the `Hello` names (an IPv4-mapped
//! address is not); and the node is a member in force or an open invite. A member signs with its identity
//! key, over the binding of the coordinator host's mesh key and the member's mesh key from its record. An
//! invite signs with its credential key, over the binding of the coordinator host's mesh key and the
//! invite's WireGuard key. The coordinator host is the member with the coordinator role, and its mesh key
//! comes from its record. Anything else is answered with a `Notice` and the stream is closed.
//!
//! The `Challenge` carries 32 fresh bytes, so an `Auth` made for another session does not verify, and the
//! next frame must be that `Auth`; [`HelloAuth::verify`] checks it before anything else is read. The whole
//! handshake has [`ControlLimits::handshake`].
//!
//! # The two forms
//!
//! - **Member.** The server sends `Update` with what the client lacks, the presence list and its time; it
//!   takes `Update`, `PublishRecord`, `SubmitRoster`, `Ping` and `Pong`.
//! - **Enrolment.** The server sends `Update` with rosters only; it takes `Enrol`, `Ping` and `Pong`.
//!
//! After a valid `Auth` the server sends at least one `Update`, empty if the client lacks nothing, then the
//! difference on every change of the latest-wins slot (section 4.3, decision-log row 102). A member is sent
//! the nodes with a live established member stream whenever that list changes; a member session ends when a
//! roster in force no longer lists the node with the identity key it authenticated with.
//!
//! An enrolment stream is sent rosters alone (rows 103 and 106): from the earliest roster the store holds
//! that lists its invite with its credential key, then every later one, and later ones as they arrive. It is
//! never sent a record, a statement or a presence list. Of what it sends, only `Enrol`, `Ping` and `Pong`
//! are taken; the rest is counted and skipped and nothing of it is stored. Its `Enrol` is judged by the store
//! ([`Store::enrol`](crate::Store::enrol)). It ends when a roster in force no longer lists the invite with
//! that credential key.
//!
//! One node has one established stream: a new one that authenticates ends the one before
//! ([`ControlEnd::Replaced`]), so a stream the peer lost track of does not hold a slot for the idle limit.
//!
//! # Limits
//!
//! The frame limits of `hopak-proto` (section 4.2); [`ControlLimits::handshake`] 10 s for the handshake,
//! [`ControlLimits::idle`] 165 s without a byte, three missed pings, and [`ControlLimits::write`] 10 s for a
//! frame the client does not take. Nothing a client sends ends the daemon (section 12.4).
//!
//! Streams in their handshake and established streams have budgets of their own, so that connections
//! which never authenticate cannot take the place of members:
//!
//! - [`ControlLimits::handshakes`], 64, streams in their handshake at once, and
//!   [`ControlLimits::handshakes_per_source`], 2, from one source address. WireGuard lets a member or an
//!   invite send from its own app address only, so one of them holds at most two of these slots. A local
//!   process on the coordinator host can connect from every IPv6 address of the host, two slots each: the
//!   64 hold against it while the host has fewer than 32 addresses.
//! - [`ControlLimits::streams`], 128, established streams, one per node. A stream of a node that holds one
//!   already is taken at the limit too: it ends the one before.
//!
//! A stream over a budget is told `Notice{overload, retry 1 s}` and closed ([`ControlEnd::Overloaded`]).
//!
//! # Refusals and a store that does not answer
//!
//! An object the rules refuse is counted, answered as the message asks, and logged with the node: the first
//! of a session at WARN, the rest at DEBUG. No audit row is written for it, because a control stream is no
//! trusted writer and a row per refusal would let a member fill the disk (ISSUES #28). A session that has
//! [`ControlLimits::refusals`], 16, objects refused is told so in a `Notice` and closed
//! ([`ControlEnd::Refusals`]): the objects after them are not judged.
//!
//! A request the store does not answer is told in a `Notice`, and the objects of an `Update` after it are
//! not judged. If the store was busy, did not answer in time or has stopped, the session ends
//! ([`ControlEnd::StoreUnavailable`]): the client counted what it sent as held by the server, so only a new
//! session, which reconciles from the server's heads, sends it again (section 4.3). If the store cannot be
//! written, a member's session goes on, because a member sent away would come back at once, its back-off
//! reset by the first `Update`, and meet the same store. An enrolment stream ends either way: its client
//! sends one `Enrol` per session.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hopak_proto::frame::{FrameDecoder, decode_envelope};
use hopak_proto::wire::envelope::Msg;
use hopak_proto::wire::{self, Envelope};
use hopak_proto::{MeshId, NodeId, NoticeCode, Roles, SigPublicKey, WallTime, WgPublicKey};
use hopak_trust::{ChannelBinding, EnrolRejection, HelloAuth, HelloNonce, Signature, TrustState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::error::{Refusal, ServiceError, SessionError, chain};
use crate::listen::SHUTDOWN_GRACE;
use crate::metrics::SessionKind;
use crate::service::StoreService;
use crate::session::{self, notice, service_notice};
use crate::snapshot::{Held, Snapshot};
use crate::store::{EnrolVerdict, FreshnessVerdict, Origin, RecordVerdict, RosterVerdict};

/// How many established control streams the coordinator serves at once, one per node. It is above the 64
/// peers of the iOS engine (DESIGN.md section 11.2), so every member of a mesh that size holds a stream,
/// with room for newcomers.
pub const MAX_CONTROL_SESSIONS: usize = 128;

/// How many control streams may be in their handshake at once.
pub const MAX_HANDSHAKES: usize = 64;

/// How many control streams one source address may have in their handshake at once.
pub const MAX_HANDSHAKES_PER_SOURCE: usize = 2;

/// How many refused objects a control stream may send before it is closed. An honest client meets a refusal
/// when it holds records the server's newer roster no longer takes; it sends each once per session.
pub const MAX_REFUSALS: u32 = 16;

/// The pause after a failed `accept`, such as one for want of descriptors, so the loop does not spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// How long a control stream waits, and how many streams and refusals the coordinator takes (DESIGN.md
/// section 4.2, the [module documentation](self)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlLimits {
    /// From the connection to a valid `Auth`: the client's own handshake time-out (decision-log row 102).
    pub handshake: Duration,
    /// A client that sends nothing for this long is disconnected: three missed pings.
    pub idle: Duration,
    /// A client that takes no frame for this long is disconnected.
    pub write: Duration,
    /// Established streams at once, one per node.
    pub streams: usize,
    /// Streams in their handshake at once.
    pub handshakes: usize,
    /// Streams in their handshake at once from one source address.
    pub handshakes_per_source: usize,
    /// Refused objects after which a stream is closed.
    pub refusals: u32,
}

impl Default for ControlLimits {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(10),
            idle: Duration::from_secs(3 * 55),
            write: Duration::from_secs(10),
            streams: MAX_CONTROL_SESSIONS,
            handshakes: MAX_HANDSHAKES,
            handshakes_per_source: MAX_HANDSHAKES_PER_SOURCE,
            refusals: MAX_REFUSALS,
        }
    }
}

/// The control streams still in their handshake, in all and by source address (DESIGN.md section 4.2).
/// Every clone is the same count.
#[derive(Debug, Clone, Default)]
pub struct Handshakes {
    inner: Arc<Mutex<Handshaking>>,
}

/// The streams in their handshake.
#[derive(Debug, Default)]
struct Handshaking {
    total: usize,
    by_source: BTreeMap<IpAddr, usize>,
}

impl Handshakes {
    /// A count without streams.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many streams are in their handshake.
    pub fn in_progress(&self) -> usize {
        self.inner.lock().map_or(0, |counts| counts.total)
    }

    /// A slot for a stream from `source` in its handshake, unless the stream would go over `limits`.
    fn enter(&self, source: IpAddr, limits: &ControlLimits) -> Option<HandshakeSlot> {
        let mut counts = self.inner.lock().ok()?;
        let from_source = counts.by_source.get(&source).copied().unwrap_or(0);
        if counts.total >= limits.handshakes || from_source >= limits.handshakes_per_source {
            return None;
        }
        counts.total = counts.total.saturating_add(1);
        counts.by_source.insert(source, from_source.saturating_add(1));
        Some(HandshakeSlot {
            handshakes: self.clone(),
            source,
        })
    }
}

/// The place of one stream in its handshake; dropping it, once the stream is established or has ended,
/// frees the place.
#[derive(Debug)]
struct HandshakeSlot {
    handshakes: Handshakes,
    source: IpAddr,
}

impl Drop for HandshakeSlot {
    fn drop(&mut self) {
        // A poisoned lock follows a panic, which aborts a release build: nothing is left to count.
        if let Ok(mut counts) = self.handshakes.inner.lock() {
            counts.total = counts.total.saturating_sub(1);
            if let Some(count) = counts.by_source.get_mut(&self.source) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    counts.by_source.remove(&self.source);
                }
            }
        }
    }
}

/// The source of the server's nonces: 32 fresh bytes for each `Challenge` (DESIGN.md section 4.2).
///
/// [`Nonces::system`] draws them from the operating system. A test or a simulation passes its own with
/// [`Nonces::from_fn`]; it must give a different nonce to every session, or an `Auth` could be replayed.
#[derive(Clone)]
pub struct Nonces(Arc<dyn Fn() -> Result<HelloNonce, getrandom::Error> + Send + Sync>);

impl Nonces {
    /// Nonces from the operating system's random source.
    pub fn system() -> Self {
        Self(Arc::new(|| {
            let mut bytes = [0_u8; HelloNonce::LEN];
            getrandom::fill(&mut bytes)?;
            Ok(HelloNonce::from_bytes(bytes))
        }))
    }

    /// Nonces from `draw`, which is called once for each session that sends a valid `Hello`.
    pub fn from_fn(draw: impl Fn() -> HelloNonce + Send + Sync + 'static) -> Self {
        Self(Arc::new(move || Ok(draw())))
    }

    /// The nonce of a new session.
    fn draw(&self) -> Result<HelloNonce, getrandom::Error> {
        (self.0)()
    }
}

impl fmt::Debug for Nonces {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Nonces(..)")
    }
}

/// Which node has a live established control stream, for `Update.presence` (DESIGN.md section 13.3), and
/// the rule of one stream per node. Every clone is the same registry.
#[derive(Debug, Clone)]
pub struct Presence {
    inner: Arc<PresenceInner>,
}

#[derive(Debug)]
struct PresenceInner {
    streams: Mutex<Registry>,
    online: watch::Sender<Arc<Vec<NodeId>>>,
}

/// The established streams, one per node.
#[derive(Debug, Default)]
struct Registry {
    next: u64,
    streams: BTreeMap<NodeId, Entry>,
}

/// One established stream.
#[derive(Debug)]
struct Entry {
    id: u64,
    member: bool,
    /// Ends the stream when a newer one of its node takes its place.
    evict: oneshot::Sender<()>,
}

impl Default for Presence {
    fn default() -> Self {
        Self::new()
    }
}

impl Presence {
    /// A registry without streams.
    pub fn new() -> Self {
        let (online, _) = watch::channel(Arc::new(Vec::new()));
        Self {
            inner: Arc::new(PresenceInner {
                streams: Mutex::new(Registry::default()),
                online,
            }),
        }
    }

    /// The members with a live established control stream, in the order of their node ids.
    pub fn online(&self) -> Vec<NodeId> {
        self.inner.online.borrow().as_ref().clone()
    }

    /// Records the established stream of `node`, ending the one it had before. The stream leaves the
    /// registry when the guard is dropped. `None` when `streams` other nodes hold a stream: a node that
    /// holds one already takes the place of its own.
    fn enter(&self, node: NodeId, member: bool, streams: usize) -> Option<(Present, oneshot::Receiver<()>)> {
        // A poisoned lock follows a panic, which aborts a release build: no stream is admitted then.
        let mut registry = self.inner.streams.lock().ok()?;
        if !registry.streams.contains_key(&node) && registry.streams.len() >= streams {
            return None;
        }
        let (evict, evicted) = oneshot::channel();
        registry.next = registry.next.wrapping_add(1);
        let id = registry.next;
        let entry = Entry { id, member, evict };
        if let Some(before) = registry.streams.insert(node, entry) {
            // The stream before may have ended already; then nobody hears this.
            let _closed = before.evict.send(());
        }
        self.publish(&registry);
        drop(registry);
        let guard = Present {
            presence: self.clone(),
            node,
            id,
        };
        Some((guard, evicted))
    }

    /// Publishes the members of `registry` if the list changed.
    fn publish(&self, registry: &Registry) {
        let members = registry.streams.iter().filter(|(_, entry)| entry.member);
        let online: Vec<NodeId> = members.map(|(node, _)| *node).collect();
        self.inner.online.send_if_modified(|current| {
            let changed = **current != online;
            if changed {
                *current = Arc::new(online);
            }
            changed
        });
    }

    /// A receiver of the online list, starting at the current one.
    fn subscribe(&self) -> watch::Receiver<Arc<Vec<NodeId>>> {
        self.inner.online.subscribe()
    }
}

/// An established stream in the registry; dropping it removes the stream, unless a newer one of its node
/// took its place.
#[derive(Debug)]
struct Present {
    presence: Presence,
    node: NodeId,
    id: u64,
}

impl Drop for Present {
    fn drop(&mut self) {
        if let Ok(mut registry) = self.presence.inner.streams.lock() {
            if registry
                .streams
                .get(&self.node)
                .is_some_and(|entry| entry.id == self.id)
            {
                registry.streams.remove(&self.node);
            }
            self.presence.publish(&registry);
        }
    }
}

/// What every control session of the coordinator shares.
#[derive(Debug, Clone)]
pub struct ControlContext {
    /// The store: what is served and judged, and the clock it is judged by.
    pub store: StoreService,
    /// The server's nonces.
    pub nonces: Nonces,
    /// Who has a live established stream.
    pub presence: Presence,
    /// Which streams are in their handshake.
    pub handshakes: Handshakes,
    /// How long a session waits, and how many streams and refusals are taken.
    pub limits: ControlLimits,
    /// Set when the daemon stops.
    pub stop: watch::Receiver<bool>,
}

/// How a control session ended without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlEnd {
    /// The client closed the stream between two frames.
    Closed,
    /// The client closed the stream inside a frame.
    ClosedMidFrame,
    /// The client sent nothing for [`ControlLimits::idle`].
    Idle,
    /// The handshake was refused, and the client told why in a `Notice`.
    Refused(Refusal),
    /// The stream found no slot, in its handshake or as an established stream, and the client was told
    /// `Notice{overload}`.
    Overloaded,
    /// A roster in force no longer lists the node as the stream authenticated it, and the client was told
    /// so in a `Notice`.
    Unlisted,
    /// A newer stream of the same node authenticated.
    Replaced,
    /// The client sent [`ControlLimits::refusals`] objects that the rules refused, and was told so in a
    /// `Notice`.
    Refusals,
    /// A request found the store busy, too slow or stopped, or an `Enrol` found it failing, and the client
    /// was told so in a `Notice`.
    StoreUnavailable,
    /// The daemon is stopping.
    Stopped,
    /// The store's owner has gone.
    StoreGone,
}

/// What a control session did, for its last log line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControlStats {
    /// Frames read.
    pub frames: u64,
    /// Frames counted and skipped: malformed, of no known message, or of a message the form does not take.
    pub skipped: u64,
    /// Objects the rules refused, and messages without the object they carry: what spends
    /// [`ControlLimits::refusals`].
    pub refused: u64,
    /// `Update` frames sent.
    pub updates: u64,
}

/// The form an admitted stream has, by what its node is in the roster in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamForm {
    /// A member: it signs with its identity key and reconciles both ways.
    Member {
        /// Its identity key.
        identity: SigPublicKey,
    },
    /// An invite: it signs with the invite's credential key, is sent rosters and sends one `Enrol`.
    Enrolment {
        /// The invite's credential key.
        credential: SigPublicKey,
    },
}

/// What [`admit`] found a `Hello` to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    /// The mesh.
    pub mesh: MeshId,
    /// The node the stream is of.
    pub node: NodeId,
    /// Its form.
    pub form: StreamForm,
    /// The coordinator host, the first node id of the signed hello.
    pub coordinator: NodeId,
    /// The channel binding the client signs.
    pub binding: ChannelBinding,
    /// The client's nonce.
    pub nonce_c: HelloNonce,
}

impl Admission {
    /// The key the client's `Auth` must verify under.
    pub fn signer(&self) -> SigPublicKey {
        match self.form {
            StreamForm::Member { identity } => identity,
            StreamForm::Enrolment { credential } => credential,
        }
    }

    /// The hello the client signs, once the server's nonce is chosen.
    pub fn hello_auth(&self, nonce_s: HelloNonce) -> HelloAuth {
        HelloAuth {
            coordinator: self.coordinator,
            client: self.node,
            nonce_s,
            nonce_c: self.nonce_c,
            binding: self.binding,
        }
    }

    /// Whether the roster of `state` still lists the node as it was admitted: the member with the same
    /// identity key, or the invite with the same credential key.
    pub fn still_listed(&self, state: Option<&TrustState>) -> bool {
        let Some(state) = state else {
            return false;
        };
        match self.form {
            StreamForm::Member { identity } => state
                .member(self.node)
                .is_some_and(|member| member.identity_key() == identity),
            StreamForm::Enrolment { credential } => state
                .invite(self.node)
                .is_some_and(|invite| invite.cred_key() == credential),
        }
    }
}

/// Judges a `Hello` that arrived from `peer`, against the verified state of the coordinator at `now`
/// (DESIGN.md section 4.2). A pure function: the handshake's every refusal is decided here.
///
/// # Errors
///
/// The [`Refusal`] the client is told in a `Notice`.
pub fn admit(
    hello: &wire::Hello,
    peer: SocketAddr,
    state: Option<&TrustState>,
    now: WallTime,
) -> Result<Admission, Refusal> {
    let state = state.ok_or(Refusal::NoMesh)?;
    if hello.mesh_id.as_slice() != state.mesh_id().as_bytes() {
        return Err(Refusal::OtherMesh);
    }
    let node = NodeId::try_from(hello.node_id).map_err(|_range| Refusal::NodeId { got: hello.node_id })?;
    let nonce_c = HelloNonce::try_from(hello.nonce_c.as_slice()).map_err(|_len| Refusal::Nonce {
        got: hello.nonce_c.len(),
    })?;
    let roster = state.roster().ok_or(Refusal::NoRoster)?;
    // The app address of the node, compared as it is: an IPv4 address, or an IPv4-mapped IPv6 address,
    // never matches it.
    let app = roster.object().address_plan().ula().app(node);
    if peer.ip() != IpAddr::V6(app) {
        return Err(Refusal::Source { node });
    }
    let (coordinator, host_key) = coordinator_host(state)?;
    let (form, client_key) = if let Some(member) = state.member(node) {
        let record = state.record(node).ok_or(Refusal::NoRecord { node })?;
        let identity = member.identity_key();
        (StreamForm::Member { identity }, record.object().wg_key())
    } else if let Some(invite) = state.invite(node) {
        if invite.is_expired(now) {
            let not_after = invite.not_after();
            return Err(Refusal::Lapsed { node, not_after });
        }
        let credential = invite.cred_key();
        (StreamForm::Enrolment { credential }, invite.wg_key())
    } else {
        return Err(Refusal::Unknown { node });
    };
    Ok(Admission {
        mesh: state.mesh_id(),
        node,
        form,
        coordinator,
        binding: ChannelBinding::from_wg_keys(&host_key, &client_key),
        nonce_c,
    })
}

/// The coordinator host and its mesh key: the member with the coordinator role, or the entry of a
/// contested host with that role (DESIGN.md section 3.2), and the WireGuard key of its record.
fn coordinator_host(state: &TrustState) -> Result<(NodeId, WgPublicKey), Refusal> {
    let host = state
        .members()
        .find(|member| member.roles().contains(Roles::COORDINATOR))
        .map(hopak_proto::Member::node_id)
        .or_else(|| {
            let listed = state.roster()?.object().coordinator()?.node_id();
            state.contested_host(listed).map(hopak_proto::Member::node_id)
        })
        .ok_or(Refusal::NoCoordinator)?;
    let record = state
        .record(host)
        .ok_or(Refusal::NoCoordinatorRecord { node: host })?;
    Ok((host, record.object().wg_key()))
}

/// Serves the listener the agent hands over, once it arrives on `listener`, until the daemon stops
/// (DESIGN.md section 4.2). Returns at once if the slot is dropped without a listener.
pub async fn serve_handed_over(listener: oneshot::Receiver<std::net::TcpListener>, ctx: ControlContext) {
    let mut stop = ctx.stop.clone();
    if *stop.borrow_and_update() {
        return;
    }
    let listener = tokio::select! {
        biased;
        _ = stop.changed() => return,
        received = listener => match received {
            Ok(listener) => listener,
            Err(_) => return,
        },
    };
    match TcpListener::from_std(listener) {
        Ok(listener) => accept(listener, ctx).await,
        Err(error) => tracing::error!(error = %chain(&error), "the control listener cannot be served"),
    }
}

/// Accepts control streams until the daemon stops, serving each in a session of its own. Then gives the
/// sessions [`SHUTDOWN_GRACE`] to end, aborts the rest, and returns.
///
/// A stream is given a slot in the handshake budgets of `ctx.limits` before its session starts; one that
/// finds none is told `Notice{overload}` without a session (see the [module documentation](self)). So the
/// sessions are at most [`ControlLimits::handshakes`] in their handshake, [`ControlLimits::streams`]
/// established, and those that are ending.
///
/// Nothing a client does ends the loop: a failed session or a failed `accept` is logged.
pub async fn accept(listener: TcpListener, ctx: ControlContext) {
    let mut stop = ctx.stop.clone();
    let mut sessions: JoinSet<Served> = JoinSet::new();
    if let Ok(local) = listener.local_addr() {
        tracing::info!(%local, "serving the control stream");
    }
    if !*stop.borrow_and_update() {
        loop {
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                Some(done) = sessions.join_next() => log_session(done),
                accepted = listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(accepted) => accepted,
                        Err(error) => {
                            tracing::warn!(error = %chain(&error), "control accept failed");
                            tokio::time::sleep(ACCEPT_BACKOFF).await;
                            continue;
                        }
                    };
                    let Some(slot) = ctx.handshakes.enter(peer.ip(), &ctx.limits) else {
                        refuse_overload(&stream, peer);
                        continue;
                    };
                    // Frames are small and the handshake is three of them: no need to wait for more.
                    drop(stream.set_nodelay(true));
                    let ctx = ctx.clone();
                    sessions.spawn(async move { (peer, run(stream, peer, ctx, slot).await) });
                }
            }
        }
    }
    let drained = tokio::time::timeout(SHUTDOWN_GRACE, async {
        while let Some(done) = sessions.join_next().await {
            log_session(done);
        }
    })
    .await;
    if drained.is_err() {
        tracing::warn!(left = sessions.len(), "control sessions aborted at shutdown");
        sessions.shutdown().await;
    }
}

/// What a session task returns.
type Served = (SocketAddr, Result<(ControlEnd, ControlStats), SessionError>);

/// The text of the `Notice` for a stream that found no slot in its handshake.
const NO_HANDSHAKE_SLOT: &str = "too many control streams in their handshake";

/// The `Notice` that a stream found no slot.
fn overload(text: &str) -> Msg {
    notice(Some(NoticeCode::Overload), 1, text)
}

/// Tells a client that found no handshake slot that the coordinator is busy, without waiting, and drops
/// it.
fn refuse_overload(stream: &TcpStream, peer: SocketAddr) {
    let mut frame = Vec::new();
    if hopak_proto::frame::encode(&Envelope::from(overload(NO_HANDSHAKE_SLOT)), &mut frame).is_ok() {
        // A full socket buffer drops the notice; the client sees the stream close either way.
        drop(stream.try_write(&frame));
    }
    tracing::warn!(%peer, "control client refused: {NO_HANDSHAKE_SLOT}");
}

/// Logs how a session ended.
fn log_session(done: Result<Served, tokio::task::JoinError>) {
    match done {
        Ok((peer, Ok((end, stats)))) => tracing::debug!(%peer, ?end, ?stats, "control session ended"),
        Ok((peer, Err(error))) => tracing::info!(%peer, error = %chain(&error), "control session failed"),
        Err(error) => tracing::error!(error = %chain(&error), "control session task failed"),
    }
}

/// Where a session is.
enum Phase {
    /// Waiting for the `Hello`.
    Hello,
    /// The `Challenge` is sent; waiting for the `Auth`.
    Auth {
        admission: Admission,
        nonce_s: HelloNonce,
        heads: Option<wire::Heads>,
    },
    /// Authenticated.
    Open(Open),
}

/// An authenticated session.
struct Open {
    admission: Admission,
    /// What the client holds, as far as the session knows.
    held: Held,
    /// The online list last sent, on a member stream.
    presence_sent: Option<Arc<Vec<NodeId>>>,
    /// The registry entry, and the signal that a newer stream of the node took its place.
    _present: Present,
    evicted: oneshot::Receiver<()>,
}

/// What a frame did to the session.
enum Step {
    /// The session goes on.
    Go,
    /// The session ends.
    End(ControlEnd),
}

/// Serves one control stream from `peer` until the client leaves, the handshake or the stream fails, a
/// roster in force no longer lists the node, a newer stream of it authenticates, or the daemon stops (see
/// the [module documentation](self)).
///
/// This is the API a simulation drives: any byte stream will do, the peer address is a parameter, and time
/// and nonces come from `ctx`. The stream takes a slot of `ctx.handshakes` first, as one the accept loop
/// takes does; one that finds none is told `Notice{overload}` and ends [`ControlEnd::Overloaded`].
pub async fn serve<S>(
    mut stream: S,
    peer: SocketAddr,
    ctx: ControlContext,
) -> Result<(ControlEnd, ControlStats), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(slot) = ctx.handshakes.enter(peer.ip(), &ctx.limits) else {
        tracing::warn!(%peer, "control client refused: {NO_HANDSHAKE_SLOT}");
        session::write_msg(&mut stream, overload(NO_HANDSHAKE_SLOT), ctx.limits.write).await?;
        return Ok((ControlEnd::Overloaded, ControlStats::default()));
    };
    run(stream, peer, ctx, slot).await
}

/// Serves one control stream that holds a slot in its handshake: [`serve`] once the slot is taken.
async fn run<S>(
    stream: S,
    peer: SocketAddr,
    ctx: ControlContext,
    slot: HandshakeSlot,
) -> Result<(ControlEnd, ControlStats), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ControlContext {
        store,
        nonces,
        presence,
        handshakes: _,
        limits,
        mut stop,
    } = ctx;
    let _session_guard = store.metrics().enter_session(SessionKind::Control);
    let (mut reader, writer) = tokio::io::split(stream);
    let mut session = Session {
        writer,
        store,
        nonces,
        presence,
        handshake: Some(slot),
        limits,
        peer,
        stats: ControlStats::default(),
    };
    let mut snapshots = session.store.subscribe();
    let mut online = session.presence.subscribe();
    let mut decoder = FrameDecoder::new();
    let mut buffer = vec![0_u8; 16 * 1024];
    let handshake_ends = Instant::now() + limits.handshake;
    // The idle limit counts from the last byte the client sent; what the server sends does not reset it.
    let mut last_read = Instant::now();
    let mut phase = Phase::Hello;
    if *stop.borrow_and_update() {
        return Ok((ControlEnd::Stopped, session.stats));
    }
    loop {
        let (open, member) = match &phase {
            Phase::Open(open) => (true, matches!(open.admission.form, StreamForm::Member { .. })),
            Phase::Hello | Phase::Auth { .. } => (false, false),
        };
        let read_until = if open {
            last_read + limits.idle
        } else {
            handshake_ends.min(last_read + limits.idle)
        };
        tokio::select! {
            biased;
            _ = stop.changed() => return Ok((ControlEnd::Stopped, session.stats)),
            () = evicted(&mut phase), if open => return Ok((ControlEnd::Replaced, session.stats)),
            changed = snapshots.changed(), if open => {
                if changed.is_err() {
                    return Ok((ControlEnd::StoreGone, session.stats));
                }
                let snapshot = Arc::clone(&snapshots.borrow_and_update());
                if let Phase::Open(open) = &mut phase
                    && let Step::End(end) = session.changed(open, &snapshot).await?
                {
                    return Ok((end, session.stats));
                }
            }
            changed = online.changed(), if member => {
                if changed.is_ok()
                    && let Phase::Open(open) = &mut phase
                {
                    let list = Arc::clone(&online.borrow_and_update());
                    session.presence_changed(open, list).await?;
                }
            }
            read = tokio::time::timeout_at(read_until, reader.read(&mut buffer)) => {
                let read = match read {
                    Err(_) if open => return Ok((ControlEnd::Idle, session.stats)),
                    Err(_) => {
                        let secs = limits.handshake.as_secs();
                        return Err(SessionError::HandshakeTimedOut { secs });
                    }
                    Ok(read) => read.map_err(|source| SessionError::Read { source })?,
                };
                let Some(mut input) = buffer.get(..read).filter(|input| !input.is_empty()) else {
                    let end = if decoder.is_idle() { ControlEnd::Closed } else { ControlEnd::ClosedMidFrame };
                    return Ok((end, session.stats));
                };
                last_read = Instant::now();
                while let Some(frame) = decoder
                    .next_frame(&mut input)
                    .map_err(|source| SessionError::Framing { source })?
                {
                    session.stats.frames = session.stats.frames.saturating_add(1);
                    let Ok(msg) = decode_envelope(&frame) else {
                        session.skip("a frame the decoder refused");
                        continue;
                    };
                    if let Step::End(end) = session.frame(&mut phase, msg, &mut snapshots).await? {
                        return Ok((end, session.stats));
                    }
                }
            }
        }
    }
}

/// Waits until a newer stream of the node takes this one's place; never before the session is open.
async fn evicted(phase: &mut Phase) {
    match phase {
        // The sender goes only with the registry entry, which a newer stream takes over: either way the
        // stream is no longer the node's.
        Phase::Open(open) => drop((&mut open.evicted).await),
        Phase::Hello | Phase::Auth { .. } => std::future::pending().await,
    }
}

/// What a newcomer is told of a refused `Enrol`: the reason, without the holder of a WireGuard key its first
/// record claims. That holder can be a node's record, and an enrolment stream is sent no record data
/// (decision-log rows 103 and 106), so a token holder cannot map the keys it guesses to node ids. The log
/// keeps the whole reason.
fn enrolment_text(rejection: &EnrolRejection) -> String {
    match rejection {
        EnrolRejection::KeyHeld { node, .. } => {
            format!("the first record of node {node} claims a WireGuard key that is held")
        }
        EnrolRejection::NoRoster
        | EnrolRejection::UnknownInvite { .. }
        | EnrolRejection::NotVerified { .. }
        | EnrolRejection::WrongNode { .. }
        | EnrolRejection::InviteLapsed { .. }
        | EnrolRejection::IdentityKey { .. }
        | EnrolRejection::IdentityKeyHeld { .. }
        | EnrolRejection::Record { .. }
        | EnrolRejection::RecordNode { .. } => chain(rejection).to_string(),
    }
}

/// The name of a message, for a refusal and the log.
fn name(msg: &Msg) -> &'static str {
    match msg {
        Msg::Hello(_) => "Hello",
        Msg::Challenge(_) => "Challenge",
        Msg::Auth(_) => "Auth",
        Msg::Update(_) => "Update",
        Msg::Enrol(_) => "Enrol",
        Msg::PublishRecord(_) => "PublishRecord",
        Msg::SubmitRoster(_) => "SubmitRoster",
        Msg::SubmitCrl(_) => "SubmitCrl",
        Msg::Ack(_) => "Ack",
        Msg::Conflict(_) => "Conflict",
        Msg::Ping(_) => "Ping",
        Msg::Pong(_) => "Pong",
        Msg::Notice(_) => "Notice",
        Msg::Init(_) => "Init",
        Msg::ControlListener(_) => "ControlListener",
    }
}

/// The parts of a session that its phases share.
struct Session<W> {
    writer: W,
    store: StoreService,
    nonces: Nonces,
    presence: Presence,
    /// The stream's slot in its handshake, given up once it is established.
    handshake: Option<HandshakeSlot>,
    limits: ControlLimits,
    peer: SocketAddr,
    stats: ControlStats,
}

impl<W: AsyncWrite + Unpin> Session<W> {
    /// Acts on one message, by the phase the session is in.
    async fn frame(
        &mut self,
        phase: &mut Phase,
        msg: Msg,
        snapshots: &mut watch::Receiver<Arc<Snapshot>>,
    ) -> Result<Step, SessionError> {
        match phase {
            Phase::Hello => match msg {
                Msg::Hello(hello) => self.hello(phase, hello).await,
                other => {
                    let got = name(&other);
                    self.refuse(Refusal::Unexpected {
                        expected: "Hello",
                        got,
                    })
                    .await
                }
            },
            Phase::Auth { .. } => match msg {
                Msg::Auth(auth) => self.auth(phase, &auth, snapshots).await,
                other => {
                    let got = name(&other);
                    self.refuse(Refusal::Unexpected {
                        expected: "Auth",
                        got,
                    })
                    .await
                }
            },
            Phase::Open(open) => self.open(open, msg).await,
        }
    }

    /// Judges the `Hello` and answers it with a `Challenge`.
    async fn hello(&mut self, phase: &mut Phase, hello: wire::Hello) -> Result<Step, SessionError> {
        let snapshot = self.store.snapshot();
        let now = self.store.now();
        let admission = match admit(&hello, self.peer, snapshot.state(), now) {
            Ok(admission) => admission,
            Err(refusal) => return self.refuse(refusal).await,
        };
        let nonce_s = match self.nonces.draw() {
            Ok(nonce) => nonce,
            Err(source) => {
                let busy = notice(
                    Some(NoticeCode::Overload),
                    1,
                    "the coordinator has no random bytes",
                );
                self.send(busy).await?;
                return Err(SessionError::Nonce { source });
            }
        };
        let heads = match admission.form {
            StreamForm::Member { .. } => snapshot.heads(),
            StreamForm::Enrolment { .. } => snapshot.roster_heads(),
        };
        let challenge = wire::Challenge {
            nonce_s: nonce_s.into(),
            server_time: now.as_secs(),
            heads: Some(heads),
        };
        self.send(Msg::Challenge(challenge)).await?;
        *phase = Phase::Auth {
            admission,
            nonce_s,
            heads: hello.heads,
        };
        Ok(Step::Go)
    }

    /// Checks the `Auth`, then opens the session: the first `Update` goes out at once.
    async fn auth(
        &mut self,
        phase: &mut Phase,
        auth: &wire::Auth,
        snapshots: &mut watch::Receiver<Arc<Snapshot>>,
    ) -> Result<Step, SessionError> {
        let Phase::Auth {
            admission,
            nonce_s,
            heads,
        } = phase
        else {
            return Ok(Step::Go);
        };
        let (admission, nonce_s, heads) = (*admission, *nonce_s, heads.take());
        let signer = admission.signer();
        let verified = Signature::from_wire(signer.alg(), &auth.sig).is_ok_and(|signature| {
            let hello = admission.hello_auth(nonce_s);
            hello.verify(admission.mesh, signer, &signature).is_ok()
        });
        if !verified {
            return self.refuse(Refusal::Auth).await;
        }
        let snapshot = Arc::clone(&snapshots.borrow_and_update());
        if !admission.still_listed(snapshot.state()) {
            let node = admission.node;
            return self.refuse(Refusal::NoLongerListed { node }).await;
        }
        let member = matches!(admission.form, StreamForm::Member { .. });
        let Some((present, evicted)) = self.presence.enter(admission.node, member, self.limits.streams)
        else {
            let (node, peer) = (admission.node, self.peer);
            tracing::warn!(%node, %peer, "control stream refused: too many established streams");
            self.send(overload("too many established control streams"))
                .await?;
            return Ok(Step::End(ControlEnd::Overloaded));
        };
        // Established: the stream leaves the handshake budget for the next one.
        self.handshake = None;
        let held = if member {
            Held::from_heads(heads.as_ref())
        } else {
            Held::of_roster(heads.as_ref())
        };
        let mut open = Open {
            admission,
            held,
            presence_sent: None,
            _present: present,
            evicted,
        };
        tracing::info!(node = %admission.node, member, peer = %self.peer, "control stream authenticated");
        self.push(&mut open, &snapshot, true).await?;
        *phase = Phase::Open(open);
        Ok(Step::Go)
    }

    /// Acts on a message of an authenticated session, by its form.
    async fn open(&mut self, open: &mut Open, msg: Msg) -> Result<Step, SessionError> {
        let node = open.admission.node;
        let member = matches!(open.admission.form, StreamForm::Member { .. });
        match msg {
            Msg::Ping(_) => self.send(Msg::Pong(wire::Pong {})).await?,
            Msg::Pong(_) => {}
            Msg::Update(update) if member => return self.update(node, update).await,
            Msg::PublishRecord(publish) if member => return self.publish(node, publish).await,
            Msg::SubmitRoster(submit) if member => return self.submit(node, submit).await,
            Msg::SubmitCrl(submit) if member => return self.submit_crl(node, submit).await,
            Msg::Enrol(enrol) if !member => return self.enrol(node, enrol).await,
            other @ (Msg::Hello(_)
            | Msg::Challenge(_)
            | Msg::Auth(_)
            | Msg::Update(_)
            | Msg::Enrol(_)
            | Msg::PublishRecord(_)
            | Msg::SubmitRoster(_)
            | Msg::SubmitCrl(_)
            | Msg::Ack(_)
            | Msg::Conflict(_)
            | Msg::Notice(_)
            | Msg::Init(_)
            | Msg::ControlListener(_)) => self.skip(name(&other)),
        }
        Ok(Step::Go)
    }

    /// Judges and stores every object of a member's `Update`, rosters first (section 4.3). The client is told
    /// nothing but at the end of its budget of refusals and at a request the store did not answer: the
    /// objects after either are not judged.
    async fn update(&mut self, node: NodeId, update: wire::Update) -> Result<Step, SessionError> {
        let origin = Origin::ControlStream { node };
        for signed in update.roster_path {
            let spent = match self.store.submit_roster(signed, origin).await {
                Ok(RosterVerdict::Refused(rejection)) => {
                    self.count_refusal(node, "roster", &chain(&rejection))
                }
                Ok(
                    RosterVerdict::Stored { .. }
                    | RosterVerdict::Held { .. }
                    | RosterVerdict::Conflict { .. },
                ) => false,
                Err(error) => return self.unanswered(node, &error, false).await,
            };
            if spent {
                return self.close_refused(node).await;
            }
        }
        for signed in update.records {
            let spent = match self.store.publish_record(signed, origin).await {
                Ok(RecordVerdict::Refused(rejection)) => {
                    self.count_refusal(node, "record", &chain(&rejection))
                }
                Ok(RecordVerdict::Stored { .. } | RecordVerdict::Held { .. } | RecordVerdict::OutOfForce) => {
                    false
                }
                Err(error) => return self.unanswered(node, &error, false).await,
            };
            if spent {
                return self.close_refused(node).await;
            }
        }
        for signed in update.freshness {
            let spent = match self.store.publish_freshness(signed, origin).await {
                Ok(FreshnessVerdict::Refused(rejection)) => {
                    self.count_refusal(node, "statement", &chain(&rejection))
                }
                Ok(FreshnessVerdict::Stored | FreshnessVerdict::Held) => false,
                Err(error) => return self.unanswered(node, &error, false).await,
            };
            if spent {
                return self.close_refused(node).await;
            }
        }
        for signed in update.crls {
            let spent = match self.store.submit_crl(signed, origin).await {
                Ok(crate::store::CrlVerdict::Refused(rejection)) => {
                    self.count_refusal(node, "crl", &chain(&rejection))
                }
                Ok(crate::store::CrlVerdict::Stored { .. } | crate::store::CrlVerdict::Held { .. }) => false,
                Err(error) => return self.unanswered(node, &error, false).await,
            };
            if spent {
                return self.close_refused(node).await;
            }
        }
        Ok(Step::Go)
    }

    /// Answers a member's `PublishRecord`: `Ack` or a `Notice` (section 13.3).
    async fn publish(&mut self, node: NodeId, publish: wire::PublishRecord) -> Result<Step, SessionError> {
        let Some(signed) = publish.record else {
            const EMPTY: &str = "PublishRecord holds no record";
            let spent = self.count_refusal(node, "record", &EMPTY);
            self.send(notice(None, 0, EMPTY)).await?;
            return self.after_refusal(node, spent).await;
        };
        let verdict = match self
            .store
            .publish_record(signed, Origin::ControlStream { node })
            .await
        {
            Ok(verdict) => verdict,
            Err(error) => return self.unanswered(node, &error, false).await,
        };
        let spent = if let RecordVerdict::Refused(rejection) = &verdict {
            self.count_refusal(node, "record", &chain(rejection))
        } else {
            false
        };
        self.send(session::record_answer(verdict)).await?;
        self.after_refusal(node, spent).await
    }

    /// Answers a member's `SubmitRoster`: `Ack`, `Conflict` or a `Notice`; the signature is the authorisation
    /// (DESIGN.md section 4.1).
    async fn submit(&mut self, node: NodeId, submit: wire::SubmitRoster) -> Result<Step, SessionError> {
        let Some(signed) = submit.roster else {
            const EMPTY: &str = "SubmitRoster holds no roster";
            let spent = self.count_refusal(node, "roster", &EMPTY);
            self.send(notice(None, 0, EMPTY)).await?;
            return self.after_refusal(node, spent).await;
        };
        let verdict = match self
            .store
            .submit_roster(signed, Origin::ControlStream { node })
            .await
        {
            Ok(verdict) => verdict,
            Err(error) => return self.unanswered(node, &error, false).await,
        };
        let spent = if let RosterVerdict::Refused(rejection) = &verdict {
            self.count_refusal(node, "roster", &chain(rejection))
        } else {
            false
        };
        self.send(session::roster_answer(verdict)).await?;
        self.after_refusal(node, spent).await
    }

    /// Answers a member's `SubmitCrl`: `Ack` or `Notice`; the authority signature is the authorisation.
    async fn submit_crl(&mut self, node: NodeId, submit: wire::SubmitCrl) -> Result<Step, SessionError> {
        let Some(signed) = submit.crl else {
            const EMPTY: &str = "SubmitCrl holds no CRL";
            let spent = self.count_refusal(node, "crl", &EMPTY);
            self.send(notice(None, 0, EMPTY)).await?;
            return self.after_refusal(node, spent).await;
        };
        let verdict = match self
            .store
            .submit_crl(signed, Origin::ControlStream { node })
            .await
        {
            Ok(verdict) => verdict,
            Err(error) => return self.unanswered(node, &error, false).await,
        };
        let spent = if let crate::store::CrlVerdict::Refused(rejection) = &verdict {
            self.count_refusal(node, "crl", &chain(rejection))
        } else {
            false
        };
        self.send(session::crl_answer(verdict)).await?;
        self.after_refusal(node, spent).await
    }

    /// Has the store judge a newcomer's `Enrol` and answers it (DESIGN.md section 3.4).
    async fn enrol(&mut self, invite: NodeId, enrol: wire::Enrol) -> Result<Step, SessionError> {
        let (Some(redemption), Some(record)) = (enrol.redemption, enrol.record) else {
            const EMPTY: &str = "Enrol holds no redemption or no record";
            let spent = self.count_refusal(invite, "Enrol", &EMPTY);
            self.send(notice(None, 0, EMPTY)).await?;
            return self.after_refusal(invite, spent).await;
        };
        let verdict = match self.store.enrol(invite, redemption, record).await {
            Ok(verdict) => verdict,
            // The client sends one Enrol per session: only a new session can send it again.
            Err(error) => return self.unanswered(invite, &error, true).await,
        };
        let (answer, spent) = match verdict {
            EnrolVerdict::Stored { .. } | EnrolVerdict::Held { .. } => {
                (Msg::Ack(wire::Ack { stored: None }), false)
            }
            EnrolVerdict::Taken { node } => {
                let text = format!("invite {node} was redeemed with another identity key");
                let spent = self.count_refusal(invite, "Enrol", &text);
                (notice(None, 0, &text), spent)
            }
            EnrolVerdict::OtherInvite { invite, named } => {
                let text = format!("this stream is of invite {invite}, and the redemption is for {named}");
                let spent = self.count_refusal(invite, "Enrol", &text);
                (notice(None, 0, &text), spent)
            }
            EnrolVerdict::Refused(rejection) => {
                let spent = self.count_refusal(invite, "Enrol", &chain(&rejection));
                (notice(None, 0, &enrolment_text(&rejection)), spent)
            }
        };
        self.send(answer).await?;
        self.after_refusal(invite, spent).await
    }

    /// Counts an object the client sent and the rules refused, and logs it with the node: the first of the
    /// session at WARN, the rest at DEBUG, so that one session writes one WARN line for its refusals and one
    /// when it is closed for them. Says whether the session has spent its [`ControlLimits::refusals`].
    fn count_refusal(&mut self, node: NodeId, what: &'static str, reason: &dyn fmt::Display) -> bool {
        self.stats.refused = self.stats.refused.saturating_add(1);
        let peer = self.peer;
        if self.stats.refused == 1 {
            tracing::warn!(%node, %peer, what, error = %reason, "control stream sent a refused object");
        } else {
            tracing::debug!(%node, %peer, what, error = %reason, "control stream sent a refused object");
        }
        self.stats.refused >= u64::from(self.limits.refusals)
    }

    /// Ends the session if its refusals are spent.
    async fn after_refusal(&mut self, node: NodeId, spent: bool) -> Result<Step, SessionError> {
        if spent {
            self.close_refused(node).await
        } else {
            Ok(Step::Go)
        }
    }

    /// Tells the client that the session has spent its refusals and ends it; what it sent after them is not
    /// judged.
    async fn close_refused(&mut self, node: NodeId) -> Result<Step, SessionError> {
        let refused = self.stats.refused;
        tracing::warn!(%node, peer = %self.peer, refused, "control stream closed: too many refused objects");
        let text = format!("{refused} objects of this stream were refused, so it is closed");
        self.send(notice(None, 0, &text)).await?;
        Ok(Step::End(ControlEnd::Refusals))
    }

    /// Tells the client that the store did not answer a request, and ends the session if `always`, or if
    /// [`session::ends_session`] says so: what the client sent counts as held by the server on its side, so
    /// only a new session sends it again.
    async fn unanswered(
        &mut self,
        node: NodeId,
        error: &ServiceError,
        always: bool,
    ) -> Result<Step, SessionError> {
        self.send(service_notice(error)).await?;
        if !always && !session::ends_session(error) {
            return Ok(Step::Go);
        }
        {
            let (peer, cause) = (self.peer, chain(error));
            tracing::warn!(%node, %peer, error = %cause, "control stream closed: the store did not answer");
        }
        Ok(Step::End(ControlEnd::StoreUnavailable))
    }

    /// Acts on a new snapshot: ends the session if the roster no longer lists the node as it was
    /// admitted, and sends what the client lacks otherwise.
    async fn changed(&mut self, open: &mut Open, snapshot: &Snapshot) -> Result<Step, SessionError> {
        if !open.admission.still_listed(snapshot.state()) {
            let node = open.admission.node;
            let text = chain(&Refusal::NoLongerListed { node }).to_string();
            tracing::info!(%node, peer = %self.peer, "control stream ended: no longer listed");
            self.send(notice(None, 0, &text)).await?;
            return Ok(Step::End(ControlEnd::Unlisted));
        }
        self.push(open, snapshot, false).await?;
        Ok(Step::Go)
    }

    /// Sends a member the new online list, if it differs from the one it was sent.
    async fn presence_changed(
        &mut self,
        open: &mut Open,
        online: Arc<Vec<NodeId>>,
    ) -> Result<(), SessionError> {
        if open.presence_sent.as_ref() == Some(&online) {
            return Ok(());
        }
        let snapshot = self.store.snapshot();
        self.push(open, &snapshot, false).await
    }

    /// Sends the client what it lacks of `snapshot`, and a member the online list when it changed. After
    /// the `Auth` (`always`) at least one `Update` goes out, empty if the client lacks nothing.
    async fn push(&mut self, open: &mut Open, snapshot: &Snapshot, always: bool) -> Result<(), SessionError> {
        let node = open.admission.node;
        let (difference, online) = match open.admission.form {
            StreamForm::Member { .. } => {
                let online = Arc::new(self.presence.online());
                let changed = open.presence_sent.as_ref() != Some(&online);
                (open.held.difference(snapshot), changed.then_some(online))
            }
            StreamForm::Enrolment { credential } => {
                let rosters = open
                    .held
                    .enrolment_difference(snapshot, node, credential.key_id());
                (rosters, None)
            }
        };
        if difference.is_empty() && online.is_none() && !always {
            return Ok(());
        }
        let mut updates = difference.into_updates(self.store.now());
        if let Some(online) = online {
            if let Some(first) = updates.first_mut() {
                first.presence = Some(wire::Presence {
                    online: online.iter().map(|node| u32::from(*node)).collect(),
                });
            }
            open.presence_sent = Some(online);
        }
        for update in updates {
            self.send(Msg::Update(update)).await?;
            self.stats.updates = self.stats.updates.saturating_add(1);
        }
        Ok(())
    }

    /// Answers a refused handshake with a `Notice` and ends the session.
    async fn refuse(&mut self, refusal: Refusal) -> Result<Step, SessionError> {
        let text = chain(&refusal).to_string();
        tracing::info!(peer = %self.peer, error = %text, "control stream refused");
        self.send(notice(None, 0, &text)).await?;
        Ok(Step::End(ControlEnd::Refused(refusal)))
    }

    /// Counts and skips a frame.
    fn skip(&mut self, what: &'static str) {
        self.stats.skipped = self.stats.skipped.saturating_add(1);
        tracing::debug!(peer = %self.peer, what, "control frame skipped");
    }

    /// Writes one frame, under the write time-out.
    async fn send(&mut self, msg: Msg) -> Result<(), SessionError> {
        session::write_msg(&mut self.writer, msg, self.limits.write).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_draws_a_fresh_nonce_for_every_session() {
        let nonces = Nonces::system();
        let (first, second) = (nonces.draw().unwrap(), nonces.draw().unwrap());
        assert_ne!(first, second);
        assert_ne!(first.as_bytes(), &[0; HelloNonce::LEN]);
    }
}
