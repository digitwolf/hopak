//! The TCP control stream of a member to the coordinator host on another node, and of a newcomer to the
//! coordinator host its join token names (DESIGN.md sections 3.4, 4.2 and 4.3): the stream a [`Connector`]
//! opens, and the agent's state of it between sessions.
//!
//! The agent drives one `hopak_core::control::ControlClient` per session: in the member form `Hello`,
//! `Challenge`, an `Auth` signed by the identity key and bound to the two WireGuard keys of the tunnel, then
//! signed objects both ways; in the enrolment form of a newcomer the same opening signed by the invite's
//! credential key, then rosters in and one `Enrol` out. Each session is opened from this node's app IPv6
//! address to the coordinator host's and the roster's `control_port` (8765 before a roster), through
//! `hpk0`, with 10 s to connect; between sessions the agent waits as `control::Backoff` says, 1 to 60 s with
//! jitter from the agent's random source (decision-log row 102). The driver is the agent's one task: the
//! stream, the client, the state and the keys are its alone.
//!
//! # The seams for tests and the simulator
//!
//! A simulation of a hub, its coordinator and a newcomer runs the agents in one process, without kernel
//! devices (`devices` of `None`), on paused Tokio time: every wait of the driver is a Tokio timer. It has
//! three seams.
//!
//! - **The stream.** [`Connector`] is how the agent opens a stream: [`TcpConnector`] in the daemon, and
//!   anything that gives an `AsyncRead + AsyncWrite` stream elsewhere, such as one half of
//!   [`tokio::io::duplex`] whose other half a coordinator in the same process serves
//!   (`hopak_coord::control::serve`, with a made-up peer address). [`Agent::with_connector`] takes it.
//!   Each attempt names its [`ControlTarget`]: the coordinator host, the two app addresses and the port,
//!   and [`ControlTarget::device_key`], the WireGuard public key `hpk0` holds for that attempt (the
//!   invite's key while the node enrols, the mesh key otherwise). The simulation decides reachability from
//!   it: the hub answers a key that its peer set holds, an invite peer while the invite is open and the
//!   member's peer once it holds the member's record, and refuses the connect or drops the stream
//!   otherwise.
//! - **The wall clock.** [`Agent::with_wall_clock`] gives the agent a [`WallClock`] in place of
//!   [`WallClock::system`]; every wall-clock read of the agent goes through it: the netmap's expiries,
//!   the record's issue time, whether an invite or a join token has lapsed, a redemption's time and the
//!   times `status` shows. A clock that counts paused Tokio time from a chosen start lets lapses and late
//!   confirmations run in a test.
//! - **The random source.** [`AgentFiles::load_with`] and [`Agent::with_random`] give the agent a
//!   [`Random`] in place of the operating system's: the keys it makes at first start and for a join, the
//!   nonce of every hello and the jitter of every back-off come from it, so that a seed replays a run.
//!
//! The simulation observes what each agent applied through the status: `netmap.peers` lists the peers of
//! each device with their keys, allowed addresses and first endpoint, without devices too, and
//! `enrolment` shows a newcomer's join, with the key in use.
//!
//! [`Agent::with_connector`]: crate::Agent::with_connector
//! [`Agent::with_wall_clock`]: crate::Agent::with_wall_clock
//! [`WallClock`]: crate::WallClock
//! [`WallClock::system`]: crate::WallClock::system
//! [`AgentFiles::load_with`]: crate::AgentFiles::load_with
//! [`Agent::with_random`]: crate::Agent::with_random
//! [`Random`]: crate::Random
//!
//! ```
//! use std::future::Future;
//! use std::io;
//!
//! use tokio::io::DuplexStream;
//! use tokio::sync::mpsc;
//! use hopakd::{ControlTarget, Connector};
//!
//! /// Hands the server's half of each new stream to the test, which plays the coordinator and judges by
//! /// the target's `device_key` whether the hub would answer.
//!
//! #[derive(Debug)]
//! struct Duplex(mpsc::Sender<(ControlTarget, DuplexStream)>);
//!
//! impl Connector for Duplex {
//!     type Stream = DuplexStream;
//!
//!     fn connect(
//!         &self,
//!         target: &ControlTarget,
//!     ) -> impl Future<Output = io::Result<DuplexStream>> + Send + 'static {
//!         let (target, to_test) = (*target, self.0.clone());
//!         async move {
//!             let (client, server) = tokio::io::duplex(64 * 1024);
//!             to_test.send((target, server)).await.map_err(|_| io::ErrorKind::ConnectionRefused)?;
//!             Ok(client)
//!         }
//!     }
//! }
//! ```

use std::fmt;
use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::time::Duration;

use hopak_core::control::{Backoff, ControlClient, Jitter, Phase};
use hopak_core::{DeviceId, Mono};
use hopak_proto::{NodeId, Serial, WallTime, WgPublicKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::Instant;

use crate::state::Random;
use crate::upstream::RemoteTarget;

/// How long connecting may take (DESIGN.md section 4.2).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one write may take.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// The read buffer of a session, on the heap so that the future that reads stays small.
const READ_BUFFER: usize = 16 * 1024;

/// Where a TCP control stream goes: from this node's app IPv6 address to the coordinator host's app IPv6
/// address and the roster's `control_port` (DESIGN.md sections 4.2 and 7.1), through `hpk0` holding
/// [`Self::device_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlTarget {
    coordinator: NodeId,
    source: Ipv6Addr,
    destination: SocketAddrV6,
    device_key: WgPublicKey,
}

impl ControlTarget {
    /// The stream from `source` to `destination`, the address of `coordinator`, with `device_key` on `hpk0`.
    pub(crate) const fn new(
        coordinator: NodeId,
        source: Ipv6Addr,
        destination: SocketAddrV6,
        device_key: WgPublicKey,
    ) -> Self {
        Self {
            coordinator,
            source,
            destination,
            device_key,
        }
    }

    /// The coordinator host.
    #[inline]
    pub const fn coordinator(&self) -> NodeId {
        self.coordinator
    }

    /// This node's app IPv6 address, which the stream leaves from: the coordinator takes a stream only from
    /// the address of the node id it authenticates (section 4.2).
    #[inline]
    pub const fn source(&self) -> Ipv6Addr {
        self.source
    }

    /// The coordinator host's app IPv6 address and the control port.
    #[inline]
    pub const fn destination(&self) -> SocketAddrV6 {
        self.destination
    }

    /// The WireGuard public key `hpk0` holds for this attempt: the invite's key while the node enrols, its
    /// mesh key otherwise (DESIGN.md section 3.4). The coordinator host's WireGuard device lets the stream
    /// through only while it holds a peer with this key: the invite peer while the invite is open, the
    /// member's peer once it holds the member's record. A simulation decides reachability from it.
    #[inline]
    pub const fn device_key(&self) -> WgPublicKey {
        self.device_key
    }
}

/// Opens the TCP control stream to the coordinator host: the seam through which a test or the simulator
/// gives the agent a stream of its own (see the [module documentation](self)).
///
/// It is a trait because it has two real implementations, [`TcpConnector`] and the in-process streams of
/// the tests and the simulator, and the agent uses it as a generic (`Agent<C: Connector>`), never as a trait
/// object.
pub trait Connector: Send + 'static {
    /// The stream a connection gives.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Opens a stream to `target`. The future owns what it needs, so the driver can keep it while it serves
    /// other events, and gives it [`CONNECT_TIMEOUT`]; an error or the time-out counts as a failed attempt.
    fn connect(
        &self,
        target: &ControlTarget,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send + 'static;
}

/// The daemon's connector: a kernel TCP socket bound to `hpk0` (`SO_BINDTODEVICE`) and to this node's app
/// address, routed through `hpk0` by the route of the app prefix (DESIGN.md section 7.3).
///
/// The stream relies on WireGuard for its confidentiality and for the server's identity (section 4.2), so
/// it leaves through `hpk0` or not at all: without a route through the device, as when the host adapter
/// could not add it, the connect fails instead of following another route in the clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpConnector {
    device: &'static str,
}

impl Default for TcpConnector {
    /// Through `hpk0`.
    fn default() -> Self {
        Self {
            device: DeviceId::Mesh.interface(),
        }
    }
}

impl TcpConnector {
    /// Through `device`: for a test, which must not touch the host's own `hpk0`.
    #[cfg(test)]
    const fn through(device: &'static str) -> Self {
        Self { device }
    }
}

impl Connector for TcpConnector {
    type Stream = TcpStream;

    fn connect(
        &self,
        target: &ControlTarget,
    ) -> impl Future<Output = io::Result<TcpStream>> + Send + 'static {
        let (target, device) = (*target, self.device);
        async move {
            let socket = TcpSocket::new_v6()?;
            socket.bind_device(Some(device.as_bytes()))?;
            // The source must be the node's app address (section 4.2): a bind fails with EADDRNOTAVAIL
            // until `hpk0` carries it, which counts as a failed attempt.
            socket.bind(SocketAddr::V6(SocketAddrV6::new(target.source(), 0, 0, 0)))?;
            let stream = socket.connect(SocketAddr::V6(target.destination())).await?;
            stream.set_nodelay(true)?;
            Ok(stream)
        }
    }
}

/// A connection being opened, as the driver keeps it between events.
type Connecting<S> = Pin<Box<dyn Future<Output = io::Result<S>> + Send>>;

/// One open session: the stream and the client that speaks on it.
pub(crate) struct Session<S> {
    pub(crate) stream: S,
    pub(crate) client: ControlClient,
    pub(crate) buffer: Vec<u8>,
}

/// Where the stream is.
enum LinkState<S> {
    /// No stream: the next attempt is at `retry_at`, if there is a target.
    Idle,
    /// A connection is being opened.
    Connecting(Connecting<S>),
    /// A session runs. The client is large, and boxed with its stream for the one allocation a session costs.
    Open(Box<Session<S>>),
}

/// What happened on the stream, for the driver.
pub(crate) enum LinkEvent<S> {
    /// The connection attempt ended.
    Connected(io::Result<S>),
    /// A read ended: the bytes are at the front of the session's buffer, and 0 means the server closed it.
    Read(io::Result<usize>),
}

/// The agent's TCP control stream across sessions: its target, its state, its back-off, and what `status`
/// shows of it.
pub(crate) struct ControlLink<S> {
    target: Option<RemoteTarget>,
    state: LinkState<S>,
    backoff: Backoff,
    retry_at: Instant,
    /// Rises with every session opened and every change of target, so that the outputs of a session that
    /// ended are not executed on the next.
    generation: u64,
    established_at: Option<WallTime>,
    server_time: Option<WallTime>,
    last_error: Option<String>,
    last_notice: Option<String>,
    /// The `(roster_serial, statement_time)` of this node's own witness freshness statement last sent on
    /// the current established TCP control session (DESIGN.md section 10.3).
    published_freshness: Option<(Serial, WallTime)>,
    /// The state changed since the client was last fed `StateChanged`.
    pub(crate) dirty: bool,
}

impl<S> fmt::Debug for ControlLink<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match &self.state {
            LinkState::Idle => "idle",
            LinkState::Connecting(_) => "connecting",
            LinkState::Open(_) => "open",
        };
        f.debug_struct("ControlLink")
            .field("target", &self.target)
            .field("state", &state)
            .field("backoff", &self.backoff)
            .field("retry_at", &self.retry_at)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> ControlLink<S> {
    /// No target and no stream.
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            target: None,
            state: LinkState::Idle,
            backoff: Backoff::new(),
            retry_at: now,
            generation: 0,
            established_at: None,
            server_time: None,
            last_error: None,
            last_notice: None,
            published_freshness: None,
            dirty: false,
        }
    }

    /// The stream to open, if the agent has one.
    pub(crate) fn target(&self) -> Option<RemoteTarget> {
        self.target.clone()
    }

    /// Points the stream at `target`: any session or attempt ends, and the first attempt at the new target
    /// is at `now`, with the back-off reset. The same target changes nothing.
    pub(crate) fn retarget(&mut self, target: Option<RemoteTarget>, now: Instant) {
        if self.target == target {
            return;
        }
        self.target = target;
        self.state = LinkState::Idle;
        self.backoff.reset();
        self.retry_at = now;
        self.generation = self.generation.wrapping_add(1);
        self.established_at = None;
        self.server_time = None;
        self.last_error = None;
        self.last_notice = None;
        self.published_freshness = None;
        self.dirty = false;
    }

    /// Points the next attempt at `target`, another form of the same stream, without a session or an attempt
    /// running: the alternation of a newcomer between its member and its enrolment attempts (DESIGN.md
    /// section 3.4). Unlike [`Self::retarget`] it keeps the back-off and the time of the next attempt.
    pub(crate) fn alternate(&mut self, target: RemoteTarget) {
        if matches!(self.state, LinkState::Idle) && self.target.as_ref() != Some(&target) {
            self.target = Some(target);
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// Whether an attempt is due at `now`: there is a target, no stream and the pause is over.
    pub(crate) fn is_due(&self, now: Instant) -> bool {
        self.target.is_some() && matches!(self.state, LinkState::Idle) && now >= self.retry_at
    }

    /// Starts an attempt.
    pub(crate) fn start(&mut self, connecting: Connecting<S>) {
        self.state = LinkState::Connecting(connecting);
    }

    /// Takes the stream that an attempt opened, and the client of its session.
    pub(crate) fn open(&mut self, stream: S, client: ControlClient) {
        self.generation = self.generation.wrapping_add(1);
        self.published_freshness = None;
        self.dirty = false;
        self.state = LinkState::Open(Box::new(Session {
            stream,
            client,
            buffer: vec![0; READ_BUFFER],
        }));
    }

    /// The session, while one runs.
    pub(crate) fn session_mut(&mut self) -> Option<&mut Session<S>> {
        match &mut self.state {
            LinkState::Open(session) => Some(session),
            LinkState::Idle | LinkState::Connecting(_) => None,
        }
    }

    /// The session, while one runs.
    pub(crate) fn session(&self) -> Option<&Session<S>> {
        match &self.state {
            LinkState::Open(session) => Some(session),
            LinkState::Idle | LinkState::Connecting(_) => None,
        }
    }

    /// Which session runs; see [`Self::generation`].
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// The session reached `Established` at `at`: the back-off starts again from its first pause.
    pub(crate) fn established(&mut self, at: WallTime) {
        self.backoff.reset();
        self.established_at = Some(at);
    }

    /// The server's wall clock, for `status`.
    pub(crate) fn server_time(&mut self, at: WallTime) {
        self.server_time = Some(at);
    }

    /// The `(roster_serial, time)` of our own witness freshness statement last sent on this session.
    pub(crate) fn published_freshness(&self) -> Option<(Serial, WallTime)> {
        self.published_freshness
    }

    /// Notes that our own witness freshness statement for `(serial, time)` was sent on this session.
    pub(crate) fn mark_freshness_published(&mut self, serial: Serial, time: WallTime) {
        self.published_freshness = Some((serial, time));
    }

    /// A `Notice` from the server, for `status`.
    pub(crate) fn notice(&mut self, text: String) {
        self.last_notice = Some(text);
    }

    /// Ends the session or the attempt: the next attempt is at `now` plus the back-off's next pause, at
    /// least `retry_after` (held to 60 s by the back-off), placed by `jitter`. The pause comes back.
    pub(crate) fn close(
        &mut self,
        why: String,
        retry_after: Option<Duration>,
        jitter: Jitter,
        now: Instant,
    ) -> Duration {
        let pause = self.backoff.next(jitter, retry_after);
        self.state = LinkState::Idle;
        self.retry_at = now + pause;
        self.established_at = None;
        self.server_time = None;
        self.last_error = Some(why);
        self.dirty = false;
        pause
    }

    /// Ends the session without a pause and without counting a failure: the next attempt is due at `now`.
    /// For the first member attempt after an acknowledged enrolment stream ended (decision-log row 103).
    pub(crate) fn close_at_once(&mut self, why: String, now: Instant) {
        self.state = LinkState::Idle;
        self.retry_at = now;
        self.established_at = None;
        self.server_time = None;
        self.last_error = Some(why);
        self.dirty = false;
    }

    /// Puts the next attempt off until `until` without counting a failure: the agent is not ready to open
    /// the stream, for the reason `why`, which `status` shows.
    pub(crate) fn defer(&mut self, until: Instant, why: &str) {
        self.retry_at = self.retry_at.max(until);
        if self.last_error.as_deref() != Some(why) {
            self.last_error = Some(why.to_owned());
        }
    }

    /// When the driver must wake for the stream: the next attempt, or the client's next deadline, as an
    /// instant counted from `origin`, the instant of [`Mono::ZERO`].
    pub(crate) fn wake(&self, origin: Instant) -> Option<Instant> {
        match &self.state {
            LinkState::Idle => self.target.as_ref().map(|_| self.retry_at),
            LinkState::Connecting(_) => None,
            LinkState::Open(session) => session
                .client
                .next_deadline()
                .and_then(|deadline| origin.checked_add(deadline.since_origin())),
        }
    }

    /// The next thing that happens on the stream; never, while there is none. It is cancel-safe: a dropped
    /// read has read nothing, and the attempt stays in the link.
    pub(crate) async fn next_event(&mut self) -> LinkEvent<S> {
        match &mut self.state {
            LinkState::Idle => std::future::pending().await,
            LinkState::Connecting(connecting) => LinkEvent::Connected(connecting.as_mut().await),
            LinkState::Open(session) => LinkEvent::Read(session.stream.read(&mut session.buffer).await),
        }
    }

    /// Writes bytes of the client to the stream, under [`WRITE_TIMEOUT`].
    pub(crate) async fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Some(session) = self.session_mut() else {
            return Err(io::Error::from(io::ErrorKind::NotConnected));
        };
        let write = async {
            session.stream.write_all(bytes).await?;
            session.stream.flush().await
        };
        tokio::time::timeout(WRITE_TIMEOUT, write)
            .await
            .map_err(|_elapsed| io::Error::from(io::ErrorKind::TimedOut))?
    }

    /// Whether a session is established, and since when.
    pub(crate) fn connected_at(&self) -> Option<WallTime> {
        let established = self
            .session()
            .is_some_and(|session| session.client.phase() == Phase::Established);
        self.established_at.filter(|_| established)
    }

    /// The roster serial the client believes the server holds, while a session runs.
    pub(crate) fn server_serial(&self) -> Option<Serial> {
        self.session().and_then(|session| session.client.server_serial())
    }

    /// The server's wall clock, from the session that runs.
    pub(crate) fn last_server_time(&self) -> Option<WallTime> {
        self.server_time
    }

    /// Why the last session or attempt ended.
    pub(crate) fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// The last `Notice` of the server.
    pub(crate) fn last_notice(&self) -> Option<&str> {
        self.last_notice.as_deref()
    }
}

/// The monotonic time of the control client at `at`, counted from `origin`.
pub(crate) fn mono(origin: Instant, at: Instant) -> Mono {
    Mono::from_origin(at.saturating_duration_since(origin))
}

/// Bits from `random` that place a pause in its range; the middle of it if the operating system gives none.
pub(crate) fn jitter(random: &Random) -> Jitter {
    let mut bytes = [0_u8; 4];
    match random.fill(&mut bytes, "back-off jitter") {
        Ok(()) => Jitter::from_bits(u32::from_be_bytes(bytes)),
        Err(_) => Jitter::from_bits(u32::MAX / 2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_daemon_connects_through_hpk0() {
        assert_eq!(TcpConnector::default().device, "hpk0");
    }

    #[test]
    fn the_back_off_is_placed_by_the_agents_random_source() {
        let given = Random::from_fn(|bytes| bytes.copy_from_slice(&[0x12, 0x34, 0x56, 0x78]));
        assert_eq!(jitter(&given), Jitter::from_bits(0x1234_5678));
        assert_eq!(jitter(&given), jitter(&given));
        // The system's source places two pauses alike once in four billion draws; three in a row is
        // a source that does not draw.
        let system = Random::system();
        let drawn = [jitter(&system), jitter(&system), jitter(&system)];
        assert!(drawn[0] != drawn[1] || drawn[1] != drawn[2], "{drawn:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_stream_leaves_through_its_device_or_not_at_all() {
        let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let SocketAddr::V6(destination) = listener.local_addr().unwrap() else {
            panic!("an IPv6 listener");
        };
        let key = hopak_trust::WgSecretKey::from_bytes(&[0xC3; 32]).public_key();
        let target = ControlTarget::new(NodeId::MIN, Ipv6Addr::LOCALHOST, destination, key);
        // Through the device that routes the target, the stream opens. No test connects through the host's
        // own `hpk0`.
        let stream = TcpConnector::through("lo").connect(&target).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), SocketAddr::V6(destination));
        // Through a device that does not exist it fails before a packet leaves: a connector that took any
        // route would reach the listener.
        let error = TcpConnector::through("hpktest-none")
            .connect(&target)
            .await
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(19), "ENODEV: {error}");
    }
}
