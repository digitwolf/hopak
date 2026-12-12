//! The spoke engine: one GotaTun `Device` with one peer, the hub's gateway interface `hpk-gw0`, on the
//! extension's TUN descriptor (DESIGN.md sections 9.1, 9.4 and 11.2).
//!
//! # Threads and ownership
//!
//! The engine builds one tokio multi-thread runtime with two workers, shared by GotaTun and the engine
//! (DESIGN.md section 11.2, decision row 29). One control task owns the `Device` and is its only writer: it
//! takes commands from a bounded queue and watches the device for a fatal error. The public methods are
//! called from the platform's threads, never from a runtime thread: they enqueue a command, and the few
//! that must wait ([`Engine::sleep`], [`Engine::stop`], [`Engine::status`]) wait on a std channel with a
//! timeout, so none can hang the caller (`hpk_sleep` and `hpk_stop` return within 2 s). Log lines go to a
//! queue that the logger thread drains ([`crate::logging`]), so no engine thread waits for the platform's
//! log callback.
//!
//! # What GotaTun does on its own
//!
//! With `PersistentKeepalive` set, GotaTun's timer task (every 250 ms) sends the first keepalive at once,
//! which starts the handshake; afterwards it keeps the NAT mapping alive every 25 s (DESIGN.md section 5.7).
//! Any authenticated packet from the gateway moves the endpoint to its source (roaming). The engine runs no
//! timer of its own (section 6.9).
//!
//! # Getting a packet out now
//!
//! GotaTun 0.10.3 has no "send a keepalive" call. Turning the peer's persistent keepalive off and on again
//! in one configuration write re-arms its "keepalive due" flag, so the next timer tick sends one: on the
//! current session if there is one, otherwise it starts a handshake. The engine does that after a socket
//! swap and after `set_endpoint`, so the hub's kernel learns the new source within about 250 ms instead
//! of at the next 25 s keepalive. A peer without a keepalive is left alone.
//!
//! # A network change right after a bind
//!
//! A swap closes the socket that a handshake initiation may just have left from, after a wake or a start,
//! and the gateway's response then goes to a closed port. While a handshake is in progress GotaTun sends no
//! keepalive (`noise/timers.rs`, `update_timers`), so the nudge cannot help, and the retry waits for
//! `REKEY_TIMEOUT`, 5 s. iOS often reports a path change just after a wake. So a socket younger than
//! `SWAP_HOLD` (1 s) is not swapped at once: the swap is deferred until the socket is that old, and a sleep
//! in between cancels it (the wake binds a fresh socket anyway).
//!
//! # Failures
//!
//! When GotaTun stops on a TUN or UDP error, the engine suspends the device and closes its socket, so a
//! failed engine sends nothing (no keepalives, no rekeys) and holds no socket until the extension stops
//! it; it logs [`crate::logging::Level::Fatal`] once. A resume that fails leaves the engine suspended;
//! the next network change or wake tries again.
//!
//! # Secrets
//!
//! The private key goes to GotaTun as `x25519::StaticSecret`, which wipes itself. GotaTun keeps the preshared
//! key in plain arrays it never wipes, and copies it into every `PeerStats` it returns; the engine wipes each
//! copy it receives, never formats a GotaTun `Peer` (its `Debug` prints the key) and installs no `tracing`
//! subscriber. GotaTun's internal copies are outside our control, and so are the by-value temporaries its
//! API takes (the key arrays in [`Engine::start_with`]). GotaTun 0.10.3 has no way to read a peer's
//! handshake age and counters without copying the preshared key, so each [`Engine::status`] makes one such
//! copy; Swift asks for the status on demand only.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
#[cfg(feature = "backend-gotatun")]
use std::sync::atomic::Ordering;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

#[cfg(feature = "backend-gotatun")]
use gotatun::device::{Device, DeviceTransports, Peer};
#[cfg(feature = "backend-gotatun")]
use gotatun::x25519;
#[cfg(feature = "backend-quinn")]
use hopak_core::IpNet;
#[cfg(feature = "backend-quinn")]
use hopak_proto::WgPublicKey;
use hopak_proto::{AttestationLevel, CertRole, HardwareRot, OsPosture};
#[cfg(feature = "backend-quinn")]
use hopak_trust::WgSecretKey;
#[cfg(feature = "backend-gotatun")]
use ipnetwork::IpNetwork;
use serde_json::json;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
#[cfg(feature = "backend-gotatun")]
use zeroize::Zeroize as _;

use crate::config::{PublicKey, SpokeConfig, canonical_ip};
#[cfg(feature = "backend-gotatun")]
use crate::logging::log;
use crate::options::{CertMode, OptionsError, PqKem, PqSig, SpokeBackend, TunnelOptions, compiled_protocols};
#[cfg(feature = "backend-quinn")]
use crate::quinn_driver::{QuinnSetup, control_quinn};
use crate::tun::{self, Framing};
#[cfg(feature = "backend-gotatun")]
use crate::tun::{TunCounters, TunReader, TunWriter};
#[cfg(feature = "backend-gotatun")]
use crate::udp::{UdpCounters, UdpFactory, UdpSlot};

/// The bound on [`Engine::start`]: building the device binds a socket and spawns tasks, nothing slower.
/// With [`SHUTDOWN_TIMEOUT`] and the log drain ([`crate::logging::DRAIN_TIMEOUT`]), the 3 s bound of a
/// failed `hpk_spoke_start`.
const START_TIMEOUT: Duration = Duration::from_secs(2);
/// The bound on [`Engine::sleep`] (DESIGN.md section 11.2: `hpk_sleep` returns within 2 s).
const SLEEP_TIMEOUT: Duration = Duration::from_secs(2);
/// How long [`Engine::stop`] waits for the device to stop before it shuts the runtime down.
const STOP_TIMEOUT: Duration = Duration::from_millis(1200);
/// How long the control task gives the active backend's own stop, inside [`STOP_TIMEOUT`].
pub(crate) const DEVICE_STOP_TIMEOUT: Duration = Duration::from_millis(900);
/// How long the runtime gets to drop its tasks. With [`STOP_TIMEOUT`] and the log drain
/// ([`crate::logging::DRAIN_TIMEOUT`]), the 2 s bound of `hpk_spoke_stop`.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(300);
/// A socket younger than this is not swapped on a network change; the swap waits until it is this old
/// (see the module documentation). Long enough for a handshake over a slow cellular path.
pub(crate) const SWAP_HOLD: Duration = Duration::from_secs(1);
/// How long [`Engine::status`] waits for fresh numbers before it returns the last ones.
const STATUS_TIMEOUT: Duration = Duration::from_millis(500);
/// Commands waiting for the control task; more is a caller bug, refused with [`EngineError::Busy`].
const COMMAND_QUEUE: usize = 16;

/// Why an engine operation failed.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// The configuration has no `PrivateKey` (a key made in the app); spoke mode needs it in the text.
    #[error("the configuration has no private key")]
    MissingPrivateKey,
    /// The TUN descriptor could not be prepared (made non-blocking or registered).
    #[error("the TUN descriptor cannot be used")]
    Tun(#[source] io::Error),
    /// The runtime could not be built.
    #[error("the runtime cannot be built")]
    Runtime(#[source] io::Error),
    /// GotaTun refused to build the device (for example the UDP socket could not be bound).
    #[cfg(feature = "backend-gotatun")]
    #[error("the WireGuard device cannot be started")]
    Device(#[source] gotatun::device::Error),
    /// `hopak-quinn` refused to open or configure the post-quantum QUIC device.
    #[cfg(feature = "backend-quinn")]
    #[error("the post-quantum QUIC device cannot be started")]
    Quinn(#[source] Box<hopak_quinn::QuinnError>),
    /// A backend `WgBackend` operation failed during startup.
    #[cfg(feature = "backend-quinn")]
    #[error("the tunnel backend failed to configure")]
    Backend(#[source] hopak_core::WgError),
    /// The supplied tunnel options were invalid.
    #[error("invalid tunnel options")]
    Options(#[from] OptionsError),
    /// The requested backend was not compiled into this binary.
    #[error("tunnel backend `{0}` is not compiled into this library")]
    BackendUnavailable(SpokeBackend),
    /// The engine did not answer in time.
    #[error("the engine did not answer in time")]
    Timeout,
    /// The command queue is full.
    #[error("the engine is busy")]
    Busy,
    /// The engine has stopped.
    #[error("the engine is not running")]
    NotRunning,
}

/// The engine's state, as `hpk_spoke_status` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Building the device.
    Starting,
    /// The device runs; whether a session is up shows in the handshake age.
    Running,
    /// Suspended by [`Engine::sleep`]; no socket, no timers.
    Suspended,
    /// GotaTun stopped on a TUN or UDP error; the extension should end the tunnel.
    Failed,
    /// Stopped.
    Stopped,
}

impl State {
    /// The state's name in the status JSON.
    pub const fn as_str(self) -> &'static str {
        match self {
            State::Starting => "starting",
            State::Running => "running",
            State::Suspended => "suspended",
            State::Failed => "failed",
            State::Stopped => "stopped",
        }
    }
}

/// What a network change does to the UDP side; DESIGN.md section 6.8 leaves the choice to spike S6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetChange {
    /// Swap in a fresh socket and keep the sessions, then send a keepalive so the hub roams. The default.
    SwapSocket,
    /// Suspend and resume the device, as Mullvad's iOS client does: a fresh socket and a fresh handshake.
    SuspendResume,
}

/// Why the local Security Posture Verification (SPV) policy refused the gateway's certificate, so the app
/// can explain a failed connection instead of showing a generic timeout. It holds no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureRejectionStatus {
    /// The violated rule, as the policy words it (no key or certificate bytes).
    pub violation: String,
    /// The Hardware Root of Trust the gateway reported, when its certificate carried one.
    pub peer_rot: Option<HardwareRot>,
    /// The OS the gateway reported, when its certificate carried one.
    pub peer_os: Option<OsPosture>,
    /// Unix time (seconds) of the refusal.
    pub at_unix: u64,
}

impl PostureRejectionStatus {
    fn to_json_value(&self) -> serde_json::Value {
        json!({
            "violation": self.violation,
            "peer_rot": self.peer_rot.map(HardwareRot::as_str),
            "peer_os": self.peer_os.as_ref().map(OsPosture::to_claim_value),
            "at_unix": self.at_unix,
        })
    }
}

/// A snapshot of the engine for `hpk_spoke_status`. It holds no secret.
#[derive(Debug, Clone)]
pub struct Status {
    /// The state.
    pub state: State,
    /// Seconds since the current session was established, `None` without a session. A healthy idle
    /// session shows ages up to 180 s, so an old age alone does not mean the tunnel is down (section 5.7).
    /// When the gateway initiated the handshake, GotaTun counts the session from its own response, before
    /// the gateway confirmed it: a preshared-key mismatch then shows an age although nothing passes.
    pub handshake_age_s: Option<u64>,
    /// Bytes received from the gateway: decrypted payload and handshakes; keepalives count 0.
    pub rx_bytes: u64,
    /// Bytes sent to the gateway: whole WireGuard messages, keepalives included.
    pub tx_bytes: u64,
    /// Where the engine sends to the gateway now; IPv4 as plain IPv4.
    pub endpoint: Option<SocketAddr>,
    /// The local UDP port, `None` while suspended.
    pub local_port: Option<u16>,
    /// The last error, as text without values.
    pub last_error: Option<String>,
    /// The gateway's public key.
    pub peer_public_key: PublicKey,
    /// Active tunnel backend (`wireguard` or `quinn`).
    pub backend: SpokeBackend,
    /// Active X.509 certificate mode when `backend` is `quinn`.
    pub cert_mode: Option<CertMode>,
    /// Active post-quantum TLS 1.3 KEM group when `backend` is `quinn`.
    pub pq_kem: Option<PqKem>,
    /// Active post-quantum signature algorithm when `backend` is `quinn`.
    pub pq_sig: Option<PqSig>,
    /// Whether local SPV policy rejects gateways without a hardware Root of Trust.
    pub spv_require_hardware_rot: bool,
    /// Verified Hardware Root of Trust reported by the connected gateway's certificate.
    pub peer_rot: Option<HardwareRot>,
    /// Verified operating system family and version reported by the connected gateway.
    pub peer_os: Option<OsPosture>,
    /// Verified SPV attestation strength reported by the connected gateway.
    pub peer_attestation: Option<AttestationLevel>,
    /// Verified monotonic rotation/posture epoch reported by the connected gateway.
    pub peer_epoch: Option<u64>,
    /// Verified operational roles carried in the connected gateway's certificate.
    pub peer_roles: Vec<CertRole>,
    /// Active physical transport carrier for the gateway (`"udp"` or `"tcp"`).
    pub peer_carrier: Option<&'static str>,
    /// The latest SPV refusal of the gateway's certificate, while no verified gateway posture is held.
    pub last_posture_rejection: Option<PostureRejectionStatus>,
    /// When the numbers were read.
    pub at: Instant,
    /// Packets dropped because the TUN write would have blocked.
    pub tun_write_dropped: u64,
    /// TUN read and write errors.
    pub tun_errors: u64,
    /// Malformed packets read from the TUN.
    pub tun_malformed: u64,
    /// Datagrams dropped because the send would have blocked or no socket was bound.
    pub udp_send_dropped: u64,
    /// Datagrams dropped on receipt because they cannot be WireGuard.
    pub udp_recv_invalid: u64,
    /// UDP send and receive errors.
    pub udp_errors: u64,
}

impl Status {
    /// The status JSON: `{state, handshake_age_s, rx_bytes, tx_bytes, endpoint, last_error, ...}`.
    pub fn to_json(&self) -> String {
        let peer_roles: Vec<&'static str> = self.peer_roles.iter().copied().map(CertRole::as_str).collect();
        let last_posture_rejection = self
            .last_posture_rejection
            .as_ref()
            .map(PostureRejectionStatus::to_json_value);
        json!({
            "state": self.state.as_str(),
            "handshake_age_s": self.handshake_age_s,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "endpoint": self.endpoint.map(|endpoint| endpoint.to_string()),
            "last_error": self.last_error,
            "local_port": self.local_port,
            "peer_public_key": self.peer_public_key.to_string(),
            "backend": self.backend.as_str(),
            "compiled_backends": compiled_protocols().as_str(),
            "cert_mode": self.cert_mode.map(CertMode::as_str),
            "pq_kem": self.pq_kem.map(PqKem::as_str),
            "pq_sig": self.pq_sig.map(PqSig::as_str),
            "spv_require_hardware_rot": self.spv_require_hardware_rot,
            "peer_rot": self.peer_rot.map(HardwareRot::as_str),
            "peer_os": self.peer_os.as_ref().map(OsPosture::to_claim_value),
            "peer_attestation": self.peer_attestation.map(AttestationLevel::as_str),
            "peer_epoch": self.peer_epoch,
            "peer_roles": peer_roles,
            "peer_carrier": self.peer_carrier,
            "last_posture_rejection": last_posture_rejection,
            "drops": {
                "tun_write": self.tun_write_dropped,
                "udp_send": self.udp_send_dropped,
                "udp_recv_invalid": self.udp_recv_invalid,
            },
            "errors": {
                "tun": self.tun_errors,
                "tun_malformed": self.tun_malformed,
                "udp": self.udp_errors,
            },
        })
        .to_string()
    }

    /// The JSON reported when no engine runs: `state` is [`State::Stopped`], or [`State::Starting`] while
    /// one is being built.
    pub fn idle_json(state: State) -> String {
        json!({
            "state": state.as_str(),
            "handshake_age_s": null,
            "rx_bytes": 0,
            "tx_bytes": 0,
            "endpoint": null,
            "last_error": null,
            "compiled_backends": compiled_protocols().as_str(),
            "spv_require_hardware_rot": false,
            "peer_rot": null,
            "peer_os": null,
            "peer_attestation": null,
            "peer_epoch": null,
            "peer_roles": [],
            "peer_carrier": null,
            "last_posture_rejection": null,
        })
        .to_string()
    }
}

/// What the control task is asked to do.
pub(crate) enum Command {
    SetEndpoint(SocketAddr),
    NetChanged,
    Sleep(SyncSender<()>),
    Wake,
    Status(SyncSender<Status>),
    Stop(SyncSender<()>),
}

/// State the control task shares with the callers' threads.
#[derive(Debug)]
pub(crate) struct Shared {
    #[cfg(feature = "backend-gotatun")]
    pub(crate) tun: Arc<TunCounters>,
    #[cfg(feature = "backend-gotatun")]
    pub(crate) udp: Arc<UdpCounters>,
    /// The UDP socket's slot; only the control task and the device change it.
    #[cfg(feature = "backend-gotatun")]
    pub(crate) slot: Arc<UdpSlot>,
    pub(crate) peer: PublicKey,
    /// The last status the control task produced; returned when it does not answer in time.
    pub(crate) last: Mutex<Status>,
}

impl Shared {
    pub(crate) fn last(&self) -> Status {
        self.last.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(crate) fn update(&self, f: impl FnOnce(&mut Status)) {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut last);
        last.at = Instant::now();
    }
}

/// A running spoke engine.
pub struct Engine {
    commands: mpsc::Sender<Command>,
    shared: Arc<Shared>,
    /// Taken by [`Engine::stop`]; dropped only on a caller's thread, never on one of its own.
    runtime: Mutex<Option<Runtime>>,
}

impl fmt::Debug for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Engine")
            .field("peer", &self.shared.peer)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "backend-gotatun")]
type Transports = (UdpFactory, TunWriter, TunReader);

/// Everything the control task needs to build the GotaTun device.
#[cfg(feature = "backend-gotatun")]
struct Setup {
    secret: x25519::StaticSecret,
    peer: Peer,
    peer_key: x25519::PublicKey,
    keepalive: Option<u16>,
    tun_fd: OwnedFd,
    framing: Framing,
    mtu: u16,
    net_change: NetChange,
}

#[cfg(feature = "backend-gotatun")]
fn network(cidr: crate::config::Cidr) -> Option<IpNetwork> {
    IpNetwork::new(cidr.addr(), cidr.prefix()).ok()
}

#[cfg(feature = "backend-quinn")]
fn core_ip_net(cidr: crate::config::Cidr) -> Option<IpNet> {
    IpNet::new(cidr.addr(), cidr.prefix()).ok()
}

impl Engine {
    /// Starts the engine for `config` on the TUN descriptor `tun_fd`, which the engine owns from here on
    /// (the C ABI hands it a duplicate of the system's descriptor). `endpoint` is the gateway's resolved
    /// address; `None` waits for the peer to dial (the hub side in tests). Returns once the device runs, or
    /// within 2 s with an error.
    pub fn start(
        config: &SpokeConfig,
        endpoint: Option<SocketAddr>,
        tun_fd: OwnedFd,
        framing: Framing,
    ) -> Result<Engine, EngineError> {
        Engine::start_with(config, endpoint, tun_fd, framing, NetChange::SwapSocket)
    }

    /// [`Engine::start`] with a choice of what [`Engine::net_changed`] does.
    pub fn start_with(
        config: &SpokeConfig,
        endpoint: Option<SocketAddr>,
        tun_fd: OwnedFd,
        framing: Framing,
        net_change: NetChange,
    ) -> Result<Engine, EngineError> {
        Engine::start_with_options(
            config,
            endpoint,
            tun_fd,
            framing,
            net_change,
            TunnelOptions::default(),
        )
    }

    /// [`Engine::start_with`] plus explicit [`TunnelOptions`] selecting between GotaTun WireGuard and
    /// `hopak-quinn` post-quantum QUIC (`SelfIssued` or `OwnerCa`, CNSA 2.0).
    pub fn start_with_options(
        config: &SpokeConfig,
        endpoint: Option<SocketAddr>,
        tun_fd: OwnedFd,
        framing: Framing,
        net_change: NetChange,
        options: TunnelOptions,
    ) -> Result<Engine, EngineError> {
        options.validate()?;
        let private = config.private_key().ok_or(EngineError::MissingPrivateKey)?;
        let canonical_endpoint = endpoint.map(|ep| SocketAddr::new(canonical_ip(ep.ip()), ep.port()));
        tun::set_nonblocking(&tun_fd).map_err(EngineError::Tun)?;

        // Cap Tokio's blocking pool at 4 threads alongside the 2 async workers so the 50 MiB iOS
        // Packet Tunnel Extension can never spawn Tokio's default 512 blocking threads.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .thread_name("hpk-spoke")
            .enable_io()
            .enable_time()
            .build()
            .map_err(EngineError::Runtime)?;

        let (cert_mode, pq_kem, pq_sig) = match options.backend {
            SpokeBackend::WireGuard => (None, None, None),
            SpokeBackend::Quinn => (
                Some(options.cert_mode),
                Some(options.pq_kem),
                Some(options.pq_sig),
            ),
        };
        #[cfg(feature = "backend-gotatun")]
        let udp = Arc::new(UdpCounters::default());
        let shared = Arc::new(Shared {
            #[cfg(feature = "backend-gotatun")]
            tun: Arc::new(TunCounters::default()),
            #[cfg(feature = "backend-gotatun")]
            slot: UdpSlot::new(Arc::clone(&udp)),
            #[cfg(feature = "backend-gotatun")]
            udp,
            peer: config.peer_public_key(),
            last: Mutex::new(Status {
                state: State::Starting,
                handshake_age_s: None,
                rx_bytes: 0,
                tx_bytes: 0,
                endpoint: canonical_endpoint,
                local_port: None,
                last_error: None,
                peer_public_key: config.peer_public_key(),
                backend: options.backend,
                cert_mode,
                pq_kem,
                pq_sig,
                spv_require_hardware_rot: options.posture_policy.require_hardware_rot,
                peer_rot: None,
                peer_os: None,
                peer_attestation: None,
                peer_epoch: None,
                peer_roles: Vec::new(),
                peer_carrier: None,
                last_posture_rejection: None,
                at: Instant::now(),
                tun_write_dropped: 0,
                tun_errors: 0,
                tun_malformed: 0,
                udp_send_dropped: 0,
                udp_recv_invalid: 0,
                udp_errors: 0,
            }),
        });

        let (commands, queue) = mpsc::channel(COMMAND_QUEUE);
        let (ready_tx, ready_rx) = sync_channel(1);
        let launch = BackendLaunch {
            config,
            private,
            canonical_endpoint,
            tun_fd,
            framing,
            net_change,
            options,
            shared: Arc::clone(&shared),
            queue,
            ready_tx,
        };
        if let Err(err) = spawn_backend(&runtime, launch) {
            shutdown_runtime(runtime);
            return Err(err);
        }

        let started = match ready_rx.recv_timeout(START_TIMEOUT) {
            Ok(result) => result,
            Err(_) => Err(EngineError::Timeout),
        };
        if let Err(err) = started {
            shutdown_runtime(runtime);
            return Err(err);
        }
        Ok(Engine {
            commands,
            shared,
            runtime: Mutex::new(Some(runtime)),
        })
    }

    fn send(&self, command: Command) -> Result<(), EngineError> {
        self.commands.try_send(command).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => EngineError::Busy,
            mpsc::error::TrySendError::Closed(_) => EngineError::NotRunning,
        })
    }

    /// Points the engine at a new gateway address (re-resolution, NAT64 re-synthesis) and keeps the
    /// session. Returns once the command is queued.
    pub fn set_endpoint(&self, endpoint: SocketAddr) -> Result<(), EngineError> {
        self.send(Command::SetEndpoint(SocketAddr::new(
            canonical_ip(endpoint.ip()),
            endpoint.port(),
        )))
    }

    /// The device's path changed: re-binds the UDP side as the engine was started to (see [`NetChange`]).
    /// Returns once the command is queued.
    pub fn net_changed(&self) -> Result<(), EngineError> {
        self.send(Command::NetChanged)
    }

    /// Suspends the device (`sleepWithCompletionHandler`): no socket, no timers, keys and peer kept. Returns
    /// once suspended, or after 2 s with [`EngineError::Timeout`].
    pub fn sleep(&self) -> Result<(), EngineError> {
        let (done_tx, done_rx) = sync_channel(1);
        self.send(Command::Sleep(done_tx))?;
        done_rx
            .recv_timeout(SLEEP_TIMEOUT)
            .map_err(|_| EngineError::Timeout)
    }

    /// Resumes after [`Engine::sleep`] (`wake`): a fresh socket and, as GotaTun clears the sessions on
    /// resume, a fresh handshake. Returns once the command is queued.
    pub fn wake(&self) -> Result<(), EngineError> {
        self.send(Command::Wake)
    }

    /// The current status; the last known one if the control task does not answer within 500 ms.
    pub fn status(&self) -> Status {
        let (reply_tx, reply_rx) = sync_channel(1);
        if self.send(Command::Status(reply_tx)).is_err() {
            return self.shared.last();
        }
        reply_rx
            .recv_timeout(STATUS_TIMEOUT)
            .unwrap_or_else(|_| self.shared.last())
    }

    /// Stops the device, closes the TUN descriptor and the socket, and shuts the runtime down; within 2 s.
    /// A second call does nothing. Must not be called on one of the engine's own threads.
    pub fn stop(&self) {
        let Some(runtime) = self.runtime.lock().unwrap_or_else(PoisonError::into_inner).take() else {
            return;
        };
        let (done_tx, done_rx) = sync_channel(1);
        if self.send(Command::Stop(done_tx)).is_ok() {
            // A timeout is not an error here: shutting the runtime down drops the device all the same.
            let _ = done_rx.recv_timeout(STOP_TIMEOUT);
        }
        shutdown_runtime(runtime);
        self.shared.update(|status| status.state = State::Stopped);
    }
}

fn shutdown_runtime(runtime: Runtime) {
    if tokio::runtime::Handle::try_current().is_ok() {
        // Blocking inside an active runtime context panics; let the runtime wind down in the background.
        runtime.shutdown_background();
    } else {
        runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

struct BackendLaunch<'a> {
    config: &'a SpokeConfig,
    private: &'a crate::config::SecretKey,
    canonical_endpoint: Option<SocketAddr>,
    tun_fd: OwnedFd,
    framing: Framing,
    net_change: NetChange,
    options: TunnelOptions,
    shared: Arc<Shared>,
    queue: mpsc::Receiver<Command>,
    ready_tx: SyncSender<Result<(), EngineError>>,
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "returns Err(BackendUnavailable) when compiled with a single backend feature"
)]
fn spawn_backend(runtime: &Runtime, launch: BackendLaunch<'_>) -> Result<(), EngineError> {
    let BackendLaunch {
        config,
        private,
        canonical_endpoint,
        tun_fd,
        framing,
        net_change,
        options,
        shared,
        queue,
        ready_tx,
    } = launch;
    match options.backend {
        SpokeBackend::WireGuard => {
            #[cfg(feature = "backend-gotatun")]
            {
                // `from` takes the array by value; that stack copy is one that GotaTun's API leaves unwiped.
                let secret = x25519::StaticSecret::from(*private.expose());
                let peer_key = x25519::PublicKey::from(*config.peer_public_key().as_bytes());
                let mut peer = Peer::new(peer_key)
                    .with_allowed_ips(config.allowed_ips().iter().copied().filter_map(network));
                if let Some(psk) = config.preshared_key() {
                    peer = peer.with_preshared_key(*psk.expose());
                }
                if let Some(ep) = canonical_endpoint {
                    peer = peer.with_endpoint(ep);
                }
                peer.keepalive = config.persistent_keepalive();
                let setup = Setup {
                    secret,
                    peer,
                    peer_key,
                    keepalive: config.persistent_keepalive(),
                    tun_fd,
                    framing,
                    mtu: config.mtu(),
                    net_change,
                };
                runtime.spawn(control(setup, shared, queue, ready_tx));
                Ok(())
            }
            #[cfg(not(feature = "backend-gotatun"))]
            {
                let _ = (
                    config,
                    private,
                    canonical_endpoint,
                    tun_fd,
                    framing,
                    net_change,
                    shared,
                    queue,
                    ready_tx,
                );
                Err(EngineError::BackendUnavailable(SpokeBackend::WireGuard))
            }
        }
        SpokeBackend::Quinn => {
            #[cfg(feature = "backend-quinn")]
            {
                let setup = build_quinn_setup(
                    config,
                    private,
                    canonical_endpoint,
                    tun_fd,
                    framing,
                    net_change,
                    options,
                );
                runtime.spawn(control_quinn(setup, shared, queue, ready_tx));
                Ok(())
            }
            #[cfg(not(feature = "backend-quinn"))]
            {
                let _ = (
                    config,
                    private,
                    canonical_endpoint,
                    tun_fd,
                    framing,
                    net_change,
                    shared,
                    queue,
                    ready_tx,
                );
                Err(EngineError::BackendUnavailable(SpokeBackend::Quinn))
            }
        }
    }
}

#[cfg(feature = "backend-quinn")]
fn build_quinn_setup(
    config: &SpokeConfig,
    private: &crate::config::SecretKey,
    endpoint: Option<SocketAddr>,
    tun_fd: OwnedFd,
    framing: Framing,
    net_change: NetChange,
    mut options: TunnelOptions,
) -> QuinnSetup {
    if let Some(seed) = config.quic_seed() {
        options.quic_identity_seed = Some(zeroize::Zeroizing::new(*seed.expose()));
    }
    if options.peer_spki_commit.is_none()
        && let Some(commit) = config.gateway_spki()
    {
        options.peer_spki_commit = Some(*commit);
    }
    QuinnSetup {
        private_key: WgSecretKey::from_bytes(private.expose()),
        peer_key: WgPublicKey::from_bytes(*config.peer_public_key().as_bytes()),
        allowed_ips: config
            .allowed_ips()
            .iter()
            .copied()
            .filter_map(core_ip_net)
            .collect(),
        endpoint,
        keepalive_s: config.persistent_keepalive().unwrap_or(0),
        tun_fd,
        framing,
        mtu: config.mtu(),
        net_change,
        options,
    }
}

/// What the control task remembers between commands.
#[derive(Debug, Default)]
pub(crate) struct Flags {
    /// The backend stopped the device on an error; only a stop follows.
    pub(crate) failed: bool,
    /// The last resume failed; the next network change retries it.
    pub(crate) wake_failed: bool,
    /// When a deferred socket swap is due (see the module documentation).
    pub(crate) swap_at: Option<tokio::time::Instant>,
}

/// What woke the control task.
#[cfg(feature = "backend-gotatun")]
enum Event {
    Failed,
    SwapDue,
    Command(Option<Command>),
}

/// Builds the device, reports the result on `ready`, then serves commands until stopped.
#[cfg(feature = "backend-gotatun")]
async fn control(
    setup: Setup,
    shared: Arc<Shared>,
    mut queue: mpsc::Receiver<Command>,
    ready: SyncSender<Result<(), EngineError>>,
) {
    let slot = Arc::clone(&shared.slot);
    let Setup {
        secret,
        peer,
        peer_key,
        keepalive,
        tun_fd,
        framing,
        mtu,
        net_change,
    } = setup;
    let (writer, reader) = match tun::transports(tun_fd, framing, mtu, Arc::clone(&shared.tun)) {
        Ok(transports) => transports,
        Err(err) => {
            log!(Error, "the TUN descriptor cannot be registered: {err}");
            let _ = ready.try_send(Err(EngineError::Tun(err)));
            return;
        }
    };
    let built = gotatun::device::build()
        .with_udp(UdpFactory::new(Arc::clone(&slot)))
        .with_ip_pair(writer, reader)
        .with_private_key(secret)
        .with_peer(peer)
        .build()
        .await;
    let mut device = match built {
        Ok(device) => device,
        Err(err) => {
            log!(Error, "the WireGuard device cannot be built: {}", chain(&err));
            let _ = ready.try_send(Err(EngineError::Device(err)));
            return;
        }
    };
    let task = Control {
        device: &device,
        slot: &slot,
        shared: &shared,
        peer_key,
        keepalive,
        net_change,
    };
    task.set_state(State::Running, None);
    log!(
        Info,
        "engine started peer={} local_port={} framing={framing:?} mtu={mtu}",
        shared.peer,
        slot.local_port().unwrap_or(0)
    );
    if ready.try_send(Ok(())).is_err() {
        // The caller gave up waiting; it shuts the runtime down.
        return;
    }

    let mut flags = Flags::default();
    let mut stopped = None;
    loop {
        let swap_at = flags.swap_at;
        let event = tokio::select! {
            () = device.wait(), if !flags.failed => Event::Failed,
            // Not polled while no swap is due; the expression is evaluated all the same.
            () = tokio::time::sleep_until(swap_at.unwrap_or_else(tokio::time::Instant::now)),
                if swap_at.is_some() => Event::SwapDue,
            command = queue.recv() => Event::Command(command),
        };
        let task = Control {
            device: &device,
            slot: &slot,
            shared: &shared,
            peer_key,
            keepalive,
            net_change,
        };
        match event {
            Event::Failed => task.fail(&mut flags).await,
            Event::SwapDue => {
                flags.swap_at = None;
                task.swap().await;
            }
            // Every sender is gone: the engine was dropped without a stop.
            Event::Command(None) => break,
            Event::Command(Some(Command::Stop(done))) => {
                stopped = Some(done);
                break;
            }
            Event::Command(Some(command)) => task.serve(command, &mut flags).await,
        }
    }
    slot.clear();
    // Bounded so that a stuck GotaTun lock cannot keep `stop` waiting; the runtime shutdown that follows
    // drops whatever is left, including the TUN descriptor.
    let _ = tokio::time::timeout(DEVICE_STOP_TIMEOUT, device.stop()).await;
    // Queued for the logger thread, which `hpk_spoke_stop` drains after the engine has stopped.
    log!(Info, "engine stopped");
    if let Some(done) = stopped {
        let _ = done.try_send(());
    }
}

/// The control task's view of the device for one command.
#[cfg(feature = "backend-gotatun")]
struct Control<'a> {
    device: &'a Device<Transports>,
    slot: &'a Arc<UdpSlot>,
    shared: &'a Shared,
    peer_key: x25519::PublicKey,
    keepalive: Option<u16>,
    net_change: NetChange,
}

#[cfg(feature = "backend-gotatun")]
impl Control<'_> {
    fn state(&self) -> State {
        self.shared
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .state
    }

    /// Sets the state. Running again means whatever went wrong before is over, so it clears the last
    /// error; other states record `error` when one is given.
    fn set_state(&self, state: State, error: Option<&str>) {
        self.shared.update(|status| {
            status.state = state;
            if state == State::Running {
                status.last_error = None;
            } else if let Some(error) = error {
                status.last_error = Some(error.to_owned());
            }
            status.local_port = self.slot.local_port();
        });
    }

    /// Serves every command but [`Command::Stop`], which ends the loop in [`control`].
    async fn serve(&self, command: Command, flags: &mut Flags) {
        match command {
            Command::SetEndpoint(endpoint) => self.set_endpoint(endpoint).await,
            Command::NetChanged => self.net_changed(flags).await,
            Command::Sleep(done) => {
                self.sleep(flags).await;
                let _ = done.try_send(());
            }
            Command::Wake => self.wake(flags).await,
            Command::Status(reply) => {
                let _ = reply.try_send(self.status().await);
            }
            // The loop in `control` takes a stop before it calls this.
            Command::Stop(_) => {}
        }
    }

    fn record_error(&self, error: String) {
        self.shared.update(|status| status.last_error = Some(error));
    }

    /// GotaTun stopped the device on a TUN or UDP error. Its timer task would still send keepalives and
    /// rekeys, so the hub would see a live session that carries nothing: suspend it and close the socket.
    async fn fail(&self, flags: &mut Flags) {
        flags.failed = true;
        flags.swap_at = None;
        self.device.suspend().await;
        self.slot.clear();
        self.set_state(
            State::Failed,
            Some("GotaTun stopped the tunnel after a TUN or UDP error"),
        );
        log!(
            Fatal,
            "the tunnel failed: GotaTun stopped after a TUN or UDP error"
        );
    }

    /// Re-arms the keepalive so the next timer tick sends one (see the module documentation).
    async fn nudge(&self) {
        let Some(seconds) = self.keepalive else {
            return;
        };
        let key = self.peer_key;
        let written = self
            .device
            .write(async |device| {
                device.modify_peer(&key, |peer| peer.set_keepalive(None)).await;
                device
                    .modify_peer(&key, |peer| peer.set_keepalive(Some(seconds)))
                    .await
            })
            .await;
        if let Err(err) = written {
            log!(Warn, "keepalive nudge failed: {}", chain(&err));
        }
    }

    async fn set_endpoint(&self, endpoint: SocketAddr) {
        let key = self.peer_key;
        let written = self
            .device
            .write(async |device| {
                device
                    .modify_peer(&key, |peer| peer.set_endpoint(Some(endpoint)))
                    .await
            })
            .await;
        match written {
            Ok(true) => {
                log!(Info, "endpoint set endpoint={endpoint}");
                if self.state() == State::Running {
                    self.nudge().await;
                }
            }
            Ok(false) => log!(Error, "endpoint not set: the peer is missing"),
            Err(err) => {
                log!(Error, "endpoint not set: {}", chain(&err));
                self.record_error(format!("set_endpoint: {}", chain(&err)));
            }
        }
    }

    async fn net_changed(&self, flags: &mut Flags) {
        if flags.failed {
            // The extension ends the tunnel.
            return;
        }
        match self.state() {
            State::Running => {}
            State::Suspended if flags.wake_failed => {
                // The last resume failed, perhaps for want of a network; this one may have it.
                log!(Info, "network changed: retrying the failed resume");
                self.wake(flags).await;
                return;
            }
            // Suspended: the wake binds a fresh socket.
            _ => return,
        }
        match self.net_change {
            NetChange::SwapSocket => {
                let age = self.slot.bound_for().unwrap_or(SWAP_HOLD);
                if age < SWAP_HOLD {
                    if flags.swap_at.is_none() {
                        let wait = SWAP_HOLD.saturating_sub(age);
                        flags.swap_at = Some(tokio::time::Instant::now() + wait);
                        log!(
                            Info,
                            "network changed: the socket is {} ms old, swap in {} ms",
                            age.as_millis(),
                            wait.as_millis()
                        );
                    }
                    return;
                }
                flags.swap_at = None;
                self.swap().await;
            }
            NetChange::SuspendResume => {
                self.sleep(flags).await;
                self.wake(flags).await;
            }
        }
    }

    /// Puts a fresh socket in the slot, keeping the session, and nudges the keepalive so the hub roams.
    async fn swap(&self) {
        if self.state() != State::Running {
            return;
        }
        match self.slot.rebind(0) {
            Ok(local) => {
                log!(Info, "network changed: new socket local_port={}", local.port());
                self.set_state(State::Running, None);
                self.nudge().await;
            }
            Err(err) => {
                // No usable network yet; the old socket stays, and the next change tries again.
                log!(Warn, "network changed: no new socket: {err}");
                self.record_error(format!("net_changed: {err}"));
            }
        }
    }

    async fn sleep(&self, flags: &mut Flags) {
        // The wake binds a fresh socket, so a deferred swap has nothing left to do.
        flags.swap_at = None;
        if self.state() != State::Running {
            return;
        }
        self.device.suspend().await;
        self.slot.clear();
        self.set_state(State::Suspended, None);
        log!(Info, "engine suspended");
    }

    async fn wake(&self, flags: &mut Flags) {
        if flags.failed || self.state() != State::Suspended {
            return;
        }
        match self.device.resume().await {
            Ok(()) => {
                flags.wake_failed = false;
                self.set_state(State::Running, None);
                log!(
                    Info,
                    "engine resumed local_port={}",
                    self.slot.local_port().unwrap_or(0)
                );
            }
            Err(err) => {
                // GotaTun has cleared its suspended flag but has no connection; suspending again makes
                // the next wake or network change retry instead of being a no-op.
                flags.wake_failed = true;
                self.device.suspend().await;
                self.slot.clear();
                let text = chain(&err);
                log!(
                    Error,
                    "resume failed, the next network change or wake retries: {text}"
                );
                self.set_state(State::Suspended, Some(&format!("wake: {text}")));
            }
        }
    }

    async fn status(&self) -> Status {
        let mut peers = self.device.peers().await;
        let mut found = None;
        for stats in &mut peers {
            // GotaTun copies the preshared key into every snapshot; wipe each copy before it drops.
            stats.peer.preshared_key.zeroize();
            if stats.peer.public_key == self.peer_key {
                found = Some((
                    stats.stats.last_handshake.map(|age| age.as_secs()),
                    stats.stats.rx_bytes,
                    stats.stats.tx_bytes,
                    stats.peer.endpoint,
                ));
            }
        }
        drop(peers);
        let tun = &self.shared.tun;
        let udp = &self.shared.udp;
        let load = |counter: &std::sync::atomic::AtomicU64| counter.load(Ordering::Relaxed);
        let local_port = self.slot.local_port();
        self.shared.update(|status| {
            if let Some((age, rx, tx, endpoint)) = found {
                status.handshake_age_s = age;
                status.rx_bytes = u64::try_from(rx).unwrap_or(u64::MAX);
                status.tx_bytes = u64::try_from(tx).unwrap_or(u64::MAX);
                status.endpoint = endpoint.map(|ep| SocketAddr::new(canonical_ip(ep.ip()), ep.port()));
            }
            status.local_port = local_port;
            status.tun_write_dropped = load(&tun.write_dropped);
            status.tun_errors = load(&tun.read_errors).saturating_add(load(&tun.write_errors));
            status.tun_malformed = load(&tun.read_malformed);
            status.udp_send_dropped = load(&udp.send_dropped);
            status.udp_recv_invalid = load(&udp.recv_invalid);
            status.udp_errors = load(&udp.send_errors).saturating_add(load(&udp.recv_errors));
        });
        self.shared.last()
    }
}

/// An error and its causes on one line, for a log line or the status (DESIGN.md section 12.4).
pub(crate) fn chain(err: &dyn std::error::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Engine>();
    assert_send_sync::<EngineError>();
    assert!(
        size_of::<EngineError>() <= 96,
        "keep EngineError compact to avoid large Result stack frames"
    );
};

// The device's transports satisfy GotaTun's bounds; spelled out so a GotaTun update that changes them
// fails here, next to the cause.
#[cfg(feature = "backend-gotatun")]
const _: () = {
    const fn assert_transports<T: DeviceTransports>() {}
    assert_transports::<Transports>();
};

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::unix::net::{UnixDatagram, UnixStream};

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use zeroize::Zeroizing;

    use super::*;
    use crate::config;

    fn random_key() -> Zeroizing<String> {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        std::fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(bytes.as_mut_slice())
            .unwrap();
        Zeroizing::new(STANDARD.encode(bytes.as_slice()))
    }

    /// An engine with one peer that never answers (no endpoint, no keepalive): nothing leaves it, which
    /// is all these tests need.
    fn start(tun: OwnedFd) -> Engine {
        let text = Zeroizing::new(format!(
            "[Interface]\nPrivateKey = {}\nAddress = 100.80.7.20/32\n[Peer]\nPublicKey = {}\n\
             AllowedIPs = 100.80.7.0/24\n",
            random_key().as_str(),
            random_key().as_str()
        ));
        Engine::start(&config::parse(&text).unwrap(), None, tun, Framing::Plain).unwrap()
    }

    fn wait_for(engine: &Engine, what: &str, done: impl Fn(&Status) -> bool) -> Status {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let status = engine.status();
            if done(&status) {
                return status;
            }
            assert!(Instant::now() < deadline, "{what}: {}", status.to_json());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Regression (review): a network change right after a wake swapped the socket that the handshake
    /// initiation had just left from, so the response was lost and the handshake waited 5 s. The swap of a
    /// fresh socket is now deferred, not dropped, and a sleep cancels it.
    #[test]
    fn a_swap_of_a_fresh_socket_waits_and_a_sleep_cancels_it() {
        let _serial = crate::logging::tests::SINK_TESTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (engine_end, _tun) = UnixDatagram::pair().unwrap();
        let engine = start(OwnedFd::from(engine_end));
        let first = engine.status().local_port.unwrap();
        engine.net_changed().unwrap();
        // Commands run in order, so this status follows the network change.
        assert_eq!(engine.status().local_port, Some(first), "swapped at once");
        let swapped = wait_for(&engine, "the deferred swap", |s| {
            s.local_port.is_some_and(|p| p != first)
        });
        assert!(swapped.last_error.is_none(), "{}", swapped.to_json());

        // Right after the swap the socket is fresh again; a sleep before the swap is due cancels it.
        engine.net_changed().unwrap();
        engine.sleep().unwrap();
        engine.wake().unwrap();
        let awake = wait_for(&engine, "awake", |s| s.state == State::Running);
        std::thread::sleep(SWAP_HOLD + Duration::from_millis(300));
        assert_eq!(
            engine.status().local_port,
            awake.local_port,
            "a swap deferred before the sleep ran after the wake"
        );
        engine.stop();
    }

    /// Regression (review): a failed resume left the engine suspended until the next system wake, and its
    /// error stayed in the status after the engine ran again.
    #[cfg(feature = "backend-gotatun")]
    #[test]
    fn a_failed_resume_is_retried_on_a_network_change_and_its_error_cleared() {
        let _serial = crate::logging::tests::SINK_TESTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (engine_end, _tun) = UnixDatagram::pair().unwrap();
        let text = Zeroizing::new(format!(
            "[Interface]\nPrivateKey = {}\nAddress = 100.80.7.20/32\n[Peer]\nPublicKey = {}\n\
             AllowedIPs = 100.80.7.0/24\n",
            random_key().as_str(),
            random_key().as_str()
        ));
        let cfg = config::parse(&text).unwrap();
        let wg_opts = TunnelOptions {
            backend: SpokeBackend::WireGuard,
            ..TunnelOptions::default()
        };
        let engine = Engine::start_with_options(
            &cfg,
            None,
            OwnedFd::from(engine_end),
            Framing::Plain,
            NetChange::SwapSocket,
            wg_opts,
        )
        .unwrap();
        engine.sleep().unwrap();
        engine
            .shared
            .slot
            .fail_binds
            .store(1, std::sync::atomic::Ordering::Relaxed);
        engine.wake().unwrap();
        let failed = engine.status();
        assert_eq!(failed.state, State::Suspended, "{}", failed.to_json());
        assert!(
            failed
                .last_error
                .as_deref()
                .is_some_and(|e| e.starts_with("wake: ")),
            "{}",
            failed.to_json()
        );
        assert_eq!(failed.local_port, None);

        engine.net_changed().unwrap();
        let running = engine.status();
        assert_eq!(running.state, State::Running, "{}", running.to_json());
        assert!(running.local_port.is_some());
        assert!(running.last_error.is_none(), "{}", running.to_json());
        engine.stop();
    }

    /// Regression (review): after a backend stops on a TUN error, it must release its socket and
    /// stay failed until stopped so the hub does not see a live session that carries nothing.
    #[test]
    fn a_failed_device_is_suspended_and_holds_no_socket() {
        let _serial = crate::logging::tests::SINK_TESTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // A stream pair, unlike a datagram pair, reports EOF when the other side closes; the TUN
        // reader turns that into a fatal failure on both GotaTun and QuinnBackend.
        let (engine_end, tun) = UnixStream::pair().unwrap();
        let engine = start(OwnedFd::from(engine_end));
        assert!(engine.status().local_port.is_some());
        drop(tun);
        let failed = wait_for(&engine, "failed", |s| s.state == State::Failed);
        assert_eq!(failed.local_port, None, "{}", failed.to_json());
        assert!(failed.last_error.is_some());
        // Nothing brings a failed engine back but a stop.
        engine.net_changed().unwrap();
        engine.wake().unwrap();
        let after = engine.status();
        assert_eq!(after.state, State::Failed);
        assert_eq!(after.local_port, None);
        engine.stop();
    }

    #[test]
    fn options_error_chain_is_not_duplicated() {
        let opt_err = TunnelOptions::from_json(r#"{"quic_port": 0}"#).unwrap_err();
        let opt_msg = opt_err.to_string();
        let engine_err = EngineError::from(opt_err);
        assert_eq!(engine_err.to_string(), "invalid tunnel options");
        assert_eq!(chain(&engine_err), format!("invalid tunnel options: {opt_msg}"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn failed_start_inside_active_tokio_runtime_does_not_panic() {
        let _serial = crate::logging::tests::SINK_TESTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let text = Zeroizing::new(format!(
            "[Interface]\nPrivateKey = {}\nAddress = 100.80.7.20/32\n[Peer]\nPublicKey = {}\n\
             AllowedIPs = 100.80.7.0/24\n",
            random_key().as_str(),
            random_key().as_str()
        ));
        let cfg = config::parse(&text).unwrap();
        // Regular files pass `fcntl(O_NONBLOCK)` in `Engine::start_with_options` after the inner
        // runtime is built, then fail `epoll_ctl` (`AsyncFd::new`) inside the spawned task,
        // exercising `shutdown_runtime` on the failure path while a Tokio runtime is active.
        let regular_file = std::fs::File::open("Cargo.toml").unwrap();
        let res = Engine::start(&cfg, None, OwnedFd::from(regular_file), Framing::Plain);
        match res {
            #[cfg(feature = "backend-quinn")]
            Err(err) => assert!(
                matches!(err, EngineError::Tun(_) | EngineError::Backend(_)),
                "{err:?}"
            ),
            #[cfg(not(feature = "backend-quinn"))]
            Err(err) => assert!(matches!(err, EngineError::Tun(_)), "{err:?}"),
            Ok(engine) => engine.stop(),
        }
    }

    #[cfg(feature = "backend-quinn")]
    #[test]
    fn quinn_failed_device_releases_socket_and_stays_failed() {
        let _serial = crate::logging::tests::SINK_TESTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (engine_end, tun) = UnixStream::pair().unwrap();
        let text = Zeroizing::new(format!(
            "[Interface]\nPrivateKey = {}\nAddress = 100.80.7.20/32\n[Peer]\nPublicKey = {}\n\
             AllowedIPs = 100.80.7.0/24\n",
            random_key().as_str(),
            random_key().as_str()
        ));
        let opts = TunnelOptions {
            backend: SpokeBackend::Quinn,
            ..TunnelOptions::default()
        };
        let engine = Engine::start_with_options(
            &config::parse(&text).unwrap(),
            None,
            OwnedFd::from(engine_end),
            Framing::Plain,
            NetChange::SwapSocket,
            opts,
        )
        .unwrap();
        assert!(engine.status().local_port.is_some());
        drop(tun);
        let failed = wait_for(&engine, "quinn failed", |s| s.state == State::Failed);
        assert_eq!(failed.local_port, None, "{}", failed.to_json());
        assert!(failed.last_error.is_some());
        engine.net_changed().unwrap();
        engine.wake().unwrap();
        assert_eq!(engine.status().state, State::Failed);
        assert_eq!(engine.status().local_port, None);
        engine.stop();
    }
}
