//! Control-task driver running [`hopak_quinn::QuinnBackend`] as a sibling backend inside
//! [`crate::Engine`].
//!
//! Shares the exact lifecycle contract of the GotaTun driver (`DESIGN.md` section 11.2):
//! - `SetEndpoint`: updates the peer endpoint in `PeerMuxState` and immediately nudges with a
//!   0-byte keepalive datagram so the hub roams without waiting 25 s.
//! - `NetChanged`: honors `SWAP_HOLD` (1 s) so a path callback right after wake never breaks a
//!   handshake in flight; `SwapSocket` hitlessly rebinds the UDP socket via `rebind_udp` keeping
//!   the live PQC mTLS session alive; `SuspendResume` sleeps and wakes.
//! - `Sleep`: deterministically closes the QUIC endpoint and UDP socket (`backend.close().await`),
//!   leaving zero sockets and zero timers while keeping the `tun_fd` duplicate for `Wake`.
//! - `Wake`: opens a fresh `QuinnBackend` over a clone of `tun_fd` and establishes a fresh PQC
//!   mTLS session.
//! - `Stop`: closes `QuinnBackend` and drops `tun_fd` before signalling completion.

use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use hopak_core::{DeviceId, DeviceSpec, IpNet, PeerOp, WgBackend as _};
use hopak_proto::WgPublicKey;
use hopak_quinn::{
    Framing as QuinnFraming, LeafClaims, PeerCarrier, PostureRejection, QuicIdentitySeed, QuicSpkiCommit,
    QuinnBackend, TunOpener,
};
use hopak_trust::WgSecretKey;
use tokio::sync::{mpsc, watch};

use crate::config::canonical_ip;
use crate::engine::{
    Command, DEVICE_STOP_TIMEOUT, EngineError, Flags, NetChange, PostureRejectionStatus, SWAP_HOLD, Shared,
    State, Status, chain,
};
use crate::logging::log;
use crate::options::TunnelOptions;
use crate::tun::Framing;

/// Parameters owned by the `QuinnBackend` control task for its lifetime (allowing suspend/wake).
pub(crate) struct QuinnSetup {
    pub(crate) private_key: WgSecretKey,
    pub(crate) peer_key: WgPublicKey,
    pub(crate) allowed_ips: Vec<IpNet>,
    pub(crate) endpoint: Option<SocketAddr>,
    pub(crate) keepalive_s: u16,
    pub(crate) tun_fd: OwnedFd,
    pub(crate) framing: Framing,
    pub(crate) mtu: u16,
    pub(crate) net_change: NetChange,
    pub(crate) options: TunnelOptions,
}

const fn map_framing(framing: Framing) -> QuinnFraming {
    match framing {
        Framing::Plain => QuinnFraming::Plain,
        Framing::Utun => QuinnFraming::Utun,
    }
}

struct ActiveQuinn {
    backend: QuinnBackend,
    egress_closed: watch::Receiver<bool>,
    bound_at: Instant,
}

/// Builds and configures a live [`QuinnBackend`] using a duplicated `tun_fd` so the caller keeps
/// ownership of `tun_fd` across `Sleep`/`Wake` cycles.
async fn start_quinn_backend(
    setup: &QuinnSetup,
    endpoint: Option<SocketAddr>,
) -> Result<ActiveQuinn, EngineError> {
    let dup = setup.tun_fd.try_clone().map_err(EngineError::Tun)?;
    let slot = Arc::new(std::sync::Mutex::new(Some(dup)));
    let framing = map_framing(setup.framing);
    let opener: TunOpener = Arc::new(move |_ifname, _mtu| {
        let fd = slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "spoke TUN descriptor already taken",
                )
            })?;
        Ok((fd, framing))
    });

    let mut backend = QuinnBackend::open(DeviceId::Gateway, setup.options.to_quinn_settings(), Some(opener))
        .map_err(|err| EngineError::Quinn(Box::new(err)))?;
    if let Some(seed) = &setup.options.quic_identity_seed {
        backend = backend.with_identity_seed(QuicIdentitySeed::from_bytes(seed));
    }
    if let Some(commit) = setup.options.peer_spki_commit {
        backend.pin_peer_spki(setup.peer_key, QuicSpkiCommit::from_bytes(commit));
    }

    let spec = DeviceSpec {
        device: DeviceId::Gateway,
        private_key: WgSecretKey::from_bytes(setup.private_key.expose_bytes()),
        listen_port: 0,
        mtu: setup.mtu,
    };
    backend.configure(&spec).await.map_err(EngineError::Backend)?;

    let op = PeerOp::Upsert {
        key: setup.peer_key,
        psk: None,
        allowed_ips: setup.allowed_ips.clone(),
        keepalive_s: setup.keepalive_s,
        initial_endpoint: endpoint,
    };
    backend.apply(&[op]).await.map_err(EngineError::Backend)?;
    let egress_closed = backend
        .subscribe_egress_closed()
        .unwrap_or_else(|| watch::channel(false).1);

    Ok(ActiveQuinn {
        backend,
        egress_closed,
        bound_at: Instant::now(),
    })
}

enum QuinnEvent {
    Failed,
    SwapDue,
    Command(Option<Command>),
}

/// Control loop driving a `QuinnBackend` instance on the engine's Tokio runtime.
pub(crate) async fn control_quinn(
    setup: QuinnSetup,
    shared: Arc<Shared>,
    mut queue: mpsc::Receiver<Command>,
    ready: SyncSender<Result<(), EngineError>>,
) {
    let mut current_endpoint = setup.endpoint;
    let active = match start_quinn_backend(&setup, current_endpoint).await {
        Ok(active) => active,
        Err(err) => {
            log!(Error, "the QUIC PQC device cannot be built: {}", chain(&err));
            let _ = ready.try_send(Err(err));
            return;
        }
    };
    let local_port = active.backend.local_udp_addr().map(|addr| addr.port());
    shared.update(|status| {
        status.state = State::Running;
        status.last_error = None;
        status.local_port = local_port;
        status.endpoint = current_endpoint;
    });
    log!(
        Info,
        "engine started backend=quinn peer={} local_port={} framing={:?} mtu={} cert_mode={} kem={} sig={}",
        shared.peer,
        local_port.unwrap_or(0),
        setup.framing,
        setup.mtu,
        setup.options.cert_mode,
        setup.options.pq_kem,
        setup.options.pq_sig,
    );
    if ready.try_send(Ok(())).is_err() {
        let mut active = active;
        active.backend.close().await;
        return;
    }

    let mut active = Some(active);
    let mut flags = Flags::default();
    let mut stopped = None;
    let (_idle_tx, mut idle_rx) = watch::channel(false);

    loop {
        let swap_at = flags.swap_at;
        let watch_egress = active.is_some() && !flags.failed;
        let egress_rx = active.as_mut().map_or(&mut idle_rx, |a| &mut a.egress_closed);
        // CANCELLATION SAFETY: `watch::Receiver::wait_for` is level-triggered and cancel-safe (a
        // `true` state is never lost across loop iterations), `tokio::time::sleep_until` is
        // stateless and re-derived from `flags.swap_at`, and `mpsc::Receiver::recv` is cancel-safe.
        let event = tokio::select! {
            res = egress_rx.wait_for(|&closed| closed), if watch_egress => {
                if res.is_ok() {
                    QuinnEvent::Failed
                } else {
                    continue;
                }
            }
            () = tokio::time::sleep_until(swap_at.unwrap_or_else(tokio::time::Instant::now)),
                if swap_at.is_some() => QuinnEvent::SwapDue,
            command = queue.recv() => QuinnEvent::Command(command),
        };
        match event {
            QuinnEvent::Failed => fail_quinn(&shared, &mut active, &mut flags).await,
            QuinnEvent::SwapDue => {
                flags.swap_at = None;
                swap_udp(&mut active, &shared);
            }
            QuinnEvent::Command(None) => break,
            QuinnEvent::Command(Some(Command::Stop(done))) => {
                stopped = Some(done);
                break;
            }
            QuinnEvent::Command(Some(cmd)) => {
                serve_command(
                    cmd,
                    &setup,
                    &shared,
                    &mut active,
                    &mut current_endpoint,
                    &mut flags,
                )
                .await;
            }
        }
    }

    if let Some(mut running) = active.take() {
        let _ = tokio::time::timeout(DEVICE_STOP_TIMEOUT, running.backend.close()).await;
    }
    // Drop `setup` (including `tun_fd` and `private_key`) before notifying `Engine::stop` so the
    // caller observes the closed TUN descriptor immediately on return.
    drop(setup);
    log!(Info, "engine stopped");
    if let Some(done) = stopped {
        let _ = done.try_send(());
    }
}

async fn fail_quinn(shared: &Shared, active: &mut Option<ActiveQuinn>, flags: &mut Flags) {
    flags.failed = true;
    flags.swap_at = None;
    if let Some(mut running) = active.take() {
        let _ = tokio::time::timeout(DEVICE_STOP_TIMEOUT, running.backend.close()).await;
    }
    shared.update(|status| {
        status.state = State::Failed;
        status.local_port = None;
        status.handshake_age_s = None;
        clear_peer_posture(status);
        status.last_error =
            Some("the post-quantum QUIC engine stopped after a TUN descriptor failure".to_owned());
    });
    log!(
        Fatal,
        "the tunnel failed: the post-quantum QUIC tunnel descriptor closed"
    );
}

fn current_state(shared: &Shared) -> State {
    shared.last.lock().unwrap_or_else(PoisonError::into_inner).state
}

async fn serve_command(
    command: Command,
    setup: &QuinnSetup,
    shared: &Shared,
    active: &mut Option<ActiveQuinn>,
    current_endpoint: &mut Option<SocketAddr>,
    flags: &mut Flags,
) {
    match command {
        Command::SetEndpoint(endpoint) => {
            *current_endpoint = Some(endpoint);
            if let Some(running) = active.as_mut() {
                let op = PeerOp::SetEndpoint {
                    key: setup.peer_key,
                    endpoint,
                };
                match running.backend.apply(&[op]).await {
                    Ok(()) => {
                        shared.update(|status| status.endpoint = Some(endpoint));
                        log!(Info, "endpoint set endpoint={endpoint}");
                    }
                    Err(err) => {
                        let text = chain(&err);
                        log!(Error, "endpoint not set: {text}");
                        shared.update(|status| status.last_error = Some(format!("set_endpoint: {text}")));
                    }
                }
            } else {
                shared.update(|status| status.endpoint = Some(endpoint));
            }
        }
        Command::NetChanged => {
            handle_net_changed(setup, shared, active, *current_endpoint, flags).await;
        }
        Command::Sleep(done) => {
            sleep_quinn(shared, active, flags).await;
            let _ = done.try_send(());
        }
        Command::Wake => {
            wake_quinn(setup, shared, active, *current_endpoint, flags).await;
        }
        Command::Status(reply) => {
            let snap = snapshot_quinn(setup, shared, active, *current_endpoint).await;
            let _ = reply.try_send(snap);
        }
        Command::Stop(_) => {}
    }
}

async fn handle_net_changed(
    setup: &QuinnSetup,
    shared: &Shared,
    active: &mut Option<ActiveQuinn>,
    current_endpoint: Option<SocketAddr>,
    flags: &mut Flags,
) {
    if flags.failed {
        return;
    }
    match current_state(shared) {
        State::Running => {}
        State::Suspended if flags.wake_failed => {
            log!(Info, "network changed: retrying the failed resume");
            wake_quinn(setup, shared, active, current_endpoint, flags).await;
            return;
        }
        _ => return,
    }
    match setup.net_change {
        NetChange::SwapSocket => {
            let age = active
                .as_ref()
                .map_or(SWAP_HOLD, |running| running.bound_at.elapsed());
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
            swap_udp(active, shared);
        }
        NetChange::SuspendResume => {
            sleep_quinn(shared, active, flags).await;
            wake_quinn(setup, shared, active, current_endpoint, flags).await;
        }
    }
}

fn swap_udp(active: &mut Option<ActiveQuinn>, shared: &Shared) {
    if current_state(shared) != State::Running {
        return;
    }
    let Some(running) = active.as_mut() else {
        return;
    };
    match running.backend.rebind_udp() {
        Ok(local) => {
            running.bound_at = Instant::now();
            shared.update(|status| {
                status.state = State::Running;
                status.last_error = None;
                status.local_port = Some(local.port());
            });
            log!(
                Info,
                "network changed: new QUIC socket local_port={}",
                local.port()
            );
        }
        Err(err) => {
            let text = chain(&err);
            log!(Warn, "network changed: no new QUIC socket: {text}");
            shared.update(|status| status.last_error = Some(format!("net_changed: {text}")));
        }
    }
}

async fn sleep_quinn(shared: &Shared, active: &mut Option<ActiveQuinn>, flags: &mut Flags) {
    flags.swap_at = None;
    if current_state(shared) != State::Running {
        return;
    }
    if let Some(mut running) = active.take() {
        running.backend.close().await;
    }
    shared.update(|status| {
        status.state = State::Suspended;
        status.local_port = None;
        status.handshake_age_s = None;
        clear_peer_posture(status);
    });
    log!(Info, "engine suspended");
}

async fn wake_quinn(
    setup: &QuinnSetup,
    shared: &Shared,
    active: &mut Option<ActiveQuinn>,
    current_endpoint: Option<SocketAddr>,
    flags: &mut Flags,
) {
    if flags.failed || current_state(shared) != State::Suspended {
        return;
    }
    match start_quinn_backend(setup, current_endpoint).await {
        Ok(running) => {
            let port = running.backend.local_udp_addr().map(|addr| addr.port());
            *active = Some(running);
            flags.wake_failed = false;
            shared.update(|status| {
                status.state = State::Running;
                status.last_error = None;
                status.local_port = port;
            });
            log!(Info, "engine resumed local_port={}", port.unwrap_or(0));
        }
        Err(err) => {
            flags.wake_failed = true;
            let text = chain(&err);
            log!(
                Error,
                "resume failed, the next network change or wake retries: {text}"
            );
            shared.update(|status| {
                status.state = State::Suspended;
                status.local_port = None;
                status.last_error = Some(format!("wake: {text}"));
            });
        }
    }
}

fn clear_peer_posture(status: &mut Status) {
    status.peer_rot = None;
    status.peer_os = None;
    status.peer_attestation = None;
    status.peer_epoch = None;
    status.peer_roles.clear();
    status.peer_carrier = None;
    status.last_posture_rejection = None;
}

/// Keeps the newest refusal of `peer_key`'s certificate (the backend lists them newest first).
fn latest_rejection_of(
    rejections: Vec<PostureRejection>,
    peer_key: WgPublicKey,
) -> Option<PostureRejectionStatus> {
    rejections
        .into_iter()
        .find(|rejection| rejection.peer_key == peer_key)
        .map(|rejection| PostureRejectionStatus {
            violation: rejection.violation.to_string(),
            peer_rot: rejection.peer_rot,
            peer_os: rejection.peer_os,
            at_unix: rejection.at_unix,
        })
}

fn apply_peer_claims(
    status: &mut Status,
    claims: Option<LeafClaims>,
    rejection: Option<PostureRejectionStatus>,
) {
    // A gateway whose posture is verified now passed the policy; an older refusal would only mislead.
    status.last_posture_rejection = if claims.is_some() { None } else { rejection };
    if let Some(claims) = claims {
        if let Some(posture) = claims.posture {
            status.peer_rot = Some(posture.rot);
            status.peer_os = Some(posture.os);
            status.peer_attestation = Some(posture.attestation);
            status.peer_epoch = Some(posture.posture_epoch);
        } else {
            status.peer_rot = None;
            status.peer_os = None;
            status.peer_attestation = None;
            status.peer_epoch = None;
        }
        status.peer_roles = claims.roles.into_iter().collect();
    } else {
        status.peer_rot = None;
        status.peer_os = None;
        status.peer_attestation = None;
        status.peer_epoch = None;
        status.peer_roles.clear();
    }
}

async fn snapshot_quinn(
    setup: &QuinnSetup,
    shared: &Shared,
    active: &mut Option<ActiveQuinn>,
    current_endpoint: Option<SocketAddr>,
) -> Status {
    let mut found: Option<(Option<Duration>, u64, u64, Option<SocketAddr>)> = None;
    let mut local_port = None;
    let mut peer_claims = None;
    let mut peer_carrier = None;
    let mut rejection = None;
    if let Some(running) = active.as_mut() {
        local_port = running.backend.local_udp_addr().map(|addr| addr.port());
        peer_claims = running.backend.peer_posture(&setup.peer_key);
        peer_carrier = running
            .backend
            .peer_carrier(&setup.peer_key)
            .map(PeerCarrier::as_str);
        rejection = latest_rejection_of(running.backend.posture_rejections(), setup.peer_key);
        if let Ok(peers) = running.backend.snapshot().await
            && let Some(peer) = peers.into_iter().find(|p| p.key == setup.peer_key)
        {
            found = Some((peer.handshake_age, peer.rx_bytes, peer.tx_bytes, peer.endpoint));
        }
    }
    shared.update(|status| {
        if let Some((age, rx, tx, endpoint)) = found {
            status.handshake_age_s = age.map(|d| d.as_secs());
            status.rx_bytes = rx;
            status.tx_bytes = tx;
            status.endpoint = endpoint
                .or(current_endpoint)
                .map(|ep| SocketAddr::new(canonical_ip(ep.ip()), ep.port()));
        } else {
            status.endpoint = current_endpoint.map(|ep| SocketAddr::new(canonical_ip(ep.ip()), ep.port()));
        }
        status.local_port = local_port;
        status.peer_carrier = peer_carrier;
        apply_peer_claims(status, peer_claims, rejection);
    });
    shared.last()
}
