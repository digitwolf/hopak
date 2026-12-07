//! The coordinator daemon: the store, its owner task, the two sockets and the control stream, from start to
//! shutdown.
//!
//! Start: open the store (on `spawn_blocking`), bind both sockets, then tell systemd `READY=1`
//! (DESIGN.md section 11.1). The TCP control stream starts when the agent hands over its listener on the
//! agent socket (section 4.2); its sessions draw their nonces from the operating system, and wait and are
//! counted as [`ControlLimits::default`] says. Run until the shutdown future completes, which the binary
//! ties to SIGTERM and SIGINT. Stop: `STOPPING=1`, the stop signal to every accept loop and session, a short
//! grace for the sessions, then the store's owner ends once the last handle is gone, and the socket files
//! are removed. A clean stop is a courtesy: every write is a committed transaction, so `kill -9` loses
//! nothing that was acknowledged (M1 exit criterion 2).

use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::control::{self, ControlContext, ControlLimits, Handshakes, Nonces, Presence};
use crate::error::{RunError, chain};
use crate::handover::ListenerSlot;
use crate::listen::{self, SocketSpec};
use crate::notify::{self, Notifier};
use crate::service::{Clock, StoreService};
use crate::session::SessionLimits;
use crate::store::Store;

/// How long a request waits for the store before the client is told `Notice{overload}`.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Everything the daemon runs with.
#[derive(Debug, Clone)]
pub struct Daemon {
    /// The database file.
    pub db: PathBuf,
    /// The admin socket.
    pub admin: SocketSpec,
    /// The agent socket.
    pub agent: SocketSpec,
    /// How long sessions wait.
    pub limits: SessionLimits,
    /// How long a request waits for the store.
    pub request_timeout: Duration,
    /// Where readiness is reported, if systemd asked for it.
    pub notifier: Option<Notifier>,
    /// The wall clock.
    pub clock: Clock,
}

/// Runs the daemon until `shutdown` completes.
///
/// Errors are those of start-up and of the daemon's own tasks. Nothing a client sends ends it (DESIGN.md
/// section 12.4).
pub async fn run(daemon: Daemon, shutdown: impl Future<Output = ()>) -> Result<(), RunError> {
    let Daemon {
        db,
        admin,
        agent,
        limits,
        request_timeout,
        notifier,
        clock,
    } = daemon;
    let now = clock.now();
    let store = tokio::task::spawn_blocking(move || Store::open(db, now))
        .await
        .map_err(|source| RunError::Task { source })??;
    if let Some(mesh) = store.mesh_id() {
        let serial = store.state().and_then(hopak_trust::TrustState::serial);
        tracing::info!(path = %store.path().display(), %mesh, ?serial, "store opened");
    } else {
        tracing::warn!(path = %store.path().display(), "store holds no mesh yet: run hopak-coord init");
    }
    let (service, owner) = StoreService::new(store, clock, request_timeout);
    // The handle is kept and awaited at shutdown.
    let mut owner = tokio::runtime::Handle::current().spawn(owner.run());

    let bound = listen::bind(&admin).and_then(|admin_listener| Ok((admin_listener, listen::bind(&agent)?)));
    let (admin_listener, agent_listener) = match bound {
        Ok(bound) => bound,
        Err(error) => {
            drop(service);
            drop(owner.await);
            remove_sockets(&admin, &agent);
            return Err(error.into());
        }
    };
    let (stop, stopped) = watch::channel(false);
    let (slot, control) = start_control(&service, &stopped);
    let mut loops = JoinSet::new();
    loops.spawn(listen::serve(
        admin_listener,
        admin.clone(),
        service.clone(),
        stopped.clone(),
        limits,
        None,
    ));
    loops.spawn(listen::serve(
        agent_listener,
        agent.clone(),
        service.clone(),
        stopped,
        limits,
        Some(slot),
    ));
    drop(service);
    tracing::info!(admin = %admin.path.display(), agent = %agent.path.display(), "listening");
    report(notifier.as_ref(), notify::READY);

    let mut result = Ok(());
    let mut owner_done = false;
    // Cancel-safe: `shutdown` is a one-shot signal future and `&mut owner` polls the pinned
    // `JoinHandle`; if `shutdown` wins, `owner` is still awaited cleanly during graceful teardown below.
    tokio::select! {
        () = shutdown => tracing::info!("stopping"),
        ended = &mut owner => {
            owner_done = true;
            result = match ended {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(error)) => Err(RunError::Service(error)),
                Err(source) => Err(RunError::Task { source }),
            };
            tracing::error!("the store task ended");
        }
        Some(ended) = loops.join_next() => {
            if let Err(source) = ended {
                result = Err(RunError::Task { source });
            }
            tracing::error!("an accept loop ended");
        }
    }
    report(notifier.as_ref(), notify::STOPPING);
    stop.send_replace(true);
    while let Some(ended) = loops.join_next().await {
        if let Err(source) = ended
            && result.is_ok()
        {
            result = Err(RunError::Task { source });
        }
    }
    if let Err(source) = control.await
        && result.is_ok()
    {
        result = Err(RunError::Task { source });
    }
    // The owner ends once every handle is gone, which the accept loops and their sessions held.
    if !owner_done {
        match owner.await {
            Ok(Ok(_store)) => {}
            Ok(Err(error)) => result = result.and(Err(RunError::Service(error))),
            Err(source) => result = result.and(Err(RunError::Task { source })),
        }
    }
    remove_sockets(&admin, &agent);
    result
}

/// Starts the control stream, which waits for the listener the agent hands over to the returned slot.
///
/// It runs beside the accept loops, not among them: it waits for the agent, and if it ends, the local
/// sockets keep serving.
fn start_control(
    service: &StoreService,
    stopped: &watch::Receiver<bool>,
) -> (ListenerSlot, tokio::task::JoinHandle<()>) {
    let (slot, handed_over) = ListenerSlot::new();
    let ctx = ControlContext {
        store: service.clone(),
        nonces: Nonces::system(),
        presence: Presence::new(),
        handshakes: Handshakes::new(),
        limits: ControlLimits::default(),
        stop: stopped.clone(),
    };
    let task = control::serve_handed_over(handed_over, ctx);
    (slot, tokio::runtime::Handle::current().spawn(task))
}

/// Sends a state line to systemd, if it asked for one. A failure is logged: the daemon serves anyway.
fn report(notifier: Option<&Notifier>, state: &'static str) {
    if let Some(notifier) = notifier
        && let Err(error) = notifier.notify(state)
    {
        tracing::warn!(error = %chain(&error), "readiness notification failed");
    }
}

/// Removes the socket files, so that no client connects to a coordinator that is gone.
fn remove_sockets(admin: &SocketSpec, agent: &SocketSpec) {
    for spec in [admin, agent] {
        if let Err(error) = std::fs::remove_file(&spec.path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %spec.path.display(), error = %chain(&error), "socket not removed");
        }
    }
}
