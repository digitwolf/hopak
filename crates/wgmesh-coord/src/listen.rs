//! The coordinator's two Unix sockets and their accept loops (DESIGN.md section 11.1).
//!
//! - `admin.sock`, mode 0660 with group `wgmesh-admin`. The kernel enforces it: `SO_PEERCRED` does not
//!   show supplementary groups, so the mode is the check.
//! - `agent.sock`, mode 0666, which accepts only uid 0 by `SO_PEERCRED`: the agent runs as root with two
//!   capabilities and cannot override file modes, so the mode cannot be the check.
//!
//! A socket is bound under a temporary name in its directory, given its mode and group, and then renamed
//! to its final name, so that it is never reachable with the mode it was created with. The coordinator
//! opens no IP socket at all; its unit sets `RestrictAddressFamilies=AF_UNIX`. The TCP control listener
//! arrives from the agent on `agent.sock` ([`crate::handover`]) and goes to the [`ListenerSlot`] that
//! [`serve`] is given for that socket.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use wgmesh_proto::NoticeCode;
use wgmesh_proto::wire::{self, Envelope, envelope::Msg};

use crate::error::{ListenError, SessionError, chain};
use crate::handover::ListenerSlot;
use crate::service::StoreService;
use crate::session::{self, SessionEnd, SessionLimits, SessionStats, Socket};

/// The mode of `admin.sock`.
pub const ADMIN_MODE: u32 = 0o660;
/// The mode of `agent.sock`.
pub const AGENT_MODE: u32 = 0o666;

/// How many sessions the daemon serves on each local socket at once.
pub const MAX_LOCAL_SESSIONS: usize = 32;

/// How long sessions get to end on their own when the daemon stops, before they are aborted.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
/// The pause after a failed `accept`, such as one for want of descriptors, so the loop does not spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Who may use a socket once connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer {
    /// Anyone the socket's mode let in: `admin.sock`.
    ByMode,
    /// Only a peer with this uid, by `SO_PEERCRED`: `agent.sock`, uid 0.
    Uid(u32),
}

/// One socket of the coordinator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketSpec {
    /// Its path.
    pub path: PathBuf,
    /// Its file mode.
    pub mode: u32,
    /// The group to give it, or `None` to keep the process's.
    pub group: Option<u32>,
    /// Who may use it.
    pub peer: Peer,
    /// What it serves.
    pub socket: Socket,
    /// How many sessions it serves at once. One more is told `Notice{overload}` and closed.
    pub max_sessions: usize,
}

/// Binds the socket of `spec`, with its mode and group set before it appears under its name.
///
/// A socket left at the path by an earlier run is replaced. Anything else there is an error.
pub fn bind(spec: &SocketSpec) -> Result<UnixListener, ListenError> {
    let path = &spec.path;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {}
        Ok(_) => return Err(ListenError::Occupied { path: path.clone() }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ListenError::Bind {
                path: path.clone(),
                source,
            });
        }
    }
    let temporary = temporary_name(path);
    if let Err(source) = fs::remove_file(&temporary)
        && source.kind() != io::ErrorKind::NotFound
    {
        return Err(ListenError::Bind {
            path: temporary,
            source,
        });
    }
    let listener = UnixListener::bind(&temporary).map_err(|source| ListenError::Bind {
        path: temporary.clone(),
        source,
    })?;
    let permissions = || -> io::Result<()> {
        fs::set_permissions(&temporary, fs::Permissions::from_mode(spec.mode))?;
        if let Some(group) = spec.group {
            std::os::unix::fs::chown(&temporary, None, Some(group))?;
        }
        Ok(())
    };
    if let Err(source) = permissions() {
        drop(fs::remove_file(&temporary));
        return Err(ListenError::Permissions {
            path: temporary,
            source,
        });
    }
    fs::rename(&temporary, path).map_err(|source| ListenError::Rename {
        from: temporary.clone(),
        to: path.clone(),
        source,
    })?;
    Ok(listener)
}

/// `.<name>.tmp` beside `path`.
fn temporary_name(path: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(".tmp");
    path.with_file_name(name)
}

/// Accepts clients of one socket until `stop` is set, serving each in a session of its own. Then gives the
/// sessions [`SHUTDOWN_GRACE`] to end, aborts the rest, and returns.
///
/// On the agent socket, `slot` is where the control listener the agent hands over goes: its sessions read
/// with `recvmsg` ([`session::serve_unix`]). Without a slot, and on the admin socket, reads take no
/// descriptor.
///
/// Nothing a client does ends the loop: a refused peer, a failed session or a failed `accept` is logged.
pub async fn serve(
    listener: UnixListener,
    spec: SocketSpec,
    store: StoreService,
    mut stop: watch::Receiver<bool>,
    limits: SessionLimits,
    slot: Option<ListenerSlot>,
) {
    let mut sessions: JoinSet<Result<(SessionEnd, SessionStats), SessionError>> = JoinSet::new();
    let socket = spec.socket;
    if !*stop.borrow_and_update() {
        loop {
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                Some(done) = sessions.join_next() => log_session(socket, done),
                accepted = listener.accept() => {
                    let stream = match accepted {
                        Ok((stream, _)) => stream,
                        Err(error) => {
                            tracing::warn!(?socket, error = %chain(&error), "accept failed");
                            tokio::time::sleep(ACCEPT_BACKOFF).await;
                            continue;
                        }
                    };
                    if !admitted(&stream, spec.peer, socket) {
                        continue;
                    }
                    if sessions.len() >= spec.max_sessions {
                        refuse_overload(&stream, socket);
                        continue;
                    }
                    let (store, stop, slot) = (store.clone(), stop.clone(), slot.clone());
                    sessions.spawn(session::serve_unix(stream, socket, store, stop, limits, slot));
                }
            }
        }
    }
    let drained = tokio::time::timeout(SHUTDOWN_GRACE, async {
        while let Some(done) = sessions.join_next().await {
            log_session(socket, done);
        }
    })
    .await;
    if drained.is_err() {
        tracing::warn!(?socket, left = sessions.len(), "sessions aborted at shutdown");
        sessions.shutdown().await;
    }
}

/// Whether the peer may use the socket. A refused peer is logged and its stream closed.
fn admitted(stream: &UnixStream, peer: Peer, socket: Socket) -> bool {
    let Peer::Uid(wanted) = peer else {
        return true;
    };
    match stream.peer_cred() {
        Ok(cred) if cred.uid() == wanted => true,
        Ok(cred) => {
            tracing::warn!(?socket, uid = cred.uid(), wanted, "peer refused: wrong uid");
            false
        }
        Err(error) => {
            tracing::warn!(?socket, error = %chain(&error), "peer refused: no credentials");
            false
        }
    }
}

/// Tells a client over the session limit that the coordinator is busy, without waiting, and drops it.
fn refuse_overload(stream: &UnixStream, socket: Socket) {
    let notice = Msg::Notice(wire::Notice {
        code: u32::from(NoticeCode::Overload),
        retry_after_s: 1,
        text: "too many sessions".to_owned(),
    });
    let mut frame = Vec::new();
    if wgmesh_proto::frame::encode(&Envelope::from(notice), &mut frame).is_ok() {
        // A full socket buffer drops the notice; the client sees the stream close either way.
        drop(stream.try_write(&frame));
    }
    tracing::warn!(?socket, "client refused: too many sessions");
}

/// Logs how a session ended.
fn log_session(
    socket: Socket,
    done: Result<Result<(SessionEnd, SessionStats), SessionError>, tokio::task::JoinError>,
) {
    match done {
        Ok(Ok((end, stats))) => tracing::debug!(?socket, ?end, ?stats, "session ended"),
        Ok(Err(error)) => tracing::info!(?socket, error = %chain(&error), "session failed"),
        Err(error) => tracing::error!(?socket, error = %chain(&error), "session task failed"),
    }
}
