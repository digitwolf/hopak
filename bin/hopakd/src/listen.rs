//! The local socket's listener (DESIGN.md section 11.1): bound under a temporary name, given mode 0600 and
//! renamed into place, so that it is never reachable with another mode; each peer's uid is checked with
//! `SO_PEERCRED`, and only root's connections are served.
//!
//! Each connection is a task of its own that reads requests, hands each to the driver through a bounded
//! queue and writes the answer. The driver is the one owner of the agent's state (DESIGN.md section 12.4).

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use hopak_proto::chain;
use hopak_proto::wire::{self, LocalReply, LocalRequest, local_reply::Reply};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::error::{AgentError, LocalError};
use crate::files::FILE_MODE;
use crate::local::{self, FrameReader};

/// How many requests may wait for the driver. A connection that finds the queue full waits, under
/// [`QUEUE_TIMEOUT`], and is told the agent is busy after it.
pub const CALL_QUEUE: usize = 8;
/// How long a connection waits for room in the queue, and then for the driver's answer.
pub const QUEUE_TIMEOUT: Duration = Duration::from_secs(15);
/// How many connections are served at once; one more is closed at once.
pub const MAX_CONNECTIONS: usize = 16;
/// A connection that sends nothing for this long is closed.
pub const IDLE: Duration = Duration::from_secs(60);
/// The pause after a failed `accept`, so that the loop does not spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// One request for the driver, with the channel its answer goes back on.
#[derive(Debug)]
pub struct LocalCall {
    /// The request.
    pub request: LocalRequest,
    /// Where the answer goes. A connection that has gone is no error.
    pub reply: oneshot::Sender<LocalReply>,
}

/// Binds the local socket at `path`. A socket left there by an earlier run is replaced; anything else
/// there is an error.
pub fn bind(path: &Path) -> Result<UnixListener, AgentError> {
    let failed = |path: &Path| {
        let path = path.to_owned();
        move |source| AgentError::Bind { path, source }
    };
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {}
        Ok(_) => {
            return Err(failed(path)(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "something other than a socket is there",
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(failed(path)(source)),
    }
    let temporary = temporary_name(path);
    match fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(failed(&temporary)(source)),
    }
    let listener = UnixListener::bind(&temporary).map_err(failed(&temporary))?;
    if let Err(source) = fs::set_permissions(&temporary, fs::Permissions::from_mode(FILE_MODE)) {
        drop(fs::remove_file(&temporary));
        return Err(failed(&temporary)(source));
    }
    fs::rename(&temporary, path).map_err(failed(path))?;
    Ok(listener)
}

/// `.<name>.tmp` beside `path`.
fn temporary_name(path: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(".tmp");
    path.with_file_name(name)
}

/// Accepts connections until `stop` turns true, serving those of uid `allowed_uid`: 0 in production.
pub async fn serve(
    listener: UnixListener,
    allowed_uid: u32,
    calls: mpsc::Sender<LocalCall>,
    mut stop: watch::Receiver<bool>,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            Some(ended) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = ended {
                    tracing::warn!(error = %chain(&error), "local connection task failed");
                }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    match stream.peer_cred() {
                        Ok(cred) if cred.uid() == allowed_uid => {}
                        Ok(cred) => {
                            tracing::warn!(uid = cred.uid(), "local connection of another user refused");
                            continue;
                        }
                        Err(error) => {
                            let error = chain(&error);
                            tracing::warn!(%error, "local connection without credentials refused");
                            continue;
                        }
                    }
                    if connections.len() >= MAX_CONNECTIONS {
                        tracing::warn!(max = MAX_CONNECTIONS, "too many local connections; one refused");
                        continue;
                    }
                    connections.spawn(connection(stream, calls.clone()));
                }
                Err(error) => {
                    tracing::warn!(error = %chain(&error), "accept failed");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            },
        }
    }
    connections.shutdown().await;
}

/// Serves one connection until it closes, idles or fails.
async fn connection(mut stream: UnixStream, calls: mpsc::Sender<LocalCall>) {
    let mut reader = FrameReader::new();
    loop {
        let request = match tokio::time::timeout(IDLE, reader.next::<LocalRequest, _>(&mut stream)).await {
            Err(_) | Ok(Ok(None)) => return,
            Ok(Ok(Some(request))) => request,
            Ok(Err(error)) => {
                tracing::debug!(error = %chain(&error), "local connection ended");
                return;
            }
        };
        let answer = ask(&calls, request).await;
        if let Err(error) = local::write(&mut stream, &answer).await {
            tracing::debug!(error = %chain(&error), "local answer not written");
            return;
        }
    }
}

/// Hands one request to the driver and waits for its answer.
async fn ask(calls: &mpsc::Sender<LocalCall>, request: LocalRequest) -> LocalReply {
    let (reply, answer) = oneshot::channel();
    let asked = async {
        calls
            .send(LocalCall { request, reply })
            .await
            .map_err(|_closed| "the agent is stopping")?;
        answer.await.map_err(|_dropped| "the agent dropped the request")
    };
    match tokio::time::timeout(QUEUE_TIMEOUT, asked).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(text)) => notice(text),
        Err(_) => notice("the agent is busy; try again"),
    }
}

/// A `Notice` with code 0 and this text.
pub fn notice(text: &str) -> LocalReply {
    LocalReply::from(Reply::Notice(wire::Notice {
        code: 0,
        retry_after_s: 0,
        text: text.to_owned(),
    }))
}

/// What an error looks like in a `Notice`: its whole chain.
pub fn error_notice(error: &LocalError) -> LocalReply {
    notice(&chain(error).to_string())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use hopak_proto::wire::local_request::Req;

    use super::*;
    use crate::local::LocalClient;

    /// Serves the socket at `path` for `uid`, with a driver that answers every request with a status.
    fn serve_for(path: &Path, uid: u32) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
        let listener = bind(path).unwrap();
        let (calls, mut inbox) = mpsc::channel::<LocalCall>(CALL_QUEUE);
        let (stop, stopped) = watch::channel(false);
        let driver = tokio::spawn(async move {
            while let Some(call) = inbox.recv().await {
                let reply = LocalReply::from(Reply::Status(wire::LocalStatusReply { json: "{}".into() }));
                drop(call.reply.send(reply));
            }
        });
        let accept = tokio::spawn(serve(listener, uid, calls, stopped));
        let both = tokio::spawn(async move {
            accept.await.unwrap();
            driver.await.unwrap();
        });
        (stop, both)
    }

    fn status() -> LocalRequest {
        LocalRequest::from(Req::Status(wire::LocalStatus {}))
    }

    #[tokio::test]
    async fn the_socket_has_mode_0600_and_serves_its_uid_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let me = fs::metadata(dir.path()).unwrap().uid();

        // Another uid than the socket serves: closed without an answer.
        let (stop, task) = serve_for(&path, me.wrapping_add(1));
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!temporary_name(&path).exists());
        let mut client = LocalClient::connect(&path).await.unwrap();
        let err = client.request(&status()).await.unwrap_err();
        assert!(
            matches!(err, LocalError::Closed | LocalError::Stream { .. }),
            "{err:?}"
        );
        stop.send_replace(true);
        task.await.unwrap();

        // The socket left by that run is replaced, and its own uid is served.
        let (stop, task) = serve_for(&path, me);
        let mut client = LocalClient::connect(&path).await.unwrap();
        let reply = client.request(&status()).await.unwrap();
        assert!(matches!(reply.reply, Some(Reply::Status(_))), "{reply:?}");
        stop.send_replace(true);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_file_that_is_no_socket_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        fs::write(&path, b"not a socket").unwrap();
        let err = bind(&path).unwrap_err();
        assert!(matches!(err, AgentError::Bind { .. }), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), b"not a socket");
    }
}
