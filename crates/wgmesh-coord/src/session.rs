//! One client of the admin or the agent socket (DESIGN.md sections 4.3, 4.6 and 13.3).
//!
//! The stream is the framed `Envelope` protocol of section 4.2: a 4-byte big-endian length, then one
//! envelope. On these local sockets there is no `Challenge` and no `Auth`; who may connect is the
//! socket's business (section 11.1). A client may send, in any order:
//!
//! | Client sends | Server answers |
//! |---|---|
//! | `Hello{heads}` | its own `Hello`, then one or more `Update` frames with what the heads lack |
//! | `SubmitRoster` | `Ack{roster_serial}`, `Conflict{roster in force}`, or `Notice` |
//! | `PublishRecord` | `Ack{record}` or `Notice` |
//! | `Update` | nothing: each object is judged and stored like a submission, and refusals are logged |
//! | `Ping` | `Pong` |
//! | `Init{mesh_id, authority_pub}`, admin socket only | `Ack` with no object, or `Notice` |
//!
//! A `Hello` is the fetch of the current state and the subscription in one: a client with nothing sends
//! empty heads. After it, the client is sent an `Update` with the difference whenever the state changes.
//!
//! A `Notice` carries code 2 when the store cannot be written, 1 when it is busy, 3 for a roster of a
//! format this version cannot read, and code 0 with the reason in its text for an object the rules
//! refused (decision-log row 78). Every other message, and every frame the decoder refuses short of
//! a length over the limit, is counted and skipped. A length over the limit ends the session, because the
//! next frame cannot be found.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use wgmesh_proto::frame::{FrameDecoder, decode_envelope};
use wgmesh_proto::wire::envelope::Msg;
use wgmesh_proto::wire::{self, Envelope};
use wgmesh_proto::{FrameError, MeshId, NoticeCode, SigPublicKey};
use wgmesh_trust::{Anchor, RosterRejection, check_signature_key};

use crate::error::{ServiceError, SessionError, chain};
use crate::service::StoreService;
use crate::snapshot::{Held, Snapshot};
use crate::store::{Origin, RecordVerdict, RosterVerdict};

/// The capability this version states in its `Hello`.
pub const CAP: u32 = 1;

/// Which socket a session came in on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socket {
    /// `admin.sock`: mode 0660, group `wgmesh-admin` (DESIGN.md section 11.1).
    Admin,
    /// `agent.sock`: mode 0666, uid 0 only, by `SO_PEERCRED`.
    Agent,
}

impl Socket {
    /// The origin of what arrives on this socket.
    pub const fn origin(self) -> Origin {
        match self {
            Self::Admin => Origin::AdminSocket,
            Self::Agent => Origin::AgentSocket,
        }
    }
}

/// How long a session waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLimits {
    /// A client that sends nothing for this long is disconnected: three missed pings (section 4.2).
    pub idle: Duration,
    /// A client that takes no frame for this long is disconnected, so that one that stops reading cannot
    /// hold its session.
    pub write: Duration,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(3 * 55),
            write: Duration::from_secs(10),
        }
    }
}

/// How a session ended without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    /// The client closed the stream between two frames.
    Closed,
    /// The client closed the stream inside a frame.
    ClosedMidFrame,
    /// The client sent nothing for [`SessionLimits::idle`].
    Idle,
    /// The daemon is stopping.
    Stopped,
    /// The store's owner has gone.
    StoreGone,
}

/// What a session did, for its last log line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    /// Frames read.
    pub frames: u64,
    /// Frames that were counted and skipped: malformed, of no known message, or of a message this socket
    /// does not take.
    pub skipped: u64,
    /// `Update` frames sent.
    pub updates: u64,
}

/// Serves one client until it leaves, the daemon stops, or the stream fails.
pub async fn serve<S>(
    stream: S,
    socket: Socket,
    store: StoreService,
    mut stop: watch::Receiver<bool>,
    limits: SessionLimits,
) -> Result<(SessionEnd, SessionStats), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, writer) = tokio::io::split(stream);
    let mut session = Session {
        socket,
        writer,
        store,
        limits,
        held: None,
        stats: SessionStats::default(),
    };
    let mut snapshots = session.store.subscribe();
    let mut decoder = FrameDecoder::new();
    let mut buffer = vec![0_u8; 16 * 1024];
    if *stop.borrow_and_update() {
        return Ok((SessionEnd::Stopped, session.stats));
    }
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => return Ok((SessionEnd::Stopped, session.stats)),
            changed = snapshots.changed(), if session.held.is_some() => {
                if changed.is_err() {
                    return Ok((SessionEnd::StoreGone, session.stats));
                }
                let snapshot = Arc::clone(&snapshots.borrow_and_update());
                session.push(&snapshot, false).await?;
            }
            read = tokio::time::timeout(limits.idle, reader.read(&mut buffer)) => {
                let read = match read {
                    Err(_) => return Ok((SessionEnd::Idle, session.stats)),
                    Ok(read) => read.map_err(|source| SessionError::Read { source })?,
                };
                let Some(mut input) = buffer.get(..read).filter(|input| !input.is_empty()) else {
                    let end = if decoder.is_idle() { SessionEnd::Closed } else { SessionEnd::ClosedMidFrame };
                    return Ok((end, session.stats));
                };
                while let Some(frame) = decoder
                    .next_frame(&mut input)
                    .map_err(|source| SessionError::Framing { source })?
                {
                    session.stats.frames = session.stats.frames.saturating_add(1);
                    match decode_envelope(&frame) {
                        Ok(msg) => {
                            // A `Hello` subscribes from the snapshot of this moment; mark it seen, so that
                            // the push branch only fires for a later one.
                            if matches!(msg, Msg::Hello(_)) {
                                snapshots.mark_unchanged();
                            }
                            session.handle(msg).await?;
                        }
                        Err(error) => session.skip(error),
                    }
                }
            }
        }
    }
}

/// The state of one session.
struct Session<W> {
    socket: Socket,
    writer: W,
    store: StoreService,
    limits: SessionLimits,
    /// What the client holds, once it has sent a `Hello`; until then nothing is pushed to it.
    held: Option<Held>,
    stats: SessionStats,
}

impl<W: AsyncWrite + Unpin> Session<W> {
    /// Handles one message.
    async fn handle(&mut self, msg: Msg) -> Result<(), SessionError> {
        let origin = self.socket.origin();
        match msg {
            Msg::Hello(hello) => self.hello(&hello).await,
            Msg::SubmitRoster(submit) => {
                let Some(signed) = submit.roster else {
                    return self.notice(None, 0, "SubmitRoster holds no roster").await;
                };
                let answer = match self.store.submit_roster(signed, origin).await {
                    Ok(RosterVerdict::Stored { serial } | RosterVerdict::Held { serial }) => {
                        Msg::Ack(wire::Ack {
                            stored: Some(wire::ack::Stored::RosterSerial(serial.get())),
                        })
                    }
                    Ok(RosterVerdict::Conflict { held }) => {
                        Msg::Conflict(wire::Conflict { roster: Some(*held) })
                    }
                    Ok(RosterVerdict::Refused(rejection)) => {
                        let upgrade = matches!(rejection, RosterRejection::UpgradeRequired { .. });
                        let code = upgrade.then_some(NoticeCode::UpgradeRequired);
                        notice(code, 0, &chain(&rejection).to_string())
                    }
                    Err(error) => service_notice(&error),
                };
                self.send(answer).await
            }
            Msg::PublishRecord(publish) => {
                let Some(signed) = publish.record else {
                    return self.notice(None, 0, "PublishRecord holds no record").await;
                };
                let answer = match self.store.publish_record(signed, origin).await {
                    Ok(RecordVerdict::Stored { node, seq } | RecordVerdict::Held { node, seq }) => {
                        Msg::Ack(wire::Ack {
                            stored: Some(wire::ack::Stored::Record(wire::RecordHead {
                                node_id: u32::from(node),
                                seq: seq.get(),
                            })),
                        })
                    }
                    Ok(RecordVerdict::OutOfForce) => {
                        notice(None, 0, "the record is held out of force and served to nobody")
                    }
                    Ok(RecordVerdict::Refused(rejection)) => notice(None, 0, &chain(&rejection).to_string()),
                    Err(error) => service_notice(&error),
                };
                self.send(answer).await
            }
            Msg::Update(update) => {
                self.take_update(update).await;
                Ok(())
            }
            Msg::Ping(_) => self.send(Msg::Pong(wire::Pong {})).await,
            Msg::Init(init) if self.socket == Socket::Admin => self.init(&init).await,
            Msg::Init(_)
            | Msg::Challenge(_)
            | Msg::Auth(_)
            | Msg::Enrol(_)
            | Msg::Ack(_)
            | Msg::Conflict(_)
            | Msg::Pong(_)
            | Msg::Notice(_) => {
                self.stats.skipped = self.stats.skipped.saturating_add(1);
                tracing::debug!(socket = ?self.socket, "message this socket does not take, skipped");
                Ok(())
            }
        }
    }

    /// Records the mesh and its authority key, if the store holds no mesh yet (DESIGN.md section 15.1).
    async fn init(&mut self, init: &wire::Init) -> Result<(), SessionError> {
        let Ok(mesh) = MeshId::try_from(init.mesh_id.as_slice()) else {
            return self.notice(None, 0, "Init holds no mesh id of 32 bytes").await;
        };
        let checked = SigPublicKey::try_from(init.authority_pub.as_slice())
            .map_err(|error| chain(&error).to_string())
            // The key is checked as `authority add` would check it: a key no signature can verify under
            // would leave a coordinator that takes no roster at all.
            .and_then(|key| {
                check_signature_key(key)
                    .map(|()| key)
                    .map_err(|error| chain(&error).to_string())
            });
        let key = match checked {
            Ok(key) => key,
            Err(text) => return self.notice(None, 0, &text).await,
        };
        let answer = match self.store.init(mesh, Anchor::AuthorityKey { key }).await {
            Ok(()) => {
                tracing::info!(%mesh, authority = %key.key_id(), "mesh recorded through the admin socket");
                Msg::Ack(wire::Ack { stored: None })
            }
            Err(ServiceError::Store(crate::error::StoreError::OtherMesh { found, .. })) => notice(
                None,
                0,
                &format!("the coordinator holds mesh {found} already, with its own anchor"),
            ),
            Err(error) => service_notice(&error),
        };
        self.send(answer).await
    }

    /// Answers a `Hello` and subscribes the client.
    async fn hello(&mut self, hello: &wire::Hello) -> Result<(), SessionError> {
        let snapshot = self.store.snapshot();
        if let Some(mesh) = snapshot.mesh_id()
            && !hello.mesh_id.is_empty()
            && hello.mesh_id.as_slice() != mesh.as_bytes()
        {
            return self.notice(None, 0, "the hello names another mesh").await;
        }
        let answer = wire::Hello {
            cap: CAP,
            mesh_id: snapshot.mesh_id().map(Vec::from).unwrap_or_default(),
            node_id: 0,
            heads: Some(snapshot.heads()),
            nonce_c: Vec::new(),
        };
        self.send(Msg::Hello(answer)).await?;
        self.held = Some(Held::from_heads(hello.heads.as_ref()));
        self.push(&snapshot, true).await
    }

    /// Sends the client what it lacks of `snapshot`. After a `Hello` an empty difference is sent too, as
    /// one empty `Update`, so the client knows it has everything.
    async fn push(&mut self, snapshot: &Snapshot, always: bool) -> Result<(), SessionError> {
        let Some(held) = self.held.as_mut() else {
            return Ok(());
        };
        let difference = held.difference(snapshot);
        if difference.is_empty() && !always {
            return Ok(());
        }
        for update in difference.into_updates(self.store.now()) {
            self.send(Msg::Update(update)).await?;
            self.stats.updates = self.stats.updates.saturating_add(1);
        }
        Ok(())
    }

    /// Judges and stores every object of an `Update` the client sent, rosters first (section 4.3). The
    /// store logs and audits what it refuses; the client is told nothing.
    async fn take_update(&mut self, update: wire::Update) {
        let origin = self.socket.origin();
        for signed in update.roster_path {
            if let Err(error) = self.store.submit_roster(signed, origin).await {
                tracing::warn!(%origin, error = %chain(&error), "roster of an update not stored");
            }
        }
        for signed in update.records {
            if let Err(error) = self.store.publish_record(signed, origin).await {
                tracing::warn!(%origin, error = %chain(&error), "record of an update not stored");
            }
        }
        for signed in update.freshness {
            if let Err(error) = self.store.publish_freshness(signed, origin).await {
                tracing::warn!(%origin, error = %chain(&error), "statement of an update not stored");
            }
        }
    }

    /// Counts and skips a frame the decoder refused.
    fn skip(&mut self, error: FrameError) {
        self.stats.skipped = self.stats.skipped.saturating_add(1);
        tracing::debug!(socket = ?self.socket, error = %error, "frame skipped");
    }

    /// Sends a `Notice`.
    async fn notice(
        &mut self,
        code: Option<NoticeCode>,
        retry_after_s: u32,
        text: &str,
    ) -> Result<(), SessionError> {
        self.send(notice(code, retry_after_s, text)).await
    }

    /// Writes one frame, under the write time-out.
    async fn send(&mut self, msg: Msg) -> Result<(), SessionError> {
        let mut frame = Vec::new();
        wgmesh_proto::frame::encode(&Envelope::from(msg), &mut frame)
            .map_err(|source| SessionError::Encode { source })?;
        let write = async {
            self.writer.write_all(&frame).await?;
            self.writer.flush().await
        };
        match tokio::time::timeout(self.limits.write, write).await {
            Ok(written) => written.map_err(|source| SessionError::Write { source }),
            Err(_) => Err(SessionError::WriteTimedOut {
                secs: self.limits.write.as_secs(),
            }),
        }
    }
}

/// A `Notice`. Code `None` is 0: the text says what was wrong with the client's object.
fn notice(code: Option<NoticeCode>, retry_after_s: u32, text: &str) -> Msg {
    Msg::Notice(wire::Notice {
        code: code.map_or(0, u32::from),
        retry_after_s,
        text: text.to_owned(),
    })
}

/// The `Notice` for a request the store did not answer. The text names no path and no internal cause
/// (DESIGN.md section 13.3); the log has those.
fn service_notice(error: &ServiceError) -> Msg {
    match error {
        ServiceError::Busy | ServiceError::TimedOut => {
            notice(Some(NoticeCode::Overload), 1, "the coordinator is busy")
        }
        ServiceError::Store(crate::error::StoreError::NoMesh { .. }) => notice(
            None,
            0,
            "the coordinator holds no mesh yet: run wgmesh-coord init",
        ),
        ServiceError::Stopped | ServiceError::Store(_) | ServiceError::Lost { .. } => {
            tracing::error!(error = %chain(error), "store request failed");
            notice(
                Some(NoticeCode::StoreUnwritable),
                0,
                "the store cannot be written",
            )
        }
    }
}
