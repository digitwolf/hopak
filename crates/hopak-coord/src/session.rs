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
//!
//! A request the store does not answer is told in a `Notice`, and the objects of an `Update` after it are
//! not judged. If the store was busy, did not answer in time or has stopped, the session ends
//! ([`SessionEnd::StoreUnavailable`]): the client counted what it sent as held by the server, and a new
//! session reconciles from the server's heads once the overload has passed (section 4.3). If the store
//! cannot be written, or holds no mesh yet, the session goes on: a client sent away would come back at
//! once and meet it again.
//!
//! Each socket adds one duty (DESIGN.md section 4.6):
//!
//! - **`agent.sock`** takes the TCP control listener: [`serve_unix`] reads every chunk with `recvmsg`, so
//!   that a descriptor sent as `SCM_RIGHTS` with a `ControlListener{}` frame is received
//!   ([`crate::handover`]). The first valid one is kept for the lifetime of the process and answered with
//!   `Ack` without an object; a later or invalid one gets a `Notice` with code 0 and is closed (decision-log
//!   row 104). Through [`serve`], which reads plainly, no descriptor can arrive, and the frame gets that
//!   `Notice`.
//! - **`admin.sock`** is sent, after a `Hello`, an `Enrol{redemption, record}` for every redemption the
//!   store holds and for each one it stores later, so that the waiting CLI can verify it and show its
//!   fingerprint (decision-log row 106). A descriptor sent to it is closed by the kernel, because its
//!   reads take none, and its `ControlListener` frame is counted and skipped. No other socket and no
//!   control stream is sent a redemption.

use std::collections::BTreeSet;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use hopak_proto::frame::{FrameDecoder, decode_envelope};
use hopak_proto::wire::envelope::Msg;
use hopak_proto::wire::{self, Envelope};
use hopak_proto::{FrameError, MeshId, NoticeCode, SigPublicKey};
use hopak_trust::{Anchor, RosterRejection, check_signature_key};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf};
use tokio::net::UnixStream;
use tokio::net::unix::OwnedReadHalf;
use tokio::sync::watch;

use crate::error::{ListenerRefusal, ServiceError, SessionError, StoreError, chain};
use crate::handover::{self, Carried, Expected, ListenerSlot, Received};
use crate::metrics::SessionKind;
use crate::service::StoreService;
use crate::snapshot::{Held, Snapshot};
use crate::store::{Origin, RecordVerdict, RosterVerdict};

/// The capability this version states in its `Hello`.
pub const CAP: u32 = 1;

/// Maximum time an `admin.sock` client has to send its initial frame (`Hello`, `Init`, etc.) before
/// disconnection, preventing slow local clients from holding session slots for `limits.idle` (CORE-13).
pub const FIRST_MESSAGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Which socket a session came in on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socket {
    /// `admin.sock`: mode 0660, group `hopak-admin` (DESIGN.md section 11.1).
    Admin,
    /// `agent.sock`: mode 0660, group `hopak-coord`, uid 0 only by `SO_PEERCRED`.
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
    /// A request found the store busy, too slow or stopped, and the client was told so in a `Notice`.
    StoreUnavailable,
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
///
/// The stream is read through `AsyncRead`, so no descriptor can arrive on it: a `ControlListener` frame on
/// the agent socket is answered with a `Notice`. The daemon serves its Unix sockets with [`serve_unix`],
/// which does not trust a short read to mean that a Unix socket is drained (see [`crate::handover`]).
pub async fn serve<S>(
    stream: S,
    socket: Socket,
    store: StoreService,
    stop: watch::Receiver<bool>,
    limits: SessionLimits,
) -> Result<(SessionEnd, SessionStats), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, writer) = tokio::io::split(stream);
    run(reader, writer, socket, store, stop, limits, None).await
}

/// Serves one client of a Unix socket of the daemon until it leaves, the daemon stops, or the stream fails:
/// [`serve`], read through tokio's readiness rather than `AsyncRead` (see [`crate::handover`]).
///
/// On the agent socket with a `slot`, every chunk is read by `recvmsg`, so that the control listener the
/// agent hands over arrives with its `ControlListener` frame and goes to `slot` (DESIGN.md section 4.2,
/// decision-log row 104). On the admin socket, and on the agent socket without a slot, reads take no
/// descriptor, and one that is sent is closed by the kernel.
pub async fn serve_unix(
    stream: UnixStream,
    socket: Socket,
    store: StoreService,
    stop: watch::Receiver<bool>,
    limits: SessionLimits,
    slot: Option<ListenerSlot>,
) -> Result<(SessionEnd, SessionStats), SessionError> {
    let (reader, writer) = stream.into_split();
    let slot = slot.filter(|_| socket == Socket::Agent);
    let reader = UnixInbound {
        half: reader,
        descriptors: slot.is_some(),
    };
    run(reader, writer, socket, store, stop, limits, slot).await
}

/// The read side of a session: through `AsyncRead`, or through the readiness of a Unix socket.
trait Inbound {
    /// Reads one chunk into `buffer`.
    fn receive(&mut self, buffer: &mut [u8]) -> impl Future<Output = io::Result<Received>>;
}

impl<S: AsyncRead> Inbound for ReadHalf<S> {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<Received> {
        let len = self.read(buffer).await?;
        Ok(Received { len, carried: None })
    }
}

/// The read half of a Unix socket of the daemon, and whether it takes descriptors.
struct UnixInbound {
    half: OwnedReadHalf,
    descriptors: bool,
}

impl Inbound for UnixInbound {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<Received> {
        handover::recv_unix(&self.half, buffer, self.descriptors).await
    }
}

/// The loop of a session over its two halves.
async fn run<R, W>(
    mut reader: R,
    writer: W,
    socket: Socket,
    store: StoreService,
    mut stop: watch::Receiver<bool>,
    limits: SessionLimits,
    slot: Option<ListenerSlot>,
) -> Result<(SessionEnd, SessionStats), SessionError>
where
    R: Inbound,
    W: AsyncWrite + Unpin,
{
    let _session_guard = store.metrics().enter_session(match socket {
        Socket::Admin => SessionKind::Admin,
        Socket::Agent => SessionKind::Agent,
    });
    let mut session = Session {
        socket,
        writer,
        store,
        limits,
        held: None,
        enrols_sent: BTreeSet::new(),
        slot,
        stats: SessionStats::default(),
    };
    let mut snapshots = session.store.subscribe();
    let mut decoder = FrameDecoder::new();
    let mut buffer = vec![0_u8; 16 * 1024];
    // Descriptors that came with the end of a read inside a frame, kept for that frame.
    let mut pending: Option<Carried<OwnedFd>> = None;
    // The idle limit counts from the last byte the client sent; what the server pushes does not reset it.
    let connected_at = tokio::time::Instant::now();
    let mut last_read = connected_at;
    if *stop.borrow_and_update() {
        return Ok((SessionEnd::Stopped, session.stats));
    }
    loop {
        let read_deadline = if socket == Socket::Admin && session.stats.frames == 0 {
            connected_at + limits.idle.min(FIRST_MESSAGE_TIMEOUT)
        } else {
            last_read + limits.idle
        };
        // Cancel-safe: `stop.changed()`, `snapshots.changed()`, `redemptions.changed()`,
        // `sleep_until()`, and the buffered frame reader are all cancel-safe across loop iterations.
        tokio::select! {
            biased;
            _ = stop.changed() => return Ok((SessionEnd::Stopped, session.stats)),
            changed = snapshots.changed(), if session.held.is_some() => {
                if changed.is_err() {
                    return Ok((SessionEnd::StoreGone, session.stats));
                }
                let snapshot = Arc::clone(&snapshots.borrow_and_update());
                session.push(&snapshot, false).await?;
                session.push_enrols(&snapshot).await?;
            }
            read = tokio::time::timeout_at(read_deadline, reader.receive(&mut buffer)) => {
                let received = match read {
                    Err(_) => return Ok((SessionEnd::Idle, session.stats)),
                    Ok(read) => read.map_err(|source| SessionError::Read { source })?,
                };
                let Some(mut input) = buffer.get(..received.len).filter(|input| !input.is_empty()) else {
                    let end = if decoder.is_idle() { SessionEnd::Closed } else { SessionEnd::ClosedMidFrame };
                    return Ok((end, session.stats));
                };
                last_read = tokio::time::Instant::now();
                let mut frames = Vec::new();
                while let Some(frame) = decoder
                    .next_frame(&mut input)
                    .map_err(|source| SessionError::Framing { source })?
                {
                    frames.push(frame);
                }
                let mut carried =
                    handover::distribute(&mut pending, received.carried, frames.len(), decoder.is_idle())
                        .into_iter()
                        .peekable();
                for (index, frame) in frames.into_iter().enumerate() {
                    let with = carried.next_if(|(at, _)| *at == index).map(|(_, carried)| carried);
                    session.stats.frames = session.stats.frames.saturating_add(1);
                    match decode_envelope(&frame) {
                        Ok(msg) => {
                            // A `Hello` subscribes from the snapshot of this moment; mark it seen, so that
                            // the push branch only fires for a later one.
                            if matches!(msg, Msg::Hello(_)) {
                                snapshots.mark_unchanged();
                            }
                            // The frames after the one that ends the session are dropped, with any
                            // descriptor they carry.
                            if let Flow::End(end) = session.handle(msg, with).await? {
                                return Ok((end, session.stats));
                            }
                        }
                        Err(error) => {
                            session.drop_descriptors(with);
                            session.skip(error);
                        }
                    }
                }
            }
        }
    }
}

/// What a message did to a session.
enum Flow {
    /// The session goes on.
    Go,
    /// The session ends.
    End(SessionEnd),
}

/// The state of one session.
struct Session<W> {
    socket: Socket,
    writer: W,
    store: StoreService,
    limits: SessionLimits,
    /// What the client holds, once it has sent a `Hello`; until then nothing is pushed to it.
    held: Option<Held>,
    /// The signatures of the redemptions sent as `Enrol` on the admin socket.
    enrols_sent: BTreeSet<Vec<u8>>,
    /// Where the control listener goes, on the agent socket of the daemon.
    slot: Option<ListenerSlot>,
    stats: SessionStats,
}

impl<W: AsyncWrite + Unpin> Session<W> {
    /// Handles one message, with the descriptors that came with its frame.
    async fn handle(&mut self, msg: Msg, carried: Option<Carried<OwnedFd>>) -> Result<Flow, SessionError> {
        if let Msg::ControlListener(_) = msg {
            self.control_listener(carried).await?;
            return Ok(Flow::Go);
        }
        self.drop_descriptors(carried);
        let origin = self.socket.origin();
        match msg {
            Msg::Hello(hello) => self.hello(&hello).await.map(|()| Flow::Go),
            Msg::SubmitRoster(submit) => {
                let Some(signed) = submit.roster else {
                    return self
                        .notice(None, 0, "SubmitRoster holds no roster")
                        .await
                        .map(|()| Flow::Go);
                };
                match self.store.submit_roster(signed, origin).await {
                    Ok(verdict) => self.send(roster_answer(verdict)).await.map(|()| Flow::Go),
                    Err(error) => self.unanswered(&error).await,
                }
            }
            Msg::SubmitCrl(submit) => {
                let Some(signed) = submit.crl else {
                    return self
                        .notice(None, 0, "SubmitCrl holds no CRL")
                        .await
                        .map(|()| Flow::Go);
                };
                match self.store.submit_crl(signed, origin).await {
                    Ok(verdict) => self.send(crl_answer(verdict)).await.map(|()| Flow::Go),
                    Err(error) => self.unanswered(&error).await,
                }
            }
            Msg::PublishRecord(publish) => {
                let Some(signed) = publish.record else {
                    return self
                        .notice(None, 0, "PublishRecord holds no record")
                        .await
                        .map(|()| Flow::Go);
                };
                match self.store.publish_record(signed, origin).await {
                    Ok(verdict) => self.send(record_answer(verdict)).await.map(|()| Flow::Go),
                    Err(error) => self.unanswered(&error).await,
                }
            }
            Msg::Update(update) => match take_update(&self.store, update, origin).await {
                // A store without a mesh takes nothing; the client hears of it when it submits.
                Ok(()) | Err(ServiceError::Store(StoreError::NoMesh { .. })) => Ok(Flow::Go),
                Err(error) => self.unanswered(&error).await,
            },
            Msg::Ping(_) => self.send(Msg::Pong(wire::Pong {})).await.map(|()| Flow::Go),
            Msg::Init(init) if self.socket == Socket::Admin => self.init(&init).await,
            Msg::Init(_)
            | Msg::Challenge(_)
            | Msg::Auth(_)
            | Msg::Enrol(_)
            | Msg::Ack(_)
            | Msg::Conflict(_)
            | Msg::Pong(_)
            | Msg::Notice(_)
            | Msg::ControlListener(_) => {
                self.count_skipped();
                Ok(Flow::Go)
            }
        }
    }

    /// Tells the client that the store did not answer a request, and ends the session if [`ends_session`]
    /// says so, so that a new one reconciles from the server's heads.
    async fn unanswered(&mut self, error: &ServiceError) -> Result<Flow, SessionError> {
        self.send(service_notice(error)).await?;
        if !ends_session(error) {
            return Ok(Flow::Go);
        }
        let socket = self.socket;
        tracing::warn!(?socket, error = %chain(error), "session closed: the store did not answer");
        Ok(Flow::End(SessionEnd::StoreUnavailable))
    }

    /// Counts and skips a message this socket does not take.
    fn count_skipped(&mut self) {
        self.stats.skipped = self.stats.skipped.saturating_add(1);
        tracing::debug!(socket = ?self.socket, "message this socket does not take, skipped");
    }

    /// Closes descriptors that came with a frame other than `ControlListener`.
    fn drop_descriptors(&self, carried: Option<Carried<OwnedFd>>) {
        if let Some(carried) = carried {
            let count = carried.fds.len();
            tracing::warn!(socket = ?self.socket, count, "descriptors with a frame that takes none, closed");
        }
    }

    /// Takes the control listener of a `ControlListener` frame on the agent socket; skips the frame on the
    /// admin socket, where its descriptor, if one was sent, was closed by the plain read.
    async fn control_listener(&mut self, carried: Option<Carried<OwnedFd>>) -> Result<(), SessionError> {
        if self.socket == Socket::Admin {
            self.drop_descriptors(carried);
            self.count_skipped();
            return Ok(());
        }
        let taken = match &self.slot {
            None => {
                self.drop_descriptors(carried);
                Err(ListenerRefusal::NoDescriptor)
            }
            Some(slot) => handover::take(carried, Expected::of(&self.store.snapshot()), slot),
        };
        match taken {
            Ok(local) => {
                tracing::info!(?local, "control listener taken from the agent");
                self.send(Msg::Ack(wire::Ack { stored: None })).await
            }
            Err(refusal) => {
                let text = chain(&refusal).to_string();
                tracing::warn!(error = %text, "control listener refused and closed");
                self.notice(None, 0, &text).await
            }
        }
    }

    /// Sends the admin socket an `Enrol` for every redemption of `snapshot` it has not been sent, once it
    /// sent a `Hello` (decision-log row 106). Nothing on the agent socket.
    async fn push_enrols(&mut self, snapshot: &Snapshot) -> Result<(), SessionError> {
        if self.socket != Socket::Admin || self.held.is_none() {
            return Ok(());
        }
        let held: BTreeSet<&[u8]> = snapshot
            .redemptions()
            .iter()
            .map(|item| item.redemption.sig.as_slice())
            .collect();
        // Forget what the store no longer holds, so that the set stays as small as the store's.
        self.enrols_sent.retain(|sig| held.contains(sig.as_slice()));
        for item in snapshot.redemptions() {
            if self.enrols_sent.contains(&item.redemption.sig) {
                continue;
            }
            let enrol = wire::Enrol {
                redemption: Some(item.redemption.clone()),
                record: Some(item.record.clone()),
            };
            self.send(Msg::Enrol(enrol)).await?;
            self.enrols_sent.insert(item.redemption.sig.clone());
        }
        Ok(())
    }

    /// Records the mesh and its authority key, if the store holds no mesh yet (DESIGN.md section 15.1).
    async fn init(&mut self, init: &wire::Init) -> Result<Flow, SessionError> {
        let Ok(mesh) = MeshId::try_from(init.mesh_id.as_slice()) else {
            return self
                .notice(None, 0, "Init holds no mesh id of 32 bytes")
                .await
                .map(|()| Flow::Go);
        };
        let checked = SigPublicKey::try_from(init.authority_pub.as_slice())
            .map_err(|error| chain(&error).to_string())
            // The key is checked as `authority add` would check it: a key no signature can verify under
            // would leave a coordinator that takes no roster at all.
            .and_then(|key| {
                check_signature_key(&key)
                    .map(|()| key)
                    .map_err(|error| chain(&error).to_string())
            });
        let key = match checked {
            Ok(key) => key,
            Err(text) => return self.notice(None, 0, &text).await.map(|()| Flow::Go),
        };
        let key_id = key.key_id();
        let answer = match self.store.init(mesh, Anchor::AuthorityKey { key }).await {
            Ok(()) => {
                tracing::info!(%mesh, authority = %key_id, "mesh recorded through the admin socket");
                Msg::Ack(wire::Ack { stored: None })
            }
            Err(ServiceError::Store(StoreError::OtherMesh { found, .. })) => notice(
                None,
                0,
                &format!("the coordinator holds mesh {found} already, with its own anchor"),
            ),
            Err(error) => return self.unanswered(&error).await,
        };
        self.send(answer).await.map(|()| Flow::Go)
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
        self.push(&snapshot, true).await?;
        self.push_enrols(&snapshot).await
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
        write_msg(&mut self.writer, msg, self.limits.write).await
    }
}

/// Writes one frame of `msg` to `writer` and flushes it, within `limit`.
pub(crate) async fn write_msg<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: Msg,
    limit: Duration,
) -> Result<(), SessionError> {
    let mut frame = Vec::new();
    hopak_proto::frame::encode(&Envelope::from(msg), &mut frame)
        .map_err(|source| SessionError::Encode { source })?;
    let write = async {
        writer.write_all(&frame).await?;
        writer.flush().await
    };
    match tokio::time::timeout(limit, write).await {
        Ok(written) => written.map_err(|source| SessionError::Write { source }),
        Err(_) => Err(SessionError::WriteTimedOut {
            secs: limit.as_secs(),
        }),
    }
}

/// The answer to a `SubmitRoster` the store judged: `Ack`, `Conflict` with the roster in force, or a
/// `Notice`; the signature is the authorisation (DESIGN.md section 4.1).
pub(crate) fn roster_answer(verdict: RosterVerdict) -> Msg {
    match verdict {
        RosterVerdict::Stored { serial } | RosterVerdict::Held { serial } => Msg::Ack(wire::Ack {
            stored: Some(wire::ack::Stored::RosterSerial(serial.get())),
        }),
        RosterVerdict::Conflict { held } => Msg::Conflict(wire::Conflict { roster: Some(*held) }),
        RosterVerdict::Refused(rejection) => {
            let upgrade = matches!(rejection, RosterRejection::UpgradeRequired { .. });
            let code = upgrade.then_some(NoticeCode::UpgradeRequired);
            notice(code, 0, &chain(&rejection).to_string())
        }
    }
}

/// The answer to a `PublishRecord` the store judged: `Ack` or a `Notice`.
pub(crate) fn record_answer(verdict: RecordVerdict) -> Msg {
    match verdict {
        RecordVerdict::Stored { node, seq } | RecordVerdict::Held { node, seq } => Msg::Ack(wire::Ack {
            stored: Some(wire::ack::Stored::Record(wire::RecordHead {
                node_id: u32::from(node),
                seq: seq.get(),
            })),
        }),
        RecordVerdict::OutOfForce => notice(None, 0, "the record is held out of force and served to nobody"),
        RecordVerdict::Refused(rejection) => notice(None, 0, &chain(&rejection).to_string()),
        RecordVerdict::RateLimited { retry_after_s, .. } => notice(
            Some(NoticeCode::Overload),
            retry_after_s,
            "node record publish rate limit exceeded",
        ),
    }
}

/// The answer to a `SubmitCrl` the store judged: `Ack` or a `Notice`.
pub(crate) fn crl_answer(verdict: crate::store::CrlVerdict) -> Msg {
    match verdict {
        crate::store::CrlVerdict::Stored { number } | crate::store::CrlVerdict::Held { number } => {
            Msg::Ack(wire::Ack {
                stored: Some(wire::ack::Stored::CrlNumber(number.get())),
            })
        }
        crate::store::CrlVerdict::Refused(rejection) => notice(None, 0, &chain(&rejection).to_string()),
    }
}

/// Judges and stores every object of an `Update` a local client sent in a single SQLite transaction
/// (section 4.3, CORE-07). The store logs and audits what it refuses; the client is told nothing.
async fn take_update(store: &StoreService, update: wire::Update, origin: Origin) -> Result<(), ServiceError> {
    let _outcome = store.apply_update(update, origin, None).await?;
    Ok(())
}

/// Whether a request the store did not answer for `error` ends the session (DESIGN.md section 4.3). An
/// overload passes and an owner that has gone takes the session with it, so a store that was busy, did not
/// answer in time or has stopped ends it: the client counted what it sent as held by the server, and only a
/// new session, which reconciles from the server's heads, sends it again. A store that cannot be written,
/// or holds no mesh yet, does not: the client has its answer, and one sent away would come back at once,
/// its back-off reset by the first `Update` of the new session, and meet the same store.
pub(crate) fn ends_session(error: &ServiceError) -> bool {
    match error {
        ServiceError::Busy | ServiceError::TimedOut | ServiceError::Stopped | ServiceError::Lost { .. } => {
            true
        }
        ServiceError::Store(_) => false,
    }
}

/// A `Notice`. Code `None` is 0: the text says what was wrong with the client's object.
pub(crate) fn notice(code: Option<NoticeCode>, retry_after_s: u32, text: &str) -> Msg {
    Msg::Notice(wire::Notice {
        code: code.map(u32::from).unwrap_or(0),
        retry_after_s,
        text: text.to_owned(),
    })
}

/// The `Notice` for a request the store did not answer. The text names no path and no internal cause
/// (DESIGN.md section 13.3); the log has those.
pub(crate) fn service_notice(error: &ServiceError) -> Msg {
    match error {
        ServiceError::Busy | ServiceError::TimedOut => {
            notice(Some(NoticeCode::Overload), 1, "the coordinator is busy")
        }
        ServiceError::Store(StoreError::NoMesh { .. }) => {
            notice(None, 0, "the coordinator holds no mesh yet: run hopak-coord init")
        }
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
