//! The sessions of peer sync (DESIGN.md sections 4.3 and 13.3, decision-log row 130): one task per stream,
//! a `ControlClient` of the unauthenticated form where this agent opened the stream, a `SyncServer` where a
//! peer did.
//!
//! The driver keeps sole ownership of the verified state. A task reads it from a snapshot the driver
//! publishes after every change, and hands what arrives to the driver, which verifies and applies it by
//! the rules every other source meets and answers with what it took; only then does the task tell its end
//! that the state changed. Each task executes the outputs of a step in order, as the driver of the control
//! stream does, and writes under [`WRITE_TIMEOUT`].
//!
//! # Who ends a session
//!
//! The client: once the session is established and nothing has moved either way for [`SYNC_QUIET`], or
//! at the latest [`SYNC_LIMIT`] after the stream opened. The server ends when the client closes the stream,
//! when no `Hello` came within 10 s, after 165 s without a byte, or at the latest [`SERVER_LIMIT`] after
//! the stream opened, which an honest client never reaches. Each limit is a deadline on the whole session:
//! it cuts a write, or a wait for the driver, that runs when it comes, and each write has its own
//! [`WRITE_TIMEOUT`] inside it.
//!
//! # What a session may cost
//!
//! Every object costs a signature check on the agent's one thread, and every batch that changes the state
//! costs a full change of it: the cache written and synced, the netmap rebuilt and applied, a `Hello` to the
//! coordinator. An honest end sends only what the other end's heads say it lacks: each node's newest record
//! once, the rosters of one path, and no freshness statement. Either end closes the stream
//!
//! - after [`MAX_REFUSALS`] refused objects, as the coordinator does (decision-log row 107);
//! - after more than [`MAX_UNCHANGED`] objects that changed nothing, copies of what the agent holds, or
//!   freshness statements;
//! - after [`MAX_REPEATS`] objects that changed the state although an object of the same signer changed it
//!   before in the session ([`Signers`]): a member that signs its own record again and again with a rising
//!   `seq` would otherwise have every one taken, each a full change, until the time limit.
//!
//! The limits are judged once per batch, after the driver applied it, so a session verifies up to one more
//! `Update` ([`MAX_UPDATE_OBJECTS`], 1024 objects) past [`MAX_UNCHANGED`] or [`MAX_REFUSALS`]: beyond what
//! is new to the agent, it costs about twice 1024 signature checks, and one that brings nothing but copies
//! is closed after at most 2048 of them. The repeats of a session count together, so a member that signs
//! its own record again and again brings its first change and [`MAX_REPEATS`] more: 17 full changes per
//! stream, and 18 for a witness, whose first record and first statement are both firsts. These bounds hold
//! per stream: a member that opens a new stream starts afresh (ISSUES #76).

use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use hopak_core::control::{
    ClientConfig, ControlClient, ControlIn, ControlOut, Published, ServerClose, ServerConfig, ServerOut,
    SyncServer,
};
use hopak_proto::frame::MAX_UPDATE_OBJECTS;
use hopak_proto::{NodeId, wire};
use hopak_trust::{Batch, HelloNonce, TrustState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::control::{CONNECT_TIMEOUT, WRITE_TIMEOUT, mono};
use crate::error::SyncError;

/// How long an established session may stay quiet before the client ends it: everything either end lacked
/// went out in the first exchange, so a short pause means it is done.
pub(crate) const SYNC_QUIET: Duration = Duration::from_secs(2);
/// The longest a client keeps a session, from the connection on.
pub(crate) const SYNC_LIMIT: Duration = Duration::from_secs(30);
/// The longest a server keeps a session, from the connection on: twice the client's limit.
pub(crate) const SERVER_LIMIT: Duration = Duration::from_secs(60);
/// Refused objects after which a session is closed (decision-log row 107).
pub(crate) const MAX_REFUSALS: usize = 16;
/// Objects that changed nothing past which a session is closed: as many as one `Update` may carry.
///
/// An honest end sends what the other end's heads say it lacks, so it sends a copy of a held object only in
/// a race with another source, or for records past the 8192 heads a `Hello` names, in a mesh of more than
/// 9216 nodes (`MAX_HELLO_RECORD_HEADS`).
pub(crate) const MAX_UNCHANGED: usize = MAX_UPDATE_OBJECTS;
/// Repeats after which a session is closed: objects that changed the state although an object of the same
/// signer changed it before in the session ([`Signers`]).
///
/// An honest end sends each node's newest record once; a second one comes only when that node signs a new
/// record while the session runs, which a node does when its keys, ports or published addresses change and
/// once a week.
pub(crate) const MAX_REPEATS: usize = 16;
/// The read buffer of a session.
const READ_BUFFER: usize = 16 * 1024;

/// Which end of a session this agent is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Dir {
    /// This agent opened the stream to the peer's sync port.
    Out,
    /// The peer opened the stream to this agent's sync port.
    In,
}

impl Dir {
    /// The word `status` and the log use.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Out => "out",
            Self::In => "in",
        }
    }
}

/// Which session an event is about: the peer, the direction, and a number that tells a session from the
/// one that replaced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionKey {
    pub(crate) peer: NodeId,
    pub(crate) dir: Dir,
    pub(crate) id: u64,
}

/// What the driver took of a batch a session handed it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Taken {
    /// Whether the state changed.
    pub(crate) changed: bool,
    /// Objects the rules refused.
    pub(crate) refused: usize,
    /// Rosters that changed the state.
    pub(crate) rosters: usize,
    /// Records that changed the state.
    pub(crate) records: usize,
    /// Objects that changed the state although an object of the same signer changed it before in the
    /// session: the driver counts them with the session's [`Signers`].
    pub(crate) repeated: usize,
}

/// Who signed an object that changed the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Signer {
    /// A node, by its record.
    Record(NodeId),
    /// A witness, by its freshness statement.
    Statement(NodeId),
}

/// The signers whose objects changed the state in one session, which the driver keeps for it. A member holds
/// its own identity key and may sign as many records of its own, each with a higher `seq` and each taken,
/// as it likes; a witness may do the same with its statements. A second object of a signer in one session
/// is therefore a repeat, which [`MAX_REPEATS`] bounds.
#[derive(Debug, Default)]
pub(crate) struct Signers(BTreeSet<Signer>);

impl Signers {
    /// Notes `changed`, the signers of the objects that changed the state, in their order, and returns how
    /// many of them are repeats: signers seen before in the session, or earlier in `changed`.
    pub(crate) fn note(&mut self, changed: impl IntoIterator<Item = Signer>) -> usize {
        changed
            .into_iter()
            .filter(|signer| !self.0.insert(*signer))
            .count()
    }
}

/// What a session task tells the driver.
#[derive(Debug)]
pub(crate) enum SyncEvent {
    /// The session is established: the server's `Hello` arrived, or the client's was answered.
    Established(SessionKey),
    /// Signed objects from the peer, unverified: apply them, and answer with what was taken.
    Batch {
        key: SessionKey,
        batch: Batch,
        reply: oneshot::Sender<Taken>,
    },
    /// The peer's own record from a `PublishRecord`, unverified: apply it, and answer with the verdict.
    Record {
        key: SessionKey,
        record: wire::Signed,
        reply: oneshot::Sender<(Published, Taken)>,
    },
    /// The session is over; `error` says why, if it did not end as it should.
    Ended {
        key: SessionKey,
        error: Option<SyncError>,
    },
}

/// What a task needs of the driver: its key, the way to the driver, and the snapshots of the state.
#[derive(Debug)]
pub(crate) struct Channel {
    pub(crate) key: SessionKey,
    pub(crate) events: mpsc::Sender<SyncEvent>,
    pub(crate) state: watch::Receiver<Arc<TrustState>>,
    /// The instant of `Mono::ZERO`.
    pub(crate) origin: Instant,
}

impl Channel {
    /// The latest snapshot.
    fn state(&mut self) -> Arc<TrustState> {
        Arc::clone(&self.state.borrow_and_update())
    }

    /// Hands an event to the driver; `false` when the driver is gone.
    async fn tell(&self, event: SyncEvent) -> bool {
        self.events.send(event).await.is_ok()
    }

    /// Hands a batch to the driver and waits for what it took; `None` when the driver is gone.
    async fn take(&self, batch: Batch) -> Option<Taken> {
        let (reply, taken) = oneshot::channel();
        let key = self.key;
        if !self.tell(SyncEvent::Batch { key, batch, reply }).await {
            return None;
        }
        taken.await.ok()
    }
}

/// Why a session ends early; `None` for a session that ended as it should.
type End = Option<SyncError>;

/// One stream with its buffer, its counters and its writes.
struct Stream<S> {
    io: S,
    buffer: Vec<u8>,
    opened: Instant,
    last_moved: Instant,
    refused: usize,
    unchanged: usize,
    repeated: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream<S> {
    fn new(stream: S) -> Self {
        let now = Instant::now();
        Self {
            io: stream,
            buffer: vec![0; READ_BUFFER],
            opened: now,
            last_moved: now,
            refused: 0,
            unchanged: 0,
            repeated: 0,
        }
    }

    /// Writes bytes of one step, under [`WRITE_TIMEOUT`].
    async fn write(&mut self, bytes: &[u8]) -> Result<(), SyncError> {
        let write = async {
            self.io.write_all(bytes).await?;
            self.io.flush().await
        };
        match tokio::time::timeout(WRITE_TIMEOUT, write).await {
            Ok(Ok(())) => {
                self.last_moved = Instant::now();
                Ok(())
            }
            Ok(Err(source)) => Err(SyncError::Write { source }),
            Err(_) => Err(SyncError::WriteTimedOut {
                secs: WRITE_TIMEOUT.as_secs(),
            }),
        }
    }

    /// Counts what the driver made of `objects` objects from the peer: the end of the session once
    /// [`MAX_REFUSALS`] were refused or [`MAX_REPEATS`] repeated a signer, or more than [`MAX_UNCHANGED`]
    /// changed nothing.
    fn judge(&mut self, objects: usize, taken: Taken) -> Result<(), SyncError> {
        self.refused = self.refused.saturating_add(taken.refused);
        if self.refused >= MAX_REFUSALS {
            return Err(SyncError::Refusals { count: self.refused });
        }
        self.repeated = self.repeated.saturating_add(taken.repeated);
        if self.repeated >= MAX_REPEATS {
            return Err(SyncError::Repeats { count: self.repeated });
        }
        let useful = taken
            .rosters
            .saturating_add(taken.records)
            .saturating_add(taken.refused);
        self.unchanged = self.unchanged.saturating_add(objects.saturating_sub(useful));
        if self.unchanged > MAX_UNCHANGED {
            return Err(SyncError::Unchanged {
                count: self.unchanged,
            });
        }
        Ok(())
    }
}

/// The client's end: opens the stream through `connecting`, under [`crate::control::CONNECT_TIMEOUT`], then
/// speaks it until the session is done. Always tells the driver how it ended.
pub(crate) async fn client<S, F>(mut channel: Channel, connecting: F, config: ClientConfig)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: Future<Output = io::Result<S>> + Send,
{
    let end = match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
        Ok(Ok(stream)) => run_client(&mut channel, Stream::new(stream), config).await,
        Ok(Err(source)) => Some(SyncError::Connect { source }),
        Err(_) => Some(SyncError::ConnectTimedOut {
            secs: CONNECT_TIMEOUT.as_secs(),
        }),
    };
    let key = channel.key;
    channel.tell(SyncEvent::Ended { key, error: end }).await;
}

/// Speaks the client's end until the session is done, and at the latest until [`SYNC_LIMIT`] after the
/// stream opened, whatever the session does then: reading, writing, or waiting for the driver.
async fn run_client<S: AsyncRead + AsyncWrite + Unpin + Send>(
    channel: &mut Channel,
    stream: Stream<S>,
    config: ClientConfig,
) -> End {
    let limit = stream.opened + SYNC_LIMIT;
    tokio::time::timeout_at(limit, client_session(channel, stream, config))
        .await
        .unwrap_or_else(|_elapsed| {
            Some(SyncError::Cut {
                secs: SYNC_LIMIT.as_secs(),
            })
        })
}

async fn client_session<S: AsyncRead + AsyncWrite + Unpin + Send>(
    channel: &mut Channel,
    mut stream: Stream<S>,
    config: ClientConfig,
) -> End {
    let state = channel.state();
    // The unauthenticated form signs nothing, so its nonce carries nothing; it is not drawn (row 129).
    let now = mono(channel.origin, Instant::now());
    let (mut client, outs) = ControlClient::new(config, HelloNonce::from_bytes([0; 32]), now, &state);
    let mut established = false;
    let mut outs = outs;
    loop {
        if let Err(end) = client_outputs(channel, &mut client, &mut stream, outs, &mut established).await {
            return end;
        }
        let deadline = client
            .next_deadline()
            .and_then(|at| channel.origin.checked_add(at.since_origin()));
        let quiet = established.then(|| stream.last_moved + SYNC_QUIET);
        let limit = stream.opened + SYNC_LIMIT;
        let wake = [deadline, quiet, Some(limit)]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(limit);
        let Stream { io, buffer, .. } = &mut stream;
        let input = next_input(io, buffer, &mut channel.state, wake).await;
        let now = Instant::now();
        let at = mono(channel.origin, now);
        outs = match input {
            Input::Read(Ok(0)) => client.step(at, ControlIn::Ended, &channel.state()),
            Input::Read(Ok(read)) => {
                stream.last_moved = now;
                let state = channel.state();
                let bytes = stream.buffer.get(..read).unwrap_or_default();
                client.step(at, ControlIn::Received(bytes), &state)
            }
            Input::Read(Err(source)) => return Some(SyncError::Read { source }),
            Input::Changed(false) => return Some(SyncError::Stopped),
            Input::Changed(true) => client.step(at, ControlIn::StateChanged, &channel.state()),
            Input::Timer => {
                if established && now >= stream.last_moved + SYNC_QUIET {
                    return None;
                }
                if now >= limit {
                    return Some(SyncError::Cut {
                        secs: SYNC_LIMIT.as_secs(),
                    });
                }
                client.step(at, ControlIn::Tick, &channel.state())
            }
        };
    }
}

/// What woke a session.
enum Input {
    Read(io::Result<usize>),
    Changed(bool),
    Timer,
}

/// The next thing that wakes a session, in a fixed order, so that a run on paused time repeats: a deadline
/// already past first, so that a peer that never stops sending cannot hold off a limit, then bytes, then a
/// change of the state, then the deadline.
async fn next_input<S: AsyncRead + Unpin>(
    io: &mut S,
    buffer: &mut [u8],
    state: &mut watch::Receiver<Arc<TrustState>>,
    wake: Instant,
) -> Input {
    if Instant::now() >= wake {
        return Input::Timer;
    }
    tokio::select! {
        biased;
        read = io.read(buffer) => Input::Read(read),
        changed = state.changed() => Input::Changed(changed.is_ok()),
        () = tokio::time::sleep_until(wake) => Input::Timer,
    }
}

/// Executes a client's outputs in order, and feeds `StateChanged` once after a batch was taken.
async fn client_outputs<S: AsyncRead + AsyncWrite + Unpin + Send>(
    channel: &mut Channel,
    client: &mut ControlClient,
    stream: &mut Stream<S>,
    outs: Vec<ControlOut>,
    established: &mut bool,
) -> Result<(), End> {
    let mut queue = std::collections::VecDeque::from(outs);
    let mut changed = false;
    loop {
        let Some(out) = queue.pop_front() else {
            if !changed {
                return Ok(());
            }
            changed = false;
            let now = mono(channel.origin, Instant::now());
            queue.extend(client.step(now, ControlIn::StateChanged, &channel.state()));
            continue;
        };
        match out {
            ControlOut::Send(bytes) => stream.write(&bytes).await.map_err(Some)?,
            ControlOut::Established => {
                *established = true;
                let key = channel.key;
                channel.tell(SyncEvent::Established(key)).await;
            }
            ControlOut::Received(batch) => {
                let objects = objects(&batch);
                let taken = channel.take(batch).await.ok_or_else(stopped)?;
                stream.judge(objects, taken).map_err(Some)?;
                changed = true;
            }
            // A peer is no coordinator: it has no compare-and-swap to lose, but what it sends is judged
            // like anything else.
            ControlOut::Conflict(roster) => {
                let batch = Batch {
                    rosters: vec![roster],
                    records: Vec::new(),
                    freshness: Vec::new(),
                    crls: Vec::new(),
                };
                let taken = channel.take(batch).await.ok_or_else(stopped)?;
                stream.judge(1, taken).map_err(Some)?;
                changed = true;
            }
            ControlOut::Notice(notice) => {
                let text = crate::text::shown(&notice.text);
                tracing::debug!(peer = %channel.key.peer, kind = ?notice.kind, text, "notice from a peer");
            }
            ControlOut::Ack(stored) => {
                tracing::debug!(peer = %channel.key.peer, ?stored, "a peer stored an object");
            }
            ControlOut::ServerTime(_) | ControlOut::Presence(_) => {}
            // The unauthenticated form asks for no signature.
            ControlOut::SignHello(_) => return Err(Some(SyncError::Signature)),
            ControlOut::Closed(source) => return Err(Some(SyncError::Client { source })),
        }
    }
}

/// The server's end of a stream a peer opened: speaks it until the client closes it. Always tells the
/// driver how it ended.
pub(crate) async fn server<S>(mut channel: Channel, stream: S, config: ServerConfig)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let end = run_server(&mut channel, Stream::new(stream), config).await;
    let key = channel.key;
    channel.tell(SyncEvent::Ended { key, error: end }).await;
}

/// Speaks the server's end until the session is done, and at the latest until [`SERVER_LIMIT`] after the
/// stream opened, whatever the session does then: reading, writing, or waiting for the driver.
async fn run_server<S: AsyncRead + AsyncWrite + Unpin + Send>(
    channel: &mut Channel,
    stream: Stream<S>,
    config: ServerConfig,
) -> End {
    let limit = stream.opened + SERVER_LIMIT;
    tokio::time::timeout_at(limit, server_session(channel, stream, config))
        .await
        .unwrap_or_else(|_elapsed| {
            Some(SyncError::Cut {
                secs: SERVER_LIMIT.as_secs(),
            })
        })
}

async fn server_session<S: AsyncRead + AsyncWrite + Unpin + Send>(
    channel: &mut Channel,
    mut stream: Stream<S>,
    config: ServerConfig,
) -> End {
    let mut server = SyncServer::new(config, mono(channel.origin, Instant::now()));
    let mut outs = Vec::new();
    loop {
        match server_outputs(channel, &mut server, &mut stream, outs).await {
            Ok(false) => {}
            Ok(true) => return None,
            Err(end) => return end,
        }
        let limit = stream.opened + SERVER_LIMIT;
        let wake = server
            .next_deadline()
            .and_then(|at| channel.origin.checked_add(at.since_origin()))
            .map(|at| at.min(limit))
            .unwrap_or(limit);
        let Stream { io, buffer, .. } = &mut stream;
        let input = next_input(io, buffer, &mut channel.state, wake).await;
        let now = Instant::now();
        if now >= limit {
            return Some(SyncError::Cut {
                secs: SERVER_LIMIT.as_secs(),
            });
        }
        let at = mono(channel.origin, now);
        outs = match input {
            Input::Read(Ok(0)) => server.step(at, ControlIn::Ended, &channel.state()),
            Input::Read(Ok(read)) => {
                stream.last_moved = Instant::now();
                let state = channel.state();
                let bytes = stream.buffer.get(..read).unwrap_or_default();
                server.step(at, ControlIn::Received(bytes), &state)
            }
            Input::Read(Err(source)) => return Some(SyncError::Read { source }),
            Input::Changed(false) => return Some(SyncError::Stopped),
            Input::Changed(true) => server.step(at, ControlIn::StateChanged, &channel.state()),
            Input::Timer => server.step(at, ControlIn::Tick, &channel.state()),
        };
    }
}

/// Executes a server's outputs in order, and feeds `StateChanged` once after something was taken. `true`
/// when the session ended as it should: the client closed the stream.
async fn server_outputs<S: AsyncRead + AsyncWrite + Unpin + Send>(
    channel: &mut Channel,
    server: &mut SyncServer,
    stream: &mut Stream<S>,
    outs: Vec<ServerOut>,
) -> Result<bool, End> {
    let mut queue = std::collections::VecDeque::from(outs);
    let mut changed = false;
    loop {
        let Some(out) = queue.pop_front() else {
            if !changed {
                return Ok(false);
            }
            changed = false;
            let now = mono(channel.origin, Instant::now());
            queue.extend(server.step(now, ControlIn::StateChanged, &channel.state()));
            continue;
        };
        match out {
            ServerOut::Send(bytes) => stream.write(&bytes).await.map_err(Some)?,
            ServerOut::Established => {
                let key = channel.key;
                channel.tell(SyncEvent::Established(key)).await;
            }
            ServerOut::Received(batch) => {
                let objects = objects(&batch);
                let taken = channel.take(batch).await.ok_or_else(stopped)?;
                stream.judge(objects, taken).map_err(Some)?;
                changed = true;
            }
            ServerOut::Publish(record) => {
                let (reply, verdict) = oneshot::channel();
                let key = channel.key;
                if !channel.tell(SyncEvent::Record { key, record, reply }).await {
                    return Err(stopped());
                }
                let (published, taken) = verdict.await.map_err(|_closed| stopped())?;
                stream.judge(1, taken).map_err(Some)?;
                queue.extend(server.published(published));
                changed = true;
            }
            ServerOut::Closed(ServerClose::Ended { mid_frame: false }) => return Ok(true),
            ServerOut::Closed(source) => return Err(Some(SyncError::Server { source })),
        }
    }
}

/// How many signed objects `batch` holds.
fn objects(batch: &Batch) -> usize {
    batch
        .rosters
        .len()
        .saturating_add(batch.records.len())
        .saturating_add(batch.freshness.len())
        .saturating_add(batch.crls.len())
}

/// The end of a session whose driver is gone.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the shape `ok_or_else` and `map_err` want for an `End`"
)]
fn stopped() -> End {
    Some(SyncError::Stopped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: u32) -> NodeId {
        NodeId::try_from(id).unwrap()
    }

    #[test]
    fn a_signer_counts_as_a_repeat_from_its_second_object_in_a_session_whatever_the_batch() {
        let mut signers = Signers::default();
        // The first record of each of many nodes is no repeat, nor is a witness's first statement beside
        // its node's record.
        let firsts = (1..=10_000).map(|id| Signer::Record(node(id)));
        assert_eq!(signers.note(firsts), 0);
        assert_eq!(signers.note([Signer::Statement(node(1))]), 0);
        // A second object of a signer is, in a later batch or in the same one.
        assert_eq!(signers.note([Signer::Record(node(7))]), 1);
        let one_batch = [
            Signer::Record(node(10_001)),
            Signer::Record(node(10_001)),
            Signer::Statement(node(1)),
        ];
        assert_eq!(signers.note(one_batch), 2);
        // Another session starts afresh.
        assert_eq!(Signers::default().note([Signer::Record(node(7))]), 0);
    }

    #[test]
    fn a_session_is_closed_at_its_sixteenth_repeat_and_not_for_any_number_of_first_objects() {
        let (io, _other) = tokio::io::duplex(64);
        let mut stream = Stream::new(io);
        let firsts = Taken {
            changed: true,
            records: 10_000,
            ..Taken::default()
        };
        stream.judge(10_000, firsts).unwrap();
        let repeat = Taken {
            changed: true,
            records: 1,
            repeated: 1,
            ..Taken::default()
        };
        for _ in 1..MAX_REPEATS {
            stream.judge(1, repeat).unwrap();
        }
        let Err(SyncError::Repeats { count }) = stream.judge(1, repeat) else {
            panic!("closed at the sixteenth repeat");
        };
        assert_eq!(count, MAX_REPEATS);
    }
}
