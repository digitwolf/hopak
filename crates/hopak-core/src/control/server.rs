//! The sync server: the answering end of one peer-sync session, as a state machine over the bytes of the
//! stream (DESIGN.md sections 4.3, 10.3 and 13.3).
//!
//! Every Linux agent listens on its own app address and the roster's `sync_port`. A peer that learned of a
//! newer roster by its `Head` connects with a [`ControlClient`](super::ControlClient) in the unauthenticated
//! form; WireGuard authenticates the source, and the filter admits member peers alone (section 8.3). The
//! exchange is the local socket's without its push: the client's `Hello` with its heads, the server's
//! `Hello` with its own and at least one `Update` with what the client lacks, then `Update` both ways
//! whenever either side gains something the other lacks (decision-log row 102). The client's own record
//! arrives as `PublishRecord`, which the driver applies and the server answers with `Ack` or `Notice` code
//! 0 ([`SyncServer::published`]); the server's own record goes out in an `Update` like any other.
//!
//! It opens no socket, reads no clock, draws no randomness and holds no key, as the client does. The
//! driver knows the peer from the stream's source address and names it in [`ServerConfig::peer`]: a
//! `Hello` that names another node or another mesh ends the session. Before the `Hello` only `Ping` and
//! `Pong` may arrive. Once established, `Update`, `PublishRecord`, `Ping` and `Pong` are taken, and every
//! other message is counted and skipped; a peer is no coordinator, so `SubmitRoster` is one of them.
//!
//! The handshake has [`HANDSHAKE_TIMEOUT`] from the connection, and an established session ends after
//! [`SILENCE_LIMIT`] without a byte from the client, which pings every 55 s; the client usually ends it
//! much sooner, once nothing has moved for a while. The bytes pass through the same frame decoder as the
//! client's: a length prefix over 256 KiB ends the session, and an `Update` of more than 1024 objects is
//! refused before it is decoded. Nothing the client sends can make a step panic, and no signed payload is
//! decoded here.

use std::collections::BTreeSet;

use hopak_proto::frame::{self, FrameDecoder, decode_envelope};
use hopak_proto::wire::{self, Envelope, envelope::Msg};
use hopak_proto::{MeshId, NodeId, RecordSeq, Serial};
use hopak_trust::{Batch, Signature, TrustState};

use super::reconcile::{PeerHeld, heads};
use super::{ControlIn, HANDSHAKE_TIMEOUT, MAX_REMEMBERED, MessageKind, SILENCE_LIMIT};
use crate::error::ServerClose;
use crate::time::Mono;

/// What a sync session is opened with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerConfig {
    /// The mesh.
    pub mesh: MeshId,
    /// The serving node: this node.
    pub me: NodeId,
    /// The capability of the server's software, which its `Hello` states.
    pub cap: u32,
    /// The node whose app address the stream comes from, which the client's `Hello` must name.
    pub peer: NodeId,
}

/// Where a sync session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerPhase {
    /// The stream is open; the server waits for the client's `Hello`.
    AwaitingHello,
    /// The `Hello` is answered: objects flow both ways.
    Established,
    /// The session is over.
    Closed,
}

/// What the driver does, in order, before it feeds the next event.
#[derive(Debug, Clone, PartialEq)]
pub enum ServerOut {
    /// Write these bytes to the stream: one or more whole frames.
    Send(Vec<u8>),
    /// The client's `Hello` is answered.
    Established,
    /// Signed objects from the client, unverified, for `TrustState::apply_batch`; then feed
    /// [`ControlIn::StateChanged`].
    Received(Batch),
    /// The client's own record from a `PublishRecord`, unverified, for `TrustState::apply_record`; then
    /// hand the verdict to [`SyncServer::published`] and feed [`ControlIn::StateChanged`].
    Publish(wire::Signed),
    /// The session is over. Close the stream.
    Closed(ServerClose),
}

/// What became of a record a client published, for the answer [`SyncServer::published`] sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Published {
    /// The record is held, newly or already: `Ack` names it.
    Held {
        /// Its node.
        node: NodeId,
        /// Its sequence number.
        seq: RecordSeq,
    },
    /// The rules refused it: `Notice` code 0 with the refusal (decision-log row 78, ISSUES #25).
    Refused {
        /// The refusal, for the client's log; never interpreted.
        text: String,
    },
}

/// What a sync session counted, for its last log line and for `status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServerStats {
    /// Frames that arrived.
    pub frames_in: u64,
    /// Frames that were counted and skipped: refused by the decoder short of a length over the limit, of
    /// no message this version knows, or of a message that has no place on this stream.
    pub skipped: u64,
    /// `Update` frames that arrived.
    pub updates_in: u64,
    /// `Update` frames that were sent.
    pub updates_out: u64,
    /// `PublishRecord` frames that arrived.
    pub published: u64,
}

/// One session of the sync server (see the [module documentation](crate::control)).
#[derive(Debug)]
pub struct SyncServer {
    config: ServerConfig,
    phase: ServerPhase,
    decoder: FrameDecoder,
    /// When the stream opened.
    opened: Mono,
    /// When a byte last arrived.
    last_rx: Mono,
    /// What the client holds, once its heads arrived.
    client: Option<PeerHeld>,
    /// The signatures of the objects the client sent since the last [`ControlIn::StateChanged`].
    from_client: BTreeSet<Vec<u8>>,
    stats: ServerStats,
}

impl SyncServer {
    /// Opens a session on a stream that has just been accepted, at `now`. The server writes nothing until
    /// the client's `Hello`.
    pub fn new(config: ServerConfig, now: Mono) -> Self {
        Self {
            config,
            phase: ServerPhase::AwaitingHello,
            decoder: FrameDecoder::new(),
            opened: now,
            last_rx: now,
            client: None,
            from_client: BTreeSet::new(),
            stats: ServerStats::default(),
        }
    }

    /// Where the session is.
    #[inline]
    pub fn phase(&self) -> ServerPhase {
        self.phase
    }

    /// What the session counted so far.
    #[inline]
    pub fn stats(&self) -> ServerStats {
        self.stats
    }

    /// The highest roster serial the server believes the client holds: `None` until its `Hello` arrived,
    /// then the serial of its heads, raised by every roster that went either way since.
    pub fn client_serial(&self) -> Option<Serial> {
        self.client.as_ref().map(PeerHeld::floor)
    }

    /// The latest time at which the driver feeds a [`ControlIn::Tick`]: the end of the handshake's
    /// time-out, then the end of the silence limit. `None` once the session is closed.
    pub fn next_deadline(&self) -> Option<Mono> {
        match self.phase {
            ServerPhase::AwaitingHello => Some(self.opened.saturating_add(HANDSHAKE_TIMEOUT)),
            ServerPhase::Established => Some(self.last_rx.saturating_add(SILENCE_LIMIT)),
            ServerPhase::Closed => None,
        }
    }

    /// Takes one event at `now`. `state` is the caller's verified state, which the server reads for its
    /// heads and for what the client lacks and never keeps. Once the session is closed every event gives
    /// nothing.
    pub fn step(&mut self, now: Mono, input: ControlIn<'_>, state: &TrustState) -> Vec<ServerOut> {
        let mut out = Outputs::default();
        if self.phase == ServerPhase::Closed {
            return out.finish();
        }
        match input {
            ControlIn::Received(bytes) => self.receive(now, bytes, state, &mut out),
            ControlIn::Tick => self.tick(now, &mut out),
            ControlIn::StateChanged => {
                if self.phase == ServerPhase::Established {
                    self.reconcile(state, false, &mut out);
                }
            }
            ControlIn::Ended => {
                let mid_frame = !self.decoder.is_idle();
                self.close(ServerClose::Ended { mid_frame }, &mut out);
            }
        }
        out.finish()
    }

    /// Answers the `PublishRecord` the last [`ServerOut::Publish`] came from, with the driver's verdict:
    /// `Ack` naming the record, or `Notice` code 0 with the refusal. Nothing once the session is closed.
    pub fn published(&mut self, verdict: Published) -> Vec<ServerOut> {
        let mut out = Outputs::default();
        if self.phase != ServerPhase::Established {
            return out.finish();
        }
        let msg = match verdict {
            Published::Held { node, seq } => Msg::Ack(wire::Ack {
                stored: Some(wire::ack::Stored::Record(wire::RecordHead {
                    node_id: u32::from(node),
                    seq: seq.get(),
                })),
            }),
            Published::Refused { text } => Msg::Notice(wire::Notice {
                code: 0,
                retry_after_s: 0,
                text,
            }),
        };
        self.send(msg, &mut out);
        out.finish()
    }

    /// Takes bytes from the stream: every whole frame in them, until the session closes.
    fn receive(&mut self, now: Mono, mut bytes: &[u8], state: &TrustState, out: &mut Outputs) {
        if !bytes.is_empty() {
            self.last_rx = now;
        }
        while self.phase != ServerPhase::Closed {
            match self.decoder.next_frame(&mut bytes) {
                Ok(Some(body)) => {
                    self.stats.frames_in = self.stats.frames_in.saturating_add(1);
                    match decode_envelope(&body) {
                        Ok(msg) => self.handle(msg, state, out),
                        // The decoder's verdict is plain data: the frame is counted and the stream goes on.
                        Err(_) => self.skip(),
                    }
                }
                Ok(None) => break,
                Err(source) => self.close(ServerClose::Framing { source }, out),
            }
        }
    }

    /// Acts on one message from the client.
    fn handle(&mut self, msg: Msg, state: &TrustState, out: &mut Outputs) {
        let got = MessageKind::of(&msg);
        match (self.phase, msg) {
            (ServerPhase::Closed, _) | (_, Msg::Pong(_)) => {}
            (_, Msg::Ping(_)) => self.send(Msg::Pong(wire::Pong {}), out),
            (ServerPhase::AwaitingHello, Msg::Hello(hello)) => self.hello(&hello, state, out),
            (
                ServerPhase::AwaitingHello,
                Msg::Challenge(_)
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
                | Msg::ControlListener(_),
            ) => self.close(ServerClose::BeforeHello { got }, out),
            (ServerPhase::Established, Msg::Update(update)) => self.update(update, out),
            (ServerPhase::Established, Msg::PublishRecord(publish)) => match publish.record {
                Some(record) => {
                    self.stats.published = self.stats.published.saturating_add(1);
                    self.remember(&record);
                    out.push(ServerOut::Publish(record));
                }
                None => self.skip(),
            },
            (
                ServerPhase::Established,
                Msg::Hello(_)
                | Msg::Challenge(_)
                | Msg::Auth(_)
                | Msg::Enrol(_)
                | Msg::SubmitRoster(_)
                | Msg::SubmitCrl(_)
                | Msg::Ack(_)
                | Msg::Conflict(_)
                | Msg::Notice(_)
                | Msg::Init(_)
                | Msg::ControlListener(_),
            ) => self.skip(),
        }
    }

    /// Takes the client's `Hello`: answers it with this node's `Hello` and at least one `Update` with what
    /// the client lacks, and the session is established.
    fn hello(&mut self, hello: &wire::Hello, state: &TrustState, out: &mut Outputs) {
        if hello.mesh_id.as_slice() != self.config.mesh.as_bytes() {
            return self.close(ServerClose::OtherMesh, out);
        }
        if hello.node_id != u32::from(self.config.peer) {
            let got = hello.node_id;
            return self.close(ServerClose::OtherNode { got }, out);
        }
        self.client = Some(PeerHeld::from_heads(hello.heads.as_ref()));
        let answer = wire::Hello {
            cap: self.config.cap,
            mesh_id: self.config.mesh.into(),
            node_id: u32::from(self.config.me),
            heads: Some(heads(state)),
            nonce_c: Vec::new(),
        };
        self.send(Msg::Hello(answer), out);
        self.phase = ServerPhase::Established;
        out.push(ServerOut::Established);
        self.reconcile(state, true, out);
    }

    /// Hands the objects of an `Update` to the driver. A presence list and a server time say nothing from
    /// a client and are left out.
    fn update(&mut self, update: wire::Update, out: &mut Outputs) {
        self.stats.updates_in = self.stats.updates_in.saturating_add(1);
        let batch = Batch {
            rosters: update.roster_path,
            records: update.records,
            freshness: update.freshness,
            crls: update.crls,
        };
        let lists = [&batch.rosters, &batch.records, &batch.freshness, &batch.crls];
        lists
            .into_iter()
            .flatten()
            .for_each(|signed| self.remember(signed));
        if !(batch.rosters.is_empty()
            && batch.records.is_empty()
            && batch.freshness.is_empty()
            && batch.crls.is_empty())
        {
            out.push(ServerOut::Received(batch));
        }
    }

    /// Notes that the client holds an object it sent, so that it is not sent back; bounded as the client's
    /// memory is.
    fn remember(&mut self, signed: &wire::Signed) {
        if signed.sig.len() <= Signature::LEN && self.from_client.len() < MAX_REMEMBERED {
            self.from_client.insert(signed.sig.clone());
        }
    }

    /// Sends the client what it lacks of `state`; with `at_least_one`, an empty `Update` when it lacks
    /// nothing.
    fn reconcile(&mut self, state: &TrustState, at_least_one: bool, out: &mut Outputs) {
        let Some(client) = self.client.as_mut() else {
            return;
        };
        let lacking = client.lacking(state, None, &self.from_client);
        self.from_client.clear();
        if lacking.is_empty() && !at_least_one {
            return;
        }
        match lacking.encode(&mut out.bytes, at_least_one) {
            Ok(frames) => self.stats.updates_out = self.stats.updates_out.saturating_add(frames),
            Err(source) => self.close(ServerClose::Encode { source }, out),
        }
    }

    /// Ends a session that timed out.
    fn tick(&mut self, now: Mono, out: &mut Outputs) {
        match self.phase {
            ServerPhase::AwaitingHello => {
                if now >= self.opened.saturating_add(HANDSHAKE_TIMEOUT) {
                    let secs = HANDSHAKE_TIMEOUT.as_secs();
                    self.close(ServerClose::HandshakeTimedOut { secs }, out);
                }
            }
            ServerPhase::Established => {
                if now >= self.last_rx.saturating_add(SILENCE_LIMIT) {
                    let secs = SILENCE_LIMIT.as_secs();
                    self.close(ServerClose::Silent { secs }, out);
                }
            }
            ServerPhase::Closed => {}
        }
    }

    /// Appends one frame to the bytes of this step; a frame that cannot be encoded ends the session.
    fn send(&mut self, msg: Msg, out: &mut Outputs) {
        if let Err(source) = frame::encode(&Envelope::from(msg), &mut out.bytes) {
            self.close(ServerClose::Encode { source }, out);
        }
    }

    /// Ends the session.
    fn close(&mut self, reason: ServerClose, out: &mut Outputs) {
        if self.phase != ServerPhase::Closed {
            self.phase = ServerPhase::Closed;
            out.closed = Some(reason);
        }
    }

    /// Counts a frame that is skipped.
    fn skip(&mut self) {
        self.stats.skipped = self.stats.skipped.saturating_add(1);
    }
}

/// The outputs of one step as they accumulate: the events in order, the bytes of every frame, and the end
/// of the session if it came.
#[derive(Debug, Default)]
struct Outputs {
    events: Vec<ServerOut>,
    bytes: Vec<u8>,
    closed: Option<ServerClose>,
}

impl Outputs {
    /// Appends an event.
    fn push(&mut self, event: ServerOut) {
        self.events.push(event);
    }

    /// The outputs in the order the driver executes them: the bytes to write first, so that the client
    /// reads the answer to its `Hello` before the server waits on the driver, then the events, and the end.
    fn finish(self) -> Vec<ServerOut> {
        let Self {
            events,
            bytes,
            closed,
        } = self;
        let mut all = Vec::with_capacity(events.len().saturating_add(2));
        if !bytes.is_empty() {
            all.push(ServerOut::Send(bytes));
        }
        all.extend(events);
        all.extend(closed.map(ServerOut::Closed));
        all
    }
}

// The server is owned by the task that owns its stream, and may move between threads with it.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<SyncServer>();
    shared::<ServerOut>();
};
