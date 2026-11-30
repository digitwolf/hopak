//! The agent's stream to the coordinator on the same host, `/run/wgmesh-coord/agent.sock` (DESIGN.md
//! sections 4.3 and 4.6): framed `Envelope`s without `Challenge` and `Auth`.
//!
//! The agent opens it with `Hello{heads}`, which fetches what it lacks and subscribes it; the coordinator
//! then pushes an `Update` whenever its state changes. The agent sends what the coordinator lacks, its own
//! record with `PublishRecord` and rosters with an `Update`, and a `Ping` within the session's idle limit.
//! Reconnects back off from 1 to 60 s with jitter (section 4.2). The TCP control stream to a coordinator on
//! another host is milestone 2.

use std::collections::VecDeque;
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use wgmesh_proto::frame::{self, FrameDecoder};
use wgmesh_proto::wire::{self, Envelope, envelope::Msg};
use wgmesh_proto::{FrameError, NodeId, RecordSeq, Serial, chain};
use wgmesh_trust::{TrustState, Verified};

/// How often the agent pings: 55 s, a third of the coordinator's idle limit of 165 s (section 4.2).
pub(crate) const PING_INTERVAL: Duration = Duration::from_secs(55);
/// How long connecting and each write may take.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// The first pause before a reconnect.
pub(crate) const MIN_BACKOFF: Duration = Duration::from_secs(1);
/// The longest pause before a reconnect.
pub(crate) const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Why the stream ended or could not be used.
#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    /// Connecting failed.
    #[error("connecting to the coordinator")]
    Connect {
        /// What the system reported.
        #[source]
        source: std::io::Error,
    },
    /// Reading or writing failed.
    #[error("the stream to the coordinator failed")]
    Stream {
        /// What the system reported.
        #[source]
        source: std::io::Error,
    },
    /// A wait took longer than 10 s.
    #[error("the coordinator took longer than {secs} s", secs = IO_TIMEOUT.as_secs())]
    TimedOut,
    /// The coordinator closed the stream.
    #[error("the coordinator closed the stream")]
    Closed,
    /// The framing broke, or a frame to send did not fit one.
    #[error("the framing of the stream broke")]
    Framing {
        /// What the frame codec found.
        #[source]
        source: FrameError,
    },
}

/// One open stream to the coordinator.
#[derive(Debug)]
pub(crate) struct CoordLink {
    stream: UnixStream,
    /// The read buffer, on the heap so that the future that reads stays small.
    buffer: Vec<u8>,
    decoder: FrameDecoder,
    pending: VecDeque<Msg>,
    /// Frames that were not a message this version knows, counted and skipped.
    pub(crate) skipped: u64,
}

impl CoordLink {
    /// Connects to the coordinator's agent socket.
    pub(crate) async fn connect(path: &Path) -> Result<Self, LinkError> {
        let stream = tokio::time::timeout(IO_TIMEOUT, UnixStream::connect(path))
            .await
            .map_err(|_| LinkError::TimedOut)?
            .map_err(|source| LinkError::Connect { source })?;
        Ok(Self {
            stream,
            buffer: vec![0; 16 * 1024],
            decoder: FrameDecoder::new(),
            pending: VecDeque::new(),
            skipped: 0,
        })
    }

    /// Sends one message under [`IO_TIMEOUT`].
    pub(crate) async fn send(&mut self, msg: Msg) -> Result<(), LinkError> {
        let mut bytes = Vec::new();
        frame::encode(&Envelope::from(msg), &mut bytes).map_err(|source| LinkError::Framing { source })?;
        let write = async {
            self.stream.write_all(&bytes).await?;
            self.stream.flush().await
        };
        tokio::time::timeout(IO_TIMEOUT, write)
            .await
            .map_err(|_| LinkError::TimedOut)?
            .map_err(|source| LinkError::Stream { source })
    }

    /// The next message from the coordinator. Frames that hold no message this version knows are counted
    /// and skipped; a length over the limit ends the stream.
    ///
    /// It is cancel-safe: the one wait is a read, and what it read is framed before it returns.
    pub(crate) async fn next(&mut self) -> Result<Msg, LinkError> {
        loop {
            if let Some(msg) = self.pending.pop_front() {
                return Ok(msg);
            }
            let read = self
                .stream
                .read(&mut self.buffer)
                .await
                .map_err(|source| LinkError::Stream { source })?;
            let Some(mut input) = self.buffer.get(..read).filter(|input| !input.is_empty()) else {
                return Err(LinkError::Closed);
            };
            while let Some(body) = self
                .decoder
                .next_frame(&mut input)
                .map_err(|source| LinkError::Framing { source })?
            {
                match frame::decode_envelope(&body) {
                    Ok(msg) => self.pending.push_back(msg),
                    Err(error) => {
                        self.skipped = self.skipped.saturating_add(1);
                        tracing::debug!(error = %chain(&error), "frame from the coordinator skipped");
                    }
                }
            }
        }
    }
}

/// What a node holds, as `Heads` (DESIGN.md section 13.3): the serial and hash of its roster and the `seq`
/// of each record.
pub(crate) fn heads(state: &TrustState) -> wire::Heads {
    wire::Heads {
        roster_serial: state.serial().map_or(0, Serial::get),
        roster_hash: state.hash().map(Vec::from).unwrap_or_default(),
        record_seqs: state
            .records()
            .map(|record| wire::RecordHead {
                node_id: record.object().node_id().into(),
                seq: record.object().seq().get(),
            })
            .collect(),
    }
}

/// The `seq` of node `node`'s record in `heads`, if they name one.
pub(crate) fn seq_in(heads: &wire::Heads, node: NodeId) -> Option<RecordSeq> {
    heads
        .record_seqs
        .iter()
        .find(|head| head.node_id == u32::from(node))
        .map(|head| RecordSeq::from(head.seq))
}

/// What the coordinator lacks of `state`, by its heads: the rosters above its serial, and the records of
/// other nodes it holds an older `seq` of or none. The node's own record goes separately, as
/// `PublishRecord`, so that the coordinator answers it.
pub(crate) fn missing(state: &TrustState, theirs: &wire::Heads, me: NodeId) -> wire::Update {
    let above = Serial::from(theirs.roster_serial.saturating_add(1));
    let roster_path = match state.serial() {
        Some(ours) if ours.get() > theirs.roster_serial => {
            state.rosters_since(above).map(Verified::to_wire).collect()
        }
        Some(_) | None => Vec::new(),
    };
    let records = state
        .records()
        .filter(|record| record.object().node_id() != me)
        .filter(|record| {
            let object = record.object();
            seq_in(theirs, object.node_id()).is_none_or(|seq| seq < object.seq())
        })
        .map(Verified::to_wire)
        .collect();
    wire::Update {
        roster_path,
        records,
        freshness: Vec::new(),
        presence: None,
        server_time: 0,
    }
}
