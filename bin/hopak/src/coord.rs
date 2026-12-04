//! The coordinator's admin socket, `/run/hopak-coord/admin.sock` (DESIGN.md sections 4.6 and 11.1): framed
//! `Envelope`s, one request and one answer at a time, or a `Hello` and what the coordinator pushes after
//! it, the `Enrol` of every redemption it holds among it (decision-log row 106).

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use hopak_proto::frame::{self, FrameDecoder};
use hopak_proto::wire::{Envelope, envelope::Msg};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// How long the coordinator may take to answer.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// How much one read takes from the stream.
const READ_CHUNK: usize = 16 * 1024;

/// A connection to the coordinator's admin socket.
#[derive(Debug)]
pub struct CoordClient {
    stream: UnixStream,
    decoder: FrameDecoder,
    buffer: Vec<u8>,
    pending: std::collections::VecDeque<Msg>,
}

impl CoordClient {
    /// Connects to the socket at `path`.
    pub async fn connect(path: &Path) -> anyhow::Result<Self> {
        let stream = tokio::time::timeout(TIMEOUT, UnixStream::connect(path))
            .await
            .map_err(|_elapsed| anyhow::anyhow!("no connection within {} s", TIMEOUT.as_secs()))?
            .with_context(|| format!("connecting to {}", path.display()))?;
        Ok(Self {
            stream,
            decoder: FrameDecoder::new(),
            buffer: vec![0; READ_CHUNK],
            pending: std::collections::VecDeque::new(),
        })
    }

    /// Sends one message and waits for the next one the coordinator sends.
    pub async fn ask(&mut self, msg: Msg) -> anyhow::Result<Msg> {
        self.send(msg).await?;
        tokio::time::timeout(TIMEOUT, self.receive())
            .await
            .map_err(|_elapsed| {
                anyhow::anyhow!("no answer from the coordinator within {} s", TIMEOUT.as_secs())
            })?
    }

    /// Sends one message, under [`TIMEOUT`].
    pub async fn send(&mut self, msg: Msg) -> anyhow::Result<()> {
        let mut bytes = Vec::new();
        frame::encode(&Envelope::from(msg), &mut bytes).context("encoding the request")?;
        tokio::time::timeout(TIMEOUT, self.stream.write_all(&bytes))
            .await
            .context("the coordinator does not read")?
            .context("writing to the coordinator")
    }

    /// The next message the coordinator sends, however long it takes; the caller bounds the wait.
    ///
    /// It is cancel-safe: the one wait is a read, and what a read returns is framed before the next await.
    pub async fn receive(&mut self) -> anyhow::Result<Msg> {
        loop {
            if let Some(msg) = self.pending.pop_front() {
                return Ok(msg);
            }
            let read = self
                .stream
                .read(&mut self.buffer)
                .await
                .context("reading from the coordinator")?;
            let Some(mut input) = self.buffer.get(..read).filter(|input| !input.is_empty()) else {
                bail!("the coordinator closed the stream");
            };
            while let Some(body) = self
                .decoder
                .next_frame(&mut input)
                .context("the coordinator's framing")?
            {
                // A frame of no message this version knows is skipped.
                if let Ok(msg) = frame::decode_envelope(&body) {
                    self.pending.push_back(msg);
                }
            }
        }
    }
}
