//! The coordinator's admin socket, `/run/wgmesh-coord/admin.sock` (DESIGN.md sections 4.6 and 11.1): framed
//! `Envelope`s, one request and one answer at a time.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use wgmesh_proto::frame::{self, FrameDecoder};
use wgmesh_proto::wire::{Envelope, envelope::Msg};

/// How long the coordinator may take to answer.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// A connection to the coordinator's admin socket.
#[derive(Debug)]
pub struct CoordClient {
    stream: UnixStream,
    decoder: FrameDecoder,
    pending: std::collections::VecDeque<Msg>,
}

impl CoordClient {
    /// Connects to the socket at `path`.
    pub async fn connect(path: &Path) -> anyhow::Result<Self> {
        let stream = tokio::time::timeout(TIMEOUT, UnixStream::connect(path))
            .await
            .map_err(|_| anyhow::anyhow!("no connection within {} s", TIMEOUT.as_secs()))?
            .with_context(|| format!("connecting to {}", path.display()))?;
        Ok(Self {
            stream,
            decoder: FrameDecoder::new(),
            pending: std::collections::VecDeque::new(),
        })
    }

    /// Sends one message and waits for the next one the coordinator sends.
    pub async fn ask(&mut self, msg: Msg) -> anyhow::Result<Msg> {
        let mut bytes = Vec::new();
        frame::encode(&Envelope::from(msg), &mut bytes).context("encoding the request")?;
        tokio::time::timeout(TIMEOUT, self.stream.write_all(&bytes))
            .await
            .context("the coordinator does not read")?
            .context("writing to the coordinator")?;
        tokio::time::timeout(TIMEOUT, self.next())
            .await
            .map_err(|_| anyhow::anyhow!("no answer from the coordinator within {} s", TIMEOUT.as_secs()))?
    }

    async fn next(&mut self) -> anyhow::Result<Msg> {
        let mut buffer = vec![0_u8; 16 * 1024];
        loop {
            if let Some(msg) = self.pending.pop_front() {
                return Ok(msg);
            }
            let read = self
                .stream
                .read(&mut buffer)
                .await
                .context("reading from the coordinator")?;
            let Some(mut input) = buffer.get(..read).filter(|input| !input.is_empty()) else {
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
