//! The agent's local socket, `/run/wgmesh/agent.sock` (DESIGN.md sections 4.6, 11.1 and 13.6): the framing
//! of its messages and the client the command line uses.
//!
//! A frame is a 4-byte big-endian length and one protobuf message of at most 256 KiB, as on the control
//! stream. The client sends a `LocalRequest` and reads one `LocalReply`. The socket is root's alone: mode
//! 0600, and the agent checks the peer's uid with `SO_PEERCRED`.
//!
//! A `SpokePsk` request carries a preshared key. The frames that hold one are kept in buffers that wipe
//! themselves; the frame decoder of `wgmesh-proto` keeps a copy of a frame that arrives in pieces, which
//! is not wiped (the socket is local and root's, so that copy is in the agent's or the CLI's own memory).

use std::path::Path;
use std::time::Duration;

use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use wgmesh_proto::frame::{FRAME_HEADER_LEN, FrameDecoder, MAX_FRAME_LEN};
use wgmesh_proto::wire::{LocalReply, LocalRequest};
use zeroize::Zeroizing;

use crate::error::LocalError;

/// How long the client waits for an answer. The agent applies a roster to its devices and syncs its cache
/// before it answers.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// How much one read takes from the stream.
const READ_CHUNK: usize = 16 * 1024;
/// How long a write to the other side may take.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Appends one frame holding `message` to `out`.
pub fn encode<M: Message>(message: &M, out: &mut Vec<u8>) -> Result<(), LocalError> {
    let len = message.encoded_len();
    let prefix = u32::try_from(len)
        .ok()
        .filter(|_| len <= MAX_FRAME_LEN)
        .ok_or(LocalError::TooLong { len })?;
    out.reserve(FRAME_HEADER_LEN.saturating_add(len));
    out.extend_from_slice(&prefix.to_be_bytes());
    message.encode(out).map_err(|_| LocalError::TooLong { len })
}

/// Reads framed messages of one type from a stream.
#[derive(Debug)]
pub struct FrameReader {
    decoder: FrameDecoder,
    /// The read buffer, on the heap so that the futures that read stay small.
    buffer: Zeroizing<Vec<u8>>,
    /// Frames read and not yet returned.
    pending: std::collections::VecDeque<Zeroizing<Vec<u8>>>,
}

impl Default for FrameReader {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameReader {
    /// A reader at the start of a stream.
    pub fn new() -> Self {
        Self {
            decoder: FrameDecoder::new(),
            buffer: Zeroizing::new(vec![0; READ_CHUNK]),
            pending: std::collections::VecDeque::new(),
        }
    }

    /// The next message, or `None` when the stream ends between two frames.
    ///
    /// It is cancel-safe: the one wait is a read, and bytes read are framed before it returns.
    pub async fn next<M, R>(&mut self, reader: &mut R) -> Result<Option<M>, LocalError>
    where
        M: Message + Default,
        R: AsyncRead + Unpin,
    {
        loop {
            if let Some(frame) = self.pending.pop_front() {
                return M::decode(frame.as_slice())
                    .map(Some)
                    .map_err(|source| LocalError::Decode { source });
            }
            let read = reader
                .read(self.buffer.as_mut_slice())
                .await
                .map_err(|source| LocalError::Stream { source })?;
            let Some(mut input) = self.buffer.get(..read).filter(|input| !input.is_empty()) else {
                return if self.decoder.is_idle() {
                    Ok(None)
                } else {
                    Err(LocalError::Closed)
                };
            };
            while let Some(frame) = self
                .decoder
                .next_frame(&mut input)
                .map_err(|source| LocalError::Framing { source })?
            {
                self.pending.push_back(Zeroizing::new(frame));
            }
        }
    }
}

/// Writes one framed message under [`WRITE_TIMEOUT`].
pub async fn write<M: Message, W: AsyncWrite + Unpin>(writer: &mut W, message: &M) -> Result<(), LocalError> {
    let mut frame = Zeroizing::new(Vec::new());
    encode(message, &mut frame)?;
    let write = async {
        writer.write_all(&frame).await?;
        writer.flush().await
    };
    match tokio::time::timeout(WRITE_TIMEOUT, write).await {
        Ok(written) => written.map_err(|source| LocalError::Stream { source }),
        Err(_) => Err(LocalError::TimedOut {
            secs: WRITE_TIMEOUT.as_secs(),
        }),
    }
}

/// A connection to the agent's local socket.
#[derive(Debug)]
pub struct LocalClient {
    stream: UnixStream,
    reader: FrameReader,
}

impl LocalClient {
    /// Connects to the socket at `path`.
    pub async fn connect(path: &Path) -> Result<Self, LocalError> {
        let stream = UnixStream::connect(path)
            .await
            .map_err(|source| LocalError::Connect {
                path: path.to_owned(),
                source,
            })?;
        Ok(Self {
            stream,
            reader: FrameReader::new(),
        })
    }

    /// Sends one request and waits for its answer under [`REQUEST_TIMEOUT`].
    pub async fn request(&mut self, request: &LocalRequest) -> Result<LocalReply, LocalError> {
        write(&mut self.stream, request).await?;
        let answer = tokio::time::timeout(REQUEST_TIMEOUT, self.reader.next(&mut self.stream)).await;
        match answer {
            Ok(Ok(Some(reply))) => Ok(reply),
            Ok(Ok(None)) => Err(LocalError::Closed),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(LocalError::TimedOut {
                secs: REQUEST_TIMEOUT.as_secs(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use wgmesh_proto::wire::{self, local_reply::Reply, local_request::Req};

    use super::*;

    #[tokio::test]
    async fn a_request_crosses_the_stream_in_pieces_and_a_closed_stream_reads_as_none() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let request = LocalRequest::from(Req::SpokePsk(wire::SpokePsk {
            node_id: 20,
            psk: vec![0xE0; 32],
        }));
        let mut frame = Vec::new();
        encode(&request, &mut frame).unwrap();
        let (first, second) = frame.split_at(3);
        client.write_all(first).await.unwrap();
        client.write_all(second).await.unwrap();
        let mut reader = FrameReader::new();
        let got: LocalRequest = reader.next(&mut server).await.unwrap().unwrap();
        assert_eq!(got, request);
        // `Debug` shows nothing of the key.
        let debug = format!("{got:?}");
        assert!(debug.contains("<secret>") && !debug.contains("224"), "{debug}");

        let reply = LocalReply::from(Reply::Status(wire::LocalStatusReply { json: "{}".into() }));
        write(&mut server, &reply).await.unwrap();
        let back: LocalReply = reader.next(&mut client).await.unwrap().unwrap();
        assert_eq!(back, reply);
        drop(client);
        assert_eq!(reader.next::<LocalRequest, _>(&mut server).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_stream_that_ends_inside_a_frame_is_an_error() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.write_all(&[0, 0, 0, 9, 1]).await.unwrap();
        drop(client);
        let mut reader = FrameReader::new();
        let err = reader.next::<LocalRequest, _>(&mut server).await.unwrap_err();
        assert!(matches!(err, LocalError::Closed), "{err:?}");
    }
}
