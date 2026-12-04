//! The agent's local socket, `/run/hopak/agent.sock` (DESIGN.md sections 4.6, 11.1 and 13.6): the framing
//! of its messages and the client the command line uses.
//!
//! A frame is a 4-byte big-endian length and one protobuf message of at most 256 KiB, as on the control
//! stream. The client sends a `LocalRequest` and reads one `LocalReply`. The socket is root's alone: mode
//! 0600, and the agent checks the peer's uid with `SO_PEERCRED`.
//!
//! A `SpokePsk` request carries a preshared key. The read buffer, partial frame assembly buffer, and
//! queued finished frames all wipe themselves on drop or clear so secrets never linger in heap memory
//! (ISSUES #34).

use std::fmt;
use std::path::Path;
use std::time::Duration;

use hopak_proto::FrameError;
use hopak_proto::frame::{FRAME_HEADER_LEN, MAX_FRAME_LEN};
use hopak_proto::wire::{LocalReply, LocalRequest};
use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use zeroize::{Zeroize, Zeroizing};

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
    message.encode(out).map_err(|_err| LocalError::TooLong { len })
}

/// Incremental length-prefixed frame decoder whose partial body buffer wipes itself on drop or clear so
/// secrets such as spoke PSKs never linger in heap memory (ISSUES #34).
#[derive(Default)]
struct SecretFrameDecoder {
    state: SecretDecoderState,
}

impl fmt::Debug for SecretFrameDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.state {
            SecretDecoderState::Header { len, have } => f
                .debug_struct("SecretFrameDecoder::Header")
                .field("len", len)
                .field("have", have)
                .finish(),
            SecretDecoderState::Body { len, body } => f
                .debug_struct("SecretFrameDecoder::Body")
                .field("len", len)
                .field("buffered", &body.len())
                .finish(),
            SecretDecoderState::Failed(error) => {
                f.debug_tuple("SecretFrameDecoder::Failed").field(error).finish()
            }
        }
    }
}

/// Where in the local stream [`SecretFrameDecoder`] currently sits.
enum SecretDecoderState {
    /// Reading the 4-byte big-endian length prefix.
    Header { len: u32, have: usize },
    /// Accumulating a frame body of `len` bytes inside a pre-sized zeroizing buffer so it never reallocates.
    Body { len: usize, body: Zeroizing<Vec<u8>> },
    /// A length prefix exceeded [`MAX_FRAME_LEN`]; the stream cannot be read further.
    Failed(FrameError),
}

impl Default for SecretDecoderState {
    fn default() -> Self {
        Self::Header { len: 0, have: 0 }
    }
}

impl SecretFrameDecoder {
    /// A decoder at the start of a stream.
    fn new() -> Self {
        Self::default()
    }

    /// Consumes bytes from `input` until one full frame is assembled or `input` is exhausted.
    fn next_frame(&mut self, input: &mut &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, FrameError> {
        loop {
            match &mut self.state {
                SecretDecoderState::Failed(error) => return Err(*error),
                SecretDecoderState::Header { len, have } => {
                    while *have < FRAME_HEADER_LEN {
                        let Some((&byte, rest)) = input.split_first() else {
                            return Ok(None);
                        };
                        *input = rest;
                        *len = (*len << 8) | u32::from(byte);
                        *have += 1;
                    }
                    let len = usize::try_from(*len).unwrap_or(usize::MAX);
                    if len > MAX_FRAME_LEN {
                        let error = FrameError::TooLong { len };
                        self.state = SecretDecoderState::Failed(error);
                        return Err(error);
                    }
                    // Pre-size once to exact frame length so partial secret bytes never reallocate.
                    self.state = SecretDecoderState::Body {
                        len,
                        body: Zeroizing::new(Vec::with_capacity(len)),
                    };
                }
                SecretDecoderState::Body { len, body } => {
                    let missing = len.saturating_sub(body.len());
                    let (front, rest) = input.split_at_checked(missing).unwrap_or((input, &[]));
                    *input = rest;
                    body.extend_from_slice(front);
                    if body.len() < *len {
                        return Ok(None);
                    }
                    // Move ownership of the zeroizing buffer out without copying.
                    let frame = std::mem::take(body);
                    self.state = SecretDecoderState::default();
                    return Ok(Some(frame));
                }
            }
        }
    }

    /// Whether the decoder sits cleanly between frames.
    fn is_idle(&self) -> bool {
        matches!(self.state, SecretDecoderState::Header { have: 0, .. })
    }

    /// Wipes any partially buffered frame bytes and resets to idle.
    fn clear(&mut self) {
        if let SecretDecoderState::Body { body, .. } = &mut self.state {
            body.zeroize();
        }
        self.state = SecretDecoderState::default();
    }
}

/// Reads framed messages of one type from a stream.
#[derive(Debug)]
pub struct FrameReader {
    decoder: SecretFrameDecoder,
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
            decoder: SecretFrameDecoder::new(),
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
            if read == 0 {
                return if self.decoder.is_idle() {
                    Ok(None)
                } else {
                    self.decoder.clear();
                    Err(LocalError::Closed)
                };
            }
            let framing = {
                let mut input = self.buffer.get(..read).unwrap_or_default();
                let mut result = Ok(());
                while !input.is_empty() {
                    match self.decoder.next_frame(&mut input) {
                        Ok(Some(frame)) => self.pending.push_back(frame),
                        Ok(None) => break,
                        Err(source) => {
                            result = Err(LocalError::Framing { source });
                            break;
                        }
                    }
                }
                result
            };
            // Wipe the read chunk immediately so secret bytes do not sit in the scratch buffer between reads.
            if let Some(used) = self.buffer.get_mut(..read) {
                used.zeroize();
            }
            framing?;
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
    use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};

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
        assert!(reader.decoder.is_idle(), "partial frame cleared on EOF");
        assert!(
            reader.buffer.iter().all(|&b| b == 0),
            "read scratch buffer wiped after EOF"
        );
    }

    #[tokio::test]
    async fn spoke_psk_partial_frame_and_read_buffers_are_wiped_on_decode_and_eof() {
        // ISSUES #34: SpokePsk arriving in pieces never leaves secret bytes in the scratch read buffer
        // or in an abandoned partial frame buffer.
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let secret_byte = 0xE7_u8;
        let request = LocalRequest::from(Req::SpokePsk(wire::SpokePsk {
            node_id: 20,
            psk: vec![secret_byte; 32],
        }));
        let mut frame = Vec::new();
        encode(&request, &mut frame).unwrap();
        // Send in three small pieces so SecretFrameDecoder must buffer partial PSK bytes across reads.
        let (p1, rest) = frame.split_at(10);
        let (p2, p3) = rest.split_at(15);
        client.write_all(p1).await.unwrap();
        client.write_all(p2).await.unwrap();
        client.write_all(p3).await.unwrap();

        let mut reader = FrameReader::new();
        let got: LocalRequest = reader.next(&mut server).await.unwrap().unwrap();
        assert_eq!(got, request);
        assert!(reader.decoder.is_idle());
        assert!(
            reader.buffer.iter().all(|&b| b == 0),
            "read buffer must be zeroed immediately after framing"
        );

        // Now send only half of a second SpokePsk frame and close: partial buffer must be wiped and cleared.
        client.write_all(p1).await.unwrap();
        client.write_all(p2).await.unwrap();
        drop(client);
        let err = reader.next::<LocalRequest, _>(&mut server).await.unwrap_err();
        assert!(matches!(err, LocalError::Closed), "{err:?}");
        assert!(reader.decoder.is_idle());
        assert!(reader.buffer.iter().all(|&b| b == 0));
    }

    #[test]
    fn secret_frame_decoder_bounds_length_and_wipes_on_clear() {
        let mut decoder = SecretFrameDecoder::new();
        let too_long = u32::try_from(MAX_FRAME_LEN + 1).unwrap().to_be_bytes();
        let mut input = &too_long[..];
        let err = decoder.next_frame(&mut input).unwrap_err();
        assert!(matches!(err, FrameError::TooLong { .. }), "{err:?}");
        // Sticky failure after TooLong.
        let mut empty = &[][..];
        assert_eq!(decoder.next_frame(&mut empty), Err(err));

        // Partial secret body cleared explicitly returns decoder to idle.
        let mut decoder = SecretFrameDecoder::new();
        let partial = [0_u8, 0, 0, 16, 0xAA, 0xBB, 0xCC, 0xDD];
        let mut input = &partial[..];
        assert_eq!(decoder.next_frame(&mut input).unwrap(), None);
        assert!(!decoder.is_idle());
        decoder.clear();
        assert!(decoder.is_idle());
    }
}
