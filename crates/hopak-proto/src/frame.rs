//! The framing of the control and sync streams (DESIGN.md sections 4.2 and 13.3): a 4-byte big-endian
//! length, then one `Envelope` of at most 256 KiB.
//!
//! [`FrameDecoder`] is fed the bytes of a stream in whatever chunks they arrive and yields the frames;
//! [`decode_envelope`] turns a frame into its message; [`encode`] writes a frame. All three are bounded:
//! a length is compared with its limit before a buffer is sized, and the lists that could make a frame dear
//! to hold (the objects of an `Update`, the record heads of a `Hello` or `Challenge`, the online nodes of a
//! `Presence`) are counted on the encoded frame before it is decoded.

use std::fmt;

use prost::Message;
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};
use zeroize::{Zeroize, Zeroizing};

use crate::error::FrameError;
use crate::signed::MAX_SIGNED_LEN;
use crate::wire::envelope::Msg;
use crate::wire::{self, Envelope};

/// The length of the frame header, a big-endian `u32`, in bytes.
pub const FRAME_HEADER_LEN: usize = 4;
/// The longest `Envelope` a frame may carry, in bytes: 256 KiB (DESIGN.md section 4.2).
pub const MAX_FRAME_LEN: usize = 256 * 1024;
/// The most signed objects one `Update` may list. A sender splits a larger difference into several frames.
///
/// The count is checked before the frame is decoded. Without it the cheapest frame to send is the dearest
/// to hold: an empty `Signed` is 2 bytes on the wire and 80 in memory, so 256 KiB of them would decode into
/// about 10 MiB.
pub const MAX_UPDATE_OBJECTS: usize = 1024;

/// The most entries one `Heads.record_seqs` may hold: one for each node id a mesh can issue (DESIGN.md
/// sections 7.1 and 13.3).
///
/// The count is checked before the frame is decoded, like [`MAX_UPDATE_OBJECTS`]. An empty entry is 2 bytes
/// on the wire and 16 in memory, so a frame of them would otherwise decode into about 2 MiB, before the
/// stream is authenticated; at the limit it is 1 MiB.
pub const MAX_RECORD_HEADS: usize = 65_534;
/// The most node ids one `Presence.online` may list: one for each node id a mesh can issue (DESIGN.md
/// sections 7.1 and 13.3). The count is checked before the frame is decoded.
pub const MAX_ONLINE: usize = 65_534;

/// Field numbers of the messages in `control.proto` that the census of a frame reads.
mod field {
    use std::ops::RangeInclusive;

    /// `Envelope.hello`.
    pub(super) const ENVELOPE_HELLO: u32 = 1;
    /// `Envelope.challenge`.
    pub(super) const ENVELOPE_CHALLENGE: u32 = 2;
    /// `Envelope.update`.
    pub(super) const ENVELOPE_UPDATE: u32 = 4;
    /// `Envelope.enrol`.
    pub(super) const ENVELOPE_ENROL: u32 = 5;
    /// `Envelope.publish_record`, `Envelope.submit_roster`, `Envelope.conflict` and `Envelope.submit_crl`:
    /// messages that hold one `Signed` as field 1.
    pub(super) const ENVELOPE_ONE_SIGNED: [u32; 4] = [6, 7, 9, 15];
    /// `Hello.heads`.
    pub(super) const HELLO_HEADS: u32 = 4;
    /// `Challenge.heads`.
    pub(super) const CHALLENGE_HEADS: u32 = 3;
    /// `Heads.record_seqs`.
    pub(super) const HEADS_RECORD_SEQS: u32 = 3;
    /// The four lists of `Signed` in `Update`: `roster_path` (1), `records` (2), `freshness` (3), `crls` (6).
    pub(super) const UPDATE_LISTS: [u32; 4] = [1, 2, 3, 6];
    /// `Update.presence`.
    pub(super) const UPDATE_PRESENCE: u32 = 4;
    /// `Presence.online`.
    pub(super) const PRESENCE_ONLINE: u32 = 1;
    /// The two `Signed` of `Enrol`: the redemption and the record.
    pub(super) const ENROL_SIGNED: RangeInclusive<u32> = 1..=2;
    /// The `Signed` of `PublishRecord`, `SubmitRoster` and `Conflict`.
    pub(super) const ONE_SIGNED: u32 = 1;
}

/// An incremental decoder of one direction of a control or sync stream.
///
/// It holds at most one partial frame: the bytes of a length prefix, or a buffer of the announced length,
/// which is at most [`MAX_FRAME_LEN`].
#[derive(Debug, Default)]
pub struct FrameDecoder {
    state: State,
}

/// Where in the stream the decoder is.
enum State {
    /// Inside a length prefix, of which `have` bytes arrived and form the low bytes of `len`.
    Header { len: u32, have: usize },
    /// Inside a frame of `len` bytes, of which `body` holds those that arrived. Wrapped in [`Zeroizing`] so
    /// abandoned partial frames containing secret IPC payloads are wiped on drop.
    Body { len: usize, body: Zeroizing<Vec<u8>> },
    /// Past a length over the limit. The stream cannot be read further.
    Failed(FrameError),
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header { len, have } => f
                .debug_struct("Header")
                .field("len", len)
                .field("have", have)
                .finish(),
            Self::Body { len, body } => f
                .debug_struct("Body")
                .field("len", len)
                .field("buffered", &body.len())
                .finish(),
            Self::Failed(error) => f.debug_tuple("Failed").field(error).finish(),
        }
    }
}

impl Default for State {
    fn default() -> Self {
        Self::Header { len: 0, have: 0 }
    }
}

impl FrameDecoder {
    /// A decoder at the start of a stream.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes bytes from the front of `input` until one frame is complete or the input is used up.
    ///
    /// Returns the frame's body, the bytes of one `Envelope`, or `None` when all of `input` was taken and
    /// more is needed. Call it again with what is left of `input` to get the next frame:
    ///
    /// ```
    /// # use hopak_proto::frame::{FrameDecoder, decode_envelope};
    /// # fn main() -> Result<(), hopak_proto::FrameError> {
    /// # let chunk = [0_u8, 0, 0, 2, 0x52, 0x00];
    /// let mut decoder = FrameDecoder::new();
    /// let mut input = &chunk[..];
    /// while let Some(frame) = decoder.next_frame(&mut input)? {
    ///     let message = decode_envelope(&frame)?;
    ///     # assert!(matches!(message, hopak_proto::wire::envelope::Msg::Ping(_)));
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLong`] when a length prefix announces more than [`MAX_FRAME_LEN`] bytes. Nothing is
    /// buffered for such a frame, and every later call returns the same error: the stream has to be closed.
    pub fn next_frame(&mut self, input: &mut &[u8]) -> Result<Option<Vec<u8>>, FrameError> {
        let Some(mut frame) = self.next_frame_zeroizing(input)? else {
            return Ok(None);
        };
        Ok(Some(std::mem::take(&mut *frame)))
    }

    /// Like [`Self::next_frame`], returning a [`Zeroizing`] buffer so frames carrying secrets wipe
    /// themselves automatically on drop.
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLong`] when a length prefix announces more than [`MAX_FRAME_LEN`] bytes.
    pub fn next_frame_zeroizing(
        &mut self,
        input: &mut &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, FrameError> {
        loop {
            match &mut self.state {
                State::Failed(error) => return Err(*error),
                State::Header { len, have } => {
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
                        self.state = State::Failed(error);
                        return Err(error);
                    }
                    self.state = State::Body {
                        len,
                        body: Zeroizing::new(Vec::with_capacity(len)),
                    };
                }
                State::Body { len, body } => {
                    let missing = len.saturating_sub(body.len());
                    let (front, rest) = input.split_at_checked(missing).unwrap_or((input, &[]));
                    *input = rest;
                    body.extend_from_slice(front);
                    if body.len() < *len {
                        return Ok(None);
                    }
                    let frame = std::mem::take(body);
                    self.state = State::default();
                    return Ok(Some(frame));
                }
            }
        }
    }

    /// Like [`Self::next_frame_zeroizing`], consuming bytes from a mutable slice and wiping every consumed
    /// byte in `input` immediately so secret IPC payloads never linger in the caller's read buffer.
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLong`] when a length prefix announces more than [`MAX_FRAME_LEN`] bytes.
    #[expect(
        clippy::mut_mut,
        reason = "cursor slice advances in place like `next_frame(&mut &[u8])` while zeroizing consumed bytes"
    )]
    pub fn next_frame_mut(
        &mut self,
        input: &mut &mut [u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, FrameError> {
        let initial_len = input.len();
        let mut cursor: &[u8] = input;
        let result = self.next_frame_zeroizing(&mut cursor);
        let consumed = initial_len.saturating_sub(cursor.len());
        let split = consumed.min(input.len());
        if let Some(done) = input.split_off_mut(..split) {
            done.zeroize();
        }
        result
    }

    /// Wipes any partially buffered frame bytes and resets the decoder to idle.
    pub fn clear(&mut self) {
        if let State::Body { body, .. } = &mut self.state {
            body.zeroize();
        }
        self.state = State::default();
    }

    /// Whether the decoder sits between two frames. A stream that ends while this is false ended inside a
    /// frame.
    pub fn is_idle(&self) -> bool {
        matches!(self.state, State::Header { have: 0, .. })
    }
}

/// Decodes the body of a frame into the message it carries.
///
/// The lists that could make a frame dear to hold are counted on the encoded form first, and every `Signed`
/// in it is held to [`MAX_SIGNED_LEN`] before and after decoding (DESIGN.md sections 4.2, 13.1 and 13.3).
///
/// # Errors
///
/// - [`FrameError::TooLong`]: the body is over [`MAX_FRAME_LEN`].
/// - [`FrameError::TooManyObjects`]: it is an `Update` that lists more than [`MAX_UPDATE_OBJECTS`] objects.
/// - [`FrameError::TooManyRecordHeads`]: its heads list more than [`MAX_RECORD_HEADS`] records.
/// - [`FrameError::TooManyOnline`]: its presence lists more than [`MAX_ONLINE`] nodes.
/// - [`FrameError::SignedTooLong`]: a `Signed` in it is longer than [`MAX_SIGNED_LEN`], as sent or as
///   decoded. Two copies of a field that holds one `Signed` are merged into one by the decoder, which can
///   make it longer than either.
/// - [`FrameError::Malformed`]: it is not an `Envelope`.
/// - [`FrameError::NoMessage`]: the envelope holds no message this version knows. A newer peer may send
///   one; the receiver counts the frame and reads on.
pub fn decode_envelope(body: &[u8]) -> Result<Msg, FrameError> {
    if body.len() > MAX_FRAME_LEN {
        return Err(FrameError::TooLong { len: body.len() });
    }
    census(body).check()?;
    // The cause is dropped on purpose: frame errors are plain data, counted per stream.
    let envelope = Envelope::decode(body).map_err(|_prost| FrameError::Malformed)?;
    let msg = envelope.msg.ok_or(FrameError::NoMessage)?;
    signed_within_limit(&msg)?;
    Ok(msg)
}

/// Appends one frame to `out`: the length prefix and the encoded envelope.
///
/// # Errors
///
/// Nothing is appended when the envelope holds no message ([`FrameError::NoMessage`]), encodes to more than
/// [`MAX_FRAME_LEN`] bytes ([`FrameError::TooLong`]), or holds what [`decode_envelope`] refuses: an
/// `Update` with more than [`MAX_UPDATE_OBJECTS`] objects ([`FrameError::TooManyObjects`]), heads with more
/// than [`MAX_RECORD_HEADS`] records ([`FrameError::TooManyRecordHeads`]), a presence with more than
/// [`MAX_ONLINE`] nodes ([`FrameError::TooManyOnline`]), or a `Signed` longer than [`MAX_SIGNED_LEN`]
/// ([`FrameError::SignedTooLong`]).
pub fn encode(envelope: &Envelope, out: &mut Vec<u8>) -> Result<(), FrameError> {
    let Some(msg) = &envelope.msg else {
        return Err(FrameError::NoMessage);
    };
    Census::of(msg).check()?;
    signed_within_limit(msg)?;
    let len = envelope.encoded_len();
    let too_long = FrameError::TooLong { len };
    if len > MAX_FRAME_LEN {
        return Err(too_long);
    }
    let prefix = u32::try_from(len).map_err(|_overflow| too_long)?;
    out.reserve(FRAME_HEADER_LEN.saturating_add(len));
    out.extend_from_slice(&prefix.to_be_bytes());
    // A `Vec` grows as needed, so prost's only encoding error, a buffer that is too small, cannot occur.
    envelope.encode(out).map_err(|_oom| too_long)
}

/// Fails if a `Signed` of the message encodes to more than [`MAX_SIGNED_LEN`] bytes.
fn signed_within_limit(msg: &Msg) -> Result<(), FrameError> {
    let one = |signed: &Option<wire::Signed>| signed.iter().map(Message::encoded_len).max();
    let longest = match msg {
        Msg::Update(update) => [
            &update.roster_path,
            &update.records,
            &update.freshness,
            &update.crls,
        ]
        .into_iter()
        .flatten()
        .map(Message::encoded_len)
        .max(),
        Msg::Enrol(enrol) => one(&enrol.redemption).max(one(&enrol.record)),
        Msg::PublishRecord(publish) => one(&publish.record),
        Msg::SubmitRoster(submit) => one(&submit.roster),
        Msg::SubmitCrl(submit) => one(&submit.crl),
        Msg::Conflict(conflict) => one(&conflict.roster),
        Msg::Hello(_)
        | Msg::Challenge(_)
        | Msg::Auth(_)
        | Msg::Ack(_)
        | Msg::Ping(_)
        | Msg::Pong(_)
        | Msg::Notice(_)
        | Msg::Init(_)
        | Msg::ControlListener(_) => None,
    };
    match longest {
        Some(len) if len > MAX_SIGNED_LEN => Err(FrameError::SignedTooLong { len }),
        Some(_) | None => Ok(()),
    }
}

/// What a frame holds of the lists and objects that are bounded on the encoded form.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Census {
    /// The `Signed` entries of the `Update` lists.
    objects: usize,
    /// The entries of `Heads.record_seqs`.
    record_heads: usize,
    /// The node ids of `Presence.online`.
    online: usize,
    /// The length of the longest `Signed`, as its field states it.
    longest_signed: usize,
}

impl Census {
    /// The census of a decoded message, as the encoder sees it.
    fn of(msg: &Msg) -> Self {
        let heads =
            |heads: &Option<wire::Heads>| heads.as_ref().map(|heads| heads.record_seqs.len()).unwrap_or(0);
        match msg {
            Msg::Hello(hello) => Self {
                record_heads: heads(&hello.heads),
                ..Self::default()
            },
            Msg::Challenge(challenge) => Self {
                record_heads: heads(&challenge.heads),
                ..Self::default()
            },
            Msg::Update(update) => Self {
                objects: [
                    &update.roster_path,
                    &update.records,
                    &update.freshness,
                    &update.crls,
                ]
                .into_iter()
                .map(Vec::len)
                .fold(0, usize::saturating_add),
                online: update
                    .presence
                    .as_ref()
                    .map(|presence| presence.online.len())
                    .unwrap_or(0),
                ..Self::default()
            },
            Msg::Auth(_)
            | Msg::Enrol(_)
            | Msg::PublishRecord(_)
            | Msg::SubmitRoster(_)
            | Msg::SubmitCrl(_)
            | Msg::Ack(_)
            | Msg::Conflict(_)
            | Msg::Ping(_)
            | Msg::Pong(_)
            | Msg::Notice(_)
            | Msg::Init(_)
            | Msg::ControlListener(_) => Self::default(),
        }
    }

    /// Fails at the first limit the frame breaks.
    fn check(self) -> Result<(), FrameError> {
        if self.objects > MAX_UPDATE_OBJECTS {
            return Err(FrameError::TooManyObjects { got: self.objects });
        }
        if self.record_heads > MAX_RECORD_HEADS {
            return Err(FrameError::TooManyRecordHeads {
                got: self.record_heads,
            });
        }
        if self.online > MAX_ONLINE {
            return Err(FrameError::TooManyOnline { got: self.online });
        }
        if self.longest_signed > MAX_SIGNED_LEN {
            return Err(FrameError::SignedTooLong {
                len: self.longest_signed,
            });
        }
        Ok(())
    }

    /// Notes a field that holds one `Signed`.
    fn signed(&mut self, value: Option<Span<'_>>) {
        if let Some(signed) = value {
            self.longest_signed = self.longest_signed.max(signed.len);
        }
    }

    /// Counts the record heads of a `Hello` or a `Challenge`, whose heads are field `heads_field`.
    fn heads(&mut self, opening: Span<'_>, heads_field: u32) {
        opening.fields(|number, value| {
            if let (true, Some(heads)) = (number == heads_field, value) {
                heads.fields(|number, _| {
                    if number == field::HEADS_RECORD_SEQS {
                        self.record_heads = self.record_heads.saturating_add(1);
                    }
                });
            }
        });
    }

    /// Counts the objects and the online nodes of an `Update`, and notes the length of each object.
    fn update(&mut self, update: Span<'_>) {
        update.fields(|number, value| {
            if field::UPDATE_LISTS.contains(&number) {
                self.objects = self.objects.saturating_add(1);
                self.signed(value);
            } else if let (true, Some(presence)) = (number == field::UPDATE_PRESENCE, value) {
                presence.fields(|number, value| {
                    if number == field::PRESENCE_ONLINE {
                        // A packed list, or a single entry with its own key.
                        let ids = value.map(Span::packed_varints).unwrap_or(1);
                        self.online = self.online.saturating_add(ids);
                    }
                });
            }
        });
    }
}

/// Takes the census of an encoded `Envelope`, without allocating.
///
/// Every count is never below the number of entries prost builds from the same bytes, also when prost goes
/// on to fail, and the longest `Signed` noted is never shorter than one prost builds from a single field. It
/// reads the fields as prost does, with prost's own primitives (see [`Span`]), and stops where one is
/// malformed, which is no earlier than prost stops.
fn census(envelope: &[u8]) -> Census {
    let mut census = Census::default();
    Span::whole(envelope).fields(|number, value| {
        let Some(value) = value else {
            return;
        };
        match number {
            field::ENVELOPE_HELLO => census.heads(value, field::HELLO_HEADS),
            field::ENVELOPE_CHALLENGE => census.heads(value, field::CHALLENGE_HEADS),
            field::ENVELOPE_UPDATE => census.update(value),
            field::ENVELOPE_ENROL => value.fields(|number, signed| {
                if field::ENROL_SIGNED.contains(&number) {
                    census.signed(signed);
                }
            }),
            number if field::ENVELOPE_ONE_SIGNED.contains(&number) => {
                value.fields(|number, signed| {
                    if number == field::ONE_SIGNED {
                        census.signed(signed);
                    }
                });
            }
            _ => {}
        }
    });
    census
}

/// A message inside a frame as prost reads it: its fields start at the front of `bytes`, which runs on to
/// the end of the frame, and the message itself is `len` bytes long.
///
/// prost judges the length of a nested field against the end of the whole input, not against the end of the
/// message around it (ISSUES #5). A field that starts inside a message may therefore run on past its end,
/// and prost builds it from the bytes that follow before it finds the overrun. Reading the fields of a
/// message from its start to the end of the frame, as this type does, keeps every count at or above what
/// prost builds.
#[derive(Debug, Clone, Copy)]
struct Span<'a> {
    bytes: &'a [u8],
    len: usize,
}

impl<'a> Span<'a> {
    /// The frame itself, the outermost message.
    fn whole(frame: &'a [u8]) -> Self {
        Self {
            bytes: frame,
            len: frame.len(),
        }
    }

    /// Calls `visit` for each field that starts inside the message, as soon as its key is read, with its
    /// number and, for a length-delimited field whose length prost accepts, the span of its value. Stops at
    /// the first field that prost cannot read either.
    fn fields(self, mut visit: impl FnMut(u32, Option<Span<'a>>)) {
        let Some(end) = self.bytes.len().checked_sub(self.len) else {
            return;
        };
        let mut rest = self.bytes;
        while rest.len() > end {
            let Ok((number, wire_type)) = decode_key(&mut rest) else {
                return;
            };
            if wire_type != WireType::LengthDelimited {
                visit(number, None);
                if skip_field(wire_type, number, &mut rest, DecodeContext::default()).is_err() {
                    return;
                }
                continue;
            }
            // prost refuses a length past the end of the input and builds nothing from that field.
            let len = decode_varint(&mut rest)
                .ok()
                .and_then(|len| usize::try_from(len).ok());
            let Some((len, after)) = len.and_then(|len| Some((len, rest.get(len..)?))) else {
                visit(number, None);
                return;
            };
            visit(number, Some(Span { bytes: rest, len }));
            rest = after;
        }
    }

    /// The number of varints a packed list of numbers with this value holds as prost reads it: those that
    /// end inside the value, and one more that starts inside it and ends past it.
    fn packed_varints(self) -> usize {
        let Some(packed) = self.bytes.get(..self.len) else {
            return 0;
        };
        let ends = packed.iter().filter(|&&byte| byte < 0x80).count();
        ends.saturating_add(usize::from(packed.last().is_some_and(|&byte| byte >= 0x80)))
    }
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;
    use prost::encoding::{encode_key, encode_varint};

    use super::*;

    /// The objects of the `Update` messages of an encoded envelope.
    fn update_objects(envelope: &[u8]) -> usize {
        census(envelope).objects
    }

    /// The objects of an encoded `Update` that is the whole input.
    fn listed_objects(update: &[u8]) -> usize {
        let mut census = Census::default();
        census.update(Span::whole(update));
        census.objects
    }

    impl FrameDecoder {
        /// The bytes the decoder has allocated for a partial frame.
        fn allocated(&self) -> usize {
            match &self.state {
                State::Body { body, .. } => body.capacity(),
                State::Header { .. } | State::Failed(_) => 0,
            }
        }
    }

    /// The `Signed` entries of an update.
    fn listed(update: &wire::Update) -> usize {
        update.roster_path.len() + update.records.len() + update.freshness.len() + update.crls.len()
    }

    /// One encoded protobuf field with a number from `numbers` and a value of any wire type.
    fn field(numbers: std::ops::RangeInclusive<u32>) -> impl Strategy<Value = Vec<u8>> {
        let value = prop_oneof![
            any::<u64>().prop_map(|value| {
                let mut out = Vec::new();
                encode_varint(value, &mut out);
                (WireType::Varint, out)
            }),
            vec(any::<u8>(), 0..10).prop_map(|body| (WireType::LengthDelimited, delimited(&body))),
            any::<[u8; 4]>().prop_map(|value| (WireType::ThirtyTwoBit, value.to_vec())),
            any::<[u8; 8]>().prop_map(|value| (WireType::SixtyFourBit, value.to_vec())),
        ];
        (numbers, value).prop_map(|(number, (wire_type, value))| {
            let mut out = Vec::new();
            encode_key(number, wire_type, &mut out);
            out.extend_from_slice(&value);
            out
        })
    }

    /// A length prefix and the body.
    fn delimited(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint(u64::try_from(body.len()).expect("a short body"), &mut out);
        out.extend_from_slice(body);
        out
    }

    /// Bytes shaped like an `Update`: fields with the numbers 1 to 6 and any wire type, so that well-formed
    /// and nearly well-formed updates are common.
    fn update_like() -> impl Strategy<Value = Vec<u8>> {
        vec(field(1..=6), 0..12).prop_map(|fields| fields.concat())
    }

    /// Bytes shaped like an `Envelope`: `Update` fields and fields of any other kind.
    fn envelope_like() -> impl Strategy<Value = Vec<u8>> {
        let update = update_like().prop_map(|update| {
            let mut out = Vec::new();
            encode_key(field::ENVELOPE_UPDATE, WireType::LengthDelimited, &mut out);
            out.extend_from_slice(&delimited(&update));
            out
        });
        vec(prop_oneof![3 => update, 1 => field(1..=15)], 0..5).prop_map(|fields| fields.concat())
    }

    #[test]
    fn a_prefix_at_the_limit_allocates_the_limit_and_one_past_it_allocates_nothing() {
        let at_limit = u32::try_from(MAX_FRAME_LEN)
            .expect("the limit fits the prefix")
            .to_be_bytes();
        let mut decoder = FrameDecoder::new();
        assert_eq!(decoder.next_frame(&mut &at_limit[..]), Ok(None));
        assert_eq!(decoder.allocated(), MAX_FRAME_LEN);

        let past_limit = u32::try_from(MAX_FRAME_LEN + 1)
            .expect("fits the prefix")
            .to_be_bytes();
        let mut decoder = FrameDecoder::new();
        let error = FrameError::TooLong {
            len: MAX_FRAME_LEN + 1,
        };
        assert_eq!(decoder.next_frame(&mut &past_limit[..]), Err(error));
        assert_eq!(decoder.allocated(), 0);
    }

    #[test]
    fn the_object_count_is_exact_for_an_update_an_honest_peer_sends() {
        let signed = wire::Signed {
            kind: 2,
            payload: vec![7; 40],
            ..Default::default()
        };
        let update = wire::Update {
            roster_path: vec![signed.clone(); 2],
            records: vec![signed.clone(); 5],
            freshness: vec![signed.clone(); 3],
            crls: vec![signed; 1],
            presence: Some(wire::Presence {
                online: vec![1, 2, 3],
            }),
            server_time: 1_800_000_000,
        };
        let body = Envelope::from(Msg::Update(update)).encode_to_vec();
        assert_eq!(update_objects(&body), 11);
        assert_eq!(
            update_objects(&Envelope::from(Msg::Ping(wire::Ping {})).encode_to_vec()),
            0
        );
        assert_eq!(update_objects(&[]), 0);
    }

    #[test]
    fn objects_before_a_malformed_field_are_counted_and_so_is_the_malformed_one() {
        // Two empty records, then a record that runs past the end of the input.
        let update_body = [0x12, 0x00, 0x12, 0x00, 0x12, 0x09];
        let mut update = wire::Update::default();
        assert!(update.merge(&update_body[..]).is_err());
        assert_eq!(listed(&update), 2, "prost had built both records when it failed");
        // The third is counted by its key: with more bytes behind the update prost would have built it too.
        assert_eq!(listed_objects(&update_body), 3);
        // The same update inside an envelope.
        assert_eq!(update_objects(&[&[0x22, 0x06][..], &update_body[..]].concat()), 3);
    }

    #[test]
    fn an_object_that_runs_past_the_end_of_its_update_is_counted() {
        // What follows the key of an `update` in a frame. The update is two bytes long: the key of a record
        // and a length of 4, which only the bytes after the update can fill. prost judges a nested length
        // against the end of the frame, so it builds the record from those bytes and fails afterwards, at
        // the end of the update.
        let after_key = [0x02, 0x12, 0x04, 0x08, 0x00, 0x08, 0x00];
        let mut update = wire::Update::default();
        let merged = prost::encoding::message::merge(
            WireType::LengthDelimited,
            &mut update,
            &mut &after_key[..],
            DecodeContext::default(),
        );
        assert!(merged.is_err(), "{merged:?}");
        assert_eq!(listed(&update), 1, "prost had built the record when it failed");
        assert_eq!(listed_objects(&[0x12, 0x04]), 1);
        // The same inside an envelope, and for a record whose length is missing altogether.
        assert_eq!(update_objects(&[&[0x22][..], &after_key[..]].concat()), 1);
        assert_eq!(listed_objects(&[0x12]), 1);
    }

    /// A length-delimited field whose stated length may be off by a few bytes either way, so that it ends
    /// inside its value or runs on into the bytes that follow it.
    fn nested(number: u32, value: impl Strategy<Value = Vec<u8>>) -> impl Strategy<Value = Vec<u8>> {
        (value, -3_i64..=3).prop_map(move |(value, delta)| {
            let len = i64::try_from(value.len())
                .expect("short")
                .saturating_add(delta)
                .max(0);
            let mut out = Vec::new();
            encode_key(number, WireType::LengthDelimited, &mut out);
            encode_varint(u64::try_from(len).expect("not negative"), &mut out);
            out.extend_from_slice(&value);
            out
        })
    }

    /// Bytes shaped like a `Hello` (heads in field 4) or a `Challenge` (field 3), with heads shaped like
    /// `Heads` and record heads shaped like `RecordHead`.
    fn opening_like(heads_field: u32) -> impl Strategy<Value = Vec<u8>> {
        let record_head = vec(field(1..=3), 0..3).prop_map(|fields| fields.concat());
        let heads =
            vec(prop_oneof![field(1..=4), nested(3, record_head)], 0..8).prop_map(|fields| fields.concat());
        vec(prop_oneof![field(1..=6), nested(heads_field, heads)], 0..4).prop_map(|fields| fields.concat())
    }

    /// Bytes shaped like an `Update` with objects and a presence, the presence's list packed or not.
    fn update_with_presence_like() -> impl Strategy<Value = Vec<u8>> {
        let packed = nested(1, vec(any::<u8>(), 0..12));
        let presence = vec(prop_oneof![field(1..=2), packed], 0..6).prop_map(|fields| fields.concat());
        let signed = vec(field(1..=5), 0..3).prop_map(|fields| fields.concat());
        let fields = prop_oneof![field(1..=6), nested(2, signed), nested(4, presence)];
        vec(fields, 0..8).prop_map(|fields| fields.concat())
    }

    /// Bytes shaped like an `Envelope` that holds openings and updates, nested lengths off by a little.
    fn census_like() -> impl Strategy<Value = Vec<u8>> {
        let fields = prop_oneof![
            nested(1, opening_like(4)),
            nested(2, opening_like(3)),
            nested(4, update_with_presence_like()),
            field(1..=15),
        ];
        vec(fields, 0..4).prop_map(|fields| fields.concat())
    }

    proptest! {
        #[test]
        fn the_decoder_never_allocates_past_the_limit(
            stream in vec(any::<u8>(), 0..64),
            cuts in vec(1_usize..9, 0..16),
        ) {
            let mut decoder = FrameDecoder::new();
            let mut rest = &stream[..];
            let mut cuts = cuts.into_iter();
            while !rest.is_empty() {
                let cut = cuts.next().unwrap_or(rest.len()).min(rest.len());
                let (mut chunk, tail) = rest.split_at(cut);
                rest = tail;
                loop {
                    let step = decoder.next_frame(&mut chunk);
                    prop_assert!(decoder.allocated() <= MAX_FRAME_LEN, "{}", decoder.allocated());
                    match step {
                        Ok(Some(frame)) => prop_assert!(frame.len() <= MAX_FRAME_LEN),
                        Ok(None) => {
                            prop_assert_eq!(chunk, &[] as &[u8]);
                            break;
                        }
                        Err(FrameError::TooLong { len }) => {
                            prop_assert!(len > MAX_FRAME_LEN, "{len}");
                            break;
                        }
                        Err(other) => prop_assert!(false, "{other:?}"),
                    }
                }
            }
        }

        #[test]
        fn the_object_count_of_an_update_is_never_below_what_prost_builds(
            body in update_like(),
            cut in any::<proptest::sample::Index>(),
        ) {
            // Whole, and cut short at any byte. prost merges into the message in place, so what it built
            // before it failed is still there to count.
            for body in [&body[..], &body[..cut.index(body.len() + 1)]] {
                let mut update = wire::Update::default();
                let decoded = update.merge(body);
                let (counted, built) = (listed_objects(body), listed(&update));
                prop_assert!(counted >= built, "counted {counted}, built {built}, {decoded:?}");
            }
        }

        #[test]
        fn the_object_count_covers_what_prost_builds_from_an_update_inside_a_longer_frame(
            frame in update_like(),
            end in any::<proptest::sample::Index>(),
        ) {
            // The update is the first `end` bytes, and the rest is what follows it in the frame. prost reads
            // a nested length against the end of the frame, so an object may reach into those bytes.
            let end = end.index(frame.len() + 1);
            let (inside, after) = frame.split_at(end);
            let after_key = [delimited(inside).as_slice(), after].concat();
            let mut update = wire::Update::default();
            let merged = prost::encoding::message::merge(
                WireType::LengthDelimited,
                &mut update,
                &mut &after_key[..],
                DecodeContext::default(),
            );
            let (counted, built) = (listed_objects(inside), listed(&update));
            prop_assert!(counted >= built, "counted {counted}, built {built}, {merged:?}");
        }

        #[test]
        fn the_object_count_of_an_envelope_is_never_below_what_prost_builds(body in envelope_like()) {
            let counted = update_objects(&body);
            if let Ok(Envelope { msg: Some(Msg::Update(update)) }) = Envelope::decode(&body[..]) {
                prop_assert!(counted >= listed(&update), "counted {counted}, built {}", listed(&update));
            }
        }

        #[test]
        fn the_census_is_never_below_what_prost_builds(body in census_like()) {
            // prost merges into the message in place, so what it built before it failed is still there.
            let mut envelope = Envelope::default();
            let merged = envelope.merge(&body[..]);
            let census = census(&body);
            let heads = |heads: &Option<wire::Heads>| {
                heads.as_ref().map(|heads| heads.record_seqs.len()).unwrap_or(0)
            };
            let (record_heads, online, objects, longest) = match &envelope.msg {
                Some(Msg::Hello(hello)) => (heads(&hello.heads), 0, 0, 0),
                Some(Msg::Challenge(challenge)) => (heads(&challenge.heads), 0, 0, 0),
                Some(Msg::Update(update)) => (
                    0,
                    update.presence.as_ref().map(|presence| presence.online.len()).unwrap_or(0),
                    listed(update),
                    update.records.iter().map(Message::encoded_len).max().unwrap_or(0),
                ),
                _ => (0, 0, 0, 0),
            };
            prop_assert!(census.record_heads >= record_heads, "{census:?}, built {record_heads}, {merged:?}");
            prop_assert!(census.online >= online, "{census:?}, built {online}, {merged:?}");
            prop_assert!(census.objects >= objects, "{census:?}, built {objects}, {merged:?}");
            prop_assert!(census.longest_signed >= longest, "{census:?}, built {longest}, {merged:?}");
        }

        #[test]
        fn the_census_is_exact_for_any_honest_message(
            record_heads in 0_usize..300,
            online in vec(any::<u32>(), 0..300),
            payloads in vec(0_usize..300, 0..4),
        ) {
            let record_seqs = vec![wire::RecordHead::default(); record_heads];
            let heads = wire::Heads { record_seqs, ..Default::default() };
            let hello = Envelope::from(Msg::Hello(wire::Hello { heads: Some(heads), ..Default::default() }));
            prop_assert_eq!(census(&hello.encode_to_vec()), Census { record_heads, ..Census::default() });
            let records: Vec<_> = payloads
                .iter()
                .map(|&len| wire::Signed { payload: vec![1; len], ..Default::default() })
                .collect();
            let longest_signed = records.iter().map(Message::encoded_len).max().unwrap_or(0);
            let update = wire::Update {
                records,
                presence: Some(wire::Presence { online: online.clone() }),
                ..Default::default()
            };
            let objects = update.records.len();
            let update = Envelope::from(Msg::Update(update));
            let expected = Census { objects, online: online.len(), longest_signed, ..Census::default() };
            prop_assert_eq!(census(&update.encode_to_vec()), expected);
        }

        #[test]
        fn the_object_count_is_exact_for_any_honest_update(lists in any::<[u8; 3]>()) {
            let lists = lists.map(usize::from);
            let [roster_path, records, freshness] = lists.map(|len| vec![wire::Signed::default(); len]);
            let update = wire::Update { roster_path, records, freshness, ..Default::default() };
            let body = Envelope::from(Msg::Update(update)).encode_to_vec();
            prop_assert_eq!(update_objects(&body), lists.iter().sum::<usize>());
        }
    }
}
