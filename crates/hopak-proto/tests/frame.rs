//! The framing of the control and sync streams and the `Envelope` codec (DESIGN.md sections 4.2 and 13.3):
//! round trips under arbitrary chunking, hostile streams, both sides of the frame limit and of the object
//! limit, and messages this version does not know; and the messages of the agent's local socket, which share
//! the framing (section 13.6), under arbitrary bytes.
#![expect(
    clippy::expect_used,
    clippy::panic_in_result_fn,
    reason = "workspace member integration test"
)]

mod common;

use hopak_proto::frame::{
    self, FRAME_HEADER_LEN, FrameDecoder, MAX_FRAME_LEN, MAX_UPDATE_OBJECTS, decode_envelope,
};
use hopak_proto::wire::envelope::Msg;
use hopak_proto::{FrameError, wire};
use proptest::prelude::*;
use prost::Message;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The frame of one message.
fn frame_of(msg: Msg) -> Vec<u8> {
    let mut out = Vec::new();
    frame::encode(&wire::Envelope::from(msg), &mut out).expect("a small message");
    out
}

/// Feeds a stream in the given chunks and collects the frames, or the first error.
fn feed(decoder: &mut FrameDecoder, chunks: &[&[u8]]) -> Result<Vec<Vec<u8>>, FrameError> {
    let mut frames = Vec::new();
    for chunk in chunks {
        let mut input = *chunk;
        while let Some(frame) = decoder.next_frame(&mut input)? {
            frames.push(frame);
        }
        assert_eq!(input, &[] as &[u8], "the decoder takes all of its input");
    }
    Ok(frames)
}

/// An `Update` with `objects` records, each a `Signed` with a payload of `payload_len` bytes.
fn update_with(objects: usize, payload_len: usize) -> wire::Envelope {
    let record = wire::Signed {
        kind: 2,
        payload: vec![0x5A; payload_len],
        ..Default::default()
    };
    Msg::Update(wire::Update {
        records: vec![record; objects],
        ..Default::default()
    })
    .into()
}

/// A length prefix.
fn prefix(len: usize) -> [u8; 4] {
    u32::try_from(len).expect("fits the prefix").to_be_bytes()
}

#[test]
fn a_frame_is_a_big_endian_length_and_the_envelope() -> TestResult {
    // Both bodies are the bytes `protoc --encode` (libprotoc 36.1) writes for the same envelopes.
    let notice = wire::Notice {
        code: 3,
        retry_after_s: 60,
        text: "upgrade".into(),
    };
    let frame = frame_of(Msg::Notice(notice.clone()));
    // Envelope field 12, length-delimited: key 0x62. Notice: code, retry_after_s, text.
    let body = [
        0x62, 13, 0x08, 3, 0x10, 60, 0x1A, 7, b'u', b'p', b'g', b'r', b'a', b'd', b'e',
    ];
    assert_eq!(&frame[..FRAME_HEADER_LEN], [0, 0, 0, 15]);
    assert_eq!(&frame[FRAME_HEADER_LEN..], body);
    assert_eq!(decode_envelope(&body)?, Msg::Notice(notice));
    // Ping is field 10 with an empty body.
    assert_eq!(frame_of(Msg::Ping(wire::Ping {})), [0, 0, 0, 2, 0x52, 0]);
    Ok(())
}

#[test]
fn frames_come_out_whole_however_the_stream_is_cut() -> TestResult {
    let question = frame_of(Msg::Ping(wire::Ping {}));
    let answer = frame_of(Msg::Pong(wire::Pong {}));
    let stream = [question.as_slice(), answer.as_slice(), question.as_slice()].concat();
    let expected = vec![
        question[4..].to_vec(),
        answer[4..].to_vec(),
        question[4..].to_vec(),
    ];

    assert_eq!(feed(&mut FrameDecoder::new(), &[&stream])?, expected);
    let bytewise: Vec<&[u8]> = stream.chunks(1).collect();
    assert_eq!(feed(&mut FrameDecoder::new(), &bytewise)?, expected);
    let (head, tail) = stream.split_at(5);
    assert_eq!(feed(&mut FrameDecoder::new(), &[head, &[], tail])?, expected);
    Ok(())
}

#[test]
fn the_decoder_is_idle_only_between_frames() -> TestResult {
    let frame = frame_of(Msg::Ping(wire::Ping {}));
    let mut decoder = FrameDecoder::new();
    assert!(decoder.is_idle());
    for cut in 1..frame.len() {
        let mut decoder = FrameDecoder::new();
        assert_eq!(feed(&mut decoder, &[&frame[..cut]])?, Vec::<Vec<u8>>::new());
        assert!(
            !decoder.is_idle(),
            "after {cut} bytes the stream is inside a frame"
        );
    }
    assert_eq!(feed(&mut decoder, &[&frame])?.len(), 1);
    assert!(decoder.is_idle());
    Ok(())
}

#[test]
fn an_empty_frame_is_a_frame_without_a_message() -> TestResult {
    let mut decoder = FrameDecoder::new();
    assert_eq!(
        feed(&mut decoder, &[&[0, 0, 0, 0, 0, 0, 0, 0]])?,
        [Vec::<u8>::new(), Vec::new()]
    );
    assert!(decoder.is_idle());
    assert_eq!(decode_envelope(&[]), Err(FrameError::NoMessage));
    Ok(())
}

#[test]
fn a_frame_is_accepted_at_256_kib_and_refused_one_byte_past_it() -> TestResult {
    let body = vec![0xEE; MAX_FRAME_LEN];
    let mut decoder = FrameDecoder::new();
    let frames = feed(&mut decoder, &[&prefix(MAX_FRAME_LEN), &body])?;
    assert_eq!(frames, [body]);
    assert!(decoder.is_idle());

    let mut decoder = FrameDecoder::new();
    let error = FrameError::TooLong {
        len: MAX_FRAME_LEN + 1,
    };
    assert_eq!(feed(&mut decoder, &[&prefix(MAX_FRAME_LEN + 1)]), Err(error));
    assert_eq!(
        error.to_string(),
        "frame is 262145 bytes long, the limit is 262144"
    );
    assert_eq!(MAX_FRAME_LEN, 262_144);
    Ok(())
}

#[test]
fn a_stream_past_an_oversized_frame_cannot_be_read_further() {
    let mut decoder = FrameDecoder::new();
    let error = FrameError::TooLong {
        len: usize::try_from(u32::MAX).expect("a 32-bit length fits"),
    };
    assert_eq!(feed(&mut decoder, &[&[0xFF, 0xFF, 0xFF, 0xFF]]), Err(error));
    // Even a well-formed frame is refused now: where the next frame starts is unknown.
    let ping = frame_of(Msg::Ping(wire::Ping {}));
    let mut input = ping.as_slice();
    assert_eq!(decoder.next_frame(&mut input), Err(error));
    assert_eq!(input, ping, "nothing is consumed after the failure");
    assert!(!decoder.is_idle());
}

#[test]
fn the_prefix_is_read_as_a_whole_before_it_is_judged() -> TestResult {
    // 0x00040000 is the limit; the first bytes of a prefix alone decide nothing.
    let mut decoder = FrameDecoder::new();
    assert_eq!(
        feed(&mut decoder, &[&[0x00], &[0x04], &[0x00]])?,
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(
        feed(&mut decoder, &[&[0x01]]),
        Err(FrameError::TooLong {
            len: MAX_FRAME_LEN + 1
        })
    );
    Ok(())
}

#[test]
fn an_envelope_is_accepted_at_the_frame_limit_and_refused_one_byte_past_it() -> TestResult {
    // Two records, each within the limit of a signed object, whose payloads bring the envelope to the
    // frame limit exactly.
    let mut at_limit = update_with(2, MAX_FRAME_LEN / 2 - 32);
    while at_limit.encoded_len() < MAX_FRAME_LEN {
        if let Some(Msg::Update(update)) = &mut at_limit.msg {
            update.records[0].payload.push(0x5A);
        }
    }
    assert_eq!(at_limit.encoded_len(), MAX_FRAME_LEN);
    let mut out = Vec::new();
    frame::encode(&at_limit, &mut out)?;
    assert_eq!(out.len(), FRAME_HEADER_LEN + MAX_FRAME_LEN);
    assert_eq!(Some(decode_envelope(&out[FRAME_HEADER_LEN..])?), at_limit.msg);

    let mut past_limit = at_limit.clone();
    if let Some(Msg::Update(update)) = &mut past_limit.msg {
        update.records[0].payload.push(0x5A);
    }
    let error = FrameError::TooLong {
        len: MAX_FRAME_LEN + 1,
    };
    let mut out = vec![1, 2, 3];
    assert_eq!(frame::encode(&past_limit, &mut out), Err(error));
    assert_eq!(out, [1, 2, 3], "a refused envelope leaves the buffer as it was");
    assert_eq!(decode_envelope(&past_limit.encode_to_vec()), Err(error));
    Ok(())
}

#[test]
fn an_update_lists_at_most_1024_signed_objects() -> TestResult {
    let at_limit = update_with(MAX_UPDATE_OBJECTS, 4);
    let mut out = Vec::new();
    frame::encode(&at_limit, &mut out)?;
    let Msg::Update(update) = decode_envelope(&out[FRAME_HEADER_LEN..])? else {
        panic!("an update was encoded");
    };
    assert_eq!(update.records.len(), MAX_UPDATE_OBJECTS);

    let past_limit = update_with(MAX_UPDATE_OBJECTS + 1, 4);
    let error = FrameError::TooManyObjects {
        got: MAX_UPDATE_OBJECTS + 1,
    };
    let mut out = Vec::new();
    assert_eq!(frame::encode(&past_limit, &mut out), Err(error));
    assert_eq!(out, [0_u8; 0]);
    assert_eq!(decode_envelope(&past_limit.encode_to_vec()), Err(error));
    assert_eq!(
        error.to_string(),
        "update lists 1025 signed objects, the limit is 1024"
    );
    assert_eq!(MAX_UPDATE_OBJECTS, 1024);
    Ok(())
}

#[test]
fn the_object_limit_counts_all_three_lists_together() {
    let signed = wire::Signed::default();
    let mut update = wire::Update {
        roster_path: vec![signed.clone(); 400],
        records: vec![signed.clone(); 400],
        freshness: vec![signed.clone(); 224],
        ..Default::default()
    };
    let _ok = decode_envelope(&wire::Envelope::from(Msg::Update(update.clone())).encode_to_vec()).unwrap();
    update.freshness.push(signed);
    let envelope = wire::Envelope::from(Msg::Update(update));
    let error = FrameError::TooManyObjects { got: 1025 };
    assert_eq!(decode_envelope(&envelope.encode_to_vec()), Err(error));
    assert_eq!(frame::encode(&envelope, &mut Vec::new()), Err(error));
}

#[test]
fn a_frame_of_empty_objects_is_refused_before_it_is_decoded() {
    // The frame that costs the least to send and the most to hold: an `Update` that is nothing but empty
    // records, two bytes each. Decoded, 256 KiB of them would be about 10 MiB of `Signed` values.
    let records = [0x12, 0x00].repeat((MAX_FRAME_LEN - 4) / 2);
    let mut body = vec![0x22];
    prost::encoding::encode_varint(u64::try_from(records.len()).expect("fits"), &mut body);
    body.extend_from_slice(&records);
    assert!(body.len() <= MAX_FRAME_LEN, "{}", body.len());
    assert_eq!(
        decode_envelope(&body),
        Err(FrameError::TooManyObjects {
            got: records.len() / 2
        })
    );

    // The same objects spread over several `Update` fields of one envelope are counted together.
    let one_update = {
        let records = [0x12, 0x00].repeat(600);
        let mut field = vec![0x22];
        prost::encoding::encode_varint(1200, &mut field);
        field.extend_from_slice(&records);
        field
    };
    let body = [one_update.as_slice(), one_update.as_slice()].concat();
    assert_eq!(
        decode_envelope(&body),
        Err(FrameError::TooManyObjects { got: 1200 })
    );
}

#[test]
fn an_object_that_runs_past_the_end_of_its_update_counts_towards_the_limit() {
    // An update of `records` empty records, then the key of one more with a length of 4, which only the
    // four bytes after the update can fill. prost reads a nested length against the end of the frame: it
    // builds that record too and only then finds that the update was overrun.
    let overrun = |records: usize| {
        let mut update = [0x12, 0x00].repeat(records);
        update.extend_from_slice(&[0x12, 0x04]);
        let mut body = vec![0x22];
        prost::encoding::encode_varint(u64::try_from(update.len()).expect("fits"), &mut body);
        body.extend_from_slice(&update);
        body.extend_from_slice(&[0x08, 0x00, 0x08, 0x00]);
        body
    };
    // With 1024 records before it, that record would be the 1025th in memory. The count refuses the frame
    // before prost sees it.
    assert_eq!(
        decode_envelope(&overrun(MAX_UPDATE_OBJECTS)),
        Err(FrameError::TooManyObjects {
            got: MAX_UPDATE_OBJECTS + 1
        })
    );
    // One record fewer is within the count, and the frame is what it is: malformed.
    assert_eq!(
        decode_envelope(&overrun(MAX_UPDATE_OBJECTS - 1)),
        Err(FrameError::Malformed)
    );
}

/// A field with this key and this value, as prost writes a length-delimited field.
fn delimited(key: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![key];
    prost::encoding::encode_varint(u64::try_from(value.len()).expect("fits"), &mut out);
    out.extend_from_slice(value);
    out
}

/// A `Hello` and a `Challenge` whose heads list `records` record heads, each empty so that the most a mesh
/// can have fit one frame.
fn openings(records: usize) -> [wire::Envelope; 2] {
    let heads = wire::Heads {
        roster_serial: 7,
        roster_hash: vec![0x33; 32],
        record_seqs: vec![wire::RecordHead::default(); records],
        crl_number: 0,
    };
    let hello = wire::Hello {
        heads: Some(heads.clone()),
        ..Default::default()
    };
    let challenge = wire::Challenge {
        heads: Some(heads),
        ..Default::default()
    };
    [Msg::Hello(hello).into(), Msg::Challenge(challenge).into()]
}

#[test]
fn heads_list_at_most_one_record_per_node_id() -> TestResult {
    assert_eq!(frame::MAX_RECORD_HEADS, 65_534);
    for at_limit in openings(frame::MAX_RECORD_HEADS) {
        let mut out = Vec::new();
        frame::encode(&at_limit, &mut out)?;
        assert_eq!(Some(decode_envelope(&out[FRAME_HEADER_LEN..])?), at_limit.msg);
    }
    let error = FrameError::TooManyRecordHeads {
        got: frame::MAX_RECORD_HEADS + 1,
    };
    for past_limit in openings(frame::MAX_RECORD_HEADS + 1) {
        let mut out = vec![1];
        assert_eq!(frame::encode(&past_limit, &mut out), Err(error));
        assert_eq!(out, [1]);
        assert_eq!(decode_envelope(&past_limit.encode_to_vec()), Err(error));
    }
    assert_eq!(error.to_string(), "heads list 65535 records, the limit is 65534");
    Ok(())
}

#[test]
fn a_frame_of_empty_record_heads_is_refused_before_it_is_decoded() {
    // `Hello` field 4, `heads`, holding nothing but empty `record_seqs` entries, two bytes each: decoded,
    // 256 KiB of them would be about 2 MiB. A stray byte at the end makes the frame malformed as well, and
    // the count still comes first.
    let entries = [0x1A, 0x00].repeat(frame::MAX_RECORD_HEADS + 1);
    let hello = delimited(0x22, &entries);
    let body = [delimited(0x0A, &hello).as_slice(), &[0xFF]].concat();
    assert!(body.len() <= MAX_FRAME_LEN, "{}", body.len());
    let error = FrameError::TooManyRecordHeads {
        got: frame::MAX_RECORD_HEADS + 1,
    };
    assert_eq!(decode_envelope(&body), Err(error));
    // In a `Challenge` the heads are field 3, and two `heads` fields of one message are counted together.
    let half = [0x1A, 0x00].repeat(frame::MAX_RECORD_HEADS / 2 + 1);
    let challenge = [delimited(0x1A, &half), delimited(0x1A, &half)].concat();
    assert_eq!(
        decode_envelope(&delimited(0x12, &challenge)),
        Err(FrameError::TooManyRecordHeads {
            got: frame::MAX_RECORD_HEADS + 2
        })
    );
    // One fewer is within the count, and the frame is then judged as what it is.
    let entries = [0x1A, 0x00].repeat(frame::MAX_RECORD_HEADS);
    let body = [delimited(0x0A, &delimited(0x22, &entries)).as_slice(), &[0xFF]].concat();
    assert_eq!(decode_envelope(&body), Err(FrameError::Malformed));
}

#[test]
fn a_record_head_that_runs_past_the_end_of_its_heads_counts_towards_the_limit() {
    // The heads hold `entries` empty record heads and then the key of one more with a length of 2, which only
    // the bytes after the heads, and after the hello, can fill. prost builds that entry from them before it
    // finds the overrun, so it is the one past the limit.
    let overrun = |entries: usize| {
        let mut heads = [0x1A, 0x00].repeat(entries);
        heads.extend_from_slice(&[0x1A, 0x02]);
        let hello = delimited(0x22, &heads);
        [delimited(0x0A, &hello).as_slice(), &[0x08, 0x01]].concat()
    };
    assert_eq!(
        decode_envelope(&overrun(frame::MAX_RECORD_HEADS)),
        Err(FrameError::TooManyRecordHeads {
            got: frame::MAX_RECORD_HEADS + 1
        })
    );
    assert_eq!(
        decode_envelope(&overrun(frame::MAX_RECORD_HEADS - 1)),
        Err(FrameError::Malformed)
    );
}

#[test]
fn a_list_whose_message_runs_past_the_end_of_its_parent_is_counted_where_prost_reads_it() {
    // A `Hello` that holds only the key and the length of its `heads`; the record heads follow the hello in
    // the envelope. prost reads the heads to their stated length, past the end of the hello, builds every
    // entry, and only then finds that the hello was overrun.
    let entries = [0x1A, 0x00].repeat(frame::MAX_RECORD_HEADS + 1);
    let mut hello = vec![0x22];
    prost::encoding::encode_varint(u64::try_from(entries.len()).expect("fits"), &mut hello);
    let body = [delimited(0x0A, &hello), entries].concat();
    // prost merges the hello into a value of its own and drops it when it fails, after it held every entry.
    let mut built = wire::Hello::default();
    let merged = prost::encoding::message::merge(
        prost::encoding::WireType::LengthDelimited,
        &mut built,
        &mut &body[1..],
        prost::encoding::DecodeContext::default(),
    );
    assert!(merged.is_err(), "{merged:?}");
    let held = built.heads.map(|heads| heads.record_seqs.len()).unwrap_or(0);
    assert_eq!(held, frame::MAX_RECORD_HEADS + 1);
    assert_eq!(
        decode_envelope(&body),
        Err(FrameError::TooManyRecordHeads {
            got: frame::MAX_RECORD_HEADS + 1
        })
    );

    // The same for a `Presence` whose packed list follows the update that holds it.
    let packed = delimited(0x0A, &[0x01].repeat(frame::MAX_ONLINE + 1));
    let mut update = vec![0x22];
    prost::encoding::encode_varint(u64::try_from(packed.len()).expect("fits"), &mut update);
    let body = [delimited(0x22, &update), packed].concat();
    assert_eq!(
        decode_envelope(&body),
        Err(FrameError::TooManyOnline {
            got: frame::MAX_ONLINE + 1
        })
    );
}

/// An `Update` whose presence lists `online` node ids.
fn presence_of(online: usize) -> wire::Envelope {
    let ids = (1..=u32::try_from(online).expect("fits")).map(|id| id % 65_534 + 1);
    Msg::Update(wire::Update {
        presence: Some(wire::Presence {
            online: ids.collect(),
        }),
        ..Default::default()
    })
    .into()
}

#[test]
fn a_presence_lists_at_most_one_entry_per_node_id() -> TestResult {
    assert_eq!(frame::MAX_ONLINE, 65_534);
    let at_limit = presence_of(frame::MAX_ONLINE);
    let mut out = Vec::new();
    frame::encode(&at_limit, &mut out)?;
    assert_eq!(Some(decode_envelope(&out[FRAME_HEADER_LEN..])?), at_limit.msg);

    let past_limit = presence_of(frame::MAX_ONLINE + 1);
    let error = FrameError::TooManyOnline {
        got: frame::MAX_ONLINE + 1,
    };
    assert_eq!(frame::encode(&past_limit, &mut Vec::new()), Err(error));
    assert_eq!(decode_envelope(&past_limit.encode_to_vec()), Err(error));
    assert_eq!(
        error.to_string(),
        "presence lists 65535 nodes, the limit is 65534"
    );
    Ok(())
}

#[test]
fn online_nodes_are_counted_packed_unpacked_and_past_the_end_of_their_list() {
    let error = FrameError::TooManyOnline {
        got: frame::MAX_ONLINE + 1,
    };
    let in_update = |presence: &[u8]| delimited(0x22, &delimited(0x22, presence));
    // Packed: one byte per id below 128, and the count is of numbers, not of bytes.
    let packed = delimited(0x0A, &[0x01].repeat(frame::MAX_ONLINE + 1));
    assert_eq!(decode_envelope(&in_update(&packed)), Err(error));
    let wide = delimited(0x0A, &[0x81, 0x01].repeat(frame::MAX_ONLINE));
    let _ok = decode_envelope(&in_update(&wide)).unwrap();
    // Unpacked: a key and a number for each id, then a stray byte that makes the frame malformed too.
    let unpacked = [0x08, 0x01].repeat(frame::MAX_ONLINE + 1);
    assert_eq!(
        decode_envelope(&[in_update(&unpacked).as_slice(), &[0xFF]].concat()),
        Err(error)
    );
    // Packed, with the last number cut by the end of the list: prost reads it on from the bytes that
    // follow, so it counts.
    let mut cut = [0x01].repeat(frame::MAX_ONLINE);
    cut.push(0x81);
    let body = [in_update(&delimited(0x0A, &cut)).as_slice(), &[0x01]].concat();
    assert_eq!(decode_envelope(&body), Err(error));
    // The same list without the cut number is within the count.
    let body = [
        in_update(&delimited(0x0A, &cut[..cut.len() - 1])).as_slice(),
        &[0x01],
    ]
    .concat();
    assert_eq!(decode_envelope(&body), Err(FrameError::Malformed));
}

/// A `Signed` that encodes to exactly `len` bytes.
fn signed_of_len(len: usize) -> wire::Signed {
    let mut signed = wire::Signed {
        kind: 2,
        payload: vec![0x5A; len - 8],
        key_id: vec![0x4B; 8],
        alg: 1,
        sig: vec![0x51; 64],
    };
    while signed.encoded_len() > len {
        signed.payload.pop();
    }
    while signed.encoded_len() < len {
        signed.payload.push(0x5A);
    }
    assert_eq!(signed.encoded_len(), len);
    signed
}

/// Every message that carries a `Signed`, carrying this one.
fn carriers(signed: &wire::Signed) -> [wire::Envelope; 6] {
    let some = Some(signed.clone());
    [
        Msg::Update(wire::Update {
            freshness: vec![signed.clone()],
            ..Default::default()
        })
        .into(),
        Msg::Enrol(wire::Enrol {
            redemption: some.clone(),
            record: None,
        })
        .into(),
        Msg::Enrol(wire::Enrol {
            redemption: None,
            record: some.clone(),
        })
        .into(),
        Msg::PublishRecord(wire::PublishRecord { record: some.clone() }).into(),
        Msg::SubmitRoster(wire::SubmitRoster { roster: some.clone() }).into(),
        Msg::Conflict(wire::Conflict { roster: some }).into(),
    ]
}

#[test]
fn a_signed_object_in_a_frame_is_held_to_the_limit_of_a_signed_object() -> TestResult {
    let limit = hopak_proto::signed::MAX_SIGNED_LEN;
    assert_eq!(limit, 136_192);
    for at_limit in carriers(&signed_of_len(limit)) {
        let mut out = Vec::new();
        frame::encode(&at_limit, &mut out)?;
        assert_eq!(Some(decode_envelope(&out[FRAME_HEADER_LEN..])?), at_limit.msg);
    }
    let error = FrameError::SignedTooLong { len: limit + 1 };
    for past_limit in carriers(&signed_of_len(limit + 1)) {
        let mut out = Vec::new();
        assert_eq!(
            frame::encode(&past_limit, &mut out),
            Err(error),
            "{:?}",
            past_limit.msg.is_some()
        );
        assert_eq!(out, [0_u8; 0]);
        assert_eq!(decode_envelope(&past_limit.encode_to_vec()), Err(error));
        // The length is judged before the frame is decoded: a stray byte after it changes nothing.
        let body = [past_limit.encode_to_vec().as_slice(), &[0xFF]].concat();
        assert_eq!(decode_envelope(&body), Err(error));
    }
    assert_eq!(
        error.to_string(),
        "signed object in the frame is 136193 bytes long, the limit is 136192"
    );
    Ok(())
}

#[test]
fn two_copies_of_one_signed_field_merged_past_the_limit_are_refused() {
    // prost merges two copies of a field that holds one message. Each copy here is within the limit, and
    // the object they merge into, with the payload of the first and the key id of the second, is not.
    let first = wire::Signed {
        kind: 3,
        payload: vec![0x5A; 100_000],
        ..Default::default()
    };
    let second = wire::Signed {
        key_id: vec![0x4B; 100_000],
        ..Default::default()
    };
    let enrol = [
        delimited(0x0A, &first.encode_to_vec()),
        delimited(0x0A, &second.encode_to_vec()),
    ]
    .concat();
    let body = delimited(0x2A, &enrol);
    assert!(body.len() <= MAX_FRAME_LEN, "{}", body.len());
    let merged = wire::Signed {
        key_id: second.key_id.clone(),
        ..first.clone()
    };
    assert_eq!(
        decode_envelope(&body),
        Err(FrameError::SignedTooLong {
            len: merged.encoded_len()
        })
    );
    // The same two objects as two records of an update are two objects, each within the limit.
    let update = [
        delimited(0x12, &first.encode_to_vec()),
        delimited(0x12, &second.encode_to_vec()),
    ]
    .concat();
    let _ok = decode_envelope(&delimited(0x22, &update)).unwrap();
}

#[test]
fn an_envelope_without_a_known_message_is_reported_as_such() {
    // Field 99, which no version defines yet, as a newer peer might send it.
    let unknown = [0x9A, 0x06, 0x02, 0x08, 0x01];
    assert_eq!(decode_envelope(&unknown), Err(FrameError::NoMessage));
    assert_eq!(
        FrameError::NoMessage.to_string(),
        "envelope holds no known message"
    );

    let mut out = vec![9];
    assert_eq!(
        frame::encode(&wire::Envelope::default(), &mut out),
        Err(FrameError::NoMessage)
    );
    assert_eq!(out, [9]);
}

mod legacy_wire {
    #![expect(
        clippy::disallowed_methods,
        reason = "prost::Message derive expands Option::map_or"
    )]

    use hopak_proto::wire;
    use prost::Message;

    /// The envelope as a receiver that predates the control listener reads it, cut to the one message this
    /// test needs: it knows no field 14.
    #[derive(Clone, PartialEq, Message)]
    pub(super) struct OldEnvelope {
        /// The message.
        #[prost(oneof = "OldMsg", tags = "10")]
        pub(super) msg: Option<OldMsg>,
    }

    /// The messages of [`OldEnvelope`].
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub(super) enum OldMsg {
        /// `Ping`.
        #[prost(message, tag = "10")]
        Ping(wire::Ping),
    }
}
use legacy_wire::{OldEnvelope, OldMsg};

#[test]
fn a_control_listener_is_a_frame_without_a_message_to_a_receiver_that_predates_it() -> TestResult {
    // Field 14, an empty message: the frame the agent on the coordinator host sends (DESIGN.md section 4.2).
    let body = [0x72, 0x00];
    let listener = Msg::ControlListener(wire::ControlListener {});
    assert_eq!(frame_of(listener.clone()), [&prefix(2)[..], &body].concat());
    assert_eq!(decode_envelope(&body)?, listener);

    // An older receiver finds no message it knows in the frame, counts it and reads on: the next frame of
    // the stream is its own again.
    let mut stream = frame_of(listener);
    stream.extend(frame_of(Msg::Ping(wire::Ping {})));
    let frames = feed(&mut FrameDecoder::new(), &[&stream])?;
    let old: Vec<_> = frames
        .iter()
        .map(|frame| OldEnvelope::decode(frame.as_slice()).map(|envelope| envelope.msg))
        .collect::<Result<_, _>>()?;
    assert_eq!(old, [None, Some(OldMsg::Ping(wire::Ping {}))]);

    // This version reads the number after its last (field 16) in the same way.
    assert_eq!(decode_envelope(&[0x82, 0x01, 0x00]), Err(FrameError::NoMessage));
    Ok(())
}

#[test]
fn an_unknown_field_beside_a_known_message_is_skipped() -> TestResult {
    // A ping, then field 99.
    let body = [0x52, 0x00, 0x9A, 0x06, 0x02, 0x08, 0x01];
    assert_eq!(decode_envelope(&body)?, Msg::Ping(wire::Ping {}));
    // A notice with an unknown field inside it, and a code no version defines.
    let body = [0x62, 0x05, 0x08, 0x09, 0xA0, 0x06, 0x01];
    let Msg::Notice(notice) = decode_envelope(&body)? else {
        panic!("a notice was sent");
    };
    assert_eq!(notice.code, 9);
    let _err = hopak_proto::NoticeCode::try_from(notice.code).unwrap_err();
    Ok(())
}

#[test]
fn bytes_that_are_no_envelope_are_malformed() {
    // A length-delimited field that runs past the end, and a field with number 0.
    assert_eq!(decode_envelope(&[0x52, 0x05, 0x00]), Err(FrameError::Malformed));
    assert_eq!(decode_envelope(&[0x00, 0x00]), Err(FrameError::Malformed));
    assert_eq!(FrameError::Malformed.to_string(), "frame is not a valid envelope");
    // Past the limit the length is what is reported, whatever the content.
    let garbage = vec![0xFF; MAX_FRAME_LEN + 1];
    assert_eq!(
        decode_envelope(&garbage),
        Err(FrameError::TooLong {
            len: MAX_FRAME_LEN + 1
        })
    );
    assert_eq!(
        decode_envelope(&garbage[..MAX_FRAME_LEN]),
        Err(FrameError::Malformed)
    );
}

#[test]
fn large_hostile_frames_decode_or_fail_without_a_panic() {
    for seed in 1..=8_u64 {
        let noise = common::noise(seed, MAX_FRAME_LEN);
        if let Ok(Msg::Update(update)) = decode_envelope(&noise) {
            let objects = update.roster_path.len() + update.records.len() + update.freshness.len();
            assert!(objects <= MAX_UPDATE_OBJECTS, "{objects}");
        }
        // The same noise as a stream: whatever comes out is a frame within the limit.
        let mut decoder = FrameDecoder::new();
        if let Ok(frames) = feed(&mut decoder, &[&noise]) {
            assert!(frames.iter().all(|frame| frame.len() <= MAX_FRAME_LEN));
        }
    }
}

#[test]
fn a_presence_list_sent_unpacked_comes_back_packed_and_can_outgrow_the_frame() -> TestResult {
    // Envelope field 4, `update`; in it field 4, `presence`; in it one `online` entry as a writer that does
    // not pack sends it: the key 0x08, then the number.
    let unpacked_presence = [0x22, 0x02, 0x08, 0x07];
    let body = [&[0x22, 0x04][..], &unpacked_presence[..]].concat();
    let msg = decode_envelope(&body)?;
    let Msg::Update(update) = &msg else {
        panic!("an update was sent");
    };
    assert_eq!(
        update
            .presence
            .as_ref()
            .map(|presence| presence.online.as_slice()),
        Some(&[7][..])
    );
    // prost writes the list packed: the key 0x0A, a length, then the numbers. One entry takes a byte more.
    let frame = frame_of(msg);
    assert_eq!(
        &frame[FRAME_HEADER_LEN..],
        [0x22, 0x05, 0x22, 0x03, 0x0A, 0x01, 0x07]
    );

    // So a frame at the limit can decode into a message that no longer fits one. Encoding it is refused
    // like any other envelope that is too long, and nothing is written.
    // Two records fill the frame, because one `Signed` may not be longer than 131,200 bytes.
    let build = |payload_len: usize| {
        let mut update = Vec::new();
        for payload_len in [MAX_FRAME_LEN / 2, payload_len] {
            let record = wire::Signed {
                kind: 2,
                payload: vec![0x5A; payload_len],
                ..Default::default()
            };
            update.push(0x12);
            prost::encoding::encode_length_delimiter(record.encoded_len(), &mut update).expect("a Vec grows");
            record.encode(&mut update).expect("a Vec grows");
        }
        update.extend_from_slice(&unpacked_presence);
        let mut body = vec![0x22];
        prost::encoding::encode_length_delimiter(update.len(), &mut body).expect("a Vec grows");
        body.extend_from_slice(&update);
        body
    };
    let mut payload_len = MAX_FRAME_LEN / 2 - 32;
    while build(payload_len).len() < MAX_FRAME_LEN {
        payload_len += 1;
    }
    let at_limit = build(payload_len);
    assert_eq!(at_limit.len(), MAX_FRAME_LEN);
    let msg = decode_envelope(&at_limit)?;
    let mut out = vec![9];
    assert_eq!(
        frame::encode(&wire::Envelope::from(msg), &mut out),
        Err(FrameError::TooLong {
            len: MAX_FRAME_LEN + 1
        })
    );
    assert_eq!(out, [9]);
    Ok(())
}

#[test]
fn the_fuzz_seeds_are_streams_of_valid_frames() -> TestResult {
    let seeds: [(&[u8], usize); 3] = [
        (include_bytes!("../fuzz/corpus/frame/ping"), 1),
        (include_bytes!("../fuzz/corpus/frame/notice-pong"), 2),
        (include_bytes!("../fuzz/corpus/frame/update"), 1),
    ];
    for (seed, expected) in seeds {
        // The first byte of a seed is the chunk size with which the fuzz target feeds the rest.
        let mut decoder = FrameDecoder::new();
        let frames = feed(&mut decoder, &[&seed[1..]])?;
        assert_eq!(frames.len(), expected);
        assert!(decoder.is_idle());
        for frame in frames {
            decode_envelope(&frame)?;
        }
    }
    Ok(())
}

proptest! {
    #[test]
    fn a_message_survives_the_codec(msg in common::message()) {
        let frame = frame_of(msg.clone());
        let (header, body) = frame.split_at(FRAME_HEADER_LEN);
        prop_assert_eq!(header, prefix(body.len()));
        prop_assert_eq!(decode_envelope(body), Ok(msg));
    }

    #[test]
    fn a_stream_of_messages_survives_any_chunking(
        messages in proptest::collection::vec(common::message(), 0..6),
        cuts in proptest::collection::vec(1_usize..40, 0..40),
    ) {
        let mut stream = Vec::new();
        for msg in &messages {
            frame::encode(&wire::Envelope::from(msg.clone()), &mut stream).expect("a small message");
        }
        let mut decoder = FrameDecoder::new();
        let mut decoded = Vec::new();
        let mut rest = stream.as_slice();
        let mut cuts = cuts.into_iter();
        while !rest.is_empty() {
            let (mut chunk, tail) = rest.split_at(cuts.next().unwrap_or(rest.len()).min(rest.len()));
            rest = tail;
            while let Some(frame) = decoder.next_frame(&mut chunk).expect("a well-formed stream") {
                decoded.push(decode_envelope(&frame).expect("a well-formed frame"));
            }
            prop_assert_eq!(chunk, &[] as &[u8]);
        }
        prop_assert!(decoder.is_idle());
        prop_assert_eq!(decoded, messages);
    }

    #[test]
    fn any_stream_yields_frames_within_the_limit_or_fails_for_good(
        stream in common::bytes(300),
        cuts in proptest::collection::vec(1_usize..20, 0..30),
    ) {
        let mut decoder = FrameDecoder::new();
        let mut rest = stream.as_slice();
        let mut cuts = cuts.into_iter();
        let mut yielded = 0;
        let mut failed = None;
        while !rest.is_empty() {
            let (mut chunk, tail) = rest.split_at(cuts.next().unwrap_or(rest.len()).min(rest.len()));
            rest = tail;
            loop {
                match (decoder.next_frame(&mut chunk), failed) {
                    (Ok(Some(frame)), None) => {
                        prop_assert!(frame.len() <= MAX_FRAME_LEN);
                        yielded += FRAME_HEADER_LEN + frame.len();
                    }
                    (Ok(None), None) => {
                        prop_assert_eq!(chunk, &[] as &[u8]);
                        break;
                    }
                    (Err(FrameError::TooLong { len }), None) => {
                        prop_assert!(len > MAX_FRAME_LEN);
                        failed = Some(FrameError::TooLong { len });
                    }
                    (Err(error), Some(first)) => {
                        prop_assert_eq!(error, first);
                        break;
                    }
                    (step, failed) => prop_assert!(false, "{step:?} after {failed:?}"),
                }
            }
        }
        prop_assert!(yielded <= stream.len());
    }

    #[test]
    fn any_bytes_are_a_message_or_an_error(body in common::bytes(400)) {
        match decode_envelope(&body) {
            Ok(msg) => {
                // What decoded encodes again, to a frame that decodes to the same message.
                let frame = frame_of(msg.clone());
                prop_assert_eq!(decode_envelope(&frame[FRAME_HEADER_LEN..]), Ok(msg));
            }
            Err(FrameError::Malformed | FrameError::NoMessage) => {}
            Err(other) => prop_assert!(false, "{other:?}"),
        }
    }

    #[test]
    fn any_bytes_are_a_local_request_or_reply_or_an_error(
        body in common::bytes(400),
        inner in common::bytes(80),
    ) {
        // Fields 6 to 12 of either message (join, prepare, pending, and UDP port defense requests and
        // replies: DESIGN.md section 13.6 and `designs/udp-port-defense-firewall.md` section 3.3) around
        // arbitrary bytes, and bytes that are anything at all.
        let wrapped = |tag: u8| {
            let mut bytes = vec![tag, u8::try_from(inner.len()).expect("short")];
            bytes.extend(&inner);
            bytes
        };
        let cases = [
            body,
            wrapped(0x32),
            wrapped(0x3A),
            wrapped(0x42),
            wrapped(0x4A),
            wrapped(0x52),
            wrapped(0x5A),
            wrapped(0x62),
        ];
        for bytes in &cases {
            if let Ok(request) = wire::LocalRequest::decode(bytes.as_slice()) {
                let again = wire::LocalRequest::decode(request.encode_to_vec().as_slice()).ok();
                prop_assert_eq!(again, Some(request));
            }
            if let Ok(reply) = wire::LocalReply::decode(bytes.as_slice()) {
                let again = wire::LocalReply::decode(reply.encode_to_vec().as_slice()).ok();
                prop_assert_eq!(again, Some(reply));
            }
        }
    }

    #[test]
    fn a_damaged_frame_is_a_message_or_an_error(
        msg in common::message(),
        at in any::<proptest::sample::Index>(),
        value in any::<u8>(),
        cut in any::<proptest::sample::Index>(),
    ) {
        let mut body = wire::Envelope::from(msg).encode_to_vec();
        let at = at.index(body.len());
        body[at] = value;
        body.truncate(cut.index(body.len()) + 1);
        if let Ok(Msg::Update(update)) = decode_envelope(&body) {
            let objects = update.roster_path.len() + update.records.len() + update.freshness.len();
            prop_assert!(objects <= MAX_UPDATE_OBJECTS);
        }
    }
}

#[test]
fn crypto_14_spoke_psk_needs_drop_and_frame_decoder_zeroizes_consumed_bytes() {
    // wire::SpokePsk must run its Drop zeroizer (CRYPTO-14).
    assert!(std::mem::needs_drop::<wire::SpokePsk>());
    let psk = wire::SpokePsk {
        node_id: 20,
        psk: vec![0xE5; 32],
    };
    let debug = format!("{psk:?}");
    assert!(debug.contains("<secret>") && !debug.contains("229"), "{debug}");

    // FrameDecoder::next_frame_mut wipes every consumed byte in the caller's mutable buffer while leaving
    // trailing unconsumed bytes intact.
    let body_a = [0xAA_u8; 12];
    let body_b = [0xBB_u8; 8];
    let mut wire_buf = Vec::new();
    wire_buf.extend_from_slice(&(12_u32).to_be_bytes());
    wire_buf.extend_from_slice(&body_a);
    wire_buf.extend_from_slice(&(8_u32).to_be_bytes());
    wire_buf.extend_from_slice(&body_b);

    let mut decoder = FrameDecoder::new();
    let mut slice: &mut [u8] = &mut wire_buf;
    let first = decoder.next_frame_mut(&mut slice).unwrap().unwrap();
    assert_eq!(&first[..], &body_a);
    assert_eq!(slice.len(), FRAME_HEADER_LEN + body_b.len());
    // The second frame's bytes remain intact until consumed.
    let second = decoder.next_frame_mut(&mut slice).unwrap().unwrap();
    assert_eq!(&second[..], &body_b);
    assert_eq!(slice, []);
    // Every consumed byte in the original backing buffer is now wiped to zero.
    assert!(
        wire_buf.iter().all(|&b| b == 0),
        "consumed bytes must be zeroized: {wire_buf:?}"
    );

    // Debug output of a partially buffered FrameDecoder never leaks buffered secret bytes, and clear()
    // resets it to idle.
    let mut partial = [0, 0, 0, 10, 0xDE, 0xAD, 0xBE, 0xEF];
    let mut cursor: &mut [u8] = &mut partial;
    assert!(decoder.next_frame_mut(&mut cursor).unwrap().is_none());
    assert!(!decoder.is_idle());
    let dbg = format!("{decoder:?}");
    assert!(!dbg.contains("222") && !dbg.contains("173"), "{dbg}");
    decoder.clear();
    assert!(decoder.is_idle());
}
