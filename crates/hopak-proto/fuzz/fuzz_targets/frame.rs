//! Fuzzes the control and sync stream: the incremental frame decoder and the `Envelope` decoder (DESIGN.md
//! sections 4.2 and 13.3).
//!
//! The first input byte chooses the size of the chunks in which the rest is fed. Every frame that comes out
//! is within the limit, a message that decodes keeps the limits on its lists and on each signed object, a
//! failed decoder stays failed, and a message that decodes encodes to a frame that decodes to the same
//! message, unless the body was within two bytes of the limit and its re-encoding is refused as too long (a
//! `Presence` list sent unpacked with one entry comes back packed).
#![no_main]

use hopak_proto::FrameError;
use hopak_proto::frame::{
    self, FRAME_HEADER_LEN, FrameDecoder, MAX_FRAME_LEN, MAX_ONLINE, MAX_RECORD_HEADS, MAX_UPDATE_OBJECTS,
    decode_envelope,
};
use hopak_proto::signed::MAX_SIGNED_LEN;
use hopak_proto::wire::envelope::Msg;
use hopak_proto::wire::{self, Envelope};
use libfuzzer_sys::fuzz_target;
use prost::Message;

fuzz_target!(|data: &[u8]| {
    let Some((&chunk_len, stream)) = data.split_first() else {
        return;
    };
    let mut decoder = FrameDecoder::new();
    let mut failed = None;
    for mut chunk in stream.chunks(usize::from(chunk_len).max(1)) {
        loop {
            match decoder.next_frame(&mut chunk) {
                Ok(Some(body)) => {
                    assert!(failed.is_none(), "a failed decoder yielded a frame");
                    assert!(body.len() <= MAX_FRAME_LEN);
                    check_envelope(&body);
                }
                Ok(None) => {
                    assert!(failed.is_none() && chunk.is_empty());
                    break;
                }
                Err(error) => {
                    assert_eq!(
                        *failed.get_or_insert(error),
                        error,
                        "the first error is the only one"
                    );
                    break;
                }
            }
        }
    }
});

/// Decodes one frame body and checks what came out.
fn check_envelope(body: &[u8]) {
    let Ok(msg) = decode_envelope(body) else {
        return;
    };
    let heads = |heads: &Option<wire::Heads>| heads.as_ref().map_or(0, |heads| heads.record_seqs.len());
    let within = |signed: &wire::Signed| signed.encoded_len() <= MAX_SIGNED_LEN;
    match &msg {
        Msg::Update(update) => {
            let lists = [
                &update.roster_path,
                &update.records,
                &update.freshness,
                &update.crls,
            ];
            assert!(lists.iter().map(|list| list.len()).sum::<usize>() <= MAX_UPDATE_OBJECTS);
            assert!(lists.into_iter().flatten().all(within));
            let online = update
                .presence
                .as_ref()
                .map_or(0, |presence| presence.online.len());
            assert!(online <= MAX_ONLINE);
        }
        Msg::Hello(hello) => assert!(heads(&hello.heads) <= MAX_RECORD_HEADS),
        Msg::Challenge(challenge) => assert!(heads(&challenge.heads) <= MAX_RECORD_HEADS),
        Msg::Enrol(enrol) => assert!(enrol.redemption.iter().chain(&enrol.record).all(within)),
        Msg::PublishRecord(publish) => assert!(publish.record.iter().all(within)),
        Msg::SubmitRoster(submit) => assert!(submit.roster.iter().all(within)),
        Msg::SubmitCrl(submit) => assert!(submit.crl.iter().all(within)),
        Msg::Conflict(conflict) => assert!(conflict.roster.iter().all(within)),
        Msg::Auth(_)
        | Msg::Ack(_)
        | Msg::Ping(_)
        | Msg::Pong(_)
        | Msg::Notice(_)
        | Msg::Init(_)
        | Msg::ControlListener(_) => {}
    }
    let mut out = Vec::new();
    match frame::encode(&Envelope::from(msg.clone()), &mut out) {
        Ok(()) => {
            let again = out.get(FRAME_HEADER_LEN..).expect("a frame has a header");
            assert_eq!(decode_envelope(again), Ok(msg));
        }
        // The packed list is a byte longer, and one more if that moves the length of the `Update` to a
        // longer prefix. Nothing else grows, and the object count was checked on the way in.
        Err(error) => assert!(
            matches!(error, FrameError::TooLong { .. }) && body.len() + 2 > MAX_FRAME_LEN,
            "{error:?} for a body of {} bytes",
            body.len()
        ),
    }
}
