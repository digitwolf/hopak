//! Bounded framing, round-trips, length limits, and backwards compatibility of the UDP port defense messages
//! on `/run/hopak/agent.sock` (`local.proto`, `designs/udp-port-defense-firewall.md` section 3.3).
#![expect(clippy::panic_in_result_fn, reason = "workspace member integration test")]

use hopak_proto::FrameError;
use hopak_proto::frame::{FRAME_HEADER_LEN, FrameDecoder, MAX_FRAME_LEN};
use hopak_proto::wire::local_reply::Reply;
use hopak_proto::wire::local_request::Req;
use hopak_proto::wire::{self, LocalReply, LocalRequest, MAX_DEFENSE_BANS_PAGE};
use proptest::collection::vec;
use proptest::prelude::*;
use prost::Message;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Encodes any local socket protobuf message as a bounded 4-byte big-endian length-prefixed frame.
fn encode_local_frame<M: Message>(message: &M) -> Result<Vec<u8>, FrameError> {
    let len = message.encoded_len();
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLong { len });
    }
    let prefix = u32::try_from(len)
        .map_err(|_overflow| FrameError::TooLong { len })?
        .to_be_bytes();
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN.saturating_add(len));
    out.extend_from_slice(&prefix);
    message
        .encode(&mut out)
        .map_err(|_err| FrameError::TooLong { len })?;
    Ok(out)
}

/// Feeds a framed byte slice through [`FrameDecoder`] in `chunk_size` pieces and returns the single body.
fn decode_single_frame(stream: &[u8], chunk_size: usize) -> Result<Vec<u8>, FrameError> {
    let mut decoder = FrameDecoder::new();
    let mut frames = Vec::new();
    for chunk in stream.chunks(chunk_size.max(1)) {
        let mut input = chunk;
        while let Some(frame) = decoder.next_frame(&mut input)? {
            frames.push(frame);
        }
        assert_eq!(input, &[] as &[u8], "decoder must consume every chunk byte");
    }
    assert!(decoder.is_idle(), "stream ended cleanly between frames");
    assert_eq!(frames.len(), 1, "expected exactly one frame");
    Ok(frames.remove(0))
}

#[test]
fn all_defense_requests_and_replies_round_trip_through_frame_decoder() -> TestResult {
    let requests = [
        LocalRequest::from(Req::DefenseStatus(wire::DefenseStatus {})),
        LocalRequest::from(Req::DefenseBans(wire::DefenseBans { limit: 64 })),
        LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
            target: String::from("203.0.113.42"),
            ttl_s: 600,
        })),
        LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
            target: String::from("2001:db8:cafe:1::/64"),
            ttl_s: 86_400,
        })),
        LocalRequest::from(Req::DefenseUnban(wire::DefenseUnban {
            target: String::from("198.51.100.77"),
        })),
    ];
    for request in &requests {
        let framed = encode_local_frame(request)?;
        for chunk_size in [1, 3, framed.len()] {
            let body = decode_single_frame(&framed, chunk_size)?;
            let decoded = LocalRequest::decode(body.as_slice())?;
            assert_eq!(&decoded, request);
        }
    }

    let replies = [
        LocalReply::from(Reply::DefenseStatus(wire::DefenseStatusReply {
            json: String::from(
                r#"{"mode":"enforce","flood_ports":[51821],"active_bans_v4":2,"dropped_total":1234}"#,
            ),
        })),
        LocalReply::from(Reply::DefenseBans(wire::DefenseBansReply {
            bans: vec![
                wire::DefenseBanEntry {
                    key: String::from("203.0.113.42"),
                    origin: String::from("quinn_crypto"),
                    remaining_s: 58,
                    strikes: 1,
                    hits: 420,
                    scope: String::from("v4"),
                },
                wire::DefenseBanEntry {
                    key: String::from("2001:db8:cafe:1::/64"),
                    origin: String::from("kernel_meter"),
                    remaining_s: 1795,
                    strikes: 3,
                    hits: 99_001,
                    scope: String::from("v6_net"),
                },
            ],
            total: 2,
        })),
        LocalReply::from(Reply::DefenseBan(wire::DefenseBanReply {
            target: String::from("203.0.113.42"),
            ttl_s: 600,
        })),
        LocalReply::from(Reply::DefenseUnban(wire::DefenseUnbanReply {
            target: String::from("203.0.113.42"),
            removed: true,
        })),
    ];
    for reply in &replies {
        let framed = encode_local_frame(reply)?;
        for chunk_size in [1, 5, framed.len()] {
            let body = decode_single_frame(&framed, chunk_size)?;
            let decoded = LocalReply::decode(body.as_slice())?;
            assert_eq!(&decoded, reply);
        }
    }
    Ok(())
}

#[test]
fn empty_and_default_defense_messages_round_trip() -> TestResult {
    // A zero-length frame body decodes to an empty request/reply with no oneof arm set.
    let zero_frame = [0_u8, 0, 0, 0];
    let body = decode_single_frame(&zero_frame, 1)?;
    assert_eq!(LocalRequest::decode(body.as_slice())?, LocalRequest { req: None });
    assert_eq!(LocalReply::decode(body.as_slice())?, LocalReply { reply: None });

    let empty_requests = [
        LocalRequest::from(Req::DefenseStatus(wire::DefenseStatus {})),
        LocalRequest::from(Req::DefenseBans(wire::DefenseBans { limit: 0 })),
        LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
            target: String::new(),
            ttl_s: 0,
        })),
        LocalRequest::from(Req::DefenseUnban(wire::DefenseUnban {
            target: String::new(),
        })),
    ];
    for request in &empty_requests {
        let framed = encode_local_frame(request)?;
        let body = decode_single_frame(&framed, 2)?;
        assert_eq!(&LocalRequest::decode(body.as_slice())?, request);
    }

    let empty_replies = [
        LocalReply::from(Reply::DefenseStatus(wire::DefenseStatusReply {
            json: String::new(),
        })),
        LocalReply::from(Reply::DefenseBans(wire::DefenseBansReply {
            bans: Vec::new(),
            total: 0,
        })),
        LocalReply::from(Reply::DefenseBan(wire::DefenseBanReply {
            target: String::new(),
            ttl_s: 0,
        })),
        LocalReply::from(Reply::DefenseUnban(wire::DefenseUnbanReply {
            target: String::new(),
            removed: false,
        })),
    ];
    for reply in &empty_replies {
        let framed = encode_local_frame(reply)?;
        let body = decode_single_frame(&framed, 2)?;
        assert_eq!(&LocalReply::decode(body.as_slice())?, reply);
    }
    Ok(())
}

#[test]
fn max_page_bans_reply_fits_comfortably_within_frame_limit() -> TestResult {
    // Build a full 256-entry page with worst-case IPv6 /64 targets, longest origin, and max integer values.
    let bans: Vec<wire::DefenseBanEntry> = (0..MAX_DEFENSE_BANS_PAGE)
        .map(|index| wire::DefenseBanEntry {
            key: format!("2001:db8:{index:04x}:ffff::/64"),
            origin: String::from("engine_userspace"),
            remaining_s: u64::MAX,
            strikes: u32::MAX,
            hits: u64::MAX,
            scope: String::from("v6_net"),
        })
        .collect();
    let reply = LocalReply::from(Reply::DefenseBans(wire::DefenseBansReply { bans, total: 4096 }));
    let encoded_len = reply.encoded_len();
    assert!(
        encoded_len <= MAX_FRAME_LEN,
        "256-entry page ({encoded_len} B) must fit inside MAX_FRAME_LEN ({MAX_FRAME_LEN} B)"
    );
    let framed = encode_local_frame(&reply)?;
    let body = decode_single_frame(&framed, 4096)?;
    let decoded = LocalReply::decode(body.as_slice())?;
    assert_eq!(decoded, reply);
    Ok(())
}

#[test]
fn defense_status_reply_at_exact_frame_limit_succeeds_and_one_byte_over_fails() -> TestResult {
    // Compute the exact protobuf wrapper overhead for `LocalReply::DefenseStatus` around a large JSON string.
    let probe = LocalReply::from(Reply::DefenseStatus(wire::DefenseStatusReply {
        json: "x".repeat(MAX_FRAME_LEN - 64),
    }));
    let overhead = probe.encoded_len() - (MAX_FRAME_LEN - 64);

    let at_limit = LocalReply::from(Reply::DefenseStatus(wire::DefenseStatusReply {
        json: "a".repeat(MAX_FRAME_LEN - overhead),
    }));
    assert_eq!(at_limit.encoded_len(), MAX_FRAME_LEN);
    let framed = encode_local_frame(&at_limit)?;
    let body = decode_single_frame(&framed, 16_384)?;
    assert_eq!(LocalReply::decode(body.as_slice())?, at_limit);

    let over_limit = LocalReply::from(Reply::DefenseStatus(wire::DefenseStatusReply {
        json: "a".repeat(MAX_FRAME_LEN - overhead + 1),
    }));
    assert_eq!(over_limit.encoded_len(), MAX_FRAME_LEN + 1);
    assert_eq!(
        encode_local_frame(&over_limit),
        Err(FrameError::TooLong {
            len: MAX_FRAME_LEN + 1
        })
    );

    // Feed a raw 4-byte length prefix announcing MAX_FRAME_LEN + 1 directly into FrameDecoder.
    let prefix = u32::try_from(MAX_FRAME_LEN + 1)?.to_be_bytes();
    let mut decoder = FrameDecoder::new();
    let mut input = &prefix[..];
    assert_eq!(
        decoder.next_frame(&mut input),
        Err(FrameError::TooLong {
            len: MAX_FRAME_LEN + 1
        })
    );
    Ok(())
}

#[test]
fn defense_ban_request_respects_frame_limit_and_u64_max_ttl() -> TestResult {
    let probe = LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
        target: "x".repeat(MAX_FRAME_LEN - 64),
        ttl_s: u64::MAX,
    }));
    let overhead = probe.encoded_len() - (MAX_FRAME_LEN - 64);

    let at_limit = LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
        target: "2".repeat(MAX_FRAME_LEN - overhead),
        ttl_s: u64::MAX,
    }));
    assert_eq!(at_limit.encoded_len(), MAX_FRAME_LEN);
    let framed = encode_local_frame(&at_limit)?;
    let body = decode_single_frame(&framed, 8192)?;
    assert_eq!(LocalRequest::decode(body.as_slice())?, at_limit);

    let over_limit = LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
        target: "2".repeat(MAX_FRAME_LEN - overhead + 1),
        ttl_s: u64::MAX,
    }));
    assert_eq!(
        encode_local_frame(&over_limit),
        Err(FrameError::TooLong {
            len: MAX_FRAME_LEN + 1
        })
    );
    Ok(())
}

#[test]
fn existing_local_frames_remain_byte_for_byte_backwards_compatible() -> TestResult {
    // Hardcoded raw wire bytes produced under the pre-defense schema (tags 1..=8) must decode identically.
    let cases_req: [(&[u8], LocalRequest); 4] = [
        // Field 2 (`LocalFetch {}`): key 0x12, length 0.
        (&[0x12, 0x00], LocalRequest::from(Req::Fetch(wire::LocalFetch {}))),
        // Field 5 (`LocalStatus {}`): key 0x2A, length 0.
        (
            &[0x2A, 0x00],
            LocalRequest::from(Req::Status(wire::LocalStatus {})),
        ),
        // Field 6 (`LocalJoin { token: "hpk1.test" }`): key 0x32, len 11, field 1 key 0x0A, len 9.
        (
            b"\x32\x0B\x0A\x09hpk1.test",
            LocalRequest::from(Req::Join(wire::LocalJoin {
                token: String::from("hpk1.test"),
            })),
        ),
        // Field 8 (`SpokePending { wg_pub: [7; 4], cancel: true }`): key 0x42, len 8.
        (
            &[0x42, 0x08, 0x0A, 0x04, 7, 7, 7, 7, 0x10, 0x01],
            LocalRequest::from(Req::SpokePending(wire::SpokePending {
                wg_pub: vec![7; 4],
                cancel: true,
            })),
        ),
    ];
    for (raw, expected) in cases_req {
        assert_eq!(LocalRequest::decode(raw)?, expected);
        assert_eq!(expected.encode_to_vec(), raw);
    }

    let cases_reply: [(&[u8], LocalReply); 3] = [
        // Field 3 (`Ack { roster_serial: 42 }`): key 0x1A, len 2, field 1 varint 42.
        (
            &[0x1A, 0x02, 0x08, 42],
            LocalReply::from(Reply::Ack(wire::Ack {
                stored: Some(wire::ack::Stored::RosterSerial(42)),
            })),
        ),
        // Field 4 (`Notice { code: 1, retry_after_s: 5, text: "busy" }`): key 0x22, len 10.
        (
            b"\x22\x0A\x08\x01\x10\x05\x1A\x04busy",
            LocalReply::from(Reply::Notice(wire::Notice {
                code: 1,
                retry_after_s: 5,
                text: String::from("busy"),
            })),
        ),
        // Field 5 (`LocalStatusReply { json: "{}" }`): key 0x2A, len 4.
        (
            b"\x2A\x04\x0A\x02{}",
            LocalReply::from(Reply::Status(wire::LocalStatusReply {
                json: String::from("{}"),
            })),
        ),
    ];
    for (raw, expected) in cases_reply {
        assert_eq!(LocalReply::decode(raw)?, expected);
        assert_eq!(expected.encode_to_vec(), raw);
    }
    Ok(())
}

#[test]
fn unknown_future_oneof_tags_and_trailing_fields_are_skipped_gracefully() -> TestResult {
    // Field 99 (key `(99 << 3) | 2 = 794` -> `[0x9A, 0x06]`, wire type 2) is unknown to this version and
    // must decode to `None`, not an error.
    let unknown_oneof = [0x9A_u8, 0x06, 0x02, 0x08, 0x01];
    assert_eq!(
        LocalRequest::decode(unknown_oneof.as_slice())?,
        LocalRequest { req: None }
    );
    assert_eq!(
        LocalReply::decode(unknown_oneof.as_slice())?,
        LocalReply { reply: None }
    );

    // An unknown field 99 inside `DefenseBan` (tag 11, key 0x5A) is ignored while known fields survive.
    // Field 99 varint: key = (99 << 3) | 0 = 792 -> varint [0x98, 0x06], value 7.
    let inner = [&[0x0A, 0x0C][..], b"203.0.113.10", &[0x10, 60, 0x98, 0x06, 0x07]].concat();
    let len = u8::try_from(inner.len())?;
    let wrapped = [&[0x5A, len][..], inner.as_slice()].concat();
    assert_eq!(
        LocalRequest::decode(wrapped.as_slice())?,
        LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
            target: String::from("203.0.113.10"),
            ttl_s: 60,
        }))
    );

    // Truncated length-delimited payloads inside defense tags 9..=12 must fail with DecodeError.
    for tag in [0x4A_u8, 0x52, 0x5A, 0x62] {
        let truncated = [tag, 0x10, 0x0A, 0x01, b'a'];
        if let Ok(decoded) = LocalRequest::decode(truncated.as_slice()) {
            return Err(format!("truncated request tag {tag:#04X} decoded to {decoded:?}").into());
        }
        if let Ok(decoded) = LocalReply::decode(truncated.as_slice()) {
            return Err(format!("truncated reply tag {tag:#04X} decoded to {decoded:?}").into());
        }
    }
    Ok(())
}

/// Strategy generating a valid [`wire::DefenseBanEntry`].
fn ban_entry_strategy() -> impl Strategy<Value = wire::DefenseBanEntry> {
    (
        prop_oneof![
            (1_u8..=254).prop_map(|last| format!("203.0.113.{last}")),
            (1_u16..=0xFFFE).prop_map(|host| format!("2001:db8::{host:x}")),
            (1_u16..=0xFFFE).prop_map(|net| format!("2001:db8:{net:x}::/64")),
        ],
        prop_oneof![
            Just(String::from("quinn_crypto")),
            Just(String::from("kernel_meter")),
            Just(String::from("engine_userspace")),
            Just(String::from("manual")),
        ],
        any::<u64>(),
        any::<u32>(),
        any::<u64>(),
        prop_oneof![
            Just(String::from("v4")),
            Just(String::from("v6")),
            Just(String::from("v6_net")),
        ],
    )
        .prop_map(
            |(key, origin, remaining_s, strikes, hits, scope)| wire::DefenseBanEntry {
                key,
                origin,
                remaining_s,
                strikes,
                hits,
                scope,
            },
        )
}

proptest! {
    #[test]
    fn defense_requests_round_trip_under_arbitrary_chunking(
        limit in any::<u32>(),
        target in "[0-9a-fA-F:./]{0,64}",
        ttl_s in any::<u64>(),
        chunk_size in 1_usize..=64,
    ) {
        let cases = [
            LocalRequest::from(Req::DefenseStatus(wire::DefenseStatus {})),
            LocalRequest::from(Req::DefenseBans(wire::DefenseBans { limit })),
            LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
                target: target.clone(),
                ttl_s,
            })),
            LocalRequest::from(Req::DefenseUnban(wire::DefenseUnban { target })),
        ];
        for request in &cases {
            let framed = encode_local_frame(request).expect("small request fits");
            let body = decode_single_frame(&framed, chunk_size).expect("valid frame");
            let decoded = LocalRequest::decode(body.as_slice()).expect("valid protobuf");
            prop_assert_eq!(&decoded, request);
        }
    }

    #[test]
    fn defense_bans_reply_pages_round_trip_bounded(
        bans in vec(ban_entry_strategy(), 0..=MAX_DEFENSE_BANS_PAGE),
        extra_total in 0_u32..1000,
        chunk_size in 1_usize..=512,
    ) {
        let total = u32::try_from(bans.len())
            .expect("page fits u32")
            .saturating_add(extra_total);
        let reply = LocalReply::from(Reply::DefenseBans(wire::DefenseBansReply { bans, total }));
        prop_assert!(reply.encoded_len() <= MAX_FRAME_LEN);
        let framed = encode_local_frame(&reply).expect("page fits MAX_FRAME_LEN");
        let body = decode_single_frame(&framed, chunk_size).expect("valid frame");
        let decoded = LocalReply::decode(body.as_slice()).expect("valid protobuf");
        prop_assert_eq!(decoded, reply);
    }

    #[test]
    fn defense_ban_and_unban_replies_round_trip(
        target in "[0-9a-fA-F:./]{0,64}",
        ttl_s in any::<u64>(),
        removed in any::<bool>(),
        chunk_size in 1_usize..=64,
    ) {
        let replies = [
            LocalReply::from(Reply::DefenseBan(wire::DefenseBanReply {
                target: target.clone(),
                ttl_s,
            })),
            LocalReply::from(Reply::DefenseUnban(wire::DefenseUnbanReply {
                target,
                removed,
            })),
        ];
        for reply in &replies {
            let framed = encode_local_frame(reply).expect("small reply fits");
            let body = decode_single_frame(&framed, chunk_size).expect("valid frame");
            let decoded = LocalReply::decode(body.as_slice()).expect("valid protobuf");
            prop_assert_eq!(&decoded, reply);
        }
    }
}
