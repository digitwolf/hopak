//! The in-band datagram codec (DESIGN.md sections 6.3 and 13.4): byte-exact vectors, round trips, hostile
//! datagrams, the header rules, the 512-byte limit and the field rules.
#![expect(
    clippy::expect_used,
    clippy::panic_in_result_fn,
    reason = "workspace member integration test"
)]

mod common;

use std::net::SocketAddr;

use hopak_proto::inband::{self, HEADER_LEN, MAX_CANDIDATES, MAX_DATAGRAM_LEN, PORT, VERSION};
use hopak_proto::{
    Candidate, CandidateClass, InBand, InBandError, InBandType, RosterHash, Serial, WallTime, wire,
};
use proptest::prelude::*;
use prost::Message;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The datagram of a message.
fn datagram(message: &InBand) -> Vec<u8> {
    let mut out = Vec::new();
    inband::encode(message, &mut out).expect("a message that encodes");
    out
}

/// A datagram with the given type byte and protobuf body.
fn raw(kind: u8, body: &impl Message) -> Vec<u8> {
    let mut out = vec![VERSION, kind, 0, 0];
    out.extend_from_slice(&body.encode_to_vec());
    out
}

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("a test address")
}

/// `count` candidates in the documentation range.
fn candidates(count: usize) -> Vec<Candidate> {
    let one = |index| Candidate {
        class: CandidateClass::Global,
        addr: SocketAddr::from(([0x2001, 0xDB8, 0, 0, 0, 0, 0, index], 51_821)),
    };
    (1..=u16::try_from(count).expect("a small count"))
        .map(one)
        .collect()
}

/// The number of candidates a message lists.
fn listed(message: &InBand) -> usize {
    match message {
        InBand::PathOffer { candidates, .. } | InBand::PathAnswer { candidates, .. } => candidates.len(),
        InBand::Probe { .. }
        | InBand::ProbeAck { .. }
        | InBand::Head { .. }
        | InBand::Commit { .. }
        | InBand::CommitAck { .. } => 0,
    }
}

#[test]
fn the_constants_are_those_of_the_design() {
    assert_eq!(
        (PORT, VERSION, HEADER_LEN, MAX_DATAGRAM_LEN, MAX_CANDIDATES),
        (8766, 1, 4, 512, 8)
    );
}

#[test]
fn a_probe_is_the_header_and_three_fields() -> TestResult {
    // The body bytes are those `protoc --encode` (libprotoc 36.1) writes for the same message.
    let probe = InBand::Probe {
        txid: 0x0102_0304_0506_0708,
        round: 0x1112_1314_1516_1718,
        step: 2,
    };
    let expected = [
        1, 1, 0, 0, // version 1, type 1, reserved
        0x09, 8, 7, 6, 5, 4, 3, 2, 1, // field 1, fixed64, little-endian
        0x11, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, // field 2, fixed64
        0x18, 2, // field 3, varint
    ];
    assert_eq!(datagram(&probe), expected);
    assert_eq!(inband::decode(&expected)?, probe);
    Ok(())
}

#[test]
fn a_step_0_probe_is_the_bare_header_and_its_txid() -> TestResult {
    let probe = InBand::Probe {
        txid: 5,
        round: 0,
        step: 0,
    };
    assert_eq!(datagram(&probe), [1, 1, 0, 0, 0x09, 5, 0, 0, 0, 0, 0, 0, 0]);
    // Every field at its default: the body is empty, and the header alone is a valid datagram.
    assert_eq!(
        inband::decode(&[1, 1, 0, 0])?,
        InBand::Probe {
            txid: 0,
            round: 0,
            step: 0
        }
    );
    Ok(())
}

#[test]
fn a_probe_ack_carries_the_observed_endpoint_unmapped() -> TestResult {
    // The body bytes are those `protoc --encode` (libprotoc 36.1) writes for the same message.
    let ack = InBand::ProbeAck {
        txid: 1,
        observed: Some(addr("198.51.100.7:40000")),
    };
    let expected = [
        1, 2, 0, 0, // version 1, type 2
        0x09, 1, 0, 0, 0, 0, 0, 0, 0, // txid
        0x12, 4, 198, 51, 100, 7, // observed_ip, 4 bytes
        0x18, 0xC0, 0xB8, 0x02, // observed_port 40000
    ];
    assert_eq!(datagram(&ack), expected);
    assert_eq!(inband::decode(&expected)?, ack);

    let wide = InBand::ProbeAck {
        txid: 1,
        observed: Some(addr("[2001:db8::7]:51821")),
    };
    let bytes = datagram(&wide);
    assert_eq!(bytes.len(), HEADER_LEN + 9 + 18 + 4);
    assert_eq!(inband::decode(&bytes)?, wide);
    Ok(())
}

#[test]
fn a_probe_ack_without_an_observed_endpoint_has_neither_field() -> TestResult {
    let ack = InBand::ProbeAck {
        txid: 1,
        observed: None,
    };
    assert_eq!(datagram(&ack), [1, 2, 0, 0, 0x09, 1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(inband::decode(&datagram(&ack))?, ack);
    // A port without an address is no endpoint.
    let orphan = wire::ProbeAck {
        txid: 1,
        observed_ip: Vec::new(),
        observed_port: 51_821,
    };
    assert_eq!(
        inband::decode(&raw(2, &orphan)),
        Err(InBandError::AddressLength { got: 0 })
    );
    Ok(())
}

#[test]
fn a_head_carries_serial_hash_and_freshness_time() -> TestResult {
    let head = InBand::Head {
        serial: Serial::from(300),
        roster_hash: RosterHash::from_bytes([0xAB; 32]),
        fresh_time: WallTime::from(1),
        crl_number: hopak_proto::CrlNumber::from(0),
    };
    let bytes = datagram(&head);
    assert_eq!(&bytes[..9], [1, 5, 0, 0, 0x08, 0xAC, 0x02, 0x12, 32]);
    assert_eq!(&bytes[9..41], [0xAB; 32]);
    assert_eq!(&bytes[41..], [0x18, 1]);
    assert_eq!(inband::decode(&bytes)?, head);
    Ok(())
}

#[test]
fn commit_and_commit_ack_differ_only_in_the_type_byte() -> TestResult {
    assert_eq!(
        datagram(&InBand::Commit { txid: 9 }),
        [1, 6, 0, 0, 0x09, 9, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        datagram(&InBand::CommitAck { txid: 9 }),
        [1, 7, 0, 0, 0x09, 9, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        inband::decode(&[1, 7, 0, 0, 0x09, 9, 0, 0, 0, 0, 0, 0, 0])?,
        InBand::CommitAck { txid: 9 }
    );
    Ok(())
}

#[test]
fn every_message_names_its_type_byte() {
    let hash = RosterHash::from_bytes([0; 32]);
    let messages = [
        InBand::Probe {
            txid: 0,
            round: 0,
            step: 0,
        },
        InBand::ProbeAck {
            txid: 0,
            observed: None,
        },
        InBand::PathOffer {
            offer_id: 0,
            epoch: 0,
            candidates: Vec::new(),
        },
        InBand::PathAnswer {
            offer_id: 0,
            epoch: 0,
            candidates: Vec::new(),
            declined: true,
        },
        InBand::Head {
            serial: Serial::from(0),
            roster_hash: hash,
            fresh_time: WallTime::from(0),
            crl_number: hopak_proto::CrlNumber::from(0),
        },
        InBand::Commit { txid: 0 },
        InBand::CommitAck { txid: 0 },
    ];
    for (message, number) in messages.iter().zip(1_u8..) {
        assert_eq!(message.kind().number(), number);
        assert_eq!(datagram(message)[1], number);
    }
}

#[test]
fn a_datagram_shorter_than_its_header_is_truncated() {
    for got in 0..HEADER_LEN {
        assert_eq!(
            inband::decode(&[1, 1, 0, 0][..got]),
            Err(InBandError::Truncated { got })
        );
    }
    assert_eq!(
        InBandError::Truncated { got: 3 }.to_string(),
        "datagram is 3 bytes long, shorter than its 4-byte header"
    );
}

#[test]
fn another_version_is_rejected_before_anything_else_is_read() {
    assert_eq!(
        inband::decode(&[0, 1, 0, 0]),
        Err(InBandError::Version { got: 0 })
    );
    assert_eq!(
        inband::decode(&[2, 1, 0, 0]),
        Err(InBandError::Version { got: 2 })
    );
    // The other header bytes mean nothing in a version this code does not speak.
    assert_eq!(
        inband::decode(&[2, 99, 7, 7, 0xFF]),
        Err(InBandError::Version { got: 2 })
    );
    assert_eq!(
        InBandError::Version { got: 2 }.to_string(),
        "unknown in-band version 2"
    );
}

#[test]
fn a_reserved_byte_that_is_not_zero_is_rejected() {
    assert_eq!(inband::decode(&[1, 1, 1, 0]), Err(InBandError::Reserved));
    assert_eq!(inband::decode(&[1, 1, 0, 1]), Err(InBandError::Reserved));
    assert_eq!(inband::decode(&[1, 1, 0, 0x80]), Err(InBandError::Reserved));
}

#[test]
fn an_unknown_type_is_an_error_and_never_a_default() {
    for got in [0, 8, 9, 0x7F, 0xFF] {
        assert_eq!(
            inband::decode(&[1, got, 0, 0]),
            Err(InBandError::UnknownType { got })
        );
    }
    assert_eq!(
        InBandError::UnknownType { got: 8 }.to_string(),
        "unknown in-band message type 0x08"
    );
}

#[test]
fn a_body_that_is_not_the_types_message_is_rejected() {
    // A fixed64 field with three bytes of value.
    let error = inband::decode(&[1, 6, 0, 0, 0x09, 1, 2, 3]).unwrap_err();
    assert_eq!(
        error,
        InBandError::Body {
            kind: InBandType::Commit
        }
    );
    assert_eq!(error.to_string(), "Commit body is not a valid message");
    // Field 1 of a probe with the wire type of a varint.
    assert_eq!(
        inband::decode(&[1, 1, 0, 0, 0x08, 1]),
        Err(InBandError::Body {
            kind: InBandType::Probe
        })
    );
}

#[test]
fn a_datagram_is_accepted_at_512_bytes_and_refused_one_byte_past_it() -> TestResult {
    // A commit, then field 15 as bytes this version does not know, which fill the datagram to the limit.
    let mut at_limit = datagram(&InBand::Commit { txid: 9 });
    let filler = MAX_DATAGRAM_LEN - at_limit.len() - 3;
    at_limit.extend_from_slice(&[0x7A]);
    prost::encoding::encode_varint(u64::try_from(filler)?, &mut at_limit);
    at_limit.resize(MAX_DATAGRAM_LEN, 0xEE);
    assert_eq!(at_limit.len(), 512);
    assert_eq!(inband::decode(&at_limit)?, InBand::Commit { txid: 9 });

    // One byte more, valid or not, is too long.
    let mut past_limit = datagram(&InBand::Commit { txid: 9 });
    past_limit.extend_from_slice(&[0x7A]);
    prost::encoding::encode_varint(u64::try_from(filler + 1)?, &mut past_limit);
    past_limit.resize(MAX_DATAGRAM_LEN + 1, 0xEE);
    assert_eq!(
        inband::decode(&past_limit),
        Err(InBandError::TooLong { len: 513 })
    );
    assert_eq!(
        InBandError::TooLong { len: 513 }.to_string(),
        "datagram is 513 bytes long, the limit is 512"
    );
    // The length is judged before the header.
    assert_eq!(
        inband::decode(&[0xFF; 513]),
        Err(InBandError::TooLong { len: 513 })
    );
    assert_eq!(
        inband::decode(&[0xFF; 512]),
        Err(InBandError::Version { got: 0xFF })
    );
    Ok(())
}

#[test]
fn the_largest_message_that_encodes_is_far_below_the_limit() {
    let widest = Candidate {
        class: CandidateClass::Reflexive,
        addr: addr("[2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]:65535"),
    };
    let answer = InBand::PathAnswer {
        offer_id: u64::MAX,
        epoch: u64::MAX,
        candidates: vec![widest; MAX_CANDIDATES],
        declined: true,
    };
    let bytes = datagram(&answer);
    assert_eq!(bytes.len(), 234);
    assert_eq!(inband::decode(&bytes), Ok(answer));
}

#[test]
fn an_offer_lists_at_most_eight_candidates() -> TestResult {
    let at_limit = InBand::PathOffer {
        offer_id: 1,
        epoch: 2,
        candidates: candidates(MAX_CANDIDATES),
    };
    assert_eq!(inband::decode(&datagram(&at_limit))?, at_limit);

    let error = InBandError::TooManyCandidates { got: 9 };
    let mut out = vec![1, 2, 3];
    let past_limit = InBand::PathOffer {
        offer_id: 1,
        epoch: 2,
        candidates: candidates(9),
    };
    assert_eq!(inband::encode(&past_limit, &mut out), Err(error));
    assert_eq!(out, [0_u8; 0], "a refused message leaves no partial datagram");
    let answer = InBand::PathAnswer {
        offer_id: 1,
        epoch: 2,
        candidates: candidates(9),
        declined: false,
    };
    assert_eq!(inband::encode(&answer, &mut out), Err(error));

    // The same nine candidates from a peer.
    let one = wire::Candidate {
        class: 4,
        ip: vec![192, 0, 2, 1],
        port: 51_821,
    };
    let offer = wire::PathOffer {
        offer_id: 1,
        epoch: 2,
        candidates: vec![one.clone(); 9],
    };
    assert_eq!(inband::decode(&raw(3, &offer)), Err(error));
    let answer = wire::PathAnswer {
        offer_id: 1,
        epoch: 2,
        candidates: vec![one; 9],
        declined: false,
    };
    assert_eq!(inband::decode(&raw(4, &answer)), Err(error));
    assert_eq!(error.to_string(), "9 candidates, the limit is 8");
    Ok(())
}

#[test]
fn a_candidate_of_an_unknown_class_rejects_the_whole_offer() {
    let known = wire::Candidate {
        class: 2,
        ip: vec![192, 0, 2, 1],
        port: 51_821,
    };
    for class in [0, 6, 255, u32::MAX] {
        let unknown = wire::Candidate {
            class,
            ..known.clone()
        };
        let offer = wire::PathOffer {
            offer_id: 1,
            epoch: 2,
            candidates: vec![known.clone(), unknown],
        };
        assert_eq!(
            inband::decode(&raw(3, &offer)),
            Err(InBandError::CandidateClass { got: class })
        );
    }
    assert_eq!(
        InBandError::CandidateClass { got: 6 }.to_string(),
        "unknown candidate class 6"
    );
}

#[test]
fn an_address_is_4_or_16_bytes_and_never_ipv4_mapped() {
    let offer_with = |ip: Vec<u8>, port| {
        let candidate = wire::Candidate { class: 2, ip, port };
        raw(
            3,
            &wire::PathOffer {
                offer_id: 1,
                epoch: 2,
                candidates: vec![candidate],
            },
        )
    };
    for got in [0, 1, 3, 5, 15, 17, 32] {
        assert_eq!(
            inband::decode(&offer_with(vec![1; got], 51_821)),
            Err(InBandError::AddressLength { got }),
            "{got} bytes"
        );
    }
    let _ok = inband::decode(&offer_with(vec![1; 4], 51_821)).unwrap();
    let _ok = inband::decode(&offer_with(vec![1; 16], 51_821)).unwrap();

    let mapped = "::ffff:192.0.2.1"
        .parse::<std::net::Ipv6Addr>()
        .expect("a test address");
    assert_eq!(
        inband::decode(&offer_with(mapped.octets().to_vec(), 51_821)),
        Err(InBandError::MappedAddress)
    );
    let ack = wire::ProbeAck {
        txid: 1,
        observed_ip: mapped.octets().to_vec(),
        observed_port: 51_821,
    };
    assert_eq!(inband::decode(&raw(2, &ack)), Err(InBandError::MappedAddress));

    // The encoder refuses what the decoder would reject.
    let candidate = Candidate {
        class: CandidateClass::Static,
        addr: SocketAddr::new(mapped.into(), 51_821),
    };
    let offer = InBand::PathOffer {
        offer_id: 1,
        epoch: 2,
        candidates: vec![candidate],
    };
    let mut out = vec![7; 20];
    assert_eq!(inband::encode(&offer, &mut out), Err(InBandError::MappedAddress));
    assert_eq!(out, [0_u8; 0]);
    let ack = InBand::ProbeAck {
        txid: 1,
        observed: Some(candidate.addr),
    };
    assert_eq!(inband::encode(&ack, &mut out), Err(InBandError::MappedAddress));
    assert_eq!(out, [0_u8; 0]);
}

#[test]
fn a_port_fits_16_bits() {
    let offer_with = |port| {
        let candidate = wire::Candidate {
            class: 2,
            ip: vec![192, 0, 2, 1],
            port,
        };
        raw(
            3,
            &wire::PathOffer {
                offer_id: 1,
                epoch: 2,
                candidates: vec![candidate],
            },
        )
    };
    let _ok = inband::decode(&offer_with(65_535)).unwrap();
    assert_eq!(
        inband::decode(&offer_with(65_536)),
        Err(InBandError::Port { got: 65_536 })
    );
    let ack = wire::ProbeAck {
        txid: 1,
        observed_ip: vec![192, 0, 2, 1],
        observed_port: u32::MAX,
    };
    assert_eq!(
        inband::decode(&raw(2, &ack)),
        Err(InBandError::Port { got: u32::MAX })
    );
    // Port 0 fits; dropping it is the sanitiser's rule, not the codec's.
    let _ok = inband::decode(&offer_with(0)).unwrap();
    assert_eq!(
        InBandError::Port { got: 65_536 }.to_string(),
        "port 65536 is above 65535"
    );
}

#[test]
fn a_roster_hash_is_32_bytes() {
    for got in [0, 31, 33] {
        let head = wire::Head {
            serial: 1,
            roster_hash: vec![0xAB; got],
            fresh_time: 0,
            crl_number: 0,
        };
        assert_eq!(
            inband::decode(&raw(5, &head)),
            Err(InBandError::HashLength { got })
        );
    }
    assert_eq!(
        InBandError::HashLength { got: 31 }.to_string(),
        "roster hash is 31 bytes long, expected 32"
    );
}

#[test]
fn an_unknown_field_in_a_body_is_skipped() -> TestResult {
    let mut bytes = datagram(&InBand::Probe {
        txid: 5,
        round: 6,
        step: 1,
    });
    bytes.extend_from_slice(&[0xA0, 0x06, 0x2A]);
    assert_eq!(
        inband::decode(&bytes)?,
        InBand::Probe {
            txid: 5,
            round: 6,
            step: 1
        }
    );
    Ok(())
}

#[test]
fn encoding_replaces_what_the_buffer_held() -> TestResult {
    let mut out = vec![0xEE; 300];
    inband::encode(&InBand::Commit { txid: 9 }, &mut out)?;
    assert_eq!(out, [1, 6, 0, 0, 0x09, 9, 0, 0, 0, 0, 0, 0, 0]);
    inband::encode(
        &InBand::Probe {
            txid: 0,
            round: 0,
            step: 0,
        },
        &mut out,
    )?;
    assert_eq!(out, [1, 1, 0, 0]);
    Ok(())
}

#[test]
fn a_decoded_address_has_no_flow_label_and_no_scope() -> TestResult {
    let scoped = SocketAddr::V6(std::net::SocketAddrV6::new("2001:db8::7".parse()?, 51_821, 9, 4));
    let offer = InBand::PathOffer {
        offer_id: 1,
        epoch: 2,
        candidates: vec![Candidate {
            class: CandidateClass::Global,
            addr: scoped,
        }],
    };
    let InBand::PathOffer { candidates, .. } = inband::decode(&datagram(&offer))? else {
        panic!("an offer was encoded");
    };
    assert_eq!(candidates[0].addr, addr("[2001:db8::7]:51821"));
    Ok(())
}

#[test]
fn the_fuzz_seeds_are_valid_datagrams() -> TestResult {
    let seeds: [(&[u8], InBandType); 4] = [
        (include_bytes!("../fuzz/corpus/inband/probe"), InBandType::Probe),
        (
            include_bytes!("../fuzz/corpus/inband/probe-ack"),
            InBandType::ProbeAck,
        ),
        (
            include_bytes!("../fuzz/corpus/inband/path-offer"),
            InBandType::PathOffer,
        ),
        (include_bytes!("../fuzz/corpus/inband/commit"), InBandType::Commit),
    ];
    for (seed, kind) in seeds {
        assert_eq!(inband::decode(seed)?.kind(), kind);
    }
    Ok(())
}

proptest! {
    #[test]
    fn a_message_survives_the_codec(message in common::in_band()) {
        let bytes = datagram(&message);
        prop_assert!(bytes.len() <= 234, "{}", bytes.len());
        prop_assert_eq!(&bytes[..HEADER_LEN], [VERSION, message.kind().number(), 0, 0]);
        prop_assert_eq!(inband::decode(&bytes), Ok(message));
    }

    #[test]
    fn any_bytes_decode_or_fail_without_a_panic(bytes in common::bytes(600)) {
        match inband::decode(&bytes) {
            Ok(message) => {
                prop_assert!((HEADER_LEN..=MAX_DATAGRAM_LEN).contains(&bytes.len()));
                prop_assert_eq!(bytes[..HEADER_LEN].to_vec(), vec![VERSION, message.kind().number(), 0, 0]);
                // What decoded is a message the codec can carry: it encodes, and decodes to itself.
                prop_assert_eq!(inband::decode(&datagram(&message)), Ok(message));
            }
            Err(InBandError::TooLong { len }) => prop_assert!(len == bytes.len() && len > MAX_DATAGRAM_LEN),
            Err(InBandError::Truncated { got }) => prop_assert!(got == bytes.len() && got < HEADER_LEN),
            Err(InBandError::Version { got }) => prop_assert!(got == bytes[0] && got != VERSION),
            Err(InBandError::Reserved) => prop_assert!(bytes[2] != 0 || bytes[3] != 0),
            Err(InBandError::UnknownType { got }) => prop_assert!(got == bytes[1] && !(1..=7).contains(&got)),
            Err(InBandError::Body { kind }) => prop_assert_eq!(kind.number(), bytes[1]),
            Err(InBandError::TooManyCandidates { got }) => prop_assert!(got > MAX_CANDIDATES),
            Err(InBandError::AddressLength { got }) => prop_assert!(got != 4 && got != 16),
            Err(InBandError::Port { got }) => prop_assert!(got > 65_535),
            Err(InBandError::CandidateClass { got }) => prop_assert!(!(1..=5).contains(&got)),
            Err(InBandError::HashLength { got }) => prop_assert_ne!(got, 32),
            Err(InBandError::MappedAddress) => {}
        }
    }

    #[test]
    fn any_body_under_a_valid_header_decodes_or_fails_without_a_panic(
        kind in 1_u8..=7,
        body in common::bytes(520),
    ) {
        let mut bytes = vec![VERSION, kind, 0, 0];
        bytes.extend_from_slice(&body);
        match inband::decode(&bytes) {
            Ok(message) => {
                prop_assert_eq!(message.kind().number(), kind);
                prop_assert!(listed(&message) <= MAX_CANDIDATES, "{message:?}");
            }
            Err(InBandError::TooLong { len }) => prop_assert!(len > MAX_DATAGRAM_LEN),
            Err(_) => prop_assert!(bytes.len() <= MAX_DATAGRAM_LEN),
        }
    }

    #[test]
    fn a_damaged_datagram_decodes_or_fails_without_a_panic(
        message in common::in_band(),
        at in any::<proptest::sample::Index>(),
        value in any::<u8>(),
        cut in any::<proptest::sample::Index>(),
    ) {
        let mut bytes = datagram(&message);
        let at = at.index(bytes.len());
        bytes[at] = value;
        bytes.truncate(cut.index(bytes.len()) + 1);
        if let Ok(decoded) = inband::decode(&bytes) {
            prop_assert_eq!(inband::decode(&datagram(&decoded)), Ok(decoded));
        }
    }
}
