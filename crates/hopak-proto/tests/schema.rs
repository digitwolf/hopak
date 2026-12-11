//! The wire layout of every message of DESIGN.md section 13: the number and the type of each field, pinned
//! against bytes that are assembled here from the numbers the design gives.
//!
//! A round trip cannot see a field number that changed, because the encoder and the decoder change with it.
//! These tests can. A failure here is a change of the wire format: it needs DESIGN.md and a row in its
//! decision log, not a new expectation.
//!
//! The values mean nothing. Each is merely not the default, so that its field is written, and it names its
//! field: a 32-bit number is 100 plus the field number, a 64-bit number is [`WIDE`] plus the field number,
//! a byte string repeats the field number, and a text is `f` and the field number. Every message is built
//! with all of its fields named, so a field added to a schema fails to compile here until it has a line.
#![expect(clippy::expect_used, reason = "workspace member integration test")]

use std::fmt::Debug;

use hopak_proto::wire;
use hopak_proto::wire::envelope::Msg;
use prost::Message;

/// Added to the value of every 64-bit field. No 32-bit field holds such a number, and a `u64` expression
/// does not compile as the value of a field that was narrowed to `uint32`.
const WIDE: u64 = 1 << 40;

/// A number as a base-128 varint, low group first.
fn varint_bytes(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let low = u8::try_from(value & 0x7F).expect("seven bits fit a byte");
        value >>= 7;
        if value == 0 {
            out.push(low);
            return out;
        }
        out.push(low | 0x80);
    }
}

/// The key of a field: its number, with its wire type in the low three bits.
fn key(number: u32, wire_type: u8) -> Vec<u8> {
    varint_bytes((u64::from(number) << 3) | u64::from(wire_type))
}

/// A `uint32`, `uint64` or `bool` field: wire type 0.
fn varint(number: u32, value: u64) -> Vec<u8> {
    [key(number, 0), varint_bytes(value)].concat()
}

/// A `fixed64` field: wire type 1, eight bytes, low byte first.
fn fixed64(number: u32, value: u64) -> Vec<u8> {
    [key(number, 1), value.to_le_bytes().to_vec()].concat()
}

/// A `bytes`, `string` or message field: wire type 2, the length, then the body.
fn delimited(number: u32, body: &[u8]) -> Vec<u8> {
    let len = u64::try_from(body.len()).expect("a short body");
    [key(number, 2), varint_bytes(len), body.to_vec()].concat()
}

/// A `repeated uint32` field, which proto3 packs into one length-delimited field.
fn packed(number: u32, values: &[u32]) -> Vec<u8> {
    let body: Vec<u8> = values
        .iter()
        .flat_map(|value| varint_bytes(u64::from(*value)))
        .collect();
    delimited(number, &body)
}

/// Checks that a message encodes to exactly the expected bytes, and that those bytes decode to it.
fn check<T: Message + Default + PartialEq + Debug>(message: &T, expected: &[u8]) {
    assert_eq!(message.encode_to_vec(), expected, "{message:?}");
    assert_eq!(&T::decode(expected).expect("the expected bytes decode"), message);
}

/// `Signed { uint32 kind = 1; bytes payload = 2; bytes key_id = 3; uint32 alg = 4; bytes sig = 5; }`
///
/// `mark` is the payload, so that the objects of different lists can be told apart.
fn signed(mark: u8) -> (wire::Signed, Vec<u8>) {
    let value = wire::Signed {
        kind: 101_u32,
        payload: vec![mark; 2],
        key_id: vec![3; 8],
        alg: 104_u32,
        sig: vec![5; 64],
    };
    let bytes = [
        varint(1, 101),
        delimited(2, &[mark; 2]),
        delimited(3, &[3; 8]),
        varint(4, 104),
        delimited(5, &[5; 64]),
    ]
    .concat();
    (value, bytes)
}

/// `Params { string mesh4 = 1; uint32 mtu = 2; string dns_suffix = 3; uint32 min_cap = 4;
/// uint32 freshness_mode = 5; uint32 freshness_ttl_s = 6; uint32 freshness_quorum = 7; uint32 pq_mode = 8;
/// uint32 control_port = 9; uint32 sync_port = 10; }`
fn params() -> (wire::Params, Vec<u8>) {
    let value = wire::Params {
        mesh4: String::from("f1"),
        mtu: 102_u32,
        dns_suffix: String::from("f3"),
        min_cap: 104_u32,
        freshness_mode: 105_u32,
        freshness_ttl_s: 106_u32,
        freshness_quorum: 107_u32,
        pq_mode: 108_u32,
        control_port: 109_u32,
        sync_port: 110_u32,
    };
    let bytes = [
        delimited(1, b"f1"),
        varint(2, 102),
        delimited(3, b"f3"),
        varint(4, 104),
        varint(5, 105),
        varint(6, 106),
        varint(7, 107),
        varint(8, 108),
        varint(9, 109),
        varint(10, 110),
    ]
    .concat();
    (value, bytes)
}

/// `Member { uint32 node_id = 1; string name = 2; bytes identity_pub = 3; repeated string tags = 4;
/// uint32 roles = 5; repeated string static_endpoints = 6; uint64 min_record_seq = 7;
/// string spoke_endpoint = 8; }`
fn member() -> (wire::Member, Vec<u8>) {
    let value = wire::Member {
        node_id: 101_u32,
        name: String::from("f2"),
        identity_pub: vec![3; 33],
        tags: vec![String::from("f4a"), String::from("f4b")],
        roles: 105_u32,
        static_endpoints: vec![String::from("f6a"), String::from("f6b")],
        min_record_seq: WIDE + 7,
        spoke_endpoint: String::from("f8"),
        allowed_exits: Vec::new(),
    };
    let bytes = [
        varint(1, 101),
        delimited(2, b"f2"),
        delimited(3, &[3; 33]),
        delimited(4, b"f4a"),
        delimited(4, b"f4b"),
        varint(5, 105),
        delimited(6, b"f6a"),
        delimited(6, b"f6b"),
        varint(7, WIDE + 7),
        delimited(8, b"f8"),
    ]
    .concat();
    (value, bytes)
}

/// `Spoke { uint32 node_id = 1; string name = 2; bytes wg_pub = 3; uint32 gateway = 4;
/// repeated string tags = 5; bytes psk_commit = 6; uint64 not_after = 7; uint32 renewals = 8;
/// bool exit = 9; }`
fn spoke() -> (wire::Spoke, Vec<u8>) {
    let value = wire::Spoke {
        node_id: 101_u32,
        name: String::from("f2"),
        wg_pub: vec![3; 32],
        gateway: 104_u32,
        tags: vec![String::from("f5a"), String::from("f5b")],
        psk_commit: vec![6; 32],
        not_after: WIDE + 7,
        renewals: 108_u32,
        exit: true,
        quic_spki_commit: vec![10; 32],
    };
    let bytes = [
        varint(1, 101),
        delimited(2, b"f2"),
        delimited(3, &[3; 32]),
        varint(4, 104),
        delimited(5, b"f5a"),
        delimited(5, b"f5b"),
        delimited(6, &[6; 32]),
        varint(7, WIDE + 7),
        varint(8, 108),
        varint(9, 1),
        delimited(10, &[10; 32]),
    ]
    .concat();
    (value, bytes)
}

/// `Invite { uint32 node_id = 1; string name = 2; bytes cred_pub = 3; bytes invite_wg_pub = 4;
/// repeated string tags = 5; uint32 roles = 6; uint64 not_after = 7; string dial_endpoint = 8;
/// bytes quic_spki_commit = 9; }`
fn invite() -> (wire::Invite, Vec<u8>) {
    let value = wire::Invite {
        node_id: 101_u32,
        name: String::from("f2"),
        cred_pub: vec![3; 33],
        invite_wg_pub: vec![4; 32],
        tags: vec![String::from("f5a"), String::from("f5b")],
        roles: 106_u32,
        not_after: WIDE + 7,
        dial_endpoint: String::from("f8"),
        quic_spki_commit: vec![9; 32],
    };
    let bytes = [
        varint(1, 101),
        delimited(2, b"f2"),
        delimited(3, &[3; 33]),
        delimited(4, &[4; 32]),
        delimited(5, b"f5a"),
        delimited(5, b"f5b"),
        varint(6, 106),
        varint(7, WIDE + 7),
        delimited(8, b"f8"),
        delimited(9, &[9; 32]),
    ]
    .concat();
    (value, bytes)
}

/// `RecordHead { uint32 node_id = 1; uint64 seq = 2; }`
fn record_head() -> (wire::RecordHead, Vec<u8>) {
    let value = wire::RecordHead {
        node_id: 101_u32,
        seq: WIDE + 2,
    };
    (value, [varint(1, 101), varint(2, WIDE + 2)].concat())
}

/// `Heads { uint64 roster_serial = 1; bytes roster_hash = 2; repeated RecordHead record_seqs = 3; }`
fn heads() -> (wire::Heads, Vec<u8>) {
    let (record, record_bytes) = record_head();
    let value = wire::Heads {
        roster_serial: WIDE + 1,
        roster_hash: vec![2; 32],
        record_seqs: vec![record; 2],
        crl_number: WIDE + 4,
    };
    let bytes = [
        varint(1, WIDE + 1),
        delimited(2, &[2; 32]),
        delimited(3, &record_bytes),
        delimited(3, &record_bytes),
        varint(4, WIDE + 4),
    ]
    .concat();
    (value, bytes)
}

/// `Candidate { uint32 class = 1; bytes ip = 2; uint32 port = 3 }`
fn candidate() -> (wire::Candidate, Vec<u8>) {
    let value = wire::Candidate {
        class: 101_u32,
        ip: vec![2; 16],
        port: 103_u32,
    };
    let bytes = [varint(1, 101), delimited(2, &[2; 16]), varint(3, 103)].concat();
    (value, bytes)
}

#[test]
fn a_signed_object_has_the_layout_of_section_13_1() {
    let (signed, bytes) = signed(2);
    check(&signed, &bytes);
}

#[test]
fn the_parts_of_a_roster_have_the_layout_of_section_13_2() {
    let (params, bytes) = params();
    check(&params, &bytes);
    let (member, bytes) = member();
    check(&member, &bytes);
    let (spoke, bytes) = spoke();
    check(&spoke, &bytes);
    let (invite, bytes) = invite();
    check(&invite, &bytes);
}

/// `Roster { uint32 format = 1; bytes mesh_id = 2; uint64 serial = 3; uint64 issued_at = 4;
/// repeated bytes authorities = 5; Params params = 6; repeated Member members = 7;
/// repeated Spoke spokes = 8; repeated Invite invites = 9; repeated uint32 tombstones = 10;
/// string policy_toml = 11; string writer = 12; }`
#[test]
fn a_roster_has_the_layout_of_section_13_2() {
    let ((params, params_bytes), (member, member_bytes)) = (params(), member());
    let ((spoke, spoke_bytes), (invite, invite_bytes)) = (spoke(), invite());
    let roster = wire::Roster {
        format: 101_u32,
        mesh_id: vec![2; 32],
        serial: WIDE + 3,
        issued_at: WIDE + 4,
        authorities: vec![vec![5; 33], vec![0x55; 33]],
        params: Some(params),
        members: vec![member],
        spokes: vec![spoke],
        invites: vec![invite],
        tombstones: vec![110_u32, 70_000_u32],
        policy_toml: String::from("f11"),
        writer: String::from("f12"),
    };
    let expected = [
        varint(1, 101),
        delimited(2, &[2; 32]),
        varint(3, WIDE + 3),
        varint(4, WIDE + 4),
        delimited(5, &[5; 33]),
        delimited(5, &[0x55; 33]),
        delimited(6, &params_bytes),
        delimited(7, &member_bytes),
        delimited(8, &spoke_bytes),
        delimited(9, &invite_bytes),
        packed(10, &[110, 70_000]),
        delimited(11, b"f11"),
        delimited(12, b"f12"),
    ]
    .concat();
    check(&roster, &expected);
}

/// `NodeRecord { bytes mesh_id = 1; uint32 node_id = 2; uint64 seq = 3; bytes wg_pub = 4; bytes gw_pub = 5;
/// uint32 wg_port = 6; uint32 gw_port = 7; uint32 cap = 8; uint32 features = 9;
/// repeated string local_endpoints = 10; uint64 issued_at = 11; uint64 not_after = 12;
/// bytes next_wg_pub = 13; }`
#[test]
fn a_node_record_has_the_layout_of_section_13_2() {
    let record = wire::NodeRecord {
        mesh_id: vec![1; 32],
        node_id: 102_u32,
        seq: WIDE + 3,
        wg_pub: vec![4; 32],
        gw_pub: vec![5; 32],
        wg_port: 106_u32,
        gw_port: 107_u32,
        cap: 108_u32,
        features: 109_u32,
        local_endpoints: vec![String::from("f10a"), String::from("f10b")],
        issued_at: WIDE + 11,
        not_after: WIDE + 12,
        next_wg_pub: vec![13; 32],
        key_issued_at: WIDE + 14,
        quic_spki_commit: vec![15; 32],
        gw_quic_spki_commit: vec![16; 32],
    };
    let expected = [
        delimited(1, &[1; 32]),
        varint(2, 102),
        varint(3, WIDE + 3),
        delimited(4, &[4; 32]),
        delimited(5, &[5; 32]),
        varint(6, 106),
        varint(7, 107),
        varint(8, 108),
        varint(9, 109),
        delimited(10, b"f10a"),
        delimited(10, b"f10b"),
        varint(11, WIDE + 11),
        varint(12, WIDE + 12),
        delimited(13, &[13; 32]),
        varint(14, WIDE + 14),
        delimited(15, &[15; 32]),
        delimited(16, &[16; 32]),
    ]
    .concat();
    check(&record, &expected);
}

/// `Redemption { bytes mesh_id = 1; uint32 node_id = 2; bytes identity_pub = 3; uint64 time = 4; }` and
/// `FreshnessStmt { bytes mesh_id = 1; uint64 serial = 2; bytes roster_hash = 3; uint64 time = 4; }`
#[test]
fn the_small_objects_have_the_layout_of_section_13_2() {
    let redemption = wire::Redemption {
        mesh_id: vec![1; 32],
        node_id: 102_u32,
        identity_pub: vec![3; 33],
        time: WIDE + 4,
    };
    let expected = [
        delimited(1, &[1; 32]),
        varint(2, 102),
        delimited(3, &[3; 33]),
        varint(4, WIDE + 4),
    ]
    .concat();
    check(&redemption, &expected);

    let statement = wire::FreshnessStmt {
        mesh_id: vec![1; 32],
        serial: WIDE + 2,
        roster_hash: vec![3; 32],
        time: WIDE + 4,
        crl_number: WIDE + 5,
    };
    let expected = [
        delimited(1, &[1; 32]),
        varint(2, WIDE + 2),
        delimited(3, &[3; 32]),
        varint(4, WIDE + 4),
        varint(5, WIDE + 5),
    ]
    .concat();
    check(&statement, &expected);
}

/// `Token { bytes mesh_id = 1; bytes authority_pub = 2; uint64 roster_serial = 3; bytes roster_hash = 4;
/// Introducer introducer = 5; Coordinator coordinator = 6; uint32 node_id = 7; bytes invite_seed = 8;
/// uint64 not_after = 9; bool dial_out = 10; }`, with `Introducer { uint32 node_id = 1; bytes wg_pub = 2;
/// repeated Endpoint endpoints = 3; }`, `Coordinator { uint32 node_id = 1; bytes wg_pub = 2; }` and
/// `Endpoint { uint32 class = 1; string endpoint = 2; }`
#[test]
fn a_token_has_the_layout_of_section_13_2() {
    let endpoint = wire::token::Endpoint {
        class: 101_u32,
        endpoint: String::from("f2"),
    };
    let endpoint_bytes = [varint(1, 101), delimited(2, b"f2")].concat();
    check(&endpoint, &endpoint_bytes);

    let introducer = wire::token::Introducer {
        node_id: 101_u32,
        wg_pub: vec![2; 32],
        endpoints: vec![endpoint; 2],
        quic_spki_commit: vec![4; 32],
    };
    let introducer_bytes = [
        varint(1, 101),
        delimited(2, &[2; 32]),
        delimited(3, &endpoint_bytes),
        delimited(3, &endpoint_bytes),
        delimited(4, &[4; 32]),
    ]
    .concat();
    check(&introducer, &introducer_bytes);

    let coordinator = wire::token::Coordinator {
        node_id: 101_u32,
        wg_pub: vec![0x22; 32],
    };
    let coordinator_bytes = [varint(1, 101), delimited(2, &[0x22; 32])].concat();
    check(&coordinator, &coordinator_bytes);

    // Test data, not a token that ever configured a device.
    let token = wire::Token {
        mesh_id: vec![1; 32],
        authority_pub: vec![2; 33],
        roster_serial: WIDE + 3,
        roster_hash: vec![4; 32],
        introducer: Some(introducer),
        coordinator: Some(coordinator),
        node_id: 107_u32,
        invite_seed: vec![8; 32],
        not_after: WIDE + 9,
        dial_out: true,
        authority_pub_sha384: vec![11; 48],
    };
    let expected = [
        delimited(1, &[1; 32]),
        delimited(2, &[2; 33]),
        varint(3, WIDE + 3),
        delimited(4, &[4; 32]),
        delimited(5, &introducer_bytes),
        delimited(6, &coordinator_bytes),
        varint(7, 107),
        delimited(8, &[8; 32]),
        varint(9, WIDE + 9),
        varint(10, 1),
        delimited(11, &[11; 48]),
    ]
    .concat();
    // The message is written by hand and can be neither compared nor cloned, so its bytes are compared.
    assert_eq!(token.encode_to_vec(), expected, "{token:?}");
    let decoded = wire::Token::decode(expected.as_slice()).expect("the expected bytes decode");
    assert_eq!(decoded.encode_to_vec(), expected);
    assert_eq!(decoded.invite_seed, token.invite_seed);
}

/// `Hello { uint32 cap = 1; bytes mesh_id = 2; uint32 node_id = 3; Heads heads = 4; bytes nonce_c = 5; }`,
/// `Challenge { bytes nonce_s = 1; uint64 server_time = 2; Heads heads = 3; }` and `Auth { bytes sig = 1; }`
fn handshake() -> [(Msg, Vec<u8>); 3] {
    let (heads, heads_bytes) = heads();
    let hello = wire::Hello {
        cap: 101_u32,
        mesh_id: vec![2; 32],
        node_id: 103_u32,
        heads: Some(heads.clone()),
        nonce_c: vec![5; 32],
    };
    let hello_bytes = [
        varint(1, 101),
        delimited(2, &[2; 32]),
        varint(3, 103),
        delimited(4, &heads_bytes),
        delimited(5, &[5; 32]),
    ]
    .concat();
    let challenge = wire::Challenge {
        nonce_s: vec![1; 32],
        server_time: WIDE + 2,
        heads: Some(heads),
    };
    let challenge_bytes = [
        delimited(1, &[1; 32]),
        varint(2, WIDE + 2),
        delimited(3, &heads_bytes),
    ]
    .concat();
    let auth = wire::Auth { sig: vec![1; 64] };
    [
        (Msg::Hello(hello), hello_bytes),
        (Msg::Challenge(challenge), challenge_bytes),
        (Msg::Auth(auth), delimited(1, &[1; 64])),
    ]
}

/// `Update { repeated Signed roster_path = 1; repeated Signed records = 2; repeated Signed freshness = 3;
/// Presence presence = 4; uint64 server_time = 5; }` with `Presence { repeated uint32 online = 1; }`
fn update() -> (Msg, Vec<u8>) {
    let ((roster, roster_bytes), (record, record_bytes)) = (signed(1), signed(2));
    let ((statement, statement_bytes), (crl, crl_bytes)) = (signed(3), signed(6));
    let update = wire::Update {
        roster_path: vec![roster; 2],
        records: vec![record],
        freshness: vec![statement],
        presence: Some(wire::Presence {
            online: vec![101_u32, 70_000_u32],
        }),
        server_time: WIDE + 5,
        crls: vec![crl],
    };
    let bytes = [
        delimited(1, &roster_bytes),
        delimited(1, &roster_bytes),
        delimited(2, &record_bytes),
        delimited(3, &statement_bytes),
        delimited(4, &packed(1, &[101, 70_000])),
        varint(5, WIDE + 5),
        delimited(6, &crl_bytes),
    ]
    .concat();
    (Msg::Update(update), bytes)
}

/// `Enrol { Signed redemption = 1; Signed record = 2; }`, `PublishRecord { Signed record = 1; }`,
/// `SubmitRoster { Signed roster = 1; }` and `Conflict { Signed roster = 1; }`
fn submissions() -> [(Msg, Vec<u8>); 4] {
    let ((first, first_bytes), (second, second_bytes)) = (signed(1), signed(2));
    let enrol = wire::Enrol {
        redemption: Some(first.clone()),
        record: Some(second),
    };
    let enrol_bytes = [delimited(1, &first_bytes), delimited(2, &second_bytes)].concat();
    let publish = wire::PublishRecord {
        record: Some(first.clone()),
    };
    let submit = wire::SubmitRoster {
        roster: Some(first.clone()),
    };
    let conflict = wire::Conflict { roster: Some(first) };
    [
        (Msg::Enrol(enrol), enrol_bytes),
        (Msg::PublishRecord(publish), delimited(1, &first_bytes)),
        (Msg::SubmitRoster(submit), delimited(1, &first_bytes)),
        (Msg::Conflict(conflict), delimited(1, &first_bytes)),
    ]
}

/// `Ack { oneof stored { uint64 roster_serial = 1; RecordHead record = 2; } }`
fn acks() -> [(Msg, Vec<u8>); 2] {
    let (record, record_bytes) = record_head();
    let roster = wire::Ack {
        stored: Some(wire::ack::Stored::RosterSerial(WIDE + 1)),
    };
    let stored = wire::Ack {
        stored: Some(wire::ack::Stored::Record(record)),
    };
    [
        (Msg::Ack(roster), varint(1, WIDE + 1)),
        (Msg::Ack(stored), delimited(2, &record_bytes)),
    ]
}

/// `Notice { uint32 code = 1; uint32 retry_after_s = 2; string text = 3; }`
fn notice() -> (Msg, Vec<u8>) {
    let notice = wire::Notice {
        code: 101_u32,
        retry_after_s: 102_u32,
        text: String::from("f3"),
    };
    let bytes = [varint(1, 101), varint(2, 102), delimited(3, b"f3")].concat();
    (Msg::Notice(notice), bytes)
}

/// `Init { bytes mesh_id = 1; bytes authority_pub = 2; }`
fn init() -> (Msg, Vec<u8>) {
    let init = wire::Init {
        mesh_id: b"f1".to_vec(),
        authority_pub: b"f2".to_vec(),
    };
    let bytes = [delimited(1, b"f1"), delimited(2, b"f2")].concat();
    (Msg::Init(init), bytes)
}

/// The number of a message in `Envelope { oneof msg { Hello hello = 1; Challenge challenge = 2;
/// Auth auth = 3; Update update = 4; Enrol enrol = 5; PublishRecord publish_record = 6;
/// SubmitRoster submit_roster = 7; Ack ack = 8; Conflict conflict = 9; Ping ping = 10; Pong pong = 11;
/// Notice notice = 12; Init init = 13; ControlListener control_listener = 14; } }`
fn envelope_number(msg: &Msg) -> u32 {
    match msg {
        Msg::Hello(_) => 1,
        Msg::Challenge(_) => 2,
        Msg::Auth(_) => 3,
        Msg::Update(_) => 4,
        Msg::Enrol(_) => 5,
        Msg::PublishRecord(_) => 6,
        Msg::SubmitRoster(_) => 7,
        Msg::Ack(_) => 8,
        Msg::Conflict(_) => 9,
        Msg::Ping(_) => 10,
        Msg::Pong(_) => 11,
        Msg::Notice(_) => 12,
        Msg::Init(_) => 13,
        Msg::ControlListener(_) => 14,
        Msg::SubmitCrl(_) => 15,
    }
}

#[test]
fn the_parts_of_a_stream_message_have_the_layout_of_section_13_3() {
    let (record, bytes) = record_head();
    check(&record, &bytes);
    let (heads, bytes) = heads();
    check(&heads, &bytes);
    let presence = wire::Presence {
        online: vec![101_u32, 70_000_u32],
    };
    check(&presence, &packed(1, &[101, 70_000]));
}

#[test]
fn every_stream_message_has_the_layout_and_the_envelope_number_of_section_13_3() {
    let mut messages = Vec::new();
    messages.extend(handshake());
    messages.push(update());
    messages.extend(submissions());
    messages.extend(acks());
    messages.push((Msg::Ping(wire::Ping {}), Vec::new()));
    messages.push((Msg::Pong(wire::Pong {}), Vec::new()));
    messages.push(notice());
    messages.push(init());
    messages.push((Msg::ControlListener(wire::ControlListener {}), Vec::new()));

    let mut numbers = Vec::new();
    for (msg, body) in messages {
        let number = envelope_number(&msg);
        numbers.push(number);
        check(&wire::Envelope::from(msg), &delimited(number, &body));
    }
    // `Ack` is there in both of its forms; every other message once.
    assert_eq!(numbers, [1, 2, 3, 4, 5, 6, 7, 9, 8, 8, 10, 11, 12, 13, 14]);
}

/// `LocalRequest { oneof req { ...; LocalJoin join = 6; } }` with `LocalJoin { string token = 1; }`, and
/// `LocalReply { oneof reply { ...; LocalJoinStarted join_started = 6; } }` with
/// `LocalJoinStarted { bytes identity_pub = 1; }` (section 13.6)
#[test]
fn the_join_messages_of_the_local_socket_have_the_layout_of_section_13_6() {
    use hopak_proto::wire::local_reply::Reply;
    use hopak_proto::wire::local_request::Req;

    let join = wire::LocalJoin {
        token: String::from("f1"),
    };
    check(&join, &delimited(1, b"f1"));
    let request = wire::LocalRequest::from(Req::Join(join));
    check(&request, &delimited(6, &delimited(1, b"f1")));

    let started = wire::LocalJoinStarted {
        identity_pub: vec![1; 33],
    };
    check(&started, &delimited(1, &[1; 33]));
    let reply = wire::LocalReply::from(Reply::JoinStarted(started));
    check(&reply, &delimited(6, &delimited(1, &[1; 33])));
}

/// `LocalRequest { oneof req { ...; SpokePrepare spoke_prepare = 7; SpokePending spoke_pending = 8; } }`
/// with `SpokePrepare { string name = 1; bytes wg_pub = 2; bytes psk = 3; }` and
/// `SpokePending { bytes wg_pub = 1; bool cancel = 2; }`, and `LocalReply { oneof reply { ...;
/// SpokePrepared spoke_prepared = 7; SpokePendingState spoke_pending_state = 8; } }` with
/// `SpokePrepared { bytes psk_commit = 1; uint64 expires_in_s = 2; }` and `SpokePendingState { uint32 state
/// = 1; uint32 node_id = 2; uint64 serial = 3; uint64 expires_in_s = 4; string text = 5; }` (section 13.6,
/// decision-log row 161). The preshared key is never printed.
#[test]
fn the_prepare_messages_of_the_local_socket_have_the_layout_of_section_13_6() {
    use hopak_proto::wire::local_reply::Reply;
    use hopak_proto::wire::local_request::Req;

    let prepare = |psk: Vec<u8>| wire::SpokePrepare {
        name: String::from("p1"),
        wg_pub: vec![2; 32],
        psk,
    };
    let body = [
        delimited(1, b"p1"),
        delimited(2, &[2; 32]),
        delimited(3, &[0xE3; 32]),
    ]
    .concat();
    check(&prepare(vec![0xE3; 32]), &body);
    let request = wire::LocalRequest::from(Req::SpokePrepare(prepare(vec![0xE3; 32])));
    check(&request, &delimited(7, &body));
    let shown = format!("{request:?}");
    assert!(
        shown.contains("psk: <secret>") && !shown.contains("227"),
        "{shown}"
    );
    // Not even its length.
    let short = format!("{:?}", prepare(vec![0xE3; 3]));
    assert_eq!(short, format!("{:?}", prepare(vec![0xE3; 32])));

    let pending = wire::SpokePending {
        wg_pub: vec![2; 32],
        cancel: true,
    };
    let body = [delimited(1, &[2; 32]), varint(2, 1)].concat();
    check(&pending, &body);
    check(
        &wire::LocalRequest::from(Req::SpokePending(pending)),
        &delimited(8, &body),
    );

    let prepared = wire::SpokePrepared {
        psk_commit: vec![3; 32],
        expires_in_s: WIDE + 2,
    };
    let body = [delimited(1, &[3; 32]), varint(2, WIDE + 2)].concat();
    check(&prepared, &body);
    check(
        &wire::LocalReply::from(Reply::SpokePrepared(prepared)),
        &delimited(7, &body),
    );

    let state = wire::SpokePendingState {
        state: 2,
        node_id: 103,
        serial: WIDE + 3,
        expires_in_s: WIDE + 4,
        text: String::from("t5"),
    };
    let body = [
        varint(1, 2),
        varint(2, 103),
        varint(3, WIDE + 3),
        varint(4, WIDE + 4),
        delimited(5, b"t5"),
    ]
    .concat();
    check(&state, &body);
    check(
        &wire::LocalReply::from(Reply::SpokePendingState(state)),
        &delimited(8, &body),
    );
}

/// The number of a request in `LocalRequest { oneof req { LocalInit init = 1; LocalFetch fetch = 2;
/// SubmitRoster submit_roster = 3; SpokePsk spoke_psk = 4; LocalStatus status = 5; LocalJoin join = 6;
/// SpokePrepare spoke_prepare = 7; SpokePending spoke_pending = 8; DefenseStatus defense_status = 9;
/// DefenseBans defense_bans = 10; DefenseBan defense_ban = 11; DefenseUnban defense_unban = 12; } }`.
fn local_request_number(req: &wire::local_request::Req) -> u32 {
    use hopak_proto::wire::local_request::Req;

    match req {
        Req::Init(_) => 1,
        Req::Fetch(_) => 2,
        Req::SubmitRoster(_) => 3,
        Req::SpokePsk(_) => 4,
        Req::Status(_) => 5,
        Req::Join(_) => 6,
        Req::SpokePrepare(_) => 7,
        Req::SpokePending(_) => 8,
        Req::DefenseStatus(_) => 9,
        Req::DefenseBans(_) => 10,
        Req::DefenseBan(_) => 11,
        Req::DefenseUnban(_) => 12,
        Req::EdgeStatus(_) => 13,
        Req::EdgeThreats(_) => 14,
        Req::EdgeClients(_) => 15,
        Req::EdgeExitSelect(_) => 16,
        Req::EdgeFailMode(_) => 17,
        Req::EdgeDnsCmd(_) => 18,
        Req::EdgeQuarantine(_) => 19,
        Req::EdgeBypass(_) => 20,
        Req::EdgeFeedsCmd(_) => 21,
        Req::SubmitCrl(_) => 22,
        Req::Rekey(_) => 23,
    }
}

/// The number of a reply in `LocalReply { oneof reply { LocalInitDone init_done = 1; LocalState state = 2;
/// Ack ack = 3; Notice notice = 4; LocalStatusReply status = 5; LocalJoinStarted join_started = 6;
/// SpokePrepared spoke_prepared = 7; SpokePendingState spoke_pending_state = 8;
/// DefenseStatusReply defense_status = 9; DefenseBansReply defense_bans = 10;
/// DefenseBanReply defense_ban = 11; DefenseUnbanReply defense_unban = 12; } }`.
fn local_reply_number(reply: &wire::local_reply::Reply) -> u32 {
    use hopak_proto::wire::local_reply::Reply;

    match reply {
        Reply::InitDone(_) => 1,
        Reply::State(_) => 2,
        Reply::Ack(_) => 3,
        Reply::Notice(_) => 4,
        Reply::Status(_) => 5,
        Reply::JoinStarted(_) => 6,
        Reply::SpokePrepared(_) => 7,
        Reply::SpokePendingState(_) => 8,
        Reply::DefenseStatus(_) => 9,
        Reply::DefenseBans(_) => 10,
        Reply::DefenseBan(_) => 11,
        Reply::DefenseUnban(_) => 12,
        Reply::EdgeJson(_) => 13,
        Reply::Rekey(_) => 14,
    }
}

/// `LocalRequest { oneof req { ...; DefenseStatus defense_status = 9; DefenseBans defense_bans = 10;
/// DefenseBan defense_ban = 11; DefenseUnban defense_unban = 12; } }` and
/// `LocalReply { oneof reply { ...; DefenseStatusReply defense_status = 9;
/// DefenseBansReply defense_bans = 10; DefenseBanReply defense_ban = 11;
/// DefenseUnbanReply defense_unban = 12; } }` (`designs/udp-port-defense-firewall.md` section 3.3).
#[test]
fn the_defense_messages_of_the_local_socket_have_the_layout_of_defense_design() {
    use hopak_proto::wire::local_reply::Reply;
    use hopak_proto::wire::local_request::Req;

    let status_req = wire::DefenseStatus {};
    check(&status_req, &[]);
    let variant = Req::DefenseStatus(status_req);
    assert_eq!(local_request_number(&variant), 9);
    check(&wire::LocalRequest::from(variant), &delimited(9, &[]));

    let list_req = wire::DefenseBans { limit: 101_u32 };
    let body = varint(1, 101);
    check(&list_req, &body);
    let variant = Req::DefenseBans(list_req);
    assert_eq!(local_request_number(&variant), 10);
    check(&wire::LocalRequest::from(variant), &delimited(10, &body));

    let manual_ban_req = wire::DefenseBan {
        target: String::from("f1"),
        ttl_s: WIDE + 2,
    };
    let body = [delimited(1, b"f1"), varint(2, WIDE + 2)].concat();
    check(&manual_ban_req, &body);
    let variant = Req::DefenseBan(manual_ban_req);
    assert_eq!(local_request_number(&variant), 11);
    check(&wire::LocalRequest::from(variant), &delimited(11, &body));

    let unban_req = wire::DefenseUnban {
        target: String::from("f1"),
    };
    let body = delimited(1, b"f1");
    check(&unban_req, &body);
    let variant = Req::DefenseUnban(unban_req);
    assert_eq!(local_request_number(&variant), 12);
    check(&wire::LocalRequest::from(variant), &delimited(12, &body));

    let status_reply = wire::DefenseStatusReply {
        json: String::from("f1"),
    };
    let body = delimited(1, b"f1");
    check(&status_reply, &body);
    let variant = Reply::DefenseStatus(status_reply);
    assert_eq!(local_reply_number(&variant), 9);
    check(&wire::LocalReply::from(variant), &delimited(9, &body));

    let entry = wire::DefenseBanEntry {
        key: String::from("f1"),
        origin: String::from("f2"),
        remaining_s: WIDE + 3,
        strikes: 104_u32,
        hits: WIDE + 5,
        scope: String::from("f6"),
    };
    let entry_bytes = [
        delimited(1, b"f1"),
        delimited(2, b"f2"),
        varint(3, WIDE + 3),
        varint(4, 104),
        varint(5, WIDE + 5),
        delimited(6, b"f6"),
    ]
    .concat();
    check(&entry, &entry_bytes);

    let page_reply = wire::DefenseBansReply {
        bans: vec![entry.clone(), entry],
        total: 102_u32,
    };
    let body = [
        delimited(1, &entry_bytes),
        delimited(1, &entry_bytes),
        varint(2, 102),
    ]
    .concat();
    check(&page_reply, &body);
    let variant = Reply::DefenseBans(page_reply);
    assert_eq!(local_reply_number(&variant), 10);
    check(&wire::LocalReply::from(variant), &delimited(10, &body));

    let installed_reply = wire::DefenseBanReply {
        target: String::from("f1"),
        ttl_s: WIDE + 2,
    };
    let body = [delimited(1, b"f1"), varint(2, WIDE + 2)].concat();
    check(&installed_reply, &body);
    let variant = Reply::DefenseBan(installed_reply);
    assert_eq!(local_reply_number(&variant), 11);
    check(&wire::LocalReply::from(variant), &delimited(11, &body));

    let removed_reply = wire::DefenseUnbanReply {
        target: String::from("f1"),
        removed: true,
    };
    let body = [delimited(1, b"f1"), varint(2, 1)].concat();
    check(&removed_reply, &body);
    let variant = Reply::DefenseUnban(removed_reply);
    assert_eq!(local_reply_number(&variant), 12);
    check(&wire::LocalReply::from(variant), &delimited(12, &body));
}

#[test]
fn every_existing_local_request_and_reply_keeps_its_wire_field_number() {
    use hopak_proto::wire::local_reply::Reply;
    use hopak_proto::wire::local_request::Req;

    let (signed_obj, signed_bytes) = signed(1);
    let init = wire::LocalInit {
        mesh_id: vec![1; 32],
        node_id: 102_u32,
        authority_pub: vec![3; 33],
    };
    let init_bytes = [delimited(1, &[1; 32]), varint(2, 102), delimited(3, &[3; 33])].concat();
    let spoke_psk = wire::SpokePsk {
        node_id: 101_u32,
        psk: vec![2; 32],
    };
    let spoke_psk_bytes = [varint(1, 101), delimited(2, &[2; 32])].concat();
    let requests: [(Req, Vec<u8>); 5] = [
        (Req::Init(init), init_bytes),
        (Req::Fetch(wire::LocalFetch {}), Vec::new()),
        (
            Req::SubmitRoster(wire::SubmitRoster {
                roster: Some(signed_obj.clone()),
            }),
            delimited(1, &signed_bytes),
        ),
        (Req::SpokePsk(spoke_psk), spoke_psk_bytes),
        (Req::Status(wire::LocalStatus {}), Vec::new()),
    ];
    let mut req_numbers = Vec::new();
    for (req, body) in requests {
        let number = local_request_number(&req);
        req_numbers.push(number);
        check(&wire::LocalRequest::from(req), &delimited(number, &body));
    }
    assert_eq!(req_numbers, [1, 2, 3, 4, 5]);

    let init_done = wire::LocalInitDone {
        identity_pub: vec![1; 33],
        record: Some(signed_obj),
    };
    let init_done_bytes = [delimited(1, &[1; 33]), delimited(2, &signed_bytes)].concat();
    let state = wire::LocalState {
        mesh_id: vec![1; 32],
        node_id: 102_u32,
        update: None,
    };
    let state_bytes = [delimited(1, &[1; 32]), varint(2, 102)].concat();
    let ack = wire::Ack {
        stored: Some(wire::ack::Stored::RosterSerial(WIDE + 1)),
    };
    let notice = wire::Notice {
        code: 101_u32,
        retry_after_s: 102_u32,
        text: String::from("f3"),
    };
    let notice_bytes = [varint(1, 101), varint(2, 102), delimited(3, b"f3")].concat();
    let status = wire::LocalStatusReply {
        json: String::from("f1"),
    };
    let replies: [(Reply, Vec<u8>); 5] = [
        (Reply::InitDone(init_done), init_done_bytes),
        (Reply::State(state), state_bytes),
        (Reply::Ack(ack), varint(1, WIDE + 1)),
        (Reply::Notice(notice), notice_bytes),
        (Reply::Status(status), delimited(1, b"f1")),
    ];
    let mut reply_numbers = Vec::new();
    for (reply, body) in replies {
        let number = local_reply_number(&reply);
        reply_numbers.push(number);
        check(&wire::LocalReply::from(reply), &delimited(number, &body));
    }
    assert_eq!(reply_numbers, [1, 2, 3, 4, 5]);
}

/// `Probe { fixed64 txid = 1; fixed64 round = 2; uint32 step = 3 }`,
/// `ProbeAck { fixed64 txid = 1; bytes observed_ip = 2; uint32 observed_port = 3 }`,
/// `Commit { fixed64 txid = 1 }`, `CommitAck { fixed64 txid = 1 }` and
/// `Head { uint64 serial = 1; bytes roster_hash = 2; uint64 fresh_time = 3 }`
#[test]
fn the_probe_commit_and_head_bodies_have_the_layout_of_section_13_4() {
    let probe = wire::Probe {
        txid: WIDE + 1,
        round: WIDE + 2,
        step: 103_u32,
    };
    let expected = [fixed64(1, WIDE + 1), fixed64(2, WIDE + 2), varint(3, 103)].concat();
    check(&probe, &expected);

    let ack = wire::ProbeAck {
        txid: WIDE + 1,
        observed_ip: vec![2; 4],
        observed_port: 103_u32,
    };
    let expected = [fixed64(1, WIDE + 1), delimited(2, &[2; 4]), varint(3, 103)].concat();
    check(&ack, &expected);

    check(&wire::Commit { txid: WIDE + 1 }, &fixed64(1, WIDE + 1));
    check(&wire::CommitAck { txid: WIDE + 1 }, &fixed64(1, WIDE + 1));

    let head = wire::Head {
        serial: WIDE + 1,
        roster_hash: vec![2; 32],
        fresh_time: WIDE + 3,
        crl_number: WIDE + 4,
    };
    let expected = [
        varint(1, WIDE + 1),
        delimited(2, &[2; 32]),
        varint(3, WIDE + 3),
        varint(4, WIDE + 4),
    ]
    .concat();
    check(&head, &expected);
}

/// `PathOffer { fixed64 offer_id = 1; uint64 epoch = 2; repeated Candidate candidates = 3 }` and
/// `PathAnswer { fixed64 offer_id = 1; uint64 epoch = 2; repeated Candidate candidates = 3;
/// bool declined = 4 }`
#[test]
fn the_offer_and_answer_bodies_have_the_layout_of_section_13_4() {
    let (candidate, candidate_bytes) = candidate();
    check(&candidate, &candidate_bytes);

    let offer = wire::PathOffer {
        offer_id: WIDE + 1,
        epoch: WIDE + 2,
        candidates: vec![candidate.clone(); 2],
    };
    let listed = [
        fixed64(1, WIDE + 1),
        varint(2, WIDE + 2),
        delimited(3, &candidate_bytes),
        delimited(3, &candidate_bytes),
    ]
    .concat();
    check(&offer, &listed);

    let answer = wire::PathAnswer {
        offer_id: WIDE + 1,
        epoch: WIDE + 2,
        candidates: vec![candidate; 2],
        declined: true,
    };
    check(&answer, &[listed, varint(4, 1)].concat());
}

#[test]
fn the_helpers_write_the_bytes_protoc_writes() {
    // `protoc --encode` (libprotoc 36.1) writes these five: a `uint32` 300 in field 1, a `uint32` 1 in field
    // 16, the string "ab" in field 2, a `fixed64` 1 in field 1, and a `repeated uint32` of 1 and 300 in
    // field 10. They show that the helpers above encode as a second implementation does.
    assert_eq!(varint(1, 300), [0x08, 0xAC, 0x02]);
    assert_eq!(varint(16, 1), [0x80, 0x01, 0x01]);
    assert_eq!(delimited(2, b"ab"), [0x12, 0x02, b'a', b'b']);
    assert_eq!(fixed64(1, 1), [0x09, 1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(packed(10, &[1, 300]), [0x52, 0x03, 0x01, 0xAC, 0x02]);
}
