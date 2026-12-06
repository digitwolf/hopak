//! The validated node record, redemption and freshness statement (DESIGN.md sections 3.2, 10.3 and 13.2):
//! one valid object of each kind as the base case, one rejected object for every rule with the exact error,
//! both sides of every bound, and properties over arbitrary messages and bytes.
#![expect(
    clippy::expect_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::error::Error;
use std::net::SocketAddr;

use hopak_proto::signed::{
    self, MAX_FRESHNESS_LEN, MAX_NODE_RECORD_LEN, MAX_REDEMPTION_LEN, Payload, Validated,
};
use hopak_proto::{
    Entry, FreshnessStmt, MAX_ENDPOINTS, MeshId, NodeId, NodeRecord, ObjectError, Redemption, Rule,
    SignedKind, SyntaxError, ValidationError, ValueError, WallTime, wire,
};
use proptest::prelude::*;
use prost::Message;

use crate::common::{MESH, base_freshness, base_record, base_redemption, sig_key};

type TestResult = Result<(), Box<dyn Error>>;

/// Validates a message through its encoding, as a signer's payload would be.
fn validate<T: Validated>(message: &impl Message) -> Result<T, ValidationError> {
    T::from_payload(message.encode_to_vec())
}

/// The rule that validation names for a message that must break one. Every rule of these three objects is
/// about the object's own fields.
fn rule_of<T: Validated + std::fmt::Debug>(message: &impl Message) -> Rule {
    match validate::<T>(message) {
        Err(ValidationError::Invalid {
            kind,
            entry: Entry::Object,
            rule,
        }) if kind == T::KIND => rule,
        other => panic!("expected a broken rule, got {other:?}"),
    }
}

/// The base record after one edit that must break a rule.
fn broken_record(edit: impl FnOnce(&mut wire::NodeRecord)) -> Rule {
    let mut record = base_record();
    edit(&mut record);
    rule_of::<NodeRecord>(&record)
}

/// The base record after one edit that must keep it valid.
fn accepted_record(edit: impl FnOnce(&mut wire::NodeRecord)) -> NodeRecord {
    let mut record = base_record();
    edit(&mut record);
    validate(&record).expect("the edit keeps every rule")
}

/// A byte-string field of the wrong length, as `Rule::Value` reports it.
fn wrong_length(field: &'static str, what: &'static str, expected: usize, got: usize) -> Rule {
    Rule::Value {
        field,
        error: ValueError::Length { what, expected, got },
    }
}

/// A number that is no node id, as `Rule::Value` reports it.
fn no_node_id(got: u32) -> Rule {
    Rule::Value {
        field: "node_id",
        error: ValueError::NodeId { got },
    }
}

/// A port outside 1 to 65535, as `Rule::Range` reports it.
fn no_port(field: &'static str, got: u32) -> Rule {
    Rule::Range {
        field,
        got: u64::from(got),
        min: 1,
        max: 65_535,
    }
}

// ---------------------------------------------------------------------------------------------------------
// The node record.

#[test]
fn the_base_record_is_valid_and_reads_back_field_by_field() -> TestResult {
    let record: NodeRecord = validate(&base_record())?;
    assert_eq!(record.mesh_id(), MeshId::from_bytes(MESH));
    assert_eq!(record.node_id(), NodeId::MIN);
    assert_eq!(record.seq().get(), 1_800_000_000);
    assert_eq!(record.wg_key().as_bytes(), &[0x51; 32]);
    assert_eq!(record.wg_port(), 51_821);
    let gateway = record.gateway().expect("the hub is a gateway");
    assert_eq!((gateway.key().as_bytes(), gateway.port()), (&[0x52; 32], 51_820));
    assert_eq!(record.cap(), 1);
    assert!(!record.is_mobile());
    let expected: [SocketAddr; 2] = ["192.0.2.10:51821".parse()?, "[2001:db8::10]:51821".parse()?];
    assert_eq!(record.local_endpoints(), expected);
    assert_eq!(record.issued_at(), WallTime::from(1_800_000_000));
    // 90 days after issue (DESIGN.md section 3.2).
    assert_eq!(
        record.not_after().secs_since(record.issued_at()),
        Some(90 * 24 * 3600)
    );
    assert_eq!(record.next_wg_key().map(|key| *key.as_bytes()), Some([0x53; 32]));
    assert_eq!(record.payload(), base_record().encode_to_vec());
    Ok(())
}

#[test]
fn the_base_objects_are_the_committed_fuzz_seeds_which_protoc_wrote() -> TestResult {
    // Each seed is what `protoc --encode` (libprotoc 36.1) writes for the base object in text format, the
    // file of the same name under `tests/vectors/`.
    let record = include_bytes!("../fuzz/corpus/model/node-record");
    assert_eq!(signed::encode_payload(&base_record())?, record);
    let _ok = NodeRecord::from_payload(record.to_vec())?;
    let redemption = include_bytes!("../fuzz/corpus/model/redemption");
    assert_eq!(signed::encode_payload(&base_redemption())?, redemption);
    let _ok = Redemption::from_payload(redemption.to_vec())?;
    let freshness = include_bytes!("../fuzz/corpus/model/freshness");
    assert_eq!(signed::encode_payload(&base_freshness())?, freshness);
    let _ok = FreshnessStmt::from_payload(freshness.to_vec())?;
    Ok(())
}

#[test]
fn an_ordinary_node_s_record_has_no_gateway_no_endpoints_and_no_next_key() {
    let record = accepted_record(|record| {
        record.gw_pub.clear();
        record.gw_port = 0;
        record.local_endpoints.clear();
        record.next_wg_pub.clear();
    });
    assert_eq!(record.gateway(), None);
    assert_eq!(record.local_endpoints(), []);
    assert_eq!(record.next_wg_key(), None);
}

#[test]
fn a_record_s_ids_and_keys_have_their_lengths() {
    assert_eq!(
        broken_record(|record| record.mesh_id.push(7)),
        wrong_length("mesh_id", "mesh id", 32, 33)
    );
    assert_eq!(
        broken_record(|record| record.wg_pub.truncate(31)),
        wrong_length("wg_pub", "WireGuard public key", 32, 31)
    );
    assert_eq!(
        broken_record(|record| record.wg_pub.clear()),
        wrong_length("wg_pub", "WireGuard public key", 32, 0)
    );
    assert_eq!(
        broken_record(|record| record.gw_pub.push(0)),
        wrong_length("gw_pub", "WireGuard public key", 32, 33)
    );
    assert_eq!(
        broken_record(|record| record.next_wg_pub.truncate(1)),
        wrong_length("next_wg_pub", "WireGuard public key", 32, 1)
    );
}

#[test]
fn a_record_names_a_node_id_from_1_to_65534() {
    for id in [0, 65_535, 65_536, u32::MAX] {
        assert_eq!(broken_record(|record| record.node_id = id), no_node_id(id));
    }
    // The mesh prefix is the roster's: any node id is a record's, and the roster decides whose.
    assert_eq!(
        accepted_record(|record| record.node_id = 65_534).node_id(),
        NodeId::MAX
    );
}

#[test]
fn a_record_s_ports_are_ports() {
    for port in [0, 65_536, u32::MAX] {
        assert_eq!(
            broken_record(|record| record.wg_port = port),
            no_port("wg_port", port)
        );
    }
    for port in [65_536, u32::MAX] {
        assert_eq!(
            broken_record(|record| record.gw_port = port),
            no_port("gw_port", port)
        );
    }
    let edge = accepted_record(|record| {
        record.wg_port = 1;
        record.gw_port = 65_535;
    });
    assert_eq!(
        (edge.wg_port(), edge.gateway().map(|gateway| gateway.port())),
        (1, Some(u16::MAX))
    );
}

#[test]
fn a_gateway_key_and_a_gateway_port_come_together_or_not_at_all() {
    assert_eq!(broken_record(|record| record.gw_port = 0), Rule::GatewayHalf);
    assert_eq!(broken_record(|record| record.gw_pub.clear()), Rule::GatewayHalf);
}

#[test]
fn a_record_states_a_capability_and_only_the_feature_bits_it_knows_matter() {
    assert_eq!(
        broken_record(|record| record.cap = 0),
        Rule::Range {
            field: "cap",
            got: 0,
            min: 1,
            max: u64::from(u32::MAX)
        }
    );
    assert_eq!(
        broken_record(|record| {
            record.cap = NodeRecord::KEY_ISSUED_AT_REQUIRED_CAP;
            record.key_issued_at = 0;
        }),
        Rule::Missing {
            field: "key_issued_at"
        }
    );
    assert_eq!(
        accepted_record(|record| {
            record.cap = 9;
            record.key_issued_at = record.issued_at;
        })
        .cap(),
        9
    );
    assert!(accepted_record(|record| record.features = 1).is_mobile());
    // DESIGN.md section 13.2: a reader ignores the feature bits it does not know.
    assert!(accepted_record(|record| record.features = u32::MAX).is_mobile());
    assert!(!accepted_record(|record| record.features = 0xFFFF_FFFE).is_mobile());
}

#[test]
fn a_local_endpoint_is_an_address_and_a_port_in_one_spelling() {
    let cases = [
        ("", SyntaxError::NoPort),
        ("192.0.2.10", SyntaxError::NoPort),
        ("192.0.2.10:0", SyntaxError::Port),
        ("192.0.2.10:65536", SyntaxError::Port),
        ("192.0.2.010:51821", SyntaxError::Address),
        ("192.0.2:51821", SyntaxError::Address),
        ("[2001:DB8::10]:51821", SyntaxError::Address),
        ("[2001:0db8::10]:51821", SyntaxError::Address),
        ("[::ffff:192.0.2.10]:51821", SyntaxError::Address),
        ("[fe80::1%2]:51821", SyntaxError::Address),
        ("2001:db8::10:51821", SyntaxError::Character { index: 4 }),
        // A name is an endpoint, but not a node's own interface address.
        ("hub.example.net:51821", SyntaxError::Address),
    ];
    for (text, error) in cases {
        assert_eq!(
            broken_record(|record| record.local_endpoints[1] = text.into()),
            Rule::ItemSyntax {
                field: "local_endpoints",
                item: 1,
                error
            },
            "{text:?}"
        );
    }
    // Whether an address is usable is the sanitiser's call (DESIGN.md section 6.2), not a rule here.
    let odd = accepted_record(|record| {
        record.local_endpoints = vec!["127.0.0.1:1".into(), "[::]:65535".into()];
    });
    assert_eq!(odd.local_endpoints().len(), 2);
}

#[test]
fn a_record_lists_at_most_eight_local_endpoints() {
    let endpoints =
        |count: u8| -> Vec<String> { (1..=count).map(|host| format!("192.0.2.{host}:51821")).collect() };
    assert_eq!(
        broken_record(|record| record.local_endpoints = endpoints(9)),
        Rule::TooMany {
            field: "local_endpoints",
            got: 9,
            max: 8
        }
    );
    assert_eq!(
        accepted_record(|record| record.local_endpoints = endpoints(8))
            .local_endpoints()
            .len(),
        MAX_ENDPOINTS
    );
}

#[test]
fn a_record_expires_and_does_so_after_it_was_issued() {
    assert_eq!(
        broken_record(|record| record.not_after = 0),
        Rule::Missing { field: "not_after" }
    );
    let at_issue = Rule::EmptyValidity {
        issued_at: WallTime::from(1_800_000_000),
        not_after: WallTime::from(1_800_000_000),
    };
    assert_eq!(
        broken_record(|record| record.not_after = record.issued_at),
        at_issue
    );
    assert_eq!(
        broken_record(|record| record.not_after = 1_799_999_999),
        Rule::EmptyValidity {
            issued_at: WallTime::from(1_800_000_000),
            not_after: WallTime::from(1_799_999_999),
        }
    );
    let shortest = accepted_record(|record| record.not_after = record.issued_at + 1);
    assert_eq!(shortest.not_after().secs_since(shortest.issued_at()), Some(1));
}

#[test]
fn a_record_is_valid_for_90_days_at_most() {
    // ISSUES #10: without a ceiling one record signed under a wrong clock, or with a copied identity key,
    // would outlive every later record of its node.
    assert_eq!(NodeRecord::MAX_VALIDITY_SECS, 90 * 86_400);
    let longest = accepted_record(|record| record.not_after = record.issued_at + 90 * 86_400);
    assert_eq!(
        longest.not_after().secs_since(longest.issued_at()),
        Some(NodeRecord::MAX_VALIDITY_SECS)
    );
    let too_long = Rule::LongValidity {
        issued_at: WallTime::from(1_800_000_000),
        not_after: WallTime::from(1_807_776_001),
    };
    assert_eq!(
        broken_record(|record| record.not_after = record.issued_at + 90 * 86_400 + 1),
        too_long
    );
    assert_eq!(
        too_long.to_string(),
        "not_after 1807776001 is more than 7776000 seconds after issued_at 1800000000"
    );
    // The record of ISSUES #10, valid until the last second a `u64` counts, and one issued at 0.
    assert!(matches!(
        broken_record(|record| record.not_after = u64::MAX),
        Rule::LongValidity { .. }
    ));
    let at_epoch = accepted_record(|record| (record.issued_at, record.not_after) = (0, 90 * 86_400));
    assert_eq!(at_epoch.not_after(), WallTime::from(7_776_000));
    assert!(matches!(
        broken_record(|record| (record.issued_at, record.not_after) = (0, u64::MAX)),
        Rule::LongValidity { .. }
    ));
}

#[test]
fn a_record_has_expired_at_its_not_after_and_not_a_second_before() -> TestResult {
    let record: NodeRecord = validate(&base_record())?;
    assert!(!record.is_expired(WallTime::from(0)));
    assert!(!record.is_expired(WallTime::from(1_807_775_999)));
    assert!(record.is_expired(WallTime::from(1_807_776_000)));
    assert!(record.is_expired(WallTime::from(u64::MAX)));
    Ok(())
}

#[test]
fn a_record_s_payload_is_kept_with_fields_this_version_does_not_know() -> TestResult {
    let mut payload = base_record().encode_to_vec();
    // Field 100, a varint, as a newer agent might add it.
    payload.extend_from_slice(&[0xA0, 0x06, 0x01]);
    let record = NodeRecord::from_payload(payload.clone())?;
    assert_eq!(record.payload(), payload);
    // Two records with one sequence number and different bytes are different records.
    assert_ne!(record, validate(&base_record())?);
    assert!(format!("{record:?}").starts_with("NodeRecord { payload: <209 bytes>, mesh_id: MeshId(07"));
    Ok(())
}

/// The encoding of a valid message, made exactly `len` bytes long by a field at its end that this version
/// does not know. Only its size can be wrong.
fn padded(message: &impl Message, len: usize) -> Vec<u8> {
    let mut payload = message.encode_to_vec();
    // Field 100 as a length-delimited field: a two-byte key, a two-byte length, then the filling.
    let filling = len - payload.len() - 4;
    assert!((128..16_384).contains(&filling), "the length takes two bytes");
    payload.extend_from_slice(&[0xA2, 0x06]);
    payload.extend_from_slice(&[
        0x80 | u8::try_from(filling % 128).unwrap(),
        u8::try_from(filling / 128).unwrap(),
    ]);
    payload.resize(len, 0);
    payload
}

#[test]
fn a_record_is_accepted_at_4_kib_and_refused_one_byte_past_it() -> TestResult {
    let at_limit = NodeRecord::from_payload(padded(&base_record(), MAX_NODE_RECORD_LEN))?;
    assert_eq!(at_limit.payload().len(), 4096);

    let error = NodeRecord::from_payload(padded(&base_record(), MAX_NODE_RECORD_LEN + 1)).unwrap_err();
    let ValidationError::Decode(ObjectError::PayloadTooLong { kind, len, max }) = error else {
        panic!("{error:?}");
    };
    assert_eq!((kind, len, max), (SignedKind::NodeRecord, 4097, 4096));
    assert_eq!(
        error.to_string(),
        "node record payload is 4097 bytes long, the limit is 4096"
    );
    Ok(())
}

#[test]
fn a_record_error_names_the_field_and_the_rule_in_one_line() {
    let message = |edit: fn(&mut wire::NodeRecord)| {
        let mut record = base_record();
        edit(&mut record);
        validate::<NodeRecord>(&record)
            .expect_err("a broken record")
            .to_string()
    };
    assert_eq!(
        message(|record| record.wg_port = 0),
        "invalid node record: wg_port is 0, outside 1 to 65535"
    );
    assert_eq!(
        message(|record| record.gw_port = 0),
        "invalid node record: gw_pub and gw_port are not set together"
    );
    assert_eq!(
        message(|record| record.not_after = 5),
        "invalid node record: not_after 5 is not later than issued_at 1800000000"
    );
    assert_eq!(
        message(|record| record.local_endpoints[0] = "192.0.2.10".into()),
        "invalid node record: local_endpoints[0]: no port follows the host"
    );
    assert_eq!(
        message(|record| record.node_id = 0),
        "invalid node record: node_id: node id 0 is outside 1 to 65534"
    );
}

// ---------------------------------------------------------------------------------------------------------
// The redemption.

#[test]
fn the_base_redemption_is_valid_and_reads_back_field_by_field() -> TestResult {
    let redemption: Redemption = validate(&base_redemption())?;
    assert_eq!(redemption.mesh_id(), MeshId::from_bytes(MESH));
    assert_eq!(redemption.node_id().get(), 4);
    assert_eq!(redemption.identity_key().to_wire(), sig_key(0xB4));
    assert_eq!(redemption.time(), WallTime::from(1_800_000_300));
    assert_eq!(redemption.payload(), base_redemption().encode_to_vec());
    Ok(())
}

#[test]
fn a_redemption_s_fields_have_their_types() {
    let broken = |edit: fn(&mut wire::Redemption)| {
        let mut redemption = base_redemption();
        edit(&mut redemption);
        rule_of::<Redemption>(&redemption)
    };
    assert_eq!(
        broken(|redemption| redemption.mesh_id.clear()),
        wrong_length("mesh_id", "mesh id", 32, 0)
    );
    assert_eq!(broken(|redemption| redemption.node_id = 0), no_node_id(0));
    assert_eq!(
        broken(|redemption| redemption.node_id = 65_535),
        no_node_id(65_535)
    );
    assert_eq!(
        broken(|redemption| redemption.identity_pub.truncate(32)),
        wrong_length("identity_pub", "signature public key", 33, 32)
    );
    assert_eq!(
        broken(|redemption| redemption.identity_pub[0] = 7),
        Rule::Value {
            field: "identity_pub",
            error: ValueError::Unknown {
                what: "signature algorithm",
                got: 7
            }
        }
    );
    assert_eq!(
        validate::<Redemption>(&wire::Redemption::default())
            .unwrap_err()
            .to_string(),
        "invalid redemption: mesh_id: mesh id is 0 bytes long, expected 32"
    );
}

#[test]
fn a_redemption_is_accepted_at_256_bytes_and_refused_one_byte_past_it() {
    let at_limit = Redemption::from_payload(padded(&base_redemption(), MAX_REDEMPTION_LEN));
    assert!(at_limit.is_ok(), "{at_limit:?}");
    let error = Redemption::from_payload(padded(&base_redemption(), MAX_REDEMPTION_LEN + 1)).unwrap_err();
    assert!(
        matches!(
            error,
            ValidationError::Decode(ObjectError::PayloadTooLong {
                kind: SignedKind::Redemption,
                len: 257,
                max: 256
            })
        ),
        "{error:?}"
    );
}

// ---------------------------------------------------------------------------------------------------------
// The freshness statement.

#[test]
fn the_base_freshness_statement_is_valid_and_reads_back_field_by_field() -> TestResult {
    let statement: FreshnessStmt = validate(&base_freshness())?;
    assert_eq!(statement.mesh_id(), MeshId::from_bytes(MESH));
    assert_eq!(statement.serial().get(), 12);
    assert_eq!(statement.roster_hash().as_bytes(), &[0x33; 32]);
    assert_eq!(statement.time(), WallTime::from(1_800_003_600));
    assert_eq!(statement.payload(), base_freshness().encode_to_vec());
    Ok(())
}

#[test]
fn a_freshness_statement_s_fields_have_their_types() {
    let broken = |edit: fn(&mut wire::FreshnessStmt)| {
        let mut statement = base_freshness();
        edit(&mut statement);
        rule_of::<FreshnessStmt>(&statement)
    };
    assert_eq!(
        broken(|statement| statement.mesh_id.truncate(8)),
        wrong_length("mesh_id", "mesh id", 32, 8)
    );
    // No roster has serial 0, so no statement is about one.
    assert_eq!(
        broken(|statement| statement.serial = 0),
        Rule::Missing { field: "serial" }
    );
    assert_eq!(
        broken(|statement| statement.roster_hash.push(0)),
        wrong_length("roster_hash", "roster hash", 32, 33)
    );
    assert_eq!(
        broken(|statement| statement.roster_hash.clear()),
        wrong_length("roster_hash", "roster hash", 32, 0)
    );
    assert_eq!(
        validate::<FreshnessStmt>(&{
            let mut statement = base_freshness();
            statement.serial = 0;
            statement
        })
        .unwrap_err()
        .to_string(),
        "invalid freshness statement: serial is absent or zero"
    );
}

#[test]
fn a_freshness_statement_is_accepted_at_256_bytes_and_refused_one_byte_past_it() {
    let at_limit = FreshnessStmt::from_payload(padded(&base_freshness(), MAX_FRESHNESS_LEN));
    assert!(at_limit.is_ok(), "{at_limit:?}");
    let error = FreshnessStmt::from_payload(padded(&base_freshness(), MAX_FRESHNESS_LEN + 1)).unwrap_err();
    assert!(
        matches!(
            error,
            ValidationError::Decode(ObjectError::PayloadTooLong {
                kind: SignedKind::Freshness,
                len: 257,
                max: 256
            })
        ),
        "{error:?}"
    );
}

// ---------------------------------------------------------------------------------------------------------
// What the four objects have in common.

#[test]
fn each_validated_object_has_the_kind_of_its_wire_message() {
    assert_eq!(
        <hopak_proto::Roster as Validated>::KIND,
        <wire::Roster as Payload>::KIND
    );
    assert_eq!(<NodeRecord as Validated>::KIND, SignedKind::NodeRecord);
    assert_eq!(<Redemption as Validated>::KIND, SignedKind::Redemption);
    assert_eq!(<FreshnessStmt as Validated>::KIND, SignedKind::Freshness);
}

#[test]
fn bytes_that_are_no_message_of_the_kind_are_refused_with_the_decoder_s_cause() {
    fn check<T: Validated + std::fmt::Debug>() {
        // Field 1 as a length-delimited field that runs past the end. Field 1 is `mesh_id` in all three.
        let error = T::from_payload(vec![0x0A, 0x05, 0x01]).unwrap_err();
        let ValidationError::Decode(ObjectError::PayloadMalformed { kind, .. }) = &error else {
            panic!("{error:?}");
        };
        assert_eq!(*kind, T::KIND);
        let cause = error.source().expect("the protobuf decoder's error");
        assert!(cause.downcast_ref::<prost::DecodeError>().is_some(), "{cause:?}");
    }
    check::<NodeRecord>();
    check::<Redemption>();
    check::<FreshnessStmt>();
}

#[test]
fn groups_nested_as_deep_as_the_payload_is_long_are_refused_and_not_followed() {
    fn check<T: Validated + std::fmt::Debug>(max_len: usize) {
        // Field 100 as the start of a group, two bytes each and never closed: a decoder that followed every
        // level would recurse half as deep as the payload is long. A roster reads its format first, so for
        // it the format probe meets these bytes.
        let payload = [0xA3, 0x06].repeat(max_len / 2);
        assert_eq!(payload.len(), max_len);
        let error = T::from_payload(payload).unwrap_err();
        let ValidationError::Decode(ObjectError::PayloadMalformed { kind, .. }) = &error else {
            panic!("{error:?}");
        };
        assert_eq!(*kind, T::KIND);
    }
    check::<hopak_proto::Roster>(signed::MAX_ROSTER_LEN);
    check::<NodeRecord>(MAX_NODE_RECORD_LEN);
    check::<Redemption>(MAX_REDEMPTION_LEN);
    check::<FreshnessStmt>(MAX_FRESHNESS_LEN);
}

/// Checks that an accepted record says what its message says.
fn check_record(record: &NodeRecord, wire: &wire::NodeRecord) -> Result<(), TestCaseError> {
    prop_assert_eq!(record.payload(), wire.encode_to_vec());
    prop_assert_eq!(&Vec::from(record.mesh_id()), &wire.mesh_id);
    prop_assert_eq!(u32::from(record.node_id()), wire.node_id);
    prop_assert_eq!(record.seq().get(), wire.seq);
    prop_assert_eq!(&Vec::from(record.wg_key()), &wire.wg_pub);
    prop_assert_eq!(u32::from(record.wg_port()), wire.wg_port);
    let gateway = record.gateway();
    prop_assert_eq!(
        gateway
            .map(|gateway| Vec::from(gateway.key()))
            .unwrap_or_default(),
        wire.gw_pub.clone()
    );
    prop_assert_eq!(
        gateway.map(|gateway| u32::from(gateway.port())).unwrap_or(0),
        wire.gw_port
    );
    prop_assert_eq!(record.cap(), wire.cap);
    prop_assert_eq!(record.is_mobile(), wire.features & 1 == 1);
    let endpoints: Vec<String> = record.local_endpoints().iter().map(ToString::to_string).collect();
    prop_assert_eq!(&endpoints, &wire.local_endpoints);
    prop_assert_eq!(record.issued_at().as_secs(), wire.issued_at);
    prop_assert_eq!(record.not_after().as_secs(), wire.not_after);
    prop_assert!(record.not_after() > record.issued_at());
    prop_assert!(record.not_after().secs_since(record.issued_at()) <= Some(NodeRecord::MAX_VALIDITY_SECS));
    prop_assert_eq!(
        record.next_wg_key().map(Vec::from).unwrap_or_default(),
        wire.next_wg_pub.clone()
    );
    Ok(())
}

/// Overwrites one field of a record message with an arbitrary value.
fn overwrite(record: &mut wire::NodeRecord, field: u8, number: u32, text: &str, bytes: &[u8]) {
    let (text, bytes) = (text.to_owned(), bytes.to_vec());
    match field % 14 {
        0 => record.mesh_id = bytes,
        1 => record.node_id = number,
        2 => record.seq = u64::from(number),
        3 => record.wg_pub = bytes,
        4 => record.gw_pub = bytes,
        5 => record.wg_port = number,
        6 => record.gw_port = number,
        7 => record.cap = number,
        8 => record.features = number,
        9 => record.local_endpoints.push(text),
        10 => record.local_endpoints = vec![text; usize::try_from(number % 12).unwrap()],
        11 => record.issued_at = u64::from(number),
        12 => record.not_after = u64::from(number),
        _ => record.next_wg_pub = bytes,
    }
}

proptest! {
    #[test]
    fn an_arbitrary_record_message_is_judged_without_a_panic(wire in common::node_record()) {
        match validate::<NodeRecord>(&wire) {
            Ok(record) => check_record(&record, &wire)?,
            Err(ValidationError::Invalid { kind, entry, .. }) => {
                prop_assert_eq!((kind, entry), (SignedKind::NodeRecord, Entry::Object));
            }
            Err(error) => prop_assert!(false, "{:?}", error),
        }
    }

    #[test]
    fn a_valid_record_with_one_field_overwritten_is_accepted_whole_or_refused_by_a_rule(
        field in any::<u8>(),
        number in prop_oneof![0_u32..3, 65_530_u32..65_540, any::<u32>()],
        text in prop_oneof![
            "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}:[0-9]{1,5}",
            "\\[[0-9a-f:]{0,20}\\]:[0-9]{1,5}",
            common::text(24),
        ],
        bytes in prop_oneof![proptest::collection::vec(any::<u8>(), 31..=33), common::bytes(40)],
    ) {
        let mut wire = base_record();
        overwrite(&mut wire, field, number, &text, &bytes);
        match validate::<NodeRecord>(&wire) {
            Ok(record) => check_record(&record, &wire)?,
            Err(ValidationError::Invalid { kind, entry, .. }) => {
                prop_assert_eq!((kind, entry), (SignedKind::NodeRecord, Entry::Object));
            }
            Err(error) => prop_assert!(false, "{:?}", error),
        }
    }

    #[test]
    fn an_arbitrary_redemption_message_is_judged_without_a_panic(wire in common::redemption()) {
        match validate::<Redemption>(&wire) {
            Ok(redemption) => {
                prop_assert_eq!(redemption.payload(), wire.encode_to_vec());
                prop_assert_eq!(&Vec::from(redemption.mesh_id()), &wire.mesh_id);
                prop_assert_eq!(u32::from(redemption.node_id()), wire.node_id);
                prop_assert_eq!(&redemption.identity_key().to_wire(), &wire.identity_pub);
                prop_assert_eq!(redemption.time().as_secs(), wire.time);
            }
            Err(ValidationError::Invalid { kind, entry, .. }) => {
                prop_assert_eq!((kind, entry), (SignedKind::Redemption, Entry::Object));
            }
            Err(error) => prop_assert!(false, "{:?}", error),
        }
    }

    #[test]
    fn an_arbitrary_freshness_message_is_judged_without_a_panic(wire in common::freshness()) {
        match validate::<FreshnessStmt>(&wire) {
            Ok(statement) => {
                prop_assert_eq!(statement.payload(), wire.encode_to_vec());
                prop_assert_eq!(&Vec::from(statement.mesh_id()), &wire.mesh_id);
                prop_assert_eq!(statement.serial().get(), wire.serial);
                prop_assert_eq!(&Vec::from(statement.roster_hash()), &wire.roster_hash);
                prop_assert_eq!(statement.time().as_secs(), wire.time);
            }
            Err(ValidationError::Invalid { kind, entry, .. }) => {
                prop_assert_eq!((kind, entry), (SignedKind::Freshness, Entry::Object));
            }
            Err(error) => prop_assert!(false, "{:?}", error),
        }
    }

    #[test]
    fn a_small_object_with_fields_of_the_right_length_is_valid_unless_a_number_is_zero(
        node_id in any::<u32>(),
        serial in any::<u64>(),
        time in any::<u64>(),
        key in any::<[u8; 32]>(),
    ) {
        let redemption = wire::Redemption {
            mesh_id: MESH.to_vec(),
            node_id,
            identity_pub: [vec![1], key.to_vec()].concat(),
            time,
        };
        prop_assert_eq!(validate::<Redemption>(&redemption).is_ok(), (1..=65_534).contains(&node_id));
        let statement = wire::FreshnessStmt {
            mesh_id: MESH.to_vec(),
            serial,
            roster_hash: key.to_vec(),
            time,
            crl_number: 0,
        };
        prop_assert_eq!(validate::<FreshnessStmt>(&statement).is_ok(), serial != 0);
    }

    #[test]
    fn any_bytes_are_an_object_or_an_error(bytes in common::bytes(300)) {
        if let Ok(record) = NodeRecord::from_payload(bytes.clone()) {
            prop_assert_eq!(record.payload(), bytes.as_slice());
        }
        if let Ok(redemption) = Redemption::from_payload(bytes.clone()) {
            prop_assert_eq!(redemption.payload(), bytes.as_slice());
        }
        if let Ok(statement) = FreshnessStmt::from_payload(bytes.clone()) {
            prop_assert_eq!(statement.payload(), bytes.as_slice());
        }
    }

    #[test]
    fn a_damaged_record_payload_is_a_record_or_an_error(
        position in any::<proptest::sample::Index>(),
        byte in any::<u8>(),
        cut in proptest::option::of(any::<proptest::sample::Index>()),
    ) {
        let mut payload = base_record().encode_to_vec();
        let len = payload.len();
        payload[position.index(len)] = byte;
        payload.truncate(cut.map(|cut| cut.index(len)).unwrap_or(len));
        if let Ok(record) = NodeRecord::from_payload(payload.clone()) {
            prop_assert_eq!(record.payload(), payload.as_slice());
            prop_assert!(record.not_after() > record.issued_at());
            prop_assert!(record.wg_port() != 0 && record.cap() != 0);
            prop_assert!(record.local_endpoints().len() <= MAX_ENDPOINTS);
        }
    }
}
