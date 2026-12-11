//! The validated roster (DESIGN.md sections 3.2 and 13.2): one valid roster as the base case, one rejected
//! roster for every validation rule with the exact error, both sides of every bound, the lookups, and
//! properties over arbitrary and over generated valid rosters.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::unwrap_in_result,
    reason = "workspace member integration test"
)]

mod common;

use std::error::Error;

use hopak_proto::signed::{self, MAX_ROSTER_LEN, Validated};
use hopak_proto::{
    AddressError, AddressPlan, Entry, FreshnessMode, Host, MAX_ENDPOINTS, MAX_RELAY_ID, MeshId, NodeId,
    ObjectError, Params, Roles, Roster, Rule, SignedKind, SyntaxError, ValidationError, ValueError, WallTime,
    wire,
};
use proptest::prelude::*;
use prost::Message;

use crate::common::{MESH, base_roster, sig_key};

type TestResult = Result<(), Box<dyn Error>>;

/// Validates a roster message through its encoding, as a signer's payload would be.
fn validate(roster: &wire::Roster) -> Result<Roster, ValidationError> {
    Roster::from_payload(roster.encode_to_vec())
}

/// The base roster after one edit that must keep it valid.
fn accepted(edit: impl FnOnce(&mut wire::Roster)) -> Roster {
    let mut roster = base_roster();
    edit(&mut roster);
    validate(&roster).expect("the edit keeps every rule")
}

/// The base roster after one edit that must break a rule: the entry and the rule that validation names.
fn broken(edit: impl FnOnce(&mut wire::Roster)) -> (Entry, Rule) {
    let mut roster = base_roster();
    edit(&mut roster);
    match validate(&roster) {
        Err(ValidationError::Invalid {
            kind: SignedKind::Roster,
            entry,
            rule,
        }) => (entry, rule),
        other => panic!("expected a broken rule, got {other:?}"),
    }
}

/// The parameters of a roster message.
fn params(roster: &mut wire::Roster) -> &mut wire::Params {
    roster.params.as_mut().expect("the base roster has parameters")
}

fn node(id: u16) -> NodeId {
    NodeId::new(id).expect("a test node id")
}

const MEMBER_VPS: Entry = Entry::Member { index: 0 };
const MEMBER_HUB: Entry = Entry::Member { index: 1 };
const MEMBER_BOX2: Entry = Entry::Member { index: 2 };
const SPOKE_PHONE: Entry = Entry::Spoke { index: 0 };
const SPOKE_TABLET: Entry = Entry::Spoke { index: 1 };
const INVITE_LAPTOP: Entry = Entry::Invite { index: 0 };
const INVITE_VPS2: Entry = Entry::Invite { index: 1 };

/// A byte-string field of the wrong length, as `Rule::Value` reports it.
fn wrong_length(field: &'static str, what: &'static str, expected: usize, got: usize) -> Rule {
    Rule::Value {
        field,
        error: ValueError::Length { what, expected, got },
    }
}

/// A number outside its range, as `Rule::Range` reports it.
fn out_of_range(field: &'static str, got: u64, min: u64, max: u64) -> Rule {
    Rule::Range { field, got, min, max }
}

// ---------------------------------------------------------------------------------------------------------
// The base case.

#[test]
fn the_base_roster_is_valid_and_reads_back_field_by_field() -> TestResult {
    let roster = validate(&base_roster())?;

    assert_eq!(roster.mesh_id(), MeshId::from_bytes(MESH));
    assert_eq!(roster.serial().get(), 12);
    assert_eq!(roster.issued_at(), WallTime::from(1_800_000_000));
    assert_eq!(roster.policy_toml(), common::POLICY);
    assert_eq!(roster.writer(), "hopak 0.1.0");

    let authorities: Vec<Vec<u8>> = roster
        .authorities()
        .iter()
        .map(hopak_proto::SigPublicKey::to_wire)
        .collect();
    assert_eq!(authorities, [sig_key(0xA1), sig_key(0xA2)]);

    let params = roster.params();
    assert_eq!(params.mesh4().to_string(), "100.80.7.0/24");
    assert_eq!(params.mtu(), 1280);
    assert_eq!(params.dns_suffix().as_str(), "mesh.internal");
    assert_eq!(params.min_cap(), 1);
    assert_eq!(params.freshness_mode(), FreshnessMode::Warn);
    assert_eq!(params.freshness_ttl_s(), 14 * 24 * 3600);
    assert_eq!(params.freshness_quorum(), 1);
    assert_eq!((params.control_port(), params.sync_port()), (8765, 8767));

    // The lists keep the order of the roster: the VPS is listed before the hub.
    let names: Vec<&str> = roster
        .members()
        .iter()
        .map(|member| member.name().as_str())
        .collect();
    assert_eq!(names, ["vps", "hub", "box2"]);
    let vps = &roster.members()[0];
    assert_eq!(vps.node_id(), node(2));
    assert_eq!(vps.identity_key().to_wire(), sig_key(0xB2));
    assert_eq!(vps.roles(), Roles::RELAY | Roles::GATEWAY);
    assert!(vps.has_tag("infra") && !vps.has_tag("server"));
    let endpoints: Vec<String> = vps.static_endpoints().iter().map(ToString::to_string).collect();
    assert_eq!(endpoints, ["vps.example.net:51821", "203.0.113.7:51821"]);
    assert!(
        matches!(vps.static_endpoints()[0].host(), Host::Name(name) if name.as_str() == "vps.example.net")
    );
    assert_eq!(
        vps.static_endpoints()[1].socket_addr(),
        Some("203.0.113.7:51821".parse()?)
    );
    assert_eq!(
        vps.spoke_endpoint().map(ToString::to_string).as_deref(),
        Some("vps.example.net:51820")
    );
    assert_eq!(vps.min_record_seq().get(), 0);
    let hub = &roster.members()[1];
    assert_eq!((hub.node_id(), hub.roles()), (node(1), Roles::ALL));
    assert_eq!(hub.min_record_seq().get(), 1_799_000_000);
    assert_eq!(hub.tags(), []);
    let box2 = &roster.members()[2];
    assert_eq!((box2.node_id(), box2.roles()), (node(3), Roles::NONE));
    let tags: Vec<&str> = box2.tags().iter().map(hopak_proto::Tag::as_str).collect();
    assert_eq!(tags, ["server", "linux"]);
    assert_eq!(box2.static_endpoints(), []);
    assert_eq!(box2.spoke_endpoint(), None);

    let phone = &roster.spokes()[0];
    assert_eq!(
        (phone.node_id(), phone.name().as_str()),
        (node(20), "phone-stock")
    );
    assert_eq!(phone.wg_key().as_bytes(), &[0xC1; 32]);
    assert_eq!(phone.gateway(), node(1));
    assert_eq!(phone.psk_commit().as_bytes(), &[0xD1; 32]);
    assert_eq!(phone.not_after(), Some(WallTime::from(1_815_552_000)));
    assert_eq!(phone.renewals(), 2);
    assert!(!phone.exit());
    assert!(phone.has_tag("spoke"));
    let tablet = &roster.spokes()[1];
    assert_eq!((tablet.gateway(), tablet.not_after()), (node(2), None));
    assert!(!tablet.exit());

    let laptop = &roster.invites()[0];
    assert_eq!((laptop.node_id(), laptop.name().as_str()), (node(4), "laptop"));
    assert_eq!(laptop.cred_key().to_wire(), sig_key(0xE1));
    assert_eq!(laptop.wg_key().as_bytes(), &[0xF1; 32]);
    assert_eq!(laptop.roles(), Roles::NONE);
    assert_eq!(laptop.not_after(), WallTime::from(1_800_000_900));
    assert_eq!(laptop.dial_endpoint(), None);
    assert_eq!(laptop.tags().len(), 1);
    let vps2 = &roster.invites()[1];
    assert_eq!(vps2.roles(), Roles::RELAY);
    assert_eq!(
        vps2.dial_endpoint().and_then(hopak_proto::Endpoint::socket_addr),
        Some("[2001:db8::5]:51821".parse()?)
    );

    assert_eq!(roster.tombstones(), [node(7), node(9)]);
    Ok(())
}

#[test]
fn the_base_roster_is_the_committed_fuzz_seed_which_protoc_wrote() -> TestResult {
    // The seed is what `protoc --encode=hopak.v1.Roster` (libprotoc 36.1) writes for the base roster in
    // text format, `tests/vectors/roster.txtpb`, so a second encoder agrees with the fixture byte for byte.
    let seed = include_bytes!("../fuzz/corpus/model/roster");
    assert_eq!(signed::encode_payload(&base_roster())?, seed);
    assert_eq!(Roster::from_payload(seed.to_vec())?, validate(&base_roster())?);
    Ok(())
}

#[test]
fn the_payload_is_kept_byte_for_byte_with_fields_this_version_does_not_know() -> TestResult {
    let mut payload = base_roster().encode_to_vec();
    // Field 100, a varint, as a newer admin tool might add it.
    payload.extend_from_slice(&[0xA0, 0x06, 0x01]);
    let roster = Roster::from_payload(payload.clone())?;
    assert_eq!(roster.payload(), payload);
    assert_eq!(roster.hash_input(), payload);
    // A re-encoding of the decoded message would have lost the field, and with it the signature.
    let decoded: wire::Roster = signed::decode_payload(&payload)?;
    assert_eq!(decoded.encode_to_vec().len() + 3, payload.len());
    // Two payloads are two rosters, even when every field this version knows is equal.
    assert_ne!(roster, validate(&base_roster())?);
    Ok(())
}

#[test]
fn the_debug_form_shows_the_size_of_the_payload_and_not_its_bytes() -> TestResult {
    let roster = validate(&base_roster())?;
    let shown = format!("{roster:?}");
    assert!(
        shown.starts_with("Roster { payload: <1061 bytes>, mesh_id: MeshId(0707"),
        "{shown}"
    );
    assert!(shown.contains("NodeName(\"phone-stock\")"), "{shown}");
    Ok(())
}

#[test]
fn a_roster_is_a_validated_object_of_kind_roster() -> TestResult {
    fn kind_of<T: Validated>(_: &T) -> SignedKind {
        T::KIND
    }
    let payload = base_roster().encode_to_vec();
    let roster = <Roster as Validated>::from_payload(payload.clone())?;
    assert_eq!(kind_of(&roster), SignedKind::Roster);
    assert_eq!(Validated::payload(&roster), payload);
    assert_eq!(Validated::mesh_id(&roster), MeshId::from_bytes(MESH));
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------
// Format, size and encoding.

#[test]
fn an_unknown_format_is_its_own_error_and_nothing_else_is_judged() {
    // Everything else in this roster is wrong as well, and none of it is reported: format 2 may give every
    // other field another meaning.
    let newer = wire::Roster {
        format: 2,
        mesh_id: vec![1, 2, 3],
        members: vec![wire::Member::default()],
        tombstones: vec![0],
        ..Default::default()
    };
    let error = validate(&newer).unwrap_err();
    assert!(
        matches!(error, ValidationError::UnknownFormat { got: 2 }),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "roster format 2 is unknown: this version reads format 1"
    );
    assert!(error.source().is_none());

    let mut roster = base_roster();
    roster.format = u32::MAX;
    let error = validate(&roster).unwrap_err();
    assert!(
        matches!(error, ValidationError::UnknownFormat { got: u32::MAX }),
        "{error:?}"
    );
    assert_eq!(Roster::FORMAT, 1);
}

#[test]
fn a_roster_without_a_format_is_invalid_and_calls_for_no_upgrade() {
    assert_eq!(
        broken(|roster| roster.format = 0),
        (Entry::Object, Rule::Missing { field: "format" })
    );
}

/// The field `format` with the number 1, as every roster of this version starts.
const FORMAT_1: &[u8] = &[0x08, 0x01];
/// The field `format` with the number 2.
const FORMAT_2: &[u8] = &[0x08, 0x02];

/// Fields of a roster in encodings that format 1 does not give them. Each is a well-formed protobuf field,
/// and each makes a payload that holds it undecodable as a roster of format 1.
const OTHER_SHAPES: [&[u8]; 7] = [
    // Field 2, `mesh_id`, as a number.
    &[0x10, 0x01],
    // Field 3, `serial`, as a byte string.
    &[0x1A, 0x01, 0x00],
    // Field 6, `params`, as a number.
    &[0x30, 0x07],
    // Field 7, `members`, as four fixed bytes.
    &[0x3D, 0x01, 0x02, 0x03, 0x04],
    // Field 7, `members`, as a byte string that is no member: its first field breaks off.
    &[0x3A, 0x02, 0x08, 0x80],
    // Field 10, `tombstones`, as eight fixed bytes.
    &[0x51, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
    // Field 11, `policy_toml`, as bytes that are not UTF-8.
    &[0x5A, 0x02, 0xFF, 0xFE],
];

#[test]
fn a_newer_format_is_recognised_whatever_shape_its_other_fields_have() {
    for other in OTHER_SHAPES {
        // With the format of this version the payload is no roster message at all.
        let error = Roster::from_payload([FORMAT_1, other].concat()).unwrap_err();
        assert!(
            matches!(
                error,
                ValidationError::Decode(ObjectError::PayloadMalformed {
                    kind: SignedKind::Roster,
                    ..
                })
            ),
            "{other:02X?}: {error:?}"
        );
        // With a newer one it is a roster this version cannot read, which calls for an upgrade and not for
        // a count of malformed objects: the format is read before anything else is decoded.
        for payload in [[FORMAT_2, other].concat(), [other, FORMAT_2].concat()] {
            let error = Roster::from_payload(payload).unwrap_err();
            assert!(
                matches!(error, ValidationError::UnknownFormat { got: 2 }),
                "{other:02X?}: {error:?}"
            );
        }
        // Without a format there is nothing to judge the other fields by.
        let error = Roster::from_payload(other.to_vec()).unwrap_err();
        assert!(
            matches!(
                error,
                ValidationError::Invalid {
                    kind: SignedKind::Roster,
                    entry: Entry::Object,
                    rule: Rule::Missing { field: "format" }
                }
            ),
            "{other:02X?}: {error:?}"
        );
    }
}

#[test]
fn a_payload_whose_format_cannot_be_read_is_no_message_and_calls_for_no_upgrade() {
    let unreadable: [&[u8]; 4] = [
        // Format 2, then a field that runs past the end: the payload is not a sequence of fields.
        &[0x08, 0x02, 0x12, 0x05, 0x01],
        // Format 2, then field number 0, which no message has.
        &[0x08, 0x02, 0x00, 0x00],
        // Field 1 as a byte string: the format is no number.
        &[0x0A, 0x01, 0x02],
        // Field 1 as a number that breaks off.
        &[0x08, 0x82],
    ];
    for payload in unreadable {
        let error = Roster::from_payload(payload.to_vec()).unwrap_err();
        assert!(
            matches!(
                error,
                ValidationError::Decode(ObjectError::PayloadMalformed {
                    kind: SignedKind::Roster,
                    ..
                })
            ),
            "{payload:02X?}: {error:?}"
        );
        assert!(error.source().is_some(), "{payload:02X?}");
    }
}

#[test]
fn the_format_that_counts_is_the_last_one_as_for_any_protobuf_field() -> TestResult {
    let base = base_roster().encode_to_vec();
    assert!(base.starts_with(FORMAT_1));
    // The probe and the decoder read one number: a later `format` replaces an earlier one for both.
    let error = Roster::from_payload([base.as_slice(), FORMAT_2].concat()).unwrap_err();
    assert!(
        matches!(error, ValidationError::UnknownFormat { got: 2 }),
        "{error:?}"
    );
    let payload = [FORMAT_2, base.as_slice()].concat();
    let roster = Roster::from_payload(payload.clone())?;
    assert_eq!(roster.payload(), payload);
    assert_eq!(roster.members().len(), 3);
    Ok(())
}

/// The base roster with its policy text padded so that the payload is exactly `len` bytes long.
fn roster_of_len(len: usize) -> wire::Roster {
    let mut roster = base_roster();
    // Start a little short: the length prefix of the text grows with it.
    let padding = len - roster.encoded_len() - 8;
    roster.policy_toml.push_str(&"#".repeat(padding));
    while roster.encoded_len() < len {
        roster.policy_toml.push('#');
    }
    assert_eq!(roster.encoded_len(), len);
    roster
}

#[test]
fn a_roster_is_accepted_at_128_kib_and_refused_one_byte_past_it() -> TestResult {
    let at_limit = validate(&roster_of_len(MAX_ROSTER_LEN))?;
    assert_eq!(at_limit.payload().len(), 128 * 1024);

    // Every rule holds for this one too; only its size is wrong.
    let error = validate(&roster_of_len(MAX_ROSTER_LEN + 1)).unwrap_err();
    let ValidationError::Decode(ObjectError::PayloadTooLong { kind, len, max }) = error else {
        panic!("{error:?}");
    };
    assert_eq!((kind, len, max), (SignedKind::Roster, 131_073, 131_072));
    assert_eq!(
        error.to_string(),
        "roster payload is 131073 bytes long, the limit is 131072"
    );

    // The limit comes before the format: nothing of a longer payload is read, whatever format it claims.
    let mut newer = roster_of_len(MAX_ROSTER_LEN + 1);
    newer.format = 2;
    let error = validate(&newer).unwrap_err();
    assert!(
        matches!(
            error,
            ValidationError::Decode(ObjectError::PayloadTooLong { len: 131_073, .. })
        ),
        "{error:?}"
    );
    newer.policy_toml.pop();
    let error = validate(&newer).unwrap_err();
    assert!(
        matches!(error, ValidationError::UnknownFormat { got: 2 }),
        "{error:?}"
    );
    Ok(())
}

#[test]
fn bytes_that_are_no_roster_message_are_refused_with_the_decoder_s_cause() {
    // Field 2, the mesh id, with a length that runs past the end.
    let error = Roster::from_payload(vec![0x12, 0x05, 0x01]).unwrap_err();
    assert!(
        matches!(
            error,
            ValidationError::Decode(ObjectError::PayloadMalformed {
                kind: SignedKind::Roster,
                ..
            })
        ),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "roster payload is not a valid message");
    let cause = error.source().expect("the protobuf decoder's error");
    assert!(cause.downcast_ref::<prost::DecodeError>().is_some(), "{cause:?}");
}

#[test]
fn the_empty_payload_is_a_roster_without_a_format() {
    let error = Roster::from_payload(Vec::new()).unwrap_err();
    assert!(
        matches!(
            error,
            ValidationError::Invalid {
                kind: SignedKind::Roster,
                entry: Entry::Object,
                rule: Rule::Missing { field: "format" }
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "invalid roster: format is absent or zero");
}

// ---------------------------------------------------------------------------------------------------------
// The roster's own fields.

#[test]
fn a_mesh_id_is_32_bytes() {
    assert_eq!(
        broken(|roster| roster.mesh_id.truncate(31)),
        (Entry::Object, wrong_length("mesh_id", "mesh id", 32, 31))
    );
    assert_eq!(
        broken(|roster| roster.mesh_id.clear()),
        (Entry::Object, wrong_length("mesh_id", "mesh id", 32, 0))
    );
}

#[test]
fn a_serial_of_zero_is_no_roster_s_serial() {
    assert_eq!(
        broken(|roster| roster.serial = 0),
        (Entry::Object, Rule::Missing { field: "serial" })
    );
    assert_eq!(accepted(|roster| roster.serial = 1).serial().get(), 1);
    assert_eq!(
        accepted(|roster| roster.serial = u64::MAX).serial().get(),
        u64::MAX
    );
}

#[test]
fn a_roster_names_at_least_one_authority() {
    assert_eq!(
        broken(|roster| roster.authorities.clear()),
        (Entry::Object, Rule::Missing { field: "authorities" })
    );
    assert_eq!(
        accepted(|roster| roster.authorities.truncate(1))
            .authorities()
            .len(),
        1
    );
}

#[test]
fn an_authority_is_a_signature_public_key_with_a_known_type_byte() {
    // Without the type byte the first key byte is read as the type.
    assert_eq!(
        broken(|roster| roster.authorities[1] = vec![0xA2; 32]),
        (
            Entry::Authority { rank: 1 },
            Rule::Value {
                field: "authorities",
                error: ValueError::Unknown {
                    what: "signature algorithm",
                    got: 0xA2
                }
            }
        )
    );
    assert_eq!(
        broken(|roster| roster.authorities[0].truncate(32)),
        (
            Entry::Authority { rank: 0 },
            wrong_length("authorities", "signature public key", 33, 32)
        )
    );
    assert_eq!(
        broken(|roster| roster.authorities[1].clear()),
        (
            Entry::Authority { rank: 1 },
            wrong_length("authorities", "signature public key", 33, 0)
        )
    );
}

#[test]
fn an_authority_stands_once_so_that_its_rank_is_one_number() {
    assert_eq!(
        broken(|roster| roster.authorities.push(sig_key(0xA1))),
        (
            Entry::Authority { rank: 2 },
            Rule::DuplicateKey {
                field: "authorities",
                first: Entry::Authority { rank: 0 }
            }
        )
    );
}

#[test]
fn a_roster_has_parameters() {
    assert_eq!(
        broken(|roster| roster.params = None),
        (Entry::Object, Rule::Missing { field: "params" })
    );
}

// ---------------------------------------------------------------------------------------------------------
// Parameters.

#[test]
fn the_mesh_prefix_is_a_slash_16_to_24_inside_the_shared_space_in_one_spelling() {
    let cases = [
        ("", AddressError::Syntax),
        ("100.80.7.0", AddressError::Syntax),
        ("100.80.7.0/024", AddressError::Syntax),
        ("100.80.7.0/25", AddressError::PrefixLen { got: 25 }),
        ("100.80.0.0/15", AddressError::PrefixLen { got: 15 }),
        (
            "100.80.7.1/24",
            AddressError::HostBits {
                network: [100, 80, 7, 1].into(),
                prefix_len: 24,
            },
        ),
        (
            "10.8.0.0/24",
            AddressError::OutsideSharedSpace {
                network: [10, 8, 0, 0].into(),
                prefix_len: 24,
            },
        ),
    ];
    for (text, error) in cases {
        assert_eq!(
            broken(|roster| params(roster).mesh4 = text.into()),
            (
                Entry::Params,
                Rule::Address {
                    field: "mesh4",
                    error
                }
            ),
            "{text:?}"
        );
    }
    let wide = accepted(|roster| params(roster).mesh4 = "100.64.0.0/16".into());
    assert_eq!(wide.address_plan().mesh4().max_node_id(), NodeId::MAX);
}

#[test]
fn the_mtu_lies_between_the_ipv6_minimum_and_1420() {
    for mtu in [0, 576, 1279, 1421, 1500, 65_536, u32::MAX] {
        assert_eq!(
            broken(|roster| params(roster).mtu = mtu),
            (Entry::Params, out_of_range("mtu", u64::from(mtu), 1280, 1420)),
            "{mtu}"
        );
    }
    assert_eq!(accepted(|roster| params(roster).mtu = 1280).params().mtu(), 1280);
    assert_eq!(accepted(|roster| params(roster).mtu = 1420).params().mtu(), 1420);
    assert_eq!((Params::MIN_MTU, Params::MAX_MTU), (1280, 1420));
}

#[test]
fn the_dns_suffix_is_a_dns_name_that_leaves_room_for_a_node_name() {
    let cases = [
        ("", SyntaxError::Empty),
        ("Mesh.internal", SyntaxError::Character { index: 0 }),
        ("mesh.inter_nal", SyntaxError::Character { index: 10 }),
        ("mesh.internal.", SyntaxError::EmptyLabel),
        (".mesh.internal", SyntaxError::EmptyLabel),
        ("mesh..internal", SyntaxError::EmptyLabel),
        ("mesh.-internal", SyntaxError::Hyphen),
        ("mesh.1nternal", SyntaxError::NumericLabel),
        ("192.0.2.1", SyntaxError::NumericLabel),
    ];
    for (text, error) in cases {
        assert_eq!(
            broken(|roster| params(roster).dns_suffix = text.into()),
            (
                Entry::Params,
                Rule::Syntax {
                    field: "dns_suffix",
                    error
                }
            ),
            "{text:?}"
        );
    }
    // 189 characters: three labels of 61 and one of 3, with three dots.
    let label = "a".repeat(61);
    let longest = format!("{label}.{label}.{label}.abc");
    assert_eq!(longest.len(), Params::MAX_DNS_SUFFIX_LEN);
    assert_eq!(
        accepted(|roster| params(roster).dns_suffix.clone_from(&longest))
            .params()
            .dns_suffix()
            .as_str(),
        longest
    );
    assert_eq!(
        broken(|roster| params(roster).dns_suffix = format!("{longest}d")),
        (
            Entry::Params,
            Rule::Syntax {
                field: "dns_suffix",
                error: SyntaxError::TooLong { len: 190, max: 189 }
            }
        )
    );
    assert_eq!(
        accepted(|roster| params(roster).dns_suffix = "internal".into())
            .params()
            .dns_suffix()
            .labels()
            .count(),
        1
    );
}

#[test]
fn the_capability_floor_starts_at_1() {
    assert_eq!(
        broken(|roster| params(roster).min_cap = 0),
        (Entry::Params, out_of_range("min_cap", 0, 1, u64::from(u32::MAX)))
    );
    assert_eq!(
        accepted(|roster| params(roster).min_cap = 7).params().min_cap(),
        7
    );
}

#[test]
fn the_freshness_mode_is_warn_or_enforce() {
    for mode in [0, 3, u32::MAX] {
        assert_eq!(
            broken(|roster| params(roster).freshness_mode = mode),
            (
                Entry::Params,
                Rule::Value {
                    field: "freshness_mode",
                    error: ValueError::Unknown {
                        what: "freshness mode",
                        got: mode
                    }
                }
            ),
            "{mode}"
        );
    }
    assert_eq!(
        accepted(|roster| params(roster).freshness_mode = 2)
            .params()
            .freshness_mode(),
        FreshnessMode::Enforce
    );
}

#[test]
fn the_freshness_limit_is_at_least_the_hour_between_two_statements() {
    for limit in [0, 1, 3599] {
        assert_eq!(
            broken(|roster| params(roster).freshness_ttl_s = limit),
            (
                Entry::Params,
                out_of_range("freshness_ttl_s", u64::from(limit), 3600, u64::from(u32::MAX))
            ),
            "{limit}"
        );
    }
    assert_eq!(
        accepted(|roster| params(roster).freshness_ttl_s = 3600)
            .params()
            .freshness_ttl_s(),
        Params::MIN_FRESHNESS_TTL_S
    );
    assert_eq!(
        accepted(|roster| params(roster).freshness_ttl_s = u32::MAX)
            .params()
            .freshness_ttl_s(),
        u32::MAX
    );
}

#[test]
fn the_freshness_quorum_is_at_least_one_witness() {
    assert_eq!(
        broken(|roster| params(roster).freshness_quorum = 0),
        (
            Entry::Params,
            out_of_range("freshness_quorum", 0, 1, u64::from(u32::MAX))
        )
    );
    assert_eq!(
        accepted(|roster| params(roster).freshness_quorum = 2)
            .params()
            .freshness_quorum(),
        2
    );
}

#[test]
fn the_post_quantum_mode_is_off_and_no_other_value_is_ignored() {
    for mode in [1, 2, u32::MAX] {
        assert_eq!(
            broken(|roster| params(roster).pq_mode = mode),
            (
                Entry::Params,
                Rule::Value {
                    field: "pq_mode",
                    error: ValueError::Unknown {
                        what: "post-quantum mode",
                        got: mode
                    }
                }
            ),
            "{mode}"
        );
    }
}

#[test]
fn the_control_and_sync_ports_are_two_different_ports() {
    for port in [0, 65_536, u32::MAX] {
        assert_eq!(
            broken(|roster| params(roster).control_port = port),
            (
                Entry::Params,
                out_of_range("control_port", u64::from(port), 1, 65_535)
            ),
            "{port}"
        );
        assert_eq!(
            broken(|roster| params(roster).sync_port = port),
            (
                Entry::Params,
                out_of_range("sync_port", u64::from(port), 1, 65_535)
            ),
            "{port}"
        );
    }
    assert_eq!(
        broken(|roster| params(roster).sync_port = 8765),
        (Entry::Params, Rule::SamePort { port: 8765 })
    );
    let edge = accepted(|roster| {
        params(roster).control_port = 1;
        params(roster).sync_port = 65_535;
    });
    assert_eq!(
        (edge.params().control_port(), edge.params().sync_port()),
        (1, u16::MAX)
    );
}

// ---------------------------------------------------------------------------------------------------------
// Node ids and the address plan.

#[test]
fn a_node_id_is_a_number_from_1_to_65534() {
    for id in [0, 65_535, 65_536, u32::MAX] {
        let rule = Rule::Value {
            field: "node_id",
            error: ValueError::NodeId { got: id },
        };
        assert_eq!(
            broken(|roster| roster.members[2].node_id = id),
            (MEMBER_BOX2, rule)
        );
        assert_eq!(
            broken(|roster| roster.spokes[0].node_id = id),
            (SPOKE_PHONE, rule)
        );
        assert_eq!(
            broken(|roster| roster.invites[1].node_id = id),
            (INVITE_VPS2, rule)
        );
        let tombstone = Rule::Value {
            field: "tombstones",
            error: ValueError::NodeId { got: id },
        };
        assert_eq!(
            broken(|roster| roster.tombstones[1] = id),
            (Entry::Tombstone { index: 1 }, tombstone)
        );
    }
}

#[test]
fn a_live_node_id_has_an_ipv4_address_in_the_mesh_prefix() {
    // The base mesh is a /24: 254 is its last host number.
    let rule = Rule::Address {
        field: "node_id",
        error: AddressError::NoIpv4 {
            node: node(255),
            prefix_len: 24,
            max: node(254),
        },
    };
    assert_eq!(
        broken(|roster| roster.members[2].node_id = 255),
        (MEMBER_BOX2, rule)
    );
    assert_eq!(
        broken(|roster| roster.spokes[1].node_id = 255),
        (SPOKE_TABLET, rule)
    );
    assert_eq!(
        broken(|roster| roster.invites[0].node_id = 255),
        (INVITE_LAPTOP, rule)
    );

    let last = accepted(|roster| roster.members[2].node_id = 254);
    assert!(last.member(node(254)).is_some());
    // The same id is fine in a wider mesh.
    let wide = accepted(|roster| {
        params(roster).mesh4 = "100.80.0.0/23".into();
        roster.members[2].node_id = 255;
    });
    assert_eq!(
        wide.address_plan()
            .app(node(255))
            .map(|(v4, _)| v4.to_string())
            .as_deref(),
        Ok("100.80.0.255")
    );
}

#[test]
fn a_tombstone_may_lie_above_the_mesh_prefix_so_that_it_outlives_a_narrower_one() {
    let roster = accepted(|roster| roster.tombstones.push(60_000));
    assert!(roster.is_tombstoned(node(60_000)));
    assert_eq!(roster.tombstones(), [node(7), node(9), node(60_000)]);
}

#[test]
fn a_node_id_stands_once_across_members_spokes_invites_and_tombstones() {
    let held = |node_id: u16, first: Entry| Rule::DuplicateNodeId {
        node: node(node_id),
        first,
    };
    // Within one list.
    assert_eq!(
        broken(|roster| roster.members[2].node_id = 1),
        (MEMBER_BOX2, held(1, MEMBER_HUB))
    );
    assert_eq!(
        broken(|roster| roster.spokes[1].node_id = 20),
        (SPOKE_TABLET, held(20, SPOKE_PHONE))
    );
    assert_eq!(
        broken(|roster| roster.invites[1].node_id = 4),
        (INVITE_VPS2, held(4, INVITE_LAPTOP))
    );
    assert_eq!(
        broken(|roster| roster.tombstones[1] = 7),
        (
            Entry::Tombstone { index: 1 },
            held(7, Entry::Tombstone { index: 0 })
        )
    );
    // Across lists, in the order in which they are read.
    assert_eq!(
        broken(|roster| roster.spokes[0].node_id = 3),
        (SPOKE_PHONE, held(3, MEMBER_BOX2))
    );
    assert_eq!(
        broken(|roster| roster.invites[0].node_id = 2),
        (INVITE_LAPTOP, held(2, MEMBER_VPS))
    );
    assert_eq!(
        broken(|roster| roster.invites[0].node_id = 21),
        (INVITE_LAPTOP, held(21, SPOKE_TABLET))
    );
}

#[test]
fn a_tombstoned_node_id_is_never_live_again() {
    let held = |node_id: u16, first: Entry| Rule::DuplicateNodeId {
        node: node(node_id),
        first,
    };
    assert_eq!(
        broken(|roster| roster.tombstones[0] = 3),
        (Entry::Tombstone { index: 0 }, held(3, MEMBER_BOX2))
    );
    assert_eq!(
        broken(|roster| roster.tombstones[1] = 20),
        (Entry::Tombstone { index: 1 }, held(20, SPOKE_PHONE))
    );
    assert_eq!(
        broken(|roster| roster.tombstones.push(5)),
        (Entry::Tombstone { index: 2 }, held(5, INVITE_VPS2))
    );
}

// ---------------------------------------------------------------------------------------------------------
// Names and tags.

#[test]
fn a_name_is_one_dns_label_in_lower_case() {
    let cases = [
        (String::new(), SyntaxError::Empty),
        ("Box2".into(), SyntaxError::Character { index: 0 }),
        ("box_2".into(), SyntaxError::Character { index: 3 }),
        ("box.2".into(), SyntaxError::Character { index: 3 }),
        ("box 2".into(), SyntaxError::Character { index: 3 }),
        ("bøx".into(), SyntaxError::Character { index: 1 }),
        ("*".into(), SyntaxError::Character { index: 0 }),
        ("tag:x".into(), SyntaxError::Character { index: 3 }),
        ("-box".into(), SyntaxError::Hyphen),
        ("box-".into(), SyntaxError::Hyphen),
        ("-".into(), SyntaxError::Hyphen),
        ("a".repeat(64), SyntaxError::TooLong { len: 64, max: 63 }),
    ];
    for (name, error) in cases {
        let rule = Rule::Syntax { field: "name", error };
        assert_eq!(
            broken(|roster| roster.members[2].name.clone_from(&name)),
            (MEMBER_BOX2, rule),
            "{name:?}"
        );
        assert_eq!(
            broken(|roster| roster.spokes[0].name.clone_from(&name)),
            (SPOKE_PHONE, rule),
            "{name:?}"
        );
        assert_eq!(
            broken(|roster| roster.invites[0].name.clone_from(&name)),
            (INVITE_LAPTOP, rule),
            "{name:?}"
        );
    }
    for name in ["b", "2", "box-2", "x--y", &"a".repeat(63)] {
        let roster = accepted(|roster| roster.members[2].name = name.into());
        assert!(roster.member_by_name(name).is_some(), "{name:?}");
    }
}

#[test]
fn a_name_stands_once_across_members_spokes_and_invites() {
    assert_eq!(
        broken(|roster| roster.members[2].name = "hub".into()),
        (MEMBER_BOX2, Rule::DuplicateName { first: MEMBER_HUB })
    );
    assert_eq!(
        broken(|roster| roster.spokes[0].name = "box2".into()),
        (SPOKE_PHONE, Rule::DuplicateName { first: MEMBER_BOX2 })
    );
    assert_eq!(
        broken(|roster| roster.spokes[1].name = "phone-stock".into()),
        (SPOKE_TABLET, Rule::DuplicateName { first: SPOKE_PHONE })
    );
    assert_eq!(
        broken(|roster| roster.invites[0].name = "tablet-stock".into()),
        (INVITE_LAPTOP, Rule::DuplicateName { first: SPOKE_TABLET })
    );
    assert_eq!(
        broken(|roster| roster.invites[1].name = "laptop".into()),
        (INVITE_VPS2, Rule::DuplicateName { first: INVITE_LAPTOP })
    );
}

#[test]
fn a_tag_has_the_syntax_of_a_name_and_stands_once_in_its_entry() {
    let bad_second = |error| Rule::ItemSyntax {
        field: "tags",
        item: 1,
        error,
    };
    let cases = [
        ("", SyntaxError::Empty),
        ("Linux", SyntaxError::Character { index: 0 }),
        ("tag:linux", SyntaxError::Character { index: 3 }),
        ("linux-", SyntaxError::Hyphen),
    ];
    for (tag, error) in cases {
        assert_eq!(
            broken(|roster| roster.members[2].tags[1] = tag.into()),
            (MEMBER_BOX2, bad_second(error)),
            "{tag:?}"
        );
        assert_eq!(
            broken(|roster| roster.spokes[0].tags.push(tag.into())),
            (SPOKE_PHONE, bad_second(error)),
            "{tag:?}"
        );
        assert_eq!(
            broken(|roster| roster.invites[0].tags.push(tag.into())),
            (INVITE_LAPTOP, bad_second(error)),
            "{tag:?}"
        );
    }
    assert_eq!(
        broken(|roster| roster.members[2].tags.push("server".into())),
        (MEMBER_BOX2, Rule::DuplicateTag { item: 2, first: 0 })
    );
    assert_eq!(
        broken(|roster| roster.spokes[1].tags.push("spoke".into())),
        (SPOKE_TABLET, Rule::DuplicateTag { item: 1, first: 0 })
    );
    assert_eq!(
        broken(|roster| roster.invites[1].tags.push("infra".into())),
        (INVITE_VPS2, Rule::DuplicateTag { item: 1, first: 0 })
    );
    // One tag on two entries is what tags are for.
    assert!(accepted(|roster| roster.members[1].tags.push("server".into())).members()[1].has_tag("server"));
}

#[test]
fn an_entry_has_a_tag_only_when_the_whole_tag_is_asked_for() -> TestResult {
    // The policy selector `tag:x` rests on this: a part of a tag, or a tag and more, selects nothing.
    let roster = validate(&base_roster())?;
    let vps = &roster.members()[0];
    assert!(vps.has_tag("infra"));
    for other in [
        "",
        "i",
        "inf",
        "infr",
        "infra-",
        "infrared",
        "Infra",
        "tag:infra",
        "server",
    ] {
        assert!(!vps.has_tag(other), "{other:?}");
    }
    let box2 = &roster.members()[2];
    assert!(box2.has_tag("server") && box2.has_tag("linux"));
    assert!(!box2.has_tag("lin") && !box2.has_tag("serverlinux"));
    assert!(!roster.members()[1].has_tag(""));

    let phone = &roster.spokes()[0];
    assert!(phone.has_tag("spoke"));
    for other in ["", "s", "spo", "spokes", "Spoke", "kind:spoke", "infra"] {
        assert!(!phone.has_tag(other), "{other:?}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------
// Keys.

#[test]
fn a_member_s_identity_key_is_a_signature_public_key_that_no_other_member_has() {
    assert_eq!(
        broken(|roster| roster.members[2].identity_pub.truncate(32)),
        (
            MEMBER_BOX2,
            wrong_length("identity_pub", "signature public key", 33, 32)
        )
    );
    assert_eq!(
        broken(|roster| roster.members[2].identity_pub[0] = 6),
        (
            MEMBER_BOX2,
            Rule::Value {
                field: "identity_pub",
                error: ValueError::Unknown {
                    what: "signature algorithm",
                    got: 6
                }
            }
        )
    );
    assert_eq!(
        broken(|roster| roster.members[2].identity_pub = sig_key(0xB2)),
        (
            MEMBER_BOX2,
            Rule::DuplicateKey {
                field: "identity_pub",
                first: MEMBER_VPS
            }
        )
    );
}

#[test]
fn a_spoke_s_keys_are_32_bytes_each() {
    assert_eq!(
        broken(|roster| roster.spokes[0].wg_pub.push(0)),
        (
            SPOKE_PHONE,
            wrong_length("wg_pub", "WireGuard public key", 32, 33)
        )
    );
    assert_eq!(
        broken(|roster| roster.spokes[1].wg_pub.clear()),
        (
            SPOKE_TABLET,
            wrong_length("wg_pub", "WireGuard public key", 32, 0)
        )
    );
    assert_eq!(
        broken(|roster| roster.spokes[0].psk_commit.truncate(31)),
        (SPOKE_PHONE, wrong_length("psk_commit", "PSK commitment", 32, 31))
    );
}

#[test]
fn an_invite_s_keys_have_their_lengths_and_a_known_type() {
    assert_eq!(
        broken(|roster| roster.invites[0].cred_pub = vec![1; 32]),
        (
            INVITE_LAPTOP,
            wrong_length("cred_pub", "signature public key", 33, 32)
        )
    );
    assert_eq!(
        broken(|roster| roster.invites[0].cred_pub[0] = 0),
        (
            INVITE_LAPTOP,
            Rule::Value {
                field: "cred_pub",
                error: ValueError::Unknown {
                    what: "signature algorithm",
                    got: 0
                }
            }
        )
    );
    assert_eq!(
        broken(|roster| roster.invites[1].invite_wg_pub.truncate(16)),
        (
            INVITE_VPS2,
            wrong_length("invite_wg_pub", "WireGuard public key", 32, 16)
        )
    );
}

#[test]
fn a_credential_key_names_one_invite() {
    assert_eq!(
        broken(|roster| roster.invites[1].cred_pub = sig_key(0xE1)),
        (
            INVITE_VPS2,
            Rule::DuplicateKey {
                field: "cred_pub",
                first: INVITE_LAPTOP
            }
        )
    );
}

#[test]
fn a_wireguard_key_stands_once_among_spokes_and_invites() {
    assert_eq!(
        broken(|roster| roster.spokes[1].wg_pub = vec![0xC1; 32]),
        (
            SPOKE_TABLET,
            Rule::DuplicateKey {
                field: "wg_pub",
                first: SPOKE_PHONE
            }
        )
    );
    assert_eq!(
        broken(|roster| roster.invites[1].invite_wg_pub = vec![0xF1; 32]),
        (
            INVITE_VPS2,
            Rule::DuplicateKey {
                field: "invite_wg_pub",
                first: INVITE_LAPTOP
            }
        )
    );
    assert_eq!(
        broken(|roster| roster.invites[0].invite_wg_pub = vec![0xC2; 32]),
        (
            INVITE_LAPTOP,
            Rule::DuplicateKey {
                field: "invite_wg_pub",
                first: SPOKE_TABLET
            }
        )
    );
}

// ---------------------------------------------------------------------------------------------------------
// Roles.

#[test]
fn a_role_bit_that_names_no_role_is_refused() {
    for bits in [64, 65, 0x8000_0000] {
        let rule = Rule::Value {
            field: "roles",
            error: ValueError::Roles { got: bits },
        };
        assert_eq!(
            broken(|roster| roster.members[2].roles = bits),
            (MEMBER_BOX2, rule)
        );
        assert_eq!(
            broken(|roster| roster.invites[0].roles = bits),
            (INVITE_LAPTOP, rule)
        );
    }
}

#[test]
fn a_relay_s_node_id_names_a_transport_prefix() {
    let too_high = Rule::Address {
        field: "roles",
        error: AddressError::RelayId { relay: node(4096) },
    };
    // Only a mesh wider than a /20 has such ids at all.
    let wide = |roster: &mut wire::Roster| params(roster).mesh4 = "100.80.0.0/16".into();
    assert_eq!(
        broken(|roster| {
            wide(roster);
            roster.members[2].node_id = 4096;
            roster.members[2].roles = 2;
        }),
        (MEMBER_BOX2, too_high)
    );
    assert_eq!(
        broken(|roster| {
            wide(roster);
            roster.invites[1].node_id = 4096;
        }),
        (INVITE_VPS2, too_high)
    );
    // A relay with further roles is a relay.
    assert_eq!(
        broken(|roster| {
            wide(roster);
            roster.members[2].node_id = 4096;
            roster.members[2].roles = 2 | 4 | 8;
        }),
        (MEMBER_BOX2, too_high)
    );
    assert_eq!(
        broken(|roster| {
            wide(roster);
            roster.invites[0].node_id = 4096;
            roster.invites[0].roles = 2 | 8;
        }),
        (INVITE_LAPTOP, too_high)
    );
    let last = accepted(|roster| {
        wide(roster);
        roster.members[2].node_id = 4095;
        roster.members[2].roles = 2;
    });
    assert_eq!(
        last.member(MAX_RELAY_ID).map(hopak_proto::Member::roles),
        Some(Roles::RELAY)
    );
    // The bound is the relay's alone.
    let ordinary = accepted(|roster| {
        wide(roster);
        roster.members[2].node_id = 4096;
        roster.members[2].roles = 4 | 8;
    });
    assert!(ordinary.member(node(4096)).is_some());
}

#[test]
fn a_roster_has_at_most_one_coordinator() {
    assert_eq!(
        broken(|roster| roster.members[2].roles = 1),
        (MEMBER_BOX2, Rule::SecondCoordinator { first: MEMBER_HUB })
    );
    // The earlier entry holds the role; the later one is the second.
    assert_eq!(
        broken(|roster| roster.members[0].roles = 7),
        (MEMBER_HUB, Rule::SecondCoordinator { first: MEMBER_VPS })
    );
    let none = accepted(|roster| roster.members[1].roles = 14);
    assert_eq!(none.coordinator(), None);
}

// ---------------------------------------------------------------------------------------------------------
// Endpoints.

/// Texts that are no endpoint, each with what is wrong with it.
const BAD_ENDPOINTS: [(&str, SyntaxError); 20] = [
    ("", SyntaxError::NoPort),
    ("home.example.net", SyntaxError::NoPort),
    ("[2001:db8::7]", SyntaxError::NoPort),
    ("home.example.net:", SyntaxError::Port),
    ("home.example.net:0", SyntaxError::Port),
    ("home.example.net:65536", SyntaxError::Port),
    ("home.example.net:051820", SyntaxError::Port),
    ("home.example.net:+51820", SyntaxError::Port),
    ("home.example.net:wg", SyntaxError::Port),
    (":51820", SyntaxError::Empty),
    ("Home.example.net:51820", SyntaxError::Character { index: 0 }),
    ("home_1.example.net:51820", SyntaxError::Character { index: 4 }),
    ("2001:db8::7:51820", SyntaxError::Character { index: 4 }),
    ("home..example.net:51820", SyntaxError::EmptyLabel),
    ("home.example.net.:51820", SyntaxError::EmptyLabel),
    ("192.0.2.300:51820", SyntaxError::Address),
    ("192.0.2:51820", SyntaxError::Address),
    ("0x7f.1:51820", SyntaxError::Address),
    ("[2001:DB8::7]:51820", SyntaxError::Address),
    ("[::ffff:192.0.2.7]:51820", SyntaxError::Address),
];

#[test]
fn a_static_endpoint_is_host_and_port_in_one_spelling() {
    for (text, error) in BAD_ENDPOINTS {
        assert_eq!(
            broken(|roster| roster.members[0].static_endpoints[1] = text.into()),
            (
                MEMBER_VPS,
                Rule::ItemSyntax {
                    field: "static_endpoints",
                    item: 1,
                    error
                }
            ),
            "{text:?}"
        );
    }
    for text in [
        "home.example.net:1",
        "home.example.net:65535",
        "hub:51821",
        "xn--bcher-kva.example:51821",
        "198.51.100.7:51821",
        "[2001:db8::7]:51821",
        "[2001:db8:0:1::]:51821",
    ] {
        let roster = accepted(|roster| roster.members[0].static_endpoints[1] = text.into());
        assert_eq!(roster.members()[0].static_endpoints()[1].to_string(), text);
    }
}

#[test]
fn a_member_lists_at_most_eight_static_endpoints() {
    let endpoints = |count: u8| -> Vec<String> {
        (1..=count)
            .map(|host| format!("198.51.100.{host}:51821"))
            .collect()
    };
    assert_eq!(
        broken(|roster| roster.members[0].static_endpoints = endpoints(9)),
        (
            MEMBER_VPS,
            Rule::TooMany {
                field: "static_endpoints",
                got: 9,
                max: 8
            }
        )
    );
    let full = accepted(|roster| roster.members[0].static_endpoints = endpoints(8));
    assert_eq!(full.members()[0].static_endpoints().len(), MAX_ENDPOINTS);
}

#[test]
fn a_spoke_endpoint_is_an_endpoint_and_only_a_gateway_has_one() {
    for (text, error) in BAD_ENDPOINTS.into_iter().filter(|(text, _)| !text.is_empty()) {
        assert_eq!(
            broken(|roster| roster.members[1].spoke_endpoint = text.into()),
            (
                MEMBER_HUB,
                Rule::Syntax {
                    field: "spoke_endpoint",
                    error
                }
            ),
            "{text:?}"
        );
    }
    assert_eq!(
        broken(|roster| roster.members[2].spoke_endpoint = "box2.example.net:51820".into()),
        (MEMBER_BOX2, Rule::SpokeEndpointWithoutRole)
    );
    // No other role stands in for the gateway role.
    assert_eq!(
        broken(|roster| {
            roster.members[2].roles = 2 | 8;
            roster.members[2].spoke_endpoint = "box2.example.net:51820".into();
        }),
        (MEMBER_BOX2, Rule::SpokeEndpointWithoutRole)
    );
    // A gateway without one is valid: it has no spokes to print a configuration for yet.
    let bare = accepted(|roster| roster.members[1].spoke_endpoint.clear());
    assert_eq!(bare.members()[1].spoke_endpoint(), None);
}

#[test]
fn a_dial_endpoint_is_an_endpoint() {
    for (text, error) in BAD_ENDPOINTS.into_iter().filter(|(text, _)| !text.is_empty()) {
        assert_eq!(
            broken(|roster| roster.invites[1].dial_endpoint = text.into()),
            (
                INVITE_VPS2,
                Rule::Syntax {
                    field: "dial_endpoint",
                    error
                }
            ),
            "{text:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------
// Spokes and their gateways.

#[test]
fn a_spoke_s_gateway_is_a_member_with_the_gateway_role() {
    for id in [0, 65_535] {
        assert_eq!(
            broken(|roster| roster.spokes[0].gateway = id),
            (
                SPOKE_PHONE,
                Rule::Value {
                    field: "gateway",
                    error: ValueError::NodeId { got: id }
                }
            )
        );
    }
    // No entry at all, another spoke, an invite and a tombstone: none is a member.
    for id in [99, 21, 4, 7] {
        assert_eq!(
            broken(|roster| roster.spokes[0].gateway = u32::from(id)),
            (SPOKE_PHONE, Rule::UnknownGateway { gateway: node(id) }),
            "{id}"
        );
    }
    assert_eq!(
        broken(|roster| roster.spokes[1].gateway = 20),
        (SPOKE_TABLET, Rule::UnknownGateway { gateway: node(20) })
    );
    assert_eq!(
        broken(|roster| roster.spokes[0].gateway = 3),
        (SPOKE_PHONE, Rule::NotAGateway { gateway: node(3) })
    );
    // Taking the role from a gateway that still has spokes breaks the roster too.
    assert_eq!(
        broken(|roster| {
            roster.members[0].roles = 2;
            roster.members[0].spoke_endpoint.clear();
        }),
        (SPOKE_TABLET, Rule::NotAGateway { gateway: node(2) })
    );
}

// ---------------------------------------------------------------------------------------------------------
// The internet exit (DESIGN.md row 138).

/// The payload of the base roster with its spokes replaced by these encoded `Spoke` messages, in order:
/// field 8 of `Roster`, written after every other field as a newer writer might.
fn with_spoke_bodies(bodies: &[Vec<u8>]) -> Vec<u8> {
    let mut roster = base_roster();
    roster.spokes.clear();
    let mut payload = roster.encode_to_vec();
    for body in bodies {
        // Field 8, wire type 2 (length-delimited).
        payload.push(0x42);
        prost::encoding::encode_varint(u64::try_from(body.len()).expect("a short body"), &mut payload);
        payload.extend_from_slice(body);
    }
    payload
}

#[test]
fn the_exit_grant_is_two_bytes_of_its_spoke_and_a_roster_without_one_keeps_its_bytes() -> TestResult {
    let plain = base_roster();
    let mut granted = base_roster();
    granted.spokes[0].exit = true;
    // `bool exit = 9` set: key 0x48 (field 9, varint), value 1, after the fields before it.
    assert_eq!(
        granted.spokes[0].encode_to_vec(),
        [plain.spokes[0].encode_to_vec(), vec![0x48, 0x01]].concat()
    );
    let roster = validate(&granted)?;
    assert!(roster.spokes()[0].exit());
    assert!(!roster.spokes()[1].exit());
    assert_eq!(roster.spoke(node(20)).map(hopak_proto::Spoke::exit), Some(true));

    // False is the default and is not written: taking the grant back gives the bytes of a roster that never
    // had one, which are the protoc-written fuzz seed.
    granted.spokes[0].exit = false;
    let seed = include_bytes!("../fuzz/corpus/model/roster");
    assert_eq!(granted.encode_to_vec(), seed);
    assert!(!validate(&granted)?.spokes()[0].exit());
    Ok(())
}

#[test]
fn the_grant_is_part_of_the_entry_so_two_entries_that_differ_in_it_are_not_equal() -> TestResult {
    let plain = validate(&base_roster())?;
    let granted = accepted(|roster| roster.spokes[0].exit = true);
    assert_ne!(granted.spokes()[0], plain.spokes()[0]);
    assert_eq!(granted.spokes()[1], plain.spokes()[1]);
    Ok(())
}

#[test]
fn any_value_but_zero_at_the_exit_tag_is_a_grant_as_protobuf_reads_a_bool() -> TestResult {
    let tablet = base_roster().spokes[1].encode_to_vec();
    for value in [
        vec![0x01],
        vec![0x02],
        vec![0x80, 0x01],
        vec![0xFF, 0xFF, 0xFF, 0xFF, 0x0F],
    ] {
        let phone = [base_roster().spokes[0].encode_to_vec(), vec![0x48], value.clone()].concat();
        let payload = with_spoke_bodies(&[phone, tablet.clone()]);
        let roster = Roster::from_payload(payload.clone())?;
        assert!(roster.spokes()[0].exit(), "{value:?}");
        assert!(!roster.spokes()[1].exit(), "{value:?}");
        // The payload is what the signer wrote, whatever spelling of `true` it chose.
        assert_eq!(roster.payload(), payload);
    }
    let phone = [base_roster().spokes[0].encode_to_vec(), vec![0x48, 0x00]].concat();
    let roster = Roster::from_payload(with_spoke_bodies(&[phone, tablet]))?;
    assert!(!roster.spokes()[0].exit());
    Ok(())
}

#[test]
fn an_unknown_field_inside_a_spoke_is_skipped_by_decoding_and_kept_in_the_payload() -> TestResult {
    // Field 15, a varint, inside `spokes[0]`, as a later version might add one. This version reads such a
    // spoke as an older agent reads one with the grant: it skips the field and keeps the bytes it was
    // given, which the signature covers (DESIGN.md sections 3.2 and 13.2).
    let base = base_roster();
    let phone = [base.spokes[0].encode_to_vec(), vec![0x78, 0x01]].concat();
    let payload = with_spoke_bodies(&[phone, base.spokes[1].encode_to_vec()]);
    let roster = Roster::from_payload(payload.clone())?;
    let plain = validate(&base)?;
    assert_eq!(roster.spokes(), plain.spokes());
    assert_eq!(roster.payload(), payload);
    assert_eq!(roster.hash_input(), payload);
    // A re-encoding of the decoded message would have lost the field, and with it the signature.
    let decoded: wire::Roster = signed::decode_payload(&payload)?;
    assert_eq!(decoded.spokes, base.spokes);
    assert_eq!(decoded.encode_to_vec().len() + 2, payload.len());
    // Two payloads are two rosters, even when every field this version knows is equal.
    assert_ne!(roster, plain);
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------
// `not_after`.

#[test]
fn not_after_zero_means_never_for_a_spoke_and_is_invalid_for_an_invite() {
    let roster = validate(&base_roster()).expect("the base roster");
    let never = &roster.spokes()[1];
    assert_eq!(never.not_after(), None);
    assert!(!never.is_expired(WallTime::from(0)));
    assert!(!never.is_expired(WallTime::from(u64::MAX)));

    assert_eq!(
        broken(|roster| roster.invites[0].not_after = 0),
        (INVITE_LAPTOP, Rule::Missing { field: "not_after" })
    );
}

#[test]
fn a_spoke_and_an_invite_lapse_at_their_not_after_and_not_a_second_before() {
    let roster = validate(&base_roster()).expect("the base roster");
    let phone = &roster.spokes()[0];
    assert!(!phone.is_expired(WallTime::from(1_815_551_999)));
    assert!(phone.is_expired(WallTime::from(1_815_552_000)));
    assert!(phone.is_expired(WallTime::from(u64::MAX)));
    let laptop = &roster.invites()[0];
    assert!(!laptop.is_expired(WallTime::from(1_800_000_899)));
    assert!(laptop.is_expired(WallTime::from(1_800_000_900)));
    // A roster may list what has lapsed: it is state, and whoever reads it has the clock.
    let stale = accepted(|roster| {
        roster.spokes[0].not_after = 1;
        roster.invites[0].not_after = 1;
    });
    assert!(stale.spokes()[0].is_expired(stale.issued_at()));
}

// ---------------------------------------------------------------------------------------------------------
// Lookups.

#[test]
fn an_entry_is_found_by_its_node_id_in_its_own_list_only() -> TestResult {
    let roster = validate(&base_roster())?;
    assert_eq!(
        roster.member(node(1)).map(|member| member.name().as_str()),
        Some("hub")
    );
    assert_eq!(
        roster.spoke(node(20)).map(|spoke| spoke.name().as_str()),
        Some("phone-stock")
    );
    assert_eq!(
        roster.invite(node(5)).map(|invite| invite.name().as_str()),
        Some("vps2")
    );
    assert!(roster.is_tombstoned(node(9)));

    assert!(roster.member(node(20)).is_none() && roster.member(node(4)).is_none());
    assert!(roster.spoke(node(1)).is_none() && roster.spoke(node(7)).is_none());
    assert!(roster.invite(node(3)).is_none() && roster.invite(node(21)).is_none());
    assert!(!roster.is_tombstoned(node(1)) && !roster.is_tombstoned(node(8)));
    for absent in [6, 8, 254, 65_534] {
        let id = node(absent);
        assert!(
            roster.member(id).is_none() && roster.spoke(id).is_none(),
            "{absent}"
        );
        assert!(
            roster.invite(id).is_none() && !roster.is_tombstoned(id),
            "{absent}"
        );
    }
    Ok(())
}

#[test]
fn an_entry_is_found_by_its_name_in_its_own_list_only() -> TestResult {
    let roster = validate(&base_roster())?;
    assert_eq!(
        roster.member_by_name("box2").map(hopak_proto::Member::node_id),
        Some(node(3))
    );
    assert_eq!(
        roster
            .spoke_by_name("tablet-stock")
            .map(hopak_proto::Spoke::node_id),
        Some(node(21))
    );
    assert_eq!(
        roster.invite_by_name("laptop").map(hopak_proto::Invite::node_id),
        Some(node(4))
    );
    assert!(roster.member_by_name("phone-stock").is_none() && roster.member_by_name("laptop").is_none());
    assert!(roster.spoke_by_name("hub").is_none() && roster.spoke_by_name("vps2").is_none());
    assert!(roster.invite_by_name("box2").is_none() && roster.invite_by_name("phone-stock").is_none());
    for absent in ["", "Hub", "hub ", "nobody", "*"] {
        assert!(roster.member_by_name(absent).is_none(), "{absent:?}");
        assert!(roster.spoke_by_name(absent).is_none(), "{absent:?}");
        assert!(roster.invite_by_name(absent).is_none(), "{absent:?}");
    }
    Ok(())
}

#[test]
fn a_signer_is_found_by_its_key_id() -> TestResult {
    let roster = validate(&base_roster())?;
    let [first, second] = roster.authorities() else {
        panic!("the base roster has two authorities");
    };
    assert_eq!(roster.authority(first.key_id()), Some((0, first.clone())));
    assert_eq!(roster.authority(second.key_id()), Some((1, second.clone())));

    // Hybrid post-quantum authority keys validate and index by `KeyId` identically.
    let mut pq_wire = base_roster();
    let pq0 = hopak_proto::SigPublicKey::mldsa87([0x71; 2592]);
    let pq1 = hopak_proto::SigPublicKey::hybrid_p256_mldsa87([0x02; 33], &[0x72; 2592]);
    pq_wire.authorities = vec![pq0.to_wire(), pq1.to_wire()];
    let pq_roster = validate(&pq_wire)?;
    assert_eq!(pq_roster.authority(pq0.key_id()), Some((0, pq0)));
    assert_eq!(pq_roster.authority(pq1.key_id()), Some((1, pq1)));

    let hub = roster.member(node(1)).expect("the hub");
    assert_eq!(roster.member_by_key_id(hub.identity_key().key_id()), Some(hub));
    let laptop = roster.invite(node(4)).expect("the invite");
    assert_eq!(roster.invite_by_key_id(laptop.cred_key().key_id()), Some(laptop));

    // A key id is looked up among the keys of its own purpose only.
    assert_eq!(roster.authority(hub.identity_key().key_id()), None);
    assert_eq!(roster.member_by_key_id(first.key_id()), None);
    assert_eq!(roster.member_by_key_id(laptop.cred_key().key_id()), None);
    assert_eq!(roster.invite_by_key_id(hub.identity_key().key_id()), None);
    Ok(())
}

#[test]
fn members_with_a_role_come_in_the_order_of_the_roster() -> TestResult {
    let roster = validate(&base_roster())?;
    let ids = |roles: Roles| -> Vec<u16> {
        roster
            .members_with(roles)
            .map(|member| member.node_id().get())
            .collect()
    };
    // The VPS is listed first, which makes it the preferred relay (DESIGN.md section 1.5).
    assert_eq!(ids(Roles::RELAY), [2, 1]);
    assert_eq!(ids(Roles::GATEWAY), [2, 1]);
    assert_eq!(ids(Roles::WITNESS), [1]);
    assert_eq!(ids(Roles::COORDINATOR), [1]);
    assert_eq!(ids(Roles::RELAY | Roles::WITNESS), [1]);
    assert_eq!(ids(Roles::NONE), [2, 1, 3]);
    assert_eq!(
        roster.coordinator().map(hopak_proto::Member::node_id),
        Some(node(1))
    );
    Ok(())
}

#[test]
fn the_spokes_of_a_gateway_are_those_bound_to_it() -> TestResult {
    let roster = validate(&base_roster())?;
    let names = |gateway: u16| -> Vec<&str> {
        roster
            .spokes_of(node(gateway))
            .map(|spoke| spoke.name().as_str())
            .collect()
    };
    assert_eq!(names(1), ["phone-stock"]);
    assert_eq!(names(2), ["tablet-stock"]);
    assert_eq!(names(3), [] as [&str; 0]);
    assert_eq!(names(20), [] as [&str; 0]);
    let both = accepted(|roster| roster.spokes[1].gateway = 1);
    let of_hub: Vec<u16> = both
        .spokes_of(node(1))
        .map(|spoke| spoke.node_id().get())
        .collect();
    assert_eq!(of_hub, [20, 21]);
    Ok(())
}

#[test]
fn the_address_plan_of_a_roster_gives_every_entry_its_addresses() -> TestResult {
    let roster = validate(&base_roster())?;
    let plan = roster.address_plan();
    assert_eq!(
        plan,
        AddressPlan::new("100.80.7.0/24".parse()?, &MeshId::from_bytes(MESH))
    );
    let ids = (roster.members().iter().map(hopak_proto::Member::node_id))
        .chain(roster.spokes().iter().map(hopak_proto::Spoke::node_id))
        .chain(roster.invites().iter().map(hopak_proto::Invite::node_id));
    for id in ids {
        let (v4, v6) = plan.app(id)?;
        assert!(plan.contains(v4.into()) && plan.contains(v6.into()), "{id}");
    }
    for relay in roster.members_with(Roles::RELAY) {
        let _ok = plan.ula().transport_prefix(relay.node_id())?;
    }
    assert_eq!(plan.mesh4().app(node(20))?.to_string(), "100.80.7.20");
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------
// Error text.

#[test]
fn an_error_names_the_entry_and_the_rule_in_one_line() {
    let message = |edit: fn(&mut wire::Roster)| {
        let mut roster = base_roster();
        edit(&mut roster);
        validate(&roster).expect_err("a broken roster").to_string()
    };
    assert_eq!(
        message(|roster| roster.mesh_id.truncate(31)),
        "invalid roster: mesh_id: mesh id is 31 bytes long, expected 32"
    );
    assert_eq!(
        message(|roster| roster.authorities.push(sig_key(0xA2))),
        "invalid roster: authorities[2]: authorities is already the key of authorities[1]"
    );
    assert_eq!(
        message(|roster| roster.params.as_mut().unwrap().mtu = 9000),
        "invalid roster: params: mtu is 9000, outside 1280 to 1420"
    );
    assert_eq!(
        message(|roster| roster.params.as_mut().unwrap().mesh4 = "10.8.0.0/24".into()),
        "invalid roster: params: mesh4: mesh IPv4 prefix 10.8.0.0/24 is outside 100.64.0.0/10"
    );
    assert_eq!(
        message(|roster| roster.members[2].name = "box_2".into()),
        "invalid roster: members[2]: name: the character at offset 3 is not a lower-case letter, a digit or \
         a hyphen"
    );
    assert_eq!(
        message(|roster| roster.members[2].node_id = 1),
        "invalid roster: members[2]: node id 1 is already held by members[1]"
    );
    assert_eq!(
        message(|roster| roster.members[2].node_id = 255),
        "invalid roster: members[2]: node_id: node 255 has no IPv4 address: a /24 mesh holds the ids 1 to \
         254"
    );
    assert_eq!(
        message(|roster| roster.members[0].static_endpoints[1] = "203.0.113.7".into()),
        "invalid roster: members[0]: static_endpoints[1]: no port follows the host"
    );
    assert_eq!(
        message(|roster| roster.members[2].tags.push("linux".into())),
        "invalid roster: members[2]: tags[2] repeats tags[1]"
    );
    assert_eq!(
        message(|roster| roster.spokes[0].gateway = 3),
        "invalid roster: spokes[0]: gateway 3 is a member without the gateway role"
    );
    assert_eq!(
        message(|roster| roster.spokes[0].gateway = 99),
        "invalid roster: spokes[0]: gateway 99 is not a member"
    );
    assert_eq!(
        message(|roster| roster.invites[1].not_after = 0),
        "invalid roster: invites[1]: not_after is absent or zero"
    );
    assert_eq!(
        message(|roster| roster.tombstones[1] = 0),
        "invalid roster: tombstones[1]: tombstones: node id 0 is outside 1 to 65534"
    );
    assert_eq!(
        message(|roster| roster.members[2].roles = 1),
        "invalid roster: members[2]: the coordinator role is already held by members[1]"
    );
}

#[test]
fn an_error_quotes_no_text_and_no_key_of_the_roster() {
    let mut roster = base_roster();
    roster.members[2].name = "Quoted_Name".into();
    roster.members[2].tags = vec!["quoted-tag".into()];
    roster.policy_toml = "quoted-policy".into();
    let error = validate(&roster).expect_err("the name is no label");
    for shown in [error.to_string(), format!("{error:?}")] {
        for piece in ["Quoted", "quoted", "B3B3", "179"] {
            assert!(!shown.contains(piece), "{shown} holds {piece}");
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Properties.

/// What an id holds in a roster message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    Member,
    Spoke,
    Invite,
    Tombstone,
    Nothing,
}

/// Where a node id stands in a roster message.
fn held(wire: &wire::Roster, id: u32) -> Held {
    if wire.members.iter().any(|member| member.node_id == id) {
        Held::Member
    } else if wire.spokes.iter().any(|spoke| spoke.node_id == id) {
        Held::Spoke
    } else if wire.invites.iter().any(|invite| invite.node_id == id) {
        Held::Invite
    } else if wire.tombstones.contains(&id) {
        Held::Tombstone
    } else {
        Held::Nothing
    }
}

/// The text of an endpoint field that may be empty.
fn optional_text(endpoint: Option<&hopak_proto::Endpoint>) -> String {
    endpoint.map(ToString::to_string).unwrap_or_default()
}

/// The tags of an entry as texts.
fn tag_texts(tags: &[hopak_proto::Tag]) -> Vec<String> {
    tags.iter().map(|tag| tag.as_str().to_owned()).collect()
}

/// Checks that an accepted roster says exactly what its message says, and that every lookup agrees with
/// the lists: what a list holds is found, in its own list only, and nothing else is.
fn check_against_message(roster: &Roster, wire: &wire::Roster) -> Result<(), TestCaseError> {
    check_own_fields(roster, wire)?;
    check_members(roster, wire)?;
    check_spokes_and_invites(roster, wire)?;
    check_lookups(roster, wire)
}

/// The roster's own fields, its authorities and its parameters say what the message says.
fn check_own_fields(roster: &Roster, wire: &wire::Roster) -> Result<(), TestCaseError> {
    prop_assert_eq!(roster.payload(), wire.encode_to_vec());
    prop_assert_eq!(&Vec::from(roster.mesh_id()), &wire.mesh_id);
    prop_assert_eq!(roster.serial().get(), wire.serial);
    prop_assert_eq!(roster.issued_at().as_secs(), wire.issued_at);
    prop_assert_eq!(roster.policy_toml(), wire.policy_toml.as_str());
    prop_assert_eq!(roster.writer(), wire.writer.as_str());

    let authorities: Vec<Vec<u8>> = roster
        .authorities()
        .iter()
        .map(hopak_proto::SigPublicKey::to_wire)
        .collect();
    prop_assert_eq!(&authorities, &wire.authorities);
    for (rank, key) in roster.authorities().iter().enumerate() {
        prop_assert_eq!(roster.authority(key.key_id()), Some((rank, key.clone())));
    }

    let params = wire.params.as_ref().expect("an accepted roster has parameters");
    prop_assert_eq!(roster.params().mesh4().to_string(), params.mesh4.as_str());
    prop_assert_eq!(u32::from(roster.params().mtu()), params.mtu);
    prop_assert_eq!(roster.params().dns_suffix().as_str(), params.dns_suffix.as_str());
    prop_assert_eq!(roster.params().min_cap(), params.min_cap);
    prop_assert_eq!(u32::from(roster.params().freshness_mode()), params.freshness_mode);
    prop_assert_eq!(roster.params().freshness_ttl_s(), params.freshness_ttl_s);
    prop_assert_eq!(roster.params().freshness_quorum(), params.freshness_quorum);
    prop_assert_eq!(u32::from(roster.params().control_port()), params.control_port);
    prop_assert_eq!(u32::from(roster.params().sync_port()), params.sync_port);
    prop_assert_eq!(params.pq_mode, 0);
    let plan = AddressPlan::new(roster.params().mesh4(), &roster.mesh_id());
    prop_assert_eq!(roster.address_plan(), plan);
    let tombstones: Vec<u32> = roster.tombstones().iter().map(|&id| u32::from(id)).collect();
    prop_assert_eq!(&tombstones, &wire.tombstones);
    Ok(())
}

/// Every member says what its message says and is found by its node id, its name and its key id.
fn check_members(roster: &Roster, wire: &wire::Roster) -> Result<(), TestCaseError> {
    let plan = roster.address_plan();
    prop_assert_eq!(roster.members().len(), wire.members.len());
    for (member, message) in roster.members().iter().zip(&wire.members) {
        prop_assert_eq!(u32::from(member.node_id()), message.node_id);
        prop_assert_eq!(member.name().as_str(), message.name.as_str());
        prop_assert_eq!(&member.identity_key().to_wire(), &message.identity_pub);
        prop_assert_eq!(&tag_texts(member.tags()), &message.tags);
        prop_assert_eq!(member.roles().bits(), message.roles);
        let endpoints: Vec<String> = member
            .static_endpoints()
            .iter()
            .map(ToString::to_string)
            .collect();
        prop_assert_eq!(&endpoints, &message.static_endpoints);
        prop_assert_eq!(member.min_record_seq().get(), message.min_record_seq);
        prop_assert_eq!(&optional_text(member.spoke_endpoint()), &message.spoke_endpoint);
        prop_assert!(plan.app(member.node_id()).is_ok());
        prop_assert_eq!(roster.member(member.node_id()), Some(member));
        prop_assert_eq!(roster.member_by_name(member.name().as_str()), Some(member));
        prop_assert_eq!(
            roster.member_by_key_id(member.identity_key().key_id()),
            Some(member)
        );
    }
    Ok(())
}

/// Every spoke and invite says what its message says and is found by its node id and its name.
fn check_spokes_and_invites(roster: &Roster, wire: &wire::Roster) -> Result<(), TestCaseError> {
    prop_assert_eq!(roster.spokes().len(), wire.spokes.len());
    for (spoke, message) in roster.spokes().iter().zip(&wire.spokes) {
        prop_assert_eq!(u32::from(spoke.node_id()), message.node_id);
        prop_assert_eq!(spoke.name().as_str(), message.name.as_str());
        prop_assert_eq!(&Vec::from(spoke.wg_key()), &message.wg_pub);
        prop_assert_eq!(u32::from(spoke.gateway()), message.gateway);
        prop_assert_eq!(&tag_texts(spoke.tags()), &message.tags);
        prop_assert_eq!(&Vec::from(spoke.psk_commit()), &message.psk_commit);
        prop_assert_eq!(
            spoke.not_after().map(WallTime::as_secs).unwrap_or(0),
            message.not_after
        );
        prop_assert_eq!(spoke.renewals(), message.renewals);
        prop_assert_eq!(spoke.exit(), message.exit);
        let gateway = roster
            .member(spoke.gateway())
            .expect("a spoke's gateway is a member");
        prop_assert!(gateway.roles().contains(Roles::GATEWAY));
        prop_assert_eq!(roster.spoke(spoke.node_id()), Some(spoke));
        prop_assert_eq!(roster.spoke_by_name(spoke.name().as_str()), Some(spoke));
    }
    prop_assert_eq!(roster.invites().len(), wire.invites.len());
    for (invite, message) in roster.invites().iter().zip(&wire.invites) {
        prop_assert_eq!(u32::from(invite.node_id()), message.node_id);
        prop_assert_eq!(invite.name().as_str(), message.name.as_str());
        prop_assert_eq!(&invite.cred_key().to_wire(), &message.cred_pub);
        prop_assert_eq!(&Vec::from(invite.wg_key()), &message.invite_wg_pub);
        prop_assert_eq!(&tag_texts(invite.tags()), &message.tags);
        prop_assert_eq!(invite.roles().bits(), message.roles);
        prop_assert_eq!(invite.not_after().as_secs(), message.not_after);
        prop_assert_eq!(&optional_text(invite.dial_endpoint()), &message.dial_endpoint);
        prop_assert_eq!(roster.invite(invite.node_id()), Some(invite));
        prop_assert_eq!(roster.invite_by_name(invite.name().as_str()), Some(invite));
        prop_assert_eq!(roster.invite_by_key_id(invite.cred_key().key_id()), Some(invite));
    }
    Ok(())
}

/// Every lookup agrees with the lists of the message, for what they hold and for what they do not.
fn check_lookups(roster: &Roster, wire: &wire::Roster) -> Result<(), TestCaseError> {
    // Every id, whether a list holds it or not, is found exactly where the message has it.
    let listed = (wire.members.iter().map(|member| member.node_id))
        .chain(wire.spokes.iter().map(|spoke| spoke.node_id))
        .chain(wire.invites.iter().map(|invite| invite.node_id))
        .chain(wire.tombstones.iter().copied());
    for id in listed.chain(1..=300).chain([4095, 4096, 65_534]) {
        let node = NodeId::try_from(id).expect("an id of an accepted roster, or a valid probe");
        let found = (
            roster.member(node).is_some(),
            roster.spoke(node).is_some(),
            roster.invite(node).is_some(),
            roster.is_tombstoned(node),
        );
        let expected = match held(wire, id) {
            Held::Member => (true, false, false, false),
            Held::Spoke => (false, true, false, false),
            Held::Invite => (false, false, true, false),
            Held::Tombstone => (false, false, false, true),
            Held::Nothing => (false, false, false, false),
        };
        prop_assert_eq!(found, expected, "node id {}", id);
        let of_gateway: Vec<u32> = roster
            .spokes_of(node)
            .map(|spoke| u32::from(spoke.node_id()))
            .collect();
        let bound = wire.spokes.iter().filter(|spoke| spoke.gateway == id);
        prop_assert_eq!(of_gateway, bound.map(|spoke| spoke.node_id).collect::<Vec<_>>());
    }
    // A name is found in the list that holds it and in no other.
    let names = (wire.members.iter().map(|member| (&member.name, 0)))
        .chain(wire.spokes.iter().map(|spoke| (&spoke.name, 1)))
        .chain(wire.invites.iter().map(|invite| (&invite.name, 2)));
    for (name, list) in names {
        let found = (
            roster.member_by_name(name).is_some(),
            roster.spoke_by_name(name).is_some(),
            roster.invite_by_name(name).is_some(),
        );
        prop_assert_eq!(found, (list == 0, list == 1, list == 2), "name {:?}", name);
    }
    prop_assert!(roster.member_by_name("no-such-name").is_none());
    // Every set of roles selects the members that have all of them, in the order of the message.
    for bits in 0..16_u32 {
        let roles = Roles::try_from(bits).expect("four known bits");
        let selected: Vec<u32> = roster
            .members_with(roles)
            .map(|member| u32::from(member.node_id()))
            .collect();
        let having = wire.members.iter().filter(|member| member.roles & bits == bits);
        prop_assert_eq!(selected, having.map(|member| member.node_id).collect::<Vec<_>>());
    }
    let coordinator = wire.members.iter().find(|member| member.roles & 1 == 1);
    prop_assert_eq!(
        roster.coordinator().map(|member| u32::from(member.node_id())),
        coordinator.map(|member| member.node_id)
    );
    Ok(())
}

/// A key that is one node's alone: its id, then `salt`.
fn key_bytes(id: u32, salt: u8) -> Vec<u8> {
    let [_, _, high, low] = id.to_be_bytes();
    [vec![high, low], vec![salt; 30]].concat()
}

/// The tags that the bits of `choice` select.
fn tags_of(choice: u8) -> Vec<String> {
    let all = ["server", "infra", "a-b"];
    let chosen = all.iter().enumerate().filter(|(bit, _)| (choice >> bit) & 1 == 1);
    chosen.map(|(_, tag)| (*tag).to_owned()).collect()
}

/// One arbitrary choice per node id: which list the id joins, with which roles and tags, and one switch.
type Choice = (u32, (u8, u32, u8, bool));

/// Builds a roster that keeps every rule from arbitrary choices.
fn roster_from(prefix_len: u8, authorities: u8, choices: &[Choice]) -> wire::Roster {
    let mut roster = wire::Roster {
        format: 1,
        mesh_id: MESH.to_vec(),
        serial: 1,
        issued_at: 1_800_000_000,
        authorities: (0..authorities).map(|rank| sig_key(0xA0 + rank)).collect(),
        params: base_roster().params,
        policy_toml: common::POLICY.into(),
        ..Default::default()
    };
    params(&mut roster).mesh4 = format!("100.80.0.0/{prefix_len}");
    let mut coordinator = false;
    for &(id, (_, roles, tags, switch)) in choices.iter().filter(|(_, (list, ..))| *list == 0) {
        // The first member that asks for the coordinator role gets it.
        let roles = if coordinator { roles & !1 } else { roles };
        coordinator |= roles & 1 == 1;
        let gateway = roles & 4 == 4;
        roster.members.push(wire::Member {
            node_id: id,
            name: format!("m{id}"),
            identity_pub: [vec![1], key_bytes(id, 0xB0)].concat(),
            tags: tags_of(tags),
            roles,
            static_endpoints: if switch {
                vec![format!("m{id}.example.net:51821")]
            } else {
                Vec::new()
            },
            min_record_seq: u64::from(id),
            spoke_endpoint: if gateway && switch {
                "gw.example.net:51820".into()
            } else {
                String::new()
            },
            allowed_exits: Vec::new(),
        });
    }
    let gateways: Vec<u32> = (roster.members.iter().filter(|member| member.roles & 4 == 4))
        .map(|member| member.node_id)
        .collect();
    for &(id, (list, roles, tags, switch)) in choices {
        let position = usize::try_from(id).expect("a small id");
        match (list, gateways.get(position % gateways.len().max(1))) {
            (0, _) => {}
            (1, Some(&gateway)) => roster.spokes.push(wire::Spoke {
                node_id: id,
                name: format!("s-{id}"),
                wg_pub: key_bytes(id, 0xC0),
                gateway,
                tags: tags_of(tags),
                psk_commit: vec![0xD0; 32],
                not_after: if switch { 0 } else { 1_900_000_000 },
                renewals: roles,
                exit: roles & 1 == 1,
                quic_spki_commit: Vec::new(),
            }),
            (2, _) => roster.invites.push(wire::Invite {
                node_id: id,
                name: format!("i{id}x"),
                cred_pub: [vec![1], key_bytes(id, 0xE0)].concat(),
                invite_wg_pub: key_bytes(id, 0xF0),
                tags: tags_of(tags),
                roles,
                not_after: 1_800_000_900,
                dial_endpoint: if switch {
                    format!("192.0.2.{}:51821", id % 250 + 1)
                } else {
                    String::new()
                },
                quic_spki_commit: Vec::new(),
            }),
            // A spoke without any gateway to bind to, and every other choice, becomes a tombstone.
            _ => roster.tombstones.push(id),
        }
    }
    roster
}

/// A roster that keeps every rule: a prefix length, one to three authorities, and up to 24 node ids in an
/// arbitrary order, each a member, a spoke, an invite or a tombstone.
fn valid_roster() -> impl Strategy<Value = wire::Roster> {
    let choice = (0_u8..4, 0_u32..16, 0_u8..8, any::<bool>());
    let choices = proptest::collection::btree_map(1_u32..=254, choice, 0..24)
        .prop_map(|chosen| chosen.into_iter().collect::<Vec<Choice>>())
        .prop_shuffle();
    (16_u8..=24, 1_u8..=3, choices)
        .prop_map(|(prefix_len, authorities, choices)| roster_from(prefix_len, authorities, &choices))
}

/// Overwrites one field of a roster message with an arbitrary value.
fn overwrite(roster: &mut wire::Roster, field: u8, number: u32, text: &str, bytes: &[u8]) {
    let (text, bytes) = (text.to_owned(), bytes.to_vec());
    let params = roster.params.get_or_insert_default();
    match field % 41 {
        0 => roster.format = number,
        1 => roster.mesh_id = bytes,
        2 => roster.serial = u64::from(number),
        3 => roster.authorities.push(bytes),
        4 => roster.authorities.clear(),
        5 => roster.params = None,
        6 => params.mesh4 = text,
        7 => params.mtu = number,
        8 => params.dns_suffix = text,
        9 => params.min_cap = number,
        10 => params.freshness_mode = number,
        11 => params.freshness_ttl_s = number,
        12 => params.freshness_quorum = number,
        13 => params.pq_mode = number,
        14 => params.control_port = number,
        15 => params.sync_port = number,
        16 => roster.members[0].node_id = number,
        17 => roster.members[1].name = text,
        18 => roster.members[2].identity_pub = bytes,
        19 => roster.members[2].tags.push(text),
        20 => roster.members[2].roles = number,
        21 => roster.members[0].static_endpoints.push(text),
        22 => roster.members[1].spoke_endpoint = text,
        23 => roster.spokes[0].node_id = number,
        24 => roster.spokes[1].name = text,
        25 => roster.spokes[0].wg_pub = bytes,
        26 => roster.spokes[0].gateway = number,
        27 => roster.spokes[1].tags.push(text),
        28 => roster.spokes[0].psk_commit = bytes,
        29 => roster.spokes[0].not_after = u64::from(number),
        30 => roster.invites[0].node_id = number,
        31 => roster.invites[1].name = text,
        32 => roster.invites[0].cred_pub = bytes,
        33 => roster.invites[0].invite_wg_pub = bytes,
        34 => roster.invites[1].roles = number,
        35 => roster.invites[0].not_after = u64::from(number),
        36 => roster.invites[0].dial_endpoint = text,
        37 => roster.tombstones.push(number),
        38 => roster.policy_toml = text,
        39 => roster.spokes[1].exit = number % 2 == 1,
        _ => roster.members.push(wire::Member {
            node_id: number,
            name: text,
            identity_pub: bytes,
            ..Default::default()
        }),
    }
}

/// A number that is often near a bound: small, around a 16-bit edge, or anything.
fn number() -> impl Strategy<Value = u32> {
    prop_oneof![0_u32..300, 65_530_u32..65_540, 1270_u32..1430, any::<u32>()]
}

/// A text that is often nearly a name or an endpoint.
fn nearly_text() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z0-9-]{0,12}",
        "[a-z0-9.-]{0,20}:[0-9]{0,6}",
        "\\[[0-9a-f:]{0,20}\\]:[0-9]{1,5}",
        "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}(:[0-9]{1,5})?",
        "100\\.(6[4-9]|[7-9][0-9])\\.[0-9]{1,3}\\.0/(1[6-9]|2[0-5])",
        common::text(24),
    ]
}

/// Bytes that are often nearly a key: 31 to 34 of them with a small first byte, or anything.
fn nearly_key() -> impl Strategy<Value = Vec<u8>> {
    let key = (0_u8..3, proptest::collection::vec(any::<u8>(), 30..=33))
        .prop_map(|(first, rest)| [vec![first], rest].concat());
    prop_oneof![key, common::bytes(40)]
}

proptest! {
    #[test]
    fn a_roster_built_to_keep_every_rule_is_accepted_and_its_lookups_agree_with_its_lists(
        wire in valid_roster(),
    ) {
        let roster = validate(&wire);
        prop_assert!(roster.is_ok(), "{:?}", roster);
        check_against_message(&roster.expect("checked above"), &wire)?;
    }

    #[test]
    fn an_arbitrary_roster_message_is_judged_without_a_panic(wire in common::roster()) {
        match validate(&wire) {
            Ok(roster) => check_against_message(&roster, &wire)?,
            Err(ValidationError::UnknownFormat { got }) => prop_assert!(got > 1 && got == wire.format),
            Err(ValidationError::Invalid { kind, .. }) => prop_assert_eq!(kind, SignedKind::Roster),
            Err(ValidationError::Decode(error)) => prop_assert!(false, "{:?}", error),
        }
    }

    #[test]
    fn a_valid_roster_with_one_field_overwritten_is_accepted_whole_or_refused_by_a_rule(
        field in any::<u8>(),
        number in number(),
        text in nearly_text(),
        bytes in nearly_key(),
    ) {
        let mut wire = base_roster();
        overwrite(&mut wire, field, number, &text, &bytes);
        match validate(&wire) {
            Ok(roster) => check_against_message(&roster, &wire)?,
            Err(ValidationError::UnknownFormat { got }) => prop_assert!(got > 1 && got == wire.format),
            Err(ValidationError::Invalid { kind, .. }) => prop_assert_eq!(kind, SignedKind::Roster),
            Err(ValidationError::Decode(error)) => prop_assert!(false, "{:?}", error),
        }
    }

    #[test]
    fn a_roster_of_a_newer_format_is_never_judged_by_the_rules_of_this_one(
        wire in common::roster(),
        format in 2_u32..,
        other in proptest::option::of(proptest::sample::select(OTHER_SHAPES.as_slice())),
    ) {
        // Whatever the message holds, and whether or not it decodes as format 1 at all.
        let mut wire = wire;
        wire.format = format;
        let mut payload = wire.encode_to_vec();
        payload.extend_from_slice(other.unwrap_or_default());
        let result = Roster::from_payload(payload);
        prop_assert!(
            matches!(result, Err(ValidationError::UnknownFormat { got }) if got == format),
            "{:?}",
            result
        );
    }

    #[test]
    fn any_bytes_are_a_roster_or_an_error(bytes in common::bytes(400)) {
        let result = Roster::from_payload(bytes.clone());
        check_format_first(&bytes, &result)?;
        if let Ok(roster) = result {
            prop_assert_eq!(roster.payload(), bytes);
        }
    }

    #[test]
    fn a_damaged_payload_is_a_roster_or_an_error(
        position in any::<proptest::sample::Index>(),
        byte in any::<u8>(),
        cut in proptest::option::of(any::<proptest::sample::Index>()),
    ) {
        let mut payload = base_roster().encode_to_vec();
        let len = payload.len();
        payload[position.index(len)] = byte;
        payload.truncate(cut.map(|cut| cut.index(len)).unwrap_or(len));
        let result = Roster::from_payload(payload.clone());
        check_format_first(&payload, &result)?;
        if let Ok(roster) = result {
            // What is accepted is kept as it came, and its entries keep every rule that spans them.
            prop_assert_eq!(roster.payload(), payload.as_slice());
            let decoded: wire::Roster = signed::decode_payload(&payload).expect("it decoded once");
            check_against_message_fields(&roster, &decoded)?;
        }
    }
}

/// Checks that the format of a payload was judged before anything else in it: what validation says agrees
/// with what the plain decoder makes of the same bytes.
fn check_format_first(payload: &[u8], result: &Result<Roster, ValidationError>) -> Result<(), TestCaseError> {
    let decoded = signed::decode_payload::<wire::Roster>(payload);
    match (result, &decoded) {
        (Ok(_), Ok(wire)) => prop_assert_eq!(wire.format, Roster::FORMAT),
        (Ok(_), Err(error)) => prop_assert!(false, "accepted what does not decode: {:?}", error),
        (Err(ValidationError::UnknownFormat { got }), Ok(wire)) => {
            prop_assert!(*got > Roster::FORMAT && *got == wire.format);
        }
        // A roster of a newer format need not decode as one of this format.
        (Err(ValidationError::UnknownFormat { got }), Err(_)) => prop_assert!(*got > Roster::FORMAT),
        (Err(ValidationError::Invalid { .. }), Ok(wire)) => prop_assert!(wire.format <= Roster::FORMAT),
        // Only a payload without a format is refused by a rule before it is decoded.
        (Err(ValidationError::Invalid { entry, rule, .. }), Err(_)) => {
            prop_assert_eq!(
                (*entry, *rule),
                (Entry::Object, Rule::Missing { field: "format" })
            );
        }
        (Err(ValidationError::Decode(error)), Ok(_)) => {
            prop_assert!(false, "refused as no message what decodes: {:?}", error);
        }
        (Err(ValidationError::Decode(_)), Err(_)) => {}
    }
    Ok(())
}

/// The checks of [`check_against_message`] that do not need the message to be the payload's own encoding: a
/// damaged payload may hold a field twice or out of order.
fn check_against_message_fields(roster: &Roster, wire: &wire::Roster) -> Result<(), TestCaseError> {
    prop_assert_eq!(roster.members().len(), wire.members.len());
    prop_assert_eq!(roster.spokes().len(), wire.spokes.len());
    prop_assert_eq!(roster.invites().len(), wire.invites.len());
    for member in roster.members() {
        prop_assert_eq!(roster.member(member.node_id()), Some(member));
        prop_assert_eq!(roster.member_by_name(member.name().as_str()), Some(member));
    }
    for spoke in roster.spokes() {
        prop_assert_eq!(roster.spoke(spoke.node_id()), Some(spoke));
        prop_assert!(roster.member(spoke.gateway()).is_some());
    }
    for invite in roster.invites() {
        prop_assert_eq!(roster.invite(invite.node_id()), Some(invite));
    }
    for &tombstone in roster.tombstones() {
        prop_assert!(roster.is_tombstoned(tombstone));
    }
    Ok(())
}

#[test]
fn large_noise_is_refused_without_a_panic() {
    for seed in 1..=8 {
        for len in [1024, MAX_ROSTER_LEN, MAX_ROSTER_LEN + 1] {
            // Noise of this size is never a roster: it would need a format of 1 and 32 bytes of mesh id.
            let result = Roster::from_payload(common::noise(seed, len));
            assert!(result.is_err(), "seed {seed}, {len} bytes");
        }
    }
}

#[test]
fn a_roster_of_thousands_of_empty_members_fails_at_the_first() {
    // DESIGN.md section 13.2: a 128 KiB roster of 2-byte members is what a signer could send.
    let mut roster = base_roster();
    roster.members = vec![wire::Member::default(); 60_000];
    roster.policy_toml.clear();
    let error = validate(&roster).unwrap_err();
    assert!(
        matches!(
            error,
            ValidationError::Invalid {
                entry: Entry::Member { index: 0 },
                rule: Rule::Value {
                    field: "node_id",
                    error: ValueError::NodeId { got: 0 }
                },
                ..
            }
        ),
        "{error:?}"
    );
}

#[test]
fn a_roster_at_the_size_limit_full_of_valid_entries_is_accepted() -> TestResult {
    // A /16 mesh with as many members as fit into 128 KiB: about 50 bytes each.
    let choices: Vec<Choice> = (1..=2400).map(|id| (id, (0, 0, 0, false))).collect();
    let roster = roster_from(16, 1, &choices);
    assert!(roster.encoded_len() <= MAX_ROSTER_LEN, "{}", roster.encoded_len());
    let model = validate(&roster)?;
    assert_eq!(model.members().len(), 2400);
    assert_eq!(
        model.member(node(2400)).map(|member| member.name().as_str()),
        Some("m2400")
    );
    assert_eq!(
        model.member_by_name("m1200").map(hopak_proto::Member::node_id),
        Some(node(1200))
    );
    Ok(())
}

#[test]
fn member_allowed_exits_requires_distinct_exit_members() -> TestResult {
    // Valid: member 3 (`edge`) references member 2 (`exit`).
    let mut roster = base_roster();
    roster.members[1].roles |= Roles::EXIT.bits();
    roster.members[2].roles |= Roles::EDGE.bits();
    roster.members[2].allowed_exits = vec![roster.members[1].node_id];
    let model = validate(&roster)?;
    let edge = model
        .member(node(u16::try_from(roster.members[2].node_id).unwrap()))
        .unwrap();
    assert!(edge.roles().contains(Roles::EDGE));
    assert_eq!(
        edge.allowed_exits(),
        &[node(u16::try_from(roster.members[1].node_id).unwrap())]
    );

    // Rejects referencing a member without `Roles::EXIT`.
    let mut no_role = base_roster();
    no_role.members[2].allowed_exits = vec![no_role.members[1].node_id];
    assert!(matches!(
        validate(&no_role).unwrap_err(),
        ValidationError::Invalid {
            rule: Rule::NotAnExit { .. },
            ..
        }
    ));

    // Rejects referencing self.
    let mut self_exit = base_roster();
    self_exit.members[1].roles |= Roles::EXIT.bits();
    self_exit.members[1].allowed_exits = vec![self_exit.members[1].node_id];
    assert!(matches!(
        validate(&self_exit).unwrap_err(),
        ValidationError::Invalid {
            rule: Rule::SelfExit { .. },
            ..
        }
    ));

    // Rejects duplicates.
    let mut dup = base_roster();
    dup.members[1].roles |= Roles::EXIT.bits();
    dup.members[2].allowed_exits = vec![dup.members[1].node_id, dup.members[1].node_id];
    assert!(matches!(
        validate(&dup).unwrap_err(),
        ValidationError::Invalid {
            rule: Rule::DuplicateExit { item: 1, first: 0 },
            ..
        }
    ));

    // Rejects unknown node id.
    let mut unknown = base_roster();
    unknown.members[2].allowed_exits = vec![200];
    assert!(matches!(
        validate(&unknown).unwrap_err(),
        ValidationError::Invalid {
            rule: Rule::UnknownExit { .. },
            ..
        }
    ));

    // Rejects more than MAX_ALLOWED_EXITS.
    let mut too_many = base_roster();
    too_many.members[2].allowed_exits = (10..30).collect();
    assert!(matches!(
        validate(&too_many).unwrap_err(),
        ValidationError::Invalid {
            rule: Rule::TooMany {
                field: "allowed_exits",
                ..
            },
            ..
        }
    ));
    Ok(())
}
