//! The text form of the join token (DESIGN.md section 3.3): the `hpk1.` prefix and unpadded base64url, both
//! sides of the size limits, hostile texts, and that neither the message nor the text nor an error shows
//! the secret.
#![expect(
    clippy::expect_used,
    clippy::panic_in_result_fn,
    reason = "workspace member integration test"
)]

mod common;

use hopak_proto::token::{self, MAX_TOKEN_LEN, MAX_TOKEN_TEXT_LEN, PREFIX};
use hopak_proto::{TokenError, wire};
use proptest::prelude::*;
use prost::Message;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The seed of the fixture token: 32 bytes that are easy to find in a text.
const SEED: [u8; 32] = [0xA7; 32];

/// A token as `hopak admin invite` would print it, with made-up keys.
fn sample() -> wire::Token {
    wire::Token {
        mesh_id: vec![0x11; 32],
        authority_pub: [vec![1], vec![0x22; 32]].concat(),
        roster_serial: 12,
        roster_hash: vec![0x33; 32],
        introducer: Some(wire::token::Introducer {
            node_id: 1,
            wg_pub: vec![0x44; 32],
            endpoints: vec![
                wire::token::Endpoint {
                    class: 2,
                    endpoint: "hub.example.net:51821".into(),
                },
                wire::token::Endpoint {
                    class: 1,
                    endpoint: "192.0.2.10:51821".into(),
                },
            ],
            quic_spki_commit: Vec::new(),
        }),
        coordinator: Some(wire::token::Coordinator {
            node_id: 1,
            wg_pub: vec![0x44; 32],
        }),
        node_id: 5,
        invite_seed: SEED.to_vec(),
        not_after: 1_800_000_900,
        dial_out: false,
        authority_pub_sha384: Vec::new(),
    }
}

/// A token whose message is exactly `len` bytes long, by the size of its mesh id field. The codec does not
/// judge field lengths.
fn token_of_len(len: usize) -> wire::Token {
    let mut token = wire::Token::default();
    token.node_id = 5;
    token.mesh_id = vec![0x11; len - token.encoded_len() - 3];
    assert_eq!(token.encoded_len(), len);
    token
}

/// What a text decodes to, as the bytes of the message: the message itself can be neither compared nor
/// cloned.
fn decoded(text: &str) -> Result<Vec<u8>, TokenError> {
    token::decode(text).map(|token| token.encode_to_vec())
}

/// The text of a token.
fn text_of(token: &wire::Token) -> String {
    token::encode(token)
        .expect("a token that encodes")
        .expose_str()
        .to_owned()
}

#[test]
fn a_token_is_the_prefix_and_the_unpadded_base64url_of_its_message() -> TestResult {
    // The message with only `node_id = 3` is the bytes 38 03, as `protoc --encode` (libprotoc 36.1) writes
    // it, and Python's base64 module writes those as "OAM=".
    let mut token = wire::Token::default();
    token.node_id = 3;
    assert_eq!(text_of(&token), "hpk1.OAM");
    assert_eq!(decoded("hpk1.OAM")?, token.encode_to_vec());
    // The empty message is the prefix alone.
    assert_eq!(text_of(&wire::Token::default()), "hpk1.");
    assert_eq!(decoded("hpk1.")?, wire::Token::default().encode_to_vec());
    assert_eq!(PREFIX, "hpk1.");
    Ok(())
}

#[test]
fn a_realistic_token_has_the_size_the_design_expects() -> TestResult {
    let token = sample();
    let text = token::encode(&token)?;
    // DESIGN.md section 3.3: about 280 bytes before encoding and about 375 characters as text.
    assert!(
        (240..=300).contains(&token.encoded_len()),
        "{}",
        token.encoded_len()
    );
    assert!(
        (330..=410).contains(&text.expose_str().len()),
        "{}",
        text.expose_str().len()
    );
    assert_eq!(decoded(text.expose_str())?, token.encode_to_vec());
    Ok(())
}

#[test]
fn the_text_uses_the_url_safe_alphabet_without_padding() {
    // 0xFB 0xFF in a bytes field makes the sextets 62 and 63 appear.
    let mut token = wire::Token::default();
    token.mesh_id = vec![0xFB, 0xFF, 0xFB, 0xFF, 0xFB];
    let text = text_of(&token);
    let body = text.strip_prefix(PREFIX).expect("the prefix");
    assert!(body.contains('-') && body.contains('_'), "{body}");
    assert!(
        body.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "{body}"
    );
}

#[test]
fn a_token_message_is_accepted_at_1024_bytes_and_refused_one_byte_past_it() -> TestResult {
    let at_limit = token_of_len(MAX_TOKEN_LEN);
    let text = token::encode(&at_limit)?;
    assert_eq!(text.expose_str().len(), MAX_TOKEN_TEXT_LEN);
    assert_eq!(decoded(text.expose_str())?, at_limit.encode_to_vec());

    let past_limit = token_of_len(MAX_TOKEN_LEN + 1);
    let error = token::encode(&past_limit).unwrap_err();
    assert_eq!(error, TokenError::MessageTooLong { len: 1025 });
    assert_eq!(
        error.to_string(),
        "token message is 1025 bytes long, the limit is 1024"
    );
    assert_eq!((MAX_TOKEN_LEN, MAX_TOKEN_TEXT_LEN), (1024, 1371));
    Ok(())
}

#[test]
fn a_text_is_accepted_at_1371_characters_and_refused_one_past_it() {
    let at_limit = text_of(&token_of_len(MAX_TOKEN_LEN));
    assert_eq!(at_limit.len(), MAX_TOKEN_TEXT_LEN);
    let _ok = token::decode(&at_limit).expect("at limit decodes");

    // One more character, here a valid one that even keeps the base64url well-formed, is too long.
    let past_limit = format!("{at_limit}A");
    assert_eq!(decoded(&past_limit), Err(TokenError::TooLong { len: 1372 }));
    assert_eq!(
        TokenError::TooLong { len: 1372 }.to_string(),
        "join token is 1372 characters long, the limit is 1371"
    );
    // The length is judged before anything else: this text has no prefix either.
    assert_eq!(decoded(&"!".repeat(5000)), Err(TokenError::TooLong { len: 5000 }));
}

#[test]
fn a_text_without_the_version_prefix_is_no_token() {
    for text in ["", "OAM", "hpk1", "hpk3.OAM", "HPK1.OAM", " hpk1.OAM", "hpk1:OAM"] {
        assert_eq!(decoded(text), Err(TokenError::Prefix), "{text:?}");
    }
    assert_eq!(
        TokenError::Prefix.to_string(),
        "join token does not start with \"hpk1.\" or \"hpk2.\""
    );
    // An `hpk2.` prefix over a v1 message (no `authority_pub_sha384`) is rejected as malformed.
    assert_eq!(decoded("hpk2.OAM"), Err(TokenError::Malformed));
}

#[test]
fn an_hpk2_token_carries_the_sha384_commitment_and_round_trips() -> TestResult {
    let mut v2 = sample();
    v2.authority_pub.clear();
    v2.authority_pub_sha384 = vec![0x5C; 48];
    let text = token::encode(&v2)?;
    assert!(text.expose_str().starts_with(token::PREFIX_V2));
    assert!(
        (350..=440).contains(&text.expose_str().len()),
        "{}",
        text.expose_str().len()
    );
    assert_eq!(decoded(text.expose_str())?, v2.encode_to_vec());

    // Setting both `authority_pub` and `authority_pub_sha384` is refused.
    let mut both = sample();
    both.authority_pub_sha384 = vec![0x5C; 48];
    assert_eq!(token::encode(&both).unwrap_err(), TokenError::Malformed);
    Ok(())
}

#[test]
fn padding_white_space_and_other_alphabets_are_rejected_with_their_offset() {
    assert_eq!(decoded("hpk1.OAM="), Err(TokenError::Symbol { index: 8 }));
    assert_eq!(decoded("hpk1.OAM\n"), Err(TokenError::Symbol { index: 8 }));
    assert_eq!(decoded("hpk1. OAM"), Err(TokenError::Symbol { index: 5 }));
    assert_eq!(decoded("hpk1.O+M"), Err(TokenError::Symbol { index: 6 }));
    assert_eq!(decoded("hpk1.O/M"), Err(TokenError::Symbol { index: 6 }));
    assert_eq!(decoded("hpk1.OAMé"), Err(TokenError::Symbol { index: 8 }));
    assert_eq!(
        TokenError::Symbol { index: 8 }.to_string(),
        "join token has a character outside base64url at offset 8"
    );
}

#[test]
fn a_base64url_text_that_no_encoder_writes_is_rejected() {
    // "OAN" decodes to the same two bytes as "OAM" in a lax decoder; its spare bits are not zero.
    assert_eq!(decoded("hpk1.OAN"), Err(TokenError::Encoding));
    // A single trailing symbol holds less than a byte.
    assert_eq!(decoded("hpk1.OAMA1"), Err(TokenError::Encoding));
    assert_eq!(decoded("hpk1.O"), Err(TokenError::Encoding));
    assert_eq!(
        TokenError::Encoding.to_string(),
        "join token is not canonical base64url"
    );
}

#[test]
fn bytes_that_are_no_token_message_are_malformed() {
    // "_w" is the byte FF: a field key that never ends.
    assert_eq!(decoded("hpk1._w"), Err(TokenError::Malformed));
    // "CgU" is 0A 05: field 1 announces five bytes and none follow.
    assert_eq!(decoded("hpk1.CgU"), Err(TokenError::Malformed));
    assert_eq!(
        TokenError::Malformed.to_string(),
        "join token does not hold a valid token message"
    );
}

#[test]
fn an_unknown_field_in_a_token_is_skipped() -> TestResult {
    let mut message = sample().encode_to_vec();
    // Field 100, a varint, as a newer admin tool might add it.
    message.extend_from_slice(&[0xA0, 0x06, 0x01]);
    let with_unknown = wire::Token::decode(message.as_slice())?;
    assert_eq!(with_unknown.encode_to_vec(), sample().encode_to_vec());
    Ok(())
}

#[test]
fn the_message_does_not_print_its_seed() {
    let token = sample();
    let shown = format!("{token:?}");
    assert!(shown.contains("invite_seed: <secret>"), "{shown}");
    // Not even the seed's length: a token with a seed of another length shows the same.
    let mut short = sample();
    short.invite_seed.truncate(5);
    assert_eq!(format!("{short:?}"), shown);
    // 0xA7 is 167: the derived form of the field would be a list of that number.
    assert!(!shown.contains("167"), "{shown}");
    assert!(
        shown.contains("node_id: 5") && shown.contains("hub.example.net:51821"),
        "{shown}"
    );
    let pretty = format!("{token:#?}");
    assert!(!pretty.contains("167"), "{pretty}");
}

/// Whether a type is `Clone` and whether it is `PartialEq`, read at compile time: the inherent constants
/// exist only where the bound holds, and the trait's stand in for them elsewhere.
struct Derives<T>(std::marker::PhantomData<T>);

/// The answers for a type without the derives.
trait Lacks {
    const CLONE: bool = false;
    const PARTIAL_EQ: bool = false;
}

impl<T> Lacks for Derives<T> {}

impl<T: Clone> Derives<T> {
    const CLONE: bool = true;
}

impl<T: PartialEq> Derives<T> {
    const PARTIAL_EQ: bool = true;
}

#[test]
fn the_message_can_be_neither_cloned_nor_compared() {
    // A clone is one more copy of the seed to wipe, and a comparison is a timing side channel on it. The
    // answers are known when the test is compiled, so a derive added back fails the build of this test.
    const { assert!(!Derives::<wire::Token>::CLONE) };
    const { assert!(!Derives::<wire::Token>::PARTIAL_EQ) };
    // The probe itself works: the nested messages hold no secret and keep both.
    const { assert!(Derives::<wire::token::Introducer>::CLONE) };
    const { assert!(Derives::<wire::token::Introducer>::PARTIAL_EQ) };
}

#[test]
fn the_text_does_not_print_itself() -> TestResult {
    let text = token::encode(&sample())?;
    let shown = format!("{text:?}");
    assert_eq!(
        shown,
        format!("TokenText(<{} secret characters>)", text.expose_str().len())
    );
    assert!(
        !shown.contains(
            text.expose_str()
                .get(PREFIX.len()..PREFIX.len() + 8)
                .expect("token prefix + 8 ASCII chars")
        ),
        "{shown}"
    );
    Ok(())
}

#[test]
fn the_join_request_of_the_local_socket_does_not_print_the_token() -> TestResult {
    use hopak_proto::wire::local_request::Req;

    let text = token::encode(&sample())?;
    let request = |token: &str| {
        wire::LocalRequest::from(Req::Join(wire::LocalJoin {
            token: token.to_owned(),
        }))
    };
    let join = request(text.expose_str());
    let shown = format!("{join:?}");
    assert!(shown.contains("token: <secret>"), "{shown}");
    // Not even the text's length: a shorter token shows the same, alone and inside the request.
    let short = request(
        text.expose_str()
            .get(..PREFIX.len() + 4)
            .expect("token prefix + 4 ASCII chars"),
    );
    assert_eq!(format!("{short:?}"), shown);
    let Some(Req::Join(alone)) = &join.req else {
        panic!("a join request");
    };
    assert_eq!(format!("{alone:?}"), "LocalJoin { token: <secret> }");
    for shown in [shown, format!("{join:#?}")] {
        assert!(!shown.contains(PREFIX), "{shown}");
        for window in text.expose_str().as_bytes().windows(6) {
            let window = std::str::from_utf8(window)?;
            assert!(!shown.contains(window), "{shown} shows {window}");
        }
    }
    Ok(())
}

#[test]
fn no_error_shows_any_part_of_the_token() -> TestResult {
    let text = text_of(&sample());
    let body = text.get(PREFIX.len()..).expect("starts with PREFIX");
    // Break the text in each way the decoder knows and look for a piece of it in the error.
    let broken = [
        body.to_owned(),
        format!("{PREFIX}{body}="),
        format!("{PREFIX}{}", body.get(..body.len() - 1).expect("non-empty")),
        format!("{PREFIX}{}", body.get(..41).expect("at least 41 chars")),
        format!(
            "{PREFIX}{}_w{}",
            body.get(..40).expect("prefix"),
            body.get(40..).expect("suffix")
        ),
        format!("{text}{}", body.repeat(4)),
    ];
    for candidate in &broken {
        let error = token::decode(candidate).expect_err("a broken token");
        for shown in [error.to_string(), format!("{error:?}")] {
            for piece in body.as_bytes().chunks(6).filter(|piece| piece.len() == 6) {
                let piece = std::str::from_utf8(piece)?;
                assert!(!shown.contains(piece), "{shown} holds {piece}");
            }
        }
    }
    Ok(())
}

#[test]
fn the_fuzz_seeds_are_valid_tokens() -> TestResult {
    // Neither seed holds an invite seed: no token that could configure a device is ever committed.
    assert_eq!(
        token::decode(include_str!("../fuzz/corpus/token/node-id"))?.node_id,
        3
    );
    assert_eq!(
        decoded(include_str!("../fuzz/corpus/token/empty"))?,
        wire::Token::default().encode_to_vec()
    );
    Ok(())
}

proptest! {
    #[test]
    fn a_token_survives_its_text(token in common::token()) {
        let text = token::encode(&token).expect("small enough");
        let body = text.expose_str().strip_prefix(PREFIX).expect("the prefix");
        prop_assert!(body.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'));
        prop_assert_eq!(body.len(), (token.encoded_len() * 4).div_ceil(3));
        prop_assert_eq!(decoded(text.expose_str()), Ok(token.encode_to_vec()));
    }

    #[test]
    fn any_text_is_a_token_or_an_error(text in common::text(80)) {
        match token::decode(&text) {
            Ok(token) => prop_assert!(
                (text.starts_with(PREFIX) || text.starts_with(token::PREFIX_V2))
                    && token.encoded_len() <= MAX_TOKEN_LEN
            ),
            Err(TokenError::Prefix) => {
                prop_assert!(!text.starts_with(PREFIX) && !text.starts_with(token::PREFIX_V2));
            }
            Err(TokenError::Symbol { index }) => prop_assert!((PREFIX.len()..text.len()).contains(&index)),
            Err(TokenError::Encoding | TokenError::Malformed) => {
                prop_assert!(text.starts_with(PREFIX) || text.starts_with(token::PREFIX_V2));
            }
            Err(other) => prop_assert!(false, "{other:?}"),
        }
    }

    #[test]
    fn any_base64url_body_is_a_token_or_an_error(body in "[A-Za-z0-9_-]{0,1500}") {
        let text = format!("{PREFIX}{body}");
        match token::decode(&text) {
            Ok(token) => {
                prop_assert!(text.len() <= MAX_TOKEN_TEXT_LEN && token.encoded_len() <= MAX_TOKEN_LEN);
                // What decoded encodes again, to a text that decodes to the same token.
                let again = token::encode(&token).expect("what decoded within the limit encodes within it");
                prop_assert_eq!(decoded(again.expose_str()), Ok(token.encode_to_vec()));
            }
            Err(TokenError::TooLong { len }) => prop_assert!(len == text.len() && len > MAX_TOKEN_TEXT_LEN),
            Err(TokenError::Encoding | TokenError::Malformed) => {
                prop_assert!(text.len() <= MAX_TOKEN_TEXT_LEN);
            }
            Err(other) => prop_assert!(false, "{other:?}"),
        }
    }

    #[test]
    fn a_damaged_text_is_a_token_or_an_error(
        token in common::token(),
        at in any::<proptest::sample::Index>(),
        symbol in "[A-Za-z0-9_=+/ -]",
        cut in any::<proptest::sample::Index>(),
    ) {
        let mut text = text_of(&token).into_bytes();
        let at = at.index(text.len());
        text[at] = symbol.as_bytes()[0];
        text.truncate(cut.index(text.len()) + 1);
        let text = String::from_utf8(text).expect("ASCII");
        if let Ok(decoded) = token::decode(&text) {
            prop_assert!(decoded.encoded_len() <= MAX_TOKEN_LEN);
        }
    }
}
