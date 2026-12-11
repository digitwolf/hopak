//! The validated join token (DESIGN.md sections 3.3 and 13.2): one valid token as the base case, one
//! rejected token for every rule with the exact error, that neither the token nor an error shows the secret
//! or any other part of the token, and properties over arbitrary messages and texts.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::net::SocketAddr;

use hopak_proto::token::{self, IntroducerEndpoint};
use hopak_proto::{
    Host, JoinToken, MAX_ENDPOINTS, MAX_RELAY_ID, MeshId, NodeId, TokenError, TokenField, TokenRule,
    WallTime, wire,
};
use proptest::prelude::*;

use crate::common::{MESH, sig_key};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The seed of the fixture token: 32 bytes that are easy to find in a text. It never configured a device.
const SEED: [u8; 32] = [0xA7; 32];

/// The base case: the token of the invite `laptop` of the base roster, in a mesh whose introducer, the VPS,
/// is not the coordinator host.
fn base_token() -> wire::Token {
    wire::Token {
        mesh_id: MESH.to_vec(),
        authority_pub: sig_key(0xA1),
        roster_serial: 12,
        roster_hash: vec![0x33; 32],
        introducer: Some(wire::token::Introducer {
            node_id: 2,
            wg_pub: vec![0x44; 32],
            endpoints: vec![
                wire::token::Endpoint {
                    class: 2,
                    endpoint: "vps.example.net:51821".into(),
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
            wg_pub: vec![0x45; 32],
        }),
        node_id: 4,
        invite_seed: SEED.to_vec(),
        not_after: 1_800_000_900,
        dial_out: false,
        authority_pub_sha384: Vec::new(),
    }
}

/// The base token after one edit that must keep it valid.
fn accepted(edit: impl FnOnce(&mut wire::Token)) -> JoinToken {
    let mut token = base_token();
    edit(&mut token);
    JoinToken::try_from(&token).expect("the edit keeps every rule")
}

/// The base token after one edit that must break a rule: the field and the rule that validation names.
fn broken(edit: impl FnOnce(&mut wire::Token)) -> (TokenField, TokenRule) {
    let mut token = base_token();
    edit(&mut token);
    match JoinToken::try_from(&token) {
        Err(TokenError::Invalid { field, rule }) => (field, rule),
        other => panic!("expected a broken rule, got {other:?}"),
    }
}

/// The introducer of a token message.
fn introducer(token: &mut wire::Token) -> &mut wire::token::Introducer {
    token
        .introducer
        .as_mut()
        .expect("the base token has an introducer")
}

/// The coordinator of a token message.
fn coordinator(token: &mut wire::Token) -> &mut wire::token::Coordinator {
    token
        .coordinator
        .as_mut()
        .expect("the base token has a coordinator")
}

/// An endpoint of a token message.
fn endpoint(class: u32, text: &str) -> wire::token::Endpoint {
    wire::token::Endpoint {
        class,
        endpoint: text.into(),
    }
}

/// Whether a type implements a trait. The inherent constant exists only where the bound holds, and method
/// resolution prefers it to the trait's.
macro_rules! implements {
    ($type:ty: $bound:path) => {{
        struct Probe<T>(std::marker::PhantomData<T>);
        #[expect(
            clippy::allow_attributes,
            reason = "macro expands in both true and false trait-probe branches"
        )]
        #[allow(dead_code, reason = "used only where the bound does not hold")]
        trait Fallback {
            const IMPLEMENTS: bool = false;
        }
        impl<T> Fallback for Probe<T> {}
        #[expect(
            clippy::allow_attributes,
            reason = "macro expands in both true and false trait-probe branches"
        )]
        #[allow(dead_code, reason = "used only where the bound holds")]
        impl<T: $bound> Probe<T> {
            const IMPLEMENTS: bool = true;
        }
        <Probe<$type>>::IMPLEMENTS
    }};
}

#[test]
fn the_base_token_is_valid_and_reads_back_field_by_field() -> TestResult {
    let token = JoinToken::try_from(&base_token())?;
    assert_eq!(token.mesh_id(), MeshId::from_bytes(MESH));
    assert_eq!(
        token.authority_key().expect("v1 carries key").to_wire(),
        sig_key(0xA1)
    );
    assert_eq!(token.roster_serial().get(), 12);
    assert_eq!(token.roster_hash().as_bytes(), &[0x33; 32]);
    assert_eq!(token.node_id().get(), 4);
    assert_eq!(token.expose_invite_seed(), &SEED);
    assert_eq!(token.not_after(), WallTime::from(1_800_000_900));
    assert!(!token.is_dial_out());

    let introducer = token.introducer();
    assert_eq!(introducer.node_id().get(), 2);
    assert_eq!(introducer.wg_key().as_bytes(), &[0x44; 32]);
    let [
        IntroducerEndpoint::Static(named),
        IntroducerEndpoint::Local(local),
    ] = introducer.endpoints()
    else {
        panic!("{:?}", introducer.endpoints());
    };
    assert!(matches!(named.host(), Host::Name(name) if name.as_str() == "vps.example.net"));
    assert_eq!(named.port(), 51_821);
    assert_eq!(*local, "192.0.2.10:51821".parse::<SocketAddr>()?);

    let coordinator = token.coordinator();
    assert_eq!(coordinator.node_id().get(), 1);
    assert_eq!(coordinator.wg_key().as_bytes(), &[0x45; 32]);
    assert_eq!(JoinToken::SEED_LEN, 32);
    Ok(())
}

#[test]
fn a_token_is_read_from_its_text_and_checked_in_one_step() -> TestResult {
    let text = token::encode(&base_token())?;
    let token: JoinToken = text.expose_str().parse()?;
    assert_eq!(token.node_id().get(), 4);
    assert_eq!(token.expose_invite_seed(), &SEED);

    // A text that is no token fails as the codec fails, and one that decodes can still be no token.
    assert_eq!("hpk3.OAM".parse::<JoinToken>().unwrap_err(), TokenError::Prefix);
    assert_eq!(
        "hpk2.OAM".parse::<JoinToken>().unwrap_err(),
        TokenError::Malformed
    );

    // An `hpk2.` token carrying a 48-byte `AuthorityKeyCommit` for a hybrid post-quantum authority parses
    // cleanly without embedding the 2626-byte public key.
    let pq_key = hopak_proto::SigPublicKey::hybrid_p256_mldsa87([0x02; 33], &[0x9B; 2592]);
    let mut v2_wire = base_token();
    let (pub_bytes, commit_bytes) = hopak_proto::TokenAuthority::encode_key_fields(&pq_key);
    v2_wire.authority_pub = pub_bytes;
    v2_wire.authority_pub_sha384 = commit_bytes;
    let v2_text = token::encode(&v2_wire)?;
    let v2_token: JoinToken = v2_text.expose_str().parse()?;
    assert_eq!(v2_token.authority_key(), None);
    assert_eq!(v2_token.authority().commit(), pq_key.commit());
    assert_eq!(
        "hpk1.OAM".parse::<JoinToken>().unwrap_err(),
        TokenError::Invalid {
            field: TokenField::MeshId,
            rule: TokenRule::Length
        }
    );
    assert_eq!(
        "hpk1.".parse::<JoinToken>().unwrap_err(),
        TokenError::Invalid {
            field: TokenField::MeshId,
            rule: TokenRule::Length
        }
    );
    Ok(())
}

#[test]
fn in_a_home_only_mesh_the_introducer_is_the_coordinator() {
    let token = accepted(|token| {
        coordinator(token).node_id = 2;
        coordinator(token).wg_pub = vec![0x44; 32];
    });
    assert_eq!(token.coordinator().node_id(), token.introducer().node_id());
    assert_eq!(token.coordinator().wg_key(), token.introducer().wg_key());
}

#[test]
fn the_ids_hashes_and_keys_of_a_token_have_their_lengths() {
    assert_eq!(
        broken(|token| token.mesh_id.truncate(31)),
        (TokenField::MeshId, TokenRule::Length)
    );
    assert_eq!(
        broken(|token| token.authority_pub.truncate(32)),
        (TokenField::AuthorityPub, TokenRule::Length)
    );
    assert_eq!(
        broken(|token| token.authority_pub[0] = 9),
        (TokenField::AuthorityPub, TokenRule::Unknown)
    );
    assert_eq!(
        broken(|token| token.roster_hash.push(0)),
        (TokenField::RosterHash, TokenRule::Length)
    );
    assert_eq!(
        broken(|token| introducer(token).wg_pub.clear()),
        (TokenField::IntroducerWgPub, TokenRule::Length)
    );
    assert_eq!(
        broken(|token| coordinator(token).wg_pub.push(1)),
        (TokenField::CoordinatorWgPub, TokenRule::Length)
    );
}

#[test]
fn the_invite_seed_is_exactly_32_bytes() {
    for len in [0, 1, 31, 33, 64] {
        assert_eq!(
            broken(|token| token.invite_seed.resize(len, 0xA7)),
            (TokenField::InviteSeed, TokenRule::Length),
            "{len}"
        );
    }
}

#[test]
fn a_token_pins_a_roster_that_can_exist_and_lapses() {
    assert_eq!(
        broken(|token| token.roster_serial = 0),
        (TokenField::RosterSerial, TokenRule::Missing)
    );
    assert_eq!(
        broken(|token| token.not_after = 0),
        (TokenField::NotAfter, TokenRule::Missing)
    );
    let token = accepted(|token| token.not_after = 1);
    assert!(!token.is_expired(WallTime::from(0)));
    assert!(token.is_expired(WallTime::from(1)));
}

#[test]
fn a_token_has_lapsed_at_its_not_after_and_not_a_second_before() -> TestResult {
    let token = JoinToken::try_from(&base_token())?;
    assert!(!token.is_expired(WallTime::from(1_800_000_899)));
    assert!(token.is_expired(WallTime::from(1_800_000_900)));
    assert!(token.is_expired(WallTime::from(u64::MAX)));
    Ok(())
}

#[test]
fn a_token_names_an_introducer_that_is_a_relay() {
    assert_eq!(
        broken(|token| token.introducer = None),
        (TokenField::Introducer, TokenRule::Missing)
    );
    for id in [0, 65_535, u32::MAX] {
        assert_eq!(
            broken(|token| introducer(token).node_id = id),
            (TokenField::IntroducerNodeId, TokenRule::NodeId),
            "{id}"
        );
    }
    for id in [4096, 65_534] {
        assert_eq!(
            broken(|token| introducer(token).node_id = id),
            (TokenField::IntroducerNodeId, TokenRule::RelayId),
            "{id}"
        );
    }
    assert_eq!(
        accepted(|token| introducer(token).node_id = 4095)
            .introducer()
            .node_id(),
        MAX_RELAY_ID
    );
}

#[test]
fn a_token_names_a_coordinator() {
    assert_eq!(
        broken(|token| token.coordinator = None),
        (TokenField::Coordinator, TokenRule::Missing)
    );
    for id in [0, 65_535, 70_000] {
        assert_eq!(
            broken(|token| coordinator(token).node_id = id),
            (TokenField::CoordinatorNodeId, TokenRule::NodeId),
            "{id}"
        );
    }
    // The coordinator host need not be a relay.
    assert_eq!(
        accepted(|token| coordinator(token).node_id = 65_534)
            .coordinator()
            .node_id(),
        NodeId::MAX
    );
}

#[test]
fn the_invited_node_id_is_a_node_id_that_neither_named_member_holds() {
    for id in [0, 65_535, 65_536] {
        assert_eq!(
            broken(|token| token.node_id = id),
            (TokenField::NodeId, TokenRule::NodeId),
            "{id}"
        );
    }
    assert_eq!(
        broken(|token| token.node_id = 2),
        (TokenField::NodeId, TokenRule::Taken)
    );
    assert_eq!(
        broken(|token| token.node_id = 1),
        (TokenField::NodeId, TokenRule::Taken)
    );
}

#[test]
fn introducer_and_coordinator_are_one_member_with_one_key_or_two_with_two() {
    // One node id, two keys.
    assert_eq!(
        broken(|token| coordinator(token).node_id = 2),
        (TokenField::Coordinator, TokenRule::Conflict)
    );
    // Two node ids, one key.
    assert_eq!(
        broken(|token| coordinator(token).wg_pub = vec![0x44; 32]),
        (TokenField::Coordinator, TokenRule::Conflict)
    );
}

#[test]
fn an_introducer_endpoint_is_local_or_static_and_written_as_its_class_requires() {
    let with = |entry: wire::token::Endpoint| broken(|token| introducer(token).endpoints[1] = entry);
    for class in [0, 6, 99, u32::MAX] {
        assert_eq!(
            with(endpoint(class, "192.0.2.10:51821")),
            (TokenField::IntroducerEndpoints, TokenRule::Unknown),
            "{class}"
        );
    }
    // Port-mapped, global and reflexive addresses are not what a token lists.
    for class in [3, 4, 5] {
        assert_eq!(
            with(endpoint(class, "192.0.2.10:51821")),
            (TokenField::IntroducerEndpoints, TokenRule::Class),
            "{class}"
        );
    }
    let malformed = (TokenField::IntroducerEndpoints, TokenRule::Endpoint);
    for text in [
        "",
        "vps.example.net",
        "vps.example.net:0",
        "VPS.example.net:51821",
        "192.0.2.300:51821",
        "[2001:DB8::2]:51821",
    ] {
        assert_eq!(with(endpoint(2, text)), malformed, "static {text:?}");
        assert_eq!(with(endpoint(1, text)), malformed, "local {text:?}");
    }
    // A local endpoint is one of the introducer's own addresses, so a name is not one.
    assert_eq!(with(endpoint(1, "vps.example.net:51821")), malformed);

    let token = accepted(|token| {
        introducer(token).endpoints = vec![
            endpoint(1, "[2001:db8::2]:51821"),
            endpoint(2, "203.0.113.7:51821"),
        ];
    });
    assert!(matches!(
        token.introducer().endpoints(),
        [IntroducerEndpoint::Local(_), IntroducerEndpoint::Static(_)]
    ));
}

#[test]
fn a_token_lists_one_to_eight_endpoints_unless_the_introducer_dials_out() {
    let endpoints = |count: u8| -> Vec<wire::token::Endpoint> {
        (1..=count)
            .map(|host| endpoint(1, &format!("192.0.2.{host}:51821")))
            .collect()
    };
    assert_eq!(
        broken(|token| introducer(token).endpoints = endpoints(9)),
        (TokenField::IntroducerEndpoints, TokenRule::TooMany)
    );
    assert_eq!(
        accepted(|token| introducer(token).endpoints = endpoints(8))
            .introducer()
            .endpoints()
            .len(),
        MAX_ENDPOINTS
    );
    // A newcomer that starts the handshake needs an address to send it to.
    assert_eq!(
        broken(|token| introducer(token).endpoints.clear()),
        (TokenField::IntroducerEndpoints, TokenRule::Missing)
    );
    // In a dial-out token the introducer starts it, and may have no reachable endpoint at all.
    let dial_out = accepted(|token| {
        introducer(token).endpoints.clear();
        token.dial_out = true;
    });
    assert!(dial_out.is_dial_out());
    assert_eq!(dial_out.introducer().endpoints(), []);
    assert!(accepted(|token| token.dial_out = true).is_dial_out());
}

#[test]
fn the_token_does_not_print_its_seed() -> TestResult {
    let token = JoinToken::try_from(&base_token())?;
    for shown in [format!("{token:?}"), format!("{token:#?}")] {
        assert!(shown.contains("<32 secret bytes>"), "{shown}");
        // 0xA7 is 167: a derived form of the field would be a list of that number, or A7 in hex.
        assert!(!shown.contains("167") && !shown.contains("A7A7"), "{shown}");
        assert!(shown.contains("vps.example.net"), "{shown}");
    }
    Ok(())
}

#[test]
fn the_token_cannot_be_copied_compared_or_displayed() {
    assert!(!implements!(JoinToken: Clone));
    assert!(!implements!(JoinToken: Copy));
    assert!(!implements!(JoinToken: PartialEq));
    assert!(!implements!(JoinToken: std::hash::Hash));
    assert!(!implements!(JoinToken: std::fmt::Display));
    assert!(implements!(JoinToken: std::fmt::Debug));
    // The probe does find what is there.
    assert!(implements!(NodeId: Clone) && implements!(NodeId: PartialEq));
    assert!(implements!(NodeId: std::fmt::Display));
}

#[test]
fn no_error_shows_any_part_of_the_token() {
    // Each edit puts a recognisable number or text into the field it breaks.
    let edits: [fn(&mut wire::Token); 8] = [
        |token| introducer(token).node_id = 61_234,
        |token| coordinator(token).node_id = 4_123_456,
        |token| token.node_id = 78_901,
        |token| introducer(token).endpoints[0].endpoint = "Quoted.example.net:51821".into(),
        |token| introducer(token).endpoints[1].class = 4321,
        |token| token.authority_pub[0] = 234,
        |token| token.invite_seed.push(0xA7),
        |token| token.mesh_id = vec![0x5A; 5],
    ];
    for edit in edits {
        let mut token = base_token();
        edit(&mut token);
        let error = JoinToken::try_from(&token).expect_err("a broken token");
        assert!(matches!(error, TokenError::Invalid { .. }), "{error:?}");
        for shown in [error.to_string(), format!("{error:?}")] {
            assert!(!shown.contains(|symbol: char| symbol.is_ascii_digit()), "{shown}");
            assert!(!shown.contains("Quoted") && !shown.contains("example"), "{shown}");
        }
    }
}

#[test]
fn a_token_error_names_the_field_and_the_rule_in_one_line() {
    let message = |edit: fn(&mut wire::Token)| {
        let mut token = base_token();
        edit(&mut token);
        JoinToken::try_from(&token)
            .expect_err("a broken token")
            .to_string()
    };
    assert_eq!(
        message(|token| token.mesh_id.clear()),
        "join token is not valid: mesh_id has the wrong length"
    );
    assert_eq!(
        message(|token| token.not_after = 0),
        "join token is not valid: not_after is absent or zero"
    );
    assert_eq!(
        message(|token| introducer(token).node_id = 5000),
        "join token is not valid: introducer.node_id is above the highest node id of a relay"
    );
    assert_eq!(
        message(|token| coordinator(token).node_id = 0),
        "join token is not valid: coordinator.node_id is not a node id"
    );
    assert_eq!(
        message(|token| coordinator(token).node_id = 2),
        "join token is not valid: coordinator and introducer share a node id or a key, but not both"
    );
    assert_eq!(
        message(|token| token.node_id = 1),
        "join token is not valid: node_id is the node id of the introducer or of the coordinator"
    );
    assert_eq!(
        message(|token| introducer(token).endpoints[0].class = 5),
        "join token is not valid: introducer.endpoints has an endpoint whose class is neither local nor \
         static"
    );
    assert_eq!(
        message(|token| introducer(token).endpoints[0].class = 0),
        "join token is not valid: introducer.endpoints holds a number this version does not know"
    );
    assert_eq!(
        message(|token| introducer(token).endpoints[0].endpoint.clear()),
        "join token is not valid: introducer.endpoints has an endpoint that is not written as host:port, or \
         address:port for a local one"
    );
    assert_eq!(
        message(|token| introducer(token).endpoints = vec![endpoint(1, "192.0.2.1:1"); 9]),
        "join token is not valid: introducer.endpoints lists more than 8 endpoints"
    );
    assert_eq!(
        message(|token| token.invite_seed.clear()),
        "join token is not valid: invite_seed has the wrong length"
    );
}

/// Checks that an accepted token says what its message says and keeps the rules that span fields.
fn check_token(token: &JoinToken, wire: &wire::Token) -> Result<(), TestCaseError> {
    let introducer = wire
        .introducer
        .as_ref()
        .expect("an accepted token has an introducer");
    let coordinator = wire
        .coordinator
        .as_ref()
        .expect("an accepted token has a coordinator");
    prop_assert_eq!(&Vec::from(token.mesh_id()), &wire.mesh_id);
    match token.authority() {
        hopak_proto::TokenAuthority::Key(key) => {
            prop_assert_eq!(&key.to_wire(), &wire.authority_pub);
            prop_assert!(wire.authority_pub_sha384.is_empty());
        }
        hopak_proto::TokenAuthority::Commit(commit) => {
            prop_assert_eq!(&Vec::from(*commit), &wire.authority_pub_sha384);
            prop_assert!(wire.authority_pub.is_empty());
        }
    }
    prop_assert_eq!(token.roster_serial().get(), wire.roster_serial);
    prop_assert_eq!(&Vec::from(token.roster_hash()), &wire.roster_hash);
    prop_assert_eq!(u32::from(token.node_id()), wire.node_id);
    prop_assert_eq!(token.expose_invite_seed().as_slice(), wire.invite_seed.as_slice());
    prop_assert_eq!(token.not_after().as_secs(), wire.not_after);
    prop_assert_eq!(token.is_dial_out(), wire.dial_out);
    prop_assert_eq!(u32::from(token.introducer().node_id()), introducer.node_id);
    prop_assert_eq!(&Vec::from(token.introducer().wg_key()), &introducer.wg_pub);
    prop_assert_eq!(u32::from(token.coordinator().node_id()), coordinator.node_id);
    prop_assert_eq!(&Vec::from(token.coordinator().wg_key()), &coordinator.wg_pub);

    prop_assert!(token.introducer().node_id() <= MAX_RELAY_ID);
    prop_assert!(token.node_id() != token.introducer().node_id());
    prop_assert!(token.node_id() != token.coordinator().node_id());
    prop_assert!(token.not_after().as_secs() != 0 && token.roster_serial().get() != 0);
    let endpoints = token.introducer().endpoints();
    prop_assert!(endpoints.len() <= MAX_ENDPOINTS);
    prop_assert!(token.is_dial_out() || !endpoints.is_empty());
    prop_assert_eq!(endpoints.len(), introducer.endpoints.len());
    for (endpoint, message) in endpoints.iter().zip(&introducer.endpoints) {
        let (class, text) = match endpoint {
            IntroducerEndpoint::Local(addr) => (1, addr.to_string()),
            IntroducerEndpoint::Static(endpoint) => (2, endpoint.to_string()),
        };
        prop_assert_eq!((class, &text), (message.class, &message.endpoint));
    }
    Ok(())
}

/// Overwrites one field of a token message with an arbitrary value.
fn overwrite(token: &mut wire::Token, field: u8, number: u32, text: &str, bytes: &[u8]) {
    let (text, bytes) = (text.to_owned(), bytes.to_vec());
    match field % 18 {
        0 => token.mesh_id = bytes,
        1 => token.authority_pub = bytes,
        2 => token.roster_serial = u64::from(number),
        3 => token.roster_hash = bytes,
        4 => token.introducer = None,
        5 => introducer(token).node_id = number,
        6 => introducer(token).wg_pub = bytes,
        7 => introducer(token).endpoints.push(endpoint(number, &text)),
        8 => introducer(token).endpoints[0].endpoint = text,
        9 => introducer(token).endpoints.clear(),
        10 => token.coordinator = None,
        11 => coordinator(token).node_id = number,
        12 => coordinator(token).wg_pub = bytes,
        13 => token.node_id = number,
        14 => token.invite_seed = bytes,
        15 => token.not_after = u64::from(number),
        16 => token.dial_out = number.is_multiple_of(2),
        _ => introducer(token).endpoints = vec![endpoint(1, &text); usize::try_from(number % 12).unwrap()],
    }
}

proptest! {
    #[test]
    fn an_arbitrary_token_message_is_judged_without_a_panic(wire in common::token()) {
        match JoinToken::try_from(&wire) {
            Ok(token) => check_token(&token, &wire)?,
            Err(TokenError::Invalid { .. }) => {}
            Err(error) => prop_assert!(false, "{:?}", error),
        }
    }

    #[test]
    fn a_valid_token_with_one_field_overwritten_is_accepted_whole_or_refused_by_a_rule(
        field in any::<u8>(),
        number in prop_oneof![0_u32..8, 4090_u32..4100, 65_530_u32..65_540, any::<u32>()],
        text in prop_oneof![
            "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}:[0-9]{1,5}",
            "[a-z0-9.-]{0,20}:[0-9]{0,6}",
            common::text(24),
        ],
        bytes in prop_oneof![
            proptest::collection::vec(any::<u8>(), 31..=33),
            proptest::collection::vec(0_u8..3, 33),
            common::bytes(40),
        ],
    ) {
        let mut wire = base_token();
        overwrite(&mut wire, field, number, &text, &bytes);
        match JoinToken::try_from(&wire) {
            Ok(token) => check_token(&token, &wire)?,
            Err(TokenError::Invalid { .. }) => {}
            Err(error) => prop_assert!(false, "{:?}", error),
        }
    }

    #[test]
    fn any_text_is_a_token_or_an_error(text in common::text(80)) {
        let with_prefix = format!("{}{text}", token::PREFIX);
        for candidate in [text.as_str(), with_prefix.as_str()] {
            if let Ok(token) = candidate.parse::<JoinToken>() {
                prop_assert!(token.introducer().endpoints().len() <= MAX_ENDPOINTS);
            }
        }
    }

    #[test]
    fn a_damaged_token_text_is_a_token_or_an_error(
        position in any::<proptest::sample::Index>(),
        symbol in "[A-Za-z0-9_-]",
    ) {
        let text = token::encode(&base_token()).expect("the base token encodes");
        let mut damaged = text.expose_str().to_owned();
        let at = position.index(damaged.len());
        damaged.replace_range(at..=at, &symbol);
        if let Ok(token) = damaged.parse::<JoinToken>() {
            prop_assert!(token.not_after().as_secs() != 0);
            prop_assert!(token.node_id() != token.introducer().node_id());
        }
    }
}

#[test]
fn introducer_quic_spki_commit_validates_length_and_round_trips() {
    let mut wire = base_token();
    introducer(&mut wire).quic_spki_commit = vec![0x9A; 32];
    let text = token::encode(&wire).expect("token with SPKI commit encodes");
    let parsed: JoinToken = text.expose_str().parse().expect("token parses");
    assert_eq!(
        parsed.introducer().quic_spki_commit(),
        Some(hopak_proto::QuicSpkiCommit::from_bytes([0x9A; 32]))
    );

    introducer(&mut wire).quic_spki_commit = vec![0x9A; 31];
    let err = JoinToken::try_from(&wire).expect_err("31-byte SPKI commit must be rejected");
    assert_eq!(
        err,
        TokenError::Invalid {
            field: TokenField::IntroducerQuicSpkiCommit,
            rule: TokenRule::Length,
        }
    );
}
