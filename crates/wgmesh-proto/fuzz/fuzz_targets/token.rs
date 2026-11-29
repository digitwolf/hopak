//! Fuzzes the decoder of the join token's text form and the validator of what it holds (DESIGN.md sections
//! 3.3 and 13.2).
//!
//! A text that decodes is within the limit, and the token it holds encodes to a text that decodes to the
//! same token. A token that validates keeps the rules that span its fields. Never fuzz with a token that
//! configured a device: the corpus is committed.
#![no_main]

use libfuzzer_sys::fuzz_target;
use prost::Message;
use wgmesh_proto::token::{self, MAX_TOKEN_LEN, MAX_TOKEN_TEXT_LEN};
use wgmesh_proto::{JoinToken, MAX_ENDPOINTS, MAX_RELAY_ID};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(decoded) = token::decode(text) else {
        return;
    };
    assert!(text.len() <= MAX_TOKEN_TEXT_LEN);
    assert!(decoded.encoded_len() <= MAX_TOKEN_LEN);
    if let Ok(valid) = JoinToken::try_from(&decoded) {
        let (introducer, coordinator) = (valid.introducer(), valid.coordinator());
        assert!(introducer.node_id() <= MAX_RELAY_ID);
        assert!(introducer.endpoints().len() <= MAX_ENDPOINTS);
        assert!(valid.is_dial_out() || !introducer.endpoints().is_empty());
        assert!(valid.node_id() != introducer.node_id() && valid.node_id() != coordinator.node_id());
        assert_eq!(
            introducer.node_id() == coordinator.node_id(),
            introducer.wg_key() == coordinator.wg_key()
        );
        assert!(valid.not_after().as_secs() != 0 && valid.roster_serial().get() != 0);
    }
    let again = token::encode(&decoded).expect("what decoded within the limit encodes within it");
    // The message can be neither compared nor cloned, because it holds the seed, so its bytes are compared.
    let again = token::decode(again.expose_str()).map(|token| token.encode_to_vec());
    assert_eq!(again, Ok(decoded.encode_to_vec()));
});
