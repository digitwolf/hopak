//! Fuzzes the in-band datagram decoder (DESIGN.md section 13.4).
//!
//! A datagram that decodes is within the limit and holds a message the codec can carry: it encodes, and
//! the encoding decodes to the same message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wgmesh_proto::InBand;
use wgmesh_proto::inband::{self, HEADER_LEN, MAX_CANDIDATES, MAX_DATAGRAM_LEN};

fuzz_target!(|data: &[u8]| {
    let Ok(message) = inband::decode(data) else {
        return;
    };
    assert!((HEADER_LEN..=MAX_DATAGRAM_LEN).contains(&data.len()));
    if let InBand::PathOffer { candidates, .. } | InBand::PathAnswer { candidates, .. } = &message {
        assert!(candidates.len() <= MAX_CANDIDATES);
    }
    let mut out = Vec::new();
    inband::encode(&message, &mut out).expect("what decoded encodes");
    assert!(out.len() <= MAX_DATAGRAM_LEN);
    assert_eq!(inband::decode(&out), Ok(message));
});
