//! Fuzzes the decoders of `Signed` and of its four payloads (DESIGN.md sections 13.1 and 13.2), which
//! covers the roster decoder.
//!
//! The same bytes are given to every decoder. What decodes is within its limit, and its encoding decodes to
//! the same value. The encoding is within the limit too, unless the input was at the limit and held a
//! roster's `tombstones` unpacked with one entry, which come back packed and a byte longer.
#![no_main]

use std::fmt::Debug;

use libfuzzer_sys::fuzz_target;
use wgmesh_proto::signed::{self, MAX_SIGNED_LEN, Payload};
use wgmesh_proto::wire;

fuzz_target!(|data: &[u8]| {
    if let Ok(decoded) = signed::decode(data) {
        assert!(data.len() <= MAX_SIGNED_LEN);
        let again = signed::encode(&decoded).expect("what decoded within the limit encodes within it");
        assert_eq!(signed::decode(&again).expect("an encoding decodes"), decoded);
    }
    check_payload::<wire::Roster>(data);
    check_payload::<wire::NodeRecord>(data);
    check_payload::<wire::Redemption>(data);
    check_payload::<wire::FreshnessStmt>(data);
});

/// Decodes the bytes as one kind of payload and checks what came out.
fn check_payload<T: Payload + PartialEq + Debug>(data: &[u8]) {
    let Ok(decoded) = signed::decode_payload::<T>(data) else {
        return;
    };
    assert!(data.len() <= T::MAX_LEN);
    // A re-encoding drops unknown fields, repeated occurrences and padded numbers, so it is no longer than
    // the input, with the one exception the crate docs name. Only an input at the limit can therefore be
    // refused when it is encoded again.
    let again = match signed::encode_payload(&decoded) {
        Ok(again) => again,
        Err(error) => {
            assert_eq!(data.len(), T::MAX_LEN, "{error:?}");
            return;
        }
    };
    assert!(
        again.len() <= data.len() + 1,
        "a re-encoding grows by one packed number at most"
    );
    assert_eq!(
        signed::decode_payload::<T>(&again).expect("an encoding decodes"),
        decoded
    );
}
