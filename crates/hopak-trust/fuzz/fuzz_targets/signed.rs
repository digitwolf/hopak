//! Fuzzes the way from the bytes of a `Signed` to a verified object (DESIGN.md sections 3.2 and 13.1).
//!
//! The same bytes are read as the envelope of each of the four objects and verified against the signing key
//! of the crate's test vectors, for their mesh. The corpus holds those vectors, so the fuzzer starts from
//! envelopes that verify and mutates them. Whatever verifies names that key, belongs to that mesh, and
//! verifies again from its stored form. The key is test data: never add an object to the corpus that a
//! real key signed.
#![no_main]

use hopak_proto::signed::Validated;
use hopak_proto::{FreshnessStmt, MeshId, NodeRecord, Redemption, Roster, SigPublicKey};
use hopak_trust::Signed;
use libfuzzer_sys::fuzz_target;

/// The public half of the test vectors' signing key, whose private bytes are 0x20 to 0x3F.
const KEY: [u8; 32] = [
    0x29, 0xAC, 0xBA, 0xE1, 0x41, 0xBC, 0xCA, 0xF0, 0xB2, 0x2E, 0x1A, 0x94, 0xD3, 0x4D, 0x0B, 0xC7, 0x36,
    0x1E, 0x52, 0x6D, 0x0B, 0xFE, 0x12, 0xC8, 0x97, 0x94, 0xBC, 0x93, 0x22, 0x96, 0x6D, 0xD7,
];

/// The mesh id of the test vectors: 0x00 to 0x1F.
const MESH: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
];

fuzz_target!(|data: &[u8]| {
    check::<Roster>(data);
    check::<NodeRecord>(data);
    check::<Redemption>(data);
    check::<FreshnessStmt>(data);
});

fn key() -> SigPublicKey {
    SigPublicKey::ed25519(KEY)
}

/// Reads the bytes as the envelope of one kind of object, verifies it and checks what came out.
fn check<T: Validated>(data: &[u8]) {
    let mesh = MeshId::from_bytes(MESH);
    let Ok(envelope) = Signed::<T>::decode(data) else {
        return;
    };
    let named = envelope.key_id();
    let Ok(verified) = envelope.verify(mesh, key()) else {
        return;
    };
    assert_eq!(named, key().key_id());
    assert_eq!(verified.signer(), key());
    assert_eq!(verified.object().mesh_id(), mesh);
    let stored = verified
        .encode()
        .expect("a verified object is within the limit of a `Signed`");
    let again = Signed::<T>::decode(&stored)
        .expect("the stored form decodes")
        .verify(mesh, key())
        .expect("the stored form verifies");
    assert_eq!(again.object().payload(), verified.object().payload());
}
