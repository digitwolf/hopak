//! Fuzzes the state of a mesh (DESIGN.md sections 3.2 and 4.4): the way from the bytes of signed objects
//! to what a node holds.
//!
//! The input is a sequence of envelopes, each behind its length as two bytes in big-endian order. Each is
//! offered to a state as a roster, as a node record and as a freshness statement, as the three lists of
//! an `Update` would. The state trusts the signing key of the crate's test vectors as its authority, and
//! the corpus holds sequences that key signed, so the fuzzer starts from objects that are taken and
//! mutates them. Whatever happens, the serial never goes down, an object that changed nothing left no
//! trace, and the state is rebuilt from what it saves. The key is test data: never add an object to the
//! corpus that a real key signed.
#![no_main]

use hopak_proto::{MeshId, SigPublicKey, signed};
use hopak_trust::{Anchor, Batch, TrustState};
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

fn anchor() -> Anchor {
    Anchor::AuthorityKey {
        key: SigPublicKey::ed25519(KEY),
    }
}

fuzz_target!(|data: &[u8]| {
    let mesh = MeshId::from_bytes(MESH);
    let mut state = TrustState::new(mesh, anchor());
    let mut rest = data;
    while let Some((length, after)) = rest.split_first_chunk::<2>() {
        let length = usize::from(u16::from_be_bytes(*length));
        let Some((envelope, after)) = after.split_at_checked(length) else {
            break;
        };
        rest = after;
        let Ok(envelope) = signed::decode(envelope) else {
            continue;
        };
        let before = state.clone();
        let report = state.apply_batch(Batch {
            rosters: vec![envelope.clone()],
            records: vec![envelope.clone()],
            freshness: vec![envelope.clone()],
            crls: vec![envelope],
        });
        assert!(state.serial() >= before.serial(), "the serial went down");
        // An envelope has one kind, so three of the four lists refuse it for that alone.
        assert!(
            report.refused() >= 3,
            "one envelope was taken as two kinds of object"
        );
        if !report.is_changed() {
            assert_eq!(state, before, "an object that was not taken changed the state");
        }
    }
    let (rebuilt, report) = TrustState::restore(mesh, anchor(), state.save());
    assert_eq!(report.refused(), 0, "a saved object was refused");
    assert_eq!(
        rebuilt, state,
        "the rebuilt state differs from the one that was saved"
    );
});
