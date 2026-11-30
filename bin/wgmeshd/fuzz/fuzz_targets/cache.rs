//! Fuzzes the reader of the agent's cache (DESIGN.md section 4.4): the header checks, the checksum and the
//! decoding of the content, then the rebuild of the state from what decoded, which verifies every object.
//!
//! No input may panic. Whatever decodes encodes back to a generation that decodes to the same objects, and
//! a state rebuilt from it holds nothing that the anchor's key did not sign: the key here signed nothing,
//! so every roster is refused.
#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use wgmesh_proto::{MeshId, SigPublicKey};
use wgmesh_trust::{Anchor, TrustState};
use wgmeshd::cache;

fuzz_target!(|data: &[u8]| {
    let path = Path::new("cache.bin");
    let Ok(batch) = cache::decode(data, path) else {
        return;
    };
    let again = cache::encode(&batch).expect("a decoded generation is within the limit");
    assert_eq!(cache::decode(&again, path).expect("it decodes again"), batch);
    let anchor = Anchor::AuthorityKey {
        key: SigPublicKey::ed25519([0x29; 32]),
    };
    let (state, _) = TrustState::restore(MeshId::from_bytes([0; 32]), anchor, batch);
    assert!(state.roster().is_none());
});
