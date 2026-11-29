//! Fuzzes the reader of sealed files (DESIGN.md section 13.1).
//!
//! Nobody sealed anything under the passphrase used here, so no input opens: every one is refused, and
//! none makes the reader panic or take memory for parameters outside the bounds. The corpus holds the
//! crate's sealed test vectors with their length off by one byte, which pass every check of the header and
//! are refused before a key is derived, so that the fuzzer spends its time in the header and not in
//! Argon2id.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wgmesh_trust::{Passphrase, seal};

fuzz_target!(|data: &[u8]| {
    let passphrase = Passphrase::from_bytes(b"a passphrase nobody sealed with".to_vec());
    assert!(seal::open(&passphrase, data).is_err());
});
