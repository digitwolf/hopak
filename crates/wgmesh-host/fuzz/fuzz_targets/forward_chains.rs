//! Fuzzes the reader of `nft -j list chains` (DESIGN.md section 9.2, row 138): the ruleset's chains, whose
//! names any program with `CAP_NET_ADMIN` chooses, which `wgmesh doctor` reads for the forward chains of
//! other tables.
//!
//! No input may panic, and reading is a function of the text alone.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wgmesh_host::ForwardChains;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    assert_eq!(ForwardChains::parse(&text), ForwardChains::parse(&text));
});
