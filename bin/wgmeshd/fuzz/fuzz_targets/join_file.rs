//! Fuzzes the reader of the agent's join file (DESIGN.md sections 3.4 and 4.4): the file `wgmesh join`
//! writes beside the keys, which anyone with write access to the state directory could have changed.
//!
//! No input may panic. Whatever reads writes back to a text that reads to the same anchor.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wgmeshd::JoinAnchor;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(anchor) = JoinAnchor::from_text(text) else {
        return;
    };
    assert_eq!(JoinAnchor::from_text(&anchor.to_text()), Ok(anchor));
});
