//! Fuzzes the reader of `ufw status` (DESIGN.md sections 11.1 and 15.5, rows 138 and 139): the output of a
//! program that `wgmesh doctor` and `wgmesh setup --ufw` run and judge.
//!
//! No input may panic, every rule line read has its three columns, and a port the node needs is in,
//! narrowed by its owner or missing, never two of them, with a command from `setup` only when missing.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wgmesh_host::UfwStatus;
use wgmesh_host::doctor::{self, UfwRule};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let status = UfwStatus::parse(&text);
    if let UfwStatus::Active(lines) = &status {
        for line in lines {
            assert!(!line.to.is_empty() && !line.action.is_empty() && !line.from.is_empty());
        }
    }
    let needed = [UfwRule::AllowUdp(51_821)];
    let missing = doctor::missing_ufw_rules(&status, &needed);
    let narrowed = doctor::narrowed_ufw_rules(&status, &needed);
    assert!(missing.is_empty() || narrowed.is_empty());
    assert_eq!(
        wgmesh_host::setup::ufw_commands(&status, &needed).len(),
        missing.len()
    );
    let _ = doctor::ufw(&status, &needed);
});
