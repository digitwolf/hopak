//! Safe C ABI static library for the Hopak iOS full mesh member engine (DESIGN.md sections 11.2 and
//! 12.1).
//!
//! `hopak-ffi` is a Ring 3 composition crate exposing a hand-written C interface (`include/hopak_ffi.h`)
//! over [`hopak_engine::MeshEngine`]. Every `unsafe` operation is confined to the private `ffi` module with
//! single-op `unsafe` blocks, complete `# Safety` contracts, bounded string reads, `catch_unwind` guards,
//! and full Miri verification (`-Zmiri-tree-borrows -Zmiri-strict-provenance`).
//!
//! Why this crate does not carry `#![forbid(unsafe_code)]`: exporting `extern "C"` entry points that
//! accept raw C string pointers and return opaque heap handles requires `unsafe` pointer conversions. All
//! parsing, configuration validation, and state management stay in safe modules (`code`, `config`,
//! `handle`).

mod code;
mod config;
mod ffi;
mod handle;

pub use code::HpkCode;
pub use ffi::{
    hpk_member_admin_build_graph_json, hpk_member_admin_build_request_json, hpk_member_admin_catalog_json,
    hpk_member_admin_match_fingerprint, hpk_member_admin_parse_snapshot_json, hpk_member_create,
    hpk_member_destroy, hpk_member_free_string, hpk_member_join_token_summary, hpk_member_network_changed,
    hpk_member_shed_memory, hpk_member_sleep, hpk_member_start, hpk_member_status_json, hpk_member_stop,
    hpk_member_wake,
};
pub use handle::HpkMember;
