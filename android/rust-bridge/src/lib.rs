//! Unified mobile static library composition root for the Hopak Android client
//! (`designs/android-tablet-client.md` sections 2.1 and 3.1).
//!
//! Links [`hpk_spoke`] (WireGuard GotaTun and post-quantum QUIC `hopak-quinn` over an Android
//! `VpnService` TUN descriptor) alongside [`hopak_ffi`] (the Ring 3 `MeshEngine` C ABI and join-token
//! inspector) into a single LTO static archive (`libhopak_mobile.a`).
//!
//! Combining both crates inside one Rust compilation graph avoids duplicate `std`, `ring`, and
//! `aws-lc-sys` symbols while keeping `#![forbid(unsafe_code)]` on this composition crate.
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "unit tests"
    )
)]

extern crate hopak_ffi;
extern crate hpk_spoke;

pub use hopak_ffi::{
    HpkCode, HpkMember, hpk_member_admin_build_graph_json, hpk_member_admin_build_request_json,
    hpk_member_admin_catalog_json, hpk_member_admin_match_fingerprint, hpk_member_admin_parse_snapshot_json,
    hpk_member_create, hpk_member_destroy, hpk_member_free_string, hpk_member_join_token_summary,
    hpk_member_network_changed, hpk_member_shed_memory, hpk_member_sleep, hpk_member_start,
    hpk_member_status_json, hpk_member_stop, hpk_member_wake,
};
pub use hpk_spoke::ffi::{
    Code as SpokeCode, LogFn as SpokeLogFn, hpk_free, hpk_spoke_net_changed, hpk_spoke_set_endpoint,
    hpk_spoke_sleep, hpk_spoke_start, hpk_spoke_start_with_options, hpk_spoke_status, hpk_spoke_stop,
    hpk_spoke_summary, hpk_spoke_utun_fd, hpk_spoke_wake,
};
pub use hpk_spoke::options::SupportedProtocols;
pub use hpk_spoke::{Framing, SpokeBackend, TunnelOptions, compiled_protocols, default_backend};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_platform_uses_plain_tun_framing_and_compiles_both_backends() {
        assert_eq!(Framing::native(), Framing::Plain);
        assert_eq!(compiled_protocols(), SupportedProtocols::Both);
        assert_eq!(default_backend(), SpokeBackend::Quinn);
        assert_eq!(hpk_spoke_utun_fd(), -1);
    }
}
