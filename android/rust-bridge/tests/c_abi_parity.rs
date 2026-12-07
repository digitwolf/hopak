//! Integration test verifying that both `hpk_spoke_*` and `hpk_member_*` C ABI entry points link
//! cleanly inside the unified `hopak-android-bridge` crate without symbol collisions.
#![expect(
    unsafe_code,
    reason = "integration test invokes raw extern C ABI entry points and frees returned C strings"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration test assertions"
)]

use std::ffi::CStr;

use hopak_mobile::{
    hpk_free, hpk_member_free_string, hpk_member_join_token_summary, hpk_spoke_status, hpk_spoke_summary,
};

#[test]
fn spoke_and_member_c_abis_coexist_and_return_bounded_json() {
    let status_ptr = hpk_spoke_status();
    assert!(!status_ptr.is_null());
    // SAFETY: `status_ptr` was allocated by `hpk_spoke_status` and is freed immediately below.
    let status_text = unsafe { CStr::from_ptr(status_ptr) }
        .to_str()
        .expect("status JSON is valid UTF-8")
        .to_owned();
    // SAFETY: `status_ptr` came from `hpk_spoke_status` and is freed once here.
    unsafe { hpk_free(status_ptr) };
    let status: serde_json::Value = serde_json::from_str(&status_text).expect("valid status JSON");
    assert_eq!(status["state"], "stopped");
    assert_eq!(status["compiled_backends"], "both");

    let valid_profile = c"[Interface]\n\
        PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
        Address = 100.80.7.20/32\n\
        MTU = 1380\n\
        [Peer]\n\
        PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n\
        Endpoint = 203.0.113.10:51820\n\
        AllowedIPs = 100.80.7.0/24\n\
        PersistentKeepalive = 25\n";
    // SAFETY: static NUL-terminated UTF-8 profile text.
    let summary_ptr = unsafe { hpk_spoke_summary(valid_profile.as_ptr()) };
    assert!(!summary_ptr.is_null());
    // SAFETY: `summary_ptr` was allocated by `hpk_spoke_summary`.
    let summary_text = unsafe { CStr::from_ptr(summary_ptr) }
        .to_str()
        .expect("summary JSON is valid UTF-8")
        .to_owned();
    // SAFETY: `summary_ptr` is freed once here.
    unsafe { hpk_free(summary_ptr) };
    let summary: serde_json::Value = serde_json::from_str(&summary_text).expect("valid summary JSON");
    assert_eq!(summary["mtu"], 1380);
    assert_eq!(summary["full_tunnel"], false);
    assert_eq!(summary["endpoint"]["host"], "203.0.113.10");
    assert_eq!(summary["endpoint"]["port"], 51820);

    // SAFETY: static NUL-terminated invalid join token string.
    let tok_ptr = unsafe { hpk_member_join_token_summary(c"not-a-valid-token".as_ptr()) };
    assert!(!tok_ptr.is_null());
    // SAFETY: `tok_ptr` was allocated by `hpk_member_join_token_summary`.
    let tok_text = unsafe { CStr::from_ptr(tok_ptr) }
        .to_str()
        .expect("token summary JSON is valid UTF-8")
        .to_owned();
    // SAFETY: `tok_ptr` is freed once here.
    unsafe { hpk_member_free_string(tok_ptr) };
    let tok: serde_json::Value = serde_json::from_str(&tok_text).expect("valid token error JSON");
    assert_eq!(tok["ok"], false);
}
