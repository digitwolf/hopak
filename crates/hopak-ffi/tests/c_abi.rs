//! C ABI integration tests for `hopak-ffi`, designed to execute completely under Miri with
//! `-Zmiri-tree-borrows -Zmiri-strict-provenance` (zero skipped tests).
#![expect(
    unsafe_code,
    reason = "tests exercise the unsafe extern C ABI functions directly under Miri"
)]
#![expect(
    clippy::expect_used,
    reason = "integration test helpers assert directly on valid fixture outputs"
)]

use std::ffi::{CStr, CString, c_char};
use std::fmt::Write as _;
use std::ptr;

use hopak_ffi::{
    HpkCode, HpkMember, hpk_member_create, hpk_member_destroy, hpk_member_free_string,
    hpk_member_join_token_summary, hpk_member_network_changed, hpk_member_shed_memory, hpk_member_sleep,
    hpk_member_start, hpk_member_status_json, hpk_member_stop, hpk_member_wake,
};
use hopak_proto::token;
use hopak_proto::{MeshId, wire};
use hopak_trust::{AuthoritySecretKey, WgSecretKey};

fn take_json(ptr: *mut c_char) -> serde_json::Value {
    assert!(!ptr.is_null(), "expected non-NULL JSON string from C ABI");
    // SAFETY: `ptr` is a valid NUL-terminated C string allocated by `hopak-ffi` and freed right after.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    let text = cstr.to_str().expect("C ABI returned non-UTF-8 JSON").to_owned();
    // SAFETY: `ptr` came from `hopak-ffi` and is freed exactly once here.
    unsafe { hpk_member_free_string(ptr) };
    serde_json::from_str(&text).expect("C ABI returned invalid JSON")
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").expect("writing hex into String cannot fail");
    }
    out
}

fn sample_join_token(seed_byte: u8, not_after: u64) -> String {
    let mesh = MeshId::from_bytes([0x44; 32]);
    let authority = AuthoritySecretKey::from_bytes(&[0xA2; 32]);
    let hub_wg = WgSecretKey::from_bytes(&[0x55; 32]);
    let wire_token = wire::Token {
        mesh_id: mesh.into(),
        authority_pub: authority.public_key().to_wire(),
        roster_serial: 7,
        roster_hash: vec![0x77; 32],
        introducer: Some(wire::token::Introducer {
            node_id: 1,
            wg_pub: hub_wg.public_key().into(),
            endpoints: vec![wire::token::Endpoint {
                class: 2,
                endpoint: "192.0.2.10:51821".to_owned(),
            }],
            quic_spki_commit: Vec::new(),
        }),
        coordinator: Some(wire::token::Coordinator {
            node_id: 1,
            wg_pub: hub_wg.public_key().into(),
        }),
        node_id: 5,
        invite_seed: vec![seed_byte; 32],
        not_after,
        dial_out: false,
        authority_pub_sha384: Vec::new(),
    };
    token::encode(&wire_token)
        .expect("encode join token")
        .expose_str()
        .to_owned()
}

#[test]
fn null_invalid_utf8_and_oversized_inputs_return_typed_error_codes() {
    let mut handle: *mut HpkMember = ptr::null_mut();

    // SAFETY: NULL pointers are explicitly permitted by the C ABI contract.
    let rc = unsafe { hpk_member_create(ptr::null(), ptr::null_mut()) };
    assert_eq!(rc, HpkCode::NullArgument as i32);

    // SAFETY: `handle` is a valid stack pointer; NULL config_json is safely rejected.
    let rc = unsafe { hpk_member_create(ptr::null(), &raw mut handle) };
    assert_eq!(rc, HpkCode::NullArgument as i32);
    assert!(handle.is_null());

    // SAFETY: static NUL-terminated C literal with invalid UTF-8 byte.
    let rc = unsafe { hpk_member_create(c"\xff\xfe".as_ptr(), &raw mut handle) };
    assert_eq!(rc, HpkCode::InvalidUtf8 as i32);
    assert!(handle.is_null());

    let huge = CString::new(" ".repeat(65_537)).expect("cstring");
    // SAFETY: `huge` is a valid NUL-terminated C string.
    let rc = unsafe { hpk_member_create(huge.as_ptr(), &raw mut handle) };
    assert_eq!(rc, HpkCode::InputTooLong as i32);
    assert!(handle.is_null());

    // SAFETY: valid NUL-terminated C literal.
    let rc = unsafe { hpk_member_create(c"{not json".as_ptr(), &raw mut handle) };
    assert_eq!(rc, HpkCode::InvalidConfig as i32);
    assert!(handle.is_null());

    // SAFETY: NULL is explicitly accepted by every lifecycle entry point.
    let rc = unsafe { hpk_member_start(ptr::null_mut()) };
    assert_eq!(rc, HpkCode::NullArgument as i32);
    // SAFETY: NULL handle and NULL path_json.
    let rc = unsafe { hpk_member_network_changed(ptr::null_mut(), ptr::null()) };
    assert_eq!(rc, HpkCode::NullArgument as i32);
    // SAFETY: NULL handle.
    let rc = unsafe { hpk_member_sleep(ptr::null_mut()) };
    assert_eq!(rc, HpkCode::NullArgument as i32);
    // SAFETY: NULL handle.
    let rc = unsafe { hpk_member_wake(ptr::null_mut(), 100) };
    assert_eq!(rc, HpkCode::NullArgument as i32);
    // SAFETY: NULL handle.
    let rc = unsafe { hpk_member_shed_memory(ptr::null_mut()) };
    assert_eq!(rc, HpkCode::NullArgument as i32);
    // SAFETY: NULL handle.
    let rc = unsafe { hpk_member_stop(ptr::null_mut()) };
    assert_eq!(rc, HpkCode::NullArgument as i32);
    // SAFETY: NULL handle.
    let status_ptr = unsafe { hpk_member_status_json(ptr::null_mut()) };
    assert!(status_ptr.is_null());
    // SAFETY: NULL is a documented no-op.
    unsafe { hpk_member_destroy(ptr::null_mut()) };
    // SAFETY: NULL is a documented no-op.
    unsafe { hpk_member_free_string(ptr::null_mut()) };
}

#[test]
fn join_token_summary_validates_and_never_leaks_invite_seed() {
    // SAFETY: NULL is explicitly allowed.
    let null_ptr = unsafe { hpk_member_join_token_summary(ptr::null()) };
    assert!(null_ptr.is_null());

    // SAFETY: valid NUL-terminated C literal.
    let err_ptr = unsafe { hpk_member_join_token_summary(c"not-a-token".as_ptr()) };
    let err_json = take_json(err_ptr);
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["code"], HpkCode::InvalidToken as i32);

    let long_tok = CString::new("a".repeat(2000)).expect("cstring");
    // SAFETY: valid NUL-terminated C string.
    let long_ptr = unsafe { hpk_member_join_token_summary(long_tok.as_ptr()) };
    let long_json = take_json(long_ptr);
    assert_eq!(long_json["ok"], false);
    assert_eq!(long_json["code"], HpkCode::InputTooLong as i32);

    let tok = sample_join_token(0xCC, 1_900_000_000);
    let c_tok = CString::new(tok).expect("cstring");
    // SAFETY: valid NUL-terminated C string.
    let summary_ptr = unsafe { hpk_member_join_token_summary(c_tok.as_ptr()) };
    let summary = take_json(summary_ptr);
    assert_eq!(summary["ok"], true);
    assert_eq!(summary["node_id"], 5);
    assert_eq!(summary["roster_serial"], 7);
    assert_eq!(summary["introducer_node_id"], 1);
    assert_eq!(summary["introducer_endpoint_count"], 1);
    assert_eq!(summary["coordinator_node_id"], 1);
    assert_eq!(summary["dial_out"], false);
    let dumped = summary.to_string();
    assert!(!dumped.contains("cccccc"), "invite seed leaked into summary JSON");
}

#[test]
fn full_member_lifecycle_via_join_token_passes_under_miri() {
    let tok = sample_join_token(0xAB, 1_900_000_000);
    let cfg = serde_json::json!({
        "join_token": tok,
        "wg_port": 51_821,
        "mobile": true,
        "identity_key_hex": hex_encode(&[0x22; 32]),
        "wg_key_hex": hex_encode(&[0x33; 32]),
    })
    .to_string();
    let c_cfg = CString::new(cfg).expect("cstring");

    let mut member: *mut HpkMember = ptr::null_mut();
    // SAFETY: valid NUL-terminated config string and aligned stack output slot.
    let rc = unsafe { hpk_member_create(c_cfg.as_ptr(), &raw mut member) };
    assert_eq!(rc, HpkCode::Ok as i32);
    assert!(!member.is_null());

    // SAFETY: `member` is a live handle from `hpk_member_create`.
    let st0_ptr = unsafe { hpk_member_status_json(member) };
    let st0 = take_json(st0_ptr);
    assert_eq!(st0["state"], "created");
    assert_eq!(st0["node_id"], 5);
    assert!(st0["enrol_fingerprint"].is_string());
    assert_eq!(st0["defense"]["mode"], "enforce");
    assert_eq!(st0["defense"]["active_bans"], 0);
    assert_eq!(st0["defense"]["flood_ports"], serde_json::json!([]));
    assert_eq!(st0["defense"]["total_drops"], 0);
    let st0_text = st0.to_string();
    assert!(!st0_text.contains("ababab"), "invite seed leaked");
    assert!(!st0_text.contains("222222"), "identity secret leaked");
    assert!(!st0_text.contains("333333"), "wg secret leaked");

    // SAFETY: `member` is live.
    let rc = unsafe { hpk_member_start(member) };
    assert_eq!(rc, HpkCode::Ok as i32);
    // SAFETY: `member` is live.
    let st1_ptr = unsafe { hpk_member_status_json(member) };
    let st1 = take_json(st1_ptr);
    assert_eq!(st1["state"], "enrolling");

    let path = c"{\"addrs\":[\"198.51.100.7/24\"],\"gateways\":[\"198.51.100.1\"],\"site_key\":99}";
    // SAFETY: `member` is live and `path` is a valid NUL-terminated literal.
    let rc = unsafe { hpk_member_network_changed(member, path.as_ptr()) };
    assert_eq!(rc, HpkCode::Ok as i32);
    // SAFETY: `member` is live and literal is valid NUL-terminated.
    let rc = unsafe { hpk_member_network_changed(member, c"{bad".as_ptr()) };
    assert_eq!(rc, HpkCode::InvalidConfig as i32);

    // SAFETY: `member` is live.
    let rc = unsafe { hpk_member_sleep(member) };
    assert_eq!(rc, HpkCode::Ok as i32);
    // SAFETY: `member` is live.
    let st_sleep_ptr = unsafe { hpk_member_status_json(member) };
    let st_sleep = take_json(st_sleep_ptr);
    assert_eq!(st_sleep["state"], "suspended");
    assert_eq!(st_sleep["sleep_count"], 1);
    assert_eq!(st_sleep["network_changes"], 1);

    // SAFETY: `member` is live.
    let rc = unsafe { hpk_member_wake(member, 2_500) };
    assert_eq!(rc, HpkCode::Ok as i32);
    // SAFETY: `member` is live.
    let st_wake_ptr = unsafe { hpk_member_status_json(member) };
    let st_wake = take_json(st_wake_ptr);
    assert_eq!(st_wake["state"], "enrolling");
    assert_eq!(st_wake["wake_count"], 1);

    // SAFETY: `member` is live.
    let rc = unsafe { hpk_member_shed_memory(member) };
    assert_eq!(rc, HpkCode::Ok as i32);

    // SAFETY: `member` is live.
    let rc = unsafe { hpk_member_stop(member) };
    assert_eq!(rc, HpkCode::Ok as i32);
    // SAFETY: `member` is live.
    let rc = unsafe { hpk_member_shed_memory(member) };
    assert_eq!(rc, HpkCode::Ok as i32);

    // SAFETY: `member` is live.
    let rc = unsafe { hpk_member_stop(member) };
    assert_eq!(rc, HpkCode::Ok as i32);
    // SAFETY: `member` is live.
    let st_stop_ptr = unsafe { hpk_member_status_json(member) };
    let st_stop = take_json(st_stop_ptr);
    assert_eq!(st_stop["state"], "stopped");

    // SAFETY: `member` was created by `hpk_member_create` and is destroyed once here.
    unsafe { hpk_member_destroy(member) };
}

#[test]
fn anchored_member_lifecycle_and_expired_token_error_code() {
    let expired_tok = sample_join_token(0xDD, 1_700_000_000);
    let expired_cfg = CString::new(
        serde_json::json!({
            "join_token": expired_tok,
            "identity_key_hex": hex_encode(&[0x23; 32]),
            "wg_key_hex": hex_encode(&[0x34; 32]),
        })
        .to_string(),
    )
    .expect("cstring");
    let mut handle: *mut HpkMember = ptr::null_mut();
    // SAFETY: valid C string and stack output slot.
    let rc = unsafe { hpk_member_create(expired_cfg.as_ptr(), &raw mut handle) };
    assert_eq!(rc, HpkCode::TokenExpired as i32);
    assert!(handle.is_null());

    let authority = AuthoritySecretKey::from_bytes(&[0xA5; 32]);
    let anchored_cfg = CString::new(
        serde_json::json!({
            "mesh_id": hex_encode(&[0x66; 32]),
            "node_id": 4,
            "authority_pub": hex_encode(&authority.public_key().to_wire()),
            "wg_port": 51_821,
            "mobile": false,
            "identity_key_hex": hex_encode(&[0x24; 32]),
            "wg_key_hex": hex_encode(&[0x35; 32]),
        })
        .to_string(),
    )
    .expect("cstring");
    // SAFETY: valid C string and stack output slot.
    let rc = unsafe { hpk_member_create(anchored_cfg.as_ptr(), &raw mut handle) };
    assert_eq!(rc, HpkCode::Ok as i32);
    assert!(!handle.is_null());
    // SAFETY: `handle` is live.
    let rc = unsafe { hpk_member_start(handle) };
    assert_eq!(rc, HpkCode::Ok as i32);
    // SAFETY: `handle` is live.
    let rc = unsafe { hpk_member_wake(handle, 100) };
    assert_eq!(rc, HpkCode::InvalidState as i32);
    // SAFETY: `handle` is live; NULL path_json is allowed.
    let rc = unsafe { hpk_member_network_changed(handle, ptr::null()) };
    assert_eq!(rc, HpkCode::Ok as i32);
    // SAFETY: `handle` is live.
    let status_ptr = unsafe { hpk_member_status_json(handle) };
    let status = take_json(status_ptr);
    assert_eq!(status["state"], "running");
    assert_eq!(status["node_id"], 4);
    assert_eq!(status["network_changes"], 1);

    // SAFETY: `handle` was created by `hpk_member_create` and is destroyed once here.
    unsafe { hpk_member_destroy(handle) };
}

#[cfg(not(feature = "deterministic-test-hooks"))]
#[test]
fn production_build_rejects_wall_time_and_seed_overrides() {
    let tok = sample_join_token(0xEF, 1_900_000_000);
    let mut handle: *mut HpkMember = ptr::null_mut();

    let with_wall_time = CString::new(
        serde_json::json!({
            "join_token": tok,
            "wall_time_s": 1_600_000_000_u64,
        })
        .to_string(),
    )
    .expect("cstring");
    // SAFETY: valid C string and stack output slot.
    let rc = unsafe { hpk_member_create(with_wall_time.as_ptr(), &raw mut handle) };
    assert_eq!(rc, HpkCode::InvalidConfig as i32);
    assert!(handle.is_null());

    let with_seed = CString::new(
        serde_json::json!({
            "join_token": tok,
            "seed_hex": hex_encode(&[0x42; 32]),
        })
        .to_string(),
    )
    .expect("cstring");
    // SAFETY: valid C string and stack output slot.
    let rc = unsafe { hpk_member_create(with_seed.as_ptr(), &raw mut handle) };
    assert_eq!(rc, HpkCode::InvalidConfig as i32);
    assert!(handle.is_null());
}

#[cfg(feature = "deterministic-test-hooks")]
#[test]
fn deterministic_test_hooks_feature_accepts_wall_time_and_seed_overrides() {
    let tok = sample_join_token(0xEF, 1_700_000_000);
    let mut handle: *mut HpkMember = ptr::null_mut();

    // With wall_time_s before not_after, the otherwise-expired token succeeds.
    let cfg = CString::new(
        serde_json::json!({
            "join_token": tok,
            "wall_time_s": 1_600_000_000_u64,
            "seed_hex": hex_encode(&[0x42; 32]),
        })
        .to_string(),
    )
    .expect("cstring");
    // SAFETY: valid C string and stack output slot.
    let rc = unsafe { hpk_member_create(cfg.as_ptr(), &raw mut handle) };
    assert_eq!(rc, HpkCode::Ok as i32);
    assert!(!handle.is_null());
    // SAFETY: `handle` was created by `hpk_member_create` and is destroyed once here.
    unsafe { hpk_member_destroy(handle) };
}
