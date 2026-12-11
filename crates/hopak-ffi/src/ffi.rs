//! Exported C ABI entry points for `hopak-ffi` (`include/hopak_ffi.h`, DESIGN.md section 11.2).
//!
//! Every exported function:
//! - Validates all raw pointers for NULL and bounded UTF-8 lengths before touching safe Rust logic.
//! - Uses one unsafe operation per `unsafe` block with an explicit `// SAFETY:` proof.
//! - Wraps execution in `std::panic::catch_unwind` as a defense-in-depth boundary against unwinding in
//!   dev, test, and Miri builds (release builds additionally enforce `panic = "abort"` and the workspace
//!   zero-panic lint wall).
#![expect(
    unsafe_code,
    reason = "C ABI boundary: exported extern C functions, raw pointer checks, and opaque handle ownership"
)]

use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use hopak_admin::graph::MeshGraph;
use hopak_admin::ops::{AdminCatalog, AdminOperation, matches_enrolment_fingerprint};
use hopak_admin::perms::PermissionSet;
use hopak_admin::snapshot::AdminSnapshot;
use hopak_engine::JoinTokenSummary;
use hopak_proto::token::MAX_TOKEN_TEXT_LEN;

use crate::code::HpkCode;
use crate::config::{MAX_CONFIG_JSON_LEN, MAX_PATH_JSON_LEN, parse_member_config};
use crate::handle::HpkMember;

/// Maximum byte length for admin JSON payloads crossed over the C ABI (256 KiB, matching `hopak-web`).
const MAX_ADMIN_JSON_LEN: usize = 256 * 1024;
/// Maximum byte length for a comma-separated permission list or fingerprint over the C ABI.
const MAX_ADMIN_SHORT_STR_LEN: usize = 256;

/// Borrows a NUL-terminated UTF-8 C string of at most `max_len` bytes without reading past the NUL
/// terminator or beyond `max_len + 1` bytes.
///
/// # Safety
///
/// `ptr` must be NULL or point to a valid, readable, unmutated NUL-terminated byte sequence that remains
/// alive for `'a`.
unsafe fn borrow_bounded_str<'a>(ptr: *const c_char, max_len: usize) -> Result<&'a str, HpkCode> {
    if ptr.is_null() {
        return Err(HpkCode::NullArgument);
    }
    let mut len = 0_usize;
    loop {
        // SAFETY: `ptr` is non-NULL and the caller guarantees a NUL-terminated sequence valid for `'a`.
        // Because all bytes `0..len` were non-NUL, offset `len` stays within the same allocation.
        let byte_ptr = unsafe { ptr.add(len) };
        // SAFETY: `byte_ptr` points to byte `len` of the caller's live, unmutated C string.
        let byte = unsafe { byte_ptr.read() };
        if byte == 0 {
            break;
        }
        if len == max_len {
            return Err(HpkCode::InputTooLong);
        }
        len = len.saturating_add(1);
    }
    // SAFETY: bytes `0..len` were just read inside the valid NUL-terminated allocation owned by caller.
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes).map_err(|_err| HpkCode::InvalidUtf8)
}

fn into_c_string(text: String) -> *mut c_char {
    CString::new(text)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

fn summary_error_json(code: HpkCode, message: &str) -> String {
    serde_json::json!({
        "ok": false,
        "code": code as i32,
        "error": message,
    })
    .to_string()
}

fn guard_code<F: FnOnce() -> HpkCode>(f: F) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code as i32,
        Err(_) => HpkCode::InternalPanic as i32,
    }
}

fn guard_ptr<F: FnOnce() -> *mut c_char>(f: F) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(ptr::null_mut())
}

fn guard_void<F: FnOnce()>(f: F) {
    drop(catch_unwind(AssertUnwindSafe(f)));
}

/// Creates a new opaque [`HpkMember`] handle from a bounded JSON configuration object.
///
/// On success, writes a non-NULL handle into `*out_member` and returns `HPK_OK` (0).
/// On failure, writes `NULL` into `*out_member` (if non-NULL) and returns a negative [`HpkCode`].
///
/// # Safety
///
/// - `config_json` must be NULL or point to a valid NUL-terminated UTF-8 byte string readable and
///   unmutated for the duration of this call.
/// - `out_member` must be NULL or a valid, properly aligned, writable pointer to a `*mut HpkMember`
///   slot that is not aliased by any other thread during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_create(
    config_json: *const c_char,
    out_member: *mut *mut HpkMember,
) -> i32 {
    guard_code(|| {
        if out_member.is_null() {
            return HpkCode::NullArgument;
        }
        // SAFETY: `out_member` is non-NULL and valid for exclusive write by the caller's contract.
        unsafe { out_member.write(ptr::null_mut()) };

        // SAFETY: `config_json` satisfies `borrow_bounded_str`'s precondition by caller's contract.
        let raw_cfg = match unsafe { borrow_bounded_str(config_json, MAX_CONFIG_JSON_LEN) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let cfg = match parse_member_config(raw_cfg) {
            Ok(cfg) => cfg,
            Err(code) => return code,
        };
        let member = match HpkMember::create(cfg) {
            Ok(member) => member,
            Err(code) => return code,
        };
        let boxed = Box::into_raw(Box::new(member));
        // SAFETY: `out_member` is non-NULL and valid for exclusive write by the caller's contract.
        unsafe { out_member.write(boxed) };
        HpkCode::Ok
    })
}

/// Starts the member engine, configuring its tunnel device and installing bootstrap or netmap peers.
///
/// # Safety
///
/// `member` must be NULL or a live pointer previously returned by [`hpk_member_create`] that has not been
/// passed to [`hpk_member_destroy`] and is not concurrently destroyed while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_start(member: *mut HpkMember) -> i32 {
    guard_code(|| {
        if member.is_null() {
            return HpkCode::NullArgument;
        }
        // SAFETY: `member` is a live `Box::into_raw` handle valid for shared access for this call.
        let handle = unsafe { &*member };
        handle.start()
    })
}

/// Parses a join token and returns a newly allocated JSON summary containing only non-secret fields, or a
/// JSON error object on rejection. Returns NULL only if `token` is NULL or allocation fails.
///
/// The returned string must be freed exactly once with [`hpk_member_free_string`].
///
/// # Safety
///
/// `token` must be NULL or point to a valid NUL-terminated byte string readable and unmutated for this
/// call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_join_token_summary(token: *const c_char) -> *mut c_char {
    guard_ptr(|| {
        if token.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: `token` satisfies `borrow_bounded_str`'s precondition by caller's contract.
        let text = match unsafe { borrow_bounded_str(token, MAX_TOKEN_TEXT_LEN) } {
            Ok(text) => text,
            Err(code) => {
                return into_c_string(summary_error_json(
                    code,
                    "join token is not valid UTF-8 or exceeds maximum length",
                ));
            }
        };
        let json = match JoinTokenSummary::parse(text) {
            Ok(summary) => summary.to_json(),
            Err(err) => summary_error_json(HpkCode::from_engine(&err), "join token failed validation"),
        };
        into_c_string(json)
    })
}

/// Notifies the member engine that the device's network path changed (`NWPathMonitor`).
///
/// `path_json` may be NULL (empty `LocalNet`) or a bounded UTF-8 JSON object (at most 16 KiB).
///
/// # Safety
///
/// - `member` must be NULL or a live handle from [`hpk_member_create`] not concurrently destroyed.
/// - `path_json` must be NULL or a valid NUL-terminated byte string readable and unmutated for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_network_changed(member: *mut HpkMember, path_json: *const c_char) -> i32 {
    guard_code(|| {
        if member.is_null() {
            return HpkCode::NullArgument;
        }
        let path_str = if path_json.is_null() {
            None
        } else {
            // SAFETY: `path_json` satisfies `borrow_bounded_str`'s precondition by caller's contract.
            match unsafe { borrow_bounded_str(path_json, MAX_PATH_JSON_LEN) } {
                Ok(text) => Some(text),
                Err(code) => return code,
            }
        };
        // SAFETY: `member` is a live `Box::into_raw` handle valid for shared access for this call.
        let handle = unsafe { &*member };
        handle.network_changed(path_str)
    })
}

/// Suspends the member engine for OS sleep (`sleepWithCompletionHandler`).
///
/// # Safety
///
/// `member` must be NULL or a live handle from [`hpk_member_create`] not concurrently destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_sleep(member: *mut HpkMember) -> i32 {
    guard_code(|| {
        if member.is_null() {
            return HpkCode::NullArgument;
        }
        // SAFETY: `member` is a live `Box::into_raw` handle valid for shared access for this call.
        let handle = unsafe { &*member };
        handle.sleep()
    })
}

/// Resumes the member engine after [`hpk_member_sleep`] with `slept_ms` elapsed milliseconds.
///
/// # Safety
///
/// `member` must be NULL or a live handle from [`hpk_member_create`] not concurrently destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_wake(member: *mut HpkMember, slept_ms: u64) -> i32 {
    guard_code(|| {
        if member.is_null() {
            return HpkCode::NullArgument;
        }
        // SAFETY: `member` is a live `Box::into_raw` handle valid for shared access for this call.
        let handle = unsafe { &*member };
        handle.wake(slept_ms)
    })
}

/// Returns a newly allocated bounded JSON status snapshot (at most 64 peers, zero secrets).
/// Returns NULL if `member` is NULL or allocation fails. Free with [`hpk_member_free_string`].
///
/// # Safety
///
/// `member` must be NULL or a live handle from [`hpk_member_create`] not concurrently destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_status_json(member: *mut HpkMember) -> *mut c_char {
    guard_ptr(|| {
        if member.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: `member` is a live `Box::into_raw` handle valid for shared access for this call.
        let handle = unsafe { &*member };
        into_c_string(handle.status_json())
    })
}

/// Shrinks non-essential UDP defense tracking tables under OS low-memory pressure (`< 8 MiB`
/// headroom on iOS) while preserving active bans and known peers.
///
/// # Safety
///
/// `member` must be NULL or a live handle from [`hpk_member_create`] not concurrently destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_shed_memory(member: *mut HpkMember) -> i32 {
    guard_code(|| {
        if member.is_null() {
            return HpkCode::NullArgument;
        }
        // SAFETY: `member` is a live `Box::into_raw` handle valid for shared access for this call.
        let handle = unsafe { &*member };
        handle.shed_memory()
    })
}

/// Stops the member engine cleanly, removing active peers and clearing filter and DNS state.
///
/// # Safety
///
/// `member` must be NULL or a live handle from [`hpk_member_create`] not concurrently destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_stop(member: *mut HpkMember) -> i32 {
    guard_code(|| {
        if member.is_null() {
            return HpkCode::NullArgument;
        }
        // SAFETY: `member` is a live `Box::into_raw` handle valid for shared access for this call.
        let handle = unsafe { &*member };
        handle.stop()
    })
}

/// Stops (if running) and destroys an [`HpkMember`] handle, wiping all secret keys on drop.
/// Passing NULL is a safe no-op.
///
/// # Safety
///
/// `member` must be NULL or a pointer previously returned by [`hpk_member_create`] that has not been
/// destroyed yet, and no other thread may access `member` concurrently or after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_destroy(member: *mut HpkMember) {
    guard_void(|| {
        if member.is_null() {
            return;
        }
        // SAFETY: `member` came from `Box::into_raw` in `hpk_member_create` and caller transfers sole
        // ownership back here exactly once.
        let owned = unsafe { Box::from_raw(member) };
        let _ = owned.stop();
        drop(owned);
    });
}

/// Returns a newly allocated JSON [`AdminCatalog`] for `perms_csv` (e.g. `"read,devices,defense"`
/// or `""` for empty permissions). Free with [`hpk_member_free_string`].
///
/// # Safety
///
/// `perms_csv` must be NULL or point to a valid NUL-terminated UTF-8 string readable for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_admin_catalog_json(perms_csv: *const c_char) -> *mut c_char {
    guard_ptr(|| {
        let perms = if perms_csv.is_null() {
            PermissionSet::EMPTY
        } else {
            // SAFETY: `perms_csv` satisfies `borrow_bounded_str`'s precondition by caller's contract.
            let Ok(spec) = (unsafe { borrow_bounded_str(perms_csv, MAX_ADMIN_SHORT_STR_LEN) }) else {
                return into_c_string(summary_error_json(
                    HpkCode::InvalidConfig,
                    "permission list is invalid UTF-8 or too long",
                ));
            };
            if spec.trim().is_empty() {
                PermissionSet::EMPTY
            } else {
                match PermissionSet::parse_spec(spec) {
                    Ok(set) => set,
                    Err(err) => {
                        return into_c_string(summary_error_json(HpkCode::InvalidConfig, &err.to_string()));
                    }
                }
            }
        };
        let catalog = AdminCatalog::for_permissions(perms);
        serde_json::to_string(&catalog)
            .map(into_c_string)
            .unwrap_or(ptr::null_mut())
    })
}

/// Parses raw `/api/v1/status` JSON via [`AdminSnapshot::from_status_json`] and returns normalized
/// JSON. Returns NULL only if `status_json` is NULL or allocation fails. Free with
/// [`hpk_member_free_string`].
///
/// # Safety
///
/// `status_json` must be NULL or point to a valid NUL-terminated UTF-8 string readable for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_admin_parse_snapshot_json(status_json: *const c_char) -> *mut c_char {
    guard_ptr(|| {
        if status_json.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: `status_json` satisfies `borrow_bounded_str`'s precondition by caller's contract.
        let text = match unsafe { borrow_bounded_str(status_json, MAX_ADMIN_JSON_LEN) } {
            Ok(s) => s,
            Err(code) => {
                return into_c_string(summary_error_json(
                    code,
                    "status JSON is invalid UTF-8 or exceeds 256 KiB",
                ));
            }
        };
        let root: serde_json::Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => {
                return into_c_string(summary_error_json(
                    HpkCode::InvalidConfig,
                    "malformed status JSON",
                ));
            }
        };
        let snap = AdminSnapshot::from_status_json(&root);
        serde_json::to_string(&snap)
            .map(into_c_string)
            .unwrap_or(ptr::null_mut())
    })
}

/// Builds the canonical 3-layer [`MeshGraph`] JSON from raw `/api/v1/status` JSON and a
/// comma-separated `perms_csv` list. Free with [`hpk_member_free_string`].
///
/// # Safety
///
/// `status_json` and `perms_csv` must each be NULL or point to a valid NUL-terminated UTF-8 string
/// readable for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_admin_build_graph_json(
    status_json: *const c_char,
    perms_csv: *const c_char,
) -> *mut c_char {
    guard_ptr(|| {
        if status_json.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: `status_json` satisfies `borrow_bounded_str`'s precondition by caller's contract.
        let text = match unsafe { borrow_bounded_str(status_json, MAX_ADMIN_JSON_LEN) } {
            Ok(s) => s,
            Err(code) => {
                return into_c_string(summary_error_json(
                    code,
                    "status JSON is invalid UTF-8 or exceeds 256 KiB",
                ));
            }
        };
        let perms = if perms_csv.is_null() {
            PermissionSet::VIEWER
        } else {
            // SAFETY: `perms_csv` satisfies `borrow_bounded_str`'s precondition by caller's contract.
            match unsafe { borrow_bounded_str(perms_csv, MAX_ADMIN_SHORT_STR_LEN) } {
                Ok(spec) if !spec.trim().is_empty() => {
                    PermissionSet::parse_spec(spec).unwrap_or(PermissionSet::VIEWER)
                }
                _ => PermissionSet::EMPTY,
            }
        };
        let root: serde_json::Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => {
                return into_c_string(summary_error_json(
                    HpkCode::InvalidConfig,
                    "malformed status JSON",
                ));
            }
        };
        let snap = AdminSnapshot::from_status_json(&root);
        let graph = MeshGraph::build(&snap, None, perms);
        serde_json::to_string(&graph)
            .map(into_c_string)
            .unwrap_or(ptr::null_mut())
    })
}

/// Validates and lowers a serialized [`AdminOperation`] JSON object into
/// `{"ok":true,"spec":...}` or `{"ok":false,"code":...,"error":"..."}`. Free with
/// [`hpk_member_free_string`].
///
/// # Safety
///
/// `op_json` must be NULL or point to a valid NUL-terminated UTF-8 string readable for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_admin_build_request_json(op_json: *const c_char) -> *mut c_char {
    guard_ptr(|| {
        if op_json.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: `op_json` satisfies `borrow_bounded_str`'s precondition by caller's contract.
        let text = match unsafe { borrow_bounded_str(op_json, MAX_ADMIN_JSON_LEN) } {
            Ok(s) => s,
            Err(code) => {
                return into_c_string(summary_error_json(
                    code,
                    "admin operation JSON is invalid UTF-8 or exceeds 256 KiB",
                ));
            }
        };
        let op: AdminOperation = match serde_json::from_str(text) {
            Ok(op) => op,
            Err(_) => {
                return into_c_string(summary_error_json(
                    HpkCode::InvalidConfig,
                    "malformed admin operation JSON",
                ));
            }
        };
        let out = match op.http_spec() {
            Ok(spec) => serde_json::json!({ "ok": true, "spec": spec }).to_string(),
            Err(err) => summary_error_json(HpkCode::InvalidConfig, &err.to_string()),
        };
        into_c_string(out)
    })
}

/// Checks whether an operator-entered out-of-band enrolment fingerprint matches `expected`
/// (full base32 fingerprint or final 2 groups, case-insensitive, space/hyphen separated).
///
/// Returns `1` on match, `0` on mismatch, or a negative [`HpkCode`] on invalid arguments.
///
/// # Safety
///
/// `input` and `expected` must each be NULL or point to a valid NUL-terminated UTF-8 string
/// readable for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_admin_match_fingerprint(
    input: *const c_char,
    expected: *const c_char,
) -> i32 {
    match catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `input` satisfies `borrow_bounded_str`'s precondition by caller's contract.
        let in_str = match unsafe { borrow_bounded_str(input, MAX_ADMIN_SHORT_STR_LEN) } {
            Ok(s) => s,
            Err(code) => return code as i32,
        };
        // SAFETY: `expected` satisfies `borrow_bounded_str`'s precondition by caller's contract.
        let exp_str = match unsafe { borrow_bounded_str(expected, MAX_ADMIN_SHORT_STR_LEN) } {
            Ok(s) => s,
            Err(code) => return code as i32,
        };
        i32::from(matches_enrolment_fingerprint(in_str, exp_str))
    })) {
        Ok(rc) => rc,
        Err(_) => HpkCode::InternalPanic as i32,
    }
}

/// Frees a C string allocated by [`hpk_member_status_json`], [`hpk_member_join_token_summary`],
/// or any `hpk_member_admin_*_json` function. Passing NULL is a safe no-op.
///
/// # Safety
///
/// `ptr` must be NULL or a pointer previously returned by [`hpk_member_status_json`] or
/// [`hpk_member_join_token_summary`] that has not been freed yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_member_free_string(ptr: *mut c_char) {
    guard_void(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: `ptr` came from `CString::into_raw` in this library and ownership returns once here.
        let owned = unsafe { CString::from_raw(ptr) };
        drop(owned);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borrow_bounded_str_checks_null_bounds_and_utf8() {
        // SAFETY: NULL is explicitly handled.
        let null_res = unsafe { borrow_bounded_str(ptr::null(), 8) };
        assert_eq!(null_res, Err(HpkCode::NullArgument));
        // SAFETY: static NUL-terminated literal.
        let empty_res = unsafe { borrow_bounded_str(c"".as_ptr(), 0) };
        assert_eq!(empty_res, Ok(""));
        // SAFETY: static NUL-terminated literal of exact length 3.
        let fit_res = unsafe { borrow_bounded_str(c"abc".as_ptr(), 3) };
        assert_eq!(fit_res, Ok("abc"));
        // SAFETY: static NUL-terminated literal of length 4 > max_len 3.
        let long_res = unsafe { borrow_bounded_str(c"abcd".as_ptr(), 3) };
        assert_eq!(long_res, Err(HpkCode::InputTooLong));
        // SAFETY: static NUL-terminated literal containing invalid UTF-8.
        let utf8_res = unsafe { borrow_bounded_str(c"\xff".as_ptr(), 4) };
        assert_eq!(utf8_res, Err(HpkCode::InvalidUtf8));
    }

    #[test]
    fn catch_unwind_guards_contain_panics() {
        let code = guard_code(|| -> HpkCode {
            panic!("synthetic panic inside guard_code");
        });
        assert_eq!(code, HpkCode::InternalPanic as i32);

        let ptr = guard_ptr(|| -> *mut c_char {
            panic!("synthetic panic inside guard_ptr");
        });
        assert!(ptr.is_null());

        guard_void(|| {
            panic!("synthetic panic inside guard_void");
        });
    }

    #[test]
    fn admin_c_abi_roundtrips_and_handles_nulls() {
        // SAFETY: passing valid static C string; returned pointer is freed once below.
        let raw_catalog = unsafe { hpk_member_admin_catalog_json(c"read,devices,defense".as_ptr()) };
        assert!(!raw_catalog.is_null());
        // SAFETY: `raw_catalog` is non-NULL and NUL-terminated from `CString::into_raw`.
        let catalog_text = unsafe { std::ffi::CStr::from_ptr(raw_catalog) }
            .to_str()
            .unwrap()
            .to_owned();
        // SAFETY: `raw_catalog` was allocated by this library and freed once here.
        unsafe { hpk_member_free_string(raw_catalog) };
        let cat: serde_json::Value = serde_json::from_str(&catalog_text).unwrap();
        assert_eq!(cat["sections"].as_array().unwrap().len(), 9);

        let status_c = c"{\"node\":{\"initialised\":true,\"name\":\"hub\",\"node_id\":1,\"app4\":\"100.80.7.1\"},\"roster\":{\"serial\":4},\"peers\":[],\"spokes\":[]}";
        // SAFETY: `status_c` is a valid static C string.
        let raw_snapshot = unsafe { hpk_member_admin_parse_snapshot_json(status_c.as_ptr()) };
        assert!(!raw_snapshot.is_null());
        // SAFETY: `raw_snapshot` is non-NULL and NUL-terminated from `CString::into_raw`.
        let snapshot_text = unsafe { std::ffi::CStr::from_ptr(raw_snapshot) }
            .to_str()
            .unwrap()
            .to_owned();
        // SAFETY: `raw_snapshot` was allocated by this library and freed once here.
        unsafe { hpk_member_free_string(raw_snapshot) };
        let snap: serde_json::Value = serde_json::from_str(&snapshot_text).unwrap();
        assert_eq!(snap["hub_name"], "hub");
        assert_eq!(snap["roster_serial"], 4);

        // SAFETY: `status_c` and `c"full"` are valid static C strings.
        let raw_graph = unsafe { hpk_member_admin_build_graph_json(status_c.as_ptr(), c"full".as_ptr()) };
        assert!(!raw_graph.is_null());
        // SAFETY: `raw_graph` is non-NULL and NUL-terminated from `CString::into_raw`.
        let graph_text = unsafe { std::ffi::CStr::from_ptr(raw_graph) }
            .to_str()
            .unwrap()
            .to_owned();
        // SAFETY: `raw_graph` was allocated by this library and freed once here.
        unsafe { hpk_member_free_string(raw_graph) };
        let graph: serde_json::Value = serde_json::from_str(&graph_text).unwrap();
        assert_eq!(graph["nodes"].as_array().unwrap().len(), 1);

        let op_c = c"{\"op\":\"device_remove\",\"name\":\"phone-1\",\"force\":false}";
        // SAFETY: `op_c` is a valid static C string.
        let raw_request = unsafe { hpk_member_admin_build_request_json(op_c.as_ptr()) };
        assert!(!raw_request.is_null());
        // SAFETY: `raw_request` is non-NULL and NUL-terminated from `CString::into_raw`.
        let request_text = unsafe { std::ffi::CStr::from_ptr(raw_request) }
            .to_str()
            .unwrap()
            .to_owned();
        // SAFETY: `raw_request` was allocated by this library and freed once here.
        unsafe { hpk_member_free_string(raw_request) };
        let req: serde_json::Value = serde_json::from_str(&request_text).unwrap();
        assert_eq!(req["ok"], serde_json::Value::Bool(true));
        assert_eq!(req["spec"]["path"], "/api/v1/devices/phone-1");

        // SAFETY: static C strings.
        let matched = unsafe {
            hpk_member_admin_match_fingerprint(c"qrst uvwx".as_ptr(), c"ABCD EFGH QRST UVWX".as_ptr())
        };
        assert_eq!(matched, 1);
        // SAFETY: static C strings.
        let mismatched =
            unsafe { hpk_member_admin_match_fingerprint(c"nope".as_ptr(), c"ABCD EFGH QRST UVWX".as_ptr()) };
        assert_eq!(mismatched, 0);
        // SAFETY: NULL is explicitly handled.
        let null_fp = unsafe { hpk_member_admin_match_fingerprint(ptr::null(), c"ABCD".as_ptr()) };
        assert_eq!(null_fp, HpkCode::NullArgument as i32);
        // SAFETY: NULL is explicitly handled.
        let null_snap = unsafe { hpk_member_admin_parse_snapshot_json(ptr::null()) };
        assert!(null_snap.is_null());
        // SAFETY: NULL is explicitly handled.
        let null_graph = unsafe { hpk_member_admin_build_graph_json(ptr::null(), ptr::null()) };
        assert!(null_graph.is_null());
        // SAFETY: NULL is explicitly handled.
        let null_req = unsafe { hpk_member_admin_build_request_json(ptr::null()) };
        assert!(null_req.is_null());
    }
}
