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

use hopak_engine::JoinTokenSummary;
use hopak_proto::token::MAX_TOKEN_TEXT_LEN;

use crate::code::HpkCode;
use crate::config::{MAX_CONFIG_JSON_LEN, MAX_PATH_JSON_LEN, parse_member_config};
use crate::handle::HpkMember;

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

/// Frees a C string allocated by [`hpk_member_status_json`] or [`hpk_member_join_token_summary`].
/// Passing NULL is a safe no-op.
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
}
