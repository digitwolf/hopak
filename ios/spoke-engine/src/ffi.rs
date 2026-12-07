//! The C ABI that the packet-tunnel extension calls (DESIGN.md section 11.2), declared by hand in
//! `include/hpk_spoke.h`. Every function may be called on any thread, but not on one of the engine's own
//! threads (from inside the log callback).
//!
//! # Ownership
//!
//! - Strings passed in are NUL-terminated UTF-8, borrowed for the call only. The configuration text holds
//!   the private key and the preshared key: Rust copies neither the text nor the keys outside buffers that
//!   wipe themselves, and Swift wipes its own buffer after the call.
//! - Strings returned (`hpk_spoke_status`, `hpk_spoke_summary`) are allocated by Rust and freed with
//!   `hpk_free`, exactly once. They hold no secret.
//! - `tun_fd` stays Swift's: the engine works on a duplicate, which it closes in `hpk_spoke_stop`.
//! - `log` runs on the library's one logger thread, one call at a time (see [`crate::logging`]). It must
//!   return promptly and must not wait for the thread or queue that calls `hpk_spoke_start` or
//!   `hpk_spoke_stop`. The `line` passed to it is valid during that call only.
//! - `log` and `ctx` must stay valid until `hpk_spoke_stop` (or a failed `hpk_spoke_start`) returns, which
//!   is after the last call into `log` as long as each call returns within 0.5 s. A call still running
//!   after that is abandoned: the stop returns anyway, no further call starts, and `ctx` must stay valid
//!   until the abandoned call has returned.
//!
//! # One lifecycle at a time
//!
//! `hpk_spoke_start` and `hpk_spoke_stop` hold one lifecycle lock for their whole run, so a stop and a
//! start, or two stops, never overlap: each installs or removes the log callback of the engine it starts
//! or stops. The engine's slot has a lock of its own, held only to read or swap the slot, so the other
//! calls never wait for a start or a stop in progress; during a start they see no engine, and the status
//! reports `starting`.
//!
//! # Errors and panics
//!
//! Functions that can fail return 0 or a negative [`Code`], chosen by an exhaustive match on the error,
//! never by its text. Nothing unwinds across the boundary: release builds abort on panic, and the code is
//! written not to panic (the crate's lint wall denies `unwrap`, `expect`, `panic` and indexing).
#![expect(
    unsafe_code,
    reason = "the C ABI: exported symbols, raw pointers and the log callback"
)]

use std::ffi::{CString, c_char, c_void};
use std::net::SocketAddr;
use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::config::{self, MAX_CONFIG_LEN};
use crate::engine::{Engine, EngineError, NetChange, State, Status};
use crate::logging::{self, Level};
use crate::options::{MAX_OPTIONS_JSON_LEN, OptionsError, TunnelOptions};
use crate::summary;
use crate::tun::Framing;

/// The longest endpoint string accepted: a bracketed IPv6 literal with a zone and a port fits easily.
const MAX_ENDPOINT_LEN: usize = 128;

/// The log callback: `level` is a [`Level`] (0 fatal event, 1 error, 2 warn, 3 info, 4 debug).
pub type LogFn = unsafe extern "C" fn(ctx: *mut c_void, level: i32, line: *const c_char);

/// Result codes of the C ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Code {
    /// Success.
    Ok = 0,
    /// A required pointer was NULL.
    NullArgument = -1,
    /// A string was not UTF-8, or longer than its limit (4096 bytes for the configuration).
    InvalidString = -2,
    /// The configuration text was rejected; `hpk_spoke_summary` says why.
    InvalidConfig = -3,
    /// The endpoint is not `a.b.c.d:port` or `[v6]:port`.
    InvalidEndpoint = -4,
    /// An engine already runs; stop it first.
    AlreadyRunning = -5,
    /// No engine runs.
    NotRunning = -6,
    /// The TUN descriptor is negative or cannot be duplicated or used.
    InvalidFd = -7,
    /// The configuration has no `PrivateKey`.
    MissingPrivateKey = -8,
    /// The runtime could not be built.
    Runtime = -9,
    /// The backend device could not start (the UDP socket could not be bound, TLS config failed, etc.).
    DeviceStart = -10,
    /// The engine did not answer in time.
    Timeout = -11,
    /// The engine's command queue is full.
    Busy = -12,
    /// The JSON tunnel options failed to parse or failed validation.
    InvalidOptions = -13,
    /// The requested tunnel backend was not compiled into this binary.
    BackendUnavailable = -14,
    /// A defensive FFI boundary caught an unexpected Rust panic instead of unwinding across C ABI.
    InternalPanic = -15,
}

impl Code {
    const fn of(err: &EngineError) -> Code {
        match err {
            EngineError::MissingPrivateKey => Code::MissingPrivateKey,
            EngineError::Tun(_) => Code::InvalidFd,
            EngineError::Runtime(_) => Code::Runtime,
            #[cfg(feature = "backend-gotatun")]
            EngineError::Device(_) => Code::DeviceStart,
            #[cfg(feature = "backend-quinn")]
            EngineError::Quinn(_) | EngineError::Backend(_) => Code::DeviceStart,
            EngineError::Options(OptionsError::BackendUnavailable { .. })
            | EngineError::BackendUnavailable(_) => Code::BackendUnavailable,
            EngineError::Options(_) => Code::InvalidOptions,
            EngineError::Timeout => Code::Timeout,
            EngineError::Busy => Code::Busy,
            EngineError::NotRunning => Code::NotRunning,
        }
    }
}

/// The one engine of the process (DESIGN.md section 11.2: one engine per extension). Locked only to read
/// or swap the slot.
static ENGINE: Mutex<Option<Arc<Engine>>> = Mutex::new(None);

/// Held by `hpk_spoke_start` and `hpk_spoke_stop` for their whole run (see the module documentation).
static LIFECYCLE: Mutex<()> = Mutex::new(());

/// True while `hpk_spoke_start` builds an engine, for the status.
static STARTING: AtomicBool = AtomicBool::new(false);

fn current() -> Option<Arc<Engine>> {
    ENGINE.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// Borrows a NUL-terminated string of at most `max` bytes, without reading past its NUL.
///
/// # Safety
///
/// `ptr` is NULL or points to a NUL-terminated string that stays valid and unchanged for `'a`.
unsafe fn borrow_str<'a>(ptr: *const c_char, max: usize) -> Result<&'a str, Code> {
    if ptr.is_null() {
        return Err(Code::NullArgument);
    }
    let mut len = 0;
    loop {
        // SAFETY: bytes 0..len are not NUL and lie in the string, so byte `len` is in it too (at worst it
        // is the terminator); reading stops at the first NUL.
        let byte = unsafe { ptr.wrapping_add(len).read() };
        if byte == 0 {
            break;
        }
        if len == max {
            return Err(Code::InvalidString);
        }
        len = len.saturating_add(1);
    }
    // SAFETY: the `len` bytes before the terminator were just read; the caller keeps them valid for 'a.
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes).map_err(|_| Code::InvalidString)
}

fn parse_endpoint(text: &str) -> Result<SocketAddr, Code> {
    text.parse::<SocketAddr>()
        .ok()
        .filter(|endpoint| endpoint.port() != 0)
        .ok_or(Code::InvalidEndpoint)
}

/// Swift's log callback and its context.
struct SwiftLog {
    log: LogFn,
    ctx: *mut c_void,
}

// SAFETY: the ABI contract (header and module docs) makes `log` callable with `ctx` from any thread until
// `hpk_spoke_stop` returns; the logger thread is the only one that calls it, one call at a time, and
// `logging::set_sink(None)` in `hpk_spoke_stop` ends that thread's calls.
unsafe impl Send for SwiftLog {}

impl SwiftLog {
    fn call(&self, level: Level, line: &str) {
        // Lines never hold a NUL (the logger turns control characters into spaces); be safe anyway.
        let Ok(line) = CString::new(line.replace('\0', " ")) else {
            return;
        };
        // SAFETY: the contract above; `line` outlives the call.
        unsafe { (self.log)(self.ctx, level.as_i32(), line.as_ptr()) };
    }
}

fn to_c_string(text: String) -> *mut c_char {
    // JSON escapes NUL, so this cannot fail; NULL would tell Swift that something did.
    CString::new(text).map_or(std::ptr::null_mut(), CString::into_raw)
}

fn guard_code<F: FnOnce() -> i32>(f: F) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(Code::InternalPanic as i32)
}

fn guard_fd<F: FnOnce() -> i32>(f: F) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(-1)
}

fn guard_ptr<F: FnOnce() -> *mut c_char>(f: F) -> *mut c_char {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(std::ptr::null_mut())
}

fn guard_void<F: FnOnce()>(f: F) {
    drop(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)));
}

/// Rolls back `STARTING` and clears any installed log sink if `hpk_spoke_start_with_options`
/// returns an error or unwinds before publishing the started [`Engine`] to `ENGINE`.
struct StartGuard {
    active: bool,
}

impl StartGuard {
    const fn new() -> Self {
        Self { active: true }
    }

    const fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for StartGuard {
    fn drop(&mut self) {
        if self.active {
            STARTING.store(false, Ordering::Relaxed);
            // The engine did not start; no call into `log` may begin after this return.
            logging::set_sink(None);
        }
    }
}

/// Starts the engine with default options.
///
/// - `config`: the wg-quick text of the spoke, at most 4096 bytes, with `PrivateKey`.
/// - `endpoint`: the gateway's resolved address, `a.b.c.d:port` or `[v6]:port`; NULL waits for the peer to
///   dial (tests only).
/// - `tun_fd`: the utun descriptor (`hpk_spoke_utun_fd`); the engine duplicates it.
/// - `log`, `ctx`: the log callback, or NULL for none.
///
/// Returns 0, or a negative [`Code`]. Returns within 3 s, after a stop in progress has finished.
///
/// # Safety
///
/// - `config` and `endpoint` must each be NULL or point to a NUL-terminated byte string that stays
///   valid for reads and unmutated for the entire call.
/// - Any non-negative `tun_fd` must be an open file descriptor that remains open for the entire call
///   (negative values are safely rejected with `HPK_ERR_INVALID_FD`).
/// - If `log` is `Some`, `log` with `ctx` must be safe to call from the library's logger thread (one
///   call at a time, without calling back into this library) until `hpk_spoke_stop` (or a failed
///   start) returns and any abandoned callback finishes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_spoke_start(
    config: *const c_char,
    endpoint: *const c_char,
    tun_fd: i32,
    log: Option<LogFn>,
    ctx: *mut c_void,
) -> i32 {
    guard_code(|| {
        // SAFETY: identical preconditions as `hpk_spoke_start_with_options` with NULL `options_json`.
        unsafe { hpk_spoke_start_with_options(config, endpoint, tun_fd, std::ptr::null(), log, ctx) }
    })
}

/// Starts the engine with optional JSON tunnel options selecting between GotaTun WireGuard and
/// `hopak-quinn` post-quantum QUIC (`SelfIssued` or `OwnerCa`, CNSA 2.0).
///
/// - `options_json`: NULL for defaults, or a NUL-terminated UTF-8 JSON object (at most 128 KiB).
///
/// # Safety
///
/// - `config`, `endpoint`, and `options_json` must each be NULL or point to a NUL-terminated byte
///   string that stays valid for reads and unmutated for the entire call.
/// - Any non-negative `tun_fd` must be an open file descriptor that remains open for the entire call
///   (negative values are safely rejected with `HPK_ERR_INVALID_FD`).
/// - If `log` is `Some`, `log` with `ctx` must be safe to call from the library's logger thread (one
///   call at a time, without calling back into this library) until `hpk_spoke_stop` (or a failed
///   start) returns and any abandoned callback finishes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_spoke_start_with_options(
    config: *const c_char,
    endpoint: *const c_char,
    tun_fd: i32,
    options_json: *const c_char,
    log: Option<LogFn>,
    ctx: *mut c_void,
) -> i32 {
    guard_code(|| {
        let _lifecycle = LIFECYCLE.lock().unwrap_or_else(PoisonError::into_inner);
        if current().is_some() {
            return Code::AlreadyRunning as i32;
        }
        // SAFETY: the caller's contract for `config`.
        let text = match unsafe { borrow_str(config, MAX_CONFIG_LEN) } {
            Ok(text) => text,
            Err(code) => return code as i32,
        };
        let endpoint = if endpoint.is_null() {
            None
        } else {
            // SAFETY: the caller's contract for `endpoint`.
            match unsafe { borrow_str(endpoint, MAX_ENDPOINT_LEN) }.and_then(parse_endpoint) {
                Ok(endpoint) => Some(endpoint),
                Err(Code::InvalidString) => return Code::InvalidEndpoint as i32,
                Err(code) => return code as i32,
            }
        };
        let options = if options_json.is_null() {
            TunnelOptions::default()
        } else {
            // SAFETY: the caller's contract for `options_json`.
            let raw_opts = match unsafe { borrow_str(options_json, MAX_OPTIONS_JSON_LEN) } {
                Ok(raw) => raw,
                Err(Code::InvalidString) => return Code::InvalidOptions as i32,
                Err(code) => return code as i32,
            };
            match TunnelOptions::from_json(raw_opts) {
                Ok(opts) => opts,
                Err(OptionsError::BackendUnavailable { .. }) => {
                    return Code::BackendUnavailable as i32;
                }
                Err(_) => return Code::InvalidOptions as i32,
            }
        };
        // Copy config into a wiping buffer before parsing so any transient slice handling stays isolated
        // and unconditionally zeroized on both Ok and Err paths.
        let mut config_buf = zeroize::Zeroizing::new(text.as_bytes().to_vec());
        let Ok(parsed) = config::parse_and_zeroize(&mut config_buf) else {
            return Code::InvalidConfig as i32;
        };
        drop(config_buf);
        if tun_fd < 0 {
            return Code::InvalidFd as i32;
        }
        // SAFETY: the caller keeps `tun_fd` open for the call; the borrow ends before the call returns.
        let borrowed = unsafe { BorrowedFd::borrow_raw(tun_fd) };
        let Ok(owned) = borrowed.try_clone_to_owned() else {
            return Code::InvalidFd as i32;
        };
        let mut start_guard = StartGuard::new();
        if let Some(log) = log {
            let swift = SwiftLog { log, ctx };
            // Under the lifecycle lock no other engine runs, so the previous sink (none) has nothing
            // to drain.
            logging::set_sink(Some(Box::new(move |level, line| swift.call(level, line))));
        }
        STARTING.store(true, Ordering::Relaxed);
        let started = Engine::start_with_options(
            &parsed,
            endpoint,
            owned,
            Framing::native(),
            NetChange::SwapSocket,
            options,
        );
        match started {
            Ok(started) => {
                *ENGINE.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(started));
                STARTING.store(false, Ordering::Relaxed);
                start_guard.disarm();
                Code::Ok as i32
            }
            Err(err) => Code::of(&err) as i32,
        }
    })
}

/// Points the engine at a new resolved gateway address, keeping the session: `a.b.c.d:port` or `[v6]:port`.
/// Returns 0 once queued, or a negative [`Code`].
///
/// # Safety
///
/// `endpoint` is NULL or a NUL-terminated string valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_spoke_set_endpoint(endpoint: *const c_char) -> i32 {
    guard_code(|| {
        // SAFETY: the caller's contract for `endpoint`.
        let parsed = match unsafe { borrow_str(endpoint, MAX_ENDPOINT_LEN) }.and_then(parse_endpoint) {
            Ok(endpoint) => endpoint,
            Err(Code::InvalidString) => return Code::InvalidEndpoint as i32,
            Err(code) => return code as i32,
        };
        let Some(engine) = current() else {
            return Code::NotRunning as i32;
        };
        match engine.set_endpoint(parsed) {
            Ok(()) => Code::Ok as i32,
            Err(err) => Code::of(&err) as i32,
        }
    })
}

/// The device's network path changed (`NWPathMonitor`): the engine re-binds its UDP socket and gets a
/// keepalive out so the hub roams. Returns at once; does nothing when no engine runs or it is suspended.
#[unsafe(no_mangle)]
pub extern "C" fn hpk_spoke_net_changed() {
    guard_void(|| {
        if let Some(engine) = current() {
            // A full queue drops this change; the next path update brings another.
            let _ = engine.net_changed();
        }
    });
}

/// Suspends the engine (`sleepWithCompletionHandler`); returns once suspended, within 2 s. Call the
/// system's completion handler after it returns.
#[unsafe(no_mangle)]
pub extern "C" fn hpk_spoke_sleep() {
    guard_void(|| {
        if let Some(engine) = current() {
            // A timeout leaves the engine to finish on its own; the system may freeze the process now.
            let _ = engine.sleep();
        }
    });
}

/// Resumes after `hpk_spoke_sleep` (`wake`): fresh socket, fresh handshake. Returns at once.
#[unsafe(no_mangle)]
pub extern "C" fn hpk_spoke_wake() {
    guard_void(|| {
        if let Some(engine) = current() {
            let _ = engine.wake();
        }
    });
}

/// The status as JSON: `{"state", "handshake_age_s", "rx_bytes", "tx_bytes", "endpoint", "last_error",
/// ...}`; state `stopped` when no engine runs, `starting` while `hpk_spoke_start` builds one. Free with
/// `hpk_free`. NULL only if allocation failed.
#[unsafe(no_mangle)]
pub extern "C" fn hpk_spoke_status() -> *mut c_char {
    guard_ptr(|| {
        let json = match current() {
            Some(engine) => engine.status().to_json(),
            None if STARTING.load(Ordering::Relaxed) => Status::idle_json(State::Starting),
            None => Status::idle_json(State::Stopped),
        };
        to_c_string(json)
    })
}

/// The public part of a configuration text as JSON, for `NEPacketTunnelNetworkSettings` and the endpoint
/// lookup, with the keys [`crate::summary`] lists (`dns` and `full_tunnel` among them); or
/// `{"error": "...", "code": -3}` when the text is rejected (the message names a line and a key, never a
/// value). Works without a running engine. Free with `hpk_free`. NULL only if `config` is NULL or
/// allocation failed.
///
/// # Safety
///
/// `config` is NULL or a NUL-terminated string valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_spoke_summary(config: *const c_char) -> *mut c_char {
    guard_ptr(|| {
        // SAFETY: the caller's contract for `config`.
        let json = match unsafe { borrow_str(config, MAX_CONFIG_LEN) } {
            Err(Code::NullArgument) => return std::ptr::null_mut(),
            Err(code) => error_json("the configuration is not UTF-8 or longer than 4096 bytes", code),
            Ok(text) => match summary::summary(text) {
                Ok(json) => json,
                Err(err) => error_json(&err.to_string(), Code::InvalidConfig),
            },
        };
        to_c_string(json)
    })
}

fn error_json(message: &str, code: Code) -> String {
    serde_json::json!({"error": message, "code": code as i32}).to_string()
}

/// Stops the engine: the device, its socket and its duplicate of the TUN descriptor; within 2 s, after a
/// start or stop in progress has finished. After it returns no call into `log` starts (see the module
/// documentation for a call that is still running). Does nothing when no engine runs.
#[unsafe(no_mangle)]
pub extern "C" fn hpk_spoke_stop() {
    guard_void(|| {
        let _lifecycle = LIFECYCLE.lock().unwrap_or_else(PoisonError::into_inner);
        let engine = ENGINE.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(engine) = engine {
            engine.stop();
            // Delivers the engine's last lines ("engine stopped"); a callback blocked past the drain timeout
            // is abandoned rather than waited for.
            logging::set_sink(None);
        }
    });
}

/// The packet-tunnel extension's utun descriptor, found by scanning for the utun kernel control as
/// WireGuardKit does; -1 when none is open, and always -1 off Apple platforms. Call it after
/// `setTunnelNetworkSettings` has completed.
#[unsafe(no_mangle)]
pub extern "C" fn hpk_spoke_utun_fd() -> i32 {
    guard_fd(|| {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            crate::tun::find_utun_fd().unwrap_or(-1)
        }
        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        {
            -1
        }
    })
}

/// Frees a string returned by this library. NULL does nothing.
///
/// # Safety
///
/// `ptr` is NULL or a pointer returned by `hpk_spoke_status` or `hpk_spoke_summary` and not freed yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpk_free(ptr: *mut c_char) {
    guard_void(|| {
        if !ptr.is_null() {
            // SAFETY: the caller's contract: `ptr` came from `CString::into_raw` in this library, once.
            drop(unsafe { CString::from_raw(ptr) });
        }
    });
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::sync::atomic::AtomicUsize;

    use super::*;

    /// Serializes unit tests that inspect or mutate process-wide `STARTING` / `ENGINE` state.
    static FFI_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn take(ptr: *mut c_char) -> serde_json::Value {
        assert!(!ptr.is_null());
        // SAFETY: a string this library returned, freed right after.
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
        // SAFETY: NULL.
        unsafe { hpk_free(ptr) };
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn strings_are_checked() {
        // SAFETY: NULL.
        let null = unsafe { borrow_str(std::ptr::null(), 8) };
        assert_eq!(null, Err(Code::NullArgument));
        // SAFETY: a literal with a terminator.
        let fits = unsafe { borrow_str(c"abc".as_ptr(), 3) };
        assert_eq!(fits, Ok("abc"));
        // SAFETY: a literal with a terminator.
        let long = unsafe { borrow_str(c"abcd".as_ptr(), 3) };
        assert_eq!(long, Err(Code::InvalidString));
        // SAFETY: a literal with a terminator.
        let binary = unsafe { borrow_str(c"\xff".as_ptr(), 3) };
        assert_eq!(binary, Err(Code::InvalidString));
        // SAFETY: a literal with a terminator.
        let empty = unsafe { borrow_str(c"".as_ptr(), 0) };
        assert_eq!(empty, Ok(""));
        assert_eq!(parse_endpoint("192.0.2.1:51820").unwrap().port(), 51820);
        assert_eq!(parse_endpoint("[2001:db8::1]:1").unwrap().port(), 1);
        assert_eq!(parse_endpoint("192.0.2.1:0"), Err(Code::InvalidEndpoint));
        assert_eq!(
            parse_endpoint("home.example.net:51820"),
            Err(Code::InvalidEndpoint)
        );
    }

    #[test]
    fn calls_without_an_engine() {
        let _serial = FFI_TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let status = take(hpk_spoke_status());
        assert_eq!(status["state"], "stopped");
        let null = std::ptr::null_mut();
        // SAFETY: literals with a terminator, or NULL.
        let rc = unsafe { hpk_spoke_set_endpoint(c"192.0.2.1:51820".as_ptr()) };
        assert_eq!(rc, Code::NotRunning as i32);
        // SAFETY: a literal with a terminator, or NULL.
        let rc = unsafe { hpk_spoke_set_endpoint(c"nope".as_ptr()) };
        assert_eq!(rc, Code::InvalidEndpoint as i32);
        // SAFETY: a literal with a terminator, or NULL.
        let rc = unsafe { hpk_spoke_set_endpoint(std::ptr::null()) };
        assert_eq!(rc, Code::NullArgument as i32);
        // SAFETY: a literal with a terminator, or NULL.
        let rc = unsafe { hpk_spoke_start(std::ptr::null(), std::ptr::null(), 0, None, null) };
        assert_eq!(rc, Code::NullArgument as i32);
        // SAFETY: a literal with a terminator, or NULL.
        let rc = unsafe { hpk_spoke_start(c"[Interface]\n".as_ptr(), std::ptr::null(), 0, None, null) };
        assert_eq!(rc, Code::InvalidConfig as i32);
        // SAFETY: literals with a terminator, or NULL; negative fd is safely rejected.
        let rc = unsafe {
            hpk_spoke_start_with_options(
                c"[Interface]\n".as_ptr(),
                std::ptr::null(),
                -1,
                c"{not json".as_ptr(),
                None,
                null,
            )
        };
        assert_eq!(rc, Code::InvalidOptions as i32);
        // SAFETY: literal with invalid UTF-8 bytes and a NUL terminator.
        let rc = unsafe {
            hpk_spoke_start_with_options(
                c"[Interface]\n".as_ptr(),
                std::ptr::null(),
                -1,
                c"\xff".as_ptr(),
                None,
                null,
            )
        };
        assert_eq!(rc, Code::InvalidOptions as i32);
        let valid_cfg = c"[Interface]\n\
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
            Address = 100.80.7.20/32\n\
            [Peer]\n\
            PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n\
            AllowedIPs = 100.80.7.0/24\n";
        // SAFETY: valid NUL-terminated strings; negative fd is safely rejected before borrowing fd.
        let rc = unsafe {
            hpk_spoke_start_with_options(
                valid_cfg.as_ptr(),
                std::ptr::null(),
                -1,
                c"{}".as_ptr(),
                None,
                null,
            )
        };
        assert_eq!(rc, Code::InvalidFd as i32);
        // SAFETY: NULL.
        unsafe { hpk_free(std::ptr::null_mut()) };
        hpk_spoke_net_changed();
        hpk_spoke_sleep();
        hpk_spoke_wake();
        hpk_spoke_stop();
        assert_eq!(hpk_spoke_utun_fd(), -1);
    }

    #[test]
    fn the_summary_reports_errors_as_json() {
        // SAFETY: literals with a terminator.
        let value = take(unsafe { hpk_spoke_summary(c"[Interface]\nDNS = 192.0.2.53\n".as_ptr()) });
        assert_eq!(value["code"], Code::InvalidConfig as i32);
        assert_eq!(value["error"], "line 2: unsupported key DNS in [Interface]");
        // SAFETY: NULL.
        assert!(unsafe { hpk_spoke_summary(std::ptr::null()) }.is_null());
        let long = CString::new("#".repeat(MAX_CONFIG_LEN + 1)).unwrap();
        // SAFETY: a string with a terminator.
        let value = take(unsafe { hpk_spoke_summary(long.as_ptr()) });
        assert_eq!(value["code"], Code::InvalidString as i32);
    }

    #[test]
    fn catch_unwind_guards_contain_panics() {
        let rc = guard_code(|| -> i32 {
            panic!("synthetic panic inside spoke guard_code");
        });
        assert_eq!(rc, Code::InternalPanic as i32);

        let fd = guard_fd(|| -> i32 {
            panic!("synthetic panic inside spoke guard_fd");
        });
        assert_eq!(fd, -1);

        let ptr = guard_ptr(|| -> *mut c_char {
            panic!("synthetic panic inside spoke guard_ptr");
        });
        assert!(ptr.is_null());

        guard_void(|| {
            panic!("synthetic panic inside spoke guard_void");
        });
    }

    #[test]
    fn start_guard_rolls_back_starting_and_sink_on_drop_and_unwind() {
        let _ffi_serial = FFI_TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let _sink_serial = crate::logging::tests::SINK_TESTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let delivered = Arc::new(AtomicUsize::new(0));

        // 1. Dropping without disarming resets STARTING and clears the log sink.
        {
            let count = Arc::clone(&delivered);
            let _start_guard = StartGuard::new();
            logging::set_sink(Some(Box::new(move |_level, _line| {
                count.fetch_add(1, Ordering::SeqCst);
            })));
            STARTING.store(true, Ordering::Relaxed);
            assert_eq!(take(hpk_spoke_status())["state"], "starting");
        }
        assert!(!STARTING.load(Ordering::Relaxed));
        assert_eq!(take(hpk_spoke_status())["state"], "stopped");
        crate::logging::emit(Level::Fatal, format_args!("after non-panic rollback"));
        assert!(logging::set_sink(None));
        assert_eq!(delivered.load(Ordering::SeqCst), 0);

        // 2. Unwinding inside `guard_code` rolls back STARTING and removes the sink before returning.
        let count = Arc::clone(&delivered);
        let rc = guard_code(move || -> i32 {
            let _start_guard = StartGuard::new();
            logging::set_sink(Some(Box::new(move |_level, _line| {
                count.fetch_add(1, Ordering::SeqCst);
            })));
            STARTING.store(true, Ordering::Relaxed);
            panic!("simulated panic during Engine::start_with_options");
        });
        assert_eq!(rc, Code::InternalPanic as i32);
        assert!(!STARTING.load(Ordering::Relaxed));
        assert_eq!(take(hpk_spoke_status())["state"], "stopped");
        crate::logging::emit(Level::Fatal, format_args!("after unwind rollback"));
        assert!(logging::set_sink(None));
        assert_eq!(delivered.load(Ordering::SeqCst), 0);

        // 3. Disarming preserves the installed sink after Engine publication succeeds.
        {
            let count = Arc::clone(&delivered);
            let mut start_guard = StartGuard::new();
            logging::set_sink(Some(Box::new(move |_level, _line| {
                count.fetch_add(1, Ordering::SeqCst);
            })));
            start_guard.disarm();
        }
        crate::logging::emit(Level::Fatal, format_args!("delivered after disarm"));
        assert!(logging::set_sink(None));
        assert_eq!(delivered.load(Ordering::SeqCst), 1);
    }
}
