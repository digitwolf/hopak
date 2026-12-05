//! Async-signal-safe frame-pointer stack unwinding with registered thread stack bounds.
//!
//! Every Tokio worker thread and the main thread register their exact mapped `[stack_lo, stack_hi)`
//! range via `pthread_getattr_np` at startup. Both the `SIGPROF` CPU signal handler and the
//! `#[global_allocator]` memory sampler validate every frame pointer against the owning thread's
//! registered stack range before dereferencing, preventing faults even when leaf assembly routines
//! (e.g., `aws-lc-rs` AES-NI/GHASH) temporarily repurpose `rbp`.

use std::sync::atomic::{AtomicUsize, Ordering};

/// Maximum number of frames captured per sample (bottom-most leaf to root).
pub(crate) const MAX_FRAMES: usize = 48;

/// Maximum single frame size accepted while walking the frame-pointer chain (256 KiB).
const MAX_FRAME_STRIDE_BYTES: usize = 256 * 1024;

/// Maximum number of threads whose stack bounds can be registered concurrently.
const MAX_THREADS: usize = 64;

/// Minimum valid user-space code pointer (excludes null page and small integers).
const MIN_CODE_ADDR: usize = 0x10000;

struct ThreadStackSlot {
    lo: AtomicUsize,
    hi: AtomicUsize,
}

impl ThreadStackSlot {
    const fn empty() -> Self {
        Self {
            lo: AtomicUsize::new(0),
            hi: AtomicUsize::new(0),
        }
    }
}

static STACK_SLOTS: [ThreadStackSlot; MAX_THREADS] = [const { ThreadStackSlot::empty() }; MAX_THREADS];
static STACK_SLOT_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Registers the calling thread's mapped stack bounds `[lo, hi)` in the lock-free lookup table.
///
/// Must be called once on the main thread and inside `tokio::runtime::Builder::on_thread_start`.
#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "pthread_getattr_np and pthread_attr_getstack query the current thread's exact stack mapping"
)]
pub(crate) fn register_current_thread_stack() {
    let mut attr: libc::pthread_attr_t = {
        // SAFETY: `pthread_attr_t` is a C POD struct initialized immediately by `pthread_getattr_np`.
        unsafe { std::mem::zeroed() }
    };
    let tid = {
        // SAFETY: `pthread_self` has no preconditions and always returns the calling thread handle.
        unsafe { libc::pthread_self() }
    };
    let rc_get = {
        // SAFETY: `tid` is the current live thread and `attr` is a valid aligned out-parameter.
        unsafe { libc::pthread_getattr_np(tid, &raw mut attr) }
    };
    if rc_get != 0 {
        return;
    }

    let mut stack_addr: *mut libc::c_void = std::ptr::null_mut();
    let mut stack_size: libc::size_t = 0;
    let rc_stack = {
        // SAFETY: `attr` was successfully initialized by `pthread_getattr_np` above.
        unsafe { libc::pthread_attr_getstack(&raw const attr, &raw mut stack_addr, &raw mut stack_size) }
    };
    {
        // SAFETY: `attr` was initialized by `pthread_getattr_np` and is not used after destruction.
        unsafe { libc::pthread_attr_destroy(&raw mut attr) };
    }

    if rc_stack != 0 || stack_addr.is_null() || stack_size == 0 {
        return;
    }

    let lo = stack_addr as usize;
    let hi = lo.saturating_add(stack_size);
    let idx = STACK_SLOT_COUNT.fetch_add(1, Ordering::AcqRel);
    if let Some(slot) = STACK_SLOTS.get(idx) {
        slot.lo.store(lo, Ordering::Relaxed);
        slot.hi.store(hi, Ordering::Release);
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn register_current_thread_stack() {}

/// Finds the registered `[lo, hi)` stack range containing `sp` without syscalls or locks.
#[inline]
pub(crate) fn find_stack_bounds(sp: usize) -> Option<(usize, usize)> {
    let count = STACK_SLOT_COUNT.load(Ordering::Acquire).min(MAX_THREADS);
    for slot in STACK_SLOTS.iter().take(count) {
        let hi = slot.hi.load(Ordering::Acquire);
        let lo = slot.lo.load(Ordering::Relaxed);
        if lo != 0 && sp >= lo && sp < hi {
            return Some((lo, hi));
        }
    }
    None
}

/// Walks an `x86_64` frame-pointer chain starting at `(initial_ip, initial_fp, sp)` and writes
/// return addresses into `out`, returning the number of frames captured.
///
/// Async-signal-safe and allocation-free. Every pointer dereference is strictly bounds-checked
/// against the calling thread's registered `[stack_lo, stack_hi)` mapping.
#[expect(
    unsafe_code,
    reason = "Reading saved frame pointers and return addresses from the verified current thread stack requires raw pointer reads"
)]
#[inline]
pub(crate) fn walk_fp_chain(
    initial_ip: usize,
    mut fp: usize,
    sp: usize,
    out: &mut [usize; MAX_FRAMES],
) -> usize {
    let mut count = 0_usize;
    if initial_ip >= MIN_CODE_ADDR
        && let Some(slot) = out.get_mut(count)
    {
        *slot = initial_ip;
        count += 1;
    }

    let Some((_stack_lo, stack_hi)) = find_stack_bounds(sp) else {
        return count;
    };

    // Reserve two words (16 bytes: saved rbp + saved return address) below `stack_hi`.
    let max_valid_fp = stack_hi.saturating_sub(16);

    while count < MAX_FRAMES {
        if fp < sp || fp > max_valid_fp || (fp & 0x7) != 0 {
            break;
        }
        let next_fp = {
            let ptr = fp as *const usize;
            // SAFETY: `fp` is 8-byte aligned and verified inside `[sp, stack_hi - 16]` of the
            // currently executing thread's mapped stack; no mutable Rust reference aliases the
            // saved frame-pointer slot.
            unsafe { std::ptr::read_unaligned(ptr) }
        };
        let ret_ip = {
            let ptr = fp.saturating_add(std::mem::size_of::<usize>()) as *const usize;
            // SAFETY: `fp + 8` is inside `[sp + 8, stack_hi - 8]` of the live thread stack.
            unsafe { std::ptr::read_unaligned(ptr) }
        };

        if ret_ip < MIN_CODE_ADDR {
            break;
        }
        if let Some(slot) = out.get_mut(count) {
            // Subtract 1 from call-site return address so `addr2line` resolves the CALL instruction
            // rather than the instruction immediately following it.
            *slot = ret_ip.saturating_sub(1);
            count += 1;
        }

        if next_fp <= fp || next_fp.saturating_sub(fp) > MAX_FRAME_STRIDE_BYTES {
            break;
        }
        fp = next_fp;
    }

    count
}

/// Captures the calling thread's current stack using `x86_64` `rbp`/`rsp` registers.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[expect(
    unsafe_code,
    reason = "Inline assembly reads current rbp and rsp registers for allocation call-stack sampling"
)]
#[inline(never)]
pub(crate) fn capture_current_stack(out: &mut [usize; MAX_FRAMES]) -> usize {
    let fp: usize;
    let sp: usize;
    // SAFETY: Reading `rbp` and `rsp` into general-purpose registers has no memory side effects.
    unsafe {
        std::arch::asm!(
            "mov {fp}, rbp",
            "mov {sp}, rsp",
            fp = out(reg) fp,
            sp = out(reg) sp,
            options(nomem, nostack, preserves_flags),
        );
    }
    walk_fp_chain(0, fp, sp, out)
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
#[inline(never)]
pub(crate) fn capture_current_stack(_out: &mut [usize; MAX_FRAMES]) -> usize {
    0
}
