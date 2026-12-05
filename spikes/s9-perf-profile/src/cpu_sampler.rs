//! Async-signal-safe `SIGPROF` (`ITIMER_PROF`) CPU call-stack profiler.
//!
//! Configures `ITIMER_PROF` at 997 Hz (prime interval 1003 µs to avoid aliasing periodic runtime
//! timers). On each `SIGPROF` interrupt, the signal handler extracts `RIP`, `RBP`, and `RSP` from
//! `libc::ucontext_t`, walks the verified thread stack via [`crate::stack_walk::walk_fp_chain`],
//! and stores the raw return addresses into a lock-free static ring buffer.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::stack_walk::{MAX_FRAMES, walk_fp_chain};

/// Maximum CPU stack samples stored in the static ring buffer.
const CPU_RING_CAP: usize = 65_536;

/// Default `ITIMER_PROF` sampling interval in microseconds (~997 Hz prime period).
pub(crate) const DEFAULT_SAMPLE_INTERVAL_US: i64 = 1003;

struct CpuSampleSlot {
    ready: AtomicBool,
    depth: AtomicUsize,
    frames: [AtomicUsize; MAX_FRAMES],
}

impl CpuSampleSlot {
    const fn empty() -> Self {
        Self {
            ready: AtomicBool::new(false),
            depth: AtomicUsize::new(0),
            frames: [const { AtomicUsize::new(0) }; MAX_FRAMES],
        }
    }
}

static CPU_SAMPLING_ACTIVE: AtomicBool = AtomicBool::new(false);
static CPU_RING_IDX: AtomicUsize = AtomicUsize::new(0);
static CPU_RING_DROPPED: AtomicU64 = AtomicU64::new(0);
static CPU_TOTAL_SIGNALS: AtomicU64 = AtomicU64::new(0);
static CPU_RING: [CpuSampleSlot; CPU_RING_CAP] = [const { CpuSampleSlot::empty() }; CPU_RING_CAP];

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[expect(
    unsafe_code,
    reason = "POSIX SA_SIGINFO signal handler reads x86_64 registers from kernel-provided ucontext_t"
)]
extern "C" fn sigprof_handler(_sig: libc::c_int, _info: *mut libc::siginfo_t, uctx: *mut libc::c_void) {
    if !CPU_SAMPLING_ACTIVE.load(Ordering::Relaxed) || uctx.is_null() {
        return;
    }
    CPU_TOTAL_SIGNALS.fetch_add(1, Ordering::Relaxed);

    let (ip, fp, sp) = {
        let uc_ptr = uctx.cast::<libc::ucontext_t>();
        // SAFETY: The Linux kernel invokes `SA_SIGINFO` handlers with a valid `ucontext_t` pointer
        // describing the interrupted thread's register context.
        let uc = unsafe { &*uc_ptr };
        let gregs = &uc.uc_mcontext.gregs;
        let rip = usize::try_from(libc::REG_RIP)
            .ok()
            .and_then(|idx| gregs.get(idx).copied())
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        let rbp = usize::try_from(libc::REG_RBP)
            .ok()
            .and_then(|idx| gregs.get(idx).copied())
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        let rsp = usize::try_from(libc::REG_RSP)
            .ok()
            .and_then(|idx| gregs.get(idx).copied())
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        (rip, rbp, rsp)
    };

    let idx = CPU_RING_IDX.fetch_add(1, Ordering::Relaxed);
    let Some(slot) = CPU_RING.get(idx) else {
        CPU_RING_DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    };

    let mut local = [0_usize; MAX_FRAMES];
    let depth = walk_fp_chain(ip, fp, sp, &mut local);
    if depth == 0 {
        return;
    }
    for (dst, &src) in slot.frames.iter().zip(local.iter()).take(depth) {
        dst.store(src, Ordering::Relaxed);
    }
    slot.depth.store(depth, Ordering::Relaxed);
    slot.ready.store(true, Ordering::Release);
}

/// Installs the `SIGPROF` handler and arms `ITIMER_PROF` at `interval_us` microseconds.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[expect(
    unsafe_code,
    reason = "Installing SIGPROF via sigaction and arming ITIMER_PROF via setitimer require libc FFI"
)]
pub(crate) fn start_cpu_sampling(interval_us: i64) -> Result<(), String> {
    CPU_SAMPLING_ACTIVE.store(false, Ordering::SeqCst);
    for slot in &CPU_RING {
        slot.ready.store(false, Ordering::Relaxed);
    }
    CPU_RING_IDX.store(0, Ordering::Relaxed);
    CPU_RING_DROPPED.store(0, Ordering::Relaxed);
    CPU_TOTAL_SIGNALS.store(0, Ordering::Relaxed);

    let mut sa: libc::sigaction = {
        // SAFETY: `sigaction` is a C POD struct whose fields are populated immediately below.
        unsafe { std::mem::zeroed() }
    };
    sa.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
    sa.sa_sigaction = sigprof_handler as *const () as usize;
    {
        // SAFETY: `sa.sa_mask` is a valid mutable `sigset_t` field inside `sa`.
        unsafe { libc::sigemptyset(&raw mut sa.sa_mask) };
    }

    let rc_sa = {
        // SAFETY: `sa` contains a valid async-signal-safe `SA_SIGINFO` handler pointer.
        unsafe { libc::sigaction(libc::SIGPROF, &raw const sa, std::ptr::null_mut()) }
    };
    if rc_sa != 0 {
        return Err(format!(
            "sigaction(SIGPROF) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    CPU_SAMPLING_ACTIVE.store(true, Ordering::SeqCst);

    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: interval_us,
    };
    let timer = libc::itimerval {
        it_interval: tv,
        it_value: tv,
    };
    let rc_timer = {
        // SAFETY: `timer` is a valid initialized `itimerval` and `old_value` is null.
        unsafe { libc::setitimer(libc::ITIMER_PROF, &raw const timer, std::ptr::null_mut()) }
    };
    if rc_timer != 0 {
        CPU_SAMPLING_ACTIVE.store(false, Ordering::SeqCst);
        return Err(format!(
            "setitimer(ITIMER_PROF) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Disarms `ITIMER_PROF` and ignores late `SIGPROF` signals without allocating.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[expect(
    unsafe_code,
    reason = "Disarming ITIMER_PROF and resetting SIGPROF disposition require libc FFI"
)]
pub(crate) fn stop_cpu_sampling() {
    let zero_timer = libc::itimerval {
        it_interval: libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        it_value: libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
    };
    {
        // SAFETY: Passing a zeroed `itimerval` disarms `ITIMER_PROF` cleanly.
        unsafe { libc::setitimer(libc::ITIMER_PROF, &raw const zero_timer, std::ptr::null_mut()) };
    }
    CPU_SAMPLING_ACTIVE.store(false, Ordering::SeqCst);

    let mut dfl: libc::sigaction = {
        // SAFETY: `sigaction` is a C POD struct.
        unsafe { std::mem::zeroed() }
    };
    dfl.sa_sigaction = libc::SIG_IGN;
    {
        // SAFETY: Setting `SIG_IGN` prevents any late in-flight `SIGPROF` from terminating the process.
        unsafe { libc::sigaction(libc::SIGPROF, &raw const dfl, std::ptr::null_mut()) };
    }
}

/// Drains captured CPU stacks from the static ring buffer after heap snapshots complete.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn drain_cpu_samples() -> (Vec<Vec<usize>>, u64, u64) {
    let written = CPU_RING_IDX.load(Ordering::Acquire).min(CPU_RING_CAP);
    let dropped = CPU_RING_DROPPED.load(Ordering::Relaxed);
    let total_signals = CPU_TOTAL_SIGNALS.load(Ordering::Relaxed);
    let mut out = Vec::with_capacity(written);
    for slot in CPU_RING.iter().take(written) {
        if !slot.ready.load(Ordering::Acquire) {
            continue;
        }
        let depth = slot.depth.load(Ordering::Relaxed).min(MAX_FRAMES);
        if depth == 0 {
            continue;
        }
        let mut stack = Vec::with_capacity(depth);
        for frame in slot.frames.iter().take(depth) {
            stack.push(frame.load(Ordering::Relaxed));
        }
        out.push(stack);
    }
    (out, total_signals, dropped)
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn start_cpu_sampling(_interval_us: i64) -> Result<(), String> {
    Ok(())
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn stop_cpu_sampling() {}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn drain_cpu_samples() -> (Vec<Vec<usize>>, u64, u64) {
    (Vec::new(), 0, 0)
}
