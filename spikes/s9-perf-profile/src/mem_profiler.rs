//! Global-allocator memory profiler with size-class histograms and sampled call-stack capture.
//!
//! Wraps `std::alloc::System` in a lock-free `#[global_allocator]` tracking live heap bytes, peak
//! heap bytes, cumulative allocation/deallocation counts and bytes, a 6-bucket size-class histogram,
//! and a pre-allocated ring buffer of sampled allocation call stacks weighted by bytes.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::stack_walk::{MAX_FRAMES, capture_current_stack};

/// Number of allocation call-stack samples retained in the lock-free ring buffer.
const MEM_RING_CAP: usize = 32_768;

/// Sample every Nth small allocation (`< LARGE_ALLOC_THRESHOLD`) to keep profiler overhead tiny
/// while still weighting each sample by `stride * size` bytes for unbiased byte attribution.
const SMALL_ALLOC_STRIDE: u64 = 16;

/// Always sample allocations at or above this threshold (4 KiB) with weight `1 * size`.
const LARGE_ALLOC_THRESHOLD: usize = 4096;

/// Number of size-class buckets in the allocation histogram.
pub(crate) const SIZE_BUCKET_COUNT: usize = 6;

/// Human-readable labels for each size-class bucket.
pub(crate) const SIZE_BUCKET_LABELS: [&str; SIZE_BUCKET_COUNT] = [
    "<=64B",
    "65..256B",
    "257..1500B",
    "1501..4096B",
    "4097..65536B",
    ">65536B",
];

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);
static CUM_ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static CUM_DEALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static DEALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static REALLOC_COUNT: AtomicU64 = AtomicU64::new(0);

static BUCKET_COUNTS: [AtomicU64; SIZE_BUCKET_COUNT] = [const { AtomicU64::new(0) }; SIZE_BUCKET_COUNT];
static BUCKET_BYTES: [AtomicU64; SIZE_BUCKET_COUNT] = [const { AtomicU64::new(0) }; SIZE_BUCKET_COUNT];

static SAMPLING_ENABLED: AtomicBool = AtomicBool::new(false);
static SAMPLE_SEQ: AtomicU64 = AtomicU64::new(0);
static RING_WRITE_IDX: AtomicUsize = AtomicUsize::new(0);
static RING_DROPPED: AtomicU64 = AtomicU64::new(0);

struct MemSampleSlot {
    ready: AtomicBool,
    weight_bytes: AtomicU64,
    alloc_size: AtomicUsize,
    depth: AtomicUsize,
    frames: [AtomicUsize; MAX_FRAMES],
}

impl MemSampleSlot {
    const fn empty() -> Self {
        Self {
            ready: AtomicBool::new(false),
            weight_bytes: AtomicU64::new(0),
            alloc_size: AtomicUsize::new(0),
            depth: AtomicUsize::new(0),
            frames: [const { AtomicUsize::new(0) }; MAX_FRAMES],
        }
    }
}

static MEM_RING: [MemSampleSlot; MEM_RING_CAP] = [const { MemSampleSlot::empty() }; MEM_RING_CAP];

thread_local! {
    static IN_ALLOC_HOOK: Cell<bool> = const { Cell::new(false) };
}

#[inline]
const fn bucket_index(size: usize) -> usize {
    match size {
        0..=64 => 0,
        65..=256 => 1,
        257..=1500 => 2,
        1501..=4096 => 3,
        4097..=65536 => 4,
        _ => 5,
    }
}

#[inline]
fn record_alloc(size: usize) {
    let cur = LIVE_BYTES.fetch_add(size, Ordering::Relaxed).saturating_add(size);
    PEAK_BYTES.fetch_max(cur, Ordering::Relaxed);
    let size_u64 = u64::try_from(size).unwrap_or(u64::MAX);
    CUM_ALLOC_BYTES.fetch_add(size_u64, Ordering::Relaxed);
    ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);

    let b = bucket_index(size);
    if let Some(cnt) = BUCKET_COUNTS.get(b) {
        cnt.fetch_add(1, Ordering::Relaxed);
    }
    if let Some(bytes) = BUCKET_BYTES.get(b) {
        bytes.fetch_add(size_u64, Ordering::Relaxed);
    }

    if !SAMPLING_ENABLED.load(Ordering::Relaxed) {
        return;
    }

    let weight_bytes = if size >= LARGE_ALLOC_THRESHOLD {
        size_u64
    } else {
        let seq = SAMPLE_SEQ.fetch_add(1, Ordering::Relaxed);
        if !seq.is_multiple_of(SMALL_ALLOC_STRIDE) {
            return;
        }
        size_u64.saturating_mul(SMALL_ALLOC_STRIDE)
    };

    let _ = IN_ALLOC_HOOK.try_with(|guard| {
        if guard.get() {
            return;
        }
        guard.set(true);
        let idx = RING_WRITE_IDX.fetch_add(1, Ordering::Relaxed);
        if let Some(slot) = MEM_RING.get(idx) {
            let mut local_frames = [0_usize; MAX_FRAMES];
            let depth = capture_current_stack(&mut local_frames);
            if depth > 0 {
                for (dst, &src) in slot.frames.iter().zip(local_frames.iter()).take(depth) {
                    dst.store(src, Ordering::Relaxed);
                }
                slot.alloc_size.store(size, Ordering::Relaxed);
                slot.weight_bytes.store(weight_bytes, Ordering::Relaxed);
                slot.depth.store(depth, Ordering::Relaxed);
                slot.ready.store(true, Ordering::Release);
            }
        } else {
            RING_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
        guard.set(false);
    });
}

#[inline]
fn record_dealloc(size: usize) {
    LIVE_BYTES.fetch_sub(size, Ordering::Relaxed);
    let size_u64 = u64::try_from(size).unwrap_or(u64::MAX);
    CUM_DEALLOC_BYTES.fetch_add(size_u64, Ordering::Relaxed);
    DEALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// Global allocator wrapping `std::alloc::System` with lock-free metrics and stack sampling.
pub(crate) struct ProfilingAlloc;

#[expect(
    unsafe_code,
    reason = "GlobalAlloc requires an unsafe impl to wrap std::alloc::System for heap profiling"
)]
// SAFETY: Every method delegates directly to `std::alloc::System` with unmodified `Layout` and
// pointer arguments, touching only lock-free atomics and stack-local memory.
unsafe impl GlobalAlloc for ProfilingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Delegates directly to `System::alloc` with the caller's valid `layout`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Delegates directly to `System::alloc_zeroed` with the caller's valid `layout`.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record_dealloc(layout.size());
        // SAFETY: Delegates directly to `System::dealloc` with the caller's matching `ptr` and `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Delegates directly to `System::realloc` with the caller's valid arguments.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            REALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            record_dealloc(layout.size());
            record_alloc(new_size);
        }
        new_ptr
    }
}

/// Point-in-time snapshot of global allocator counters and size-class histograms.
#[derive(Debug, Clone)]
pub(crate) struct HeapSnapshot {
    pub(crate) live_bytes: usize,
    pub(crate) peak_bytes: usize,
    pub(crate) cumulative_alloc_bytes: u64,
    pub(crate) cumulative_dealloc_bytes: u64,
    pub(crate) alloc_count: u64,
    pub(crate) dealloc_count: u64,
    pub(crate) realloc_count: u64,
    pub(crate) bucket_counts: [u64; SIZE_BUCKET_COUNT],
    pub(crate) bucket_bytes: [u64; SIZE_BUCKET_COUNT],
}

/// Captures a consistent point-in-time snapshot of global allocator statistics.
pub(crate) fn snapshot_heap() -> HeapSnapshot {
    let mut bucket_counts = [0_u64; SIZE_BUCKET_COUNT];
    let mut bucket_bytes = [0_u64; SIZE_BUCKET_COUNT];
    for i in 0..SIZE_BUCKET_COUNT {
        if let (Some(dst_c), Some(src_c)) = (bucket_counts.get_mut(i), BUCKET_COUNTS.get(i)) {
            *dst_c = src_c.load(Ordering::Relaxed);
        }
        if let (Some(dst_b), Some(src_b)) = (bucket_bytes.get_mut(i), BUCKET_BYTES.get(i)) {
            *dst_b = src_b.load(Ordering::Relaxed);
        }
    }
    HeapSnapshot {
        live_bytes: LIVE_BYTES.load(Ordering::Relaxed),
        peak_bytes: PEAK_BYTES.load(Ordering::Relaxed),
        cumulative_alloc_bytes: CUM_ALLOC_BYTES.load(Ordering::Relaxed),
        cumulative_dealloc_bytes: CUM_DEALLOC_BYTES.load(Ordering::Relaxed),
        alloc_count: ALLOC_COUNT.load(Ordering::Relaxed),
        dealloc_count: DEALLOC_COUNT.load(Ordering::Relaxed),
        realloc_count: REALLOC_COUNT.load(Ordering::Relaxed),
        bucket_counts,
        bucket_bytes,
    }
}

/// Resets cumulative window counters, peak watermark, and size-class histograms without enabling
/// call-stack walking (used during the pure CPU `SIGPROF` window for zero allocation-profiler bias).
pub(crate) fn reset_heap_window() {
    SAMPLING_ENABLED.store(false, Ordering::SeqCst);
    let cur_live = LIVE_BYTES.load(Ordering::Relaxed);
    PEAK_BYTES.store(cur_live, Ordering::Relaxed);
    CUM_ALLOC_BYTES.store(0, Ordering::Relaxed);
    CUM_DEALLOC_BYTES.store(0, Ordering::Relaxed);
    ALLOC_COUNT.store(0, Ordering::Relaxed);
    DEALLOC_COUNT.store(0, Ordering::Relaxed);
    REALLOC_COUNT.store(0, Ordering::Relaxed);
    for slot in &BUCKET_COUNTS {
        slot.store(0, Ordering::Relaxed);
    }
    for slot in &BUCKET_BYTES {
        slot.store(0, Ordering::Relaxed);
    }
}

/// Resets the allocation call-stack ring buffer and begins sampling allocation call stacks.
pub(crate) fn start_mem_stack_sampling() {
    SAMPLING_ENABLED.store(false, Ordering::SeqCst);
    for entry in &MEM_RING {
        entry.ready.store(false, Ordering::Relaxed);
    }
    SAMPLE_SEQ.store(0, Ordering::Relaxed);
    RING_WRITE_IDX.store(0, Ordering::Relaxed);
    RING_DROPPED.store(0, Ordering::Relaxed);
    SAMPLING_ENABLED.store(true, Ordering::SeqCst);
}

/// Disables allocation stack sampling without allocating.
pub(crate) fn stop_mem_sampling() {
    SAMPLING_ENABLED.store(false, Ordering::SeqCst);
}

/// Extracts all captured `(weight_bytes, frames)` samples from the static ring buffer.
pub(crate) fn drain_mem_samples() -> (Vec<(u64, Vec<usize>)>, u64) {
    let written = RING_WRITE_IDX.load(Ordering::Acquire).min(MEM_RING_CAP);
    let dropped = RING_DROPPED.load(Ordering::Relaxed);
    let mut out = Vec::with_capacity(written);
    for slot in MEM_RING.iter().take(written) {
        if !slot.ready.load(Ordering::Acquire) {
            continue;
        }
        let depth = slot.depth.load(Ordering::Relaxed).min(MAX_FRAMES);
        let weight = slot.weight_bytes.load(Ordering::Relaxed);
        if depth == 0 || weight == 0 {
            continue;
        }
        let mut stack = Vec::with_capacity(depth);
        for frame in slot.frames.iter().take(depth) {
            stack.push(frame.load(Ordering::Relaxed));
        }
        out.push((weight, stack));
    }
    (out, dropped)
}
