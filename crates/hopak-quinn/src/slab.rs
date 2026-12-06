//! Bounded zero-dependency reusable [`BytesMut`] slab allocator for hot packet paths.
//!
//! Eliminates steady-state heap allocations on TUN reads and GSO segmentation by slicing frozen
//! [`Bytes`] packets from a small ring of pre-sized slabs and reclaiming each slab in-place via
//! [`BytesMut::try_reclaim`] once its downstream slices drop. Peak memory is strictly bounded to
//! `max_slabs * slab_bytes`.

use bytes::{Bytes, BytesMut};

/// Default per-slab capacity (`256 KiB` on Linux/servers amortizing ~180 MTU-sized packets; `64 KiB`
/// on Apple mobile extensions to respect the 50 MiB `NEPacketTunnelProvider` memory budget).
#[cfg(not(any(target_os = "ios", target_os = "macos")))]
pub(crate) const DEFAULT_SLAB_BYTES: usize = 256 * 1024;
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub(crate) const DEFAULT_SLAB_BYTES: usize = 64 * 1024;

/// Maximum slabs retained concurrently in a [`BytesSlabPool`] (`<= 1 MiB` on servers, `<= 256 KiB`
/// on Apple mobile).
pub(crate) const DEFAULT_MAX_SLABS: usize = 4;

/// Bounded ring of reusable [`BytesMut`] slabs backing zero-copy frozen [`Bytes`] packets.
#[derive(Debug)]
pub(crate) struct BytesSlabPool {
    slabs: Vec<BytesMut>,
    active: usize,
    slab_bytes: usize,
    max_slabs: usize,
    alloc_count: u64,
    fallback_count: u64,
}

impl BytesSlabPool {
    /// Creates a bounded slab pool with at most `max_slabs` slabs of at least `slab_bytes` each.
    pub(crate) fn new(slab_bytes: usize, max_slabs: usize) -> Self {
        let slab_bytes = slab_bytes.max(1);
        let max_slabs = max_slabs.max(1);
        let mut slabs = Vec::with_capacity(max_slabs);
        slabs.push(BytesMut::with_capacity(slab_bytes));
        Self {
            slabs,
            active: 0,
            slab_bytes,
            max_slabs,
            alloc_count: 1,
            fallback_count: 0,
        }
    }

    /// Creates a pool tuned for TUN ingress/egress packet framing on the current platform.
    pub(crate) fn for_tun() -> Self {
        Self::new(DEFAULT_SLAB_BYTES, DEFAULT_MAX_SLABS)
    }

    /// Copies `data` into the active reusable slab and returns an immutable [`Bytes`] slice.
    ///
    /// Falls back to an exact-sized [`Bytes::copy_from_slice`] when all `max_slabs` slabs are
    /// pinned (`CRYPTO-15`), avoiding `256 KiB` slab-per-packet heap blowup.
    pub(crate) fn copy_slice(&mut self, data: &[u8]) -> Bytes {
        if data.is_empty() {
            return Bytes::new();
        }
        let Some(idx) = self.acquire_slab_index(data.len()) else {
            self.fallback_count = self.fallback_count.saturating_add(1);
            return Bytes::copy_from_slice(data);
        };
        let Some(slab) = self.slabs.get_mut(idx) else {
            self.fallback_count = self.fallback_count.saturating_add(1);
            return Bytes::copy_from_slice(data);
        };
        slab.clear();
        slab.extend_from_slice(data);
        slab.split().freeze()
    }

    /// Reserves at least `needed` bytes in a reusable slab, invokes `build` to populate and patch
    /// the packet in-place without an intermediate `Vec`, and returns the frozen [`Bytes`].
    ///
    /// Falls back to an exact-sized [`BytesMut::with_capacity`] when all `max_slabs` slabs are
    /// pinned (`CRYPTO-15`).
    pub(crate) fn alloc_and_patch(&mut self, needed: usize, build: impl FnOnce(&mut BytesMut)) -> Bytes {
        if needed == 0 {
            return Bytes::new();
        }
        if let Some(idx) = self.acquire_slab_index(needed)
            && let Some(slab) = self.slabs.get_mut(idx)
        {
            slab.clear();
            build(slab);
            return slab.split().freeze();
        }
        self.fallback_count = self.fallback_count.saturating_add(1);
        let mut fallback = BytesMut::with_capacity(needed);
        build(&mut fallback);
        fallback.freeze()
    }

    fn acquire_slab_index(&mut self, needed: usize) -> Option<usize> {
        let reclaim_target = self.slab_bytes.max(needed);
        if let Some(active_slab) = self.slabs.get_mut(self.active) {
            if active_slab.capacity() >= needed {
                return Some(self.active);
            }
            if active_slab.is_empty() && active_slab.try_reclaim(reclaim_target) {
                return Some(self.active);
            }
        }

        let len = self.slabs.len();
        for offset in 1..len {
            let idx = (self.active + offset) % len;
            if let Some(slab) = self.slabs.get_mut(idx)
                && (slab.capacity() >= needed || (slab.is_empty() && slab.try_reclaim(reclaim_target)))
            {
                self.active = idx;
                return Some(idx);
            }
        }

        if len < self.max_slabs {
            self.slabs.push(BytesMut::with_capacity(reclaim_target));
            self.alloc_count = self.alloc_count.saturating_add(1);
            self.active = len;
            return Some(self.active);
        }

        // All `max_slabs` slabs are saturated with pinned downstream slices; return `None` so
        // callers fall back to an exact-sized per-packet allocation instead of allocating fresh
        // full-sized slabs (CRYPTO-15).
        None
    }

    #[cfg(test)]
    fn alloc_count(&self) -> u64 {
        self.alloc_count
    }

    #[cfg(test)]
    fn fallback_count(&self) -> u64 {
        self.fallback_count
    }

    #[cfg(test)]
    fn slab_count(&self) -> usize {
        self.slabs.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slab_pool_reclaims_without_allocating_when_slices_drop() {
        let mut pool = BytesSlabPool::new(4096, 4);
        let payload = [0x5A_u8; 1024];

        // Steady-state: each packet is processed and dropped before the slab wraps.
        for _ in 0..200 {
            let pkt = pool.copy_slice(&payload);
            assert_eq!(pkt.as_ref(), payload.as_slice());
        }
        assert_eq!(pool.slab_count(), 1, "single slab must be reclaimed in place");
        assert_eq!(
            pool.alloc_count(),
            1,
            "zero extra heap allocations in steady state"
        );
    }

    #[test]
    fn slab_pool_falls_back_to_exact_bytes_on_saturation_without_replacing_slabs() {
        let mut pool = BytesSlabPool::new(2048, 3);
        let payload = [0xAB_u8; 1024];
        let mut pinned = Vec::new();
        for _ in 0..12 {
            pinned.push(pool.copy_slice(&payload));
        }
        assert_eq!(pool.slab_count(), 3, "pool must never retain more than max_slabs");
        assert_eq!(
            pool.alloc_count(),
            3,
            "saturated pool must not allocate replacement slabs"
        );
        assert_eq!(
            pool.fallback_count(),
            6,
            "packets beyond 3 slabs x 2 packets must use exact-sized Bytes fallback"
        );

        // Once pinned packets drop, subsequent steady-state writes recycle existing slabs cleanly.
        pinned.clear();
        let allocs_before = pool.alloc_count();
        let fallbacks_before = pool.fallback_count();
        for _ in 0..100 {
            let pkt = pool.copy_slice(&payload);
            assert_eq!(pkt.len(), payload.len());
        }
        assert_eq!(pool.alloc_count(), allocs_before);
        assert_eq!(pool.fallback_count(), fallbacks_before);
    }

    #[test]
    fn alloc_and_patch_mutates_in_place_and_freezes() {
        let mut pool = BytesSlabPool::new(4096, 2);
        let pkt = pool.alloc_and_patch(8, |buf| {
            buf.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
            if let Some(byte) = buf.get_mut(2) {
                *byte = 0xFF;
            }
        });
        assert_eq!(pkt.as_ref(), &[1, 2, 0xFF, 4, 5, 6, 7, 8]);
    }
}
