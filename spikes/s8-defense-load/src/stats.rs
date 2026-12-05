//! Shared benchmark utilities: error type, deterministic address generators (RFC 2544, RFC 3849,
//! RFC 5737), percentile calculation, counting-allocator helpers, and inner IPv6 packet helpers.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;

/// Live heap bytes currently allocated through the counting global allocator.
pub(crate) static LIVE_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);
/// High-water peak heap bytes allocated through the counting global allocator.
pub(crate) static PEAK_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Returns current live heap bytes tracked by the counting allocator.
pub(crate) fn live_heap_bytes() -> usize {
    LIVE_HEAP_BYTES.load(Ordering::Relaxed)
}

/// Resets peak heap tracking to the current live heap level and returns that baseline.
pub(crate) fn reset_heap_peak() -> usize {
    let cur = live_heap_bytes();
    PEAK_HEAP_BYTES.store(cur, Ordering::Relaxed);
    cur
}

/// Returns peak heap bytes observed since the last [`reset_heap_peak`].
pub(crate) fn peak_heap_bytes() -> usize {
    PEAK_HEAP_BYTES.load(Ordering::Relaxed)
}

/// Converts a byte count to kibibytes (`f64`).
pub(crate) fn bytes_to_kib(bytes: usize) -> f64 {
    (bytes as f64) / 1024.0
}

/// Reads process `VmRSS` in KiB from `/proc/self/status` on Linux, returning `None` if unavailable.
pub(crate) fn read_process_rss_kib() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let token = rest.split_whitespace().next()?;
            return token.parse::<u64>().ok();
        }
    }
    None
}

/// Compact error type returned by every benchmark routine (zero panics).
#[derive(Debug)]
pub(crate) struct BenchError {
    context: &'static str,
    detail: String,
}

impl BenchError {
    /// Creates an error with a static context label and formatted detail string.
    pub(crate) fn new(context: &'static str, detail: impl fmt::Display) -> Self {
        Self {
            context,
            detail: detail.to_string(),
        }
    }
}

impl fmt::Display for BenchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.context, self.detail)
    }
}

impl std::error::Error for BenchError {}

/// Convenience result alias for benchmark stages.
pub(crate) type BenchResult<T> = Result<T, BenchError>;

/// Deterministic `SplitMix64` PRNG for repeatable, zero-dependency address and payload generation.
#[derive(Debug, Clone)]
pub(crate) struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Creates a deterministic PRNG from `seed`.
    pub(crate) const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Generates the next pseudo-random `u64`.
    pub(crate) const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Generates a deterministic non-allowlisted IPv4 address inside RFC 2544 `198.18.0.0/15`
    /// (`131,072` benchmark addresses reserved by IANA; zero personal data).
    pub(crate) fn bench_v4(index: u32) -> Ipv4Addr {
        // Permute `index` across the 17-bit host space (`0..131_072`) while staying bijective for
        // `index < 131_072` so 100,000 sprayed sources are strictly distinct.
        let scrambled = index.wrapping_mul(2_654_435_761) ^ (index >> 9);
        let offset = scrambled & 0x0001_FFFF;
        let b1 = 18_u8.saturating_add(u8::try_from((offset >> 16) & 1).unwrap_or(0));
        let b2 = u8::try_from((offset >> 8) & 0xFF).unwrap_or(0);
        let b3 = u8::try_from(offset & 0xFF).unwrap_or(1);
        Ipv4Addr::new(198, b1, b2, b3)
    }

    /// Generates a deterministic IPv6 address inside RFC 3849 `2001:db8::/32`.
    pub(crate) fn next_doc_v6(&mut self, subnet: u16) -> Ipv6Addr {
        let host = self.next_u64();
        let seg4 = u16::try_from((host >> 48) & 0xFFFF).unwrap_or(0);
        let seg5 = u16::try_from((host >> 32) & 0xFFFF).unwrap_or(0);
        let seg6 = u16::try_from((host >> 16) & 0xFFFF).unwrap_or(0);
        let seg7 = u16::try_from(host & 0xFFFF).unwrap_or(1).max(1);
        Ipv6Addr::new(0x2001, 0x0DB8, 0xCAFE, subnet, seg4, seg5, seg6, seg7)
    }
}

/// Maps a local loopback test IP (`127.0.0.1` peer, `127.0.0.2..254` attackers) into RFC 5737
/// documentation addresses (`203.0.113.10` peer, `198.51.100.x` attackers) so Ring-1 `UdpDefense`
/// exercises non-loopback production scoring and allowlist rules during sandboxed loopback tests.
pub(crate) fn loopback_to_doc_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            if a == 127 && b == 0 && c == 0 {
                if d == 1 {
                    return IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
                }
                return IpAddr::V4(Ipv4Addr::new(198, 51, 100, d));
            }
            IpAddr::V4(v4)
        }
        IpAddr::V6(v6) => IpAddr::V6(v6),
    }
}

/// Inverse mapping of [`loopback_to_doc_ip`] for pushing `UdpDefense` ban actions onto the local
/// `FastDropCache` during sandboxed loopback tests.
pub(crate) fn doc_to_loopback_ip(ip: Ipv4Addr) -> Ipv4Addr {
    let [a, b, c, d] = ip.octets();
    if a == 198 && b == 51 && c == 100 {
        return Ipv4Addr::new(127, 0, 0, d);
    }
    if a == 203 && b == 0 && c == 113 && d == 10 {
        return Ipv4Addr::LOCALHOST;
    }
    ip
}

/// Computes the `pct`-th percentile (`0..=100`) of `samples` without panicking on empty slices.
pub(crate) fn percentile_u64(samples: &mut [u64], pct: usize) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    samples.sort_unstable();
    let idx = samples.len().saturating_sub(1).saturating_mul(pct.min(100)) / 100;
    samples.get(idx).copied().unwrap_or(0)
}

/// Builds a minimal valid inner IPv6 test datagram carrying an 8-byte sequence number at offset 40.
pub(crate) fn make_inner_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, seq: u64, total_len: usize) -> Bytes {
    let total = total_len.max(48);
    let payload_len = total.saturating_sub(40);
    let payload_len_u16 = u16::try_from(payload_len).unwrap_or(u16::MAX);
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&payload_len_u16.to_be_bytes());
    pkt.push(59);
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&seq.to_be_bytes());
    if payload_len > 8 {
        pkt.resize(40_usize.saturating_add(payload_len), 0xA5);
    }
    Bytes::from(pkt)
}

/// Extracts the 8-byte big-endian sequence number written by [`make_inner_ipv6_packet`].
pub(crate) fn packet_seq(packet: &[u8]) -> Option<u64> {
    let slice = packet.get(40..48)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}
