//! Fixed-point integer Shannon entropy and DNS label helpers for DGA and DNS-tunneling detection
//! (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §6.2).
//!
//! Zero floating-point arithmetic ensures 100% deterministic behavior across all CPU architectures and
//! deterministic simulator seeds.

/// Precomputed `round(100 * log2(i))` for `i in 0..=64` (DNS label length max is 63).
const LOG2_X100: [u32; 65] = [
    0, 0, 100, 158, 200, 232, 258, 281, 300, 317, 332, 346, 358, 370, 381, 391, 400, 409, 417, 425, 432, 439,
    446, 452, 458, 464, 470, 475, 481, 486, 491, 495, 500, 504, 509, 513, 517, 521, 525, 529, 532, 536, 539,
    543, 546, 549, 552, 555, 558, 561, 564, 567, 570, 573, 575, 578, 581, 583, 586, 588, 591, 593, 595, 598,
    600,
];

/// Minimum registrable label length considered as a DGA candidate (short labels naturally vary).
pub const MIN_DGA_LABEL_LEN: usize = 10;

/// Minimum fixed-point Shannon entropy (`3.20` bits/char = `320`) for flagging a DGA label.
pub const DGA_ENTROPY_THRESHOLD_X100: u32 = 320;

/// Computes `round(100 * H(label))` where `H` is Shannon entropy in bits/character over ASCII bytes.
///
/// Using `H = log2(N) - (1/N) * sum(c_i * log2(c_i))` with a fixed lookup table avoids all
/// floating-point ops.
pub fn label_entropy_x100(label: &str) -> u32 {
    let bytes = label.as_bytes();
    let n = bytes.len();
    if n <= 1 || n > 63 {
        return 0;
    }
    let mut counts = [0_u8; 128];
    for &b in bytes {
        let idx = usize::from(b.to_ascii_lowercase());
        if let Some(slot) = counts.get_mut(idx) {
            *slot = slot.saturating_add(1);
        }
    }
    let log2_n = LOG2_X100.get(n).copied().unwrap_or(0);
    let mut weighted_sum: u32 = 0;
    for &c in &counts {
        if c > 1 {
            let log2_c = LOG2_X100.get(usize::from(c)).copied().unwrap_or(0);
            weighted_sum = weighted_sum.saturating_add(u32::from(c).saturating_mul(log2_c));
        }
    }
    let n_u32 = u32::try_from(n).unwrap_or(1);
    let avg_c = weighted_sum / n_u32;
    log2_n.saturating_sub(avg_c)
}

/// Extracts the second-level (registrable) label from `qname` (e.g., `"evil"` from `"a.evil.com"`).
pub fn registrable_label(qname: &str) -> Option<&str> {
    let trimmed = qname.trim_end_matches('.');
    let mut parts = trimmed.rsplit('.');
    let _tld = parts.next()?;
    let sld = parts.next()?;
    if sld.is_empty() { None } else { Some(sld) }
}

/// Extracts the base domain (`sld.tld`) from `qname` (e.g., `"evil.com"` from `"sub.a.evil.com"`).
pub fn base_domain(qname: &str) -> Option<&str> {
    let trimmed = qname.trim_end_matches('.');
    let last_dot = trimmed.rfind('.')?;
    let before_last = trimmed.get(..last_dot)?;
    let start = match before_last.rfind('.') {
        Some(pos) => pos.saturating_add(1),
        None => 0,
    };
    trimmed.get(start..)
}

/// Returns `true` when `qname`'s registrable label looks algorithmically generated (DGA).
pub fn is_dga_candidate(qname: &str) -> bool {
    let Some(sld) = registrable_label(qname) else {
        return false;
    };
    if sld.len() < MIN_DGA_LABEL_LEN {
        return false;
    }
    label_entropy_x100(sld) >= DGA_ENTROPY_THRESHOLD_X100
}

/// Deterministic 64-bit FNV-1a hash used for bounded unique-subdomain sketches (no random `HashMap` seed).
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(0x0100_0000_01B3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_separates_normal_domains_from_dga_labels() {
        assert!(!is_dga_candidate("www.google.com"));
        assert!(!is_dga_candidate("mail.apple.com"));
        assert!(!is_dga_candidate("aaaaaaaaaaaa.example"));
        assert!(is_dga_candidate("x9k2m7q4v8p1z5w3.example"));
        assert_eq!(base_domain("a.b.tunnel.example.net."), Some("example.net"));
    }
}
