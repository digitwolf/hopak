//! SHA-256, where an identifier is defined as the start of a hash: the key id (DESIGN.md section 2.3) and
//! the global id of the ULA prefix (section 7.1).

use sha2::{Digest, Sha256};

/// The first `N` bytes of SHA-256 over the parts, one after another.
pub(crate) fn sha256_prefix<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    const { assert!(N <= 32, "a SHA-256 digest has 32 bytes") };
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let mut prefix = [0_u8; N];
    for (to, from) in prefix.iter_mut().zip(hasher.finalize()) {
        *to = from;
    }
    prefix
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_prefix_is_the_start_of_the_fips_180_test_digest() {
        // SHA-256("abc") = BA7816BF 8F01CFEA 414140DE 5DAE2223 B00361A3 96177A9C B410FF61 F20015AD.
        assert_eq!(
            sha256_prefix(&[b"abc"]),
            [0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA]
        );
        assert_eq!(sha256_prefix(&[b"a", b"", b"bc"]), [0xBA, 0x78, 0x16, 0xBF, 0x8F]);
    }
}
