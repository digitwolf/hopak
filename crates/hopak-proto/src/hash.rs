//! SHA-256 and SHA-384 helpers where an identifier or commitment is defined as a hash: the key id
//! (DESIGN.md section 2.3), the global id of the ULA prefix (section 7.1), and the `hpk2.` authority key
//! commitment (section 3.3, row 171).

use sha2::{Digest, Sha256, Sha384};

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

/// Full 48-byte SHA-384 digest over `parts`, concatenated in order.
pub(crate) fn sha384(parts: &[&[u8]]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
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
