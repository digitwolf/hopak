//! SHA-256 and SHA-384 over a sequence of byte strings, as the constructions of DESIGN.md section 13.1
//! use them.

use sha2::{Digest, Sha256, Sha384};

/// SHA-256 over the parts, one after another.
pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The first `N` bytes of SHA-256 over the parts, one after another.
pub(crate) fn sha256_prefix<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    const { assert!(N <= 32, "a SHA-256 digest has 32 bytes") };
    let mut prefix = [0_u8; N];
    for (to, from) in prefix.iter_mut().zip(sha256(parts)) {
        *to = from;
    }
    prefix
}

/// SHA-384 over the parts, one after another (`48` bytes).
pub(crate) fn sha384(parts: &[&[u8]]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The first `N` bytes of SHA-384 over the parts, one after another.
pub(crate) fn sha384_prefix<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    const { assert!(N <= 48, "a SHA-384 digest has 48 bytes") };
    let mut prefix = [0_u8; N];
    for (to, from) in prefix.iter_mut().zip(sha384(parts)) {
        *to = from;
    }
    prefix
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parts_are_hashed_as_one_message() {
        // FIPS 180-2, appendix B.1: SHA-256("abc").
        let abc = [
            0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23,
            0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD,
        ];
        assert_eq!(sha256(&[b"abc"]), abc);
        assert_eq!(sha256(&[b"a", b"", b"bc"]), abc);
        assert_eq!(sha256_prefix(&[b"ab", b"c"]), [0xBA, 0x78, 0x16, 0xBF, 0x8F]);
        assert_eq!(sha256_prefix::<32>(&[b"abc"]), abc);
    }
}
