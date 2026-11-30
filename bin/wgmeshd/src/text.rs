//! Hex text, for the anchor file, `last-signed` and the status document. Ids and hashes print as upper-case
//! hex in `wgmesh-proto`; these helpers read and write the same.

use std::fmt::Write as _;

/// The upper-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(text, "{byte:02X}");
    }
    text
}

/// The bytes of a hex text, in either case, or `None` for a text of odd length or with another character.
pub fn parse_hex(text: &str) -> Option<Vec<u8>> {
    let digits = text.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = digits.as_chunks::<2>();
    pairs
        .iter()
        .map(|&[high, low]| Some((digit(high)? << 4) | digit(low)?))
        .collect()
}

/// The value of one hex digit.
const fn digit(symbol: u8) -> Option<u8> {
    match symbol {
        b'0'..=b'9' => Some(symbol - b'0'),
        b'a'..=b'f' => Some(symbol - b'a' + 10),
        b'A'..=b'F' => Some(symbol - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_reads_back_and_refuses_what_is_not_hex() {
        assert_eq!(hex(&[0x00, 0xAB, 0x0F]), "00AB0F");
        assert_eq!(parse_hex("00ab0F"), Some(vec![0x00, 0xAB, 0x0F]));
        assert_eq!(parse_hex(""), Some(Vec::new()));
        assert_eq!(parse_hex("0"), None);
        assert_eq!(parse_hex("0g"), None);
        assert_eq!(parse_hex("+1"), None);
    }
}
