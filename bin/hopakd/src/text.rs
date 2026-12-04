//! Text helpers: hex, for the anchor file, `last-signed` and the status document (ids and hashes print as
//! upper-case hex in `hopak-proto`; these helpers read and write the same), and the form in which the
//! agent keeps a text a peer sent, to show it in `status` and in its logs.

use std::fmt::Write as _;

/// The longest text from a peer that the agent keeps to show, in bytes: a coordinator's `Notice` may be as
/// long as a control frame, 256 KiB, and `status`, one local frame, holds two copies of it.
pub(crate) const MAX_SHOWN: usize = 256;
/// What ends a text that was cut short.
const CUT: char = '\u{2026}';

/// The upper-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _infallible = write!(text, "{byte:02X}");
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

/// A text a peer sent, as the agent keeps it to show: every control character replaced by U+FFFD, and cut at
/// a character boundary to at most [`MAX_SHOWN`] bytes, the last of them an ellipsis when it was cut.
pub(crate) fn shown(text: &str) -> String {
    let budget = MAX_SHOWN.saturating_sub(CUT.len_utf8());
    let mut kept = String::with_capacity(text.len().min(MAX_SHOWN));
    let mut cut_at = None;
    for symbol in text.chars() {
        let symbol = if symbol.is_control() {
            char::REPLACEMENT_CHARACTER
        } else {
            symbol
        };
        let len = kept.len().saturating_add(symbol.len_utf8());
        if len > MAX_SHOWN {
            if let Some(at) = cut_at {
                kept.truncate(at);
            }
            kept.push(CUT);
            return kept;
        }
        if len > budget && cut_at.is_none() {
            cut_at = Some(kept.len());
        }
        kept.push(symbol);
    }
    kept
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

    #[test]
    fn a_shown_text_is_cleaned_and_cut_at_a_character_boundary() {
        assert_eq!(shown("invite 5 was redeemed"), "invite 5 was redeemed");
        assert_eq!(shown("a\u{7}b\nc"), "a\u{FFFD}b\u{FFFD}c");
        let exact = "x".repeat(MAX_SHOWN);
        assert_eq!(shown(&exact), exact, "a text that fits is kept whole");
        let long = "\u{e9}".repeat(MAX_SHOWN);
        let kept = shown(&long);
        assert!(kept.len() <= MAX_SHOWN, "{}", kept.len());
        assert!(kept.ends_with(CUT), "{kept}");
        assert!(
            kept.trim_end_matches(CUT)
                .chars()
                .all(|symbol| symbol == '\u{e9}')
        );
        let controls = shown(&"\u{7}".repeat(200_000));
        assert!(controls.len() <= MAX_SHOWN, "{}", controls.len());
        assert!(controls.ends_with(CUT));
    }
}
