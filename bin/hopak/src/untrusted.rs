//! Text that another process wrote, made safe to print (DESIGN.md sections 3.4 and 4.6).
//!
//! A coordinator's `Notice`, the agent's status and the errors they carry are free text. The coordinator is
//! trusted for availability alone (section 2.2), and its notices reach the agent's status too, so such text
//! is printed only after [`printable`] has escaped what a terminal or a reader of the output would act on:
//! a line end would start a line of its own, such as a forged `hpk1.` token line ahead of the real one, and
//! an escape sequence could move the cursor, rewrite a fingerprint shown above, or hide what follows.

use std::borrow::Cow;
use std::fmt::Write as _;

/// `text` with every control character and every Unicode character that reorders or splits a line written
/// as its Rust escape (`\n`, `\u{1b}`, `\u{202e}`); the rest as it is. The result holds no line end and no
/// escape sequence, and escaping it again changes nothing.
pub fn printable(text: &str) -> Cow<'_, str> {
    if !text.chars().any(escaped) {
        return Cow::Borrowed(text);
    }
    let mut shown = String::with_capacity(text.len().saturating_add(8));
    for c in text.chars() {
        if escaped(c) {
            // Writing to a `String` does not fail.
            let _infallible = write!(shown, "{}", c.escape_default());
        } else {
            shown.push(c);
        }
    }
    Cow::Owned(shown)
}

/// Whether `c` is escaped: a control character (C0, DEL, C1), a bidirectional formatting character, or a
/// line or paragraph separator.
fn escaped(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_ends_escape_sequences_and_reordering_are_written_as_escapes_and_the_rest_stays() {
        assert!(matches!(printable("no handshake yet"), Cow::Borrowed(_)));
        assert_eq!(printable("café \"quoted\" \\ ok"), "café \"quoted\" \\ ok");
        assert_eq!(
            printable("x\nhpk1.AAAA\r\x1b[8m\u{9B}2A\u{7F}"),
            "x\\nhpk1.AAAA\\r\\u{1b}[8m\\u{9b}2A\\u{7f}"
        );
        assert_eq!(
            printable("a\u{202E}b\u{2066}c\u{2028}d"),
            "a\\u{202e}b\\u{2066}c\\u{2028}d"
        );
        let once = printable("\x1b[3A\renrolment fingerprint: X\n").into_owned();
        assert!(!once.chars().any(escaped), "{once:?}");
        assert_eq!(printable(&once), once);
    }
}
