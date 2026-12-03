//! Text encodings of byte strings: hex for ids and hashes, and base64 (RFC 4648) in its two uses, the
//! unpadded URL-safe alphabet of the join token (DESIGN.md section 3.3) and the padded standard alphabet in
//! which WireGuard tools print keys.
//!
//! The base64 code is the crate's own, about a hundred lines, because the design's dependency list (section
//! 12.3) holds no base64 crate. Decoding is canonical: one byte string has exactly one accepted text.

use std::fmt;

/// Which characters stand for the sextets 62 and 63.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alphabet {
    /// `+` and `/`, as WireGuard tools print keys.
    Standard,
    /// `-` and `_`, as the join token uses them.
    UrlSafe,
}

/// Why a text is not canonical unpadded base64url.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Base64Error {
    /// The byte at `index` is outside the alphabet; `=` padding is outside it too.
    Symbol {
        /// The offset of the byte in the text.
        index: usize,
    },
    /// The text ends in a single symbol, which holds less than one byte.
    Length,
    /// The last symbol has bits set that belong to no byte.
    TrailingBits,
}

/// Writes `bytes` as upper-case hex.
pub(crate) fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(f, "{byte:02X}"))
}

/// Writes `bytes` as padded standard base64, the form in which `wg` prints a key.
pub(crate) fn write_base64(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    symbols(bytes, Alphabet::Standard).try_for_each(|symbol| write!(f, "{symbol}"))?;
    let padding = match bytes.len() % 3 {
        1 => "==",
        2 => "=",
        _ => "",
    };
    f.write_str(padding)
}

/// Appends the padded standard base64 of a 32-byte WireGuard key to `out`, as `wg` and the stock app write
/// it: 44 characters, the last of them `=`.
///
/// It takes the bytes of a public key as readily as those of a private key or a preshared key, for the
/// configuration text of a stock spoke (DESIGN.md section 9.1). For a secret, `out` should be a buffer that
/// wipes itself.
pub fn write_wg_key(key: &[u8; 32], out: &mut String) {
    out.extend(symbols(key, Alphabet::Standard));
    out.push('=');
}

/// Reads the 32 bytes of a WireGuard key from its padded standard base64, the text [`write_wg_key`]
/// writes. Only that one spelling is taken: 43 symbols of the standard alphabet and `=`, with no spare bits
/// set in the last symbol.
pub(crate) fn read_wg_key(text: &str) -> Option<[u8; 32]> {
    let (symbols, padding) = text.as_bytes().split_at_checked(43)?;
    if padding != b"=" {
        return None;
    }
    // The URL-safe decoder takes the same groups; map the two symbols in which the alphabets differ, and
    // refuse the URL-safe ones, which `wg` never writes.
    let mut url = Vec::with_capacity(43);
    for &symbol in symbols {
        url.push(match symbol {
            b'+' => b'-',
            b'/' => b'_',
            b'-' | b'_' => return None,
            other => other,
        });
    }
    let mut bytes = Vec::with_capacity(32);
    decode_base64url(&url, &mut bytes).ok()?;
    bytes.try_into().ok()
}

/// The length of the unpadded base64 text of `len` bytes, or `None` if it does not fit a `usize`.
pub(crate) const fn base64url_len(len: usize) -> Option<usize> {
    let tail = match len % 3 {
        1 => 2,
        2 => 3,
        _ => 0,
    };
    match (len / 3).checked_mul(4) {
        Some(whole) => whole.checked_add(tail),
        None => None,
    }
}

/// Appends the unpadded base64url text of `bytes` to `out`.
pub(crate) fn encode_base64url(bytes: &[u8], out: &mut String) {
    out.extend(symbols(bytes, Alphabet::UrlSafe));
}

/// Appends the bytes that the unpadded base64url `text` stands for to `out`.
///
/// On an error `out` may hold the bytes decoded before the fault.
pub(crate) fn decode_base64url(text: &[u8], out: &mut Vec<u8>) -> Result<(), Base64Error> {
    for (group, chunk) in text.chunks(4).enumerate() {
        let mut sextets = [0_u8; 4];
        for ((offset, &symbol), slot) in chunk.iter().enumerate().zip(&mut sextets) {
            let index = group.saturating_mul(4).saturating_add(offset);
            *slot = sextet(symbol).ok_or(Base64Error::Symbol { index })?;
        }
        let [a, b, c, d] = sextets;
        let bytes = [(a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d];
        // A last group of two or three symbols holds one or two bytes, and bits to spare.
        let (count, spare_bits) = match chunk.len() {
            4 => (3, 0),
            3 => (2, c & 0x03),
            2 => (1, b & 0x0F),
            _ => return Err(Base64Error::Length),
        };
        if spare_bits != 0 {
            return Err(Base64Error::TrailingBits);
        }
        out.extend(bytes.into_iter().take(count));
    }
    Ok(())
}

/// The base64 symbols of `bytes`, without padding.
fn symbols(bytes: &[u8], alphabet: Alphabet) -> impl Iterator<Item = char> + '_ {
    bytes.chunks(3).flat_map(move |chunk| {
        let (sextets, count) = match *chunk {
            [a] => ([a >> 2, (a & 0x03) << 4, 0, 0], 2),
            [a, b] => ([a >> 2, ((a & 0x03) << 4) | (b >> 4), (b & 0x0F) << 2, 0], 3),
            [a, b, c] => (
                [
                    a >> 2,
                    ((a & 0x03) << 4) | (b >> 4),
                    ((b & 0x0F) << 2) | (c >> 6),
                    c & 0x3F,
                ],
                4,
            ),
            // `chunks(3)` yields one to three bytes.
            _ => ([0; 4], 0),
        };
        sextets
            .into_iter()
            .take(count)
            .map(move |sextet| symbol(sextet, alphabet))
    })
}

/// The character that stands for a sextet, a number below 64.
const fn symbol(sextet: u8, alphabet: Alphabet) -> char {
    let ascii = match sextet {
        0..=25 => b'A' + sextet,
        26..=51 => b'a' + (sextet - 26),
        52..=61 => b'0' + (sextet - 52),
        62 => match alphabet {
            Alphabet::Standard => b'+',
            Alphabet::UrlSafe => b'-',
        },
        _ => match alphabet {
            Alphabet::Standard => b'/',
            Alphabet::UrlSafe => b'_',
        },
    };
    ascii as char
}

/// The sextet a base64url symbol stands for, or `None` for a byte outside the alphabet.
const fn sextet(symbol: u8) -> Option<u8> {
    match symbol {
        b'A'..=b'Z' => Some(symbol - b'A'),
        b'a'..=b'z' => Some(symbol - b'a' + 26),
        b'0'..=b'9' => Some(symbol - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::fmt;

    use proptest::prelude::*;

    use super::*;

    /// Renders bytes through one of the two writers.
    struct Shown<'a>(&'a [u8], fn(&mut fmt::Formatter<'_>, &[u8]) -> fmt::Result);

    impl fmt::Display for Shown<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            (self.1)(f, self.0)
        }
    }

    fn url(bytes: &[u8]) -> String {
        let mut out = String::new();
        encode_base64url(bytes, &mut out);
        out
    }

    fn bytes_of(text: &str) -> Result<Vec<u8>, Base64Error> {
        let mut out = Vec::new();
        decode_base64url(text.as_bytes(), &mut out).map(|()| out)
    }

    /// RFC 4648 section 10, with the padding removed for the URL-safe form.
    const RFC_4648: [(&str, &str, &str); 7] = [
        ("", "", ""),
        ("f", "Zg==", "Zg"),
        ("fo", "Zm8=", "Zm8"),
        ("foo", "Zm9v", "Zm9v"),
        ("foob", "Zm9vYg==", "Zm9vYg"),
        ("fooba", "Zm9vYmE=", "Zm9vYmE"),
        ("foobar", "Zm9vYmFy", "Zm9vYmFy"),
    ];

    #[test]
    fn the_rfc_4648_vectors_encode_and_decode() {
        for (plain, padded, unpadded) in RFC_4648 {
            assert_eq!(Shown(plain.as_bytes(), write_base64).to_string(), padded);
            assert_eq!(url(plain.as_bytes()), unpadded);
            assert_eq!(bytes_of(unpadded).as_deref(), Ok(plain.as_bytes()));
            assert_eq!(base64url_len(plain.len()), Some(unpadded.len()));
        }
    }

    #[test]
    fn a_wireguard_key_reads_back_from_the_text_wg_writes() {
        // The base64 of 32 bytes 0x00 to 0x1F, from Python's base64.b64encode(bytes(range(32))).
        let key: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let mut text = String::new();
        write_wg_key(&key, &mut text);
        assert_eq!(text, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
        assert_eq!(read_wg_key(&text), Some(key));
        let ff = "//////////////////////////////////////////8=";
        assert_eq!(read_wg_key(ff), Some([0xFF; 32]));
        for bad in [
            "",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8==",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=",
            "__________________________________________8=",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8 ",
        ] {
            assert_eq!(read_wg_key(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_two_alphabets_differ_in_the_last_two_symbols() {
        // 0xFB 0xFF holds the sextets 62, 63 and 60: the bytes for which the alphabets differ.
        assert_eq!(Shown(&[0xFB, 0xFF], write_base64).to_string(), "+/8=");
        assert_eq!(url(&[0xFB, 0xFF]), "-_8");
        assert_eq!(bytes_of("-_8"), Ok(vec![0xFB, 0xFF]));
        assert_eq!(bytes_of("+/8"), Err(Base64Error::Symbol { index: 0 }));
    }

    #[test]
    fn hex_is_upper_case_with_two_digits_per_byte() {
        assert_eq!(Shown(&[0x00, 0x0A, 0xFF], write_hex).to_string(), "000AFF");
    }

    #[test]
    fn padding_whitespace_and_stray_bytes_are_rejected_with_their_offset() {
        assert_eq!(bytes_of("Zg=="), Err(Base64Error::Symbol { index: 2 }));
        assert_eq!(bytes_of("Zm9v Zg"), Err(Base64Error::Symbol { index: 4 }));
        assert_eq!(bytes_of("Zm9vYg\n"), Err(Base64Error::Symbol { index: 6 }));
        assert_eq!(bytes_of("Zm9vé"), Err(Base64Error::Symbol { index: 4 }));
    }

    #[test]
    fn a_text_that_no_encoder_produces_is_rejected() {
        // One symbol holds six bits, less than a byte.
        assert_eq!(bytes_of("Z"), Err(Base64Error::Length));
        assert_eq!(bytes_of("Zm9vZ"), Err(Base64Error::Length));
        // "Zh" and "Zm9" decode like "Zg" and "Zm8" in a lax decoder; their spare bits are not zero.
        assert_eq!(bytes_of("Zh"), Err(Base64Error::TrailingBits));
        assert_eq!(bytes_of("Zm9"), Err(Base64Error::TrailingBits));
    }

    proptest! {
        #[test]
        fn decoding_an_encoding_gives_the_bytes_back(
            bytes in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            let text = url(&bytes);
            prop_assert_eq!(Some(text.len()), base64url_len(bytes.len()));
            prop_assert_eq!(bytes_of(&text), Ok(bytes));
        }

        #[test]
        fn a_text_that_decodes_is_the_one_its_bytes_encode_to(text in "[A-Za-z0-9_-]{0,64}") {
            if let Ok(bytes) = bytes_of(&text) {
                prop_assert_eq!(url(&bytes), text);
            }
        }

        #[test]
        fn any_bytes_decode_or_fail_without_a_panic(text in proptest::collection::vec(any::<u8>(), 0..200)) {
            let mut out = Vec::new();
            let result = decode_base64url(&text, &mut out);
            prop_assert!(out.len() <= text.len());
            if let Err(Base64Error::Symbol { index }) = result {
                prop_assert!(index < text.len());
            }
        }
    }
}
