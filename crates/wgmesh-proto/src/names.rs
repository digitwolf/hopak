//! The names a roster signs: node names, tags and DNS names (DESIGN.md sections 7.4, 8.1 and 13.2).
//!
//! Each has one spelling. A node name and a tag are one DNS label as RFC 1123 writes a host name, in lower
//! case: 1 to 63 letters, digits and hyphens, with no hyphen at either end. A node name is therefore the
//! first label of the node's DNS name as it stands, two names that differ only in case cannot exist, and
//! neither a name nor a tag can be taken for a policy selector such as `*`, `tag:x` or `kind:node`. A DNS
//! name is such labels joined by dots.

use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

use crate::error::SyntaxError;

/// The longest DNS label, in characters (RFC 1035).
const MAX_LABEL_LEN: usize = 63;

/// Checks one label: 1 to 63 lower-case letters, digits and hyphens, with no hyphen at either end.
///
/// `offset` is where the label starts in the text it is part of, so that an error points into that text.
fn check_label(label: &str, offset: usize) -> Result<(), SyntaxError> {
    if label.is_empty() {
        return Err(SyntaxError::EmptyLabel);
    }
    let allowed = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    if let Some(index) = label.bytes().position(|byte| !allowed(byte)) {
        return Err(SyntaxError::Character {
            index: offset.saturating_add(index),
        });
    }
    // Every byte is ASCII from here on, so the length in bytes is the length in characters.
    if label.len() > MAX_LABEL_LEN {
        return Err(SyntaxError::TooLong {
            len: label.len(),
            max: MAX_LABEL_LEN,
        });
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(SyntaxError::Hyphen);
    }
    Ok(())
}

/// Checks a text that must be exactly one label.
fn check_single_label(text: &str) -> Result<(), SyntaxError> {
    if text.is_empty() {
        return Err(SyntaxError::Empty);
    }
    check_label(text, 0)
}

/// Checks a DNS name: labels joined by single dots, at most 253 characters, and a last label that does not
/// start with a digit.
fn check_dns_name(text: &str) -> Result<(), SyntaxError> {
    if text.is_empty() {
        return Err(SyntaxError::Empty);
    }
    let mut offset = 0_usize;
    let mut last = "";
    for label in text.split('.') {
        check_label(label, offset)?;
        offset = offset.saturating_add(label.len()).saturating_add(1);
        last = label;
    }
    if text.len() > DnsName::MAX_LEN {
        return Err(SyntaxError::TooLong {
            len: text.len(),
            max: DnsName::MAX_LEN,
        });
    }
    // Every spelling of an IPv4 address that a resolver accepts, the octal and hexadecimal ones included,
    // ends in a part that starts with a digit. A name never does, so the two cannot be confused.
    if last.starts_with(|first: char| first.is_ascii_digit()) {
        return Err(SyntaxError::NumericLabel);
    }
    Ok(())
}

/// Defines a text newtype with a private field whose only constructors check the syntax.
macro_rules! checked_text {
    ($(#[$doc:meta])* $name:ident, $max:expr, $check:path) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// The longest value, in characters.
            pub const MAX_LEN: usize = $max;

            /// The text.
            #[inline]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = SyntaxError;

            fn from_str(text: &str) -> Result<Self, SyntaxError> {
                $check(text).map(|()| Self(text.to_owned()))
            }
        }

        impl TryFrom<String> for $name {
            type Error = SyntaxError;

            /// Converts from the wire form, a `string`, without copying it.
            fn try_from(wire: String) -> Result<Self, SyntaxError> {
                $check(&wire).map(|()| Self(wire))
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl Borrow<str> for $name {
            fn borrow(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

checked_text! {
    /// The name of a member, a spoke or an invite: one DNS label in lower case, such as `box2` or
    /// `phone-stock` (DESIGN.md section 13.2).
    ///
    /// It is the first label of the node's DNS name (section 7.4) and the selector that names the node in
    /// the policy text (section 8.1). A roster holds each name once.
    NodeName, MAX_LABEL_LEN, check_single_label
}

checked_text! {
    /// A tag of a roster entry, which the policy selector `tag:x` matches (DESIGN.md section 8.1). It has
    /// the syntax of a [`NodeName`] and is a type of its own so that neither is passed for the other.
    Tag, MAX_LABEL_LEN, check_single_label
}

checked_text! {
    /// A DNS name in the one spelling a signed object may hold: lower-case labels joined by dots, no dot at
    /// either end, 253 characters at most, and a last label that does not start with a digit (DESIGN.md
    /// section 13.2).
    ///
    /// It is the DNS suffix of a mesh (section 7.4) or the host of an [`Endpoint`](crate::Endpoint).
    DnsName, 253, check_dns_name
}

impl DnsName {
    /// The labels, first to last.
    pub fn labels(&self) -> impl Iterator<Item = &str> {
        self.0.split('.')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_error_points_into_the_whole_text() {
        // The second label starts at offset 4, and its third byte is the fault.
        assert_eq!(check_label("ab_c", 4), Err(SyntaxError::Character { index: 6 }));
        assert_eq!(
            "box.ab_c.internal".parse::<DnsName>(),
            Err(SyntaxError::Character { index: 6 })
        );
    }

    #[test]
    fn a_character_outside_ascii_is_reported_at_its_first_byte() {
        assert_eq!(check_label("bé", 0), Err(SyntaxError::Character { index: 1 }));
        // Upper case is another spelling of the same DNS name, so it is not accepted.
        assert_eq!(check_label("Box", 0), Err(SyntaxError::Character { index: 0 }));
    }
}
