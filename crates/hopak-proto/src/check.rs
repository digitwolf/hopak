//! What the validators of the signed objects share: the checks of single fields, each of which fails with
//! the entry it was run for and the rule that was broken, and the payload bytes an object keeps.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;

use crate::codes::SignedKind;
use crate::endpoint::{self, Endpoint, MAX_ENDPOINTS};
use crate::error::{Entry, Rule, SyntaxError, ValidationError, ValueError};
use crate::ids::WallTime;
use crate::names::Tag;

/// The payload bytes an object was validated from, exactly as they arrived. They are what was signed, so
/// they are what is hashed, stored and forwarded (DESIGN.md section 3.2). `Debug` shows their number only.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Kept(Vec<u8>);

impl Kept {
    /// Keeps the bytes.
    pub(crate) fn new(payload: Vec<u8>) -> Self {
        Self(payload)
    }

    /// The bytes.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

/// Whether something with this `not_after` has lapsed at `now`. `not_after` is the first second at which it
/// no longer holds: a spoke is dropped "at its `not_after`" (DESIGN.md sections 9.2 and 13.2).
pub(crate) fn lapsed(not_after: WallTime, now: WallTime) -> bool {
    now >= not_after
}

/// The entry of an object that is being checked.
#[derive(Debug, Clone, Copy)]
pub(crate) struct At {
    kind: SignedKind,
    entry: Entry,
}

impl At {
    /// The entry `entry` of an object of kind `kind`.
    pub(crate) fn new(kind: SignedKind, entry: Entry) -> Self {
        Self { kind, entry }
    }

    /// The entry itself.
    pub(crate) fn entry(self) -> Entry {
        self.entry
    }

    /// The error that says this entry broke `rule`.
    pub(crate) fn fail(self, rule: Rule) -> ValidationError {
        ValidationError::Invalid {
            kind: self.kind,
            entry: self.entry,
            rule,
        }
    }

    /// Converts a field to its type.
    pub(crate) fn value<T, W>(self, field: &'static str, wire: W) -> Result<T, ValidationError>
    where
        T: TryFrom<W, Error = ValueError>,
    {
        T::try_from(wire).map_err(|error| self.fail(Rule::Value { field, error }))
    }

    /// Fails unless a field that must be there is there.
    pub(crate) fn present(self, field: &'static str, present: bool) -> Result<(), ValidationError> {
        if present {
            Ok(())
        } else {
            Err(self.fail(Rule::Missing { field }))
        }
    }

    /// A number that must lie in `min..=max`.
    pub(crate) fn range(
        self,
        field: &'static str,
        wire: u32,
        min: u32,
        max: u32,
    ) -> Result<u32, ValidationError> {
        if (min..=max).contains(&wire) {
            Ok(wire)
        } else {
            Err(self.fail(Rule::Range {
                field,
                got: u64::from(wire),
                min: u64::from(min),
                max: u64::from(max),
            }))
        }
    }

    /// A number that must lie in `min..=max` and so fits 16 bits.
    pub(crate) fn range_u16(
        self,
        field: &'static str,
        wire: u32,
        min: u16,
        max: u16,
    ) -> Result<u16, ValidationError> {
        u16::try_from(wire)
            .ok()
            .filter(|number| (min..=max).contains(number))
            .ok_or_else(|| {
                self.fail(Rule::Range {
                    field,
                    got: u64::from(wire),
                    min: u64::from(min),
                    max: u64::from(max),
                })
            })
    }

    /// A TCP or UDP port: 1 to 65535.
    pub(crate) fn port(self, field: &'static str, wire: u32) -> Result<u16, ValidationError> {
        self.range_u16(field, wire, 1, u16::MAX)
    }

    /// A `not_after` that must name a time: 0 is invalid everywhere but in a spoke (DESIGN.md section
    /// 13.1).
    pub(crate) fn not_after(self, wire: u64) -> Result<WallTime, ValidationError> {
        self.present("not_after", wire != 0)?;
        Ok(WallTime::from(wire))
    }

    /// Converts a text field to its type.
    pub(crate) fn text<T>(self, field: &'static str, wire: String) -> Result<T, ValidationError>
    where
        T: TryFrom<String, Error = SyntaxError>,
    {
        T::try_from(wire).map_err(|error| self.fail(Rule::Syntax { field, error }))
    }

    /// The tags of an entry: each a [`Tag`], none twice.
    pub(crate) fn tags(self, wire: Vec<String>) -> Result<Vec<Tag>, ValidationError> {
        let mut tags = Vec::new();
        let mut seen = BTreeMap::new();
        for (item, text) in wire.into_iter().enumerate() {
            let tag = Tag::try_from(text).map_err(|error| {
                self.fail(Rule::ItemSyntax {
                    field: "tags",
                    item,
                    error,
                })
            })?;
            if let Some(first) = seen.insert(tag.clone(), item) {
                return Err(self.fail(Rule::DuplicateTag { item, first }));
            }
            tags.push(tag);
        }
        Ok(tags)
    }

    /// An endpoint field that may be empty, which means that there is none.
    pub(crate) fn optional_endpoint(
        self,
        field: &'static str,
        wire: &str,
    ) -> Result<Option<Endpoint>, ValidationError> {
        if wire.is_empty() {
            return Ok(None);
        }
        wire.parse()
            .map(Some)
            .map_err(|error| self.fail(Rule::Syntax { field, error }))
    }

    /// A list of `host:port` endpoints, at most [`MAX_ENDPOINTS`].
    pub(crate) fn endpoints(
        self,
        field: &'static str,
        wire: &[String],
    ) -> Result<Vec<Endpoint>, ValidationError> {
        self.endpoint_list(field, wire, str::parse)
    }

    /// A list of `address:port` endpoints, at most [`MAX_ENDPOINTS`].
    pub(crate) fn socket_addrs(
        self,
        field: &'static str,
        wire: &[String],
    ) -> Result<Vec<SocketAddr>, ValidationError> {
        self.endpoint_list(field, wire, endpoint::socket_addr)
    }

    /// A list of endpoints of either form, counted before any is read.
    fn endpoint_list<T>(
        self,
        field: &'static str,
        wire: &[String],
        read: impl Fn(&str) -> Result<T, SyntaxError>,
    ) -> Result<Vec<T>, ValidationError> {
        if wire.len() > MAX_ENDPOINTS {
            return Err(self.fail(Rule::TooMany {
                field,
                got: wire.len(),
                max: MAX_ENDPOINTS,
            }));
        }
        let read_item = |(item, text): (usize, &String)| {
            read(text).map_err(|error| self.fail(Rule::ItemSyntax { field, item, error }))
        };
        wire.iter().enumerate().map(read_item).collect()
    }
}
