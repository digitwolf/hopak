//! The policy text of DESIGN.md section 8.1 and its parsed form.
//!
//! ```toml
//! version = 1
//!
//! [[allow]]
//! src   = ["kind:node"]
//! dst   = ["*"]
//! ports = ["*"]
//!
//! [[test]]
//! src   = "phone-stock"
//! allow = ["box2:tcp/22"]
//! deny  = ["box2:tcp/5432"]
//! ```
//!
//! | Table | Key | Value |
//! |---|---|---|
//! | top level | `version` | the integer 1 |
//! | `[[allow]]` | `src`, `dst` | lists of selectors: `*`, a name, `tag:x`, `kind:node`, `kind:spoke` |
//! | `[[allow]]` | `ports` | a list of `*`, `icmp`, `tcp/N`, `udp/N`, `tcp/N-M`, `udp/N-M` |
//! | `[[test]]` | `src` | the name of a node or a spoke |
//! | `[[test]]` | `allow`, `deny` | lists of `name:ports`; at least one of the two keys |
//!
//! The text is TOML 1.1. That version is part of the language (DESIGN.md section 8.1): a parser that reads
//! more forms or fewer would make another policy language, and two releases would read one text
//! differently.
//!
//! Every key of a table is required unless the table says otherwise, every list holds at least one entry,
//! and nothing else may stand in the text: a key, a selector or a port form that this version does not know
//! is an error and never a rule that is quietly skipped. `version` is judged first, so that a text of a
//! later version reads as that and not as a text with unknown keys.
//!
//! [`Policy::parse`] checks the text alone. Whether a name stands in the roster is checked when the policy
//! is used with one ([`compile`](crate::compile), [`check`](crate::check),
//! [`Reachability::of`](crate::Reachability::of)).

use std::fmt;
use std::str::FromStr;

use hopak_proto::{NodeName, Tag};
use toml::Spanned;
use toml::de::{DeInteger, DeTable, DeValue};

use crate::error::{Fault, Place, PolicyError, Position, SelectorError, TargetError, TomlError, ValueKind};
use crate::ports::PortSpec;

/// The longest piece of the text that an error quotes, in characters.
const MAX_QUOTE: usize = 40;

/// The keys of the top level. Any other key there is an error.
const TOP_KEYS: [&str; 3] = ["version", "allow", "test"];

/// The keys of an `[[allow]]` table. Any other key there is an error.
const ALLOW_KEYS: [&str; 3] = ["src", "dst", "ports"];

/// The keys of a `[[test]]` table. Any other key there is an error.
const TEST_KEYS: [&str; 3] = ["src", "allow", "deny"];

/// What a `src` or `dst` entry selects (DESIGN.md section 8.1).
///
/// A name is one lower-case DNS label, so no name can be taken for one of the other forms.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Selector {
    /// `*`: every spoke, and every node that is not tagged `infra`.
    Any,
    /// The node or the spoke with this name.
    Name(NodeName),
    /// `tag:x`: every node and every spoke whose roster entry has the tag.
    Tag(Tag),
    /// `kind:node` or `kind:spoke`.
    Kind(Kind),
}

/// The two kinds of roster entry that take part in flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// `kind:node`: every member that is not tagged `infra`.
    Node,
    /// `kind:spoke`: every spoke.
    Spoke,
}

impl FromStr for Selector {
    type Err = SelectorError;

    fn from_str(text: &str) -> Result<Self, SelectorError> {
        if text == "*" {
            return Ok(Self::Any);
        }
        match text.split_once(':') {
            None => match text.parse() {
                Ok(name) => Ok(Self::Name(name)),
                Err(error) => Err(SelectorError::Name { error }),
            },
            Some(("tag", tag)) => match tag.parse() {
                Ok(tag) => Ok(Self::Tag(tag)),
                Err(error) => Err(SelectorError::Tag { error }),
            },
            Some(("kind", "node")) => Ok(Self::Kind(Kind::Node)),
            Some(("kind", "spoke")) => Ok(Self::Kind(Kind::Spoke)),
            Some(("kind", _)) => Err(SelectorError::Kind),
            Some(_) => Err(SelectorError::Form),
        }
    }
}

impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Name(name) => write!(f, "{name}"),
            Self::Tag(tag) => write!(f, "tag:{tag}"),
            Self::Kind(Kind::Node) => f.write_str("kind:node"),
            Self::Kind(Kind::Spoke) => f.write_str("kind:spoke"),
        }
    }
}

/// A value of the text with the line it stands on, which an error about it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct At<T> {
    /// The line, counted from 1.
    pub(crate) line: usize,
    /// The value.
    pub(crate) value: T,
}

/// One `[[allow]]` table: the sources may reach the destinations on the ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowRule {
    line: usize,
    src: Vec<At<Selector>>,
    dst: Vec<At<Selector>>,
    ports: Vec<PortSpec>,
}

impl AllowRule {
    /// The line of the table in the text, counted from 1.
    #[inline]
    pub fn line(&self) -> usize {
        self.line
    }

    /// The `src` selectors, in the order of the text. A flow's source must match one of them.
    pub fn src(&self) -> impl ExactSizeIterator<Item = &Selector> {
        self.src.iter().map(|entry| &entry.value)
    }

    /// The `dst` selectors, in the order of the text. A flow's destination must match one of them.
    pub fn dst(&self) -> impl ExactSizeIterator<Item = &Selector> {
        self.dst.iter().map(|entry| &entry.value)
    }

    /// The `ports` entries, in the order of the text.
    #[inline]
    pub fn ports(&self) -> &[PortSpec] {
        &self.ports
    }

    /// The `src` selectors with their lines.
    pub(crate) fn src_entries(&self) -> &[At<Selector>] {
        &self.src
    }

    /// The `dst` selectors with their lines.
    pub(crate) fn dst_entries(&self) -> &[At<Selector>] {
        &self.dst
    }
}

/// An entry of a test's `allow` or `deny` list, `name:ports`: a destination and what is asked about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestTarget {
    dst: NodeName,
    ports: PortSpec,
}

impl TestTarget {
    /// The name of the destination.
    #[inline]
    pub fn dst(&self) -> &NodeName {
        &self.dst
    }

    /// The ports asked about.
    #[inline]
    pub fn ports(&self) -> PortSpec {
        self.ports
    }
}

impl FromStr for TestTarget {
    type Err = TargetError;

    fn from_str(text: &str) -> Result<Self, TargetError> {
        // Neither a name nor a ports entry holds a colon, so the first one parts them.
        let (name, ports) = text.split_once(':').ok_or(TargetError::Form)?;
        let dst = name.parse().map_err(|error| TargetError::Name { error })?;
        let ports = ports.parse().map_err(|error| TargetError::Ports { error })?;
        Ok(Self { dst, ports })
    }
}

impl fmt::Display for TestTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.dst, self.ports)
    }
}

/// One `[[test]]` table: what its source must and must not reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestCase {
    line: usize,
    src: At<NodeName>,
    allow: Vec<At<TestTarget>>,
    deny: Vec<At<TestTarget>>,
}

impl TestCase {
    /// The line of the table in the text, counted from 1.
    #[inline]
    pub fn line(&self) -> usize {
        self.line
    }

    /// The name of the source.
    #[inline]
    pub fn src(&self) -> &NodeName {
        &self.src.value
    }

    /// What the source must reach: every port of every entry.
    pub fn allow(&self) -> impl ExactSizeIterator<Item = &TestTarget> {
        self.allow.iter().map(|entry| &entry.value)
    }

    /// What the source must not reach: no port of any entry.
    pub fn deny(&self) -> impl ExactSizeIterator<Item = &TestTarget> {
        self.deny.iter().map(|entry| &entry.value)
    }

    /// The source with its line.
    pub(crate) fn src_entry(&self) -> &At<NodeName> {
        &self.src
    }

    /// The `allow` entries with their lines.
    pub(crate) fn allow_entries(&self) -> &[At<TestTarget>] {
        &self.allow
    }

    /// The `deny` entries with their lines.
    pub(crate) fn deny_entries(&self) -> &[At<TestTarget>] {
        &self.deny
    }
}

/// A policy text in its parsed form: the rules and the tests, in the order of the text.
///
/// A value exists only as the result of [`Policy::parse`], so every selector and every ports entry in it is
/// one the language has. It knows no roster: a name in it may be the name of nothing.
///
/// ```
/// use hopak_policy::{Policy, PolicyError, Selector};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let policy = Policy::parse(Policy::INIT)?;
/// let [nodes, spokes] = policy.rules() else {
///     return Err("`init` writes two rules".into());
/// };
/// assert_eq!(nodes.src().collect::<Vec<_>>(), [&"kind:node".parse::<Selector>()?]);
/// assert_eq!(spokes.src().collect::<Vec<_>>(), [&"kind:spoke".parse::<Selector>()?]);
///
/// // A misspelt key is an error that names its line and its table.
/// let misspelt = "version = 1\n[[allow]]\nsrc = [\"*\"]\ndst = [\"*\"]\nprots = [\"*\"]\n";
/// let Err(error) = Policy::parse(misspelt) else {
///     return Err("`prots` is not a key".into());
/// };
/// assert_eq!(error.to_string(), "policy line 5: allow[0]: unknown key \"prots\"");
/// assert!(matches!(error, PolicyError::Invalid { line: 5, .. }));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    rules: Vec<AllowRule>,
    tests: Vec<TestCase>,
}

impl Policy {
    /// The version of the policy language this release reads.
    pub const VERSION: i64 = 1;

    /// The longest policy text, in bytes: the size limit of a roster, which carries the text (DESIGN.md
    /// section 4.2).
    pub const MAX_LEN: usize = 128 * 1024;

    /// The policy that `hopak admin init` writes into the first roster (DESIGN.md section 8.1): nodes reach
    /// everything, and so do spokes until the owner narrows the second rule. A node tagged `infra` is left
    /// out of both.
    pub const INIT: &str = concat!(
        "version = 1\n",
        "\n",
        "[[allow]]                # written by init: nodes reach everything\n",
        "src   = [\"kind:node\"]\n",
        "dst   = [\"*\"]\n",
        "ports = [\"*\"]\n",
        "\n",
        "[[allow]]                # written by init: what spokes reach; narrow it here\n",
        "src   = [\"kind:spoke\"]\n",
        "dst   = [\"*\"]\n",
        "ports = [\"*\"]\n",
    );

    /// Parses a policy text.
    ///
    /// # Errors
    ///
    /// [`PolicyError::TooLong`] for a text over [`Self::MAX_LEN`]; [`PolicyError::Syntax`] for a text that
    /// is not TOML; [`PolicyError::Invalid`], with the line, the table and the fault, for everything the
    /// policy language does not have. The faults are reported in this order: `version`, an unknown key of
    /// the top level, then each `[[allow]]` table and each `[[test]]` table in the order of the text.
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        if text.len() > Self::MAX_LEN {
            return Err(PolicyError::TooLong { len: text.len() });
        }
        let lines = Lines::new(text);
        let document = DeTable::parse(text).map_err(|error| PolicyError::Syntax {
            at: error.span().map(|span| lines.position(span.start)),
            source: TomlError::new(error),
        })?;
        let top = Scope {
            lines: &lines,
            place: Place::Top,
            line: 1,
            table: document.get_ref(),
        };
        top.version()?;
        top.known_keys(&TOP_KEYS)?;
        let rules = top
            .tables("allow")?
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                top.inner("allow", index, Place::Allow { index }, entry)?
                    .allow_rule()
            })
            .collect::<Result<_, _>>()?;
        let tests = top
            .tables("test")?
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                top.inner("test", index, Place::Test { index }, entry)?
                    .test_case()
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { rules, tests })
    }

    /// The policy without a rule and without a test: what the text `version = 1` reads as.
    pub(crate) const fn without_rules() -> Self {
        Self {
            rules: Vec::new(),
            tests: Vec::new(),
        }
    }

    /// The `[[allow]]` rules, in the order of the text. With none, nothing is allowed.
    #[inline]
    pub fn rules(&self) -> &[AllowRule] {
        &self.rules
    }

    /// The `[[test]]` cases, in the order of the text.
    #[inline]
    pub fn tests(&self) -> &[TestCase] {
        &self.tests
    }
}

impl FromStr for Policy {
    type Err = PolicyError;

    fn from_str(text: &str) -> Result<Self, PolicyError> {
        Self::parse(text)
    }
}

/// The start of every line of a text, to turn the parser's byte offsets into line numbers.
struct Lines<'t> {
    text: &'t str,
    /// The offset at which each line starts; the first is 0.
    starts: Vec<usize>,
}

impl<'t> Lines<'t> {
    fn new(text: &'t str) -> Self {
        let after_breaks = text.match_indices('\n').map(|(index, _)| index + 1);
        Self {
            text,
            starts: std::iter::once(0).chain(after_breaks).collect(),
        }
    }

    /// The line that holds the byte at `offset`, counted from 1.
    fn line(&self, offset: usize) -> usize {
        // The first line starts at 0, so at least one start is at or before any offset.
        self.starts.partition_point(|&start| start <= offset)
    }

    /// The line and the column of the byte at `offset`.
    fn position(&self, offset: usize) -> Position {
        let offset = offset.min(self.text.len());
        let line = self.line(offset);
        let start = line
            .checked_sub(1)
            .and_then(|index| self.starts.get(index))
            .copied()
            .unwrap_or(0);
        // An offset inside a character has no slice before it; the bytes are counted then.
        let before = self
            .text
            .get(start..offset)
            .map(|before| before.chars().count())
            .unwrap_or_else(|| offset.saturating_sub(start));
        Position {
            line,
            column: before + 1,
        }
    }
}

/// One table of the text while it is read: the top level, an `[[allow]]` table or a `[[test]]` table.
struct Scope<'a, 't> {
    lines: &'a Lines<'t>,
    place: Place,
    /// The line of the table, which an error about a key it lacks names.
    line: usize,
    table: &'a DeTable<'t>,
}

impl<'a, 't> Scope<'a, 't> {
    /// An error about this table, at the line of the byte at `offset`.
    fn fail_at(&self, offset: usize, fault: Fault) -> PolicyError {
        self.fail_on(self.lines.line(offset), fault)
    }

    /// An error about this table, at a line.
    fn fail_on(&self, line: usize, fault: Fault) -> PolicyError {
        PolicyError::Invalid {
            line,
            place: self.place,
            fault,
        }
    }

    /// Checks `version`, before anything else in the text is judged.
    fn version(&self) -> Result<(), PolicyError> {
        let value = self.required("version")?;
        let DeValue::Integer(number) = value.get_ref() else {
            return Err(self.wrong_type("version", ValueKind::Integer, value));
        };
        match integer(number) {
            Policy::VERSION => Ok(()),
            got => Err(self.fail_at(value.span().start, Fault::Version { got })),
        }
    }

    /// Fails on the first key of the table, in the order of the text, that is not one of `known`.
    fn known_keys(&self, known: &[&str]) -> Result<(), PolicyError> {
        let unknown = self
            .table
            .keys()
            .filter(|key| !known.contains(&key.get_ref().as_ref()))
            .min_by_key(|key| key.span().start);
        match unknown {
            None => Ok(()),
            Some(key) => Err(self.fail_at(
                key.span().start,
                Fault::UnknownKey {
                    key: excerpt(key.get_ref()),
                },
            )),
        }
    }

    /// The value of a key the table must have.
    fn required(&self, key: &'static str) -> Result<&'a Spanned<DeValue<'t>>, PolicyError> {
        self.table
            .get(key)
            .ok_or_else(|| self.fail_on(self.line, Fault::Missing { key }))
    }

    /// The error for a key that holds a value of another type.
    fn wrong_type(
        &self,
        key: &'static str,
        expected: ValueKind,
        value: &Spanned<DeValue<'_>>,
    ) -> PolicyError {
        let found = kind_of(value.get_ref());
        self.fail_at(value.span().start, Fault::Type { key, expected, found })
    }

    /// The entries of a top-level array of tables, or none if the key is absent.
    fn tables(&self, key: &'static str) -> Result<&'a [Spanned<DeValue<'t>>], PolicyError> {
        match self.table.get(key) {
            None => Ok(&[]),
            Some(value) => match value.get_ref() {
                DeValue::Array(array) => Ok(array),
                DeValue::String(_)
                | DeValue::Integer(_)
                | DeValue::Float(_)
                | DeValue::Boolean(_)
                | DeValue::Datetime(_)
                | DeValue::Table(_) => Err(self.wrong_type(key, ValueKind::Array, value)),
            },
        }
    }

    /// The scope of one entry of a top-level array, which must be a table.
    fn inner(
        &self,
        key: &'static str,
        item: usize,
        place: Place,
        entry: &'a Spanned<DeValue<'t>>,
    ) -> Result<Self, PolicyError> {
        let offset = entry.span().start;
        match entry.get_ref() {
            DeValue::Table(table) => Ok(Self {
                lines: self.lines,
                place,
                line: self.lines.line(offset),
                table,
            }),
            other @ (DeValue::String(_)
            | DeValue::Integer(_)
            | DeValue::Float(_)
            | DeValue::Boolean(_)
            | DeValue::Datetime(_)
            | DeValue::Array(_)) => {
                let (expected, found) = (ValueKind::Table, kind_of(other));
                let fault = Fault::ItemType {
                    key,
                    item,
                    expected,
                    found,
                };
                Err(self.fail_at(offset, fault))
            }
        }
    }

    /// The strings of a list: an array that is not empty and holds nothing but strings.
    fn strings(
        &self,
        key: &'static str,
        value: &'a Spanned<DeValue<'t>>,
    ) -> Result<Vec<At<&'a str>>, PolicyError> {
        let DeValue::Array(array) = value.get_ref() else {
            return Err(self.wrong_type(key, ValueKind::Array, value));
        };
        if array.is_empty() {
            return Err(self.fail_at(value.span().start, Fault::Empty { key }));
        }
        array
            .iter()
            .enumerate()
            .map(|(item, entry)| match entry.get_ref() {
                DeValue::String(text) => Ok(At {
                    line: self.lines.line(entry.span().start),
                    value: text.as_ref(),
                }),
                other @ (DeValue::Integer(_)
                | DeValue::Float(_)
                | DeValue::Boolean(_)
                | DeValue::Datetime(_)
                | DeValue::Array(_)
                | DeValue::Table(_)) => {
                    let (expected, found) = (ValueKind::String, kind_of(other));
                    let fault = Fault::ItemType {
                        key,
                        item,
                        expected,
                        found,
                    };
                    Err(self.fail_at(entry.span().start, fault))
                }
            })
            .collect()
    }

    /// The entries of a list of strings, each read as a `T`.
    fn list<T: FromStr>(
        &self,
        key: &'static str,
        value: &'a Spanned<DeValue<'t>>,
        fault: impl Fn(usize, T::Err) -> Fault,
    ) -> Result<Vec<At<T>>, PolicyError> {
        self.strings(key, value)?
            .into_iter()
            .enumerate()
            .map(|(item, text)| match text.value.parse() {
                Ok(value) => Ok(At {
                    line: text.line,
                    value,
                }),
                Err(error) => Err(self.fail_on(text.line, fault(item, error))),
            })
            .collect()
    }

    /// Reads an `[[allow]]` table.
    fn allow_rule(&self) -> Result<AllowRule, PolicyError> {
        self.known_keys(&ALLOW_KEYS)?;
        let selectors = |key| {
            let fault = move |item, error| Fault::Selector { key, item, error };
            self.list::<Selector>(key, self.required(key)?, fault)
        };
        let src = selectors("src")?;
        let dst = selectors("dst")?;
        let key = "ports";
        let ports = self.list::<PortSpec>(key, self.required(key)?, |item, error| Fault::Ports {
            key,
            item,
            error,
        })?;
        Ok(AllowRule {
            line: self.line,
            src,
            dst,
            ports: ports.into_iter().map(|entry| entry.value).collect(),
        })
    }

    /// Reads a `[[test]]` table.
    fn test_case(&self) -> Result<TestCase, PolicyError> {
        self.known_keys(&TEST_KEYS)?;
        let key = "src";
        let value = self.required(key)?;
        let DeValue::String(text) = value.get_ref() else {
            return Err(self.wrong_type(key, ValueKind::String, value));
        };
        let offset = value.span().start;
        let src = match text.parse() {
            Ok(name) => At {
                line: self.lines.line(offset),
                value: name,
            },
            Err(error) => return Err(self.fail_at(offset, Fault::Name { key, error })),
        };
        let targets = |key| match self.table.get(key) {
            None => Ok(None),
            Some(value) => {
                let fault = move |item, error| Fault::Target { key, item, error };
                self.list::<TestTarget>(key, value, fault).map(Some)
            }
        };
        let (allow, deny) = (targets("allow")?, targets("deny")?);
        if allow.is_none() && deny.is_none() {
            return Err(self.fail_on(self.line, Fault::NoAssertion));
        }
        Ok(TestCase {
            line: self.line,
            src,
            allow: allow.unwrap_or_default(),
            deny: deny.unwrap_or_default(),
        })
    }
}

/// The type of a TOML value.
fn kind_of(value: &DeValue<'_>) -> ValueKind {
    match value {
        DeValue::String(_) => ValueKind::String,
        DeValue::Integer(_) => ValueKind::Integer,
        DeValue::Float(_) => ValueKind::Float,
        DeValue::Boolean(_) => ValueKind::Boolean,
        DeValue::Datetime(_) => ValueKind::Datetime,
        DeValue::Array(_) => ValueKind::Array,
        DeValue::Table(_) => ValueKind::Table,
    }
}

/// The number a TOML integer stands for, or the nearest one that fits 64 bits.
fn integer(number: &DeInteger<'_>) -> i64 {
    let digits = number.as_str();
    let nearest = if digits.starts_with('-') {
        i64::MIN
    } else {
        i64::MAX
    };
    // `from_str_radix` panics on a radix outside 2 to 36. TOML has these four.
    match number.radix() {
        radix @ (2 | 8 | 10 | 16) => i64::from_str_radix(digits, radix).unwrap_or(nearest),
        _ => nearest,
    }
}

/// The start of a text, for an error to quote.
fn excerpt(text: &str) -> String {
    let mut quoted: String = text.chars().take(MAX_QUOTE).collect();
    if quoted.len() < text.len() {
        quoted.push('…');
    }
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_position_counts_lines_and_characters_from_1() {
        let lines = Lines::new("ab\nçd = 1\r\n\nlast");
        assert_eq!(lines.position(0), Position { line: 1, column: 1 });
        assert_eq!(lines.position(2), Position { line: 1, column: 3 });
        // `ç` is two bytes and one character.
        assert_eq!(lines.position(3), Position { line: 2, column: 1 });
        assert_eq!(lines.position(5), Position { line: 2, column: 2 });
        assert_eq!(lines.position(6), Position { line: 2, column: 3 });
        assert_eq!(lines.position(12), Position { line: 3, column: 1 });
        assert_eq!(lines.position(13), Position { line: 4, column: 1 });
        assert_eq!(
            (lines.line(0), lines.line(2), lines.line(3), lines.line(17)),
            (1, 1, 2, 4)
        );
    }

    #[test]
    fn a_position_past_the_end_or_inside_a_character_does_not_panic() {
        let lines = Lines::new("ç\n");
        // Inside `ç`: the bytes before it are counted.
        assert_eq!(lines.position(1), Position { line: 1, column: 2 });
        assert_eq!(lines.position(3), Position { line: 2, column: 1 });
        assert_eq!(lines.position(usize::MAX), Position { line: 2, column: 1 });
        assert_eq!(Lines::new("").position(7), Position { line: 1, column: 1 });
    }

    #[test]
    fn an_excerpt_is_cut_at_a_character_and_marked() {
        assert_eq!(excerpt("ports"), "ports");
        let long = "é".repeat(MAX_QUOTE + 5);
        let quoted = excerpt(&long);
        assert_eq!(quoted.chars().count(), MAX_QUOTE + 1);
        assert!(quoted.ends_with('…'), "{quoted}");
    }

    /// A valid value for a key of a test, or a list with the star for any other key.
    fn valid_value(test: bool, key: &str) -> &'static str {
        match (test, key) {
            (true, "src") => "\"box2\"",
            (true, "allow" | "deny") => "[\"box2:icmp\"]",
            _ => "[\"*\"]",
        }
    }

    #[test]
    fn every_key_a_table_knows_is_read_and_judged() {
        // A key on a known-keys list that the reader never reads would pass with any value and mean
        // nothing: the strictness of DESIGN.md section 8.1 would have a hole. So each key of each list must
        // reject a value of the wrong type. A word added to a list fails here, since nothing reads it.
        let wrong = |text: &str, key: &str| match Policy::parse(text) {
            Err(PolicyError::Invalid {
                fault: Fault::Type { key: found, .. },
                ..
            }) => assert_eq!(found, key, "{text}"),
            other => panic!("{key} = true is accepted or refused for another reason: {other:?}\n{text}"),
        };
        for key in TOP_KEYS {
            let version = if key == "version" { "" } else { "version = 1\n" };
            wrong(&format!("{version}{key} = true\n"), key);
        }
        let tables: [(&str, &[&str]); 2] = [("[[allow]]", &ALLOW_KEYS), ("[[test]]", &TEST_KEYS)];
        for (header, keys) in tables {
            for &key in keys {
                let lines: Vec<String> = keys
                    .iter()
                    .map(|&other| {
                        let test = header == "[[test]]";
                        let value = if other == key {
                            "true"
                        } else {
                            valid_value(test, other)
                        };
                        format!("{other} = {value}\n")
                    })
                    .collect();
                wrong(&format!("version = 1\n{header}\n{}", lines.concat()), key);
            }
        }
        // The lists are those the language has (DESIGN.md section 8.1).
        assert_eq!(TOP_KEYS, ["version", "allow", "test"]);
        assert_eq!(ALLOW_KEYS, ["src", "dst", "ports"]);
        assert_eq!(TEST_KEYS, ["src", "allow", "deny"]);
    }

    #[test]
    fn an_integer_beyond_64_bits_is_the_nearest_that_fits() {
        let version = |text: &str| match Policy::parse(text) {
            Err(PolicyError::Invalid {
                fault: Fault::Version { got },
                ..
            }) => got,
            other => panic!("{other:?}"),
        };
        assert_eq!(version("version = 99999999999999999999999999"), i64::MAX);
        assert_eq!(version("version = -99999999999999999999999999"), i64::MIN);
        assert_eq!(version("version = 0x10"), 16);
        assert_eq!(version("version = 1_0"), 10);
        assert_eq!(version("version = -1"), -1);
    }
}
