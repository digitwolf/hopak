//! The crate's errors.
//!
//! [`PolicyError`] is why a policy cannot be used at all. A policy text is written by hand, so an error
//! says where the fault is: the line, the table and the key. It may quote a name or a key of the text,
//! shortened, because the policy is no secret: every member holds it (DESIGN.md section 8.2). It never
//! carries the text itself.
//!
//! A failing `[[test]]` case is not an error: [`check`](crate::check) returns those as values.

use std::fmt;

use hopak_proto::{AddressError, NodeId, NodeName, SyntaxError};

use crate::text::Policy;

/// Why a policy cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// The text is over the limit. No roster can hold a longer one.
    #[error("policy text is {len} bytes long, the limit is {max}", max = Policy::MAX_LEN)]
    TooLong {
        /// The length of the text in bytes.
        len: usize,
    },
    /// The text is not TOML.
    #[error("policy text is not valid TOML{}", Position::suffix(*.at))]
    Syntax {
        /// Where the parser stopped, if it said so.
        at: Option<Position>,
        /// What the parser found.
        source: TomlError,
    },
    /// The text is TOML, and it breaks a rule of the policy language or names what the roster does not
    /// hold.
    #[error("policy line {line}: {}{fault}", .place.prefix())]
    Invalid {
        /// The line of the fault, counted from 1: that of the key or the value at fault, that of the table
        /// for a key it lacks, and 1 for a key the top level lacks.
        line: usize,
        /// The table at fault.
        place: Place,
        /// What is wrong there.
        fault: Fault,
    },
    /// The node to compile for is not a member of the roster. A spoke runs no agent and compiles nothing.
    #[error("node {node} is not a member of the roster")]
    NotAMember {
        /// The node asked for.
        node: NodeId,
    },
    /// A member or a spoke has no address in the roster's address plan. A roster that
    /// `Roster::from_payload` accepted never does this: every entry has its addresses, and every relay a
    /// transport prefix.
    #[error(transparent)]
    Address(#[from] AddressError),
    /// Compiling, checking, or computing reachability for the policy exceeded the worst-case port-merge
    /// budget, protecting nodes (especially memory-constrained mobile extensions) from CPU/RAM amplification.
    #[error("policy exceeds complexity budget: {steps} port-merge steps (limit {limit})")]
    TooComplex {
        /// Port-merge steps reached when compilation aborted.
        steps: u64,
        /// Hard budget ceiling.
        limit: u64,
    },
}

/// Why [`Compiled::without_rules`](crate::Compiled::without_rules) gives no value: the two faults of a
/// compilation that do not lie in the policy text. [`PolicyError`] has both under the same names, and
/// `From` turns one into the other.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WithoutRulesError {
    /// The node to compile for is not a member of the roster. A spoke runs no agent and compiles nothing.
    #[error("node {node} is not a member of the roster")]
    NotAMember {
        /// The node asked for.
        node: NodeId,
    },
    /// A member or a spoke has no address in the roster's address plan. A roster that
    /// `Roster::from_payload` accepted never does this.
    #[error(transparent)]
    Address(#[from] AddressError),
}

impl From<WithoutRulesError> for PolicyError {
    fn from(error: WithoutRulesError) -> Self {
        match error {
            WithoutRulesError::NotAMember { node } => Self::NotAMember { node },
            WithoutRulesError::Address(error) => Self::Address(error),
        }
    }
}

/// A place in the policy text, counted from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    /// The line.
    pub line: usize,
    /// The column, in characters.
    pub column: usize,
}

impl Position {
    /// The end of a message about a place that may be unknown.
    fn suffix(at: Option<Self>) -> impl fmt::Display {
        fmt::from_fn(move |f| match at {
            Some(at) => write!(f, " at {at}"),
            None => Ok(()),
        })
    }
}

impl fmt::Display for Position {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}, column {}", self.line, self.column)
    }
}

/// What the TOML parser found wrong, in its words.
///
/// It wraps the parser's own error without the copy of the text that error keeps, and shows its message
/// alone, on one line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlError {
    /// Boxed, because the parser's error is larger than every other variant of [`PolicyError`].
    inner: Box<toml::de::Error>,
}

impl TomlError {
    /// Wraps the parser's error and drops its copy of the text.
    pub(crate) fn new(mut inner: toml::de::Error) -> Self {
        inner.set_input(None);
        Self {
            inner: Box::new(inner),
        }
    }
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The parser's own `Display` draws the faulty line, on several lines.
        f.write_str(self.inner.message())
    }
}

impl std::error::Error for TomlError {}

/// Which table of the policy text a fault is in. `Display` writes it as the text names it, such as
/// `allow[1]`; an index counts the tables of that name from 0, in the order of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// The top level, outside every table.
    Top,
    /// An `[[allow]]` table.
    Allow {
        /// The position among the `[[allow]]` tables.
        index: usize,
    },
    /// A `[[test]]` table.
    Test {
        /// The position among the `[[test]]` tables.
        index: usize,
    },
}

impl Place {
    /// The table and a colon, or nothing for the top level: the start of an error message.
    fn prefix(self) -> impl fmt::Display {
        fmt::from_fn(move |f| match self {
            Self::Top => Ok(()),
            place @ (Self::Allow { .. } | Self::Test { .. }) => write!(f, "{place}: "),
        })
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Top => f.write_str("the top level"),
            Self::Allow { index } => write!(f, "allow[{index}]"),
            Self::Test { index } => write!(f, "test[{index}]"),
        }
    }
}

/// What is wrong at one place of a policy text.
///
/// `key` is a key of the policy language, and `item` a position in the list that key holds, counted from 0.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// A key that the policy language does not have. A misspelt `ports` must not leave a rule without
    /// one.
    #[error("unknown key {key:?}")]
    UnknownKey {
        /// The key as the text has it, shortened if it is long.
        key: String,
    },
    /// A key that the table must have is absent.
    #[error("{key} is missing")]
    Missing {
        /// The key.
        key: &'static str,
    },
    /// A key holds a value of another type.
    #[error("{key} is {found}, expected {expected}")]
    Type {
        /// The key.
        key: &'static str,
        /// The type the key takes.
        expected: ValueKind,
        /// The type found.
        found: ValueKind,
    },
    /// An item of a list is of another type.
    #[error("{key}[{item}] is {found}, expected {expected}")]
    ItemType {
        /// The key that holds the list.
        key: &'static str,
        /// The position of the item.
        item: usize,
        /// The type the list takes.
        expected: ValueKind,
        /// The type found.
        found: ValueKind,
    },
    /// The text is of a version of the policy language that this release does not read. It is judged
    /// before anything else in the text.
    #[error("version {got} is not supported: this release reads version {known}", known = Policy::VERSION)]
    Version {
        /// The number found. One that does not fit 64 bits is given as the nearest that does.
        got: i64,
    },
    /// A list holds nothing, so a rule could never match or a test would assert nothing.
    #[error("{key} is empty")]
    Empty {
        /// The key that holds the list.
        key: &'static str,
    },
    /// An entry of `src` or `dst` is no selector.
    #[error("{key}[{item}]: {error}")]
    Selector {
        /// The key that holds the list.
        key: &'static str,
        /// The position of the entry.
        item: usize,
        /// What is wrong with it.
        error: SelectorError,
    },
    /// An entry of `ports` is not one of the forms of DESIGN.md section 8.1.
    #[error("{key}[{item}]: {error}")]
    Ports {
        /// The key that holds the list.
        key: &'static str,
        /// The position of the entry.
        item: usize,
        /// What is wrong with it.
        error: PortError,
    },
    /// The `src` of a test is not written as a name.
    #[error("{key} is not a node or spoke name: {error}")]
    Name {
        /// The key.
        key: &'static str,
        /// What is wrong with the text.
        error: SyntaxError,
    },
    /// An entry of a test's `allow` or `deny` is not written as `name:ports`.
    #[error("{key}[{item}]: {error}")]
    Target {
        /// The key that holds the list.
        key: &'static str,
        /// The position of the entry.
        item: usize,
        /// What is wrong with it.
        error: TargetError,
    },
    /// A test has neither `allow` nor `deny`.
    #[error("neither allow nor deny is given")]
    NoAssertion,
    /// A name that is neither a member, a spoke nor an open invite of the roster. A rule about a node that
    /// does not exist is a mistake, not a rule to skip.
    #[error("{key}{} names {:?}, which the roster does not hold", item_suffix(*.item), .name.as_str())]
    UnknownName {
        /// The key that holds the name.
        key: &'static str,
        /// The position of the entry, if the key holds a list.
        item: Option<usize>,
        /// The name.
        name: NodeName,
    },
}

/// The index of a list item in brackets, or nothing for a key that holds one value.
fn item_suffix(item: Option<usize>) -> impl fmt::Display {
    fmt::from_fn(move |f| match item {
        Some(item) => write!(f, "[{item}]"),
        None => Ok(()),
    })
}

/// The type of a TOML value. `Display` writes it with its article, as an error message needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueKind {
    /// A string.
    String,
    /// An integer.
    Integer,
    /// A float.
    Float,
    /// A boolean.
    Boolean,
    /// A date, a time or both.
    Datetime,
    /// An array.
    Array,
    /// A table.
    Table,
}

impl fmt::Display for ValueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::String => "a string",
            Self::Integer => "an integer",
            Self::Float => "a float",
            Self::Boolean => "a boolean",
            Self::Datetime => "a date or time",
            Self::Array => "an array",
            Self::Table => "a table",
        })
    }
}

/// Why a text is no selector (DESIGN.md section 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SelectorError {
    /// The text has no colon and is not written as a name.
    #[error("not a node or spoke name: {error}")]
    Name {
        /// What is wrong with the text.
        error: SyntaxError,
    },
    /// What follows `tag:` is not written as a tag.
    #[error("not a tag: {error}")]
    Tag {
        /// What is wrong with the text.
        error: SyntaxError,
    },
    /// What follows `kind:` is neither `node` nor `spoke`.
    #[error("unknown kind: the kinds are `node` and `spoke`")]
    Kind,
    /// The text has a colon, and what stands before it is neither `tag` nor `kind`.
    #[error("unknown selector: the forms are `*`, a name, `tag:x`, `kind:node` and `kind:spoke`")]
    Form,
}

/// Why a text is no entry of a `ports` list (DESIGN.md section 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PortError {
    /// The text is none of `*`, `icmp`, `tcp/…` and `udp/…`.
    #[error("unknown ports: the forms are `*`, `icmp`, `tcp/N`, `udp/N` and the ranges `tcp/N-M`, `udp/N-M`")]
    Form,
    /// A port is not a number from 1 to 65535 written without a sign or a leading zero.
    #[error("the port is not a number from 1 to 65535 in its shortest form")]
    Port,
    /// The first port of a range is above its last.
    #[error("the range {first}-{last} runs backwards")]
    Backwards {
        /// The first port.
        first: u16,
        /// The last port.
        last: u16,
    },
}

/// Why a text is no target of a test, `name:ports` (DESIGN.md section 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    /// The text has no colon between a name and its ports.
    #[error("not written as name:ports, such as `box2:tcp/22`")]
    Form,
    /// What stands before the colon is not written as a name.
    #[error("not a node or spoke name: {error}")]
    Name {
        /// What is wrong with the text.
        error: SyntaxError,
    },
    /// What follows the colon is no entry of a `ports` list.
    #[error("{error}")]
    Ports {
        /// What is wrong with the text.
        error: PortError,
    },
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<PolicyError>();
    is_error::<WithoutRulesError>();
    is_error::<TomlError>();
    is_error::<Fault>();
    is_error::<SelectorError>();
    is_error::<PortError>();
    is_error::<TargetError>();
    assert!(size_of::<PolicyError>() <= 96, "keep the Err side small");
    assert!(size_of::<SelectorError>() <= 32, "keep the Err side small");
    assert!(size_of::<PortError>() <= 8, "keep the Err side small");
    assert!(size_of::<TargetError>() <= 32, "keep the Err side small");
};
