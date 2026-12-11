//! The crate's errors, one enum per failure domain.
//!
//! Each is raised by input that came from outside, so each says what was wrong with the input and never
//! carries the input itself: a number or a length that was found may be quoted, a text or a key never is.
//! The decoders that run per datagram, per frame and per token return plain data that is `Copy`; only
//! [`ObjectError`], and [`ValidationError`] around it, hold a cause.

use std::fmt;
use std::net::Ipv4Addr;

use crate::addr::{MAX_RELAY_ID, Mesh4};
use crate::codes::{InBandType, SignedKind};
use crate::crl::MAX_CRL_VALIDITY_SECS;
use crate::endpoint::MAX_ENDPOINTS;
use crate::frame::{MAX_FRAME_LEN, MAX_ONLINE, MAX_RECORD_HEADS, MAX_UPDATE_OBJECTS};
use crate::ids::{NodeId, WallTime};
use crate::inband::{HEADER_LEN, MAX_CANDIDATES, MAX_DATAGRAM_LEN};
use crate::record::NodeRecord;
use crate::roles::Roles;
use crate::roster::Roster;
use crate::signed::MAX_SIGNED_LEN;
use crate::token::{MAX_TOKEN_LEN, MAX_TOKEN_TEXT_LEN, PREFIX, PREFIX_V2};

/// Why a wire value is not one of the shared types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ValueError {
    /// The number is no node id.
    #[error("node id {got} is outside {min} to {max}", min = NodeId::MIN, max = NodeId::MAX)]
    NodeId {
        /// The number found.
        got: u32,
    },
    /// A value of fixed size has another length.
    #[error("{what} is {got} bytes long, expected {expected}")]
    Length {
        /// The value, in the design's words.
        what: &'static str,
        /// The length the value must have.
        expected: usize,
        /// The length found.
        got: usize,
    },
    /// The number names no value of a closed set that this version knows.
    #[error("unknown {what} {got}")]
    Unknown {
        /// The set, in the design's words.
        what: &'static str,
        /// The number found.
        got: u32,
    },
    /// A roles value has a bit that names no role.
    #[error("role bits {got:#X} go beyond the known roles {known:#X}", known = Roles::KNOWN.bits())]
    Roles {
        /// The bits found.
        got: u32,
    },
}

/// Why a mesh IPv4 prefix is unusable, or why a node has no address of some kind (DESIGN.md section 7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    /// The text is not an IPv4 address, a slash and a two-digit length.
    #[error("mesh IPv4 prefix is not written as address/length")]
    Syntax,
    /// The prefix is longer or shorter than a mesh may have.
    #[error(
        "mesh IPv4 prefix length /{got} is outside /{min} to /{max}",
        min = Mesh4::MIN_PREFIX_LEN,
        max = Mesh4::MAX_PREFIX_LEN
    )]
    PrefixLen {
        /// The length found.
        got: u8,
    },
    /// The address has bits set below the prefix length.
    #[error("mesh IPv4 prefix {network}/{prefix_len} has host bits set")]
    HostBits {
        /// The address found.
        network: Ipv4Addr,
        /// The prefix length found.
        prefix_len: u8,
    },
    /// The prefix lies outside the shared address space the design takes mesh addresses from.
    #[error("mesh IPv4 prefix {network}/{prefix_len} is outside 100.64.0.0/10")]
    OutsideSharedSpace {
        /// The address found.
        network: Ipv4Addr,
        /// The prefix length found.
        prefix_len: u8,
    },
    /// The node id is above the highest host number of the mesh IPv4 prefix.
    #[error("node {node} has no IPv4 address: a /{prefix_len} mesh holds the ids 1 to {max}")]
    NoIpv4 {
        /// The node asked for.
        node: NodeId,
        /// The length of the mesh IPv4 prefix.
        prefix_len: u8,
        /// The highest node id the prefix holds.
        max: NodeId,
    },
    /// The node id is too high to name a transport prefix.
    #[error("node {relay} cannot be a relay: relay ids end at {max}", max = MAX_RELAY_ID)]
    RelayId {
        /// The node asked for.
        relay: NodeId,
    },
}

/// Why a `Signed` or one of its payloads could not be decoded or encoded.
#[derive(Debug, thiserror::Error)]
pub enum ObjectError {
    /// The encoded `Signed` is over its limit.
    #[error("signed object is {len} bytes long, the limit is {max}", max = MAX_SIGNED_LEN)]
    SignedTooLong {
        /// The encoded length.
        len: usize,
    },
    /// The bytes are not a `Signed` message.
    #[error("signed object is not a valid message")]
    SignedMalformed {
        /// What the protobuf decoder found.
        source: prost::DecodeError,
    },
    /// The encoded payload is over the limit of its kind.
    #[error("{kind} payload is {len} bytes long, the limit is {max}")]
    PayloadTooLong {
        /// The payload's kind.
        kind: SignedKind,
        /// The encoded length.
        len: usize,
        /// The limit of that kind.
        max: usize,
    },
    /// The bytes are not a message of the payload's kind.
    #[error("{kind} payload is not a valid message")]
    PayloadMalformed {
        /// The payload's kind.
        kind: SignedKind,
        /// What the protobuf decoder found.
        source: prost::DecodeError,
    },
}

/// Why a control or sync frame was rejected (DESIGN.md sections 4.2 and 13.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// The frame is over the limit. On a stream this is final: the next frame cannot be found.
    #[error("frame is {len} bytes long, the limit is {max}", max = MAX_FRAME_LEN)]
    TooLong {
        /// The length the frame has, or the length its prefix announces.
        len: usize,
    },
    /// The frame's bytes are not an `Envelope` message.
    #[error("frame is not a valid envelope")]
    Malformed,
    /// The envelope holds no message this version knows.
    #[error("envelope holds no known message")]
    NoMessage,
    /// An `Update` lists more signed objects than one frame may carry.
    #[error("update lists {got} signed objects, the limit is {max}", max = MAX_UPDATE_OBJECTS)]
    TooManyObjects {
        /// The number of objects listed.
        got: usize,
    },
    /// The heads of a `Hello` or a `Challenge` list more records than a mesh has node ids.
    #[error("heads list {got} records, the limit is {max}", max = MAX_RECORD_HEADS)]
    TooManyRecordHeads {
        /// The number of record heads listed.
        got: usize,
    },
    /// A `Presence` lists more online nodes than a mesh has node ids.
    #[error("presence lists {got} nodes, the limit is {max}", max = MAX_ONLINE)]
    TooManyOnline {
        /// The number of node ids listed.
        got: usize,
    },
    /// A `Signed` in the frame is longer than any signed object may be (DESIGN.md section 13.1).
    #[error("signed object in the frame is {len} bytes long, the limit is {max}", max = MAX_SIGNED_LEN)]
    SignedTooLong {
        /// The length the object's field states, or the length the decoded object encodes to.
        len: usize,
    },
}

/// Why an in-band datagram was rejected (DESIGN.md section 13.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InBandError {
    /// The datagram is over the limit.
    #[error("datagram is {len} bytes long, the limit is {max}", max = MAX_DATAGRAM_LEN)]
    TooLong {
        /// The datagram's length.
        len: usize,
    },
    /// The datagram ends inside its header.
    #[error("datagram is {got} bytes long, shorter than its {need}-byte header", need = HEADER_LEN)]
    Truncated {
        /// The datagram's length.
        got: usize,
    },
    /// The version byte is not the one this code speaks.
    #[error("unknown in-band version {got}")]
    Version {
        /// The version found.
        got: u8,
    },
    /// A reserved header byte is not zero.
    #[error("reserved header bytes are not zero")]
    Reserved,
    /// The type byte names no message.
    #[error("unknown in-band message type {got:#04X}")]
    UnknownType {
        /// The type byte found.
        got: u8,
    },
    /// The body is not a message of the datagram's type.
    #[error("{kind} body is not a valid message")]
    Body {
        /// The datagram's type.
        kind: InBandType,
    },
    /// An address is neither 4 nor 16 bytes long.
    #[error("address is {got} bytes long, expected 4 or 16")]
    AddressLength {
        /// The length found.
        got: usize,
    },
    /// A 16-byte address is an IPv4-mapped one; addresses travel unmapped.
    #[error("address is IPv4-mapped")]
    MappedAddress,
    /// A port does not fit 16 bits.
    #[error("port {got} is above 65535")]
    Port {
        /// The port found.
        got: u32,
    },
    /// A candidate's class is one this version does not know, so no common plan can be computed.
    #[error("unknown candidate class {got}")]
    CandidateClass {
        /// The class number found.
        got: u32,
    },
    /// An offer or answer lists more candidates than a peer may have.
    #[error("{got} candidates, the limit is {max}", max = MAX_CANDIDATES)]
    TooManyCandidates {
        /// The number of candidates listed.
        got: usize,
    },
    /// A roster hash is not 32 bytes long.
    #[error("roster hash is {got} bytes long, expected 32")]
    HashLength {
        /// The length found.
        got: usize,
    },
}

/// Why a join token's text could not be read or written, or why what it holds is not a usable token
/// (DESIGN.md section 3.3).
///
/// A token is a secret, so no variant holds any part of it, and a cause from the protobuf decoder, which
/// can quote a number it read, is not kept either. [`TokenError::Invalid`] names the field and the rule and
/// quotes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// The text is over the limit.
    #[error("join token is {len} characters long, the limit is {max}", max = MAX_TOKEN_TEXT_LEN)]
    TooLong {
        /// The text's length in bytes.
        len: usize,
    },
    /// The text does not start with a known version prefix.
    #[error("join token does not start with {v1:?} or {v2:?}", v1 = PREFIX, v2 = PREFIX_V2)]
    Prefix,
    /// A character is outside the base64url alphabet. Padding and white space are outside it too.
    #[error("join token has a character outside base64url at offset {index}")]
    Symbol {
        /// The offset of the character in the text.
        index: usize,
    },
    /// The base64url text is one that no encoder produces: an impossible length, or spare bits set.
    #[error("join token is not canonical base64url")]
    Encoding,
    /// The decoded bytes are not a `Token` message.
    #[error("join token does not hold a valid token message")]
    Malformed,
    /// The token message is too long to be written as text.
    #[error("token message is {len} bytes long, the limit is {max}", max = MAX_TOKEN_LEN)]
    MessageTooLong {
        /// The encoded length of the message.
        len: usize,
    },
    /// A field of the token breaks a rule of DESIGN.md section 13.2.
    #[error("join token is not valid: {field} {rule}")]
    Invalid {
        /// The field.
        field: TokenField,
        /// The rule it breaks.
        rule: TokenRule,
    },
}

/// A field of a join token, named by an error in place of its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenField {
    /// `mesh_id`.
    MeshId,
    /// `authority_pub`.
    AuthorityPub,
    /// `authority_pub_sha384`.
    AuthorityPubSha384,
    /// `roster_serial`.
    RosterSerial,
    /// `roster_hash`.
    RosterHash,
    /// `introducer`.
    Introducer,
    /// `introducer.node_id`.
    IntroducerNodeId,
    /// `introducer.wg_pub`.
    IntroducerWgPub,
    /// `introducer.endpoints`.
    IntroducerEndpoints,
    /// `introducer.quic_spki_commit`.
    IntroducerQuicSpkiCommit,
    /// `coordinator`.
    Coordinator,
    /// `coordinator.node_id`.
    CoordinatorNodeId,
    /// `coordinator.wg_pub`.
    CoordinatorWgPub,
    /// `node_id`.
    NodeId,
    /// `invite_seed`.
    InviteSeed,
    /// `not_after`.
    NotAfter,
}

impl fmt::Display for TokenField {
    /// Writes the field as the schema names it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MeshId => "mesh_id",
            Self::AuthorityPub => "authority_pub",
            Self::AuthorityPubSha384 => "authority_pub_sha384",
            Self::RosterSerial => "roster_serial",
            Self::RosterHash => "roster_hash",
            Self::Introducer => "introducer",
            Self::IntroducerNodeId => "introducer.node_id",
            Self::IntroducerWgPub => "introducer.wg_pub",
            Self::IntroducerEndpoints => "introducer.endpoints",
            Self::IntroducerQuicSpkiCommit => "introducer.quic_spki_commit",
            Self::Coordinator => "coordinator",
            Self::CoordinatorNodeId => "coordinator.node_id",
            Self::CoordinatorWgPub => "coordinator.wg_pub",
            Self::NodeId => "node_id",
            Self::InviteSeed => "invite_seed",
            Self::NotAfter => "not_after",
        })
    }
}

/// The rule a field of a join token broke. It reads as the end of a sentence that starts with the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenRule {
    /// The field is absent, empty or 0.
    #[error("is absent or zero")]
    Missing,
    /// A key, a hash, an id or the seed has the wrong length.
    #[error("has the wrong length")]
    Length,
    /// The number is outside 1 to 65534.
    #[error("is not a node id")]
    NodeId,
    /// The introducer is a relay, and its node id is above the highest a relay may have.
    #[error("is above the highest node id of a relay")]
    RelayId,
    /// A key type byte or a candidate class is one this version does not know.
    #[error("holds a number this version does not know")]
    Unknown,
    /// An endpoint has a class other than local and static.
    #[error("has an endpoint whose class is neither local nor static")]
    Class,
    /// An endpoint is not written as `host:port`, or a local one not as `address:port`.
    #[error("has an endpoint that is not written as host:port, or address:port for a local one")]
    Endpoint,
    /// There are more endpoints than a list may hold.
    #[error("lists more than {max} endpoints", max = MAX_ENDPOINTS)]
    TooMany,
    /// The invited node id is the introducer's or the coordinator's.
    #[error("is the node id of the introducer or of the coordinator")]
    Taken,
    /// Introducer and coordinator have one node id and two keys, or one key and two node ids.
    #[error("and introducer share a node id or a key, but not both")]
    Conflict,
}

/// Why a text is not a node name, a tag, a DNS name or an endpoint (DESIGN.md section 13.2).
///
/// An offset counts bytes from the start of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SyntaxError {
    /// The text is empty.
    #[error("the text is empty")]
    Empty,
    /// The text, or one label of a DNS name, is over its limit.
    #[error("{len} characters, the limit is {max}")]
    TooLong {
        /// The length found.
        len: usize,
        /// The limit: 63 for a label, 253 for a DNS name, 189 for a DNS suffix.
        max: usize,
    },
    /// A character is not a lower-case letter, a digit or a hyphen, nor a dot between labels.
    #[error("the character at offset {index} is not a lower-case letter, a digit or a hyphen")]
    Character {
        /// The offset of the character.
        index: usize,
    },
    /// A DNS name has a dot at one end or two dots in a row.
    #[error("a label is empty")]
    EmptyLabel,
    /// A label starts or ends with a hyphen.
    #[error("a label starts or ends with a hyphen")]
    Hyphen,
    /// The last label of a DNS name starts with a digit, as the last part of an address does.
    #[error("the last label starts with a digit")]
    NumericLabel,
    /// An endpoint has no colon and port after its host.
    #[error("no port follows the host")]
    NoPort,
    /// The port is not a number from 1 to 65535 written without a sign or a leading zero.
    #[error("the port is not a number from 1 to 65535 in its shortest form")]
    Port,
    /// An address is not IPv4, or IPv6 in brackets, in its one spelling; or it is IPv4-mapped; or a name
    /// stands where only an address may.
    #[error("the address is not an IPv4 address or a bracketed IPv6 address in its canonical spelling")]
    Address,
}

/// Which entry of a signed object broke a rule. `Display` writes it as a path into the schema, such as
/// `members[2]`; an index counts from 0 in the order of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Entry {
    /// The object's own fields, outside every list and sub-message.
    Object,
    /// An entry of a roster's `authorities`.
    Authority {
        /// The key's rank, 0 for the first.
        rank: usize,
    },
    /// A roster's `params`.
    Params,
    /// An entry of a roster's `members`.
    Member {
        /// The position in the list.
        index: usize,
    },
    /// An entry of a roster's `spokes`.
    Spoke {
        /// The position in the list.
        index: usize,
    },
    /// An entry of a roster's `invites`.
    Invite {
        /// The position in the list.
        index: usize,
    },
    /// An entry of a roster's `tombstones`.
    Tombstone {
        /// The position in the list.
        index: usize,
    },
    /// An entry of a revocation list's `entries`.
    CrlEntry {
        /// The position in the list.
        index: usize,
    },
}

impl Entry {
    /// The entry and a colon, or nothing for the object's own fields: the start of an error message.
    fn prefix(self) -> impl fmt::Display {
        fmt::from_fn(move |f| match self {
            Self::Object => Ok(()),
            entry => write!(f, "{entry}: "),
        })
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Object => f.write_str("the object's own fields"),
            Self::Authority { rank } => write!(f, "authorities[{rank}]"),
            Self::Params => f.write_str("params"),
            Self::Member { index } => write!(f, "members[{index}]"),
            Self::Spoke { index } => write!(f, "spokes[{index}]"),
            Self::Invite { index } => write!(f, "invites[{index}]"),
            Self::Tombstone { index } => write!(f, "tombstones[{index}]"),
            Self::CrlEntry { index } => write!(f, "entries[{index}]"),
        }
    }
}

/// The rule an entry of a signed object broke (DESIGN.md section 13.2).
///
/// `field` is the name the schema gives the field at fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Rule {
    /// A field that every object of the kind carries is absent, empty or 0.
    #[error("{field} is absent or zero")]
    Missing {
        /// The field.
        field: &'static str,
    },
    /// A field does not convert to its type: a wrong length, a number outside its set, an unknown key
    /// type, an unknown role bit.
    #[error("{field}: {error}")]
    Value {
        /// The field.
        field: &'static str,
        /// Why the value does not convert.
        error: ValueError,
    },
    /// The mesh IPv4 prefix is unusable, or a node id does not fit the address plan: it has no IPv4
    /// address in the prefix, or it is too high for the relay role.
    #[error("{field}: {error}")]
    Address {
        /// The field: `mesh4`, `node_id`, or `roles` for the relay bound.
        field: &'static str,
        /// What the address plan says.
        error: AddressError,
    },
    /// A number is outside the range of its field.
    #[error("{field} is {got}, outside {min} to {max}")]
    Range {
        /// The field.
        field: &'static str,
        /// The number found.
        got: u64,
        /// The lowest number allowed.
        min: u64,
        /// The highest number allowed.
        max: u64,
    },
    /// A text is not written as its type requires.
    #[error("{field}: {error}")]
    Syntax {
        /// The field.
        field: &'static str,
        /// What is wrong with the text.
        error: SyntaxError,
    },
    /// An item of a list of texts is not written as its type requires.
    #[error("{field}[{item}]: {error}")]
    ItemSyntax {
        /// The list.
        field: &'static str,
        /// The position of the item in the list.
        item: usize,
        /// What is wrong with the text.
        error: SyntaxError,
    },
    /// A list of endpoints is longer than its limit.
    #[error("{field} lists {got} entries, the limit is {max}")]
    TooMany {
        /// The list.
        field: &'static str,
        /// The number of entries found.
        got: usize,
        /// The limit.
        max: usize,
    },
    /// The node id is already in the roster, as a member, a spoke, an invite or a tombstone.
    #[error("node id {node} is already held by {first}")]
    DuplicateNodeId {
        /// The node id.
        node: NodeId,
        /// The earlier entry with that id.
        first: Entry,
    },
    /// The name is already the name of a member, a spoke or an invite.
    #[error("name is already held by {first}")]
    DuplicateName {
        /// The earlier entry with that name.
        first: Entry,
    },
    /// A tag stands twice in one entry.
    #[error("tags[{item}] repeats tags[{first}]")]
    DuplicateTag {
        /// The position of the repetition.
        item: usize,
        /// The position of the tag it repeats.
        first: usize,
    },
    /// A key stands twice where it must name one entry: among the authorities, the members' identity
    /// keys, the invites' credential keys, or the WireGuard keys of spokes and invites.
    #[error("{field} is already the key of {first}")]
    DuplicateKey {
        /// The field that holds the key.
        field: &'static str,
        /// The earlier entry with that key.
        first: Entry,
    },
    /// A spoke's gateway is not the node id of a member.
    #[error("gateway {gateway} is not a member")]
    UnknownGateway {
        /// The node id the spoke names.
        gateway: NodeId,
    },
    /// A spoke's gateway is a member without the gateway role.
    #[error("gateway {gateway} is a member without the gateway role")]
    NotAGateway {
        /// The node id the spoke names.
        gateway: NodeId,
    },
    /// A member without the gateway role has a `spoke_endpoint`.
    #[error("spoke_endpoint is set on a member without the gateway role")]
    SpokeEndpointWithoutRole,
    /// A member's `allowed_exits` names a node id that is not a member of the roster.
    #[error("allowed exit {exit} is not a member")]
    UnknownExit {
        /// The node id named in `allowed_exits`.
        exit: NodeId,
    },
    /// A member's `allowed_exits` names a member without the exit role.
    #[error("allowed exit {exit} is a member without the exit role")]
    NotAnExit {
        /// The node id named in `allowed_exits`.
        exit: NodeId,
    },
    /// A member's `allowed_exits` names itself.
    #[error("allowed exit {exit} cannot name the member itself")]
    SelfExit {
        /// The member's own node id.
        exit: NodeId,
    },
    /// An exit node id appears twice in one member's `allowed_exits`.
    #[error("allowed_exits[{item}] repeats allowed_exits[{first}]")]
    DuplicateExit {
        /// The position of the repetition.
        item: usize,
        /// The position of the earlier occurrence.
        first: usize,
    },
    /// A second member has the coordinator role.
    #[error("the coordinator role is already held by {first}")]
    SecondCoordinator {
        /// The earlier member with the role.
        first: Entry,
    },
    /// The control port and the sync port are one port, and the coordinator host listens on both.
    #[error("control_port and sync_port are both {port}")]
    SamePort {
        /// The port.
        port: u16,
    },
    /// A node record has a gateway key without a gateway port, or the port without the key.
    #[error("gw_pub and gw_port are not set together")]
    GatewayHalf,
    /// A node record expires at or before the time it was issued.
    #[error("not_after {not_after} is not later than issued_at {issued_at}")]
    EmptyValidity {
        /// When the record was issued.
        issued_at: WallTime,
        /// When it expires.
        not_after: WallTime,
    },
    /// A node record expires more than 90 days after it was issued (DESIGN.md section 13.2).
    #[error(
        "not_after {not_after} is more than {max} seconds after issued_at {issued_at}",
        max = NodeRecord::MAX_VALIDITY_SECS
    )]
    LongValidity {
        /// When the record was issued.
        issued_at: WallTime,
        /// When it expires.
        not_after: WallTime,
    },
    /// A node record's `key_issued_at` is later than the record's own `issued_at`.
    #[error("key_issued_at {key_issued_at} is later than issued_at {issued_at}")]
    KeyIssuedAfterRecord {
        /// Claimed key creation timestamp.
        key_issued_at: WallTime,
        /// Record issue timestamp.
        issued_at: WallTime,
    },
    /// A CRL's `next_update` is not later than `issued_at`.
    #[error("next_update {next_update} is not later than issued_at {issued_at}")]
    EmptyCrlValidity {
        /// When the CRL was issued.
        issued_at: WallTime,
        /// Recommended next update time.
        next_update: WallTime,
    },
    /// A CRL's `next_update` exceeds the maximum 360-day validity window.
    #[error(
        "next_update {next_update} is more than {max} seconds after issued_at {issued_at}",
        max = MAX_CRL_VALIDITY_SECS
    )]
    LongCrlValidity {
        /// When the CRL was issued.
        issued_at: WallTime,
        /// Recommended next update time.
        next_update: WallTime,
    },
    /// A revocation target appears more than once in a CRL.
    #[error("revocation target repeats {first}")]
    DuplicateCrlTarget {
        /// The earlier entry with the same target.
        first: Entry,
    },
}

/// Why a payload is not a roster, a node record, a redemption or a freshness statement that this version
/// can use (DESIGN.md section 13.2).
///
/// It says nothing about the signature: validation neither needs nor checks one.
#[derive(Debug, thiserror::Error)]
pub enum ValidationError {
    /// The payload is over the size limit of its kind, or its bytes are not a message of that kind.
    #[error(transparent)]
    Decode(#[from] ObjectError),
    /// The roster has a format number above the one this version reads. Nothing else in it was judged, not
    /// even whether its other fields decode: a newer format may have given them other types. The node keeps
    /// its last roster and its tunnels and reports that an upgrade is required (DESIGN.md section 3.2).
    #[error("roster format {got} is unknown: this version reads format {known}", known = Roster::FORMAT)]
    UnknownFormat {
        /// The format number found.
        got: u32,
    },
    /// An entry breaks a rule.
    #[error("invalid {kind}: {}{rule}", .entry.prefix())]
    Invalid {
        /// The kind of object.
        kind: SignedKind,
        /// The entry at fault.
        entry: Entry,
        /// The rule it breaks.
        rule: Rule,
    },
}

/// Why a text is not a WireGuard key as `wg` writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a WireGuard key is 44 characters of padded standard base64")]
pub struct KeyTextError;

/// Why a text is not one of the known [`SigAlg`](crate::SigAlg) names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "unknown signature algorithm (expected Ed25519, EcdsaP256, MlDsa87, \
     HybridEd25519MlDsa87, or HybridP256MlDsa87)"
)]
pub struct SigAlgTextError;

/// Why a text is not a [`SigPublicKey`](crate::SigPublicKey) written as `<Alg>:<hex>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a signature public key is written as <Alg>:<hex> with the algorithm's exact byte length")]
pub struct SigKeyTextError;

/// Why a text is not one of the known [`RevocationReason`](crate::RevocationReason) names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "unknown revocation reason (expected unspecified, key-compromise, ca-compromise, \
     affiliation-changed, superseded, cessation-of-operation, or certificate-hold)"
)]
pub struct RevocationReasonError;

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<KeyTextError>();
    is_error::<SigAlgTextError>();
    is_error::<SigKeyTextError>();
    is_error::<RevocationReasonError>();
    is_error::<ValueError>();
    is_error::<AddressError>();
    is_error::<ObjectError>();
    is_error::<FrameError>();
    is_error::<InBandError>();
    is_error::<TokenError>();
    is_error::<SyntaxError>();
    is_error::<ValidationError>();
    assert!(size_of::<RevocationReasonError>() == 0, "unit error struct");
    assert!(size_of::<ValueError>() <= 48, "keep the Err side small");
    assert!(size_of::<AddressError>() <= 16, "keep the Err side small");
    assert!(size_of::<ObjectError>() <= 32, "keep the Err side small");
    assert!(size_of::<FrameError>() <= 16, "keep the Err side small");
    assert!(size_of::<InBandError>() <= 16, "keep the Err side small");
    assert!(size_of::<TokenError>() <= 16, "keep the Err side small");
    assert!(size_of::<SyntaxError>() <= 24, "keep the Err side small");
    assert!(size_of::<ValidationError>() <= 96, "keep the Err side small");
};
