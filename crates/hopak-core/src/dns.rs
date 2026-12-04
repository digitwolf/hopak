//! Mesh DNS (DESIGN.md section 7.4, decision-log rows 27, 145 and 146): the names of one mesh, taken from
//! the verified state alone, and the one small codec that answers queries for them. The Linux agent
//! answers with it on its own app addresses; the iOS engine will answer with it at the sentinel address.
//!
//! A [`Zone`] holds `<name>.<dns_suffix>` for every member and every spoke in force, with the two app
//! addresses that follow from its node id (section 7.1), and the reverse zones of `mesh4` and the ULA /48.
//! [`Zone::respond`] takes one datagram and writes one answer of at most [`MAX_MESSAGE_LEN`] bytes:
//!
//! | Query | Answer |
//! |---|---|
//! | `A` or `AAAA` of a node's name | NOERROR, authoritative, one record with a TTL of [`TTL_S`] |
//! | `PTR` of a node's app address, in either reverse zone | NOERROR, authoritative, the node's name |
//! | another type of a node's name; any type of the suffix or of a name above an address | NOERROR, empty |
//! | a name in the zones that no node has | NXDOMAIN, authoritative |
//! | `ANY`, a zone transfer or a mailbox type, in the zones | NOTIMP |
//! | a name outside the zones, or a class other than `IN` | REFUSED: the responder is no recursive resolver |
//! | an EDNS version other than 0 | BADVERS |
//! | a malformed query | FORMERR with the header alone, or NOTIMP for an opcode other than QUERY |
//! | a datagram shorter than a header, longer than 512 bytes or with the response bit | nothing |
//!
//! No answer carries an SOA record, so no resolver caches a negative answer: a member that a new roster
//! adds is found at once. The query's question is echoed byte for byte, case included, and a record's
//! owner is a pointer to it. A query with an OPT record, such as systemd-resolved's, gets an OPT record
//! back that offers 512 bytes and sets no flag.
//!
//! [`decode`] is the decoder of untrusted bytes: a pure function that reads at most 512 bytes, follows no
//! compression pointer and allocates nothing, so it can be property-tested and fuzzed.
//!
//! # Example
//!
//! ```
//! use hopak_core::dns::{self, Answer, Zone};
//! # use std::collections::BTreeMap;
//! # use hopak_policy::Policy;
//! # use hopak_proto::signed::encode_payload;
//! # use hopak_proto::{MeshId, Roles, Roster, wire};
//! # use hopak_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, TrustState};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let mesh = MeshId::from_bytes([7; 32]);
//! # let authority = AuthoritySecretKey::from_bytes(&[0xA1; 32]);
//! # let member = |node: u8, name: &str| wire::Member {
//! #     node_id: node.into(),
//! #     name: name.into(),
//! #     identity_pub: IdentitySecretKey::from_bytes(&[0xB0 + node; 32]).public_key().to_wire(),
//! #     roles: if node == 1 { Roles::ALL.bits() } else { 0 },
//! #     ..Default::default()
//! # };
//! # let roster = wire::Roster {
//! #     format: 1, mesh_id: mesh.into(), serial: 1, issued_at: 1_800_000_000,
//! #     authorities: vec![authority.public_key().to_wire()],
//! #     params: Some(wire::Params {
//! #         mesh4: "100.80.7.0/24".into(), mtu: 1280, dns_suffix: "mesh.internal".into(), min_cap: 1,
//! #         freshness_mode: 1, freshness_ttl_s: 14 * 24 * 3600, freshness_quorum: 1, pq_mode: 0,
//! #         control_port: 8765, sync_port: 8767,
//! #     }),
//! #     members: vec![member(1, "hub"), member(3, "box")],
//! #     policy_toml: Policy::INIT.into(),
//! #     ..Default::default()
//! # };
//! # let mut state = TrustState::new(mesh, Anchor::AuthorityKey { key: authority.public_key() });
//! # state.apply_roster(authority.sign(&Roster::from_payload(encode_payload(&roster)?)?))?;
//! // The state holds a roster with `hub` (node 1) and `box` (node 3) under `mesh.internal`.
//! let zone = Zone::from_state(&state).ok_or("a roster is held")?;
//! assert_eq!(zone.routing_domains()[0], "~mesh.internal");
//!
//! // A query for `box.mesh.internal`, type A, class IN, as a stub resolver sends it.
//! let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
//! query.extend_from_slice(b"\x03box\x04mesh\x08internal\x00\x00\x01\x00\x01");
//! let mut answer = Vec::new();
//! assert_eq!(zone.respond(&query, &mut answer), Ok(Answer::Record));
//! // The address is the last four bytes: 100.80.7.3, node 3's app address.
//! assert_eq!(answer[answer.len() - 4..], [100, 80, 7, 3]);
//! # Ok(())
//! # }
//! ```

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use hopak_proto::{AddressPlan, DnsName, NodeId, NodeName};
use hopak_trust::TrustState;

pub use crate::error::QueryError;

/// The port the responder answers on.
pub const PORT: u16 = 53;
/// The longest query taken and the longest answer given, in bytes: the limit of DNS over UDP without EDNS
/// (RFC 1035), which every answer here keeps.
pub const MAX_MESSAGE_LEN: usize = 512;
/// The time to live of every record, in seconds (decision-log row 145). A name follows the roster, so a
/// renamed or removed node stops resolving in a resolver's cache within this time.
pub const TTL_S: u32 = 60;

/// The length of the header.
const HEADER_LEN: usize = 12;
/// The longest name in wire form (RFC 1035).
const MAX_NAME_LEN: usize = 255;
/// The longest label.
const MAX_LABEL_LEN: usize = 63;
/// The most labels a name of [`MAX_NAME_LEN`] bytes holds: 127 labels of one byte and the root.
const MAX_LABELS: usize = 128;
/// The length of the fixed part of a question after its name: type and class.
const QUESTION_TAIL_LEN: usize = 4;
/// The length of an OPT record without options.
const OPT_LEN: usize = 11;
/// The length of a record's fixed part after its owner: type, class, TTL and data length.
const RECORD_FIXED_LEN: usize = 10;
/// A compression pointer to offset 12, where the question's name starts.
const POINTER_TO_QUESTION: [u8; 2] = [0xC0, 0x0C];

/// Record types (RFC 1035, 3596, 6891, 1995, 5936).
const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
const TYPE_IXFR: u16 = 251;
const TYPE_ANY: u16 = 255;
/// The class of the internet.
const CLASS_IN: u16 = 1;

/// Header flags.
const FLAG_QR: u16 = 0x8000;
const FLAG_OPCODE: u16 = 0x7800;
const FLAG_AA: u16 = 0x0400;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_CD: u16 = 0x0010;

/// Response codes, the low four bits of the header's flags.
const RCODE_NOERROR: u16 = 0;
const RCODE_FORMERR: u16 = 1;
const RCODE_NXDOMAIN: u16 = 3;
const RCODE_NOTIMP: u16 = 4;
const RCODE_REFUSED: u16 = 5;
/// The upper eight bits of BADVERS (16), which stand in the OPT record (RFC 6891).
const EXTENDED_BADVERS: u8 = 1;

/// The labels of the IPv4 and IPv6 reverse trees.
const IN_ADDR_ARPA: [&str; 2] = ["in-addr", "arpa"];
const IP6_ARPA: [&str; 2] = ["ip6", "arpa"];
/// The nibbles of the ULA /48 in a reverse name.
const ULA_NIBBLES: usize = 12;
/// The nibbles of a whole IPv6 address.
const ADDRESS_NIBBLES: usize = 32;
/// The octets of a whole IPv4 address.
const ADDRESS_OCTETS: usize = 4;

/// The EDNS record of a query (RFC 6891).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns {
    udp_size: u16,
    version: u8,
}

impl Edns {
    /// The largest answer the client says it takes over UDP. The responder answers with at most 512
    /// bytes whatever it says.
    #[inline]
    pub const fn udp_size(self) -> u16 {
        self.udp_size
    }

    /// The EDNS version; the responder speaks version 0.
    #[inline]
    pub const fn version(self) -> u8 {
        self.version
    }
}

/// A query as [`decode`] read it: one question, and the EDNS record if the client sent one. It borrows the
/// datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query<'a> {
    id: u16,
    flags: u16,
    /// The question's name, type and class, as received.
    question: &'a [u8],
    qtype: u16,
    qclass: u16,
    edns: Option<Edns>,
}

impl<'a> Query<'a> {
    /// The query's id, which the answer repeats.
    #[inline]
    pub const fn id(&self) -> u16 {
        self.id
    }

    /// Whether the client asked for recursion. The answer repeats the bit and does not recurse.
    #[inline]
    pub const fn recursion_desired(&self) -> bool {
        self.flags & FLAG_RD != 0
    }

    /// The question's name in wire form: length-prefixed labels and the root's zero byte.
    pub fn name(&self) -> &'a [u8] {
        let end = self.question.len().saturating_sub(QUESTION_TAIL_LEN);
        self.question.get(..end).unwrap_or_default()
    }

    /// The labels of the question's name, first to last, as received.
    pub fn labels(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        labels(self.name())
    }

    /// The type asked for.
    #[inline]
    pub const fn qtype(&self) -> u16 {
        self.qtype
    }

    /// The class asked for.
    #[inline]
    pub const fn qclass(&self) -> u16 {
        self.qclass
    }

    /// The EDNS record, if the query carried one.
    #[inline]
    pub const fn edns(&self) -> Option<Edns> {
        self.edns
    }
}

/// Reads a query: a header without the response bit and with opcode QUERY, exactly one question, no answer
/// or authority record, and at most one additional record, which must be an OPT record owned by the root.
/// Nothing may follow it.
///
/// The question's name is read as labels of 1 to 63 bytes up to the root, 255 bytes at most; a
/// compression pointer or an extended label type is refused, since nothing precedes the question that a
/// pointer could name. The OPT record's options are skipped unread. The function reads at most
/// [`MAX_MESSAGE_LEN`] bytes and allocates nothing.
///
/// # Errors
///
/// A [`QueryError`] that names the first rule the datagram breaks.
pub fn decode(datagram: &[u8]) -> Result<Query<'_>, QueryError> {
    let len = datagram.len();
    if len > MAX_MESSAGE_LEN {
        return Err(QueryError::TooLong { len });
    }
    let Some((header, body)) = datagram.split_first_chunk::<HEADER_LEN>() else {
        return Err(QueryError::TooShort { len });
    };
    let [id0, id1, flags0, flags1, qd0, qd1, an0, an1, ns0, ns1, ar0, ar1] = *header;
    let flags = u16::from_be_bytes([flags0, flags1]);
    if flags & FLAG_QR != 0 {
        return Err(QueryError::Response);
    }
    let opcode = (flags0 >> 3) & 0x0F;
    if opcode != 0 {
        return Err(QueryError::Opcode { opcode });
    }
    let questions = u16::from_be_bytes([qd0, qd1]);
    if questions != 1 {
        return Err(QueryError::Questions { count: questions });
    }
    let (answers, authority) = (u16::from_be_bytes([an0, an1]), u16::from_be_bytes([ns0, ns1]));
    if answers != 0 || authority != 0 {
        return Err(QueryError::Records { answers, authority });
    }
    let additional = u16::from_be_bytes([ar0, ar1]);
    if additional > 1 {
        return Err(QueryError::Additional { count: additional });
    }
    let name_len = name_len(body)?;
    let question_len = name_len.saturating_add(QUESTION_TAIL_LEN);
    let (question, rest) = body.split_at_checked(question_len).ok_or(QueryError::Truncated)?;
    let [qtype0, qtype1, qclass0, qclass1] = *question
        .last_chunk::<QUESTION_TAIL_LEN>()
        .ok_or(QueryError::Truncated)?;
    let (edns, rest) = if additional == 1 {
        let (edns, rest) = opt(rest)?;
        (Some(edns), rest)
    } else {
        (None, rest)
    };
    if !rest.is_empty() {
        return Err(QueryError::Trailing { extra: rest.len() });
    }
    Ok(Query {
        id: u16::from_be_bytes([id0, id1]),
        flags,
        question,
        qtype: u16::from_be_bytes([qtype0, qtype1]),
        qclass: u16::from_be_bytes([qclass0, qclass1]),
        edns,
    })
}

/// The length in bytes of the name that starts `bytes`, its root's zero byte included.
fn name_len(bytes: &[u8]) -> Result<usize, QueryError> {
    let mut at = 0_usize;
    loop {
        let Some(&len) = bytes.get(at) else {
            return Err(QueryError::Truncated);
        };
        match len {
            0 => return Ok(at.saturating_add(1)),
            1..=63 => {
                at = at.saturating_add(1).saturating_add(usize::from(len));
                // The root's zero byte is still to come, so a name at the limit already is over it.
                if at >= MAX_NAME_LEN {
                    return Err(QueryError::NameTooLong);
                }
            }
            byte => return Err(QueryError::Label { byte }),
        }
    }
}

/// Reads the OPT record at the start of `bytes`, and gives what follows it.
fn opt(bytes: &[u8]) -> Result<(Edns, &[u8]), QueryError> {
    let (&owner, rest) = bytes.split_first().ok_or(QueryError::Truncated)?;
    if owner != 0 {
        // A name other than the root: its first byte is a label length or a pointer.
        return Err(QueryError::OptOwner);
    }
    let (fixed, rest) = rest
        .split_first_chunk::<RECORD_FIXED_LEN>()
        .ok_or(QueryError::Truncated)?;
    let [
        type0,
        type1,
        size0,
        size1,
        _extended,
        version,
        _flags0,
        _flags1,
        len0,
        len1,
    ] = *fixed;
    let rtype = u16::from_be_bytes([type0, type1]);
    if rtype != TYPE_OPT {
        return Err(QueryError::NotOpt { rtype });
    }
    let (_options, rest) = rest
        .split_at_checked(usize::from(u16::from_be_bytes([len0, len1])))
        .ok_or(QueryError::Truncated)?;
    let edns = Edns {
        udp_size: u16::from_be_bytes([size0, size1]),
        version,
    };
    Ok((edns, rest))
}

/// The labels of a name in wire form that [`name_len`] accepted, first to last.
fn labels(name: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = name;
    std::iter::from_fn(move || {
        let (&len, tail) = rest.split_first()?;
        if len == 0 {
            return None;
        }
        let (label, tail) = tail.split_at_checked(usize::from(len))?;
        rest = tail;
        Some(label)
    })
}

/// What became of a datagram that [`Zone::respond`] answered, for the responder's counters and log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// The name has a record of the type asked for: one record.
    Record,
    /// The name exists without a record of that type: NOERROR without a record.
    NoData,
    /// The name is in the zones and no node has it: NXDOMAIN.
    NxDomain,
    /// The name is outside the zones, or the class is not `IN`: REFUSED.
    Refused,
    /// `ANY`, a zone transfer or a mailbox type in the zones: NOTIMP.
    NotImplemented,
    /// The OPT record has a version other than 0: BADVERS.
    BadVersion,
    /// The query is malformed: FORMERR, or NOTIMP for an opcode other than QUERY, with the header alone.
    Malformed(QueryError),
}

/// What one node of the zone answers for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Record {
    /// The node's app IPv4 address.
    A(Ipv4Addr),
    /// The node's app IPv6 address.
    Aaaa(Ipv6Addr),
    /// The node's name.
    Ptr(NodeId),
}

/// How a name stands in the zones, for the type asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    Record(Record),
    NoData,
    NxDomain,
    Refused,
    NotImplemented,
}

/// The names of one mesh and the reverse zones of its prefixes, built from the verified state (DESIGN.md
/// section 7.4).
///
/// It holds every member and every spoke in force ([`TrustState::members`], [`TrustState::spokes`]):
/// entries that rosters of one serial disagree about are left out, and a spoke keeps its name whether or
/// not it has lapsed, since its addresses stay its own (decision-log row 145). Invites have no name here
/// until they are members. The zone is a value: a driver builds it again when the roster in force changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone {
    suffix: DnsName,
    /// The suffix's labels, first to last, each in lower case as a `DnsName` is.
    suffix_labels: Vec<String>,
    plan: AddressPlan,
    names: BTreeMap<NodeName, NodeId>,
    nodes: BTreeMap<NodeId, NodeName>,
}

impl Zone {
    /// The zone of the roster in force, or `None` before the first roster.
    pub fn from_state(state: &TrustState) -> Option<Self> {
        let roster = state.roster()?.object();
        let members = state
            .members()
            .map(|member| (member.node_id(), member.name().clone()));
        let spokes = state
            .spokes()
            .map(|spoke| (spoke.node_id(), spoke.name().clone()));
        Some(Self::new(
            roster.params().dns_suffix().clone(),
            roster.address_plan(),
            members.chain(spokes),
        ))
    }

    /// The zone of `entries` under `suffix` in `plan`.
    fn new(
        suffix: DnsName,
        plan: AddressPlan,
        entries: impl IntoIterator<Item = (NodeId, NodeName)>,
    ) -> Self {
        let mut names = BTreeMap::new();
        let mut nodes = BTreeMap::new();
        for (node, name) in entries {
            names.insert(name.clone(), node);
            nodes.insert(node, name);
        }
        Self {
            suffix_labels: suffix.labels().map(str::to_owned).collect(),
            suffix,
            plan,
            names,
            nodes,
        }
    }

    /// The suffix of every name, the roster's `dns_suffix`.
    #[inline]
    pub fn suffix(&self) -> &DnsName {
        &self.suffix
    }

    /// How many names the zone holds.
    #[inline]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Whether the zone holds no name.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The node with this name, if the zone holds it. The name is one label, in lower case.
    pub fn node(&self, name: &str) -> Option<NodeId> {
        self.names.get(name).copied()
    }

    /// The reverse zones the responder answers for (decision-log row 146): for `mesh4`, one zone for each
    /// /24 in it, or the /16 itself for a /16, since a routing domain names whole octets; then the ULA /48,
    /// twelve nibbles. In rising order of the addresses.
    pub fn reverse_zones(&self) -> Vec<String> {
        let mesh4 = self.plan.mesh4();
        let network = mesh4.network();
        let mut zones = Vec::new();
        if mesh4.prefix_len() <= 16 {
            let [a, b, _, _] = network.octets();
            zones.push(format!("{b}.{a}.in-addr.arpa"));
        } else {
            let count = 1_u32 << (24_u8.saturating_sub(mesh4.prefix_len()));
            for index in 0..count {
                let Some(base) = u32::from(network).checked_add(index << 8) else {
                    break;
                };
                let [a, b, c, _] = Ipv4Addr::from(base).octets();
                zones.push(format!("{c}.{b}.{a}.in-addr.arpa"));
            }
        }
        let ula = self.plan.ula().prefix().network().octets();
        let mut nibbles: Vec<String> = ula
            .iter()
            .take(ULA_NIBBLES / 2)
            .flat_map(|byte| [byte >> 4, byte & 0x0F])
            .map(|nibble| format!("{nibble:x}"))
            .collect();
        nibbles.reverse();
        nibbles.extend(IP6_ARPA.map(str::to_owned));
        zones.push(nibbles.join("."));
        zones
    }

    /// The routing-only domains a local resolver sends to the responder (DESIGN.md section 7.4): `~` and
    /// the suffix, then `~` and each of [`Self::reverse_zones`].
    pub fn routing_domains(&self) -> Vec<String> {
        std::iter::once(self.suffix.to_string())
            .chain(self.reverse_zones())
            .map(|zone| format!("~{zone}"))
            .collect()
    }

    /// Answers one datagram into `out`, which it clears first; see the [module documentation](self) for
    /// what each query gets. The answer is at most [`MAX_MESSAGE_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// A [`QueryError`] that is not [`QueryError::answered`]: `out` is then empty and nothing is sent.
    pub fn respond(&self, datagram: &[u8], out: &mut Vec<u8>) -> Result<Answer, QueryError> {
        self.respond_within(datagram, out, MAX_MESSAGE_LEN)
    }

    /// [`Self::respond`] with an answer of at most `limit` bytes: one whose record would not fit is sent
    /// without it and with the truncation bit. With the limit of 512 no answer needs that (a question of
    /// at most 259 bytes, a record of at most 267, an OPT record of 11 and the header); the tests pass a
    /// smaller limit to reach it.
    fn respond_within(&self, datagram: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<Answer, QueryError> {
        out.clear();
        let query = match decode(datagram) {
            Ok(query) => query,
            Err(error) if error.answered() => {
                // The header was read: it is whole, a query, and in the limit.
                let [id0, id1, flags0, flags1] = *datagram.first_chunk::<4>().ok_or(error)?;
                let rcode = match error {
                    QueryError::Opcode { .. } => RCODE_NOTIMP,
                    _ => RCODE_FORMERR,
                };
                let echoed = u16::from_be_bytes([flags0, flags1]) & (FLAG_OPCODE | FLAG_RD | FLAG_CD);
                out.extend_from_slice(&[id0, id1]);
                out.extend_from_slice(&(FLAG_QR | echoed | rcode).to_be_bytes());
                out.extend_from_slice(&[0; 8]);
                return Ok(Answer::Malformed(error));
            }
            Err(error) => return Err(error),
        };
        if query.edns.is_some_and(|edns| edns.version != 0) {
            self.write(&query, RCODE_NOERROR, EXTENDED_BADVERS, None, limit, out);
            return Ok(Answer::BadVersion);
        }
        let (answer, rcode, record) = match self.find(&query) {
            Found::Record(record) => (Answer::Record, RCODE_NOERROR, Some(record)),
            Found::NoData => (Answer::NoData, RCODE_NOERROR, None),
            Found::NxDomain => (Answer::NxDomain, RCODE_NXDOMAIN, None),
            Found::Refused => (Answer::Refused, RCODE_REFUSED, None),
            Found::NotImplemented => (Answer::NotImplemented, RCODE_NOTIMP, None),
        };
        self.write(&query, rcode, 0, record, limit, out);
        Ok(answer)
    }

    /// How the question's name stands in the zones.
    fn find(&self, query: &Query<'_>) -> Found {
        let mut stack: [&[u8]; MAX_LABELS] = [&[]; MAX_LABELS];
        let mut count = 0_usize;
        for label in query.labels() {
            if let Some(slot) = stack.get_mut(count) {
                *slot = label;
                count = count.saturating_add(1);
            }
        }
        let labels = stack.get(..count).unwrap_or_default();
        if query.qclass != CLASS_IN {
            return Found::Refused;
        }
        // IXFR, AXFR, MAILB, MAILA and ANY: 251 to 255. Types above them, such as CAA (257), are ordinary.
        let meta = (TYPE_IXFR..=TYPE_ANY).contains(&query.qtype);
        let found = if let Some(rest) = strip_suffix(labels, &self.suffix_labels) {
            self.forward(rest, query.qtype)
        } else if let Some(rest) = strip_suffix(labels, &IN_ADDR_ARPA) {
            self.reverse_v4(rest, query.qtype)
        } else if let Some(rest) = strip_suffix(labels, &IP6_ARPA) {
            self.reverse_v6(rest, query.qtype)
        } else {
            Found::Refused
        };
        match found {
            Found::Refused => Found::Refused,
            _ if meta => Found::NotImplemented,
            found => found,
        }
    }

    /// A name under the suffix, without it: the suffix itself, a node's name, or nothing.
    fn forward(&self, rest: &[&[u8]], qtype: u16) -> Found {
        match rest {
            [] => Found::NoData,
            [label] => {
                let Some(node) = self.node_named(label) else {
                    return Found::NxDomain;
                };
                let Ok((v4, v6)) = self.plan.app(node) else {
                    return Found::NxDomain;
                };
                match qtype {
                    TYPE_A => Found::Record(Record::A(v4)),
                    TYPE_AAAA => Found::Record(Record::Aaaa(v6)),
                    _ => Found::NoData,
                }
            }
            // Nothing lies below a node's name.
            _ => Found::NxDomain,
        }
    }

    /// The node whose name is `label`, compared without regard to case.
    fn node_named(&self, label: &[u8]) -> Option<NodeId> {
        let mut lower = [0_u8; MAX_LABEL_LEN];
        let lower = lower.get_mut(..label.len())?;
        lower.copy_from_slice(label);
        lower.make_ascii_lowercase();
        self.node(std::str::from_utf8(lower).ok()?)
    }

    /// A name under `in-addr.arpa`, without it, the last label first in `rest`'s end.
    fn reverse_v4(&self, rest: &[&[u8]], qtype: u16) -> Found {
        let mesh4 = self.plan.mesh4();
        // The octets that name a zone: two for a /16, three for every longer prefix.
        let zone_octets = if mesh4.prefix_len() <= 16 { 2 } else { 3 };
        let mut octets = [0_u8; ADDRESS_OCTETS];
        let mut read = rest.iter().rev();
        for slot in octets.iter_mut().take(zone_octets) {
            match read.next().and_then(|label| octet(label)) {
                Some(value) => *slot = value,
                None => return Found::Refused,
            }
        }
        if !mesh4.contains(Ipv4Addr::from(octets)) {
            return Found::Refused;
        }
        if rest.len() > ADDRESS_OCTETS {
            return Found::NxDomain;
        }
        for slot in octets
            .iter_mut()
            .skip(zone_octets)
            .take(rest.len().saturating_sub(zone_octets))
        {
            match read.next().and_then(|label| octet(label)) {
                Some(value) => *slot = value,
                None => return Found::NxDomain,
            }
        }
        if rest.len() < ADDRESS_OCTETS {
            // A name between the zone and the addresses: it exists, with no record.
            return Found::NoData;
        }
        let addr = Ipv4Addr::from(octets);
        let node = u32::from(addr)
            .checked_sub(u32::from(mesh4.network()))
            .and_then(|host| NodeId::try_from(host).ok())
            .filter(|node| mesh4.app(*node) == Ok(addr));
        self.pointer(node, qtype)
    }

    /// A name under `ip6.arpa`, without it.
    fn reverse_v6(&self, rest: &[&[u8]], qtype: u16) -> Found {
        let ula = self.plan.ula();
        let prefix = ula.prefix().network().octets();
        let mut read = rest.iter().rev();
        let mut bits = 0_u128;
        for index in 0..ULA_NIBBLES {
            let byte = prefix.get(index / 2).copied().unwrap_or(0);
            let wanted = if index % 2 == 0 { byte >> 4 } else { byte & 0x0F };
            match read.next().and_then(|label| nibble(label)) {
                Some(value) if value == wanted => bits = (bits << 4) | u128::from(value),
                _ => return Found::Refused,
            }
        }
        if rest.len() > ADDRESS_NIBBLES {
            return Found::NxDomain;
        }
        for label in read {
            match nibble(label) {
                Some(value) => bits = (bits << 4) | u128::from(value),
                None => return Found::NxDomain,
            }
        }
        if rest.len() < ADDRESS_NIBBLES {
            return Found::NoData;
        }
        let addr = Ipv6Addr::from(bits);
        let node = addr
            .segments()
            .last()
            .and_then(|last| NodeId::try_from(u32::from(*last)).ok())
            .filter(|node| ula.app(*node) == addr);
        self.pointer(node, qtype)
    }

    /// The answer for a whole address in a reverse zone: the name of the node that has it as its app
    /// address, if the zone holds one.
    fn pointer(&self, node: Option<NodeId>, qtype: u16) -> Found {
        match node.filter(|node| self.nodes.contains_key(node)) {
            Some(node) if qtype == TYPE_PTR => Found::Record(Record::Ptr(node)),
            Some(_) => Found::NoData,
            None => Found::NxDomain,
        }
    }

    /// The record's data in wire form, appended to `out`.
    fn rdata(&self, record: Record, out: &mut Vec<u8>) {
        match record {
            Record::A(addr) => out.extend_from_slice(&addr.octets()),
            Record::Aaaa(addr) => out.extend_from_slice(&addr.octets()),
            Record::Ptr(node) => {
                let name = self.nodes.get(&node).map(NodeName::as_str).unwrap_or("");
                for label in std::iter::once(name).chain(self.suffix_labels.iter().map(String::as_str)) {
                    // A label is at most 63 bytes by its syntax.
                    out.push(u8::try_from(label.len()).unwrap_or(0));
                    out.extend_from_slice(label.as_bytes());
                }
                out.push(0);
            }
        }
    }

    /// The length of the record's data.
    fn rdata_len(&self, record: Record) -> usize {
        match record {
            Record::A(_) => 4,
            Record::Aaaa(_) => 16,
            Record::Ptr(node) => {
                let name = self.nodes.get(&node).map(|name| name.as_str().len()).unwrap_or(0);
                // A length byte and the label for the name and for each suffix label, then the root.
                let suffix: usize = self.suffix_labels.iter().map(|label| label.len() + 1).sum();
                name + 1 + suffix + 1
            }
        }
    }

    /// Writes the answer to `query`: the header, the question as received, the record if there is one and
    /// it fits in `limit`, and an OPT record if the query had one, with `extended` as its upper rcode bits.
    fn write(
        &self,
        query: &Query<'_>,
        rcode: u16,
        extended: u8,
        record: Option<Record>,
        limit: usize,
        out: &mut Vec<u8>,
    ) {
        let opt_len = if query.edns.is_some() { OPT_LEN } else { 0 };
        let base = HEADER_LEN + query.question.len() + opt_len;
        let record_len =
            record.map(|record| POINTER_TO_QUESTION.len() + RECORD_FIXED_LEN + self.rdata_len(record));
        let fits = record_len.is_none_or(|len| base + len <= limit);
        let record = record.filter(|_| fits);
        let authoritative = matches!(rcode, RCODE_NOERROR | RCODE_NXDOMAIN) && extended == 0;
        let mut flags = FLAG_QR | (query.flags & (FLAG_OPCODE | FLAG_RD | FLAG_CD)) | rcode;
        if authoritative {
            flags |= FLAG_AA;
        }
        if !fits {
            flags |= FLAG_TC;
        }
        out.extend_from_slice(&query.id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1_u16.to_be_bytes());
        out.extend_from_slice(&u16::from(record.is_some()).to_be_bytes());
        out.extend_from_slice(&0_u16.to_be_bytes());
        out.extend_from_slice(&u16::from(query.edns.is_some()).to_be_bytes());
        out.extend_from_slice(query.question);
        if let Some(record) = record {
            let rtype = match record {
                Record::A(_) => TYPE_A,
                Record::Aaaa(_) => TYPE_AAAA,
                Record::Ptr(_) => TYPE_PTR,
            };
            out.extend_from_slice(&POINTER_TO_QUESTION);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&TTL_S.to_be_bytes());
            // The data is at most 255 bytes: a name in wire form.
            let rdlen = u16::try_from(self.rdata_len(record)).unwrap_or(u16::MAX);
            out.extend_from_slice(&rdlen.to_be_bytes());
            self.rdata(record, out);
        }
        if query.edns.is_some() {
            // Owner the root, type OPT, 512 bytes offered, the extended rcode, version 0, no flags, no data.
            let [size0, size1] = u16::try_from(MAX_MESSAGE_LEN).unwrap_or(u16::MAX).to_be_bytes();
            let [type0, type1] = TYPE_OPT.to_be_bytes();
            out.extend_from_slice(&[0, type0, type1, size0, size1, extended, 0, 0, 0, 0, 0]);
        }
    }
}

/// The labels before `suffix`, if `labels` ends with it, compared without regard to case.
fn strip_suffix<'n, S: AsRef<str>>(labels: &'n [&'n [u8]], suffix: &[S]) -> Option<&'n [&'n [u8]]> {
    let split = labels.len().checked_sub(suffix.len())?;
    let (rest, tail) = labels.split_at_checked(split)?;
    tail.iter()
        .zip(suffix)
        .all(|(label, wanted)| label.eq_ignore_ascii_case(wanted.as_ref().as_bytes()))
        .then_some(rest)
}

/// An octet in the one decimal spelling of a reverse name: `0`, or 1 to 255 without a leading zero.
fn octet(label: &[u8]) -> Option<u8> {
    match label {
        [b'0'] => Some(0),
        [b'1'..=b'9', rest @ ..] if rest.len() <= 2 && rest.iter().all(u8::is_ascii_digit) => {
            std::str::from_utf8(label).ok()?.parse().ok()
        }
        _ => None,
    }
}

/// A nibble of a reverse IPv6 name: one hexadecimal digit, in either case.
fn nibble(label: &[u8]) -> Option<u8> {
    match label {
        [digit] => char::from(*digit)
            .to_digit(16)
            .and_then(|value| u8::try_from(value).ok()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// The address plan of a mesh whose IPv4 prefix is `mesh4`; the ULA /48 follows from a mesh id of zeros.
    fn plan(mesh4: &str) -> AddressPlan {
        AddressPlan::new(mesh4.parse().unwrap(), &hopak_proto::MeshId::from_bytes([0; 32]))
    }

    /// The ULA /48 of the test plan, as its first three groups.
    fn ula(plan: AddressPlan) -> [u16; 3] {
        let [a, b, c, ..] = plan.ula().prefix().network().segments();
        [a, b, c]
    }

    fn name(text: &str) -> NodeName {
        text.parse().unwrap()
    }

    fn node(id: u16) -> NodeId {
        NodeId::try_from(u32::from(id)).unwrap()
    }

    /// The zone of the examples: `hub` (1), `box` (3) and the spoke `phone-stock` (20) under
    /// `mesh.internal`.
    fn zone_in(mesh4: &str) -> Zone {
        Zone::new(
            "mesh.internal".parse().unwrap(),
            plan(mesh4),
            [
                (node(1), name("hub")),
                (node(3), name("box")),
                (node(20), name("phone-stock")),
            ],
        )
    }

    fn zone() -> Zone {
        zone_in("100.80.7.0/24")
    }

    /// A name in wire form.
    fn wire_name(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in text.split('.').filter(|label| !label.is_empty()) {
            out.push(u8::try_from(label.len()).unwrap());
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// A query with id 0xBEEF and recursion desired, for `name`, `qtype` and class IN, with an OPT record
    /// of version `edns` if one is given.
    fn query(name: &str, qtype: u16, edns: Option<u8>) -> Vec<u8> {
        let mut out = vec![
            0xBE,
            0xEF,
            0x01,
            0x00,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            u8::from(edns.is_some()),
        ];
        out.extend(wire_name(name));
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        if let Some(version) = edns {
            // systemd-resolved's: 1232 bytes offered, the DO bit set, no options.
            out.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, version, 0x80, 0, 0, 0]);
        }
        out
    }

    fn respond(zone: &Zone, datagram: &[u8]) -> (Result<Answer, QueryError>, Vec<u8>) {
        let mut out = Vec::new();
        let answer = zone.respond(datagram, &mut out);
        (answer, out)
    }

    /// The header's flags of an answer.
    fn flags(answer: &[u8]) -> u16 {
        u16::from_be_bytes([answer[2], answer[3]])
    }

    /// The header's four counts of an answer.
    fn counts(answer: &[u8]) -> [u16; 4] {
        [4, 6, 8, 10].map(|at| u16::from_be_bytes([answer[at], answer[at + 1]]))
    }

    #[test]
    fn an_a_query_gets_the_nodes_app_address_byte_for_byte() {
        let datagram = query("box.mesh.internal", TYPE_A, None);
        let (answer, out) = respond(&zone(), &datagram);
        assert_eq!(answer, Ok(Answer::Record));
        let mut expected = vec![
            0xBE, 0xEF, // the id
            0x85, 0x00, // QR, AA, RD; NOERROR
            0, 1, 0, 1, 0, 0, 0, 0, // one question, one answer
        ];
        expected.extend_from_slice(b"\x03box\x04mesh\x08internal\x00\x00\x01\x00\x01");
        expected.extend_from_slice(&[
            0xC0, 0x0C, // the owner: the question's name
            0, 1, 0, 1, // A, IN
            0, 0, 0, 60, // TTL 60 s
            0, 4, 100, 80, 7, 3, // 100.80.7.3
        ]);
        assert_eq!(out, expected);
    }

    #[test]
    fn an_aaaa_query_gets_the_nodes_app_ipv6_address() {
        let zone = zone();
        let (answer, out) = respond(&zone, &query("hub.mesh.internal", TYPE_AAAA, None));
        assert_eq!(answer, Ok(Answer::Record));
        let [a, b, c] = ula(zone.plan);
        let expected = Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 1).octets();
        assert_eq!(out[out.len() - 18..out.len() - 16], [0, 16]);
        assert_eq!(out[out.len() - 16..], expected);
        // A spoke has its names too.
        let (answer, out) = respond(&zone, &query("phone-stock.mesh.internal", TYPE_A, None));
        assert_eq!(answer, Ok(Answer::Record));
        assert_eq!(out[out.len() - 4..], [100, 80, 7, 20]);
    }

    #[test]
    fn names_are_matched_without_regard_to_case_and_the_question_is_echoed_as_sent() {
        let datagram = query("BoX.Mesh.INTERNAL", TYPE_A, None);
        let (answer, out) = respond(&zone(), &datagram);
        assert_eq!(answer, Ok(Answer::Record));
        assert_eq!(out[12..12 + datagram.len() - 12], datagram[12..]);
        assert_eq!(out[out.len() - 4..], [100, 80, 7, 3]);
    }

    #[test]
    fn a_ptr_query_in_either_reverse_zone_gets_the_nodes_name() {
        let zone = zone();
        let mut name = wire_name("box.mesh.internal");
        let (answer, out) = respond(&zone, &query("3.7.80.100.in-addr.arpa", TYPE_PTR, None));
        assert_eq!(answer, Ok(Answer::Record));
        assert_eq!(out[out.len() - name.len()..], name);
        let rdlen = u16::try_from(name.len()).unwrap().to_be_bytes();
        assert_eq!(out[out.len() - name.len() - 2..out.len() - name.len()], rdlen);

        let [a, b, c] = ula(zone.plan);
        let hex = format!("{a:04x}{b:04x}{c:04x}00000000000000000014");
        let reverse: Vec<String> = hex.chars().rev().map(String::from).collect();
        let reverse = format!("{}.ip6.arpa", reverse.join("."));
        let (answer, out) = respond(&zone, &query(&reverse, TYPE_PTR, None));
        assert_eq!(answer, Ok(Answer::Record));
        name = wire_name("phone-stock.mesh.internal");
        assert_eq!(out[out.len() - name.len()..], name);
        // Nibbles in upper case name the same address.
        let (answer, _) = respond(&zone, &query(&reverse.to_uppercase(), TYPE_PTR, None));
        assert_eq!(answer, Ok(Answer::Record));
    }

    #[test]
    fn a_name_no_node_has_is_nxdomain_and_another_type_of_a_name_is_no_data() {
        let zone = zone();
        for name in [
            "nas.mesh.internal",
            "x.box.mesh.internal",
            "9.7.80.100.in-addr.arpa",
            "1.3.7.80.100.in-addr.arpa",
            "03.7.80.100.in-addr.arpa",
            "x.7.80.100.in-addr.arpa",
        ] {
            let (answer, out) = respond(&zone, &query(name, TYPE_A, None));
            assert_eq!(answer, Ok(Answer::NxDomain), "{name}");
            assert_eq!(flags(&out), 0x8503, "{name}: QR, AA, RD; NXDOMAIN");
            assert_eq!(counts(&out), [1, 0, 0, 0], "{name}");
        }
        // HTTPS (65) and MX of a node, any type of the suffix and of a name between a zone and an address.
        for (name, qtype) in [
            ("box.mesh.internal", 65),
            ("box.mesh.internal", 15),
            ("mesh.internal", TYPE_A),
            ("mesh.internal", 6),
            ("7.80.100.in-addr.arpa", TYPE_PTR),
            ("3.7.80.100.in-addr.arpa", TYPE_A),
        ] {
            let (answer, out) = respond(&zone, &query(name, qtype, None));
            assert_eq!(answer, Ok(Answer::NoData), "{name} {qtype}");
            assert_eq!(flags(&out), 0x8500, "{name}: QR, AA, RD; NOERROR");
            assert_eq!(counts(&out), [1, 0, 0, 0], "{name}");
        }
    }

    #[test]
    fn a_name_outside_the_zones_is_refused() {
        let zone = zone();
        for name in [
            "example.com",
            "internal",
            "box.other.internal",
            "3.8.80.100.in-addr.arpa",
            "80.100.in-addr.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            "in-addr.arpa",
        ] {
            let (answer, out) = respond(&zone, &query(name, TYPE_PTR, None));
            assert_eq!(answer, Ok(Answer::Refused), "{name}");
            assert_eq!(flags(&out), 0x8105, "{name}: QR, RD; REFUSED, not authoritative");
        }
        // A class other than IN.
        let mut datagram = query("box.mesh.internal", TYPE_A, None);
        let at = datagram.len() - 1;
        datagram[at] = 3;
        assert_eq!(respond(&zone, &datagram).0, Ok(Answer::Refused));
    }

    #[test]
    fn any_and_zone_transfers_are_not_implemented_in_the_zones() {
        let zone = zone();
        for qtype in [TYPE_ANY, 252, TYPE_IXFR] {
            let (answer, out) = respond(&zone, &query("box.mesh.internal", qtype, None));
            assert_eq!(answer, Ok(Answer::NotImplemented));
            assert_eq!(flags(&out), 0x8104);
            assert_eq!(counts(&out), [1, 0, 0, 0]);
        }
        assert_eq!(
            respond(&zone, &query("example.com", TYPE_ANY, None)).0,
            Ok(Answer::Refused)
        );
    }

    #[test]
    fn an_opt_record_is_taken_and_answered_with_one_of_version_0() {
        let datagram = query("box.mesh.internal", TYPE_A, Some(0));
        let (answer, out) = respond(&zone(), &datagram);
        assert_eq!(answer, Ok(Answer::Record));
        assert_eq!(counts(&out), [1, 1, 0, 1]);
        assert_eq!(out[out.len() - 11..], [0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(out[out.len() - 15..out.len() - 11], [100, 80, 7, 3]);
        let decoded = decode(&datagram).unwrap();
        assert_eq!(decoded.edns().map(Edns::udp_size), Some(1232));
        // Options, such as a client cookie, are skipped.
        let mut cookie = query("box.mesh.internal", TYPE_A, None);
        cookie[11] = 1;
        cookie.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 12, 0, 10, 0, 8]);
        cookie.extend_from_slice(&[0xA5; 8]);
        assert_eq!(respond(&zone(), &cookie).0, Ok(Answer::Record));
    }

    #[test]
    fn an_edns_version_other_than_0_is_badvers() {
        let (answer, out) = respond(&zone(), &query("box.mesh.internal", TYPE_A, Some(1)));
        assert_eq!(answer, Ok(Answer::BadVersion));
        assert_eq!(
            flags(&out),
            0x8100,
            "no record, not authoritative, rcode 0 in the header"
        );
        assert_eq!(counts(&out), [1, 0, 0, 1]);
        assert_eq!(
            out[out.len() - 11..],
            [0, 0, 41, 2, 0, EXTENDED_BADVERS, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn a_record_that_does_not_fit_is_left_out_with_the_truncation_bit() {
        let zone = zone();
        let datagram = query("phone-stock.mesh.internal", TYPE_A, Some(0));
        let mut out = Vec::new();
        let whole = zone.respond_within(&datagram, &mut out, MAX_MESSAGE_LEN);
        assert_eq!(whole, Ok(Answer::Record));
        let len = out.len();
        // One byte less than the whole answer: the record goes, the question and the OPT record stay.
        assert_eq!(
            zone.respond_within(&datagram, &mut out, len - 1),
            Ok(Answer::Record)
        );
        assert_eq!(flags(&out) & FLAG_TC, FLAG_TC);
        assert_eq!(counts(&out), [1, 0, 0, 1]);
        assert_eq!(out.len(), datagram.len());
        assert_eq!(zone.respond_within(&datagram, &mut out, len), Ok(Answer::Record));
        assert_eq!(flags(&out) & FLAG_TC, 0);
    }

    #[test]
    fn the_longest_answers_stay_within_512_bytes() {
        // A suffix of 189 characters, the longest a roster allows, and a name of 63.
        let label = "a".repeat(63);
        let suffix = format!("{label}.{label}.{}.ab", "a".repeat(58));
        assert_eq!(suffix.len(), 189);
        let long = "n".repeat(63);
        let zone = Zone::new(
            suffix.parse().unwrap(),
            plan("100.80.7.0/24"),
            [(node(254), name(&long))],
        );
        let forward = format!("{long}.{suffix}");
        for (name, qtype) in [(forward.as_str(), TYPE_AAAA), (forward.as_str(), TYPE_A)] {
            let (answer, out) = respond(&zone, &query(name, qtype, Some(0)));
            assert_eq!(answer, Ok(Answer::Record));
            assert!(out.len() <= MAX_MESSAGE_LEN, "{}", out.len());
        }
        let [a, b, c] = ula(zone.plan);
        let hex = format!("{a:04x}{b:04x}{c:04x}000000000000000000fe");
        let reverse: Vec<String> = hex.chars().rev().map(String::from).collect();
        let reverse = format!("{}.ip6.arpa", reverse.join("."));
        let (answer, out) = respond(&zone, &query(&reverse, TYPE_PTR, Some(0)));
        assert_eq!(answer, Ok(Answer::Record));
        assert_eq!(flags(&out) & FLAG_TC, 0);
        assert!(out.len() <= MAX_MESSAGE_LEN, "{}", out.len());
    }

    #[test]
    fn a_malformed_query_gets_a_bare_header() {
        let zone = zone();
        let good = query("box.mesh.internal", TYPE_A, None);
        let mut two = good.clone();
        two[5] = 2;
        let mut pointer = good[..12].to_vec();
        pointer.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        let mut trailing = good.clone();
        trailing.push(0);
        let mut additional = good.clone();
        additional[11] = 2;
        let mut not_opt = good.clone();
        not_opt[11] = 1;
        not_opt.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        let mut owned = good.clone();
        owned[11] = 1;
        owned.extend_from_slice(&[1, b'a', 0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 0]);
        let mut short_opt = good.clone();
        short_opt[11] = 1;
        short_opt.extend_from_slice(&[0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 4, 0]);
        let mut answers = good.clone();
        answers[7] = 1;
        for (datagram, error) in [
            (two, QueryError::Questions { count: 2 }),
            (pointer, QueryError::Label { byte: 0xC0 }),
            (trailing, QueryError::Trailing { extra: 1 }),
            (additional, QueryError::Additional { count: 2 }),
            (not_opt, QueryError::NotOpt { rtype: 1 }),
            (owned, QueryError::OptOwner),
            (short_opt, QueryError::Truncated),
            (good[..good.len() - 1].to_vec(), QueryError::Truncated),
            (
                answers,
                QueryError::Records {
                    answers: 1,
                    authority: 0,
                },
            ),
        ] {
            let (answer, out) = respond(&zone, &datagram);
            assert_eq!(answer, Ok(Answer::Malformed(error)));
            assert_eq!(out, [0xBE, 0xEF, 0x81, 0x01, 0, 0, 0, 0, 0, 0, 0, 0], "{error}");
        }
        // Another opcode, here NOTIFY (4), is not implemented; the answer repeats it.
        let mut notify = good;
        notify[2] = 0x21;
        let (answer, out) = respond(&zone, &notify);
        assert_eq!(answer, Ok(Answer::Malformed(QueryError::Opcode { opcode: 4 })));
        assert_eq!(out[2..4], [0xA1, 0x04]);
    }

    #[test]
    fn a_name_longer_than_255_bytes_is_refused_as_malformed() {
        let label = "a".repeat(63);
        // Four labels of 63 bytes are 256 bytes with their lengths, before the root.
        let name = [label.as_str(); 4].join(".");
        let (answer, _) = respond(&zone(), &query(&name, TYPE_A, None));
        assert_eq!(answer, Ok(Answer::Malformed(QueryError::NameTooLong)));
        // 253 characters are 255 bytes in wire form, the most there is.
        let name = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        assert_eq!(name.len(), 253);
        let (answer, _) = respond(&zone(), &query(&name, TYPE_A, None));
        assert_eq!(answer, Ok(Answer::Refused));
    }

    #[test]
    fn a_response_a_short_and_a_long_datagram_are_not_answered() {
        let zone = zone();
        let mut response = query("box.mesh.internal", TYPE_A, None);
        response[2] |= 0x80;
        let mut long = query("box.mesh.internal", TYPE_A, None);
        long.resize(MAX_MESSAGE_LEN + 1, 0);
        for (datagram, error) in [
            (response, QueryError::Response),
            (vec![0; 11], QueryError::TooShort { len: 11 }),
            (long, QueryError::TooLong { len: 513 }),
        ] {
            let mut out = vec![1, 2, 3];
            assert_eq!(zone.respond(&datagram, &mut out), Err(error));
            assert_eq!(out, [0_u8; 0]);
        }
    }

    #[test]
    fn a_mesh_of_a_slash_20_answers_in_sixteen_reverse_zones() {
        let zone = zone_in("100.80.16.0/20");
        let zones = zone.reverse_zones();
        assert_eq!(zones.len(), 17);
        assert_eq!(zones[0], "16.80.100.in-addr.arpa");
        assert_eq!(zones[15], "31.80.100.in-addr.arpa");
        // Node 3 is 100.80.16.3; node 300 would be in the second /24.
        assert_eq!(
            respond(&zone, &query("3.16.80.100.in-addr.arpa", TYPE_PTR, None)).0,
            Ok(Answer::Record)
        );
        assert_eq!(
            respond(&zone, &query("3.17.80.100.in-addr.arpa", TYPE_PTR, None)).0,
            Ok(Answer::NxDomain)
        );
        assert_eq!(
            respond(&zone, &query("3.32.80.100.in-addr.arpa", TYPE_PTR, None)).0,
            Ok(Answer::Refused)
        );
        assert_eq!(
            respond(&zone, &query("80.100.in-addr.arpa", TYPE_PTR, None)).0,
            Ok(Answer::Refused)
        );
    }

    #[test]
    fn a_mesh_of_a_slash_16_has_one_ipv4_reverse_zone() {
        let zone = zone_in("100.80.0.0/16");
        assert_eq!(zone.reverse_zones()[0], "80.100.in-addr.arpa");
        assert_eq!(zone.reverse_zones().len(), 2);
        assert_eq!(
            respond(&zone, &query("3.0.80.100.in-addr.arpa", TYPE_PTR, None)).0,
            Ok(Answer::Record)
        );
        assert_eq!(
            respond(&zone, &query("0.80.100.in-addr.arpa", TYPE_PTR, None)).0,
            Ok(Answer::NoData)
        );
        assert_eq!(
            respond(&zone, &query("80.100.in-addr.arpa", TYPE_PTR, None)).0,
            Ok(Answer::NoData)
        );
        assert_eq!(
            respond(&zone, &query("81.100.in-addr.arpa", TYPE_PTR, None)).0,
            Ok(Answer::Refused)
        );
    }

    #[test]
    fn the_routing_domains_are_the_suffix_and_the_reverse_zones() {
        let zone = zone();
        let [a, b, c] = ula(zone.plan);
        let hex = format!("{a:04x}{b:04x}{c:04x}");
        let reverse: Vec<String> = hex.chars().rev().map(String::from).collect();
        assert_eq!(
            zone.routing_domains(),
            [
                "~mesh.internal".to_owned(),
                "~7.80.100.in-addr.arpa".to_owned(),
                format!("~{}.ip6.arpa", reverse.join(".")),
            ]
        );
    }

    proptest! {
        #[test]
        fn any_datagram_gets_at_most_one_answer_within_the_limit(
            datagram in proptest::collection::vec(any::<u8>(), 0..600),
        ) {
            let zone = zone();
            let mut out = Vec::new();
            match zone.respond(&datagram, &mut out) {
                Ok(_) => {
                    prop_assert!((HEADER_LEN..=MAX_MESSAGE_LEN).contains(&out.len()));
                    prop_assert_eq!(&out[..2], &datagram[..2]);
                    prop_assert_eq!(flags(&out) & FLAG_QR, FLAG_QR);
                    prop_assert!(counts(&out)[1] <= 1);
                }
                Err(error) => {
                    prop_assert!(!error.answered());
                    prop_assert_eq!(out, Vec::<u8>::new());
                }
            }
        }

        #[test]
        fn a_query_with_a_random_header_byte_is_still_answered_or_dropped(
            name in "[a-z][a-z0-9-]{0,20}",
            byte in any::<u8>(),
            at in 0_usize..12,
        ) {
            let mut datagram = query(&format!("{name}.mesh.internal"), TYPE_A, Some(0));
            datagram[at] = byte;
            let mut out = Vec::new();
            if let Ok(answer) = zone().respond(&datagram, &mut out) {
                prop_assert!(out.len() <= MAX_MESSAGE_LEN);
                if answer == Answer::Record {
                    prop_assert!(["hub", "box", "phone-stock"].contains(&name.as_str()));
                }
            }
        }

        #[test]
        fn every_node_resolves_and_its_address_points_back(
            id in 1_u16..=254,
            label in "[a-z]([a-z0-9-]{0,30}[a-z0-9])?",
            upper in proptest::collection::vec(any::<bool>(), 32),
        ) {
            let plan = plan("100.80.7.0/24");
            let zone = Zone::new("mesh.internal".parse().unwrap(), plan, [(node(id), name(&label))]);
            let spelled: String = label
                .chars()
                .zip(upper.iter().cycle())
                .map(|(ch, up)| if *up { ch.to_ascii_uppercase() } else { ch })
                .collect();
            let (answer, out) = respond(&zone, &query(&format!("{spelled}.mesh.internal"), TYPE_A, None));
            prop_assert_eq!(answer, Ok(Answer::Record));
            let v4 = plan.app(node(id)).unwrap().0;
            prop_assert_eq!(&out[out.len() - 4..], &v4.octets()[..]);
            let [o1, o2, o3, o4] = v4.octets();
            let reverse = format!("{o4}.{o3}.{o2}.{o1}.in-addr.arpa");
            let (answer, out) = respond(&zone, &query(&reverse, TYPE_PTR, None));
            prop_assert_eq!(answer, Ok(Answer::Record));
            let wanted = wire_name(&format!("{label}.mesh.internal"));
            prop_assert_eq!(&out[out.len() - wanted.len()..], &wanted[..]);
        }
    }
}
