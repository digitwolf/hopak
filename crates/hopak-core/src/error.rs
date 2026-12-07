//! The errors of this crate, one enum for each failure domain: the backend port, the netmap builder, IP
//! prefixes, candidate addresses, the control client (a request it refuses, and why a session ended), and
//! the sync server (why a session ended).

use std::net::IpAddr;
use std::time::Duration;

use hopak_proto::{AddressError, CandidateClass, FrameError, NodeId, Serial};
use hopak_trust::SignedError;

use crate::control::{MessageKind, Phase};
use crate::defense::{BanKeyParseError, DefenseSettingError};
use crate::edge::EdgeConfigError;
use crate::edge_dns::EdgeDnsError;
use crate::tunnel::TunnelSettingError;

/// Maximum number of characters from a rejected untrusted setting or target text kept in an error.
pub(crate) const MAX_ERROR_GOT_CHARS: usize = 64;

/// Truncates an untrusted rejected text snippet to [`MAX_ERROR_GOT_CHARS`] scalar values without
/// cloning oversized inputs onto the heap.
pub(crate) fn truncate_error_got(raw: &str) -> String {
    if raw.len() <= MAX_ERROR_GOT_CHARS {
        raw.to_owned()
    } else {
        raw.chars().take(MAX_ERROR_GOT_CHARS).collect()
    }
}

/// Why a WireGuard backend could not do what it was asked (DESIGN.md section 5.2).
///
/// It is the error of the [`WgBackend`](crate::WgBackend) port, owned by the port: the three kinds a
/// driver can act on, and one for everything else. A backend maps what it can to the first three by kind.
/// For the rest it renders the whole cause chain into [`Self::Other`], which is the one place in the
/// workspace where a cause becomes text: the port is shared by a netlink backend and a userspace engine,
/// whose error types have nothing in common.
///
/// A driver does not feed a failed operation back into the core: the next snapshot and the probe time-out
/// show it (section 12.2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WgError {
    /// The device does not exist: the interface is gone, or the engine was stopped.
    #[error("the WireGuard device does not exist")]
    NoDevice,
    /// The process may not configure the device.
    #[error("not permitted to configure the WireGuard device")]
    Permission,
    /// The device cannot take the request now; the same request may succeed later.
    #[error("the WireGuard device is busy")]
    Busy,
    /// Anything else, as the rendered cause chain of the backend's own error.
    #[error("the WireGuard backend failed: {0}")]
    Other(String),
}

/// Why no netmap can be built for a node (DESIGN.md section 12.2).
///
/// A policy that cannot be used is no such reason: the netmap then enforces the policy without a rule
/// and says why ([`Netmap::policy`](crate::Netmap::policy)).
///
/// The driver acts on the two refusals about the node itself in opposite ways (section 12.2): after
/// [`Self::NotAMember`] it empties its devices, and after [`Self::Contested`] it keeps the netmap it last
/// applied, because the next serial may bring the node back as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NetmapError {
    /// The state holds no roster yet.
    #[error("no roster is held yet")]
    NoRoster,
    /// No roster held at the serial in force lists this node as a member: it was revoked or never
    /// confirmed.
    #[error("node {node} is no member in force of roster {serial}")]
    NotAMember {
        /// The node the netmap was asked for.
        node: NodeId,
        /// The serial of the roster in force.
        serial: Serial,
    },
    /// Rosters of the serial in force disagree about this node's own entry, and it is no host that stays
    /// a peer restricted to the control and sync ports (DESIGN.md section 3.2). The entry is withheld
    /// until the next serial settles it.
    #[error("the rosters of serial {serial} disagree about the entry of node {node}")]
    Contested {
        /// The node the netmap was asked for.
        node: NodeId,
        /// The serial of the roster in force.
        serial: Serial,
    },
    /// An entry of the roster has no address in the roster's own plan. A roster that `hopak-proto`
    /// validated holds no such entry, so this shows a defect, not a hostile roster.
    #[error("roster {serial} holds an entry without an address in its plan")]
    Address {
        /// The serial of the roster in force.
        serial: Serial,
        /// What the address plan refused.
        source: AddressError,
    },
}

/// Why an address and a length are no IP prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IpNetError {
    /// The length is more than the address has bits.
    #[error("a prefix length of {got} is above {max}, the bits of the address")]
    PrefixLen {
        /// The length given.
        got: u8,
        /// The bits of an address of that family.
        max: u8,
    },
    /// The address has a bit set past the prefix length.
    #[error("{addr}/{prefix_len} has host bits set")]
    HostBits {
        /// The address given.
        addr: IpAddr,
        /// The length given.
        prefix_len: u8,
    },
}

/// Why a candidate address is dropped (DESIGN.md section 6.2, "Sanitisation").
///
/// It names the rule and not the address: whoever logs the refusal holds the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CandidateError {
    /// The port is 0.
    #[error("the candidate has port 0")]
    Port,
    /// The address is the unspecified one, `0.0.0.0` or `::`.
    #[error("the candidate is the unspecified address")]
    Unspecified,
    /// The address is a loopback address.
    #[error("the candidate is a loopback address")]
    Loopback,
    /// The address is a multicast address.
    #[error("the candidate is a multicast address")]
    Multicast,
    /// The address is the IPv4 broadcast address.
    #[error("the candidate is the broadcast address")]
    Broadcast,
    /// The address is link-local.
    #[error("the candidate is a link-local address")]
    LinkLocal,
    /// The address lies inside the mesh IPv4 prefix or the mesh ULA /48: an endpoint there would route
    /// WireGuard's own datagrams back into the tunnel.
    #[error("the candidate lies inside the mesh prefixes")]
    InsideMesh,
    /// The address is private, and private addresses are accepted as local candidates only.
    #[error("the candidate is a private address in the class {class}, and only a local one may be")]
    Private {
        /// The class the candidate came in.
        class: CandidateClass,
    },
}

/// Why the control client refused a request of its driver (DESIGN.md section 4.2). Each is a fault of the
/// driver, not of the server, and leaves the session as it was.
#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    /// A hello signature was handed in while the client asked for none: before the `Challenge`, or a
    /// second time.
    #[error("no hello signature was asked for, the session is {phase}")]
    NoSignatureAsked {
        /// Where the session was.
        phase: Phase,
    },
    /// The hello signature does not verify under the key the form names: the driver signed with another
    /// key (an identity key on an enrolment stream, say) or another hello.
    #[error("the hello signature does not verify under the key of this stream's form")]
    Signature {
        /// What the check found.
        #[source]
        source: SignedError,
    },
    /// `Enrol` was asked of a stream that is not an enrolment stream. A member's stream never sends one.
    #[error("only an enrolment stream sends Enrol")]
    NotEnrolment,
    /// `Enrol` was asked before the server answered the `Auth`, or after the session ended.
    #[error("the enrolment stream cannot send Enrol while it is {phase}")]
    NotEstablished {
        /// Where the session was.
        phase: Phase,
    },
    /// `Enrol` was sent on this stream already. An enrolment stream sends one.
    #[error("this enrolment stream has sent its Enrol already")]
    EnrolSent,
}

/// How the server broke the protocol of the control stream, so that the client ended the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Violation {
    /// A message that has no place where the session was, such as an `Update` before the `Challenge`.
    #[error("the server sent {got} while the session was {phase}")]
    Unexpected {
        /// Where the session was.
        phase: Phase,
        /// What arrived.
        got: MessageKind,
    },
    /// The `Challenge` holds no nonce of 32 bytes.
    #[error("the challenge holds a nonce of {got} bytes, not 32")]
    Nonce {
        /// The length of the nonce that arrived.
        got: usize,
    },
    /// The server's `Hello` names another mesh.
    #[error("the server's hello names another mesh")]
    OtherMesh,
}

/// Why a control session ended (DESIGN.md section 4.2). The driver closes the stream and reconnects after a
/// [`Backoff`](crate::control::Backoff) pause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CloseReason {
    /// A length prefix announced more than a frame may hold: nothing was buffered for it, and the next
    /// frame cannot be found.
    #[error("the server's framing broke")]
    Framing {
        /// What the frame decoder found.
        #[source]
        source: FrameError,
    },
    /// A frame of the client's own could not be encoded. It shows a defect, not a hostile server.
    #[error("a frame to the server could not be encoded")]
    Encode {
        /// What the frame encoder refused.
        #[source]
        source: FrameError,
    },
    /// The server broke the protocol.
    #[error("the server broke the control protocol")]
    Protocol {
        /// How.
        #[source]
        source: Violation,
    },
    /// The server answered with a `Notice` before the session was established.
    #[error("the server refused the session")]
    Refused {
        /// How long the server asked the client to wait, if it said.
        retry_after: Option<Duration>,
    },
    /// The handshake did not complete within its time-out.
    #[error("the server did not complete the handshake within {secs} s")]
    HandshakeTimedOut {
        /// The time-out in seconds.
        secs: u64,
    },
    /// Nothing arrived from the server for too long: it answered none of the last pings.
    #[error("nothing arrived from the server for {secs} s")]
    Silent {
        /// The limit in seconds.
        secs: u64,
    },
    /// The server closed the stream.
    #[error("the server closed the stream{}", if *.mid_frame { " inside a frame" } else { "" })]
    Ended {
        /// Whether it closed it inside a frame.
        mid_frame: bool,
    },
}

/// Why a sync server ended a session (DESIGN.md sections 4.3 and 13.3). The driver closes the stream; the
/// client may come back with its next `Head`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ServerClose {
    /// A length prefix announced more than a frame may hold: nothing was buffered for it, and the next
    /// frame cannot be found.
    #[error("the client's framing broke")]
    Framing {
        /// What the frame decoder found.
        #[source]
        source: FrameError,
    },
    /// A frame of the server's own could not be encoded. It shows a defect, not a hostile client.
    #[error("a frame to the client could not be encoded")]
    Encode {
        /// What the frame encoder refused.
        #[source]
        source: FrameError,
    },
    /// A message other than `Hello`, `Ping` or `Pong` came before the client's `Hello`.
    #[error("the client sent {got} before its hello")]
    BeforeHello {
        /// What arrived.
        got: MessageKind,
    },
    /// The client's `Hello` names another mesh, or none.
    #[error("the client's hello names another mesh")]
    OtherMesh,
    /// The client's `Hello` names another node than the one whose app address the stream comes from.
    #[error("the client's hello names node {got}, not the node its stream comes from")]
    OtherNode {
        /// The node id the `Hello` named.
        got: u32,
    },
    /// No `Hello` arrived within the handshake's time-out.
    #[error("the client sent no hello within {secs} s")]
    HandshakeTimedOut {
        /// The time-out in seconds.
        secs: u64,
    },
    /// Nothing arrived from the client for too long.
    #[error("nothing arrived from the client for {secs} s")]
    Silent {
        /// The limit in seconds.
        secs: u64,
    },
    /// The client closed the stream.
    #[error("the client closed the stream{}", if *.mid_frame { " inside a frame" } else { "" })]
    Ended {
        /// Whether it closed it inside a frame.
        mid_frame: bool,
    },
}

/// Why a DNS datagram is not a query the responder answers in full (DESIGN.md section 7.4).
///
/// The first three leave nothing to answer: the datagram is dropped ([`Self::answered`] is false). Every
/// other one is answered with a bare header: NOTIMP for [`Self::Opcode`], FORMERR for the rest. It says what
/// was wrong and never carries the datagram's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QueryError {
    /// The datagram ends inside the 12-byte header.
    #[error("datagram is {len} bytes long, shorter than the 12-byte header")]
    TooShort {
        /// The datagram's length.
        len: usize,
    },
    /// The datagram is over the limit of [`crate::dns::MAX_MESSAGE_LEN`].
    #[error("datagram is {len} bytes long, the limit is {max}", max = crate::dns::MAX_MESSAGE_LEN)]
    TooLong {
        /// The datagram's length.
        len: usize,
    },
    /// The datagram has the response bit set. It is never answered, so that two responders cannot answer
    /// each other.
    #[error("the datagram is a response, not a query")]
    Response,
    /// The opcode is not QUERY (0).
    #[error("opcode {opcode} is not QUERY")]
    Opcode {
        /// The opcode found.
        opcode: u8,
    },
    /// The query does not hold exactly one question.
    #[error("{count} questions, not one")]
    Questions {
        /// The question count of the header.
        count: u16,
    },
    /// The query holds answer or authority records.
    #[error("a query with {answers} answer and {authority} authority records")]
    Records {
        /// The answer count of the header.
        answers: u16,
        /// The authority count of the header.
        authority: u16,
    },
    /// The query holds more than one additional record.
    #[error("{count} additional records, at most one OPT record is taken")]
    Additional {
        /// The additional count of the header.
        count: u16,
    },
    /// The datagram ends inside the question or the OPT record.
    #[error("the datagram ends inside a record")]
    Truncated,
    /// A label of the question starts with a compression pointer or an extended label type: nothing
    /// precedes the question that a pointer could name.
    #[error("label byte {byte:#04X} in the question is a compression pointer or an extended label type")]
    Label {
        /// The length byte found.
        byte: u8,
    },
    /// The question's name is longer than 255 bytes in wire form.
    #[error("the question's name is longer than 255 bytes")]
    NameTooLong,
    /// The additional record is not an OPT record.
    #[error("the additional record has type {rtype}, not OPT (41)")]
    NotOpt {
        /// The record's type.
        rtype: u16,
    },
    /// The OPT record is owned by a name other than the root.
    #[error("the OPT record is not owned by the root")]
    OptOwner,
    /// Bytes follow the last record the header announces.
    #[error("{extra} bytes after the last record")]
    Trailing {
        /// How many.
        extra: usize,
    },
}

impl QueryError {
    /// Whether the datagram gets an answer: false for a datagram without a whole header, over the limit or
    /// with the response bit set.
    pub const fn answered(self) -> bool {
        !matches!(
            self,
            Self::TooShort { .. } | Self::TooLong { .. } | Self::Response
        )
    }
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<QueryError>();
    // The responder decodes one datagram at a time on the agent's one thread.
    assert!(size_of::<QueryError>() <= 16, "keep the Err side small");
    is_error::<WgError>();
    is_error::<NetmapError>();
    is_error::<IpNetError>();
    is_error::<CandidateError>();
    is_error::<ControlError>();
    is_error::<Violation>();
    is_error::<CloseReason>();
    is_error::<ServerClose>();
    is_error::<DefenseSettingError>();
    is_error::<BanKeyParseError>();
    is_error::<TunnelSettingError>();
    is_error::<EdgeConfigError>();
    is_error::<EdgeDnsError>();
    assert!(size_of::<WgError>() <= 64, "keep the Err side small");
    assert!(size_of::<ControlError>() <= 128, "keep the Err side small");
    assert!(size_of::<Violation>() <= 24, "keep the Err side small");
    assert!(size_of::<CloseReason>() <= 24, "a close reason is plain data");
    assert!(size_of::<ServerClose>() <= 24, "a close reason is plain data");
    // The sanitiser runs for every candidate of every offer, and the prefix check for every allowed
    // address a backend reads back.
    assert!(
        size_of::<CandidateError>() <= 2,
        "a candidate refusal is a reason and nothing more"
    );
    assert!(size_of::<IpNetError>() <= 24, "keep the Err side small");
    assert!(size_of::<NetmapError>() <= 48, "keep the Err side small");
    assert!(size_of::<DefenseSettingError>() <= 64, "keep the Err side small");
    assert!(size_of::<BanKeyParseError>() <= 64, "keep the Err side small");
    assert!(size_of::<TunnelSettingError>() <= 64, "keep the Err side small");
    assert!(size_of::<EdgeConfigError>() <= 64, "keep the Err side small");
    assert!(size_of::<EdgeDnsError>() <= 64, "keep the Err side small");
};
