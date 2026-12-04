//! The agent's errors, one enum per failure domain. Their cause chains are rendered with
//! [`hopak_proto::chain`].

use std::error::Error;
use std::io;
use std::path::PathBuf;

use hopak_core::control::{CloseReason, ServerClose};
use hopak_core::{BackendKind, DeviceId, WgError};
use hopak_host::HostError;
#[cfg(feature = "backend-kernel")]
use hopak_kernel::KernelError;
use hopak_proto::{FrameError, MeshId, NodeId, TokenError, WallTime};
#[cfg(feature = "backend-quinn")]
use hopak_quinn::QuinnError;
use hopak_trust::KeyError;

/// Why a file of the state directory could not be read or written: a key, the anchor, a spoke's key.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// Reading or writing the file failed.
    #[error("{action} {path}")]
    Io {
        /// What was being done: "reading", "writing", "creating the directory".
        action: &'static str,
        /// The file or directory.
        path: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// A key file does not hold exactly one key. It is never replaced: a new key would be another node.
    #[error("key file {path} holds {len} bytes, not a key of 32")]
    KeyLength {
        /// The file.
        path: PathBuf,
        /// Its length.
        len: u64,
    },
    /// The operating system gave no random bytes for a new key.
    #[error("no random bytes for {what}")]
    Random {
        /// What the bytes were for.
        what: &'static str,
        /// What the system reported.
        #[source]
        source: getrandom::Error,
    },
    /// The anchor file is not in the one form the agent writes.
    #[error("anchor file {path}: line {line} is not as the agent writes it")]
    AnchorSyntax {
        /// The file.
        path: PathBuf,
        /// The line at fault, from 1.
        line: usize,
    },
    /// The join file is not in the one form the agent writes.
    #[error("join file {path}: line {line} is not as the agent writes it")]
    JoinSyntax {
        /// The file.
        path: PathBuf,
        /// The line at fault, from 1.
        line: usize,
    },
    /// The state directory holds both the anchor of `hopak admin init` and the join file of `hopak join`:
    /// one node belongs to one mesh, by one of the two.
    #[error("the state directory {dir} holds both an anchor and a join file")]
    TwoAnchors {
        /// The state directory.
        dir: PathBuf,
    },
    /// The `settings` file in the state directory has invalid syntax or an invalid certificate file.
    #[error("settings file {path}: line {line} ({detail})")]
    SettingsSyntax {
        /// The file at fault.
        path: PathBuf,
        /// The 1-based line number (0 for binary DER certificate files).
        line: usize,
        /// Why the entry was rejected.
        detail: String,
    },
}

/// Why a `LocalJoin` was refused before anything was written (DESIGN.md sections 3.3, 3.4 and 13.6). No
/// variant holds any part of the token: the token's own errors name a field and a rule, never a value.
#[derive(Debug, thiserror::Error)]
pub enum JoinError {
    /// The text is no join token, or the token breaks a rule of DESIGN.md section 13.2.
    #[error("the join token cannot be used")]
    Token {
        /// What the token codec found.
        #[source]
        source: TokenError,
    },
    /// The token lapsed: the agent's wall clock is at or past its `not_after`.
    #[error("the join token lapsed at {not_after}; ask the owner for a new one")]
    Lapsed {
        /// When it lapsed, in seconds since 1970.
        not_after: WallTime,
    },
    /// The token's introducer is not the coordinator host: a newcomer that enrols through a relay is
    /// milestone 3's (DESIGN.md section 3.3).
    #[error(
        "the token's introducer, node {introducer}, is not the coordinator host, node {coordinator}: \
         joining through another introducer is not built yet"
    )]
    Introducer {
        /// The introducer's node id.
        introducer: NodeId,
        /// The coordinator host's node id.
        coordinator: NodeId,
    },
    /// A dial-out token (DESIGN.md section 3.3).
    #[error("dial-out invites are not built yet")]
    DialOut,
    /// The invite's keys could not be derived from the seed.
    #[error("the invite's keys cannot be derived from the token")]
    Keys {
        /// What the derivation reported.
        #[source]
        source: KeyError,
    },
}

/// Why a cache generation could not be used or written (DESIGN.md section 4.4).
#[derive(Debug, thiserror::Error)]
pub enum CacheError {
    /// Reading the file failed.
    #[error("reading cache generation {path}")]
    Read {
        /// The file.
        path: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// Writing, syncing or renaming failed.
    #[error("writing the cache {path}")]
    Write {
        /// The file or directory.
        path: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// The file is longer than any cache the agent writes.
    #[error("cache generation {path} is {len} bytes long, the limit is {max}")]
    TooLong {
        /// The file.
        path: PathBuf,
        /// Its length.
        len: u64,
        /// The limit.
        max: usize,
    },
    /// The file does not start with the cache's magic.
    #[error("cache generation {path} is no hopak cache")]
    NotACache {
        /// The file.
        path: PathBuf,
    },
    /// The file has a format version this agent does not read.
    #[error("cache generation {path} has format version {got}; this agent reads version {known}")]
    UnknownVersion {
        /// The file.
        path: PathBuf,
        /// The version found.
        got: u8,
        /// The version this agent writes.
        known: u8,
    },
    /// The file is shorter or longer than its header says.
    #[error("cache generation {path} is {got} bytes long, its header says {expected}")]
    Length {
        /// The file.
        path: PathBuf,
        /// The length the header gives, header included.
        expected: usize,
        /// The length found.
        got: usize,
    },
    /// The checksum does not match the content.
    #[error("cache generation {path} fails its checksum")]
    Checksum {
        /// The file.
        path: PathBuf,
    },
    /// The content is not the message the agent writes.
    #[error("cache generation {path} does not decode")]
    Decode {
        /// The file.
        path: PathBuf,
        /// What the protobuf decoder found.
        #[source]
        source: prost::DecodeError,
    },
    /// The state is too large to be written as one generation.
    #[error("the cache would be {len} bytes long, the limit is {max}")]
    StateTooLong {
        /// The encoded length.
        len: usize,
        /// The limit.
        max: usize,
    },
}

/// Why a message of the agent's local socket could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum LocalError {
    /// Connecting to the socket failed.
    #[error("connecting to {path}")]
    Connect {
        /// The socket.
        path: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// Reading or writing the stream failed.
    #[error("the local socket's stream failed")]
    Stream {
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// The other side took longer than the time-out.
    #[error("no answer within {secs} s")]
    TimedOut {
        /// The time-out in seconds.
        secs: u64,
    },
    /// The other side closed the stream.
    #[error("the other side closed the stream")]
    Closed,
    /// The framing broke: a length over the limit.
    #[error("the framing of the local socket broke")]
    Framing {
        /// What the frame decoder found.
        #[source]
        source: FrameError,
    },
    /// A message is longer than a frame may be.
    #[error("a message of {len} bytes does not fit a frame")]
    TooLong {
        /// The encoded length.
        len: usize,
    },
    /// A frame is not the message it should be.
    #[error("a frame of the local socket does not decode")]
    Decode {
        /// What the protobuf decoder found.
        #[source]
        source: prost::DecodeError,
    },
}

/// Why a spoke's preshared key could not be kept (DESIGN.md section 9.1, step 3).
#[derive(Debug, thiserror::Error)]
pub enum PskError {
    /// The key file could not be read, written or removed.
    #[error("{action} the key of spoke {node} at {path}")]
    Io {
        /// What was being done.
        action: &'static str,
        /// The spoke.
        node: NodeId,
        /// The file.
        path: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// The directory of the keys could not be read or created.
    #[error("reading the spoke keys in {path}")]
    Dir {
        /// The directory.
        path: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
}

/// Why a gateway's agent refused to prepare a device for the authority machine to sign (DESIGN.md section
/// 9.1, shape 2; decision-log row 161). The text reaches the owner through `hopak device prepare`, so it
/// says what to do; it never holds the preshared key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PrepareRefusal {
    /// The agent belongs to no mesh yet.
    #[error("this agent belongs to no mesh yet: run hopak join first")]
    NoMesh,
    /// The agent holds no roster yet.
    #[error("this agent holds no roster yet: wait until it has one (hopak status shows it)")]
    NoRoster,
    /// The cache could not be read at start, so the agent takes nothing.
    #[error("the cache could not be read: this agent accepts nothing until a restore or a new join")]
    NotAccepting,
    /// The roster in force does not list this node as a member.
    #[error("this computer (node {node}) is no member of roster {serial}")]
    NotAMember {
        /// This node.
        node: NodeId,
        /// The roster in force.
        serial: u64,
    },
    /// This node is a member without the gateway role.
    #[error(
        "this computer, {name:?} (node {node}), has no gateway role in roster {serial}: only a gateway takes \
         devices, and a computer gets the role when it is invited with --role gateway"
    )]
    NoGatewayRole {
        /// Its name.
        name: String,
        /// This node.
        node: NodeId,
        /// The roster in force.
        serial: u64,
    },
    /// The member entry has no `spoke_endpoint`, which every device's configuration needs.
    #[error(
        "this gateway has no address for devices in roster {serial}: on the computer with the authority \
         key, run sudo hopak admin node set {name} --device-endpoint followed by its public name or address"
    )]
    NoSpokeEndpoint {
        /// This member's name.
        name: String,
        /// The roster in force.
        serial: u64,
    },
    /// The name is not one a roster takes.
    #[error("{name:?} is no device name: 1 to 63 of a-z, 0-9 and -, with no - at either end")]
    BadName {
        /// The name as given, cut short and cleaned.
        name: String,
    },
    /// The name is taken by an entry of the roster, or by another prepared device.
    #[error("the name {name:?} is taken {by}")]
    NameTaken {
        /// The name.
        name: String,
        /// Where: "in roster 7", "by another device waiting here".
        by: String,
    },
    /// The device's public key is held by an entry of the roster, or by another prepared device.
    #[error("the device's public key is held already {by}: each device needs a key of its own")]
    KeyHeld {
        /// Where.
        by: String,
    },
    /// A field of the request has the wrong length.
    #[error("{what} is 32 bytes, not {len}")]
    Length {
        /// "a public key", "a preshared key".
        what: &'static str,
        /// The length given.
        len: usize,
    },
    /// As many devices wait as the agent holds.
    #[error("{max} devices wait to be signed here already: let one finish, or stop its hopak device prepare")]
    Full {
        /// The bound.
        max: usize,
    },
}

/// Why the devices could not be brought to a netmap. The device that failed is unknown to its
/// `DeviceSync` and is brought back from a snapshot by the next apply (DESIGN.md section 12.2).
#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    /// A WireGuard device refused a step.
    #[error("device {device}")]
    Device {
        /// The device.
        device: DeviceId,
        /// What the backend reported.
        #[source]
        source: WgError,
    },
    /// The host adapter failed.
    #[error("the host's addresses, routes or filter")]
    Host {
        /// What the adapter reported.
        #[source]
        source: HostError,
    },
}

/// Why the agent could not start or had to stop. Nothing received from the network or from the local socket
/// is among them (DESIGN.md section 12.4): a refused object or request is answered and logged.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    /// A file of the state directory could not be used.
    #[error("the state directory cannot be used")]
    State(#[from] StateError),
    /// The cache could not be written. The agent goes on; this is reported where it happened.
    #[error("the cache could not be written")]
    Cache(#[from] CacheError),
    /// A spoke key could not be kept.
    #[error("a spoke key could not be kept")]
    Psk(#[from] PskError),
    /// The local socket could not be bound.
    #[error("binding the local socket {path}")]
    Bind {
        /// The socket.
        path: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// A WireGuard device could not be opened.
    #[cfg(feature = "backend-kernel")]
    #[error("opening a WireGuard device")]
    Kernel(#[from] KernelError),
    /// A QUIC tunnel device (`hopak-quinn`) could not be opened or configured.
    #[cfg(feature = "backend-quinn")]
    #[error("opening a QUIC tunnel device")]
    Quinn(#[from] QuinnError),
    /// The configured tunnel backend was not compiled into this binary.
    #[error("tunnel backend `{backend}` is not compiled into this build")]
    BackendUnavailable {
        /// The requested backend excluded at compile time.
        backend: BackendKind,
    },
    /// The host adapter could not be opened.
    #[error("opening the host adapter")]
    Host(#[from] HostError),
    /// A blocking task ended without its result. Only a panic does that, and a release build aborts on one.
    #[error("a blocking task was lost")]
    Lost {
        /// What Tokio reported.
        #[source]
        source: tokio::task::JoinError,
    },
    /// The state directory belongs to another mesh than the one asked for.
    #[error("the agent belongs to mesh {held} as node {node}")]
    OtherMesh {
        /// The mesh of the anchor on disk.
        held: MeshId,
        /// The agent's node id there.
        node: NodeId,
    },
    /// A signal handler could not be installed.
    #[error("installing a signal handler")]
    Signal {
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// Core dumps could not be disabled at startup (ISSUES #50).
    #[error("{action}")]
    CoreDump {
        /// What was being set.
        action: &'static str,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
}

/// Why a peer-sync session ended before it was done (DESIGN.md section 4.3, decision-log row 130): for the
/// log and for `status`, which renders the chain.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SyncError {
    /// The stream could not be opened.
    #[error("connecting")]
    Connect {
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// The stream did not open in time.
    #[error("no connection in {secs} s")]
    ConnectTimedOut {
        /// The time-out in seconds.
        secs: u64,
    },
    /// Reading the stream failed.
    #[error("reading")]
    Read {
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// Writing the stream failed.
    #[error("writing")]
    Write {
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// A write made no progress in time.
    #[error("no progress writing in {secs} s")]
    WriteTimedOut {
        /// The time-out in seconds.
        secs: u64,
    },
    /// The peer sent too many objects the rules refused (decision-log row 107).
    #[error("closed after {count} refused objects")]
    Refusals {
        /// How many it sent.
        count: usize,
    },
    /// The peer sent too many objects that changed nothing: copies of what this agent holds, each of which
    /// costs a signature check, or freshness statements, which an honest peer does not send.
    #[error("closed after {count} objects that changed nothing")]
    Unchanged {
        /// How many it sent.
        count: usize,
    },
    /// The peer sent too many objects that changed the state although an object of the same signer had
    /// changed it before in the session, such as records of its own with a rising `seq`: each costs a full
    /// change of the agent's state, and an honest peer sends each node's record once.
    #[error("closed after {count} objects whose signer had already changed the state in this session")]
    Repeats {
        /// How many it sent.
        count: usize,
    },
    /// The session went on past its limit: the client's or the server's.
    #[error("cut after {secs} s")]
    Cut {
        /// The limit in seconds.
        secs: u64,
    },
    /// The agent stopped, or dropped the session.
    #[error("the agent stopped")]
    Stopped,
    /// The client's session asked for a signature, which the unauthenticated form never does.
    #[error("the session asked for a hello signature")]
    Signature,
    /// The client's end closed the session: the peer broke the protocol, timed out or closed the stream.
    #[error("the sync session ended")]
    Client {
        /// Why.
        #[source]
        source: CloseReason,
    },
    /// The server's end closed the session.
    #[error("the sync session ended")]
    Server {
        /// Why.
        #[source]
        source: ServerClose,
    },
}

const _: () = {
    const fn is_error<T: Error + Send + Sync + 'static>() {}
    is_error::<StateError>();
    is_error::<CacheError>();
    is_error::<LocalError>();
    is_error::<PskError>();
    is_error::<DeviceError>();
    is_error::<JoinError>();
    is_error::<AgentError>();
    is_error::<SyncError>();
};
