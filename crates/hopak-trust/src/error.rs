//! The crate's errors, one enum per failure domain: keys, signed objects, sealed files, and one for each
//! kind of object that the state of a mesh refuses.
//!
//! Each says what was wrong with the input and names a key by its key id. None carries a payload, a
//! signature, a passphrase, a plaintext or any other part of a secret.

use hopak_proto::{
    CrlNumber, KeyId, MeshId, NodeId, ObjectError, RecordSeq, RosterHash, Serial, SigAlg, SignedKind,
    ValidationError, ValueError, WallTime, WgPublicKey,
};

use crate::outcome::{Alarm, KeyHolder};
use crate::seal::{KdfMode, SealPurpose, VERSION, VERSION_V2};
use crate::state::MAX_CONTENDERS;

/// A cause from a dependency whose type is kept out of this crate's interface.
pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Why a key cannot be used, or could not be derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The bytes of a signature public key are not a point of its curve.
    #[error("signature key {key_id} is not a point of the curve")]
    NotAPoint {
        /// The key id of the bytes that were offered as a key.
        key_id: KeyId,
    },
    /// A signature public key of small order. Signatures exist that verify under such a key for almost any
    /// message, so it proves nothing (DESIGN.md section 13.1).
    #[error("signature key {key_id} has small order")]
    SmallOrder {
        /// The key id of the key.
        key_id: KeyId,
    },
    /// The bytes are a point of the curve in another encoding than its one canonical form: the y coordinate
    /// is not below the field prime (RFC 8032 section 5.1.3). Such bytes would be a second name, with a
    /// second key id, for a key that already has one (DESIGN.md section 13.1).
    #[error("signature key {key_id} is not the canonical encoding of its point")]
    NotCanonical {
        /// The key id of the bytes that were offered as a key.
        key_id: KeyId,
    },
    /// HKDF refused to produce a key. It refuses only an output longer than 8160 bytes and is asked for 32,
    /// so no caller has seen this; the variant exists because this crate holds no panicking call.
    #[error("the key derivation produced no key")]
    Derivation,
    /// The signing key has been revoked by the active mesh CRL.
    #[error("signature key {key_id} is revoked by the mesh CRL")]
    Revoked {
        /// The key id of the revoked key.
        key_id: KeyId,
    },
}

/// Why a signed object was refused (DESIGN.md sections 3.2 and 13.1).
///
/// Every variant but the last two is raised before the payload is decoded. [`SignedError::Invalid`] and
/// [`SignedError::Mesh`] are raised after the signature has verified, so they are the signer's doing: only
/// they may be reported as the fault of the key they name.
#[derive(Debug, thiserror::Error)]
pub enum SignedError {
    /// The bytes are no `Signed` message, or the `Signed` or its payload is over its size limit. Nothing was
    /// hashed for it.
    #[error(transparent)]
    Decode(#[from] ObjectError),
    /// The envelope has another kind than the place it arrived in takes: a node record in the list of
    /// rosters, say, or a kind number this version does not know.
    #[error("signed object has kind {got}, expected {} ({expected})", .expected.number())]
    Kind {
        /// The kind that was expected.
        expected: SignedKind,
        /// The kind number found.
        got: u32,
    },
    /// A field of the envelope does not convert to its type: an algorithm number this version does not know,
    /// a key id or a signature of the wrong length.
    #[error("signed {kind}: {field}: {error}")]
    Envelope {
        /// The kind of object.
        kind: SignedKind,
        /// The field, as the schema names it.
        field: &'static str,
        /// Why the value does not convert.
        error: ValueError,
    },
    /// The key the object was to be checked against is not the key its envelope names.
    #[error("{kind} names key {named} as its signer and was checked against key {offered}")]
    KeyId {
        /// The kind of object.
        kind: SignedKind,
        /// The key id in the envelope.
        named: KeyId,
        /// The key id of the key that was offered.
        offered: KeyId,
    },
    /// The algorithm the envelope or the signature states is not the algorithm of the key. The algorithm
    /// always comes from the key (DESIGN.md section 3.1).
    #[error("{kind} is signed with {stated} and key {key_id} is a key of {key}")]
    Alg {
        /// The kind of object.
        kind: SignedKind,
        /// The key id of the key that was offered.
        key_id: KeyId,
        /// The algorithm the envelope or the signature states.
        stated: SigAlg,
        /// The algorithm of the key.
        key: SigAlg,
    },
    /// The key cannot verify anything.
    #[error("{kind} cannot be verified")]
    Key {
        /// The kind of object.
        kind: SignedKind,
        /// What is wrong with the key.
        source: KeyError,
    },
    /// The signature does not verify under the key, by the strict rules.
    #[error("{kind} signature does not verify under key {key_id}")]
    Signature {
        /// The kind of object.
        kind: SignedKind,
        /// The key id of the key the signature was checked against.
        key_id: KeyId,
    },
    /// The signature verifies and the payload is not a valid object of its kind. For a roster whose cause
    /// is [`ValidationError::UnknownFormat`], the node keeps its last roster and reports that an upgrade is
    /// required (DESIGN.md section 3.2).
    #[error("{kind} signed by key {key_id} is not a valid object")]
    Invalid {
        /// The kind of object.
        kind: SignedKind,
        /// The key id of the signer.
        key_id: KeyId,
        /// The rule the payload breaks.
        source: Box<ValidationError>,
    },
    /// The signature verifies for this mesh and the payload names another one.
    #[error("{kind} signed by key {key_id} for mesh {expected} names mesh {got}")]
    Mesh {
        /// The kind of object.
        kind: SignedKind,
        /// The key id of the signer.
        key_id: KeyId,
        /// The mesh the signature was checked for.
        expected: MeshId,
        /// The mesh the payload names.
        got: MeshId,
    },
}

/// Why a sealed file could not be written or opened (DESIGN.md section 13.1).
#[derive(Debug, thiserror::Error)]
pub enum SealError {
    /// The bytes do not start as a sealed file does.
    #[error("not a sealed file")]
    NotSealed,
    /// The file ends before its header does, or before the sealed content its header announces.
    #[error("sealed file is truncated: it has {len} bytes and needs {need}")]
    Truncated {
        /// The length of the file.
        len: usize,
        /// The length it must have.
        need: usize,
    },
    /// The file has a version this code does not read. Nothing after the version byte was judged.
    #[error("sealed file has version {got} and this version reads version {known}", known = VERSION)]
    UnknownVersion {
        /// The version found.
        got: u8,
    },
    /// The header is not the header that was written: its check value does not match its fields.
    #[error("the header of the sealed file was changed or damaged")]
    HeaderChanged,
    /// The Argon2id parameters are below the floor of DESIGN.md section 13.1, so a key derived with them
    /// would be too cheap to guess.
    #[error("Argon2id with {memory_kib} KiB, {passes} passes and {lanes} lanes is below the floor")]
    WeakParams {
        /// The memory in KiB.
        memory_kib: u32,
        /// The number of passes.
        passes: u32,
        /// The number of lanes.
        lanes: u32,
    },
    /// The Argon2id parameters are above what this version is willing to run for a file's header.
    #[error("Argon2id with {memory_kib} KiB, {passes} passes and {lanes} lanes is above the limit")]
    HeavyParams {
        /// The memory in KiB.
        memory_kib: u32,
        /// The number of passes.
        passes: u32,
        /// The number of lanes.
        lanes: u32,
    },
    /// The file is longer than its header says.
    #[error("sealed file has {extra} bytes after its sealed content")]
    TrailingBytes {
        /// The number of bytes too many.
        extra: usize,
    },
    /// The plaintext is longer than a sealed file holds.
    #[error("{len} bytes are too many to seal, the limit is {max}", max = u32::MAX)]
    TooLong {
        /// The length of the plaintext.
        len: usize,
    },
    /// The memory that the Argon2id parameters ask for could not be had.
    #[error("no memory for Argon2id with {memory_kib} KiB")]
    OutOfMemory {
        /// The memory asked for, in KiB.
        memory_kib: u32,
    },
    /// Argon2id refused its input, which only a passphrase of 4 GiB or more brings about.
    #[error("deriving the key of the sealed file")]
    Kdf {
        /// What Argon2id reported.
        source: BoxError,
    },
    /// The authentication tag does not verify: the passphrase is wrong, or the sealed content after the
    /// header was changed. Nothing can tell the two apart.
    #[error("wrong passphrase, or the sealed content was changed")]
    WrongPassphrase,
    /// `open_v2` was given a version byte other than `VERSION_V2`.
    #[error("sealed file has version {got} and v2 opener reads version {known}", known = VERSION_V2)]
    UnknownV2Version {
        /// The version found.
        got: u8,
    },
    /// The v2 header carries an unknown `SealPurpose` code.
    #[error("sealed file carries unknown purpose code {got}")]
    UnknownPurpose {
        /// Raw purpose byte.
        got: u8,
    },
    /// The v2 header carries an unknown `KdfMode` code.
    #[error("sealed file carries unknown KDF mode {got}")]
    UnknownKdfMode {
        /// Raw KDF mode byte.
        got: u8,
    },
    /// Reserved v2 header flags are non-zero.
    #[error("sealed file carries unsupported header flags {flags:#06X}")]
    NonZeroFlags {
        /// Raw big-endian flags word.
        flags: u16,
    },
    /// The sealed file's purpose tag does not match what the caller asked to open (cross-file substitution).
    #[error("sealed file purpose is {got}, expected {expected}")]
    PurposeMismatch {
        /// Expected purpose.
        expected: SealPurpose,
        /// Purpose recorded in the header.
        got: SealPurpose,
    },
    /// Hardware secret presence did not match the header's `KdfMode`.
    #[error("sealed file KDF mode is {got}, expected {expected}")]
    KdfModeMismatch {
        /// Expected KDF mode.
        expected: KdfMode,
        /// KDF mode recorded in the header.
        got: KdfMode,
    },
    /// The sealed file is bound to a different `mesh_id` than the caller's mesh.
    #[error("sealed file belongs to a different mesh id")]
    MeshMismatch,
    /// Passphrase failed length or entropy policy checks before sealing.
    #[error("passphrase rejected by strength policy: {reason}")]
    WeakPassphrase {
        /// Static explanation without quoting any passphrase characters.
        reason: &'static str,
    },
}

/// Why a roster was not applied (DESIGN.md section 3.2). The state is as it was before.
#[derive(Debug, thiserror::Error)]
pub enum RosterRejection {
    /// The envelope is no roster envelope, or the signature does not hold, or the payload is no valid
    /// roster of this mesh.
    #[error("roster could not be verified")]
    NotVerified {
        /// What verification found.
        source: SignedError,
    },
    /// An authority signed a roster of a format this version does not read. The node keeps its roster and
    /// its tunnels and reports that an upgrade is required.
    #[error(
        "upgrade required: key {key_id} signed a roster of format {format}, which this version cannot read"
    )]
    UpgradeRequired {
        /// The key id of the authority that signed it.
        key_id: KeyId,
        /// The format number found.
        format: u32,
    },
    /// The envelope names a signer that may sign no roster this state could take: not the anchor's key
    /// for a first roster, and afterwards neither an authority of the roster held nor one of those that
    /// could sign at its serial. A node that fell behind across a change of the authority set sees this
    /// and asks for the path.
    #[error("roster names key {key_id} as its signer, which is no authority known to this node")]
    UnknownSigner {
        /// The key id the envelope names.
        key_id: KeyId,
    },
    /// The state is anchored to the roster of a join token, and this is another roster with that serial or
    /// a first roster other than the pinned one.
    #[error("roster {serial} with hash {hash} is not the roster the join token pins")]
    NotPinned {
        /// The serial of the roster that was offered.
        serial: Serial,
        /// Its hash.
        hash: RosterHash,
    },
    /// The serial is lower than the one held: a replay or a rollback.
    #[error("roster {got} is older than roster {held}, which this node holds")]
    Rollback {
        /// The serial held.
        held: Serial,
        /// The serial offered.
        got: Serial,
    },
    /// The serial is higher than the one held by more than a successor may step.
    #[error("roster {got} is more than {max} serials ahead of roster {held}", max = Serial::MAX_STEP)]
    SerialJump {
        /// The serial held.
        held: Serial,
        /// The serial offered.
        got: Serial,
    },
    /// The signer is an authority, but not for this serial: the roster held at this serial made it one, so
    /// it cannot sign a rival of that roster, or took its place away, so it cannot sign a successor.
    #[error("key {key_id} is no authority for a roster with serial {serial}")]
    NotAnAuthority {
        /// The key id of the signer.
        key_id: KeyId,
        /// The serial of the roster it signed.
        serial: Serial,
    },
    /// The roster changes the authority set, and only the first authority may do that.
    #[error("roster {serial} changes the authorities and its signer {key_id} has rank {rank}, not 0")]
    AuthorityChange {
        /// The key id of the signer.
        key_id: KeyId,
        /// The signer's rank among the authorities that could sign this serial.
        rank: usize,
        /// The serial of the roster.
        serial: Serial,
    },
    /// A different roster with the serial held, signed by a lower-ranked authority than the one held.
    #[error("roster {serial} is signed at rank {rank} and this node holds one signed at rank {held_rank}")]
    Outranked {
        /// The serial both rosters have.
        serial: Serial,
        /// The rank of the signer of the roster offered.
        rank: usize,
        /// The rank of the signer of the roster held.
        held_rank: usize,
    },
    /// One authority signed more different rosters with one serial than a node keeps.
    #[error("this node already holds {max} different rosters with serial {serial}", max = MAX_CONTENDERS)]
    TooManyRivals {
        /// The serial they share.
        serial: Serial,
    },
}

/// Why a node record was not applied (DESIGN.md section 3.2). The state is as it was before.
#[derive(Debug, thiserror::Error)]
pub enum RecordRejection {
    /// The state holds no roster yet, so no key is known that could have signed a record.
    #[error("no roster is held to judge a node record by")]
    NoRoster,
    /// The envelope is no node record envelope, or the signature does not hold, or the payload is no valid
    /// node record of this mesh.
    #[error("node record could not be verified")]
    NotVerified {
        /// What verification found.
        source: SignedError,
    },
    /// The envelope names a key that is the identity key of no member. An invited node is no member until
    /// a roster lists it as one (section 3.4).
    #[error("node record names key {key_id} as its signer, which is the identity key of no member")]
    UnknownSigner {
        /// The key id the envelope names.
        key_id: KeyId,
    },
    /// The record is about one node and signed by the identity key of another.
    #[error("a record of node {node} is signed by the identity key of node {signer}")]
    WrongSigner {
        /// The node the record names.
        node: NodeId,
        /// The member whose identity key signed it.
        signer: NodeId,
    },
    /// The sequence number is below the member's `min_record_seq` in the roster.
    #[error("record {seq} of node {node} is below the minimum {min} that the roster sets")]
    BelowMinSeq {
        /// The node.
        node: NodeId,
        /// The record's sequence number.
        seq: RecordSeq,
        /// The lowest sequence number the roster accepts from this node.
        min: RecordSeq,
    },
    /// The sequence number is lower than that of the record held, in force or not: a replay.
    #[error("record {got} of node {node} is older than record {held}, which this node holds")]
    LowerSeq {
        /// The node.
        node: NodeId,
        /// The sequence number held.
        held: RecordSeq,
        /// The sequence number offered.
        got: RecordSeq,
    },
    /// Another record with the sequence number held. The state keeps the one it has and raises
    /// [`Alarm::RecordConflict`].
    #[error("node {node} signed a second, different record with sequence number {seq}")]
    SeqConflict {
        /// The node.
        node: NodeId,
        /// The sequence number both records have.
        seq: RecordSeq,
    },
    /// The record claims a WireGuard key that another node's record, a spoke or an invite already holds.
    /// The state keeps what it has and raises [`Alarm::KeyClaim`].
    #[error("the record of node {node} claims WireGuard key {key}, which {holder} holds")]
    KeyHeld {
        /// The node whose record claims the key.
        node: NodeId,
        /// The key.
        key: WgPublicKey,
        /// What holds it.
        holder: KeyHolder,
    },
    /// The record claims a WireGuard key that has been revoked by the active mesh CRL.
    #[error("the record of node {node} claims WireGuard key {key}, which is revoked by the mesh CRL")]
    KeyRevoked {
        /// The node whose record claims the revoked key.
        node: NodeId,
        /// The revoked WireGuard public key.
        key: WgPublicKey,
    },
    /// The identity key that signed the record has been revoked by the active mesh CRL.
    #[error("node {node} identity key {key_id} is revoked by the mesh CRL")]
    SignerRevoked {
        /// The node.
        node: NodeId,
        /// The revoked signing key id.
        key_id: KeyId,
    },
    /// A successor record kept the same WireGuard mesh key (`wg_pub`) while advancing or stripping
    /// `key_issued_at`, which would bypass the mandatory 360-day key lifetime (DESIGN.md section 3.6).
    #[error(
        "record of node {node} keeps the same WireGuard key \
         while advancing key_issued_at from {held} to {got}"
    )]
    KeyAgeLaundered {
        /// The node.
        node: NodeId,
        /// Effective `key_issued_at` of the held record for this key.
        held: WallTime,
        /// Effective `key_issued_at` claimed by the successor record.
        got: WallTime,
    },
}

impl RecordRejection {
    /// The alarm that this refusal raises, if it is one of the two that the owner must hear of.
    pub fn alarm(&self) -> Option<Alarm> {
        match *self {
            Self::SeqConflict { node, seq } => Some(Alarm::RecordConflict { node, seq }),
            Self::KeyHeld { node, key, holder } => Some(Alarm::KeyClaim {
                key,
                holder,
                claimant: node,
            }),
            Self::NoRoster
            | Self::NotVerified { .. }
            | Self::UnknownSigner { .. }
            | Self::WrongSigner { .. }
            | Self::BelowMinSeq { .. }
            | Self::LowerSeq { .. }
            | Self::KeyRevoked { .. }
            | Self::SignerRevoked { .. }
            | Self::KeyAgeLaundered { .. } => None,
        }
    }
}

/// Why a mesh CRL was not applied (DESIGN.md section 3.6). The state is unchanged.
#[derive(Debug, thiserror::Error)]
pub enum CrlRejection {
    /// The state holds no roster yet, so no authority key is known.
    #[error("no roster is held to judge a CRL by")]
    NoRoster,
    /// The envelope is no CRL envelope, the signature does not hold, or the payload is invalid.
    #[error("CRL could not be verified")]
    NotVerified {
        /// What verification found.
        source: SignedError,
    },
    /// The envelope names a key that is not an authority in the roster in force.
    #[error("CRL names key {key_id} as its signer, which is no authority in force")]
    UnknownSigner {
        /// The key id in the envelope.
        key_id: KeyId,
    },
    /// The CRL number is lower than the CRL already held: replay or rollback.
    #[error("CRL #{got} is older than CRL #{held}, which this node holds")]
    LowerNumber {
        /// The CRL number held.
        held: CrlNumber,
        /// The CRL number offered.
        got: CrlNumber,
    },
    /// A second, different CRL with the same CRL number as the one held.
    #[error("a second, different CRL was signed with number {number}")]
    NumberConflict {
        /// The conflicting CRL number.
        number: CrlNumber,
    },
    /// The CRL number jumps further ahead of the held CRL than [`CrlNumber::MAX_STEP`].
    #[error("CRL #{got} is more than {max} numbers ahead of CRL #{held}", max = CrlNumber::MAX_STEP)]
    NumberJump {
        /// The CRL number held (0 if none is held yet).
        held: CrlNumber,
        /// The CRL number offered.
        got: CrlNumber,
    },
    /// A different CRL with the same number signed by a lower-ranked authority than the held CRL.
    #[error("CRL #{number} is signed at rank {rank} and this node holds one signed at rank {held_rank}")]
    Outranked {
        /// The CRL number both CRLs share.
        number: CrlNumber,
        /// The rank of the offered CRL's signer.
        rank: usize,
        /// The rank of the held CRL's signer.
        held_rank: usize,
    },
}

impl CrlRejection {
    /// The alarm that this refusal raises, if any.
    pub fn alarm(&self) -> Option<Alarm> {
        match *self {
            Self::NumberConflict { number } => Some(Alarm::CrlConflict { number }),
            Self::NoRoster
            | Self::NotVerified { .. }
            | Self::UnknownSigner { .. }
            | Self::LowerNumber { .. }
            | Self::NumberJump { .. }
            | Self::Outranked { .. } => None,
        }
    }
}

/// Why a freshness statement was not applied (DESIGN.md section 10.3). The state is as it was before.
#[derive(Debug, thiserror::Error)]
pub enum FreshnessRejection {
    /// The state holds no roster yet, so no witness is known.
    #[error("no roster is held to judge a freshness statement by")]
    NoRoster,
    /// The envelope is no freshness envelope, or the signature does not hold, or the payload is no valid
    /// statement of this mesh.
    #[error("freshness statement could not be verified")]
    NotVerified {
        /// What verification found.
        source: SignedError,
    },
    /// The envelope names a key that is the identity key of no member.
    #[error("freshness statement names key {key_id} as its signer, which is the identity key of no member")]
    UnknownSigner {
        /// The key id the envelope names.
        key_id: KeyId,
    },
    /// The signer is a member without the witness role. The signature held, so the member did sign it.
    #[error("node {node} signed a freshness statement and is no witness")]
    NotAWitness {
        /// The member that signed.
        node: NodeId,
    },
    /// The statement is about a roster this node has already replaced.
    #[error("freshness statement is for roster {got} and this node holds roster {held}")]
    OlderRoster {
        /// The serial held.
        held: Serial,
        /// The serial the statement names.
        got: Serial,
    },
    /// The statement is about a roster with a higher serial than the one held: the witness is ahead, and
    /// this node should sync.
    #[error("freshness statement is for roster {got}, which is newer than roster {held} held here")]
    NewerRoster {
        /// The serial held.
        held: Serial,
        /// The serial the statement names.
        got: Serial,
    },
    /// The statement names the serial held and a roster hash this node does not hold: the witness has
    /// another roster with that serial, and this node should sync.
    #[error("freshness statement is for a roster {serial} with hash {hash}, which this node does not hold")]
    OtherRoster {
        /// The serial, which is the one held.
        serial: Serial,
        /// The hash the statement names.
        hash: RosterHash,
    },
    /// The state holds a statement of this witness that is as new or newer.
    #[error("the statement of witness {witness} from {got} is not newer than the one held, from {held}")]
    NotNewer {
        /// The witness.
        witness: NodeId,
        /// The time of the statement held.
        held: WallTime,
        /// The time of the statement offered.
        got: WallTime,
    },
    /// The statement's timestamp lies further ahead of the local clock than
    /// [`MAX_FRESHNESS_FUTURE_SKEW_SECS`](crate::MAX_FRESHNESS_FUTURE_SKEW_SECS).
    #[error("the statement of witness {witness} is future-dated at {got} relative to local clock {now}")]
    FutureTime {
        /// The witness.
        witness: NodeId,
        /// The local wall clock when the statement was judged.
        now: WallTime,
        /// The timestamp claimed by the statement.
        got: WallTime,
    },
}

/// Why a redemption, or the node record sent with it, was refused (DESIGN.md section 3.4).
#[derive(Debug, thiserror::Error)]
pub enum EnrolRejection {
    /// The state holds no roster yet, so no invite is known.
    #[error("no roster is held to judge a redemption by")]
    NoRoster,
    /// The envelope names a key that is the credential key of no invite in the roster.
    #[error("redemption names key {key_id} as its signer, which is the credential key of no invite")]
    UnknownInvite {
        /// The key id the envelope names.
        key_id: KeyId,
    },
    /// The envelope is no redemption envelope, or the signature does not hold, or the payload is no valid
    /// redemption of this mesh.
    #[error("redemption could not be verified")]
    NotVerified {
        /// What verification found.
        source: SignedError,
    },
    /// The redemption names another node id than the invite whose credential key signed it.
    #[error("the credential key of invite {invite} signed a redemption for node {got}")]
    WrongNode {
        /// The node id of the invite.
        invite: NodeId,
        /// The node id the redemption names.
        got: NodeId,
    },
    /// The invite's window is over: the wall clock is at or past its `not_after`.
    #[error("invite {node} lapsed at {not_after}")]
    InviteLapsed {
        /// The node id of the invite.
        node: NodeId,
        /// When the invite lapsed.
        not_after: WallTime,
    },
    /// The identity key the newcomer offers cannot be relied on (section 13.1).
    #[error("the identity key that the redeemer of invite {node} offers cannot be used")]
    IdentityKey {
        /// The node id of the invite.
        node: NodeId,
        /// What is wrong with the key.
        source: KeyError,
    },
    /// The identity key the newcomer offers is already the identity key of a member, so no roster could
    /// list the newcomer with it.
    #[error("the redeemer of invite {node} offers the identity key of member {member}")]
    IdentityKeyHeld {
        /// The node id of the invite.
        node: NodeId,
        /// The member that has the key.
        member: NodeId,
    },
    /// The node record sent with the redemption does not verify under the identity key the redemption
    /// offers.
    #[error("the node record sent with the redemption of invite {node} could not be verified")]
    Record {
        /// The node id of the invite.
        node: NodeId,
        /// What verification found.
        source: SignedError,
    },
    /// The node record sent with the redemption is about another node.
    #[error("the node record sent with the redemption of invite {node} is about node {got}")]
    RecordNode {
        /// The node id of the invite.
        node: NodeId,
        /// The node id the record names.
        got: NodeId,
    },
    /// The node record sent with the redemption claims a WireGuard key that is already held: by another
    /// node's record, by a spoke, or by an invite, the newcomer's own included.
    #[error("the first record of node {node} claims WireGuard key {key}, which {holder} holds")]
    KeyHeld {
        /// The node id of the invite.
        node: NodeId,
        /// The key.
        key: WgPublicKey,
        /// What holds it.
        holder: KeyHolder,
    },
    /// The invite's credential key or WireGuard key has been revoked by the active mesh CRL.
    #[error("invite {node} has been revoked by the mesh CRL")]
    InviteRevoked {
        /// The node id of the revoked invite.
        node: NodeId,
    },
    /// The node record sent with the redemption claims a WireGuard key revoked by the active mesh CRL.
    #[error("the first record of node {node} claims WireGuard key {key}, which is revoked by the mesh CRL")]
    KeyRevoked {
        /// The node id of the invite.
        node: NodeId,
        /// The revoked WireGuard key.
        key: WgPublicKey,
    },
}

/// Why a gateway may not install a spoke (DESIGN.md sections 9.1 and 9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SpokeRefusal {
    /// The state holds no roster.
    #[error("no roster is held to take a spoke from")]
    NoRoster,
    /// The roster in force lists no spoke with this node id.
    #[error("node {node} is no spoke in the roster")]
    NotASpoke {
        /// The node id asked for.
        node: NodeId,
    },
    /// The spoke is bound to another gateway.
    #[error("spoke {spoke} belongs to gateway {gateway}")]
    OtherGateway {
        /// The spoke.
        spoke: NodeId,
        /// The gateway its roster entry names.
        gateway: NodeId,
    },
    /// The entry has lapsed: the wall clock is at or past its `not_after`.
    #[error("spoke {spoke} lapsed at {not_after}")]
    Lapsed {
        /// The spoke.
        spoke: NodeId,
        /// When its entry lapsed.
        not_after: WallTime,
    },
    /// The preshared key is not the one the roster entry commits to.
    #[error("the preshared key does not match the commitment in the roster entry of spoke {spoke}")]
    PskMismatch {
        /// The spoke.
        spoke: NodeId,
    },
    /// The spoke's WireGuard public key has been revoked by the active mesh CRL.
    #[error("spoke {spoke} key is revoked by the mesh CRL")]
    KeyRevoked {
        /// The spoke.
        spoke: NodeId,
    },
    /// The spoke entry carries no authority-signed QUIC X.509 SPKI commitment.
    #[error("spoke {spoke} has no authority-signed QUIC X.509 SPKI commitment in the roster")]
    MissingQuicSpkiCommit {
        /// The spoke.
        spoke: NodeId,
    },
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<KeyError>();
    is_error::<SignedError>();
    is_error::<SealError>();
    is_error::<RosterRejection>();
    is_error::<RecordRejection>();
    is_error::<FreshnessRejection>();
    is_error::<CrlRejection>();
    is_error::<EnrolRejection>();
    is_error::<SpokeRefusal>();
    assert!(size_of::<KeyError>() <= 16, "keep the Err side small");
    assert!(size_of::<SignedError>() <= 88, "keep the Err side small");
    assert!(size_of::<SealError>() <= 24, "keep the Err side small");
    assert!(size_of::<RosterRejection>() <= 96, "keep the Err side small");
    assert!(size_of::<RecordRejection>() <= 96, "keep the Err side small");
    assert!(size_of::<FreshnessRejection>() <= 96, "keep the Err side small");
    assert!(size_of::<CrlRejection>() <= 96, "keep the Err side small");
    assert!(size_of::<EnrolRejection>() <= 104, "keep the Err side small");
    assert!(size_of::<SpokeRefusal>() <= 16, "keep the Err side small");
};
