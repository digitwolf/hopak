//! The codec of signed objects: the `Signed` envelope and its four payloads (DESIGN.md sections 3.2, 13.1
//! and 13.2).
//!
//! Every function checks the length against the object's limit before it decodes or encodes anything. A
//! decoder borrows its input and leaves it untouched, so the caller still holds the bytes that were signed:
//! those are what it verifies, stores and forwards. The order for a `Signed` that arrived is fixed by the
//! design: verify the signature over the payload bytes first, decode the payload second. Checking
//! signatures is `hopak-trust`'s work; nothing here does it.
//!
//! [`decode_payload`] yields the wire shape, which no crate should work on. The four objects in their
//! checked form are [`Roster`], [`NodeRecord`], [`Redemption`] and [`FreshnessStmt`]; [`Validated`] is what
//! they have in common, for code that handles any of them.

use prost::Message;
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};

use crate::codes::SignedKind;
use crate::crl::RevocationList;
use crate::error::{ObjectError, ValidationError};
use crate::ids::{AuthorityKeyCommit, MeshId};
use crate::keys::SigPublicKey;
use crate::record::{FreshnessStmt, NodeRecord, Redemption};
use crate::roster::Roster;
use crate::wire;

/// The longest roster payload, in bytes: 128 KiB (DESIGN.md section 4.2). The admin tool refuses to sign a
/// longer one and a node refuses to decode one.
pub const MAX_ROSTER_LEN: usize = 128 * 1024;
/// The longest node record payload, in bytes. A record with eight local endpoints is below 600 bytes.
pub const MAX_NODE_RECORD_LEN: usize = 4 * 1024;
/// The longest redemption payload, in bytes. A redemption is about 80 bytes.
pub const MAX_REDEMPTION_LEN: usize = 256;
/// The longest freshness statement payload, in bytes. A statement is about 90 bytes.
pub const MAX_FRESHNESS_LEN: usize = 256;
/// The longest revocation list (CRL) payload, in bytes: 64 KiB, comfortably holding 1024 entries.
pub const MAX_CRL_LEN: usize = 64 * 1024;
/// The longest encoded `Signed`, in bytes: the longest payload (`128` KiB) plus `5120` bytes for the
/// envelope header and a hybrid post-quantum signature (`4691` bytes for `HybridP256MlDsa87`, row 171).
pub const MAX_SIGNED_LEN: usize = MAX_ROSTER_LEN + 5120;

mod sealed {
    /// Keeps [`Payload`](super::Payload) and [`Validated`](super::Validated) to the four objects the design
    /// signs.
    pub trait Sealed {}
}

/// A message that travels as the payload of a `Signed`.
///
/// The trait ties each payload to its kind number and its size limit, so that code generic over the payload
/// (`Signed<T>::verify` in `hopak-trust`) can check both. It is sealed: the set is the design's.
pub trait Payload: Message + Default + sealed::Sealed {
    /// The `kind` a `Signed` with this payload carries.
    const KIND: SignedKind;
    /// The longest encoding that is accepted and produced, in bytes.
    const MAX_LEN: usize;
}

impl sealed::Sealed for wire::Roster {}
impl Payload for wire::Roster {
    const KIND: SignedKind = SignedKind::Roster;
    const MAX_LEN: usize = MAX_ROSTER_LEN;
}

impl sealed::Sealed for wire::NodeRecord {}
impl Payload for wire::NodeRecord {
    const KIND: SignedKind = SignedKind::NodeRecord;
    const MAX_LEN: usize = MAX_NODE_RECORD_LEN;
}

impl sealed::Sealed for wire::Redemption {}
impl Payload for wire::Redemption {
    const KIND: SignedKind = SignedKind::Redemption;
    const MAX_LEN: usize = MAX_REDEMPTION_LEN;
}

impl sealed::Sealed for wire::FreshnessStmt {}
impl Payload for wire::FreshnessStmt {
    const KIND: SignedKind = SignedKind::Freshness;
    const MAX_LEN: usize = MAX_FRESHNESS_LEN;
}

impl sealed::Sealed for wire::RevocationList {}
impl Payload for wire::RevocationList {
    const KIND: SignedKind = SignedKind::Crl;
    const MAX_LEN: usize = MAX_CRL_LEN;
}

/// A signed object in its validated form: a [`Roster`], a [`NodeRecord`], a [`Redemption`] or a
/// [`FreshnessStmt`].
///
/// The trait is the hook for code that is generic over the object, first of all `Signed<T>::verify` in
/// `hopak-trust`: check the signature over the payload bytes, call [`Validated::from_payload`], then
/// compare [`Validated::mesh_id`] with the mesh the signature was checked for. Each type has the same three
/// functions as inherent ones, so that a caller of one type needs no import. The trait is sealed: the set
/// is the design's.
///
/// "Validated" is a statement about structure only. A value of one of these types was never, by that fact,
/// signed by anyone.
pub trait Validated: Sized + sealed::Sealed {
    /// The `kind` a `Signed` with this object carries.
    const KIND: SignedKind;

    /// Decodes a payload, checks its structure and keeps the bytes.
    ///
    /// # Errors
    ///
    /// [`ValidationError::Decode`] for a payload over the limit of its kind or one that is not a message of
    /// it, [`ValidationError::UnknownFormat`] for a roster of a newer format, and
    /// [`ValidationError::Invalid`] for an entry that breaks a rule of DESIGN.md section 13.2.
    fn from_payload(payload: Vec<u8>) -> Result<Self, ValidationError>;

    /// The payload bytes exactly as they were given to [`Self::from_payload`]: what was signed, and so what
    /// is stored and forwarded.
    fn payload(&self) -> &[u8];

    /// The mesh the object says it belongs to. The signing input binds a mesh id too (DESIGN.md section
    /// 13.1), and the verifier compares the two.
    fn mesh_id(&self) -> MeshId;
}

/// Implements [`Validated`] through the inherent functions of the same names.
macro_rules! validated {
    ($object:ty, $wire:ty) => {
        impl sealed::Sealed for $object {}
        impl Validated for $object {
            const KIND: SignedKind = <$wire as Payload>::KIND;

            fn from_payload(payload: Vec<u8>) -> Result<Self, ValidationError> {
                <$object>::from_payload(payload)
            }

            fn payload(&self) -> &[u8] {
                <$object>::payload(self)
            }

            fn mesh_id(&self) -> MeshId {
                <$object>::mesh_id(self)
            }
        }
    };
}

validated!(Roster, wire::Roster);
validated!(NodeRecord, wire::NodeRecord);
validated!(Redemption, wire::Redemption);
validated!(FreshnessStmt, wire::FreshnessStmt);
validated!(RevocationList, wire::RevocationList);

/// Decodes a `Signed` of at most [`MAX_SIGNED_LEN`] bytes.
///
/// The result is the wire shape and nothing in it is verified: the caller converts `kind`, `alg` and
/// `key_id` with [`SignedKind`], [`SigAlg`](crate::SigAlg) and [`KeyId`](crate::KeyId), checks the
/// signature, and only then decodes the payload.
pub fn decode(bytes: &[u8]) -> Result<wire::Signed, ObjectError> {
    if bytes.len() > MAX_SIGNED_LEN {
        return Err(ObjectError::SignedTooLong { len: bytes.len() });
    }
    wire::Signed::decode(bytes).map_err(|source| ObjectError::SignedMalformed { source })
}

/// Encodes a `Signed`, or refuses one that would be longer than [`MAX_SIGNED_LEN`] bytes.
pub fn encode(signed: &wire::Signed) -> Result<Vec<u8>, ObjectError> {
    let len = signed.encoded_len();
    if len > MAX_SIGNED_LEN {
        return Err(ObjectError::SignedTooLong { len });
    }
    Ok(signed.encode_to_vec())
}

/// Decodes the payload of a `Signed` whose signature was verified, at most [`Payload::MAX_LEN`] bytes.
///
/// Fields this version does not know are skipped. They stay in `payload`, which the caller keeps.
pub fn decode_payload<T: Payload>(payload: &[u8]) -> Result<T, ObjectError> {
    if payload.len() > T::MAX_LEN {
        return Err(ObjectError::PayloadTooLong {
            kind: T::KIND,
            len: payload.len(),
            max: T::MAX_LEN,
        });
    }
    T::decode(payload).map_err(|source| ObjectError::PayloadMalformed {
        kind: T::KIND,
        source,
    })
}

/// A versioned payload (`Roster` or `RevocationList`) seen as its first field (`uint32 format = 1`) alone.
/// The decoder skips every other field, whatever its type.
#[derive(Message)]
struct FormatProbe {
    /// Field 1: `format`.
    #[prost(uint32, tag = "1")]
    format: u32,
}

/// Reads field 1 (`format`) of a versioned payload of at most `max` bytes without decoding any other field.
fn format_of(kind: SignedKind, max: usize, payload: &[u8]) -> Result<u32, ObjectError> {
    if payload.len() > max {
        return Err(ObjectError::PayloadTooLong {
            kind,
            len: payload.len(),
            max,
        });
    }
    FormatProbe::decode(payload)
        .map(|probe| probe.format)
        .map_err(|source| ObjectError::PayloadMalformed { kind, source })
}

/// Reads the `format` of a roster payload of at most [`MAX_ROSTER_LEN`] bytes and nothing else of it.
///
/// A roster of a newer format may give any other field another type or meaning, and decoded as the roster
/// this version knows it could then fail as a whole. So the format is read on its own first: such a payload
/// is a roster of an unknown format, not a malformed one, and its receiver reports that an upgrade is
/// required (DESIGN.md sections 3.2 and 13.2). A payload without the field has the number 0.
///
/// # Errors
///
/// A payload over the limit, one that is not a sequence of protobuf fields, and one whose field 1 is not a
/// number: of those the format cannot be known.
pub(crate) fn roster_format(payload: &[u8]) -> Result<u32, ObjectError> {
    format_of(SignedKind::Roster, MAX_ROSTER_LEN, payload)
}

/// Reads the `format` of a CRL payload of at most [`MAX_CRL_LEN`] bytes before decoding the full message.
///
/// Mirrors [`roster_format`] so a future CRL format that changes field wire types is reported as
/// [`ValidationError::UnknownFormat`] rather than a protobuf decode error.
pub(crate) fn crl_format(payload: &[u8]) -> Result<u32, ObjectError> {
    format_of(SignedKind::Crl, MAX_CRL_LEN, payload)
}

/// Encodes a payload for signing, or refuses one that would be longer than [`Payload::MAX_LEN`] bytes.
pub fn encode_payload<T: Payload>(payload: &T) -> Result<Vec<u8>, ObjectError> {
    let len = payload.encoded_len();
    if len > T::MAX_LEN {
        return Err(ObjectError::PayloadTooLong {
            kind: T::KIND,
            len,
            max: T::MAX_LEN,
        });
    }
    Ok(payload.encode_to_vec())
}

/// Scans field 5 (`repeated bytes authorities`) of an unverified roster payload (at most [`MAX_ROSTER_LEN`]
/// bytes) without decoding any other field, returning the [`SigPublicKey`] whose [`AuthorityKeyCommit`]
/// matches `commit` when present.
///
/// Used when verifying the initial pinned roster under an `hpk2.` join token (`DESIGN.md` row 171): the
/// newcomer resolves the committed authority key from the candidate payload, verifies the `Signed<Roster>`
/// cryptographic signature first, and only then runs `Roster::from_payload`.
pub fn scan_roster_authority_by_commit(
    payload: &[u8],
    commit: &AuthorityKeyCommit,
) -> Result<Option<SigPublicKey>, ObjectError> {
    if payload.len() > MAX_ROSTER_LEN {
        return Err(ObjectError::PayloadTooLong {
            kind: SignedKind::Roster,
            len: payload.len(),
            max: MAX_ROSTER_LEN,
        });
    }
    let malformed = |source| ObjectError::PayloadMalformed {
        kind: SignedKind::Roster,
        source,
    };
    let mut rest = payload;
    while !rest.is_empty() {
        let field_start = rest;
        let (number, wire_type) = decode_key(&mut rest).map_err(malformed)?;
        if number == 5 && wire_type == WireType::LengthDelimited {
            let raw_len = decode_varint(&mut rest).map_err(malformed)?;
            let Some(entry) = usize::try_from(raw_len)
                .ok()
                .and_then(|len| rest.split_off(..len))
            else {
                // Delegate truncated length-delimited field reporting to `prost::encoding::skip_field`.
                let mut cursor = field_start;
                let (_num, wt) = decode_key(&mut cursor).map_err(malformed)?;
                skip_field(wt, 5, &mut cursor, DecodeContext::default()).map_err(malformed)?;
                return Ok(None);
            };
            if &AuthorityKeyCommit::of_wire(entry) == commit {
                return Ok(SigPublicKey::try_from(entry).ok());
            }
        } else {
            skip_field(wire_type, number, &mut rest, DecodeContext::default()).map_err(malformed)?;
        }
    }
    Ok(None)
}
