//! Shared types and wire formats for hopak.
//!
//! This crate is the vocabulary of the workspace and the only hopak crate every other one depends on. It
//! holds:
//!
//! - the public-data newtypes for ids, keys, counters and times (DESIGN.md section 12.1);
//! - the address plan, by which every address follows from a node id (sections 7.1 and 7.2);
//! - the `prost` messages of the wire schemas (section 13), generated from the files under `proto/`;
//! - the codecs: signed objects, the framing of the control and sync streams (section 4.2), the in-band
//!   datagrams (section 13.4) and the text form of the join token (section 3.3);
//! - the validated model of the signed objects and of the join token (section 13.2): the types that
//!   `hopak-trust`, `hopak-policy` and `hopak-core` work on in place of the wire messages.
//!
//! | Need | Use |
//! |---|---|
//! | Carry an id or a hash | [`NodeId`], [`MeshId`], [`KeyId`], [`RosterHash`], [`PskCommit`] |
//! | Carry a counter or a time | [`Serial`], [`RecordSeq`], [`WallTime`] |
//! | Carry a public key | [`WgPublicKey`], [`SigPublicKey`] with its [`SigAlg`] |
//! | Carry a name, a tag or an endpoint | [`NodeName`], [`Tag`], [`DnsName`], [`Endpoint`], [`Host`] |
//! | Read a member's roles | [`Roles`] |
//! | Give a kind, mode or code number its meaning | [`SignedKind`], [`FreshnessMode`], [`NoticeCode`] |
//! | Give a class or type number its meaning | [`CandidateClass`], [`InBandType`] |
//! | Compute a node's addresses | [`AddressPlan`], [`Mesh4`], [`Ula`] |
//! | Work on a roster | [`Roster`] with its [`Params`], [`Member`], [`Spoke`] and [`Invite`] |
//! | Work on one of the other signed objects | [`NodeRecord`], [`Redemption`], [`FreshnessStmt`] |
//! | Handle any of those four alike | [`signed::Validated`] |
//! | Work on a join token | [`JoinToken`] |
//! | Learn why an object was refused | [`ValidationError`] with its [`Entry`] and [`Rule`] |
//! | Build or read a wire message | [`wire`] |
//! | Decode or encode a `Signed` or its payload | [`signed`] |
//! | Read a control or sync stream | [`frame::FrameDecoder`], [`frame::decode_envelope`] |
//! | Write a control or sync stream | [`frame::encode`] |
//! | Decode or encode an in-band datagram | [`inband::decode`], [`inband::encode`], [`InBand`] |
//! | Read or write the text of a join token | [`token::decode`], [`token::encode`] |
//! | Write or read a WireGuard key as `wg` prints it | [`write_wg_key`], `WgPublicKey`'s `FromStr` |
//! | Render an error with its causes for a log or a status line | [`chain`], [`sources`] |
//!
//! # Decoded, validated, verified
//!
//! A signed object passes through three forms, and each is a type of its own:
//!
//! | Form | Type | How one comes to be |
//! |---|---|---|
//! | decoded | [`wire::Roster`] and the other messages | [`signed::decode_payload`], or field by field |
//! | validated | [`Roster`], [`NodeRecord`], [`Redemption`], [`FreshnessStmt`] | only their `from_payload` |
//! | verified | the wrapper that `hopak-trust` defines | only `Signed<T>::verify` in `hopak-trust` |
//!
//! Decoded means that the bytes are a protobuf message; every field is still a bare number, string or byte
//! vector. Validated means that every field has its type and that the rules of DESIGN.md section 13.2 hold.
//! Verified means that a key the roster names signed exactly these payload bytes.
//!
//! Validated says nothing about verified, and the types keep the two apart:
//!
//! - **A validated type has private fields and one constructor**, `from_payload`, so its rules always hold.
//!   Other crates therefore never read a wire message and never repeat a check.
//! - **Nothing in this crate can say "verified".** A validated type holds no signature, and nothing here
//!   produces or accepts the result of checking one; the lookups by key id only find the key that an
//!   envelope names. Nor can this crate name the wrapper of `hopak-trust`, which depends on this crate and
//!   not the reverse. The wrapper's only constructor checks a signature, so holding one is the proof, and
//!   holding a bare [`Roster`] is never one.
//! - **A function shows which it needs.** Code that acts on a roster's authority takes the wrapper. A
//!   function that takes a bare `&Roster`, such as the policy compiler, promises only a pure computation;
//!   its caller holds the wrapper and passes on the value inside.
//! - **The bytes stay with the value.** A validated object keeps the payload it was built from
//!   ([`Roster::payload`]), so what is hashed, stored and forwarded is what was signed, never a
//!   re-encoding, and the wrapper needs to add nothing but the envelope.
//!
//! The order for an object that arrived is fixed (section 3.2): verify the signature over the payload bytes,
//! then call `from_payload`. A join token carries no signature; its validated form is the [`JoinToken`].
//!
//! # Guarantees
//!
//! - **Sans-IO.** The crate never opens a socket or a file, reads a clock, spawns a thread or task, or draws
//!   randomness. Bytes and times come in as arguments.
//! - **Panic-free and unsafe-free.** Everything decoded here comes from the network, from a file or from a
//!   scanned token. Decoders are pure functions of their bytes and return errors.
//! - **Bounded.** Every decoder compares a length with its limit before it sizes a buffer or decodes, and
//!   prost never allocates more for a `bytes` or `string` field than the input still holds. A list of empty
//!   entries can still take more memory than it took bytes on the wire. The lists with which a peer could
//!   do that before it is authenticated, the signed objects of an `Update`, the record heads of a `Hello`
//!   or `Challenge` and the online nodes of a `Presence`, are counted before the frame is decoded
//!   ([`frame::MAX_UPDATE_OBJECTS`], [`frame::MAX_RECORD_HEADS`], [`frame::MAX_ONLINE`]), and every
//!   `Signed` in a frame is held to [`signed::MAX_SIGNED_LEN`]; a signed payload is decoded only after its
//!   signature is verified; and an in-band datagram is 512 bytes at most.
//! - **No authority.** Nothing here verifies a signature. A decoded message is a claim until `hopak-trust`
//!   has verified the bytes it came from, and the payload of a `Signed` is decoded only after that. A
//!   validated object is the same claim in better types.
//! - **Deterministic.** Lookups and iterators of the validated model follow the order of the roster or of an
//!   ordered map, never a hasher's seed.
//!
//! # Example
//!
//! ```
//! use hopak_proto::{AddressPlan, InBand, Mesh4, MeshId, NodeId, inband};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // A node's addresses follow from the mesh prefix, the mesh id and its node id.
//! let plan = AddressPlan::new("100.80.7.0/24".parse::<Mesh4>()?, &MeshId::from_bytes([7; 32]));
//! let node = NodeId::try_from(3_u32)?;
//! assert_eq!(plan.mesh4().app(node)?.to_string(), "100.80.7.3");
//! assert!(plan.contains(plan.ula().app(node).into()));
//!
//! // An in-band datagram: four header bytes, then the protobuf body.
//! let mut datagram = Vec::new();
//! inband::encode(&InBand::Commit { txid: 9 }, &mut datagram)?;
//! assert_eq!(datagram, [1, 6, 0, 0, 0x09, 9, 0, 0, 0, 0, 0, 0, 0]);
//! assert_eq!(inband::decode(&datagram)?, InBand::Commit { txid: 9 });
//! # Ok(())
//! # }
//! ```
#![forbid(unsafe_code)]

mod addr;
mod check;
mod codes;
mod crl;
mod endpoint;
mod error;
mod hash;
mod ids;
mod keys;
mod names;
mod posture;
mod record;
mod report;
mod roles;
mod roster;
mod text;

pub mod frame;
pub mod inband;
pub mod signed;
pub mod token;
pub mod wire;

pub use addr::{AddressPlan, Ipv6Prefix, MAX_RELAY_ID, Mesh4, Ula};
pub use codes::{
    CandidateClass, FreshnessMode, InBandType, NoticeCode, RevocationReason, RevocationTargetKind, SigAlg,
    SignedKind,
};
pub use crl::{
    MAX_CERT_SERIAL_LEN, MAX_CRL_ENTRIES, MAX_CRL_VALIDITY_SECS, RevocationEntry, RevocationList,
    RevocationTarget, normalize_cert_serial,
};
pub use endpoint::{Endpoint, Host, MAX_ENDPOINTS};
pub use error::{
    AddressError, Entry, FrameError, InBandError, KeyTextError, ObjectError, RevocationReasonError, Rule,
    SigAlgTextError, SigKeyTextError, SyntaxError, TokenError, TokenField, TokenRule, ValidationError,
    ValueError,
};
pub use ids::{
    AuthorityKeyCommit, CrlNumber, KeyId, MeshId, NodeId, PskCommit, QuicSpkiCommit, RecordSeq, RosterHash,
    Serial, WallTime,
};
pub use inband::{Candidate, InBand};
pub use keys::{SigPublicKey, WgPublicKey};
pub use names::{DnsName, NodeName, Tag};
pub use posture::{
    AttestationLevel, CertRole, HardwareRot, MAX_OS_DETAIL_LEN, OsFamily, OsPosture, OsVersion,
    PostureParseError, PosturePolicy, PostureViolation, SecurityPosture, format_min_os_specs,
    parse_min_os_specs, parse_rot_list,
};
pub use record::{
    FreshnessStmt, GatewayInterface, KEY_MAX_LIFETIME_SECS, KEY_ROTATION_SECS, KeyLifecycle, NodeRecord,
    Redemption,
};
pub use report::{chain, sources};
pub use roles::Roles;
pub use roster::{Invite, Member, Params, Roster, Spoke};
pub use text::write_wg_key;
pub use token::{JoinToken, TokenAuthority};
