//! Signed state for hopak: keys, signatures and what is derived from them.
//!
//! This crate is where a claim from the network becomes something a node may act on. It holds:
//!
//! - the secret types: a signing key type for each of the three roles, the WireGuard private key, the
//!   preshared key and the invite seed (DESIGN.md sections 3.1 and 12.1);
//! - signing and verification of the signed objects, [`Signed<T>`] and [`Verified<T>`] (sections 3.2 and
//!   13.1), and of the control hello (section 4.2);
//! - the derivations of section 13.1: the two invite keys, the PSK commitment, the roster hash;
//! - sealed files, which keep the authority key and backups under a passphrase (section 13.1);
//! - the rules by which signed objects are taken: [`TrustState`], which holds the verified roster, the
//!   rosters that changed the authority set, the node records and the freshness statements, and judges
//!   everything that arrives (sections 3.2 to 3.4, 9 and 10.3).
//!
//! Among the hopak crates it depends on `hopak-proto` only.
//!
//! | Need | Use |
//! |---|---|
//! | Sign a roster | [`AuthoritySecretKey`], the only key type whose `sign` takes a roster |
//! | Sign a node record, a freshness statement or the hello | [`IdentitySecretKey`] |
//! | Sign a redemption or the hello of an enrolment stream | [`CredentialSecretKey`] |
//! | Hold a WireGuard private key or a preshared key | [`WgSecretKey`], [`Psk`] |
//! | Derive the keys of an invitation | [`InviteSeed`] |
//! | Read a signed object that arrived | [`Signed::from_wire`], [`Signed::decode`] |
//! | Check its signature and get the object | [`Signed::verify`], which gives a [`Verified<T>`] |
//! | Store or forward a verified object | [`Verified::to_wire`], [`Verified::encode`] |
//! | Check a key before it is taken into a roster | [`check_signature_key`] |
//! | Check the `Auth` of a control stream | [`HelloAuth`], [`ChannelBinding`], [`HelloNonce`] |
//! | Commit to a spoke's preshared key | [`Psk::commit`] |
//! | Compute a roster's hash | [`roster_hash`] |
//! | Keep a secret in a file under a passphrase | [`seal::seal`], [`seal::open`], [`Passphrase`] |
//! | Choose what Argon2id costs for that file | [`SealParams`] |
//! | Name a secret in a log line | [`Fingerprint`], which is what every secret's `Debug` prints |
//! | Show the owner what to compare at enrolment | [`EnrolFingerprint`] |
//! | Hold what a node knows of its mesh | [`TrustState`], started from an [`Anchor`] |
//! | Take a roster, a record or a statement | its `apply_roster`, `apply_record`, `apply_freshness` |
//! | Take a whole `Update`, or read the cache back | [`TrustState::apply_batch`], [`TrustState::restore`] |
//! | Learn what an object changed | [`Applied`]: [`RosterChange`], [`RecordChange`], [`FreshnessChange`] |
//! | Learn why an object was refused | [`RosterRejection`], [`RecordRejection`], [`FreshnessRejection`] |
//! | Hear of signed objects that contradict each other | [`Alarm`] |
//! | Judge an enrolment | [`TrustState::verify_enrolment`], [`TrustState::confirmation`] |
//! | Decide on a peer entry, a spoke or the roster's age | its `peer_standing`, `admit_spoke`, `freshness` |
//! | List the members whose version the roster has outgrown | [`TrustState::upgrade_required`] |
//!
//! # Verified before decoded
//!
//! Everything a node knows about its mesh comes from signed objects, and each has three forms (DESIGN.md
//! section 12.1). The first two are `hopak-proto`'s: the *decoded* wire message and the *validated*
//! object, such as [`Roster`], whose rules hold and which proves nothing about who wrote it. The third is
//! this crate's: [`Verified<T>`], a validated object together with the key that signed its bytes.
//!
//! The types make one order the only order:
//!
//! 1. What arrives is a [`Signed<T>`]: the envelope with its fields typed and its payload opaque. It
//!    decodes nothing and has no accessor for the payload; all it can do with the bytes is hand the
//!    envelope back as the message it came from ([`Signed::into_wire`]). It gives the key id it names,
//!    with which the caller looks up a key it already trusts.
//! 2. [`Signed::verify`] takes that key and the caller's mesh id. It checks the key id, the algorithm and
//!    the key itself (a point of the curve, not of small order, in its canonical encoding), then the
//!    signature, strictly, over the signing input of section 13.1. Only when the signature holds does it
//!    decode and validate the payload, and then it compares the mesh id inside the payload with the one
//!    the signature was checked for.
//! 3. Its result is a [`Verified<T>`]. That type has private fields and no other constructor, so a value
//!    is proof that the check ran and passed, against the key that [`Verified::signer`] names.
//!
//! So this crate hands out a decoded payload in one place only, behind a signature check against a key the
//! caller named. `hopak-proto` will still decode any bytes into a bare [`Roster`]; that is how the admin
//! tool builds the roster it is about to sign, and such a value is a claim like the bytes it came from.
//! The line between the two is the type: a function whose result rests on an object being authentic takes
//! `&Verified<T>`, and nothing but a passed check can call it.
//!
//! A verified object proves who signed it and nothing about whether that signer was allowed to: that the
//! key is an authority of the previous roster, or the identity key of the member a record names, is for
//! the roster and record rules to decide, with [`Verified::signer`] as their input.
//!
//! # From verified objects to a state
//!
//! A verified object says who signed it. Whether that signer may say what the object says is decided by
//! [`TrustState`], the one place in the workspace that holds those rules:
//!
//! - It starts from an [`Anchor`], the authority key or the pinned roster of a join token, and takes each
//!   later roster on the word of the one before it.
//! - Each `apply_` function looks the signer up among the keys the state already trusts for that kind of
//!   object, verifies, and then applies the rules of the kind. It returns what changed, for whoever
//!   rebuilds the netmap, or a typed refusal, for the log and the audit table. A refusal leaves the state
//!   exactly as it was.
//! - No `apply_` function takes a time. What the state holds is a function of the objects it was given,
//!   so it is saved as those objects and rebuilt by verifying them again; nothing read from a disk is
//!   believed. The wall clock is an argument of the questions that depend on it: whether an invite is
//!   open, whether a spoke or a record has lapsed, whether the roster is fresh.
//!
//! # Guarantees
//!
//! - **Sans-IO.** The crate never opens a socket or a file, reads a clock, spawns a thread or task, or
//!   draws randomness. New keys, seeds, salts and nonces are bytes the caller passes in, and wall-clock
//!   time is an argument, so every function here gives the same output for the same input.
//! - **Panic-free and unsafe-free.** No call in this crate can panic on its input. Where a library
//!   reports a failure that cannot occur here, as HKDF does for an output that is too long, the failure is
//!   passed on as an error value and never unwrapped.
//! - **Bounded.** A payload is compared with the limit of its kind before it is copied or hashed, and
//!   decoded only after its signature holds. A sealed file's header is checked, and its Argon2id
//!   parameters bounded, before any memory is taken for it.
//! - **Secrets stay put.** A secret type wipes itself when dropped, prints a [`Fingerprint`] and never its
//!   value, cannot be copied or compared, and gives its bytes through `expose_bytes` alone. A passphrase
//!   and the content of an opened file print nothing of themselves, and a passphrase gives its bytes to
//!   nobody. No error of this crate carries a payload, a passphrase or a key.
//! - **No cryptography of its own.** Ed25519, X25519, SHA-256, HKDF, Argon2id and XChaCha20-Poly1305 come
//!   from the crates of DESIGN.md section 12.3. This crate fixes what is fed to them, byte for byte, and
//!   pins each construction with a test vector that a second implementation computed.
//!
//! # Example
//!
//! ```
//! use hopak_proto::signed::encode_payload;
//! use hopak_proto::{FreshnessStmt, MeshId, wire};
//! use hopak_trust::{IdentitySecretKey, Signed};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mesh = MeshId::from_bytes([7; 32]);
//! // A witness states which roster it holds, and signs the statement. The key is made up for the example.
//! let witness = IdentitySecretKey::from_bytes(&[1; 32]);
//! let statement = FreshnessStmt::from_payload(encode_payload(&wire::FreshnessStmt {
//!     mesh_id: mesh.into(),
//!     serial: 12,
//!     roster_hash: vec![0x33; 32],
//!     time: 1_800_003_600,
//!     crl_number: 0,
//! })?)?;
//! let sent = witness.sign(&statement).into_wire();
//!
//! // The receiver types the envelope, looks up the key it names and verifies. Until then it holds
//! // nothing of the statement.
//! let arrived: Signed<FreshnessStmt> = Signed::from_wire(sent)?;
//! assert_eq!(arrived.key_id(), witness.public_key().key_id());
//! let verified = arrived.verify(mesh, witness.public_key())?;
//! assert_eq!(verified.object().serial().get(), 12);
//! assert_eq!(verified.signer(), witness.public_key());
//!
//! // The same envelope does not verify for another mesh.
//! let again: Signed<FreshnessStmt> = Signed::from_wire(verified.to_wire())?;
//! assert!(again.verify(MeshId::from_bytes([8; 32]), witness.public_key()).is_err());
//! # Ok(())
//! # }
//! ```
//!
//! [`Roster`]: hopak_proto::Roster
#![forbid(unsafe_code)]

mod anchor;
mod error;
mod fingerprint;
mod hash;
mod hello;
mod keys;
mod outcome;
mod sig;
mod signed;
mod state;

pub mod seal;

use hopak_proto::{Roster, RosterHash};

pub use anchor::Anchor;
pub use error::{
    CrlRejection, EnrolRejection, FreshnessRejection, KeyError, RecordRejection, RosterRejection, SealError,
    SignedError, SpokeRefusal,
};
pub use fingerprint::{EnrolFingerprint, Fingerprint};
pub use hello::{ChannelBinding, HelloAuth, HelloNonce};
pub use keys::{
    AuthoritySecretKey, CredentialSecretKey, IdentitySecretKey, InviteQuicSeed, InviteSeed, Psk, WgSecretKey,
};
pub use outcome::{
    Alarm, Applied, CrlChange, CrlOutcome, DroppedRecord, FreshnessChange, FreshnessOutcome, KeyHolder,
    RecordChange, RecordDrop, RecordOutcome, RosterChange, RosterOutcome, RosterStep,
};
pub use seal::{KdfMode, Passphrase, SealParams, SealPurpose, SealV2Context, Unsealed, V2HeaderInfo};
pub use sig::{PQ_SIGNING_INPUT_LEN, Signature, check_signature_key, normalize_p256_low_s};
pub use signed::{AuthoritySignable, IdentitySigned, SignTranscript, Signed, Verified};
pub use state::{
    Batch, BatchReport, Confirmation, Enrolment, Freshness, FreshnessVerdict, MAX_BRIDGES, MAX_CONTENDERS,
    MAX_FRESHNESS_FUTURE_SKEW_SECS, PeerDrop, PeerStanding, SpokeStanding, TrustState,
};

/// The hash of a roster: SHA-256 over its payload bytes as they were signed (DESIGN.md section 13.1).
///
/// The hash covers the payload and not the envelope, so one roster signed by two authorities is one roster
/// with one hash. It names the roster in a join token, in `Head` and `Heads`, and in a freshness statement,
/// and it orders two rosters of one serial.
pub fn roster_hash(roster: &Roster) -> RosterHash {
    RosterHash::from_bytes(hash::sha256(&[roster.hash_input()]))
}
