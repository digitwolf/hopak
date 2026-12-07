//! Signed objects: the envelope that arrived, and the object once its signature has been checked (DESIGN.md
//! sections 3.2, 12.1 and 13.1).
//!
//! A [`Signed<T>`] is a claim: an envelope whose fields have their types and whose payload is opaque bytes.
//! It offers the key id it names, so that the caller can look the key up, and nothing of its payload.
//! [`Signed::verify`] checks the signature and only then decodes the payload; what it returns, a
//! [`Verified<T>`], is the one way to an object that came from outside.

use std::fmt;
use std::marker::PhantomData;

use hopak_proto::signed::{self, Validated};
use hopak_proto::{
    FreshnessStmt, KeyId, MeshId, NodeRecord, ObjectError, Redemption, RevocationList, Roster, SigAlg,
    SigPublicKey, SignedKind, wire,
};

use crate::error::{KeyError, SignedError};
use crate::hello::HelloAuth;
use crate::keys::{AuthoritySecretKey, CredentialSecretKey, IdentitySecretKey, KeyPair};
use crate::sig::{self, Signature, check_signature_key};

/// The longest payload of a kind, in bytes (DESIGN.md section 13.1).
const fn max_payload_len(kind: SignedKind) -> usize {
    match kind {
        SignedKind::Roster => signed::MAX_ROSTER_LEN,
        SignedKind::NodeRecord => signed::MAX_NODE_RECORD_LEN,
        SignedKind::Redemption => signed::MAX_REDEMPTION_LEN,
        SignedKind::Freshness => signed::MAX_FRESHNESS_LEN,
        // No `Signed` of this kind travels: the signed bytes of a hello have one length.
        SignedKind::Hello => HelloAuth::LEN,
        SignedKind::Crl => signed::MAX_CRL_LEN,
    }
}

/// A signed object as it arrived, or as it was just signed: the `Signed` envelope of DESIGN.md section 13.1
/// with its fields typed and its payload untouched.
///
/// `T` is the object the envelope is taken to hold, a [`Roster`](hopak_proto::Roster), a
/// [`NodeRecord`](hopak_proto::NodeRecord), a [`Redemption`](hopak_proto::Redemption) or a
/// [`FreshnessStmt`](hopak_proto::FreshnessStmt). The place an envelope arrives in decides it: the
/// `roster_path` of an `Update` holds rosters and nothing else.
///
/// A value is unverified. It says which key it names ([`Self::key_id`]) and has no accessor for its payload:
/// [`Self::into_wire`] hands the envelope back as the message it was, and the way to the object is
/// [`Self::verify`].
pub struct Signed<T> {
    payload: Vec<u8>,
    key_id: KeyId,
    signature: Signature,
    object: PhantomData<fn() -> T>,
}

impl<T: Validated> Signed<T> {
    /// Types the fields of an envelope that arrived inside a message. The payload is moved, not copied,
    /// and not looked at.
    ///
    /// # Errors
    ///
    /// [`SignedError::Kind`] when the envelope is not of `T`'s kind, [`SignedError::Decode`] when its
    /// payload is over the limit of that kind, and [`SignedError::Envelope`] for an unknown algorithm, or a
    /// key id or a signature of the wrong length.
    pub fn from_wire(wire: wire::Signed) -> Result<Self, SignedError> {
        let kind = T::KIND;
        if wire.kind != u32::from(kind) {
            return Err(SignedError::Kind {
                expected: kind,
                got: wire.kind,
            });
        }
        // The limit comes before everything that reads the payload: verification copies and hashes it.
        let max = max_payload_len(kind);
        if wire.payload.len() > max {
            return Err(SignedError::Decode(ObjectError::PayloadTooLong {
                kind,
                len: wire.payload.len(),
                max,
            }));
        }
        let envelope = |field| move |error| SignedError::Envelope { kind, field, error };
        let alg = SigAlg::try_from(wire.alg).map_err(envelope("alg"))?;
        let key_id = KeyId::try_from(wire.key_id.as_slice()).map_err(envelope("key_id"))?;
        let signature = Signature::from_wire(alg, &wire.sig).map_err(envelope("sig"))?;
        Ok(Self {
            payload: wire.payload,
            key_id,
            signature,
            object: PhantomData,
        })
    }

    /// Decodes an encoded `Signed`, as the cache and the coordinator's store hold it, and types its fields.
    ///
    /// # Errors
    ///
    /// [`SignedError::Decode`] for bytes over the limit of a `Signed` or that are no such message, and the
    /// errors of [`Self::from_wire`].
    pub fn decode(bytes: &[u8]) -> Result<Self, SignedError> {
        Self::from_wire(signed::decode(bytes)?)
    }

    /// The key id the envelope names as its signer. It is a claim: use it to look the key up, in the
    /// previous roster's authorities for a roster, among the members' identity keys for a node record or a
    /// freshness statement, among the invites' credential keys for a redemption.
    #[inline]
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The algorithm the envelope names.
    #[inline]
    pub fn alg(&self) -> SigAlg {
        self.signature.alg()
    }

    /// Checks the signature against `key` for mesh `mesh`, and only then decodes and validates the
    /// payload.
    ///
    /// The steps, in this order (DESIGN.md sections 3.2 and 13.1):
    ///
    /// 1. `key` is the key the envelope names: its key id equals [`Self::key_id`].
    /// 2. The envelope's algorithm is the algorithm of `key`.
    /// 3. `key` is a point of the curve, does not have small order, and is in its canonical encoding.
    /// 4. The signature verifies, strictly, over the signing input built from `T`'s kind, the algorithm and
    ///    key id of `key`, `mesh` and the payload bytes.
    /// 5. The payload decodes and keeps the rules of its kind (`T::from_payload`).
    /// 6. The mesh id inside the payload is `mesh`.
    ///
    /// `mesh` is the caller's own mesh and `key` a key the caller already trusts for this kind of object.
    /// Whether that key may sign this object (its rank among the authorities, the member it belongs to) is
    /// judged on the result, which names the signer.
    ///
    /// # Errors
    ///
    /// [`SignedError::KeyId`], [`SignedError::Alg`], [`SignedError::Key`] and [`SignedError::Signature`]
    /// before the payload is decoded; [`SignedError::Invalid`] and [`SignedError::Mesh`] after the
    /// signature has verified.
    pub fn verify(self, mesh: MeshId, key: SigPublicKey) -> Result<Verified<T>, SignedError> {
        let kind = T::KIND;
        let key_id = key.key_id();
        if key_id != self.key_id {
            return Err(SignedError::KeyId {
                kind,
                named: self.key_id,
                offered: key_id,
            });
        }
        sig::verify(kind, &mesh, &key, &self.payload, &self.signature)?;
        // The signature holds: from here on the payload is the signer's word and may be decoded.
        let object = T::from_payload(self.payload).map_err(|source| SignedError::Invalid {
            kind,
            key_id,
            source: Box::new(source),
        })?;
        let named = object.mesh_id();
        if named != mesh {
            return Err(SignedError::Mesh {
                kind,
                key_id,
                expected: mesh,
                got: named,
            });
        }
        Ok(Verified {
            object,
            signer: key,
            signature: self.signature,
        })
    }

    /// Internal read-only access to the unverified payload bytes solely so `Head::first` can locate a
    /// committed `SigPublicKey` in `Roster.authorities` before verifying `Signed<Roster>`.
    #[inline]
    pub(crate) fn raw_payload(&self) -> &[u8] {
        &self.payload
    }

    /// The envelope as a message, to send it. The payload bytes are the ones that came in or were signed.
    pub fn into_wire(self) -> wire::Signed {
        wire::Signed {
            kind: u32::from(T::KIND),
            payload: self.payload,
            key_id: self.key_id.into(),
            alg: u32::from(self.signature.alg()),
            sig: self.signature.to_wire(),
        }
    }
}

impl<T: Validated> TryFrom<wire::Signed> for Signed<T> {
    type Error = SignedError;

    fn try_from(wire: wire::Signed) -> Result<Self, SignedError> {
        Self::from_wire(wire)
    }
}

impl<T: Validated> From<Signed<T>> for wire::Signed {
    fn from(signed: Signed<T>) -> Self {
        signed.into_wire()
    }
}

impl<T: Validated> fmt::Debug for Signed<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signed")
            .field("kind", &T::KIND)
            .field("key_id", &self.key_id)
            .field("alg", &self.signature.alg())
            .field("payload", &format_args!("<{} bytes>", self.payload.len()))
            .finish_non_exhaustive()
    }
}

/// Signs an object for the mesh it names (DESIGN.md section 13.1).
///
/// The object is a validated one, so nothing is signed that a receiver would refuse for its structure, and
/// the payload that is signed is the object's own bytes, never a re-encoding. The result is an envelope
/// like any other: [`Signed::verify`] turns it into a [`Verified`], and [`Signed::into_wire`] sends it.
fn sign_object<T: Validated>(key: &KeyPair, object: &T) -> Signed<T> {
    let payload = object.payload();
    Signed {
        payload: payload.to_vec(),
        key_id: key.public_key().key_id(),
        signature: sig::sign(T::KIND, &object.mesh_id(), key, payload),
        object: PhantomData,
    }
}

mod sealed {
    /// Keeps [`IdentitySigned`](super::IdentitySigned) to the types this crate names.
    pub trait Sealed {}
    impl Sealed for hopak_proto::NodeRecord {}
    impl Sealed for hopak_proto::FreshnessStmt {}

    /// Keeps [`AuthoritySignable`](super::AuthoritySignable) to the objects an authority key signs.
    pub trait AuthoritySealed {}
    impl AuthoritySealed for hopak_proto::Roster {}
    impl AuthoritySealed for hopak_proto::RevocationList {}
}

/// The objects an identity key signs: the node's own record and, for a witness, its freshness statements
/// (DESIGN.md section 3.2). The trait is sealed; no other type implements it.
pub trait IdentitySigned: Validated + sealed::Sealed {}

impl IdentitySigned for NodeRecord {}
impl IdentitySigned for FreshnessStmt {}

/// The objects an authority key signs: [`Roster`] and [`RevocationList`] (DESIGN.md sections 3.2 and 3.6).
/// Sealed so external signers (`hopak-keystore`, `hopak-signerd`) can sign only authority objects via
/// [`SignTranscript`].
pub trait AuthoritySignable: Validated + sealed::AuthoritySealed {}

impl AuthoritySignable for Roster {}
impl AuthoritySignable for RevocationList {}

/// Sans-IO signing transcript for an authority-signed object (`Roster` or `RevocationList`; DESIGN.md row
/// 171).
///
/// External hardware (TPM 2.0) and post-quantum/hybrid signers prepare a transcript, sign
/// [`Self::message_bytes`], and pass the resulting [`Signature`] to [`Self::complete`], which verifies the
/// signature against [`Self::signer`] before returning [`Signed<T>`] to defeat hardware/lattice fault
/// injection.
#[derive(Debug)]
pub struct SignTranscript<'a, T> {
    object: &'a T,
    signer_pub: SigPublicKey,
    input: Vec<u8>,
}

impl<'a, T: AuthoritySignable> SignTranscript<'a, T> {
    /// Validates `signer_pub` and builds the exact domain-separated signing transcript for `object`.
    pub fn prepare(object: &'a T, signer_pub: &SigPublicKey) -> Result<Self, KeyError> {
        check_signature_key(signer_pub)?;
        let input = sig::signing_message(T::KIND, &object.mesh_id(), signer_pub, object.payload());
        Ok(Self {
            object,
            signer_pub: signer_pub.clone(),
            input,
        })
    }

    /// Exact byte sequence to be signed (`hopak/v1/sig` for `Ed25519`, or the 105-byte `hopak/v2/pq-sig`
    /// transcript for `EcdsaP256`, `MlDsa87`, and hybrid algorithms).
    #[inline]
    pub fn message_bytes(&self) -> &[u8] {
        &self.input
    }

    /// Public key of the authority that will verify this signature.
    #[inline]
    pub const fn signer(&self) -> &SigPublicKey {
        &self.signer_pub
    }

    /// Completes signing by running strict post-sign verification before constructing [`Signed<T>`].
    pub fn complete(self, signature: Signature) -> Result<Signed<T>, SignedError> {
        sig::verify(
            T::KIND,
            &self.object.mesh_id(),
            &self.signer_pub,
            self.object.payload(),
            &signature,
        )?;
        Ok(Signed {
            payload: self.object.payload().to_vec(),
            key_id: self.signer_pub.key_id(),
            signature,
            object: PhantomData,
        })
    }
}

impl AuthoritySecretKey {
    /// Signs a roster (DESIGN.md sections 3.2 and 13.1), and the result is an envelope like any other:
    /// [`Signed::verify`] turns it into a [`Verified`], and [`Signed::into_wire`] sends it.
    ///
    /// The roster is a validated one, so nothing is signed that a receiver would refuse for its structure,
    /// and the payload that is signed is its own bytes, never a re-encoding. Whether this key is an
    /// authority of the roster before is not judged here; every receiver judges it.
    pub fn sign(&self, roster: &Roster) -> Signed<Roster> {
        sign_object(self.key_pair(), roster)
    }

    /// Signs a mesh Certificate/Key Revocation List (CRL) (DESIGN.md section 3.6).
    ///
    /// Like [`Self::sign`], the payload signed is the validated CRL's own wire bytes, never a re-encoding.
    pub fn sign_crl(&self, crl: &RevocationList) -> Signed<RevocationList> {
        sign_object(self.key_pair(), crl)
    }
}

impl IdentitySecretKey {
    /// Signs the node's own record or one of its freshness statements (DESIGN.md sections 3.2 and 10.3).
    /// Rosters and redemptions are signed by keys of other roles, so they are not [`IdentitySigned`].
    ///
    /// Whether the record is about this node, or the node a witness, is not judged here; every receiver
    /// judges it.
    pub fn sign<T: IdentitySigned>(&self, object: &T) -> Signed<T> {
        sign_object(self.key_pair(), object)
    }
}

impl CredentialSecretKey {
    /// Signs the redemption of the invite this key belongs to (DESIGN.md section 3.4).
    pub fn sign(&self, redemption: &Redemption) -> Signed<Redemption> {
        sign_object(self.key_pair(), redemption)
    }
}

/// A signed object whose signature was checked: proof that the key [`Self::signer`] signed exactly the
/// payload of [`Self::object`], for the mesh that object names (DESIGN.md section 12.1).
///
/// The only way to a value is [`Signed::verify`]. The fields are private, and the type has no other
/// constructor, no `Default` and no conversion into it; `Clone` copies a proof that exists. So code that
/// takes a `&Verified<Roster>` cannot be handed a roster nobody checked, which a bare `&Roster` never
/// promises.
///
/// What it proves is who signed. Whether that signer may speak for the mesh (an authority of the previous
/// roster, the member a node record belongs to, a witness) is the business of the roster and record rules,
/// which read [`Self::signer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified<T> {
    object: T,
    signer: SigPublicKey,
    signature: Signature,
}

impl<T: Validated> Verified<T> {
    /// The object: decoded, validated, and signed by [`Self::signer`].
    #[inline]
    pub fn object(&self) -> &T {
        &self.object
    }

    /// The key the signature was checked against.
    #[inline]
    pub fn signer(&self) -> SigPublicKey {
        self.signer.clone()
    }

    /// The envelope as a message, for the cache, the store and the next peer. Its payload is the bytes
    /// that were signed, unknown fields included (DESIGN.md section 3.2).
    pub fn to_wire(&self) -> wire::Signed {
        wire::Signed {
            kind: u32::from(T::KIND),
            payload: self.object.payload().to_vec(),
            key_id: self.signer.key_id().into(),
            alg: u32::from(self.signature.alg()),
            sig: self.signature.to_wire(),
        }
    }

    /// The encoded `Signed`, as the cache and the coordinator's store keep it. [`Signed::decode`] reads it.
    ///
    /// # Errors
    ///
    /// [`ObjectError::SignedTooLong`], which no verified object reaches: its payload is within the limit of
    /// its kind and the other fields take 84 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, ObjectError> {
        signed::encode(&self.to_wire())
    }
}

// Verified objects are shared between the tasks of a process, as the objects inside them are.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<Signed<hopak_proto::Roster>>();
    shared::<Verified<hopak_proto::Roster>>();
    shared::<Verified<hopak_proto::NodeRecord>>();
};
