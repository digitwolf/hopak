//! Signatures (DESIGN.md section 13.1, row 171): the signing input, strict classical/post-quantum/hybrid
//! verification, and canonical public-key checks.
//!
//! One function builds the signing input for each algorithm family, and both signing and verification go
//! through it, so the two cannot drift apart. Ed25519 uses `ed25519-dalek` (`verify_strict`); NIST P-256 and
//! FIPS 204 `ML-DSA-87` use `aws-lc-rs`.

use std::cmp::Ordering;
use std::fmt;
use std::sync::Arc;

use aws_lc_rs::signature::{self, ParsedPublicKey};
use hopak_proto::{KeyId, MeshId, SigAlg, SigPublicKey, SignedKind, ValueError};

use crate::error::{KeyError, SignedError};
use crate::hash::sha384;
use crate::keys::KeyPair;

/// The ASCII string that opens every v1 (`Ed25519`) signing input.
const SIGNING_LABEL: &[u8] = b"hopak/v1/sig";
/// The ASCII string that opens every v2 (`EcdsaP256`, `MlDsa87`, and hybrid) pre-hashed signing input.
const PQ_SIGNING_LABEL: &[u8] = b"hopak/v2/pq-sig";
/// Exact byte length of the v2 pre-hashed signing transcript (`15 + 1 + 1 + 8 + 32 + 48 = 105`).
pub const PQ_SIGNING_INPUT_LEN: usize = PQ_SIGNING_LABEL.len() + 2 + KeyId::LEN + MeshId::LEN + 48;

/// NIST P-256 group order `n = FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`.
const P256_ORDER_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBC,
    0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// Half of NIST P-256 group order `floor(n / 2)`, enforced as an upper bound on ECDSA `s` to eliminate
/// `(r, n - s)` signature malleability.
const P256_HALF_ORDER: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xDE,
    0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

const _: () = {
    // Compile-time proof that `2 * P256_HALF_ORDER + 1 == P256_ORDER_N` without indexing.
    let mut ok = false;
    if let ([h_hi, h_lo], []) = P256_HALF_ORDER.as_chunks::<16>()
        && let ([n_hi, n_lo], []) = P256_ORDER_N.as_chunks::<16>()
    {
        let h_lo_val = u128::from_be_bytes(*h_lo);
        let h_hi_val = u128::from_be_bytes(*h_hi);
        let carry = h_lo_val >> 127;
        let lo_doubled = (h_lo_val << 1) | 1;
        let hi_doubled = (h_hi_val << 1) | carry;
        ok = lo_doubled == u128::from_be_bytes(*n_lo) && hi_doubled == u128::from_be_bytes(*n_hi);
    }
    assert!(ok, "P256_HALF_ORDER matches floor(P256_ORDER_N / 2)");
};

/// Compact inner representation of a [`Signature`]; post-quantum variants share an immutable `Arc`.
#[derive(Clone, PartialEq, Eq, Hash)]
enum SignatureInner {
    /// 64-byte Ed25519 signature.
    Ed25519([u8; 64]),
    /// 64-byte fixed `r || s` ECDSA P-256 signature (`s <= n / 2`).
    EcdsaP256([u8; 64]),
    /// 4627-byte FIPS 204 ML-DSA-87 signature.
    MlDsa87(Arc<[u8; SigAlg::MLDSA87_SIG_LEN]>),
    /// 4691-byte composite `Ed25519 || ML-DSA-87` signature.
    HybridEd25519MlDsa87(Arc<[u8; SigAlg::HYBRID_MLDSA87_SIG_LEN]>),
    /// 4691-byte composite `EcdsaP256 || ML-DSA-87` signature.
    HybridP256MlDsa87(Arc<[u8; SigAlg::HYBRID_MLDSA87_SIG_LEN]>),
}

/// A signature with its algorithm (`64` bytes for Ed25519/P-256, `4627` for ML-DSA-87, `4691` for hybrids).
///
/// It is what the `sig` field of a `Signed` and of an `Auth` message carries (DESIGN.md sections 13.1 and
/// 13.3). Holding one proves nothing; a signature is checked by `Signed::verify` and `HelloAuth::verify`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signature(SignatureInner);

impl Signature {
    /// Classical signature byte length (`Ed25519` and fixed `r || s` `EcdsaP256`).
    pub const LEN: usize = 64;

    /// An Ed25519 signature (`64` bytes).
    #[inline]
    pub const fn ed25519(bytes: [u8; Self::LEN]) -> Self {
        Self(SignatureInner::Ed25519(bytes))
    }

    /// A fixed `r || s` ECDSA P-256 signature (`64` bytes).
    #[inline]
    pub const fn ecdsa_p256(bytes: [u8; Self::LEN]) -> Self {
        Self(SignatureInner::EcdsaP256(bytes))
    }

    /// A FIPS 204 ML-DSA-87 signature (`4627` bytes).
    pub fn mldsa87(bytes: [u8; SigAlg::MLDSA87_SIG_LEN]) -> Self {
        Self(SignatureInner::MlDsa87(Arc::new(bytes)))
    }

    /// A composite `Ed25519 || ML-DSA-87` hybrid signature (`64 + 4627 = 4691` bytes).
    pub fn hybrid_ed25519_mldsa87(ed_sig: &[u8; Self::LEN], pq_sig: &[u8; SigAlg::MLDSA87_SIG_LEN]) -> Self {
        let mut combined = [0_u8; SigAlg::HYBRID_MLDSA87_SIG_LEN];
        if let Some((head, tail)) = combined.split_at_mut_checked(Self::LEN) {
            head.copy_from_slice(ed_sig);
            tail.copy_from_slice(pq_sig);
        }
        Self(SignatureInner::HybridEd25519MlDsa87(Arc::new(combined)))
    }

    /// A composite `EcdsaP256 || ML-DSA-87` hybrid signature (`64 + 4627 = 4691` bytes).
    pub fn hybrid_p256_mldsa87(p256_sig: &[u8; Self::LEN], pq_sig: &[u8; SigAlg::MLDSA87_SIG_LEN]) -> Self {
        let mut combined = [0_u8; SigAlg::HYBRID_MLDSA87_SIG_LEN];
        if let Some((head, tail)) = combined.split_at_mut_checked(Self::LEN) {
            head.copy_from_slice(p256_sig);
            tail.copy_from_slice(pq_sig);
        }
        Self(SignatureInner::HybridP256MlDsa87(Arc::new(combined)))
    }

    /// Converts from the wire form, the bare signature bytes. The algorithm is the one the envelope names,
    /// or, for an `Auth` message, the one of the key the client's node id leads to.
    ///
    /// # Errors
    ///
    /// [`ValueError::Length`] when the bytes do not have the length of a signature of `alg`.
    pub fn from_wire(alg: SigAlg, wire: &[u8]) -> Result<Self, ValueError> {
        let wrong_length = || ValueError::Length {
            what: "signature",
            expected: alg.sig_len(),
            got: wire.len(),
        };
        match alg {
            SigAlg::Ed25519 => <[u8; Self::LEN]>::try_from(wire)
                .map(Self::ed25519)
                .map_err(|_len| wrong_length()),
            SigAlg::EcdsaP256 => <[u8; Self::LEN]>::try_from(wire)
                .map(Self::ecdsa_p256)
                .map_err(|_len| wrong_length()),
            SigAlg::MlDsa87 => <[u8; SigAlg::MLDSA87_SIG_LEN]>::try_from(wire)
                .map(Self::mldsa87)
                .map_err(|_len| wrong_length()),
            SigAlg::HybridEd25519MlDsa87 => <[u8; SigAlg::HYBRID_MLDSA87_SIG_LEN]>::try_from(wire)
                .map(|b| Self(SignatureInner::HybridEd25519MlDsa87(Arc::new(b))))
                .map_err(|_len| wrong_length()),
            SigAlg::HybridP256MlDsa87 => <[u8; SigAlg::HYBRID_MLDSA87_SIG_LEN]>::try_from(wire)
                .map(|b| Self(SignatureInner::HybridP256MlDsa87(Arc::new(b))))
                .map_err(|_len| wrong_length()),
        }
    }

    /// The algorithm.
    #[inline]
    pub const fn alg(&self) -> SigAlg {
        match &self.0 {
            SignatureInner::Ed25519(_) => SigAlg::Ed25519,
            SignatureInner::EcdsaP256(_) => SigAlg::EcdsaP256,
            SignatureInner::MlDsa87(_) => SigAlg::MlDsa87,
            SignatureInner::HybridEd25519MlDsa87(_) => SigAlg::HybridEd25519MlDsa87,
            SignatureInner::HybridP256MlDsa87(_) => SigAlg::HybridP256MlDsa87,
        }
    }

    /// The signature bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            SignatureInner::Ed25519(bytes) | SignatureInner::EcdsaP256(bytes) => bytes.as_slice(),
            SignatureInner::MlDsa87(bytes) => bytes.as_slice(),
            SignatureInner::HybridEd25519MlDsa87(bytes) | SignatureInner::HybridP256MlDsa87(bytes) => {
                bytes.as_slice()
            }
        }
    }

    /// The wire form: the bare signature bytes.
    pub fn to_wire(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }
}

impl From<Signature> for Vec<u8> {
    fn from(signature: Signature) -> Self {
        signature.to_wire()
    }
}

impl fmt::Display for Signature {
    /// Writes the algorithm and the signature in hex, for example `Ed25519:E556…`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.alg())?;
        self.as_bytes()
            .iter()
            .try_for_each(|byte| write!(f, "{byte:02X}"))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({self})")
    }
}

/// Normalizes a 64-byte fixed `r || s` NIST P-256 ECDSA signature in place so `1 <= r < n` and
/// `1 <= s <= floor(n / 2)` (`s <- n - s` when `s > n / 2`).
///
/// Returns `false` if `r` or `s` is zero or `>= n` (malformed signature).
pub fn normalize_p256_low_s(r_s: &mut [u8; 64]) -> bool {
    let Some((r_slice, s_slice)) = r_s.split_at_mut_checked(32) else {
        return false;
    };
    let (Ok(r), Ok(s)) = (
        <&[u8; 32]>::try_from(&*r_slice),
        <&mut [u8; 32]>::try_from(s_slice),
    ) else {
        return false;
    };
    if !scalar_in_one_to_n_minus_one(r) || !scalar_in_one_to_n_minus_one(s) {
        return false;
    }
    if (&*s).cmp(&P256_HALF_ORDER) == Ordering::Greater {
        let mut borrow = 0_i16;
        for (s_byte, &n_byte) in s.iter_mut().rev().zip(P256_ORDER_N.iter().rev()) {
            let diff = i16::from(n_byte) - i16::from(*s_byte) - borrow;
            if diff < 0 {
                *s_byte = u8::try_from(diff + 256).unwrap_or(0);
                borrow = 1;
            } else {
                *s_byte = u8::try_from(diff).unwrap_or(0);
                borrow = 0;
            }
        }
    }
    true
}

/// Whether `scalar` lies strictly in `1..=P256_ORDER_N - 1`.
fn scalar_in_one_to_n_minus_one(scalar: &[u8; 32]) -> bool {
    scalar.iter().any(|&b| b != 0) && scalar.cmp(&P256_ORDER_N) == Ordering::Less
}

/// Whether a 64-byte fixed `r || s` P-256 signature satisfies `1 <= r < n` and canonical low-S
/// (`1 <= s <= floor(n / 2)`).
fn is_canonical_p256_sig(r_s: &[u8; 64]) -> bool {
    let Some((r, s)) = r_s.split_at_checked(32) else {
        return false;
    };
    let (Ok(r), Ok(s)) = (<&[u8; 32]>::try_from(r), <&[u8; 32]>::try_from(s)) else {
        return false;
    };
    scalar_in_one_to_n_minus_one(r)
        && scalar_in_one_to_n_minus_one(s)
        && s.cmp(&P256_HALF_ORDER) != Ordering::Greater
}

/// Checks that a signature public key can be relied on: its bytes decode to a valid curve point or FIPS 204
/// lattice key, have no small-order component, and use the single canonical encoding of that key.
///
/// Verification makes the same check every time. This function is for the places where a key is first taken
/// on, before any signature of it is seen: enrolment confirmation, `authority add`, and `SignTranscript`.
///
/// # Errors
///
/// [`KeyError::NotAPoint`], [`KeyError::SmallOrder`] and [`KeyError::NotCanonical`].
pub fn check_signature_key(key: &SigPublicKey) -> Result<(), KeyError> {
    let key_id = key.key_id();
    let raw = key.as_bytes();
    match key.alg() {
        SigAlg::Ed25519 => {
            let bytes = <[u8; 32]>::try_from(raw).map_err(|_len| KeyError::NotAPoint { key_id })?;
            usable_ed25519_bytes(key_id, &bytes).map(|_| ())
        }
        SigAlg::EcdsaP256 => {
            let bytes =
                <[u8; SigAlg::P256_KEY_LEN]>::try_from(raw).map_err(|_len| KeyError::NotAPoint { key_id })?;
            usable_p256_bytes(key_id, &bytes).map(|_| ())
        }
        SigAlg::MlDsa87 => usable_mldsa87_bytes(key_id, raw).map(|_| ()),
        SigAlg::HybridEd25519MlDsa87 => {
            let Some((ed, pq)) = raw.split_at_checked(32) else {
                return Err(KeyError::NotAPoint { key_id });
            };
            let ed = <[u8; 32]>::try_from(ed).map_err(|_len| KeyError::NotAPoint { key_id })?;
            usable_ed25519_bytes(key_id, &ed)?;
            usable_mldsa87_bytes(key_id, pq).map(|_| ())
        }
        SigAlg::HybridP256MlDsa87 => {
            let Some((p256, pq)) = raw.split_at_checked(SigAlg::P256_KEY_LEN) else {
                return Err(KeyError::NotAPoint { key_id });
            };
            let p256 = <[u8; SigAlg::P256_KEY_LEN]>::try_from(p256)
                .map_err(|_len| KeyError::NotAPoint { key_id })?;
            usable_p256_bytes(key_id, &p256)?;
            usable_mldsa87_bytes(key_id, pq).map(|_| ())
        }
    }
}

/// Validates a 32-byte Ed25519 public key (on curve, non-weak order, canonical RFC 8032 y-coordinate).
fn usable_ed25519_bytes(key_id: KeyId, raw: &[u8; 32]) -> Result<ed25519_dalek::VerifyingKey, KeyError> {
    let verifying =
        ed25519_dalek::VerifyingKey::from_bytes(raw).map_err(|_curve| KeyError::NotAPoint { key_id })?;
    if verifying.is_weak() {
        return Err(KeyError::SmallOrder { key_id });
    }
    if verifying.to_edwards().compress().as_bytes() != raw {
        return Err(KeyError::NotCanonical { key_id });
    }
    Ok(verifying)
}

/// Validates a 33-byte compressed SEC1 NIST P-256 public key (`0x02`/`0x03` prefix + valid curve point).
/// NIST P-256 has cofactor 1, so every valid non-infinity curve point has full prime order `n`.
fn usable_p256_bytes(key_id: KeyId, raw: &[u8; SigAlg::P256_KEY_LEN]) -> Result<ParsedPublicKey, KeyError> {
    let Some(&prefix) = raw.first() else {
        return Err(KeyError::NotAPoint { key_id });
    };
    if prefix != 0x02 && prefix != 0x03 {
        return Err(KeyError::NotCanonical { key_id });
    }
    ParsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, raw)
        .map_err(|_rejected| KeyError::NotAPoint { key_id })
}

/// Validates a 2592-byte FIPS 204 `ML-DSA-87` public key via `aws-lc-rs`.
fn usable_mldsa87_bytes(key_id: KeyId, raw: &[u8]) -> Result<ParsedPublicKey, KeyError> {
    if raw.len() != SigAlg::MLDSA87_KEY_LEN {
        return Err(KeyError::NotAPoint { key_id });
    }
    ParsedPublicKey::new(&signature::ML_DSA_87, raw).map_err(|_rejected| KeyError::NotAPoint { key_id })
}

/// Builds the v1 (`Ed25519`) signing input of DESIGN.md section 13.1: `hopak/v1/sig || kind || alg ||
/// key_id || mesh_id || payload`.
fn signing_input_v1(kind: SignedKind, mesh: &MeshId, key: &SigPublicKey, payload: &[u8]) -> Vec<u8> {
    let key_id = key.key_id();
    let fixed = SIGNING_LABEL.len() + 2 + KeyId::LEN + MeshId::LEN;
    let mut input = Vec::with_capacity(fixed.saturating_add(payload.len()));
    input.extend_from_slice(SIGNING_LABEL);
    input.push(kind.number());
    input.push(key.alg().number());
    input.extend_from_slice(key_id.as_bytes());
    input.extend_from_slice(mesh.as_bytes());
    input.extend_from_slice(payload);
    input
}

/// Builds the fixed 105-byte v2 (`EcdsaP256`, `MlDsa87`, and hybrid) signing input of DESIGN.md row 171:
/// `hopak/v2/pq-sig || kind || alg || key_id || mesh_id || SHA-384(payload)`.
fn signing_input_v2(
    kind: SignedKind,
    mesh: &MeshId,
    key: &SigPublicKey,
    payload: &[u8],
) -> [u8; PQ_SIGNING_INPUT_LEN] {
    let key_id = key.key_id();
    let digest = sha384(&[payload]);
    let mut out = [0_u8; PQ_SIGNING_INPUT_LEN];
    let bytes = PQ_SIGNING_LABEL
        .iter()
        .copied()
        .chain([kind.number(), key.alg().number()])
        .chain(key_id.as_bytes().iter().copied())
        .chain(mesh.as_bytes().iter().copied())
        .chain(digest);
    for (slot, b) in out.iter_mut().zip(bytes) {
        *slot = b;
    }
    out
}

/// Builds the exact byte sequence signed and verified for `(kind, mesh, key, payload)`.
pub(crate) fn signing_message(
    kind: SignedKind,
    mesh: &MeshId,
    key: &SigPublicKey,
    payload: &[u8],
) -> Vec<u8> {
    match key.alg() {
        SigAlg::Ed25519 => signing_input_v1(kind, mesh, key, payload),
        SigAlg::EcdsaP256 | SigAlg::MlDsa87 | SigAlg::HybridEd25519MlDsa87 | SigAlg::HybridP256MlDsa87 => {
            signing_input_v2(kind, mesh, key, payload).to_vec()
        }
    }
}

/// Signs `payload` as an object of `kind` in mesh `mesh` using an Ed25519 `KeyPair`.
pub(crate) fn sign(kind: SignedKind, mesh: &MeshId, key: &KeyPair, payload: &[u8]) -> Signature {
    key.sign_bytes(&signing_input_v1(kind, mesh, &key.public_key(), payload))
}

/// Checks `signature` over `payload` as an object of `kind` in mesh `mesh`, signed by `key`.
///
/// Verification is strict across all algorithms:
/// - `Ed25519`: RFC 8032 canonical public key + `verify_strict` over v1 `hopak/v1/sig`.
/// - `EcdsaP256`: compressed SEC1 (`0x02`/`0x03`) public key + low-S (`s <= n/2`) `ECDSA_P256_SHA256_FIXED`
///   over the 105-byte v2 `hopak/v2/pq-sig` transcript.
/// - `MlDsa87`: FIPS 204 `ML-DSA-87` verification over the 105-byte v2 transcript.
/// - `HybridEd25519MlDsa87` / `HybridP256MlDsa87`: BOTH classical and `ML-DSA-87` halves must verify over
///   the same 105-byte v2 transcript binding the composite `alg` and `key_id`.
pub(crate) fn verify(
    kind: SignedKind,
    mesh: &MeshId,
    key: &SigPublicKey,
    payload: &[u8],
    signature: &Signature,
) -> Result<(), SignedError> {
    let key_id = key.key_id();
    if signature.alg() != key.alg() {
        return Err(SignedError::Alg {
            kind,
            key_id,
            stated: signature.alg(),
            key: key.alg(),
        });
    }
    let bad_key = |source| SignedError::Key { kind, source };
    let bad_sig = || SignedError::Signature { kind, key_id };
    let raw_key = key.as_bytes();
    let raw_sig = signature.as_bytes();

    match key.alg() {
        SigAlg::Ed25519 => {
            let key_bytes =
                <[u8; 32]>::try_from(raw_key).map_err(|_len| bad_key(KeyError::NotAPoint { key_id }))?;
            let verifying = usable_ed25519_bytes(key_id, &key_bytes).map_err(bad_key)?;
            let sig_bytes = <[u8; 64]>::try_from(raw_sig).map_err(|_len| bad_sig())?;
            let input = signing_input_v1(kind, mesh, key, payload);
            let ed_sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
            verifying.verify_strict(&input, &ed_sig).map_err(|_err| bad_sig())
        }
        SigAlg::EcdsaP256 => {
            let key_bytes = <[u8; SigAlg::P256_KEY_LEN]>::try_from(raw_key)
                .map_err(|_len| bad_key(KeyError::NotAPoint { key_id }))?;
            let parsed = usable_p256_bytes(key_id, &key_bytes).map_err(bad_key)?;
            let sig_bytes = <[u8; 64]>::try_from(raw_sig).map_err(|_len| bad_sig())?;
            if !is_canonical_p256_sig(&sig_bytes) {
                return Err(bad_sig());
            }
            let input = signing_input_v2(kind, mesh, key, payload);
            parsed.verify_sig(&input, &sig_bytes).map_err(|_err| bad_sig())
        }
        SigAlg::MlDsa87 => {
            let parsed = usable_mldsa87_bytes(key_id, raw_key).map_err(bad_key)?;
            let input = signing_input_v2(kind, mesh, key, payload);
            parsed.verify_sig(&input, raw_sig).map_err(|_err| bad_sig())
        }
        SigAlg::HybridEd25519MlDsa87 => {
            let Some((ed_pub, pq_pub)) = raw_key.split_at_checked(32) else {
                return Err(bad_key(KeyError::NotAPoint { key_id }));
            };
            let ed_pub =
                <[u8; 32]>::try_from(ed_pub).map_err(|_len| bad_key(KeyError::NotAPoint { key_id }))?;
            let ed_verifying = usable_ed25519_bytes(key_id, &ed_pub).map_err(bad_key)?;
            let pq_parsed = usable_mldsa87_bytes(key_id, pq_pub).map_err(bad_key)?;

            let Some((ed_sig, pq_sig)) = raw_sig.split_at_checked(64) else {
                return Err(bad_sig());
            };
            let ed_sig = <[u8; 64]>::try_from(ed_sig).map_err(|_len| bad_sig())?;
            let input = signing_input_v2(kind, mesh, key, payload);
            ed_verifying
                .verify_strict(&input, &ed25519_dalek::Signature::from_bytes(&ed_sig))
                .map_err(|_err| bad_sig())?;
            pq_parsed.verify_sig(&input, pq_sig).map_err(|_err| bad_sig())
        }
        SigAlg::HybridP256MlDsa87 => {
            let Some((p256_pub, pq_pub)) = raw_key.split_at_checked(SigAlg::P256_KEY_LEN) else {
                return Err(bad_key(KeyError::NotAPoint { key_id }));
            };
            let p256_pub = <[u8; SigAlg::P256_KEY_LEN]>::try_from(p256_pub)
                .map_err(|_len| bad_key(KeyError::NotAPoint { key_id }))?;
            let p256_parsed = usable_p256_bytes(key_id, &p256_pub).map_err(bad_key)?;
            let pq_parsed = usable_mldsa87_bytes(key_id, pq_pub).map_err(bad_key)?;

            let Some((p256_sig, pq_sig)) = raw_sig.split_at_checked(64) else {
                return Err(bad_sig());
            };
            let p256_sig = <[u8; 64]>::try_from(p256_sig).map_err(|_len| bad_sig())?;
            if !is_canonical_p256_sig(&p256_sig) {
                return Err(bad_sig());
            }
            let input = signing_input_v2(kind, mesh, key, payload);
            p256_parsed
                .verify_sig(&input, &p256_sig)
                .map_err(|_err| bad_sig())?;
            pq_parsed.verify_sig(&input, pq_sig).map_err(|_err| bad_sig())
        }
    }
}

const _: () = {
    assert!(size_of::<Signature>() <= 72, "keep Signature compact on stack");
};

#[cfg(test)]
mod tests {
    use super::*;

    /// Decodes a hex string of the tests below.
    fn hex<const N: usize>(text: &str) -> [u8; N] {
        let digits: Vec<u8> = text
            .chars()
            .map(|c| u8::try_from(c.to_digit(16).expect("a hex digit")).expect("below 16"))
            .collect();
        let bytes: Vec<u8> = digits.chunks(2).map(|pair| (pair[0] << 4) | pair[1]).collect();
        bytes.try_into().expect("the length the test names")
    }

    /// RFC 8032 section 7.1: private key, public key, message and signature of TEST 1, 2 and 3.
    const RFC_8032: [(&str, &str, &[u8], &str); 3] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            b"",
            concat!(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            &[0x72],
            concat!(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            &[0xAF, 0x82],
            concat!(
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac",
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ),
    ];

    #[test]
    fn the_signing_primitive_gives_the_signatures_of_rfc_8032() {
        for (secret, public, message, signature) in RFC_8032 {
            let key = crate::keys::IdentitySecretKey::from_bytes(&hex(secret));
            assert_eq!(key.public_key().as_bytes(), &hex::<32>(public));
            assert_eq!(
                key.key_pair().sign_bytes(message).as_bytes(),
                &hex::<64>(signature)
            );
        }
    }

    #[test]
    fn strict_verification_accepts_the_signatures_of_rfc_8032() {
        for (_, public, message, signature) in RFC_8032 {
            let key = SigPublicKey::ed25519(hex(public));
            let verifying = usable_ed25519_bytes(key.key_id(), &hex(public)).expect("a sound key");
            let signature = ed25519_dalek::Signature::from_bytes(&hex(signature));
            verifying
                .verify_strict(message, &signature)
                .expect("the RFC's signature verifies");
        }
    }

    #[test]
    fn the_signing_input_is_label_kind_algorithm_key_id_mesh_id_and_payload() {
        let key = SigPublicKey::ed25519([0x11; 32]);
        let mesh = MeshId::from_bytes([0x22; 32]);
        let input = signing_input_v1(SignedKind::NodeRecord, &mesh, &key, &[0x33, 0x44, 0x55]);
        let mut expected = b"hopak/v1/sig".to_vec();
        // Kind 2 is a node record, algorithm 1 is Ed25519.
        expected.extend([2, 1]);
        expected.extend(key.key_id().as_bytes());
        expected.extend([0x22; 32]);
        expected.extend([0x33, 0x44, 0x55]);
        assert_eq!(input, expected);
        assert_eq!(input.len(), 12 + 1 + 1 + 8 + 32 + 3);
    }

    #[test]
    fn every_kind_has_its_own_signing_input() {
        let key = SigPublicKey::ed25519([0x11; 32]);
        let mesh = MeshId::from_bytes([0x22; 32]);
        let kinds = [
            SignedKind::Roster,
            SignedKind::NodeRecord,
            SignedKind::Redemption,
            SignedKind::Freshness,
            SignedKind::Hello,
        ];
        for (number, kind) in (1_u8..).zip(kinds) {
            let input = signing_input_v1(kind, &mesh, &key, b"payload");
            assert_eq!(
                input.get(12),
                Some(&number),
                "the kind byte follows the 12-byte label"
            );
        }
    }
}
