//! Signatures (DESIGN.md section 13.1): the signing input, strict verification and the check of a public
//! key.
//!
//! One function builds the signing input, and both signing and verification go through it, so the two
//! cannot drift apart. Ed25519 itself is `ed25519-dalek`'s; nothing here computes on the curve.

use std::fmt;

use hopak_proto::{KeyId, MeshId, SigAlg, SigPublicKey, SignedKind, ValueError};

use crate::error::{KeyError, SignedError};
use crate::keys::KeyPair;

/// The ASCII string that opens every signing input.
const SIGNING_LABEL: &[u8] = b"hopak/v1/sig";

/// A signature with its algorithm: 64 bytes for Ed25519.
///
/// It is what the `sig` field of a `Signed` and of an `Auth` message carries (DESIGN.md sections 13.1 and
/// 13.3). Holding one proves nothing; a signature is checked by `Signed::verify` and `HelloAuth::verify`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signature {
    alg: SigAlg,
    bytes: [u8; Self::LEN],
}

impl Signature {
    /// The length in bytes, which every algorithm of version one has.
    pub const LEN: usize = 64;

    /// An Ed25519 signature.
    pub(crate) const fn ed25519(bytes: [u8; Self::LEN]) -> Self {
        Self {
            alg: SigAlg::Ed25519,
            bytes,
        }
    }

    /// Converts from the wire form, the bare signature bytes. The algorithm is the one the envelope names,
    /// or, for an `Auth` message, the one of the key the client's node id leads to.
    ///
    /// # Errors
    ///
    /// [`ValueError::Length`] when the bytes do not have the length of a signature of `alg`.
    pub fn from_wire(alg: SigAlg, wire: &[u8]) -> Result<Self, ValueError> {
        let wrong_length = |_| ValueError::Length {
            what: "signature",
            expected: alg.sig_len(),
            got: wire.len(),
        };
        match alg {
            SigAlg::Ed25519 => wire.try_into().map(Self::ed25519).map_err(wrong_length),
        }
    }

    /// The algorithm.
    #[inline]
    pub const fn alg(&self) -> SigAlg {
        self.alg
    }

    /// The signature bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.bytes
    }

    /// The wire form: the bare signature bytes.
    pub fn to_wire(&self) -> Vec<u8> {
        self.bytes.to_vec()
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
        write!(f, "{}:", self.alg)?;
        self.bytes.iter().try_for_each(|byte| write!(f, "{byte:02X}"))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({self})")
    }
}

/// Checks that a signature public key can be relied on: its bytes are a point of the curve, the point does
/// not have small order, and the bytes are the canonical encoding of the point.
///
/// Verification makes the same check every time. This function is for the two places where a key is first
/// taken on, before any signature of it is seen: the owner's confirmation of an enrolment, for the identity
/// key of the redemption, and `authority add` (DESIGN.md section 13.1). A key of small order in the roster
/// would be a key under which anyone can sign.
///
/// # Errors
///
/// [`KeyError::NotAPoint`], [`KeyError::SmallOrder`] and [`KeyError::NotCanonical`].
pub fn check_signature_key(key: SigPublicKey) -> Result<(), KeyError> {
    match key.alg() {
        SigAlg::Ed25519 => usable_ed25519(&key).map(|_| ()),
    }
}

/// The verifying form of an Ed25519 public key that may be verified with.
fn usable_ed25519(key: &SigPublicKey) -> Result<ed25519_dalek::VerifyingKey, KeyError> {
    let key_id = key.key_id();
    // The library's error says only that the bytes are no point, which the variant says already.
    let verifying = ed25519_dalek::VerifyingKey::from_bytes(key.as_bytes())
        .map_err(|_curve| KeyError::NotAPoint { key_id })?;
    // The order is judged first, so that a point of small order is refused as one in every encoding.
    if verifying.is_weak() {
        return Err(KeyError::SmallOrder { key_id });
    }
    // The library decodes a key by the rules of ZIP-215, which take a y coordinate that is not below the
    // field prime; RFC 8032 section 5.1.3 refuses one. Which keys a node accepts is part of the format and
    // must not follow a library's choice, so the point is encoded again, which gives its one canonical
    // form, and bytes that differ from it are refused (DESIGN.md section 13.1).
    if verifying.to_edwards().compress().as_bytes() != key.as_bytes() {
        return Err(KeyError::NotCanonical { key_id });
    }
    Ok(verifying)
}

/// The signing input of DESIGN.md section 13.1: the ASCII string `hopak/v1/sig`, the kind (1 byte), the
/// algorithm (1 byte), the key id (8 bytes), the mesh id (32 bytes), then the payload. Every width before
/// the payload is fixed, so no two inputs read the same.
///
/// Algorithm and key id are those of `key`: the algorithm always comes from the key (section 3.1).
fn signing_input(kind: SignedKind, mesh: &MeshId, key: &SigPublicKey, payload: &[u8]) -> Vec<u8> {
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

/// Signs `payload` as an object of `kind` in mesh `mesh`.
pub(crate) fn sign(kind: SignedKind, mesh: &MeshId, key: &KeyPair, payload: &[u8]) -> Signature {
    key.sign_bytes(&signing_input(kind, mesh, &key.public_key(), payload))
}

/// Checks `signature` over `payload` as an object of `kind` in mesh `mesh`, signed by `key`.
///
/// Verification is strict (DESIGN.md section 13.1): `verify_strict` refuses a signature whose `s` is not
/// reduced, whose `R` is not canonical or has small order, and a key of small order. A key in another
/// encoding than the canonical one is refused before that, with the key that is no point. The caller has
/// bounded the length of `payload`; the input is one copy of it.
///
/// # Errors
///
/// [`SignedError::Alg`], [`SignedError::Key`] and [`SignedError::Signature`].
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
    match key.alg() {
        SigAlg::Ed25519 => {
            let verifying = usable_ed25519(key).map_err(|source| SignedError::Key { kind, source })?;
            let input = signing_input(kind, mesh, key, payload);
            let signature = ed25519_dalek::Signature::from_bytes(signature.as_bytes());
            // The library's error tells no more than that the signature was refused.
            verifying
                .verify_strict(&input, &signature)
                .map_err(|_bad_sig| SignedError::Signature { kind, key_id })
        }
    }
}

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
            let verifying = usable_ed25519(&SigPublicKey::ed25519(hex(public))).expect("a sound key");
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
        let input = signing_input(SignedKind::NodeRecord, &mesh, &key, &[0x33, 0x44, 0x55]);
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
            let input = signing_input(kind, &mesh, &key, b"payload");
            assert_eq!(
                input.get(12),
                Some(&number),
                "the kind byte follows the 12-byte label"
            );
        }
    }
}
