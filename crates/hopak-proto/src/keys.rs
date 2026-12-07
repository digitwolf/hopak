//! Public keys (DESIGN.md sections 3.1 and 12.1). The secret halves live in `hopak-trust`.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use crate::codes::SigAlg;
use crate::error::{KeyTextError, SigKeyTextError, ValueError};
use crate::hash::sha256_prefix;
use crate::ids::{AuthorityKeyCommit, KeyId, byte_newtype};
use crate::text::{read_wg_key, write_base64, write_hex};

byte_newtype! {
    /// A WireGuard public key: 32 bytes of X25519, the identity of a peer entry. It is the mesh key or the
    /// gateway key of a node, the key of a spoke, or the key of an invite.
    ///
    /// `Display` writes the padded base64 that `wg` prints.
    WgPublicKey, 32, "WireGuard public key", write_base64
}

/// Compact inner representation of a [`SigPublicKey`]. Post-quantum and hybrid variants share an immutable
/// `Arc<[u8; N]>` payload so cloning a roster's authority key is `O(1)` and stack size stays compact.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SigPublicKeyInner {
    /// 32-byte Ed25519 public key.
    Ed25519([u8; 32]),
    /// 33-byte compressed SEC1 NIST P-256 public key (`0x02`/`0x03` || X).
    EcdsaP256([u8; SigAlg::P256_KEY_LEN]),
    /// 2592-byte FIPS 204 ML-DSA-87 public key.
    MlDsa87(Arc<[u8; SigAlg::MLDSA87_KEY_LEN]>),
    /// 2624-byte composite `Ed25519 || ML-DSA-87` public key.
    HybridEd25519MlDsa87(Arc<[u8; SigAlg::HYBRID_ED25519_MLDSA87_KEY_LEN]>),
    /// 2625-byte composite `EcdsaP256 || ML-DSA-87` public key.
    HybridP256MlDsa87(Arc<[u8; SigAlg::HYBRID_P256_MLDSA87_KEY_LEN]>),
}

/// A signature public key with its algorithm: an authority key, a node's identity key or an invite
/// credential key (DESIGN.md section 3.1, row 171).
///
/// On the wire it is a type byte, which is the algorithm's number, followed by the key bytes (`33` bytes for
/// Ed25519, `34` for P-256, `2593` for ML-DSA-87, `2625` for `HybridEd25519MlDsa87`, and `2626` for
/// `HybridP256MlDsa87`). The algorithm of a signature always comes from the key. Nothing here checks that the
/// bytes are a usable curve point or lattice public key; `hopak-trust` does when it verifies a signature.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SigPublicKey(SigPublicKeyInner);

impl SigPublicKey {
    /// What the wire form is called in an error.
    const WHAT: &'static str = "signature public key";

    /// An Ed25519 public key (`32` bytes).
    #[inline]
    pub const fn ed25519(key: [u8; 32]) -> Self {
        Self(SigPublicKeyInner::Ed25519(key))
    }

    /// A compressed SEC1 NIST P-256 public key (`33` bytes: `0x02` or `0x03` followed by 32-byte X).
    #[inline]
    pub const fn ecdsa_p256(key: [u8; SigAlg::P256_KEY_LEN]) -> Self {
        Self(SigPublicKeyInner::EcdsaP256(key))
    }

    /// A FIPS 204 ML-DSA-87 public key (`2592` bytes).
    pub fn mldsa87(key: [u8; SigAlg::MLDSA87_KEY_LEN]) -> Self {
        Self(SigPublicKeyInner::MlDsa87(Arc::new(key)))
    }

    /// A composite `Ed25519 || ML-DSA-87` hybrid public key (`32 + 2592 = 2624` bytes).
    pub fn hybrid_ed25519_mldsa87(ed25519: [u8; 32], mldsa87: &[u8; SigAlg::MLDSA87_KEY_LEN]) -> Self {
        let mut combined = [0_u8; SigAlg::HYBRID_ED25519_MLDSA87_KEY_LEN];
        if let Some((head, tail)) = combined.split_at_mut_checked(32) {
            head.copy_from_slice(&ed25519);
            tail.copy_from_slice(mldsa87);
        }
        Self(SigPublicKeyInner::HybridEd25519MlDsa87(Arc::new(combined)))
    }

    /// A composite `EcdsaP256 || ML-DSA-87` hybrid public key (`33 + 2592 = 2625` bytes).
    pub fn hybrid_p256_mldsa87(
        p256: [u8; SigAlg::P256_KEY_LEN],
        mldsa87: &[u8; SigAlg::MLDSA87_KEY_LEN],
    ) -> Self {
        let mut combined = [0_u8; SigAlg::HYBRID_P256_MLDSA87_KEY_LEN];
        if let Some((head, tail)) = combined.split_at_mut_checked(SigAlg::P256_KEY_LEN) {
            head.copy_from_slice(&p256);
            tail.copy_from_slice(mldsa87);
        }
        Self(SigPublicKeyInner::HybridP256MlDsa87(Arc::new(combined)))
    }

    /// The key's algorithm.
    #[inline]
    pub const fn alg(&self) -> SigAlg {
        match &self.0 {
            SigPublicKeyInner::Ed25519(_) => SigAlg::Ed25519,
            SigPublicKeyInner::EcdsaP256(_) => SigAlg::EcdsaP256,
            SigPublicKeyInner::MlDsa87(_) => SigAlg::MlDsa87,
            SigPublicKeyInner::HybridEd25519MlDsa87(_) => SigAlg::HybridEd25519MlDsa87,
            SigPublicKeyInner::HybridP256MlDsa87(_) => SigAlg::HybridP256MlDsa87,
        }
    }

    /// The key bytes without the leading algorithm type byte.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            SigPublicKeyInner::Ed25519(key) => key.as_slice(),
            SigPublicKeyInner::EcdsaP256(key) => key.as_slice(),
            SigPublicKeyInner::MlDsa87(key) => key.as_slice(),
            SigPublicKeyInner::HybridEd25519MlDsa87(key) => key.as_slice(),
            SigPublicKeyInner::HybridP256MlDsa87(key) => key.as_slice(),
        }
    }

    /// Returns the 32-byte Ed25519 public key when `self` is [`SigAlg::Ed25519`].
    #[inline]
    pub const fn ed25519_bytes(&self) -> Option<&[u8; 32]> {
        match &self.0 {
            SigPublicKeyInner::Ed25519(key) => Some(key),
            SigPublicKeyInner::EcdsaP256(_)
            | SigPublicKeyInner::MlDsa87(_)
            | SigPublicKeyInner::HybridEd25519MlDsa87(_)
            | SigPublicKeyInner::HybridP256MlDsa87(_) => None,
        }
    }

    /// Returns the 33-byte compressed SEC1 P-256 public key when `self` is [`SigAlg::EcdsaP256`].
    #[inline]
    pub const fn ecdsa_p256_bytes(&self) -> Option<&[u8; SigAlg::P256_KEY_LEN]> {
        match &self.0 {
            SigPublicKeyInner::EcdsaP256(key) => Some(key),
            SigPublicKeyInner::Ed25519(_)
            | SigPublicKeyInner::MlDsa87(_)
            | SigPublicKeyInner::HybridEd25519MlDsa87(_)
            | SigPublicKeyInner::HybridP256MlDsa87(_) => None,
        }
    }

    /// The wire form: the algorithm's type byte followed by [`Self::as_bytes`].
    pub fn to_wire(&self) -> Vec<u8> {
        let raw = self.as_bytes();
        let mut wire = Vec::with_capacity(1 + raw.len());
        wire.push(self.alg().number());
        wire.extend_from_slice(raw);
        wire
    }

    /// The key id: the first 8 bytes of SHA-256 over the wire form (DESIGN.md section 2.3). Hashing the
    /// type byte too keeps two keys of different algorithms apart even if a prefix of their bytes matches.
    pub fn key_id(&self) -> KeyId {
        KeyId::from_bytes(sha256_prefix(&[&[self.alg().number()], self.as_bytes()]))
    }

    /// The 48-byte `SHA-384` commitment carried in `hpk2.` join tokens (DESIGN.md section 3.3, row 171).
    pub fn commit(&self) -> AuthorityKeyCommit {
        AuthorityKeyCommit::of_parts(self.alg().number(), self.as_bytes())
    }
}

impl TryFrom<&[u8]> for SigPublicKey {
    type Error = ValueError;

    /// Converts from the wire form. An unknown type byte is an error, and so is a key of the wrong length
    /// for its type.
    fn try_from(wire: &[u8]) -> Result<Self, ValueError> {
        let wrong_length = |expected: usize| ValueError::Length {
            what: Self::WHAT,
            expected,
            got: wire.len(),
        };
        let Some((&type_byte, key)) = wire.split_first() else {
            return Err(wrong_length(1 + SigAlg::Ed25519.key_len()));
        };
        let alg = SigAlg::try_from(u32::from(type_byte))?;
        let expected = 1 + alg.key_len();
        match alg {
            SigAlg::Ed25519 => {
                let bytes = <[u8; 32]>::try_from(key).map_err(|_len| wrong_length(expected))?;
                Ok(Self::ed25519(bytes))
            }
            SigAlg::EcdsaP256 => {
                let bytes =
                    <[u8; SigAlg::P256_KEY_LEN]>::try_from(key).map_err(|_len| wrong_length(expected))?;
                Ok(Self::ecdsa_p256(bytes))
            }
            SigAlg::MlDsa87 => {
                let bytes =
                    <[u8; SigAlg::MLDSA87_KEY_LEN]>::try_from(key).map_err(|_len| wrong_length(expected))?;
                Ok(Self::mldsa87(bytes))
            }
            SigAlg::HybridEd25519MlDsa87 => {
                let bytes = <[u8; SigAlg::HYBRID_ED25519_MLDSA87_KEY_LEN]>::try_from(key)
                    .map_err(|_len| wrong_length(expected))?;
                Ok(Self(SigPublicKeyInner::HybridEd25519MlDsa87(Arc::new(bytes))))
            }
            SigAlg::HybridP256MlDsa87 => {
                let bytes = <[u8; SigAlg::HYBRID_P256_MLDSA87_KEY_LEN]>::try_from(key)
                    .map_err(|_len| wrong_length(expected))?;
                Ok(Self(SigPublicKeyInner::HybridP256MlDsa87(Arc::new(bytes))))
            }
        }
    }
}

impl From<SigPublicKey> for Vec<u8> {
    fn from(key: SigPublicKey) -> Self {
        key.to_wire()
    }
}

impl fmt::Display for SigPublicKey {
    /// Writes the algorithm and the key in hex, for example `Ed25519:0B5A…`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.alg())?;
        write_hex(f, self.as_bytes())
    }
}

impl FromStr for SigPublicKey {
    type Err = SigKeyTextError;

    /// Parses `<Alg>:<hex>` as written by [`Display`](fmt::Display) (hex digits are case-insensitive).
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (alg_str, hex_str) = text.split_once(':').ok_or(SigKeyTextError)?;
        let alg: SigAlg = alg_str.parse().map_err(|_err| SigKeyTextError)?;
        let expected_hex = alg.key_len().checked_mul(2).ok_or(SigKeyTextError)?;
        if hex_str.len() != expected_hex {
            return Err(SigKeyTextError);
        }
        let mut wire = Vec::with_capacity(1 + alg.key_len());
        wire.push(alg.number());
        let (pairs, rem) = hex_str.as_bytes().as_chunks::<2>();
        if !rem.is_empty() {
            return Err(SigKeyTextError);
        }
        for &[high, low] in pairs {
            let h = char::from(high).to_digit(16).ok_or(SigKeyTextError)?;
            let l = char::from(low).to_digit(16).ok_or(SigKeyTextError)?;
            let byte = u8::try_from((h << 4) | l).map_err(|_err| SigKeyTextError)?;
            wire.push(byte);
        }
        Self::try_from(wire.as_slice()).map_err(|_err| SigKeyTextError)
    }
}

impl FromStr for WgPublicKey {
    type Err = KeyTextError;

    /// Reads the padded base64 that `Display` writes and `wg` prints, such as a key a user created in the
    /// stock app.
    fn from_str(text: &str) -> Result<Self, KeyTextError> {
        read_wg_key(text).map(Self::from_bytes).ok_or(KeyTextError)
    }
}

impl fmt::Debug for SigPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigPublicKey({self})")
    }
}

const _: () = {
    assert!(
        size_of::<SigPublicKey>() <= 48,
        "keep SigPublicKey compact on stack"
    );
};
