//! Public keys (DESIGN.md sections 3.1 and 12.1). The secret halves live in `hopak-trust`.

use std::fmt;
use std::str::FromStr;

use crate::codes::SigAlg;
use crate::error::{KeyTextError, ValueError};
use crate::hash::sha256_prefix;
use crate::ids::{KeyId, byte_newtype};
use crate::text::{read_wg_key, write_base64, write_hex};

byte_newtype! {
    /// A WireGuard public key: 32 bytes of X25519, the identity of a peer entry. It is the mesh key or the
    /// gateway key of a node, the key of a spoke, or the key of an invite.
    ///
    /// `Display` writes the padded base64 that `wg` prints.
    WgPublicKey, 32, "WireGuard public key", write_base64
}

/// A signature public key with its algorithm: an authority key, a node's identity key or an invite
/// credential key (DESIGN.md section 3.1).
///
/// On the wire it is a type byte, which is the algorithm's number, followed by the key: 33 bytes for
/// Ed25519. The algorithm of a signature therefore always comes from the key. Nothing here checks that the
/// bytes are a usable curve point; `hopak-trust` does when it verifies a signature.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SigPublicKey {
    alg: SigAlg,
    key: [u8; 32],
}

impl SigPublicKey {
    /// What the wire form is called in an error.
    const WHAT: &'static str = "signature public key";

    /// An Ed25519 public key.
    pub const fn ed25519(key: [u8; 32]) -> Self {
        Self {
            alg: SigAlg::Ed25519,
            key,
        }
    }

    /// The key's algorithm.
    #[inline]
    pub const fn alg(&self) -> SigAlg {
        self.alg
    }

    /// The key without its type byte: 32 bytes for every algorithm of version one.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// The wire form: the type byte, then the key.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut wire = Vec::with_capacity(1 + self.key.len());
        wire.push(self.alg.number());
        wire.extend_from_slice(&self.key);
        wire
    }

    /// The key id: the first 8 bytes of SHA-256 over the wire form (DESIGN.md section 2.3). Hashing the
    /// type byte too keeps two keys of different algorithms apart even if their bytes are equal.
    pub fn key_id(&self) -> KeyId {
        KeyId::from_bytes(sha256_prefix(&[&[self.alg.number()], self.key.as_slice()]))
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
        match alg {
            SigAlg::Ed25519 => {
                let key = <[u8; 32]>::try_from(key).map_err(|_len| wrong_length(1 + alg.key_len()))?;
                Ok(Self { alg, key })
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
        write!(f, "{}:", self.alg)?;
        write_hex(f, &self.key)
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
