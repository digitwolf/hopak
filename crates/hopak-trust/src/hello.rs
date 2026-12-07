//! The proof of identity in the control hello (DESIGN.md sections 4.2 and 13.1).
//!
//! WireGuard authenticates the two hosts. Inside the stream the client proves its identity key, or, on an
//! enrolment stream, the invite credential key: it signs both node ids, both nonces and a channel binding.
//! The signature is kind 5 of the signing input and travels bare in the `Auth` message.

use std::fmt;

use hopak_proto::{MeshId, NodeId, SigPublicKey, SignedKind, ValueError, WgPublicKey};

use crate::error::SignedError;
use crate::hash::sha256;
use crate::keys::{CredentialSecretKey, IdentitySecretKey};
use crate::sig::{self, Signature};

/// Writes `bytes` as upper-case hex.
fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(f, "{byte:02X}"))
}

/// A nonce of the control hello: 32 random bytes, `nonce_c` chosen by the client and `nonce_s` by the
/// server (DESIGN.md section 4.2). The driver draws them; this type only carries them.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HelloNonce([u8; Self::LEN]);

impl HelloNonce {
    /// The length in bytes.
    pub const LEN: usize = 32;

    /// Wraps bytes that are known to be a nonce.
    #[inline]
    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// The bytes, as they travel in `Hello` and `Challenge`.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl TryFrom<&[u8]> for HelloNonce {
    type Error = ValueError;

    /// Converts from the wire form, which has no fixed length.
    fn try_from(wire: &[u8]) -> Result<Self, ValueError> {
        wire.try_into().map(Self).map_err(|_len| ValueError::Length {
            what: "hello nonce",
            expected: Self::LEN,
            got: wire.len(),
        })
    }
}

impl From<HelloNonce> for Vec<u8> {
    fn from(nonce: HelloNonce) -> Self {
        nonce.0.to_vec()
    }
}

impl fmt::Debug for HelloNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HelloNonce(")?;
        write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

/// What ties a hello signature to the channel it was sent on (DESIGN.md section 4.2), so that a signature
/// made towards one server is of no use on a connection to another.
///
/// In version one it is SHA-256 over the two WireGuard public keys of the tunnel that carries the stream:
/// the coordinator host's, then the client's. Both ends compute it from the keys they hold, and it never
/// travels.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelBinding([u8; Self::LEN]);

impl ChannelBinding {
    /// The length in bytes.
    pub const LEN: usize = 32;

    /// The binding of a stream inside the WireGuard tunnel between these two keys: `coordinator` is the
    /// key of the host that serves the stream, `client` the key the client's end of the tunnel uses, which
    /// during enrolment is the invite key.
    pub fn from_wg_keys(coordinator: &WgPublicKey, client: &WgPublicKey) -> Self {
        Self(sha256(&[coordinator.as_bytes(), client.as_bytes()]))
    }

    /// The bytes, as they are signed.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Debug for ChannelBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelBinding(")?;
        write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

/// What a client signs in its `Auth` message (DESIGN.md section 4.2): the node id of the coordinator host,
/// its own node id, the server's nonce, its own nonce and the channel binding.
///
/// Client and server each build this value from what they sent and received and from the tunnel's keys;
/// the client signs it with [`IdentitySecretKey::sign_hello`], or on an enrolment stream with
/// [`CredentialSecretKey::sign_hello`], and the server checks it with [`Self::verify`]. A
/// field that differs between the two, a replayed nonce or another tunnel, makes the check fail.
///
/// The signed bytes are the payload of signing-input kind 5 and have one layout, 100 bytes (section 13.1):
/// `coordinator` and `client` as two bytes each in big-endian order, then `nonce_s`, `nonce_c` and
/// `binding`, 32 bytes each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloAuth {
    /// The node id of the coordinator host, the member that serves the stream.
    pub coordinator: NodeId,
    /// The node id the client claims: a member's, or an invite's on an enrolment stream.
    pub client: NodeId,
    /// The nonce of the server's `Challenge`.
    pub nonce_s: HelloNonce,
    /// The nonce of the client's `Hello`.
    pub nonce_c: HelloNonce,
    /// The channel binding.
    pub binding: ChannelBinding,
}

impl HelloAuth {
    /// The length of the signed bytes.
    pub(crate) const LEN: usize = 2 + 2 + HelloNonce::LEN + HelloNonce::LEN + ChannelBinding::LEN;

    /// The signed bytes: the payload of the kind 5 signing input.
    fn to_bytes(self) -> [u8; Self::LEN] {
        let fields = (self.coordinator.get().to_be_bytes().into_iter())
            .chain(self.client.get().to_be_bytes())
            .chain(self.nonce_s.0)
            .chain(self.nonce_c.0)
            .chain(self.binding.0);
        let mut bytes = [0_u8; Self::LEN];
        for (to, from) in bytes.iter_mut().zip(fields) {
            *to = from;
        }
        bytes
    }

    /// Checks the signature of an `Auth` message against `key` for mesh `mesh`.
    ///
    /// `key` is the identity key of the roster member with the node id [`Self::client`], or the credential
    /// key of the invite with that id; the caller reads it from its verified roster. The signature comes
    /// from [`Signature::from_wire`] with that key's algorithm.
    ///
    /// # Errors
    ///
    /// [`SignedError::Alg`], [`SignedError::Key`] and [`SignedError::Signature`], with the kind `hello`.
    pub fn verify(&self, mesh: MeshId, key: &SigPublicKey, signature: &Signature) -> Result<(), SignedError> {
        sig::verify(SignedKind::Hello, &mesh, key, &self.to_bytes(), signature)
    }
}

impl IdentitySecretKey {
    /// Signs the hello of a control stream in mesh `mesh`: the signature of the client's `Auth` message
    /// (DESIGN.md section 4.2).
    pub fn sign_hello(&self, mesh: MeshId, hello: &HelloAuth) -> Signature {
        sig::sign(SignedKind::Hello, &mesh, self.key_pair(), &hello.to_bytes())
    }
}

impl CredentialSecretKey {
    /// Signs the hello of an enrolment stream in mesh `mesh`, on which the newcomer proves its invite
    /// credential rather than an identity key (DESIGN.md section 4.2).
    pub fn sign_hello(&self, mesh: MeshId, hello: &HelloAuth) -> Signature {
        sig::sign(SignedKind::Hello, &mesh, self.key_pair(), &hello.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_signed_bytes_are_two_node_ids_two_nonces_and_the_binding() {
        let hello = HelloAuth {
            coordinator: NodeId::new(0x0102).expect("a node id"),
            client: NodeId::new(0x0304).expect("a node id"),
            nonce_s: HelloNonce::from_bytes([0xAA; 32]),
            nonce_c: HelloNonce::from_bytes([0xBB; 32]),
            binding: ChannelBinding([0xCC; 32]),
        };
        let mut expected = vec![0x01, 0x02, 0x03, 0x04];
        expected.extend([0xAA; 32]);
        expected.extend([0xBB; 32]);
        expected.extend([0xCC; 32]);
        assert_eq!(hello.to_bytes().as_slice(), expected);
        assert_eq!(HelloAuth::LEN, 100);
    }
}
