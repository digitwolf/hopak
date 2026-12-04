//! Fingerprints: what a secret shows of itself (DESIGN.md section 12.1), and what the owner compares at
//! enrolment (section 3.4).

use std::fmt;

use hopak_proto::{MeshId, NodeId, SigPublicKey, WgPublicKey};

use crate::hash::sha256_prefix;

/// The label that opens the hash input of every fingerprint.
const LABEL: &[u8] = b"hopak/v1/fp";

/// The short name by which a secret appears in `Debug` output and in logs (DESIGN.md section 12.1): the
/// first four bytes of SHA-256 over the label `hopak/v1/fp` and
///
/// - the public key of a key pair, as it travels: the type byte and the key for a signing key, the 32 bytes
///   for a WireGuard key;
/// - the secret itself for a symmetric one, a preshared key or an invite seed.
///
/// A key pair therefore has the fingerprint of its public key, which anyone can compute, and a log line can
/// be matched with a roster entry. Four bytes name a key among the few a node holds. They are easy to
/// collide with on purpose, so nothing is ever decided by comparing fingerprints, and the fingerprint the
/// owner compares at enrolment (DESIGN.md section 3.4) is not this one.
///
/// `Display` writes eight upper-case hex digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fingerprint([u8; Self::LEN]);

impl Fingerprint {
    /// The length in bytes.
    pub const LEN: usize = 4;

    /// The fingerprint of a signature key pair, from its public key.
    pub fn of_sig_key(key: &SigPublicKey) -> Self {
        Self(sha256_prefix(&[LABEL, &[key.alg().number()], key.as_bytes()]))
    }

    /// The fingerprint of a WireGuard key pair, from its public key.
    pub fn of_wg_key(key: &WgPublicKey) -> Self {
        Self(sha256_prefix(&[LABEL, key.as_bytes()]))
    }

    /// The fingerprint of a symmetric secret.
    pub(crate) fn of_secret(secret: &[u8]) -> Self {
        Self(sha256_prefix(&[LABEL, secret]))
    }

    /// The bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02X}"))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint(#{self})")
    }
}

/// The label that opens the hash input of the enrolment fingerprint.
const ENROL_LABEL: &[u8] = b"hopak/v1/enrol-fp";

/// The base32 alphabet of RFC 4648 section 6.
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The fingerprint the owner compares at enrolment (DESIGN.md sections 3.4 and 13.1): `hopak join` prints
/// it for the identity key it made, and the waiting admin tool shows it for the identity key the
/// redemption presents. The owner confirms only when the two are the same.
///
/// It is the first 16 bytes of SHA-256 over the label `hopak/v1/enrol-fp`, the mesh id (32 bytes), the
/// node id (2 bytes, big-endian, as everywhere a node id is hashed) and the identity public key as it
/// travels (the type byte and the key, 33 bytes for Ed25519). Mesh and node are bound in, so a key that
/// matches for one invite matches for no other.
///
/// Sixteen bytes are 128 bits: whoever holds a photographed token cannot search for an identity key with a
/// given fingerprint. That is the difference from [`Fingerprint`], whose four bytes name a secret in a log
/// and are found by trying in minutes.
///
/// `Display` writes the 16 bytes in base32 (RFC 4648, upper case, no padding), 26 characters in groups of
/// four separated by a space: `ABCD EFGH IJKL MNOP QRST UVWX YZ`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct EnrolFingerprint([u8; Self::LEN]);

impl EnrolFingerprint {
    /// The length in bytes.
    pub const LEN: usize = 16;

    /// The fingerprint of the identity key `identity` that a newcomer presents for node `node` of mesh
    /// `mesh`.
    pub fn of(mesh: MeshId, node: NodeId, identity: &SigPublicKey) -> Self {
        let node = node.get().to_be_bytes();
        let alg = [identity.alg().number()];
        Self(sha256_prefix(&[
            ENROL_LABEL,
            mesh.as_bytes(),
            &node,
            &alg,
            identity.as_bytes(),
        ]))
    }

    /// The bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Display for EnrolFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Five bits at a time from the front, the last group filled with zero bits (RFC 4648 section 6).
        let (mut buffer, mut bits, mut written) = (0_u16, 0_u32, 0_usize);
        let mut digit = |f: &mut fmt::Formatter<'_>, value: u16| -> fmt::Result {
            if written > 0 && written % 4 == 0 {
                f.write_str(" ")?;
            }
            written += 1;
            let index = usize::from(value & 0x1F);
            let c = BASE32.get(index).copied().map(char::from).unwrap_or('?');
            write!(f, "{c}")
        };
        for byte in self.0 {
            buffer = (buffer << 8) | u16::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                digit(f, buffer >> bits)?;
            }
        }
        if bits > 0 {
            digit(f, buffer << (5 - bits))?;
        }
        Ok(())
    }
}

impl fmt::Debug for EnrolFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EnrolFingerprint({self})")
    }
}
