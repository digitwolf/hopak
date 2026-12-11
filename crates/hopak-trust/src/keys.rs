//! The secret types (DESIGN.md sections 3.1 and 12.1): one signing key type for each role (authority,
//! identity, invite credential), the WireGuard private key, the preshared key and the invite seed, with what
//! follows from each.
//!
//! Every type here keeps the rules for secrets. It wipes itself when dropped. Its `Debug` is written by
//! hand and prints a [`Fingerprint`], never the value. It has no `Clone`, `Copy`, `Display`, `PartialEq`,
//! `Hash` or `Ord`, so it cannot be duplicated, printed, compared or used as a map key by accident. Its
//! bytes leave through one accessor, `expose_bytes`, whose callers are the key store, the sealed file and
//! the one call that configures WireGuard.
//!
//! Wiping shortens how long a secret stays in memory and promises nothing more: a value that was moved may
//! have left a copy behind. A caller that builds a secret from bytes still holds those bytes and wipes its
//! own buffer.
//!
//! No function here draws randomness. A new key is 32 bytes from the driver's random source, handed to
//! `from_bytes`.

use std::fmt;

use ed25519_dalek::Signer as _;
use hkdf::Hkdf;
use hopak_proto::{MeshId, NodeId, PskCommit, SigPublicKey, ValueError, WgPublicKey};
use sha2::Sha256;
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::KeyError;
use crate::fingerprint::Fingerprint;
use crate::hash::sha256;
use crate::sig::Signature;

/// The length of every secret of version one, in bytes.
const SECRET_LEN: usize = 32;

/// The label of a spoke's PSK commitment (DESIGN.md section 13.1).
const PSK_LABEL: &[u8] = b"hopak/v1/psk";
/// The label of the commitment of a device prepared on its gateway, bound to its key (DESIGN.md sections 9.1
/// and 13.1, decision-log row 160).
const PSK_KEY_LABEL: &[u8] = b"hopak/v1/psk-key";
/// The HKDF label of an invite's credential key (DESIGN.md section 13.1).
const INVITE_CRED_LABEL: &[u8] = b"hopak/v1/invite-cred";
/// The HKDF label of an invite's WireGuard key (DESIGN.md section 13.1).
const INVITE_WG_LABEL: &[u8] = b"hopak/v1/invite-wg";
/// The HKDF label of an invite's bootstrap QUIC identity seed (DESIGN.md section 10.4).
const INVITE_QUIC_SEED_LABEL: &[u8] = b"hopak/v1/invite-quic-seed";

/// Borrows a secret of [`SECRET_LEN`] bytes from a slice, which has no fixed length.
fn secret_bytes<'a>(what: &'static str, bytes: &'a [u8]) -> Result<&'a [u8; SECRET_LEN], ValueError> {
    bytes.try_into().map_err(|_len| ValueError::Length {
        what,
        expected: SECRET_LEN,
        got: bytes.len(),
    })
}

/// An Ed25519 key pair: what each of the three signing roles holds (DESIGN.md section 3.1). It is not
/// public: a signing key is always held in the type of its role, [`AuthoritySecretKey`],
/// [`IdentitySecretKey`] or [`CredentialSecretKey`], and that type decides what it may sign.
pub(crate) struct KeyPair {
    /// The key with its public half, which the library computes once and wipes when dropped.
    key: ed25519_dalek::SigningKey,
}

impl KeyPair {
    /// Wraps the 32 bytes RFC 8032 calls the seed.
    fn from_bytes(bytes: &[u8; SECRET_LEN]) -> Self {
        Self {
            key: ed25519_dalek::SigningKey::from_bytes(bytes),
        }
    }

    /// The private key itself.
    fn expose_bytes(&self) -> &[u8; SECRET_LEN] {
        self.key.as_bytes()
    }

    /// The public half, as rosters and redemptions carry it.
    pub(crate) fn public_key(&self) -> SigPublicKey {
        SigPublicKey::ed25519(self.key.verifying_key().to_bytes())
    }

    /// Signs `input` as it stands. The callers build the signing input of DESIGN.md section 13.1.
    pub(crate) fn sign_bytes(&self, input: &[u8]) -> Signature {
        // `sign` is the infallible form of `try_sign`, which in ed25519-dalek 3.0 returns `Ok` on every
        // path: Ed25519 signing has no failure case.
        Signature::ed25519(self.key.sign(input).to_bytes())
    }
}

/// Declares the secret type of one signing role around a [`KeyPair`]: its constructors, its accessors and
/// its `Debug`, which prints the fingerprint of the public key. What the key may sign is written beside
/// the type, in `signed.rs` and `hello.rs`.
macro_rules! signing_role {
    ($(#[$doc:meta])* $name:ident, $what:literal) => {
        $(#[$doc])*
        pub struct $name(KeyPair);

        impl $name {
            /// The length of the private key in bytes.
            pub const LEN: usize = SECRET_LEN;

            /// Wraps a private key: the 32 bytes RFC 8032 calls the seed, as the key store holds them. A
            /// new key is 32 random bytes. Every value is a key.
            pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
                Self(KeyPair::from_bytes(bytes))
            }

            /// The private key itself, for the key store and for a sealed file.
            pub fn expose_bytes(&self) -> &[u8; Self::LEN] {
                self.0.expose_bytes()
            }

            /// The public half, as rosters and redemptions carry it.
            pub fn public_key(&self) -> SigPublicKey {
                self.0.public_key()
            }

            /// The fingerprint of the key pair, which is that of [`Self::public_key`].
            pub fn fingerprint(&self) -> Fingerprint {
                Fingerprint::of_sig_key(&self.public_key())
            }

            /// The key pair, for the functions of this crate that sign with it.
            pub(crate) fn key_pair(&self) -> &KeyPair {
                &self.0
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = ValueError;

            /// Reads a private key from bytes of unknown length, such as the content of a key file.
            fn try_from(bytes: &[u8]) -> Result<Self, ValueError> {
                secret_bytes($what, bytes).map(Self::from_bytes)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "(#{})"), self.fingerprint())
            }
        }
    };
}

signing_role!(
    /// An authority key, Ed25519: the key that signs rosters, and nothing else (DESIGN.md sections 3.1 and
    /// 4.6). It is the secret half of a key in a roster's `authorities`.
    ///
    /// Only `hopak admin` loads one. A function that takes this type is one that the daemons have no
    /// reason to call, and a key of another role cannot be passed where it is wanted. An authority key
    /// signs a roster:
    ///
    /// ```
    /// # use hopak_proto::Roster;
    /// # use hopak_trust::AuthoritySecretKey;
    /// fn sign(authority: &AuthoritySecretKey, roster: &Roster) {
    ///     let _ = authority.sign(roster);
    /// }
    /// ```
    ///
    /// and an identity key does not, which the compiler refuses:
    ///
    /// ```compile_fail
    /// # use hopak_proto::Roster;
    /// # use hopak_trust::IdentitySecretKey;
    /// fn sign(identity: &IdentitySecretKey, roster: &Roster) {
    ///     let _ = identity.sign(roster);
    /// }
    /// ```
    AuthoritySecretKey,
    "authority key"
);

signing_role!(
    /// A node's identity key, Ed25519 (DESIGN.md section 3.1). It signs the node's own records, its
    /// freshness statements when it is a witness, and the hello of its control streams; never a roster or a
    /// redemption. It is the secret half of a member's `identity_pub`.
    IdentitySecretKey,
    "identity key"
);

signing_role!(
    /// An invite credential key, Ed25519 (DESIGN.md sections 3.3 and 3.4): derived from an invite seed with
    /// [`InviteSeed::credential_key`], it signs the newcomer's redemption and the hello of its enrolment
    /// stream, and nothing else. It is the secret half of an invite's `cred_pub`. It signs no node record:
    ///
    /// ```compile_fail
    /// # use hopak_proto::NodeRecord;
    /// # use hopak_trust::CredentialSecretKey;
    /// fn sign(credential: &CredentialSecretKey, record: &NodeRecord) {
    ///     let _ = credential.sign(record);
    /// }
    /// ```
    CredentialSecretKey,
    "invite credential key"
);

/// A WireGuard private key, X25519: a node's mesh key, a gateway key, a spoke's key or an invite's key
/// (DESIGN.md section 3.1). It is the secret half of a [`WgPublicKey`].
///
/// The bytes are kept as they were given. X25519 clamps a private key when it uses it, as WireGuard does,
/// so two byte strings that differ only in the clamped bits are one key with one public key, and the kernel
/// may report a key back in its clamped form. Compare public keys, never the bytes of private ones.
pub struct WgSecretKey {
    secret: Zeroizing<[u8; SECRET_LEN]>,
    public: WgPublicKey,
}

impl WgSecretKey {
    /// The length of the private key in bytes.
    pub const LEN: usize = SECRET_LEN;

    /// Wraps a private key. A new key is 32 random bytes. Every value is a key.
    pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        // RFC 7748: the public key is X25519 of the private key and the base point 9.
        let public = WgPublicKey::from_bytes(x25519(*bytes, X25519_BASEPOINT_BYTES));
        Self {
            secret: Zeroizing::new(*bytes),
            public,
        }
    }

    /// The private key itself, for the key store and for the one call that hands it to WireGuard.
    pub fn expose_bytes(&self) -> &[u8; Self::LEN] {
        &self.secret
    }

    /// The public half, as node records, spoke entries and invite entries carry it.
    pub fn public_key(&self) -> WgPublicKey {
        self.public
    }

    /// The fingerprint of the key pair, which is that of [`Self::public_key`].
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_wg_key(&self.public)
    }
}

impl TryFrom<&[u8]> for WgSecretKey {
    type Error = ValueError;

    /// Reads a private key from bytes of unknown length, such as the content of a key file.
    fn try_from(bytes: &[u8]) -> Result<Self, ValueError> {
        secret_bytes("WireGuard private key", bytes).map(Self::from_bytes)
    }
}

impl fmt::Debug for WgSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WgSecretKey(#{})", self.fingerprint())
    }
}

/// A WireGuard preshared key: 32 bytes that a spoke and its gateway share, and that never leave the
/// gateway's host (DESIGN.md sections 3.1 and 9.1).
pub struct Psk(Zeroizing<[u8; SECRET_LEN]>);

impl Psk {
    /// The length in bytes.
    pub const LEN: usize = SECRET_LEN;

    /// Wraps a preshared key. A new key is 32 random bytes.
    pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// The key itself, for the key store, for the spoke's configuration and for the one call that hands it
    /// to WireGuard.
    pub fn expose_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The fingerprint of the key: it is symmetric, so the fingerprint is over the key itself.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_secret(self.0.as_slice())
    }

    /// The commitment that the roster entry of spoke `node` in mesh `mesh` carries for this key: SHA-256
    /// over the label `hopak/v1/psk`, the mesh id, the node id as two bytes in big-endian order, and the
    /// key (DESIGN.md section 13.1).
    ///
    /// A gateway stores and installs a preshared key only when this equals the `psk_commit` of a verified
    /// roster entry (section 9.1). Mesh and node are bound in, so a key committed for one spoke fits no
    /// other entry.
    pub fn commit(&self, mesh: MeshId, node: NodeId) -> PskCommit {
        let node = node.get().to_be_bytes();
        PskCommit::from_bytes(sha256(&[PSK_LABEL, mesh.as_bytes(), &node, self.0.as_slice()]))
    }

    /// The commitment of a device prepared on its gateway (DESIGN.md section 9.1, shape 2): SHA-256 over
    /// the label `hopak/v1/psk-key`, the mesh id, the device's WireGuard public key (32 bytes) and the key
    /// (section 13.1, decision-log row 160).
    ///
    /// The gateway makes the key before the authority machine picks the device's node id, so this form
    /// binds the device's public key instead, which `prepare` knows. A roster lists a WireGuard key at most
    /// once among its spokes and invites (section 13.2), so the key fits one entry of a roster, as the
    /// node-bound form does. Its input is 112 bytes and that of [`Self::commit`] 78, so the two forms never
    /// hash the same bytes.
    pub fn commit_to_key(&self, mesh: MeshId, device: WgPublicKey) -> PskCommit {
        PskCommit::from_bytes(sha256(&[
            PSK_KEY_LABEL,
            mesh.as_bytes(),
            device.as_bytes(),
            self.0.as_slice(),
        ]))
    }
}

impl TryFrom<&[u8]> for Psk {
    type Error = ValueError;

    /// Reads a preshared key from bytes of unknown length, such as the content of a key file.
    fn try_from(bytes: &[u8]) -> Result<Self, ValueError> {
        secret_bytes("preshared key", bytes).map(Self::from_bytes)
    }
}

impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Psk(#{})", self.fingerprint())
    }
}

/// The seed of an invitation: the 32 bytes of a join token from which both sides derive the invite
/// credential key and the invite WireGuard key (DESIGN.md sections 3.3 and 13.1).
///
/// The admin tool makes one from random bytes, writes the two public keys into the roster's `Invite` entry
/// and the seed into the token. The newcomer moves the seed out of its
/// [`JoinToken`](hopak_proto::JoinToken) into this type and derives the same two keys.
pub struct InviteSeed(Zeroizing<[u8; SECRET_LEN]>);

impl InviteSeed {
    /// The length in bytes.
    pub const LEN: usize = SECRET_LEN;

    /// Wraps a seed. A new seed is 32 random bytes.
    pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// The seed itself, for the one call that writes it into a join token.
    pub fn expose_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The fingerprint of the seed: it is symmetric, so the fingerprint is over the seed itself.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_secret(self.0.as_slice())
    }

    /// The credential key of the invitation of `node` in mesh `mesh`: the key that signs the newcomer's
    /// hello on the enrolment stream and its redemption (DESIGN.md sections 3.4 and 4.2).
    ///
    /// It is the Ed25519 private key made of the 32 bytes of HKDF-SHA256 over the seed, with the mesh id as
    /// salt and, as info, the label `hopak/v1/invite-cred` followed by the node id as two bytes in
    /// big-endian order (section 13.1).
    ///
    /// # Errors
    ///
    /// [`KeyError::Derivation`], which HKDF never gives for an output of 32 bytes.
    pub fn credential_key(&self, mesh: MeshId, node: NodeId) -> Result<CredentialSecretKey, KeyError> {
        let key = self.expand(INVITE_CRED_LABEL, mesh, node)?;
        Ok(CredentialSecretKey::from_bytes(&key))
    }

    /// The WireGuard key of the invitation of `node` in mesh `mesh`: the key the newcomer uses until a
    /// roster lists it as a member (DESIGN.md section 3.4).
    ///
    /// It is the X25519 private key made of the 32 bytes of HKDF-SHA256 over the seed, with the mesh id as
    /// salt and, as info, the label `hopak/v1/invite-wg` followed by the node id as two bytes in
    /// big-endian order (section 13.1).
    ///
    /// # Errors
    ///
    /// [`KeyError::Derivation`], which HKDF never gives for an output of 32 bytes.
    pub fn wg_key(&self, mesh: MeshId, node: NodeId) -> Result<WgSecretKey, KeyError> {
        let key = self.expand(INVITE_WG_LABEL, mesh, node)?;
        Ok(WgSecretKey::from_bytes(&key))
    }

    /// The bootstrap post-quantum QUIC identity seed of the invitation of `node` in mesh `mesh`
    /// (DESIGN.md sections 3.4 and 10.4).
    ///
    /// Derived via HKDF-SHA256 over the seed, with the mesh id as salt and, as info, the label
    /// `hopak/v1/invite-quic-seed` followed by the node id as two bytes in big-endian order. Both the
    /// admin CLI (when signing `Invite::quic_spki_commit`) and the newcomer (when presenting its bootstrap
    /// QUIC mTLS certificate) derive the identical seed without revealing `invite_seed` in the roster.
    ///
    /// # Errors
    ///
    /// [`KeyError::Derivation`], which HKDF never gives for an output of 32 bytes.
    pub fn quic_identity_seed(&self, mesh: MeshId, node: NodeId) -> Result<InviteQuicSeed, KeyError> {
        let seed = self.expand(INVITE_QUIC_SEED_LABEL, mesh, node)?;
        Ok(InviteQuicSeed::from_bytes(&seed))
    }

    /// HKDF-SHA256 (RFC 5869) over the seed: the mesh id is the salt, the label and the node id the info.
    fn expand(
        &self,
        label: &[u8],
        mesh: MeshId,
        node: NodeId,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, KeyError> {
        let hkdf = Hkdf::<Sha256>::new(Some(mesh.as_bytes()), self.0.as_slice());
        let node = node.get().to_be_bytes();
        let mut key = Zeroizing::new([0_u8; SECRET_LEN]);
        // The only failure of the expansion is an output longer than 255 hash blocks; its error says
        // nothing more, so there is no cause to keep.
        hkdf.expand_multi_info(&[label, &node], key.as_mut_slice())
            .map_err(|_invalid_len| KeyError::Derivation)?;
        Ok(key)
    }
}

impl TryFrom<&[u8]> for InviteSeed {
    type Error = ValueError;

    /// Reads a seed from bytes of unknown length.
    fn try_from(bytes: &[u8]) -> Result<Self, ValueError> {
        secret_bytes("invite seed", bytes).map(Self::from_bytes)
    }
}

impl fmt::Debug for InviteSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InviteSeed(#{})", self.fingerprint())
    }
}

/// The bootstrap post-quantum QUIC identity seed derived from an [`InviteSeed`] (DESIGN.md section 10.4).
///
/// Used only on the newcomer's bootstrap QUIC mTLS tunnel before confirmation so the hub can pin the
/// invite's deterministic `ML-DSA` SPKI commitment in the roster without TOFU. Wipes itself on drop and
/// never exposes its bytes in `Debug`.
pub struct InviteQuicSeed(Zeroizing<[u8; SECRET_LEN]>);

impl InviteQuicSeed {
    /// The length of a bootstrap QUIC identity seed, in bytes.
    pub const LEN: usize = SECRET_LEN;

    /// Wraps 32 derived seed bytes.
    pub fn from_bytes(bytes: &[u8; SECRET_LEN]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// A short name for logs.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_secret(self.0.as_slice())
    }

    /// The raw seed bytes, for handing to `hopak-quinn`'s `QuicIdentitySeed::from_bytes`.
    pub fn expose_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for InviteQuicSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InviteQuicSeed(#{})", self.fingerprint())
    }
}

// Each secret type owns something that wipes itself when dropped. `needs_drop` is false for a type made of
// plain bytes, so these fail to compile if a field loses its wiping wrapper, or if ed25519-dalek is built
// without the feature that wipes its signing key.
const _: () = {
    const fn wipes_itself<T: ZeroizeOnDrop>() {}
    wipes_itself::<ed25519_dalek::SigningKey>();
    wipes_itself::<Zeroizing<[u8; SECRET_LEN]>>();
    assert!(
        std::mem::needs_drop::<AuthoritySecretKey>(),
        "a secret wipes itself"
    );
    assert!(
        std::mem::needs_drop::<IdentitySecretKey>(),
        "a secret wipes itself"
    );
    assert!(
        std::mem::needs_drop::<CredentialSecretKey>(),
        "a secret wipes itself"
    );
    assert!(std::mem::needs_drop::<WgSecretKey>(), "a secret wipes itself");
    assert!(std::mem::needs_drop::<Psk>(), "a secret wipes itself");
    assert!(std::mem::needs_drop::<InviteSeed>(), "a secret wipes itself");
    assert!(std::mem::needs_drop::<InviteQuicSeed>(), "a secret wipes itself");
};

// Keys are handed from the task that loads them to the task that uses them.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<AuthoritySecretKey>();
    shared::<IdentitySecretKey>();
    shared::<CredentialSecretKey>();
    shared::<WgSecretKey>();
    shared::<Psk>();
    shared::<InviteSeed>();
    shared::<InviteQuicSeed>();
};
