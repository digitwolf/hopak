//! Authority signing port and software keystore supporting `Ed25519`, `MlDsa87`, and
//! `HybridEd25519MlDsa87` keys sealed with `hpkseal` v2 (DESIGN.md sections 3.1, 13.1 and row 171).

use std::fmt;

use aws_lc_rs::signature::{self, KeyPair as _, PqdsaKeyPair};
use ed25519_dalek::{Signer as _, SigningKey};
use hopak_proto::{MeshId, RevocationList, Roster, SigAlg, SigPublicKey};
use hopak_trust::seal::{self, NONCE_LEN, SALT_LEN, SealPurpose, SealV2Context};
use hopak_trust::{
    AuthoritySignable, Passphrase, SealParams, SignTranscript, Signature, Signed, check_signature_key,
};
use zeroize::{Zeroize, Zeroizing};

use crate::error::KeystoreError;

/// Eight-byte inner payload tag distinguishing v2 multi-algorithm software keys from legacy 32-byte raw
/// `Ed25519` v1 payloads.
const SOFTWARE_KEY_MAGIC: [u8; 8] = *b"hpkakey1";

/// Port implemented by software (`SoftwareAuthoritySigner`) and hardware (`TpmHybridAuthoritySigner`)
/// authority signers (DESIGN.md row 171).
pub trait AuthoritySigner {
    /// Public key of this authority signer.
    fn public_key(&self) -> &SigPublicKey;

    /// Signs a validated [`Roster`], verifying the produced signature before returning [`Signed<Roster>`].
    fn sign_roster(&mut self, roster: &Roster) -> Result<Signed<Roster>, KeystoreError>;

    /// Signs a validated [`RevocationList`], verifying the produced signature before returning
    /// [`Signed<RevocationList>`].
    fn sign_crl(&mut self, crl: &RevocationList) -> Result<Signed<RevocationList>, KeystoreError>;
}

/// Zeroize-on-drop secret material for a software authority key.
enum SoftwareSecret {
    /// 32-byte RFC 8032 Ed25519 seed.
    Ed25519(Zeroizing<[u8; 32]>),
    /// 32-byte FIPS 204 ML-DSA-87 seed (`xi`).
    MlDsa87(Zeroizing<[u8; 32]>),
    /// Independent 32-byte Ed25519 and 32-byte ML-DSA-87 seeds.
    HybridEd25519MlDsa87 {
        ed25519: Zeroizing<[u8; 32]>,
        mldsa87: Zeroizing<[u8; 32]>,
    },
}

/// In-memory software authority signer backed by zeroize-on-drop seed material.
///
/// Supports [`SigAlg::Ed25519`], [`SigAlg::MlDsa87`], and [`SigAlg::HybridEd25519MlDsa87`]. Every signing
/// call routes through [`SignTranscript`] so a bit-flip or lattice fault is caught before any [`Signed<T>`]
/// leaves the process.
pub struct SoftwareAuthoritySigner {
    secret: SoftwareSecret,
    public_key: SigPublicKey,
}

impl fmt::Debug for SoftwareAuthoritySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareAuthoritySigner")
            .field("alg", &self.public_key.alg())
            .field("key_id", &self.public_key.key_id())
            .finish_non_exhaustive()
    }
}

impl SoftwareAuthoritySigner {
    /// Constructs an [`SigAlg::Ed25519`] software authority signer from a 32-byte seed.
    pub fn from_ed25519_seed(seed: [u8; 32]) -> Result<Self, KeystoreError> {
        let seed_box = Zeroizing::new(seed);
        let signing = SigningKey::from_bytes(&seed_box);
        let public_key = SigPublicKey::ed25519(signing.verifying_key().to_bytes());
        check_signature_key(&public_key)?;
        Ok(Self {
            secret: SoftwareSecret::Ed25519(seed_box),
            public_key,
        })
    }

    /// Constructs an [`SigAlg::MlDsa87`] software authority signer from a 32-byte FIPS 204 seed.
    pub fn from_mldsa87_seed(seed: [u8; 32]) -> Result<Self, KeystoreError> {
        let seed_box = Zeroizing::new(seed);
        let pair =
            PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, seed_box.as_slice()).map_err(|_err| {
                KeystoreError::CryptoPrimitive {
                    what: "expanding ML-DSA-87 keypair from seed",
                }
            })?;
        let raw_pub: [u8; 2592] =
            pair.public_key()
                .as_ref()
                .try_into()
                .map_err(|_err| KeystoreError::CryptoPrimitive {
                    what: "reading 2592-byte ML-DSA-87 public key",
                })?;
        let public_key = SigPublicKey::mldsa87(raw_pub);
        check_signature_key(&public_key)?;
        Ok(Self {
            secret: SoftwareSecret::MlDsa87(seed_box),
            public_key,
        })
    }

    /// Constructs a [`SigAlg::HybridEd25519MlDsa87`] software authority signer from independent 32-byte
    /// classical and post-quantum seeds.
    pub fn from_hybrid_ed25519_mldsa87_seeds(
        ed25519_seed: [u8; 32],
        mldsa87_seed: [u8; 32],
    ) -> Result<Self, KeystoreError> {
        let ed_box = Zeroizing::new(ed25519_seed);
        let pq_box = Zeroizing::new(mldsa87_seed);
        let signing = SigningKey::from_bytes(&ed_box);
        let ed_pub = signing.verifying_key().to_bytes();
        let pair =
            PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, pq_box.as_slice()).map_err(|_err| {
                KeystoreError::CryptoPrimitive {
                    what: "expanding hybrid ML-DSA-87 keypair from seed",
                }
            })?;
        let pq_pub: [u8; 2592] =
            pair.public_key()
                .as_ref()
                .try_into()
                .map_err(|_err| KeystoreError::CryptoPrimitive {
                    what: "reading 2592-byte ML-DSA-87 public key",
                })?;
        let public_key = SigPublicKey::hybrid_ed25519_mldsa87(ed_pub, &pq_pub);
        check_signature_key(&public_key)?;
        Ok(Self {
            secret: SoftwareSecret::HybridEd25519MlDsa87 {
                ed25519: ed_box,
                mldsa87: pq_box,
            },
            public_key,
        })
    }

    /// Generates a new software authority signer for `alg` from caller-supplied OS entropy (`32` bytes for
    /// `Ed25519`/`MlDsa87`, `64` bytes for `HybridEd25519MlDsa87`).
    pub fn from_alg_and_entropy(alg: SigAlg, entropy: &[u8]) -> Result<Self, KeystoreError> {
        match alg {
            SigAlg::Ed25519 => {
                let seed: [u8; 32] = entropy
                    .try_into()
                    .map_err(|_err| KeystoreError::CorruptKeyPayload { len: entropy.len() })?;
                Self::from_ed25519_seed(seed)
            }
            SigAlg::MlDsa87 => {
                let seed: [u8; 32] = entropy
                    .try_into()
                    .map_err(|_err| KeystoreError::CorruptKeyPayload { len: entropy.len() })?;
                Self::from_mldsa87_seed(seed)
            }
            SigAlg::HybridEd25519MlDsa87 => {
                let Some((ed, rest)) = entropy.split_first_chunk::<32>() else {
                    return Err(KeystoreError::CorruptKeyPayload { len: entropy.len() });
                };
                let pq: [u8; 32] = rest
                    .try_into()
                    .map_err(|_err| KeystoreError::CorruptKeyPayload { len: entropy.len() })?;
                Self::from_hybrid_ed25519_mldsa87_seeds(*ed, pq)
            }
            SigAlg::EcdsaP256 | SigAlg::HybridP256MlDsa87 => {
                Err(KeystoreError::UnsupportedSoftwareAlg { alg })
            }
        }
    }

    /// Exports the tagged secret payload (`hpkakey1 || alg || seeds`) inside a [`Zeroizing`] buffer for
    /// `hpkseal` v2 sealing or offline Shamir secret splitting.
    pub fn export_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut buf = Vec::with_capacity(9 + 64);
        buf.extend_from_slice(&SOFTWARE_KEY_MAGIC);
        match &self.secret {
            SoftwareSecret::Ed25519(seed) => {
                buf.push(1);
                buf.extend_from_slice(seed.as_slice());
            }
            SoftwareSecret::MlDsa87(seed) => {
                buf.push(3);
                buf.extend_from_slice(seed.as_slice());
            }
            SoftwareSecret::HybridEd25519MlDsa87 { ed25519, mldsa87 } => {
                buf.push(4);
                buf.extend_from_slice(ed25519.as_slice());
                buf.extend_from_slice(mldsa87.as_slice());
            }
        }
        Zeroizing::new(buf)
    }

    /// Reconstructs a [`SoftwareAuthoritySigner`] from tagged bytes exported by [`Self::export_secret_bytes`]
    /// or from a legacy 32-byte raw `Ed25519` v1 payload.
    pub fn from_exported_secret_bytes(bytes: &[u8]) -> Result<Self, KeystoreError> {
        if let Ok(legacy_ed25519) = <[u8; 32]>::try_from(bytes) {
            return Self::from_ed25519_seed(legacy_ed25519);
        }
        let Some((magic, rest)) = bytes.split_first_chunk::<8>() else {
            return Err(KeystoreError::CorruptKeyPayload { len: bytes.len() });
        };
        if *magic != SOFTWARE_KEY_MAGIC {
            return Err(KeystoreError::CorruptKeyPayload { len: bytes.len() });
        }
        let Some((&alg_byte, seed_bytes)) = rest.split_first() else {
            return Err(KeystoreError::CorruptKeyPayload { len: bytes.len() });
        };
        let alg = SigAlg::try_from(u32::from(alg_byte))
            .map_err(|_err| KeystoreError::CorruptKeyPayload { len: bytes.len() })?;
        Self::from_alg_and_entropy(alg, seed_bytes)
    }

    /// Seals this authority key into an `hpkseal` v2 container bound to [`SealPurpose::AuthorityKey`] and
    /// `mesh_id`.
    pub fn seal(
        &self,
        passphrase: &Passphrase,
        mesh_id: Option<MeshId>,
        params: SealParams,
        salt: [u8; SALT_LEN],
        nonce: [u8; NONCE_LEN],
    ) -> Result<Vec<u8>, KeystoreError> {
        let exported = self.export_secret_bytes();
        let ctx = SealV2Context::software(SealPurpose::AuthorityKey, mesh_id);
        Ok(seal::seal_v2(passphrase, ctx, &exported, params, salt, nonce)?)
    }

    /// Opens a software authority key from either an `hpkseal` v2 container (`SealPurpose::AuthorityKey`) or
    /// a legacy `hpkseal` v1 32-byte `Ed25519` container.
    pub fn open(
        passphrase: &Passphrase,
        expected_mesh: Option<MeshId>,
        sealed_bytes: &[u8],
    ) -> Result<Self, KeystoreError> {
        let ctx = SealV2Context::software(SealPurpose::AuthorityKey, expected_mesh);
        let opened = seal::open_any(passphrase, ctx, sealed_bytes)?;
        Self::from_exported_secret_bytes(opened.expose_bytes())
    }

    /// Signs an authority object via [`SignTranscript`] and verifies the signature before returning.
    fn sign_object<T: AuthoritySignable>(&self, object: &T) -> Result<Signed<T>, KeystoreError> {
        let tx = SignTranscript::prepare(object, &self.public_key)?;
        let signature = match &self.secret {
            SoftwareSecret::Ed25519(seed) => {
                let signing = SigningKey::from_bytes(seed);
                Signature::ed25519(signing.sign(tx.message_bytes()).to_bytes())
            }
            SoftwareSecret::MlDsa87(seed) => {
                let pair = PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, seed.as_slice()).map_err(
                    |_err| KeystoreError::CryptoPrimitive {
                        what: "expanding ML-DSA-87 keypair for signing",
                    },
                )?;
                let mut sig_buf = [0_u8; 4627];
                let written = pair.sign(tx.message_bytes(), &mut sig_buf).map_err(|_err| {
                    KeystoreError::CryptoPrimitive {
                        what: "signing transcript with ML-DSA-87",
                    }
                })?;
                if written != 4627 {
                    return Err(KeystoreError::CryptoPrimitive {
                        what: "verifying ML-DSA-87 signature output length",
                    });
                }
                Signature::mldsa87(sig_buf)
            }
            SoftwareSecret::HybridEd25519MlDsa87 { ed25519, mldsa87 } => {
                let signing = SigningKey::from_bytes(ed25519);
                let mut ed_sig = signing.sign(tx.message_bytes()).to_bytes();
                let pair = PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, mldsa87.as_slice())
                    .map_err(|_err| KeystoreError::CryptoPrimitive {
                        what: "expanding hybrid ML-DSA-87 keypair for signing",
                    })?;
                let mut pq_sig = [0_u8; 4627];
                let written = pair.sign(tx.message_bytes(), &mut pq_sig).map_err(|_err| {
                    KeystoreError::CryptoPrimitive {
                        what: "signing transcript with hybrid ML-DSA-87",
                    }
                })?;
                if written != 4627 {
                    ed_sig.zeroize();
                    return Err(KeystoreError::CryptoPrimitive {
                        what: "verifying hybrid ML-DSA-87 signature output length",
                    });
                }
                Signature::hybrid_ed25519_mldsa87(&ed_sig, &pq_sig)
            }
        };
        tx.complete(signature).map_err(|source| KeystoreError::Signed {
            source: Box::new(source),
        })
    }
}

impl AuthoritySigner for SoftwareAuthoritySigner {
    #[inline]
    fn public_key(&self) -> &SigPublicKey {
        &self.public_key
    }

    fn sign_roster(&mut self, roster: &Roster) -> Result<Signed<Roster>, KeystoreError> {
        self.sign_object(roster)
    }

    fn sign_crl(&mut self, crl: &RevocationList) -> Result<Signed<RevocationList>, KeystoreError> {
        self.sign_object(crl)
    }
}
