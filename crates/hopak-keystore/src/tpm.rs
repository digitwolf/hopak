//! Hardware TPM 2.0 backend port, on-disk `TpmAuthorityBundle`, deterministic `MockTpmBackend` (PCR
//! `[0, 2, 7]` + PIN + dictionary-attack lockout), and [`TpmHybridAuthoritySigner`] (`HybridP256MlDsa87`;
//! `DESIGN.md` row 171).

use std::fmt;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::encoding::{AsBigEndian, EcPublicKeyCompressedBin};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, PqdsaKeyPair};
use hopak_proto::{MeshId, RevocationList, Roster, SigPublicKey};
use hopak_trust::seal::{self, NONCE_LEN, SALT_LEN, SealPurpose, SealV2Context};
use hopak_trust::{
    AuthoritySignable, Passphrase, SealParams, SignTranscript, Signature, Signed, check_signature_key,
    normalize_p256_low_s,
};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::KeystoreError;
use crate::signer::AuthoritySigner;

/// Default UEFI Secure Boot + firmware PCR policy bound to TPM authority keys (`PCR 0`, `PCR 2`, `PCR 7`).
pub const DEFAULT_PCR_SLOTS: [u8; 3] = [0, 2, 7];

/// Maximum serialized byte size of a [`TpmAuthorityBundle`] (`32 KiB`).
pub const MAX_TPM_BUNDLE_LEN: usize = 32_768;

/// Maximum byte size of an individual marshalled TPM public or private object blob (`4 KiB`).
pub const MAX_TPM_BLOB_LEN: usize = 4_096;

const BUNDLE_MAGIC: [u8; 8] = *b"hpktpm01";
const BUNDLE_VERSION_V1: u8 = 1;
const BUNDLE_VERSION_V2: u8 = 2;
const MOCK_NONCE: [u8; 12] = *b"hpkmocktpm01";

/// Authorization policy mode bound into a TPM 2.0 authority bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmAuthMode {
    /// PIN-less unattended unlock authorized strictly by TPM 2.0 SRK + PCR `[0, 2, 7]` policy.
    PcrOnly,
    /// Two-factor unlock authorized by TPM 2.0 SRK + PCR `[0, 2, 7]` policy AND a TPM-throttled
    /// owner PIN (`>= 8` bytes).
    PcrAndPin,
}

impl TpmAuthMode {
    const fn code(self) -> u8 {
        match self {
            Self::PcrOnly => 0,
            Self::PcrAndPin => 1,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::PcrOnly),
            1 => Some(Self::PcrAndPin),
            _ => None,
        }
    }

    /// Whether unlocking or signing with this bundle requires an interactive owner PIN.
    #[inline]
    pub const fn requires_pin(self) -> bool {
        matches!(self, Self::PcrAndPin)
    }
}

/// Caller-supplied random material for provisioning a new [`TpmHybridAuthoritySigner`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TpmProvisionEntropy {
    /// 32-byte key-encryption key sealed inside a TPM `KEYEDHASH` object under PCR + PIN policy.
    pub kek: [u8; 32],
    /// 32-byte FIPS 204 ML-DSA-87 seed wrapped under `HKDF-SHA384(Argon2id(PIN), kek)`.
    pub mldsa87_seed: [u8; 32],
    /// 32-byte `hpkseal` v2 Argon2id salt.
    pub seal_salt: [u8; SALT_LEN],
    /// 24-byte `hpkseal` v2 XChaCha20-Poly1305 nonce.
    pub seal_nonce: [u8; NONCE_LEN],
}

impl fmt::Debug for TpmProvisionEntropy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TpmProvisionEntropy(<redacted>)")
    }
}

/// SRK-wrapped TPM 2.0 object blobs produced during provisioning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedTpmObjects {
    /// Compressed SEC1 33-byte NIST P-256 public key (`0x02` or `0x03` prefix).
    pub p256_compressed_pub: [u8; 33],
    /// Marshalled TPM `TPM2B_PUBLIC` for the non-exportable P-256 signing key.
    pub p256_public_blob: Vec<u8>,
    /// Marshalled TPM `TPM2B_PRIVATE` (SRK-encrypted) for the P-256 signing key.
    pub p256_private_blob: Vec<u8>,
    /// Marshalled TPM `TPM2B_PUBLIC` for the sealed `KEYEDHASH` KEK object.
    pub kek_public_blob: Vec<u8>,
    /// Marshalled TPM `TPM2B_PRIVATE` (SRK-encrypted) for the sealed `KEYEDHASH` KEK object.
    pub kek_private_blob: Vec<u8>,
}

/// Port abstracting a hardware TPM 2.0 (`TssTpmBackend`) or deterministic test TPM (`MockTpmBackend`).
pub trait TpmBackend {
    /// Generates a non-exportable NIST P-256 signing key and seals `kek` under `pcr_slots` (and `pin`
    /// when `auth_mode == TpmAuthMode::PcrAndPin`).
    fn provision_p256_and_kek(
        &mut self,
        auth_mode: TpmAuthMode,
        pin: Option<&Passphrase>,
        kek: &[u8; 32],
        pcr_slots: [u8; 3],
    ) -> Result<ProvisionedTpmObjects, KeystoreError>;

    /// Authorizes the P-256 signing key under `pcr_slots` (and `pin` when `PcrAndPin`) and signs
    /// `SHA-256(message)`, returning raw 64-byte `(r || s)` coordinates.
    fn sign_p256_sha256(
        &mut self,
        auth_mode: TpmAuthMode,
        pin: Option<&Passphrase>,
        pcr_slots: [u8; 3],
        p256_public_blob: &[u8],
        p256_private_blob: &[u8],
        message: &[u8],
    ) -> Result<[u8; 64], KeystoreError>;

    /// Authorizes the `KEYEDHASH` object under `pcr_slots` (and `pin` when `PcrAndPin`) and unseals
    /// the 32-byte KEK.
    fn unseal_kek(
        &mut self,
        auth_mode: TpmAuthMode,
        pin: Option<&Passphrase>,
        pcr_slots: [u8; 3],
        kek_public_blob: &[u8],
        kek_private_blob: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, KeystoreError>;
}

/// Persistent on-disk bundle storing SRK-wrapped TPM blobs alongside the `hpkseal` v2 hardware-bound
/// `ML-DSA-87` seed (`DESIGN.md` row 171).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmAuthorityBundle {
    /// Authorization mode (`PcrOnly` for PIN-less PCR unlock or `PcrAndPin` for 2FA PIN + PCR).
    pub auth_mode: TpmAuthMode,
    /// Optional mesh bound into the `hpkseal` v2 header AAD.
    pub mesh_id: Option<MeshId>,
    /// Three PCR indices bound into the TPM policy (default `[0, 2, 7]`).
    pub pcr_slots: [u8; 3],
    /// Compressed SEC1 33-byte NIST P-256 public half.
    pub p256_compressed_pub: [u8; 33],
    /// 2592-byte FIPS 204 ML-DSA-87 public half.
    pub mldsa87_pub: Box<[u8; 2592]>,
    /// Marshalled TPM `TPM2B_PUBLIC` for the P-256 signing key.
    pub p256_public_blob: Vec<u8>,
    /// Marshalled TPM `TPM2B_PRIVATE` for the P-256 signing key.
    pub p256_private_blob: Vec<u8>,
    /// Marshalled TPM `TPM2B_PUBLIC` for the sealed KEK.
    pub kek_public_blob: Vec<u8>,
    /// Marshalled TPM `TPM2B_PRIVATE` for the sealed KEK.
    pub kek_private_blob: Vec<u8>,
    /// `hpkseal` v2 `KdfMode::Argon2idHardware` ciphertext wrapping the 32-byte ML-DSA-87 seed.
    pub sealed_mldsa87_seed: Vec<u8>,
}

impl TpmAuthorityBundle {
    /// Returns the composite [`SigPublicKey`] (`SigAlg::HybridP256MlDsa87`) for this bundle.
    pub fn public_key(&self) -> SigPublicKey {
        SigPublicKey::hybrid_p256_mldsa87(self.p256_compressed_pub, &self.mldsa87_pub)
    }

    /// Whether unlocking or signing with this bundle requires a TPM owner PIN.
    #[inline]
    pub const fn requires_pin(&self) -> bool {
        self.auth_mode.requires_pin()
    }

    /// Encodes this bundle into its bounded binary wire representation (`hpktpm01` v2).
    pub fn encode(&self) -> Result<Vec<u8>, KeystoreError> {
        let blobs = [
            &self.p256_public_blob,
            &self.p256_private_blob,
            &self.kek_public_blob,
            &self.kek_private_blob,
            &self.sealed_mldsa87_seed,
        ];
        for blob in blobs {
            if blob.is_empty() || blob.len() > MAX_TPM_BLOB_LEN {
                return Err(KeystoreError::TpmBundleMalformed {
                    reason: "blob length outside 1..=4096 bytes",
                });
            }
        }
        let mut out = Vec::with_capacity(2700 + 512);
        out.extend_from_slice(&BUNDLE_MAGIC);
        out.push(BUNDLE_VERSION_V2);
        out.push(self.auth_mode.code());
        if let Some(mesh) = self.mesh_id {
            out.push(1);
            out.extend_from_slice(mesh.as_bytes());
        } else {
            out.push(0);
            out.extend_from_slice(&[0_u8; 32]);
        }
        out.extend_from_slice(&self.pcr_slots);
        out.extend_from_slice(&self.p256_compressed_pub);
        out.extend_from_slice(self.mldsa87_pub.as_slice());
        for blob in blobs {
            let len_u16 = u16::try_from(blob.len()).map_err(|_err| KeystoreError::TpmBundleMalformed {
                reason: "blob length exceeds u16",
            })?;
            out.extend_from_slice(&len_u16.to_be_bytes());
            out.extend_from_slice(blob);
        }
        Ok(out)
    }

    /// Decodes and validates a [`TpmAuthorityBundle`] (`hpktpm01` v1 or v2) from untrusted file bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, KeystoreError> {
        let prefix = parse_bundle_prefix(bytes)?;
        let Some((p256_pub, rest)) = prefix.rest.split_first_chunk::<33>() else {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "truncated P-256 public key",
            });
        };
        let Some((pq_pub, mut cursor)) = rest.split_first_chunk::<2592>() else {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "truncated ML-DSA-87 public key",
            });
        };
        let p256_public_blob = read_len_prefixed_blob(&mut cursor)?;
        let p256_private_blob = read_len_prefixed_blob(&mut cursor)?;
        let kek_public_blob = read_len_prefixed_blob(&mut cursor)?;
        let kek_private_blob = read_len_prefixed_blob(&mut cursor)?;
        let sealed_mldsa87_seed = read_len_prefixed_blob(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "trailing bytes after bundle",
            });
        }
        let bundle = Self {
            auth_mode: prefix.auth_mode,
            mesh_id: prefix.mesh_id,
            pcr_slots: prefix.pcr_slots,
            p256_compressed_pub: *p256_pub,
            mldsa87_pub: Box::new(*pq_pub),
            p256_public_blob,
            p256_private_blob,
            kek_public_blob,
            kek_private_blob,
            sealed_mldsa87_seed,
        };
        check_signature_key(&bundle.public_key())?;
        Ok(bundle)
    }
}

struct BundlePrefix<'a> {
    auth_mode: TpmAuthMode,
    mesh_id: Option<MeshId>,
    pcr_slots: [u8; 3],
    rest: &'a [u8],
}

fn parse_bundle_prefix(bytes: &[u8]) -> Result<BundlePrefix<'_>, KeystoreError> {
    if bytes.len() > MAX_TPM_BUNDLE_LEN {
        return Err(KeystoreError::TpmBundleMalformed {
            reason: "bundle exceeds 32 KiB limit",
        });
    }
    let Some((magic, rest)) = bytes.split_first_chunk::<8>() else {
        return Err(KeystoreError::TpmBundleMalformed {
            reason: "truncated magic",
        });
    };
    if *magic != BUNDLE_MAGIC {
        return Err(KeystoreError::TpmBundleMalformed {
            reason: "not an hpktpm01 bundle",
        });
    }
    let Some((&version, rest)) = rest.split_first() else {
        return Err(KeystoreError::TpmBundleMalformed {
            reason: "truncated version",
        });
    };
    let (auth_mode, rest) = match version {
        BUNDLE_VERSION_V1 => (TpmAuthMode::PcrAndPin, rest),
        BUNDLE_VERSION_V2 => {
            let Some((&mode_code, tail)) = rest.split_first() else {
                return Err(KeystoreError::TpmBundleMalformed {
                    reason: "truncated auth mode",
                });
            };
            let Some(mode) = TpmAuthMode::from_code(mode_code) else {
                return Err(KeystoreError::TpmBundleMalformed {
                    reason: "invalid auth mode",
                });
            };
            (mode, tail)
        }
        _ => {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "unsupported bundle version",
            });
        }
    };
    let Some((&mesh_flag, rest)) = rest.split_first() else {
        return Err(KeystoreError::TpmBundleMalformed {
            reason: "truncated mesh flag",
        });
    };
    let Some((mesh_raw, rest)) = rest.split_first_chunk::<32>() else {
        return Err(KeystoreError::TpmBundleMalformed {
            reason: "truncated mesh id",
        });
    };
    let mesh_id = match mesh_flag {
        0 => None,
        1 => Some(MeshId::from_bytes(*mesh_raw)),
        _ => {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "invalid mesh flag",
            });
        }
    };
    let Some((pcr_slots, rest)) = rest.split_first_chunk::<3>() else {
        return Err(KeystoreError::TpmBundleMalformed {
            reason: "truncated PCR slots",
        });
    };
    if pcr_slots.iter().any(|&slot| slot >= 24) {
        return Err(KeystoreError::TpmBundleMalformed {
            reason: "PCR slot index >= 24",
        });
    }
    Ok(BundlePrefix {
        auth_mode,
        mesh_id,
        pcr_slots: *pcr_slots,
        rest,
    })
}

fn read_len_prefixed_blob(cursor: &mut &[u8]) -> Result<Vec<u8>, KeystoreError> {
    let Some((len_bytes, rest)) = cursor.split_first_chunk::<2>() else {
        return Err(KeystoreError::TpmBundleMalformed {
            reason: "truncated blob length",
        });
    };
    let len = usize::from(u16::from_be_bytes(*len_bytes));
    if len == 0 || len > MAX_TPM_BLOB_LEN || rest.len() < len {
        return Err(KeystoreError::TpmBundleMalformed {
            reason: "invalid or truncated blob payload",
        });
    }
    let (blob, tail) = rest.split_at(len);
    *cursor = tail;
    Ok(blob.to_vec())
}

/// Hybrid TPM 2.0 + post-quantum authority signer (`SigAlg::HybridP256MlDsa87`; `DESIGN.md` row 171).
///
/// The classical NIST P-256 half signs inside the TPM hardware boundary; the post-quantum ML-DSA-87 half
/// signs in memory using a FIPS 204 seed decrypted from `hpkseal` v2 (`KdfMode::Argon2idHardware`) via the
/// TPM-unsealed 32-byte KEK.
pub struct TpmHybridAuthoritySigner<B> {
    backend: B,
    auth_mode: TpmAuthMode,
    pin: Option<Passphrase>,
    pcr_slots: [u8; 3],
    p256_public_blob: Vec<u8>,
    p256_private_blob: Vec<u8>,
    mldsa87_seed: Zeroizing<[u8; 32]>,
    public_key: SigPublicKey,
}

impl<B> fmt::Debug for TpmHybridAuthoritySigner<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmHybridAuthoritySigner")
            .field("key_id", &self.public_key.key_id())
            .field("auth_mode", &self.auth_mode)
            .field("pcr_slots", &self.pcr_slots)
            .finish_non_exhaustive()
    }
}

impl<B: TpmBackend> TpmHybridAuthoritySigner<B> {
    /// Provisions a new TPM-bound `HybridP256MlDsa87` authority key and returns the unlocked signer plus
    /// its persistent [`TpmAuthorityBundle`].
    ///
    /// Pass `pin = None` for PIN-less PCR-only custody (`TpmAuthMode::PcrOnly`), or `Some(pin)` (`>= 8`
    /// bytes) for two-factor PCR + PIN custody (`TpmAuthMode::PcrAndPin`).
    pub fn provision(
        mut backend: B,
        pin: Option<Passphrase>,
        mesh_id: Option<MeshId>,
        pcr_slots: [u8; 3],
        params: SealParams,
        entropy: &TpmProvisionEntropy,
    ) -> Result<(Self, TpmAuthorityBundle), KeystoreError> {
        let auth_mode = if let Some(ref p) = pin {
            p.validate_hardware_pin()?;
            TpmAuthMode::PcrAndPin
        } else {
            TpmAuthMode::PcrOnly
        };
        if pcr_slots.iter().any(|&slot| slot >= 24) {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "PCR slot index >= 24",
            });
        }
        let objects = backend.provision_p256_and_kek(auth_mode, pin.as_ref(), &entropy.kek, pcr_slots)?;
        let pq_pair = PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &entropy.mldsa87_seed).map_err(
            |_err| KeystoreError::CryptoPrimitive {
                what: "expanding ML-DSA-87 keypair for TPM provisioning",
            },
        )?;
        let pq_pub: [u8; 2592] =
            pq_pair
                .public_key()
                .as_ref()
                .try_into()
                .map_err(|_err| KeystoreError::CryptoPrimitive {
                    what: "reading 2592-byte ML-DSA-87 public key",
                })?;
        let public_key = SigPublicKey::hybrid_p256_mldsa87(objects.p256_compressed_pub, &pq_pub);
        check_signature_key(&public_key)?;

        let seal_ctx = SealV2Context::hardware(SealPurpose::AuthorityKey, mesh_id, &entropy.kek);
        let empty_pass = Passphrase::from_bytes(Vec::new());
        let seal_pass = pin.as_ref().unwrap_or(&empty_pass);
        let sealed_mldsa87_seed = seal::seal_v2(
            seal_pass,
            seal_ctx,
            &entropy.mldsa87_seed,
            params,
            entropy.seal_salt,
            entropy.seal_nonce,
        )?;

        let bundle = TpmAuthorityBundle {
            auth_mode,
            mesh_id,
            pcr_slots,
            p256_compressed_pub: objects.p256_compressed_pub,
            mldsa87_pub: Box::new(pq_pub),
            p256_public_blob: objects.p256_public_blob.clone(),
            p256_private_blob: objects.p256_private_blob.clone(),
            kek_public_blob: objects.kek_public_blob,
            kek_private_blob: objects.kek_private_blob,
            sealed_mldsa87_seed,
        };
        let signer = Self {
            backend,
            auth_mode,
            pin,
            pcr_slots,
            p256_public_blob: objects.p256_public_blob,
            p256_private_blob: objects.p256_private_blob,
            mldsa87_seed: Zeroizing::new(entropy.mldsa87_seed),
            public_key,
        };
        Ok((signer, bundle))
    }

    /// Unseals the TPM KEK under `bundle.pcr_slots` (and `pin` when `bundle.auth_mode == PcrAndPin`),
    /// decrypts the `hpkseal` v2 ML-DSA-87 seed, and verifies the composite public key matches `bundle`.
    pub fn unlock(
        mut backend: B,
        pin: Option<Passphrase>,
        expected_mesh: Option<MeshId>,
        bundle: &TpmAuthorityBundle,
    ) -> Result<Self, KeystoreError> {
        let public_key = bundle.public_key();
        check_signature_key(&public_key)?;
        let effective_pin = match bundle.auth_mode {
            TpmAuthMode::PcrOnly => None,
            TpmAuthMode::PcrAndPin => {
                let Some(p) = pin.filter(|p| !p.is_empty()) else {
                    return Err(KeystoreError::TpmAuthFailed);
                };
                Some(p)
            }
        };
        let kek = backend.unseal_kek(
            bundle.auth_mode,
            effective_pin.as_ref(),
            bundle.pcr_slots,
            &bundle.kek_public_blob,
            &bundle.kek_private_blob,
        )?;
        let seal_ctx = SealV2Context::hardware(SealPurpose::AuthorityKey, expected_mesh, &kek);
        let empty_pass = Passphrase::from_bytes(Vec::new());
        let seal_pass = effective_pin.as_ref().unwrap_or(&empty_pass);
        let opened = seal::open_v2(seal_pass, seal_ctx, &bundle.sealed_mldsa87_seed)?;
        let seed_arr: [u8; 32] =
            opened
                .expose_bytes()
                .try_into()
                .map_err(|_err| KeystoreError::CorruptKeyPayload {
                    len: opened.expose_bytes().len(),
                })?;
        let seed = Zeroizing::new(seed_arr);
        let pq_pair =
            PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, seed.as_slice()).map_err(|_err| {
                KeystoreError::CryptoPrimitive {
                    what: "expanding ML-DSA-87 keypair after TPM unseal",
                }
            })?;
        if pq_pair.public_key().as_ref() != bundle.mldsa87_pub.as_slice() {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "decrypted ML-DSA-87 seed does not match bundle public key",
            });
        }
        Ok(Self {
            backend,
            auth_mode: bundle.auth_mode,
            pin: effective_pin,
            pcr_slots: bundle.pcr_slots,
            p256_public_blob: bundle.p256_public_blob.clone(),
            p256_private_blob: bundle.p256_private_blob.clone(),
            mldsa87_seed: seed,
            public_key,
        })
    }

    /// Returns this signer's TPM authorization mode (`PcrOnly` or `PcrAndPin`).
    #[inline]
    pub const fn auth_mode(&self) -> TpmAuthMode {
        self.auth_mode
    }

    /// Borrows the underlying [`TpmBackend`] (for inspection in tests).
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Mutably borrows the underlying [`TpmBackend`] (for simulating PCR changes in tests).
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    fn sign_object<T: AuthoritySignable>(&mut self, object: &T) -> Result<Signed<T>, KeystoreError> {
        let tx = SignTranscript::prepare(object, &self.public_key)?;
        let mut p256_sig = self.backend.sign_p256_sha256(
            self.auth_mode,
            self.pin.as_ref(),
            self.pcr_slots,
            &self.p256_public_blob,
            &self.p256_private_blob,
            tx.message_bytes(),
        )?;
        let _ = normalize_p256_low_s(&mut p256_sig);

        let pq_pair = PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, self.mldsa87_seed.as_slice())
            .map_err(|_err| KeystoreError::CryptoPrimitive {
                what: "expanding ML-DSA-87 keypair for hybrid TPM signing",
            })?;
        let mut pq_sig = [0_u8; 4627];
        let written =
            pq_pair
                .sign(tx.message_bytes(), &mut pq_sig)
                .map_err(|_err| KeystoreError::CryptoPrimitive {
                    what: "signing transcript with hybrid ML-DSA-87",
                })?;
        if written != 4627 {
            p256_sig.zeroize();
            return Err(KeystoreError::CryptoPrimitive {
                what: "verifying hybrid ML-DSA-87 signature length",
            });
        }
        tx.complete(Signature::hybrid_p256_mldsa87(&p256_sig, &pq_sig))
            .map_err(|source| KeystoreError::Signed {
                source: Box::new(source),
            })
    }
}

impl<B: TpmBackend> AuthoritySigner for TpmHybridAuthoritySigner<B> {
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

/// Deterministic in-process TPM 2.0 emulator enforcing SRK wrapping, PCR `[0, 2, 7]` digests, PIN
/// authorization, and dictionary-attack lockout (`max_tries = 5`) without touching `/dev/tpm*`.
pub struct MockTpmBackend {
    srk_key: Zeroizing<[u8; 32]>,
    pcrs: [[u8; 32]; 24],
    failed_tries: u8,
    max_tries: u8,
}

impl fmt::Debug for MockTpmBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockTpmBackend")
            .field("failed_tries", &self.failed_tries)
            .field("max_tries", &self.max_tries)
            .finish_non_exhaustive()
    }
}

impl MockTpmBackend {
    /// Default dictionary-attack lockout threshold matching TCG TPM 2.0 defaults.
    pub const DEFAULT_MAX_TRIES: u8 = 5;

    /// Creates an in-process mock TPM with a given 32-byte Storage Root Key seed and zeroed PCR banks.
    pub fn new(srk_secret: [u8; 32]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"hopak/mock-tpm/srk\x00");
        hasher.update(srk_secret);
        let derived: [u8; 32] = hasher.finalize().into();
        Self {
            srk_key: Zeroizing::new(derived),
            pcrs: [[0_u8; 32]; 24],
            failed_tries: 0,
            max_tries: Self::DEFAULT_MAX_TRIES,
        }
    }

    /// Extends simulated PCR `slot` (`0..24`) with `SHA-256(old_pcr || measurement)`.
    pub fn extend_pcr(&mut self, slot: u8, measurement: &[u8]) -> Result<(), KeystoreError> {
        let Some(pcr) = self.pcrs.get_mut(usize::from(slot)) else {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "PCR slot index >= 24",
            });
        };
        let mut hasher = Sha256::new();
        hasher.update(*pcr);
        hasher.update(measurement);
        *pcr = hasher.finalize().into();
        Ok(())
    }

    /// Current dictionary-attack failure counter.
    #[inline]
    pub const fn failed_tries(&self) -> u8 {
        self.failed_tries
    }

    /// Clears dictionary-attack lockout state (`TPM2_DictionaryAttackLockReset`).
    pub fn reset_lockout(&mut self) {
        self.failed_tries = 0;
    }

    fn pcr_digest(&self, slots: [u8; 3]) -> Result<[u8; 32], KeystoreError> {
        let mut sorted = slots;
        sorted.sort_unstable();
        let mut hasher = Sha256::new();
        for slot in sorted {
            let Some(pcr) = self.pcrs.get(usize::from(slot)) else {
                return Err(KeystoreError::TpmBundleMalformed {
                    reason: "PCR slot index >= 24",
                });
            };
            hasher.update(pcr);
        }
        Ok(hasher.finalize().into())
    }

    fn pin_digest(
        auth_mode: TpmAuthMode,
        pin: Option<&Passphrase>,
    ) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        match auth_mode {
            TpmAuthMode::PcrOnly => Ok(Zeroizing::new([0_u8; 32])),
            TpmAuthMode::PcrAndPin => {
                let Some(p) = pin else {
                    return Err(KeystoreError::TpmAuthFailed);
                };
                Ok(p.tpm_auth_digest())
            }
        }
    }

    fn wrap_private(
        &self,
        tag: u8,
        auth_mode: TpmAuthMode,
        pcr_digest: &[u8; 32],
        pin_digest: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeystoreError> {
        let unbound = UnboundKey::new(&AES_256_GCM, self.srk_key.as_slice()).map_err(|_err| {
            KeystoreError::CryptoPrimitive {
                what: "initializing mock SRK AES-256-GCM key",
            }
        })?;
        let key = LessSafeKey::new(unbound);
        let mut aad = [0_u8; 66];
        if let Some(first) = aad.first_mut() {
            *first = tag;
        }
        if let Some(mode_dst) = aad.get_mut(1) {
            *mode_dst = auth_mode.code();
        }
        if let Some(pcr_dst) = aad.get_mut(2..34) {
            pcr_dst.copy_from_slice(pcr_digest);
        }
        if let Some(pin_dst) = aad.get_mut(34..66) {
            pin_dst.copy_from_slice(pin_digest);
        }
        let mut body = plaintext.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(MOCK_NONCE),
            Aad::from(&aad),
            &mut body,
        )
        .map_err(|_err| KeystoreError::CryptoPrimitive {
            what: "wrapping mock TPM private object",
        })?;
        let mut blob = Vec::with_capacity(66 + body.len());
        blob.extend_from_slice(&aad);
        blob.extend_from_slice(&body);
        Ok(blob)
    }

    fn authorize_and_unwrap(
        &mut self,
        expected_tag: u8,
        auth_mode: TpmAuthMode,
        pin: Option<&Passphrase>,
        pcr_slots: [u8; 3],
        private_blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        if self.failed_tries >= self.max_tries {
            return Err(KeystoreError::TpmLockedOut {
                failures: self.failed_tries,
                max_tries: self.max_tries,
            });
        }
        let Some((header, ciphertext)) = private_blob.split_first_chunk::<66>() else {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "truncated mock TPM private blob",
            });
        };
        if header.first().copied() != Some(expected_tag) {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "mock TPM object type tag mismatch",
            });
        }
        if header.get(1).copied() != Some(auth_mode.code()) {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "mock TPM auth mode mismatch",
            });
        }
        let live_pcr = self.pcr_digest(pcr_slots)?;
        let Some(recorded_pcr) = header.get(2..34) else {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "truncated PCR policy header",
            });
        };
        if live_pcr.as_slice() != recorded_pcr {
            return Err(KeystoreError::TpmPcrMismatch);
        }
        if auth_mode.requires_pin() {
            let candidate_pin = Self::pin_digest(auth_mode, pin)?;
            let Some(recorded_pin) = header.get(34..66) else {
                return Err(KeystoreError::TpmBundleMalformed {
                    reason: "truncated PIN auth header",
                });
            };
            let mut diff = 0_u8;
            for (&a, &b) in candidate_pin.iter().zip(recorded_pin.iter()) {
                diff |= a ^ b;
            }
            if diff != 0 {
                self.failed_tries = self.failed_tries.saturating_add(1);
                if self.failed_tries >= self.max_tries {
                    return Err(KeystoreError::TpmLockedOut {
                        failures: self.failed_tries,
                        max_tries: self.max_tries,
                    });
                }
                return Err(KeystoreError::TpmAuthFailed);
            }
            self.failed_tries = 0;
        }

        let unbound = UnboundKey::new(&AES_256_GCM, self.srk_key.as_slice()).map_err(|_err| {
            KeystoreError::CryptoPrimitive {
                what: "initializing mock SRK AES-256-GCM key",
            }
        })?;
        let key = LessSafeKey::new(unbound);
        let mut buf = Zeroizing::new(ciphertext.to_vec());
        let plain_len = key
            .open_in_place(
                Nonce::assume_unique_for_key(MOCK_NONCE),
                Aad::from(header.as_slice()),
                &mut buf,
            )
            .map_err(|_err| KeystoreError::TpmBundleMalformed {
                reason: "SRK authentication failed (wrong TPM / SRK)",
            })?
            .len();
        buf.truncate(plain_len);
        Ok(buf)
    }
}

impl TpmBackend for MockTpmBackend {
    fn provision_p256_and_kek(
        &mut self,
        auth_mode: TpmAuthMode,
        pin: Option<&Passphrase>,
        kek: &[u8; 32],
        pcr_slots: [u8; 3],
    ) -> Result<ProvisionedTpmObjects, KeystoreError> {
        if self.failed_tries >= self.max_tries {
            return Err(KeystoreError::TpmLockedOut {
                failures: self.failed_tries,
                max_tries: self.max_tries,
            });
        }
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).map_err(|_err| {
            KeystoreError::CryptoPrimitive {
                what: "generating mock TPM P-256 keypair",
            }
        })?;
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).map_err(|_err| {
                KeystoreError::CryptoPrimitive {
                    what: "parsing generated P-256 PKCS#8 keypair",
                }
            })?;
        let compressed =
            AsBigEndian::<EcPublicKeyCompressedBin>::as_be_bytes(pair.public_key()).map_err(|_err| {
                KeystoreError::CryptoPrimitive {
                    what: "encoding compressed SEC1 P-256 public key",
                }
            })?;
        let p256_compressed_pub: [u8; 33] =
            compressed
                .as_ref()
                .try_into()
                .map_err(|_err| KeystoreError::CryptoPrimitive {
                    what: "sizing 33-byte compressed SEC1 P-256 public key",
                })?;
        let pcr_digest = self.pcr_digest(pcr_slots)?;
        let pin_digest = Self::pin_digest(auth_mode, pin)?;
        let p256_private_blob =
            self.wrap_private(0x01, auth_mode, &pcr_digest, &pin_digest, pkcs8.as_ref())?;
        let kek_private_blob = self.wrap_private(0x02, auth_mode, &pcr_digest, &pin_digest, kek)?;
        Ok(ProvisionedTpmObjects {
            p256_compressed_pub,
            p256_public_blob: p256_compressed_pub.to_vec(),
            p256_private_blob,
            kek_public_blob: b"mock-kek-pub".to_vec(),
            kek_private_blob,
        })
    }

    fn sign_p256_sha256(
        &mut self,
        auth_mode: TpmAuthMode,
        pin: Option<&Passphrase>,
        pcr_slots: [u8; 3],
        p256_public_blob: &[u8],
        p256_private_blob: &[u8],
        message: &[u8],
    ) -> Result<[u8; 64], KeystoreError> {
        let pkcs8 = self.authorize_and_unwrap(0x01, auth_mode, pin, pcr_slots, p256_private_blob)?;
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8).map_err(|_err| {
            KeystoreError::TpmBundleMalformed {
                reason: "stored P-256 PKCS#8 key is invalid",
            }
        })?;
        let compressed =
            AsBigEndian::<EcPublicKeyCompressedBin>::as_be_bytes(pair.public_key()).map_err(|_err| {
                KeystoreError::CryptoPrimitive {
                    what: "encoding compressed P-256 public key",
                }
            })?;
        if compressed.as_ref() != p256_public_blob {
            return Err(KeystoreError::TpmBundleMalformed {
                reason: "P-256 public blob does not match private blob",
            });
        }
        let rng = SystemRandom::new();
        let sig = pair
            .sign(&rng, message)
            .map_err(|_err| KeystoreError::CryptoPrimitive {
                what: "signing transcript with mock TPM P-256",
            })?;
        sig.as_ref()
            .try_into()
            .map_err(|_err| KeystoreError::CryptoPrimitive {
                what: "sizing 64-byte P-256 signature",
            })
    }

    fn unseal_kek(
        &mut self,
        auth_mode: TpmAuthMode,
        pin: Option<&Passphrase>,
        pcr_slots: [u8; 3],
        _kek_public_blob: &[u8],
        kek_private_blob: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        let plain = self.authorize_and_unwrap(0x02, auth_mode, pin, pcr_slots, kek_private_blob)?;
        let arr: [u8; 32] =
            plain
                .as_slice()
                .try_into()
                .map_err(|_err| KeystoreError::TpmBundleMalformed {
                    reason: "unsealed KEK length != 32 bytes",
                })?;
        Ok(Zeroizing::new(arr))
    }
}
