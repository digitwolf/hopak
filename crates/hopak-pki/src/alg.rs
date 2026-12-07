//! Cryptographic signature algorithms (`ML-DSA-87`, `ML-DSA-65`, `ECDSA P-521 + SHA-512`), keypair
//! wrappers, SPKI encoders, and `hpkseal` Argon2id CA key sealing.

use std::fmt;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    self, ECDSA_P521_SHA512_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _, PqdsaKeyPair, UnparsedPublicKey,
};
use hkdf::Hkdf;
use hopak_trust::seal::{self, NONCE_LEN, SALT_LEN};
use hopak_trust::{Passphrase, SealParams};
use rustls_pki_types::{AlgorithmIdentifier, PrivatePkcs8KeyDer, SignatureVerificationAlgorithm, alg_id};
use sha2::{Digest as _, Sha256, Sha384};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::der::{der_bit_string, der_oid, der_sequence, der_tlv};
use crate::error::PkiError;

/// Length of a deterministic `ML-DSA` CA or node derivation seed in bytes.
pub const PKI_SEED_LEN: usize = 32;

/// Uncompressed SEC1 ECDSA P-521 public key length (`0x04 || X(66) || Y(66)` = 133 bytes).
pub const UNCOMPRESSED_P521_PUB_LEN: usize = 133;

/// OID `1.2.840.10045.2.1` (`id-ecPublicKey`).
pub const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// OID `1.3.132.0.35` (`secp521r1` / NIST P-521).
pub const OID_SECP521R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];
/// OID `1.2.840.10045.4.3.4` (`ecdsa-with-SHA512`).
pub const OID_ECDSA_WITH_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];
/// OID `1.2.840.10045.3.1.7` (`prime256v1` / `secp256r1`), accepted only for hardware-enclave CSR
/// verification when an iOS Secure Enclave signs a leaf CSR under a `P-521` Issuing CA.
pub const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
/// OID `1.2.840.10045.4.3.2` (`ecdsa-with-SHA256`).
pub const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];

/// Sealed CA private-key envelope tag (`"HPKCAKEY\x01"` + 1-byte `PkiSigAlg` discriminant) inside
/// the `hpkseal` plaintext so algorithm confusion across sealed files is impossible.
const SEALED_CA_MAGIC: &[u8; 8] = b"HPKCAKEY";
const SEALED_CA_VERSION: u8 = 1;
const FP_LABEL: &[u8] = b"hopak/v2/pki-key-fp";
const PQ_CA_DERIVE_SALT: &[u8] = b"hopak/v2/pki-ca-mldsa";

/// Supported `rustls-webpki` verification algorithms across Hopak's multi-root hierarchy:
/// `ML-DSA-87`, `ML-DSA-65`, and `ECDSA P-521 + SHA-512` (`P-384` and `RSA` are intentionally
/// excluded; `ECDSA P-256 + SHA-256` is included in [`WEBPKI_COMPAT_ALGS`] for legacy migration /
/// Apple SE leaf verification).
pub static WEBPKI_PKI_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::aws_lc_rs::ML_DSA_87,
    webpki::aws_lc_rs::ML_DSA_65,
    webpki::aws_lc_rs::ECDSA_P521_SHA512,
];

/// Extended verification set that also accepts `ECDSA P-256 + SHA-256` leaf signatures (for iOS
/// Secure Enclave hardware-bound leaf certificates or legacy `v1` cert migration).
pub static WEBPKI_COMPAT_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::aws_lc_rs::ML_DSA_87,
    webpki::aws_lc_rs::ML_DSA_65,
    webpki::aws_lc_rs::ECDSA_P521_SHA512,
    webpki::aws_lc_rs::ECDSA_P256_SHA256,
];

/// Approved Hopak PKI CA and certificate signing algorithms.
///
/// `P-384`, `RSA`, and `SHA-1` are omitted by design.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PkiSigAlg {
    /// Post-quantum FIPS 204 `ML-DSA-87` (CNSA 2.0 / NIST Security Category 5).
    MlDsa87,
    /// Post-quantum FIPS 204 `ML-DSA-65` (NIST Security Category 3, QUIC test/compat option).
    MlDsa65,
    /// Classical NIST `ECDSA P-521` (`secp521r1`) with `SHA-512` (`ecdsa-with-SHA512`).
    EcdsaP521Sha512,
}

impl PkiSigAlg {
    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ml-dsa-87",
            Self::MlDsa65 => "ml-dsa-65",
            Self::EcdsaP521Sha512 => "ecdsa-p521-sha512",
        }
    }

    const fn wire_tag(self) -> u8 {
        match self {
            Self::MlDsa87 => 1,
            Self::MlDsa65 => 2,
            Self::EcdsaP521Sha512 => 3,
        }
    }

    const fn from_wire_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::MlDsa87),
            2 => Some(Self::MlDsa65),
            3 => Some(Self::EcdsaP521Sha512),
            _ => None,
        }
    }

    /// X.509 `AlgorithmIdentifier` DER content (inner bytes of the `SEQUENCE`) for signatures.
    pub fn signature_alg_id_der(self) -> Vec<u8> {
        match self {
            Self::MlDsa87 => der_sequence(alg_id::ML_DSA_87.as_ref()),
            Self::MlDsa65 => der_sequence(alg_id::ML_DSA_65.as_ref()),
            Self::EcdsaP521Sha512 => der_sequence(&der_oid(OID_ECDSA_WITH_SHA512)),
        }
    }
}

impl fmt::Display for PkiSigAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Secret signing keypair used by a Root CA, Intermediate Issuing CA, or CSR generator.
///
/// Wipes all secret key material on drop (`ZeroizeOnDrop`) and redacts `Debug` output to a short
/// public-key fingerprint.
pub struct PkiKeyPair {
    alg: PkiSigAlg,
    inner: KeyInner,
    spki_der: Vec<u8>,
}

enum KeyInner {
    Pq {
        seed: Option<Zeroizing<[u8; PKI_SEED_LEN]>>,
        pair: PqdsaKeyPair,
    },
    P521 {
        pkcs8: Zeroizing<Vec<u8>>,
        pair: EcdsaKeyPair,
    },
}

impl fmt::Debug for PkiKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut hasher = Sha256::new();
        hasher.update(FP_LABEL);
        hasher.update(&self.spki_der);
        let digest = hasher.finalize();
        write!(f, "PkiKeyPair({}, #", self.alg)?;
        for byte in digest.iter().take(4) {
            write!(f, "{byte:02X}")?;
        }
        write!(f, ")")
    }
}

impl PkiKeyPair {
    /// Generates a fresh random keypair for `alg` using OS CSPRNG (`aws-lc-rs`).
    pub fn generate(alg: PkiSigAlg) -> Result<Self, PkiError> {
        match alg {
            PkiSigAlg::MlDsa87 | PkiSigAlg::MlDsa65 => {
                let mut seed = Zeroizing::new([0_u8; PKI_SEED_LEN]);
                aws_lc_rs::rand::fill(seed.as_mut_slice()).map_err(|_err| PkiError::Crypto {
                    what: "drawing CSPRNG seed for ML-DSA keypair",
                })?;
                Self::from_mldsa_seed(alg, &seed)
            }
            PkiSigAlg::EcdsaP521Sha512 => {
                let rng = SystemRandom::new();
                let doc =
                    EcdsaKeyPair::generate_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, &rng).map_err(|_err| {
                        PkiError::Crypto {
                            what: "generating ECDSA P-521 PKCS#8 keypair",
                        }
                    })?;
                Self::from_p521_pkcs8(doc.as_ref())
            }
        }
    }

    /// Deterministically derives an `ML-DSA-87` or `ML-DSA-65` keypair from a 32-byte root seed via
    /// domain-separated `HKDF-SHA384`.
    pub fn from_ca_seed(alg: PkiSigAlg, master_seed: &[u8; PKI_SEED_LEN]) -> Result<Self, PkiError> {
        match alg {
            PkiSigAlg::MlDsa87 | PkiSigAlg::MlDsa65 => {
                let mut derived = Zeroizing::new([0_u8; PKI_SEED_LEN]);
                Hkdf::<Sha384>::new(Some(PQ_CA_DERIVE_SALT), master_seed)
                    .expand(alg.as_str().as_bytes(), derived.as_mut_slice())
                    .map_err(|_err| PkiError::Crypto {
                        what: "deriving ML-DSA CA seed via HKDF-SHA384",
                    })?;
                Self::from_mldsa_seed(alg, &derived)
            }
            PkiSigAlg::EcdsaP521Sha512 => Err(PkiError::InvalidInput {
                message: "ECDSA P-521 keys use PKCS#8 DER rather than 32-byte ML-DSA seeds".to_owned(),
            }),
        }
    }

    /// Builds an `ML-DSA-87` or `ML-DSA-65` keypair directly from an already-derived 32-byte FIPS
    /// 204 seed.
    pub fn from_mldsa_seed(alg: PkiSigAlg, seed: &[u8; PKI_SEED_LEN]) -> Result<Self, PkiError> {
        let (pq_alg, spki_alg) = match alg {
            PkiSigAlg::MlDsa87 => (&signature::ML_DSA_87_SIGNING, alg_id::ML_DSA_87),
            PkiSigAlg::MlDsa65 => (&signature::ML_DSA_65_SIGNING, alg_id::ML_DSA_65),
            PkiSigAlg::EcdsaP521Sha512 => {
                return Err(PkiError::InvalidInput {
                    message: "from_mldsa_seed requires MlDsa87 or MlDsa65".to_owned(),
                });
            }
        };
        let pair = PqdsaKeyPair::from_seed(pq_alg, seed).map_err(|_err| PkiError::Crypto {
            what: "expanding ML-DSA keypair from 32-byte seed",
        })?;
        let spki_der = encode_spki_from_alg_id(spki_alg, pair.public_key().as_ref());
        Ok(Self {
            alg,
            inner: KeyInner::Pq {
                seed: Some(Zeroizing::new(*seed)),
                pair,
            },
            spki_der,
        })
    }

    /// Loads an `ECDSA P-521`, `ML-DSA-87`, or `ML-DSA-65` keypair from PKCS#8 DER bytes.
    pub fn from_pkcs8(pkcs8_bytes: &[u8]) -> Result<Self, PkiError> {
        if let Ok(p521) = Self::from_p521_pkcs8(pkcs8_bytes) {
            return Ok(p521);
        }
        if let Ok(pair) = PqdsaKeyPair::from_pkcs8(&signature::ML_DSA_87_SIGNING, pkcs8_bytes) {
            let spki_der = encode_spki_from_alg_id(alg_id::ML_DSA_87, pair.public_key().as_ref());
            return Ok(Self {
                alg: PkiSigAlg::MlDsa87,
                inner: KeyInner::Pq { seed: None, pair },
                spki_der,
            });
        }
        if let Ok(pair) = PqdsaKeyPair::from_pkcs8(&signature::ML_DSA_65_SIGNING, pkcs8_bytes) {
            let spki_der = encode_spki_from_alg_id(alg_id::ML_DSA_65, pair.public_key().as_ref());
            return Ok(Self {
                alg: PkiSigAlg::MlDsa65,
                inner: KeyInner::Pq { seed: None, pair },
                spki_der,
            });
        }
        Err(PkiError::Crypto {
            what: "unsupported or malformed PKCS#8 private key (expected ML-DSA-87, ML-DSA-65, or P-521)",
        })
    }

    /// Loads an `ECDSA P-521` keypair from PKCS#8 DER bytes.
    pub fn from_p521_pkcs8(pkcs8_bytes: &[u8]) -> Result<Self, PkiError> {
        let pkcs8 = Zeroizing::new(pkcs8_bytes.to_vec());
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, &pkcs8).map_err(|_err| {
            PkiError::Crypto {
                what: "loading ECDSA P-521 PKCS#8 private key",
            }
        })?;
        let spki_der = encode_p521_spki(pair.public_key().as_ref())?;
        Ok(Self {
            alg: PkiSigAlg::EcdsaP521Sha512,
            inner: KeyInner::P521 { pkcs8, pair },
            spki_der,
        })
    }

    /// Signature algorithm of this keypair.
    pub const fn alg(&self) -> PkiSigAlg {
        self.alg
    }

    /// Canonical DER-encoded X.509 `SubjectPublicKeyInfo` (`SPKI`) of this keypair.
    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    /// 20-byte RFC 5280 §4.2.1.2 `SubjectKeyIdentifier` (`SHA-256(spki_der)[..20]`).
    pub fn subject_key_id(&self) -> [u8; 20] {
        compute_ski_from_spki(&self.spki_der)
    }

    /// Exports PKCS#8 DER private key material for `rustls` (`PrivatePkcs8KeyDer<'static>`).
    pub fn to_pkcs8_der(&self) -> Result<PrivatePkcs8KeyDer<'static>, PkiError> {
        match &self.inner {
            KeyInner::Pq { pair, .. } => {
                let doc = pair.to_pkcs8v1().map_err(|_err| PkiError::Crypto {
                    what: "encoding ML-DSA PKCS#8 v1 private key",
                })?;
                Ok(PrivatePkcs8KeyDer::from(doc.as_ref().to_vec()))
            }
            KeyInner::P521 { pkcs8, .. } => Ok(PrivatePkcs8KeyDer::from(pkcs8.as_slice().to_vec())),
        }
    }

    /// Signs `message` (`TBSCertificate`, `TBSCertList`, or `CertificationRequestInfo`) and returns
    /// the raw signature bytes (ASN.1 `SEQUENCE { r, s }` for ECDSA, raw FIPS 204 bytes for ML-DSA).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PkiError> {
        match &self.inner {
            KeyInner::Pq { pair, .. } => {
                let mut sig = vec![0_u8; pair.algorithm().signature_len()];
                let written = pair.sign(message, &mut sig).map_err(|_err| PkiError::Crypto {
                    what: "ML-DSA signing failed",
                })?;
                sig.truncate(written);
                Ok(sig)
            }
            KeyInner::P521 { pair, .. } => {
                let rng = SystemRandom::new();
                let sig = pair.sign(&rng, message).map_err(|_err| PkiError::Crypto {
                    what: "ECDSA P-521 signing failed",
                })?;
                Ok(sig.as_ref().to_vec())
            }
        }
    }

    /// Wraps a signed ASN.1 `tbs_der` (`TBSCertificate`, `TBSCertList`, or `CertificationRequestInfo`)
    /// into a complete signed X.509/PKCS#10 outer `SEQUENCE { tbs, signatureAlgorithm, BIT STRING }`.
    pub fn sign_asn1_container(&self, tbs_der: &[u8]) -> Result<Vec<u8>, PkiError> {
        let sig_bytes = self.sign(tbs_der)?;
        let sig_alg = self.alg.signature_alg_id_der();
        let sig_bits = der_bit_string(0, &sig_bytes);
        let mut outer = Vec::with_capacity(tbs_der.len() + sig_alg.len() + sig_bits.len());
        outer.extend_from_slice(tbs_der);
        outer.extend_from_slice(&sig_alg);
        outer.extend_from_slice(&sig_bits);
        Ok(der_sequence(&outer))
    }

    /// Seals this keypair under `passphrase` using `hopak_trust::seal` (`Argon2id` +
    /// `XChaCha20-Poly1305`), binding the key algorithm inside the authenticated plaintext.
    pub fn seal(&self, passphrase: &Passphrase, params: SealParams) -> Result<Vec<u8>, PkiError> {
        let mut salt = [0_u8; SALT_LEN];
        let mut nonce = [0_u8; NONCE_LEN];
        aws_lc_rs::rand::fill(&mut salt).map_err(|_err| PkiError::Crypto {
            what: "drawing CSPRNG salt for sealed CA key",
        })?;
        aws_lc_rs::rand::fill(&mut nonce).map_err(|_err| PkiError::Crypto {
            what: "drawing CSPRNG nonce for sealed CA key",
        })?;
        let owned_pkcs8: Zeroizing<Vec<u8>>;
        let raw_secret: &[u8] = match &self.inner {
            KeyInner::Pq { seed: Some(seed), .. } => seed.as_slice(),
            KeyInner::Pq { seed: None, pair } => {
                let doc = pair.to_pkcs8v1().map_err(|_err| PkiError::Crypto {
                    what: "encoding ML-DSA PKCS#8 v1 for sealing",
                })?;
                owned_pkcs8 = Zeroizing::new(doc.as_ref().to_vec());
                owned_pkcs8.as_slice()
            }
            KeyInner::P521 { pkcs8, .. } => pkcs8.as_slice(),
        };
        let mut plain = Zeroizing::new(Vec::with_capacity(10 + raw_secret.len()));
        plain.extend_from_slice(SEALED_CA_MAGIC);
        plain.push(SEALED_CA_VERSION);
        plain.push(self.alg.wire_tag());
        plain.extend_from_slice(raw_secret);
        let sealed = seal::seal(passphrase, &plain, params, salt, nonce)?;
        Ok(sealed)
    }

    /// Opens a sealed CA keypair produced by [`Self::seal`].
    pub fn open_sealed(passphrase: &Passphrase, sealed_bytes: &[u8]) -> Result<Self, PkiError> {
        let unsealed = seal::open(passphrase, sealed_bytes)?;
        let plain = unsealed.expose_bytes();
        let Some((magic, rest)) = plain.split_first_chunk::<8>() else {
            return Err(PkiError::Certificate {
                what: "sealed CA key payload is truncated",
            });
        };
        if magic != SEALED_CA_MAGIC {
            return Err(PkiError::Certificate {
                what: "sealed file does not hold a Hopak PKI keypair",
            });
        }
        let (&ver, after_ver) = rest.split_first().ok_or(PkiError::Certificate {
            what: "sealed CA key missing version",
        })?;
        if ver != SEALED_CA_VERSION {
            return Err(PkiError::Certificate {
                what: "unsupported sealed CA key version",
            });
        }
        let (&alg_tag, key_bytes) = after_ver.split_first().ok_or(PkiError::Certificate {
            what: "sealed CA key missing algorithm tag",
        })?;
        let alg = PkiSigAlg::from_wire_tag(alg_tag).ok_or(PkiError::Certificate {
            what: "unknown algorithm tag in sealed CA key",
        })?;
        match alg {
            PkiSigAlg::MlDsa87 | PkiSigAlg::MlDsa65 => {
                if let Ok(seed) = <&[u8; PKI_SEED_LEN]>::try_from(key_bytes) {
                    Self::from_mldsa_seed(alg, seed)
                } else {
                    Self::from_pkcs8(key_bytes)
                }
            }
            PkiSigAlg::EcdsaP521Sha512 => Self::from_p521_pkcs8(key_bytes),
        }
    }
}

/// Encodes an X.509 `SubjectPublicKeyInfo` DER from an `AlgorithmIdentifier` and raw public key.
pub fn encode_spki_from_alg_id(alg: AlgorithmIdentifier, pubkey: &[u8]) -> Vec<u8> {
    let alg_seq = der_tlv(0x30, alg.as_ref());
    let key_bits = der_bit_string(0, pubkey);
    let mut spki = Vec::with_capacity(alg_seq.len() + key_bits.len());
    spki.extend_from_slice(&alg_seq);
    spki.extend_from_slice(&key_bits);
    der_sequence(&spki)
}

/// Encodes an uncompressed SEC1 `ECDSA P-521` public key (`133` bytes) into X.509 `SPKI` DER.
pub fn encode_p521_spki(uncompressed_pub: &[u8]) -> Result<Vec<u8>, PkiError> {
    if uncompressed_pub.len() != UNCOMPRESSED_P521_PUB_LEN || uncompressed_pub.first() != Some(&0x04) {
        return Err(PkiError::Crypto {
            what: "ECDSA P-521 public key must be 133-byte uncompressed SEC1 point",
        });
    }
    let mut alg_inner = der_oid(OID_EC_PUBLIC_KEY);
    alg_inner.extend_from_slice(&der_oid(OID_SECP521R1));
    let mut spki = der_sequence(&alg_inner);
    spki.extend_from_slice(&der_bit_string(0, uncompressed_pub));
    Ok(der_sequence(&spki))
}

/// Computes a 20-byte `SubjectKeyIdentifier` digest over a DER-encoded `SubjectPublicKeyInfo`.
pub fn compute_ski_from_spki(spki_der: &[u8]) -> [u8; 20] {
    let digest = Sha256::digest(spki_der);
    let mut ski = [0_u8; 20];
    if let Some(prefix) = digest.as_slice().get(..20) {
        ski.copy_from_slice(prefix);
    }
    ski
}

/// Verifies a raw signature over `message` against a parsed SPKI's algorithm and public key bytes.
pub(crate) fn verify_spki_signature(
    spki_alg_der: &[u8],
    sig_alg_der: &[u8],
    pubkey_bits: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), PkiError> {
    let mldsa87_alg = alg_id::ML_DSA_87.as_ref();
    let mldsa65_alg = alg_id::ML_DSA_65.as_ref();

    let mut p521_spki_alg = der_oid(OID_EC_PUBLIC_KEY);
    p521_spki_alg.extend_from_slice(&der_oid(OID_SECP521R1));
    let p521_sig_alg = der_oid(OID_ECDSA_WITH_SHA512);

    let mut p256_spki_alg = der_oid(OID_EC_PUBLIC_KEY);
    p256_spki_alg.extend_from_slice(&der_oid(OID_PRIME256V1));
    let p256_sig_alg = der_oid(OID_ECDSA_WITH_SHA256);

    let verify_alg: &'static dyn signature::VerificationAlgorithm =
        if spki_alg_der == mldsa87_alg && sig_alg_der == mldsa87_alg {
            &signature::ML_DSA_87
        } else if spki_alg_der == mldsa65_alg && sig_alg_der == mldsa65_alg {
            &signature::ML_DSA_65
        } else if spki_alg_der == p521_spki_alg.as_slice() && sig_alg_der == p521_sig_alg.as_slice() {
            &signature::ECDSA_P521_SHA512_ASN1
        } else if spki_alg_der == p256_spki_alg.as_slice() && sig_alg_der == p256_sig_alg.as_slice() {
            &signature::ECDSA_P256_SHA256_ASN1
        } else {
            return Err(PkiError::Csr {
                what: "unsupported or mismatched CSR signature/public-key algorithm",
            });
        };

    UnparsedPublicKey::new(verify_alg, pubkey_bits)
        .verify(message, signature_bytes)
        .map_err(|_err| PkiError::Csr {
            what: "CSR Proof-of-Possession signature verification failed",
        })
}

const _: () = {
    const fn assert_wipes<T: ZeroizeOnDrop>() {}
    assert_wipes::<Zeroizing<[u8; PKI_SEED_LEN]>>();
    assert_wipes::<Zeroizing<Vec<u8>>>();
    assert!(
        std::mem::needs_drop::<PkiKeyPair>(),
        "PkiKeyPair must wipe its secret material on drop"
    );
};
