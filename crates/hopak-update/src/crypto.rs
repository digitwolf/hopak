//! CNSA 2.0 post-quantum release cryptography: `ML-DSA-87` (FIPS 204 Level 5) signing and
//! verification, `SHA-384` artifact digests, strict `SHA384SUMS` manifest parsing, and `SemVer`
//! version comparison.
//!
//! # Security Invariants
//!
//! - **Verify before parse:** [`verify_and_parse_manifest`] checks the `ML-DSA-87` signature over the
//!   domain-separated release tag and raw `SHA384SUMS` bytes before parsing any filename or digest.
//! - **Tag-bound anti-substitution:** the signed transcript commits to the exact GitHub release tag
//!   (`hopak/v1/release-manifest\0<tag>\0<raw_sha384sums>`), preventing an attacker from replaying an
//!   older signed manifest under a newer release tag.
//! - **Zeroized secret seeds:** [`ReleaseSigningSeed`] wipes its 32-byte seed on drop (`ZeroizeOnDrop`),
//!   redacts `Debug` to a short public-key fingerprint, and never implements `Copy`, `Display`,
//!   `PartialEq`, or `Serialize`.
//! - **Constant-time digest comparison:** [`Sha384Digest::ct_eq`] compares all 48 bytes without short-
//!   circuiting.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::str::FromStr;

use aws_lc_rs::signature::{self, KeyPair as _, PqdsaKeyPair, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use sha2::{Digest as _, Sha384};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Domain separation prefix bound into every `ML-DSA-87` release manifest signature.
const MANIFEST_DOMAIN: &[u8] = b"hopak/v1/release-manifest\0";

/// Armored header prefix for a serialized `ML-DSA-87` release public key.
const PUBKEY_ARMOR_PREFIX: &str = "hopak-mldsa87-pub-v1:";

/// Armored header prefix for a serialized `ML-DSA-87` release signature.
const SIG_ARMOR_PREFIX: &str = "hopak-mldsa87-sig-v1:";

/// Armored header prefix for a serialized 32-byte `ML-DSA-87` release signing seed.
const SEED_ARMOR_PREFIX: &str = "hopak-mldsa87-seed-v1:";

/// Signed comment header inside `SHA384SUMS` carrying the release issuance Unix timestamp
/// (`# hopak-issued-at: <unix_ts>`), compatible with `sha384sum -c` and covered by `ML-DSA-87`.
pub const ISSUED_AT_HEADER_PREFIX: &str = "# hopak-issued-at:";

/// Staleness warning threshold for a signed release manifest (30 days in seconds); manifests older
/// than this trigger a freeze-attack staleness warning in `hopak status` / `hopak update`.
pub const MANIFEST_STALE_WARN_SECS: u64 = 30 * 86_400;

/// Expected byte length of an `ML-DSA-87` secret seed (FIPS 204).
pub const MLDSA87_SEED_LEN: usize = 32;

/// Expected byte length of a raw `ML-DSA-87` public key (FIPS 204).
pub const MLDSA87_PUBKEY_LEN: usize = 2592;

/// Expected byte length of a raw `ML-DSA-87` signature (FIPS 204).
pub const MLDSA87_SIG_LEN: usize = 4627;

/// Byte length of a `SHA-384` digest (CNSA 2.0 minimum hash strength).
pub const SHA384_LEN: usize = 48;

/// Maximum number of entries accepted inside a single `SHA384SUMS` manifest.
const MAX_MANIFEST_ENTRIES: usize = 128;

/// Maximum raw byte length of a single release asset filename in `SHA384SUMS`.
const MAX_FILENAME_LEN: usize = 128;

/// Maximum raw byte length of a release tag string (e.g. `v1.2.3-rc.1`).
const MAX_TAG_LEN: usize = 64;

/// Compiled-in official Hopak `ML-DSA-87` release public keys (`hopak-mldsa87-pub-v1:<base64>`).
///
/// Multiple entries may coexist during key rotation. Operators may also place additional trusted
/// release keys in `/etc/hopak/release-keys.d/*.pub` or pass `--release-pubkey <PATH>`.
pub const OFFICIAL_RELEASE_KEYS: &[&str] = &[include_str!("../keys/official-release-v1.pub")];

/// Default system directory scanned for additional trusted `ML-DSA-87` release public keys (`*.pub`).
pub const SYSTEM_RELEASE_KEYS_DIR: &str = "/etc/hopak/release-keys.d";

/// Errors returned by PQC release key parsing, signing, verification, and version comparison.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// No trusted `ML-DSA-87` release public key is configured (fail closed).
    #[error(
        "no trusted ML-DSA-87 release public key is configured; place a .pub key in \
         {SYSTEM_RELEASE_KEYS_DIR} or pass --release-pubkey"
    )]
    NoTrustedKeys,
    /// Armored key, seed, or signature text is malformed.
    #[error("malformed {what}: {reason}")]
    MalformedFormat {
        /// Which object failed parsing.
        what: &'static str,
        /// Human-readable validation detail.
        reason: &'static str,
    },
    /// Base64 decoding of armored cryptographic material failed.
    #[error("invalid base64 in {what}")]
    InvalidBase64 {
        /// Which object failed base64 decoding.
        what: &'static str,
        /// Underlying base64 decoding error.
        #[source]
        source: base64::DecodeError,
    },
    /// Decoded cryptographic byte length did not match the FIPS 204 or CNSA 2.0 specification.
    #[error("invalid {what} length: expected {expected} bytes, found {found}")]
    InvalidLength {
        /// Which object had the wrong length.
        what: &'static str,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        found: usize,
    },
    /// Underlying `aws-lc-rs` `ML-DSA-87` key derivation or signing failure.
    #[error("ML-DSA-87 cryptographic operation failed: {what}")]
    MlDsa {
        /// Which `ML-DSA-87` operation failed.
        what: &'static str,
    },
    /// The `ML-DSA-87` signature did not verify under any trusted release public key.
    #[error("ML-DSA-87 release signature verification failed for tag {tag} (key fingerprint {fingerprint})")]
    SignatureRejected {
        /// Release tag bound to the rejected manifest.
        tag: String,
        /// Key fingerprint declared by the signature file.
        fingerprint: String,
    },
    /// The signed `SHA384SUMS` file contained invalid syntax or an unsafe filename.
    #[error("invalid SHA384SUMS line {line}: {reason}")]
    InvalidManifest {
        /// 1-based line number.
        line: usize,
        /// Why the line was rejected.
        reason: &'static str,
    },
    /// The release asset was not listed in the signed `SHA384SUMS` manifest.
    #[error("asset {asset:?} is missing from verified SHA384SUMS manifest")]
    AssetMissingFromManifest {
        /// Requested release asset filename.
        asset: String,
    },
    /// The downloaded artifact's `SHA-384` digest did not match the signed manifest.
    #[error("SHA-384 digest mismatch for {asset}: expected {expected}, computed {actual}")]
    DigestMismatch {
        /// Asset filename.
        asset: String,
        /// Digest committed in the signed manifest.
        expected: Sha384Digest,
        /// Digest computed over the downloaded file.
        actual: Sha384Digest,
    },
    /// Version string is not valid `SemVer`.
    #[error("invalid semantic version {input:?}")]
    InvalidVersion {
        /// Raw version or tag string.
        input: String,
    },
    /// Reading or writing a key or signature file failed.
    #[error("reading key file {path}")]
    ReadKeyFile {
        /// File path that failed.
        path: std::path::PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

const _: () = {
    const fn assert_error<E: std::error::Error + Send + Sync + 'static>() {}
    assert_error::<CryptoError>();
};

/// 48-byte `SHA-384` digest with constant-time equality.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sha384Digest([u8; SHA384_LEN]);

impl Sha384Digest {
    /// Wraps a raw 48-byte `SHA-384` digest.
    pub const fn from_bytes(bytes: [u8; SHA384_LEN]) -> Self {
        Self(bytes)
    }

    /// Computes the `SHA-384` digest of `data`.
    pub fn of(data: &[u8]) -> Self {
        let out = Sha384::digest(data);
        let mut bytes = [0_u8; SHA384_LEN];
        bytes.copy_from_slice(&out);
        Self(bytes)
    }

    /// Constant-time equality over all 48 bytes.
    pub fn ct_eq(&self, other: &Self) -> bool {
        let mut diff = 0_u8;
        for (&a, &b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// Lowercase 96-character hexadecimal encoding.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(SHA384_LEN * 2);
        for byte in self.0 {
            let hi = byte >> 4;
            let lo = byte & 0x0F;
            out.push(hex_nibble_lower(hi));
            out.push(hex_nibble_lower(lo));
        }
        out
    }

    /// Parses a 96-character hexadecimal `SHA-384` digest.
    pub fn from_hex(hex: &str) -> Result<Self, CryptoError> {
        let raw = hex.as_bytes();
        if raw.len() != SHA384_LEN * 2 {
            return Err(CryptoError::InvalidLength {
                what: "SHA-384 hex digest",
                expected: SHA384_LEN * 2,
                found: raw.len(),
            });
        }
        let mut out = [0_u8; SHA384_LEN];
        let (pairs, _) = raw.as_chunks::<2>();
        for (dst, &[hi, lo]) in out.iter_mut().zip(pairs) {
            let h = parse_hex_nibble(hi)?;
            let l = parse_hex_nibble(lo)?;
            *dst = (h << 4) | l;
        }
        Ok(Self(out))
    }

    /// Raw 48-byte slice.
    pub const fn as_bytes(&self) -> &[u8; SHA384_LEN] {
        &self.0
    }
}

impl fmt::Display for Sha384Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Sha384Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha384Digest({})", self.to_hex())
    }
}

/// Incremental `SHA-384` hasher for streaming large release artifacts directly to disk.
#[derive(Clone)]
pub struct Sha384Hasher {
    inner: Sha384,
}

impl fmt::Debug for Sha384Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sha384Hasher").finish_non_exhaustive()
    }
}

impl Sha384Hasher {
    /// Starts a fresh `SHA-384` digest computation.
    pub fn new() -> Self {
        Self { inner: Sha384::new() }
    }

    /// Absorbs `chunk` into the running digest.
    pub fn update(&mut self, chunk: &[u8]) {
        self.inner.update(chunk);
    }

    /// Finalizes and returns the 48-byte [`Sha384Digest`].
    pub fn finalize(self) -> Sha384Digest {
        let out = self.inner.finalize();
        let mut bytes = [0_u8; SHA384_LEN];
        bytes.copy_from_slice(&out);
        Sha384Digest(bytes)
    }
}

impl Default for Sha384Hasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Validated `ML-DSA-87` (FIPS 204 Level 5) release verification public key.
#[derive(Clone, PartialEq, Eq)]
pub struct ReleasePublicKey {
    raw: Box<[u8]>,
    fingerprint: String,
}

impl ReleasePublicKey {
    /// Validates raw `ML-DSA-87` public key bytes (2592 bytes).
    pub fn from_raw(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != MLDSA87_PUBKEY_LEN {
            return Err(CryptoError::InvalidLength {
                what: "ML-DSA-87 public key",
                expected: MLDSA87_PUBKEY_LEN,
                found: bytes.len(),
            });
        }
        let fingerprint = key_fingerprint(bytes);
        Ok(Self {
            raw: bytes.to_vec().into_boxed_slice(),
            fingerprint,
        })
    }

    /// Parses an armored `hopak-mldsa87-pub-v1:<base64>` public key string (ignoring comment lines
    /// beginning with `#` and surrounding whitespace).
    pub fn from_armored(text: &str) -> Result<Self, CryptoError> {
        let line = first_content_line(text).ok_or(CryptoError::MalformedFormat {
            what: "ML-DSA-87 public key",
            reason: "empty input",
        })?;
        let encoded = line
            .strip_prefix(PUBKEY_ARMOR_PREFIX)
            .ok_or(CryptoError::MalformedFormat {
                what: "ML-DSA-87 public key",
                reason: "missing hopak-mldsa87-pub-v1: prefix",
            })?;
        let decoded = BASE64_STD
            .decode(encoded.trim())
            .map_err(|source| CryptoError::InvalidBase64 {
                what: "ML-DSA-87 public key",
                source,
            })?;
        Self::from_raw(&decoded)
    }

    /// Serializes this public key as `hopak-mldsa87-pub-v1:<base64>`.
    pub fn to_armored(&self) -> String {
        format!("{PUBKEY_ARMOR_PREFIX}{}", BASE64_STD.encode(&self.raw))
    }

    /// Short uppercase hexadecimal `SHA-384` fingerprint (16 bytes / 32 hex chars) of the raw public key.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Raw 2592-byte `ML-DSA-87` public key octets.
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Verifies `signature` over the domain-separated release manifest transcript for `tag`.
    pub fn verify_manifest(
        &self,
        tag: &str,
        raw_sums: &[u8],
        signature: &ReleaseSignature,
    ) -> Result<(), CryptoError> {
        let transcript = manifest_transcript(tag, raw_sums)?;
        let verifier = UnparsedPublicKey::new(&signature::ML_DSA_87, &self.raw);
        verifier
            .verify(&transcript, &signature.raw)
            .map_err(|_err| CryptoError::SignatureRejected {
                tag: tag.to_owned(),
                fingerprint: signature.fingerprint.clone(),
            })
    }
}

impl fmt::Debug for ReleasePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReleasePublicKey(ML-DSA-87:{})", self.fingerprint)
    }
}

/// Zeroize-on-drop 32-byte `ML-DSA-87` release signing seed.
///
/// Never implements `Copy`, `Display`, `PartialEq`, `Hash`, or `Serialize`, and redacts `Debug` to
/// the derived public key fingerprint.
pub struct ReleaseSigningSeed {
    seed: [u8; MLDSA87_SEED_LEN],
    pub_fingerprint: String,
}

impl Drop for ReleaseSigningSeed {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for ReleaseSigningSeed {}

impl ReleaseSigningSeed {
    /// Constructs a signing seed from 32 random bytes and validates `ML-DSA-87` key derivation.
    pub fn from_bytes(seed: [u8; MLDSA87_SEED_LEN]) -> Result<Self, CryptoError> {
        let kp = PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &seed).map_err(|_err| {
            CryptoError::MlDsa {
                what: "ML-DSA-87 keypair derivation from seed",
            }
        })?;
        let pub_fingerprint = key_fingerprint(kp.public_key().as_ref());
        Ok(Self {
            seed,
            pub_fingerprint,
        })
    }

    /// Generates a fresh 32-byte signing seed from the operating system's CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = [0_u8; MLDSA87_SEED_LEN];
        getrandom::fill(&mut seed).map_err(|_err| CryptoError::MlDsa {
            what: "OS CSPRNG for ML-DSA-87 seed",
        })?;
        let result = Self::from_bytes(seed);
        seed.zeroize();
        result
    }

    /// Parses an armored `hopak-mldsa87-seed-v1:<base64>` seed string (typically read from a `0600`
    /// file or CI secret environment variable, never from CLI arguments).
    pub fn from_armored(text: &str) -> Result<Self, CryptoError> {
        let line = first_content_line(text).ok_or(CryptoError::MalformedFormat {
            what: "ML-DSA-87 signing seed",
            reason: "empty input",
        })?;
        let encoded = line
            .strip_prefix(SEED_ARMOR_PREFIX)
            .ok_or(CryptoError::MalformedFormat {
                what: "ML-DSA-87 signing seed",
                reason: "missing hopak-mldsa87-seed-v1: prefix",
            })?;
        let mut decoded = BASE64_STD
            .decode(encoded.trim())
            .map_err(|source| CryptoError::InvalidBase64 {
                what: "ML-DSA-87 signing seed",
                source,
            })?;
        if decoded.len() != MLDSA87_SEED_LEN {
            let found = decoded.len();
            decoded.zeroize();
            return Err(CryptoError::InvalidLength {
                what: "ML-DSA-87 signing seed",
                expected: MLDSA87_SEED_LEN,
                found,
            });
        }
        let mut seed = [0_u8; MLDSA87_SEED_LEN];
        seed.copy_from_slice(&decoded);
        decoded.zeroize();
        let result = Self::from_bytes(seed);
        seed.zeroize();
        result
    }

    /// Serializes this seed in `hopak-mldsa87-seed-v1:<base64>` form inside a zeroizing string.
    pub fn to_armored(&self) -> zeroize::Zeroizing<String> {
        let encoded = zeroize::Zeroizing::new(BASE64_STD.encode(self.seed));
        zeroize::Zeroizing::new(format!("{SEED_ARMOR_PREFIX}{}", encoded.as_str()))
    }

    /// Derives the corresponding [`ReleasePublicKey`].
    pub fn public_key(&self) -> Result<ReleasePublicKey, CryptoError> {
        let kp = self.key_pair()?;
        ReleasePublicKey::from_raw(kp.public_key().as_ref())
    }

    /// Signs the domain-separated `SHA384SUMS` manifest for `tag` using `ML-DSA-87` and immediately
    /// self-verifies the signature before returning it.
    pub fn sign_manifest(&self, tag: &str, raw_sums: &[u8]) -> Result<ReleaseSignature, CryptoError> {
        let transcript = manifest_transcript(tag, raw_sums)?;
        let kp = self.key_pair()?;
        let mut sig_buf = vec![0_u8; MLDSA87_SIG_LEN];
        let written = kp
            .sign(&transcript, &mut sig_buf)
            .map_err(|_err| CryptoError::MlDsa {
                what: "ML-DSA-87 signing",
            })?;
        sig_buf.truncate(written);
        if sig_buf.len() != MLDSA87_SIG_LEN {
            return Err(CryptoError::InvalidLength {
                what: "ML-DSA-87 signature",
                expected: MLDSA87_SIG_LEN,
                found: sig_buf.len(),
            });
        }
        let sig = ReleaseSignature {
            fingerprint: self.pub_fingerprint.clone(),
            raw: sig_buf.into_boxed_slice(),
        };
        let pub_key = ReleasePublicKey::from_raw(kp.public_key().as_ref())?;
        pub_key.verify_manifest(tag, raw_sums, &sig)?;
        Ok(sig)
    }

    fn key_pair(&self) -> Result<PqdsaKeyPair, CryptoError> {
        PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &self.seed).map_err(|_err| {
            CryptoError::MlDsa {
                what: "ML-DSA-87 keypair derivation",
            }
        })
    }
}

impl fmt::Debug for ReleaseSigningSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReleaseSigningSeed(ML-DSA-87:{})", self.pub_fingerprint)
    }
}

/// Validated detached `ML-DSA-87` signature over a release's `SHA384SUMS` manifest.
#[derive(Clone, PartialEq, Eq)]
pub struct ReleaseSignature {
    fingerprint: String,
    raw: Box<[u8]>,
}

impl ReleaseSignature {
    /// Parses an armored `hopak-mldsa87-sig-v1:<fingerprint>:<base64>` signature document.
    pub fn from_armored(text: &str) -> Result<Self, CryptoError> {
        let line = first_content_line(text).ok_or(CryptoError::MalformedFormat {
            what: "ML-DSA-87 signature",
            reason: "empty input",
        })?;
        let rest = line
            .strip_prefix(SIG_ARMOR_PREFIX)
            .ok_or(CryptoError::MalformedFormat {
                what: "ML-DSA-87 signature",
                reason: "missing hopak-mldsa87-sig-v1: prefix",
            })?;
        let (fp, b64) = rest.split_once(':').ok_or(CryptoError::MalformedFormat {
            what: "ML-DSA-87 signature",
            reason: "missing fingerprint separator",
        })?;
        let fp = fp.trim();
        if fp.len() != 32 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CryptoError::MalformedFormat {
                what: "ML-DSA-87 signature",
                reason: "key fingerprint must be 32 hex characters",
            });
        }
        let decoded = BASE64_STD
            .decode(b64.trim())
            .map_err(|source| CryptoError::InvalidBase64 {
                what: "ML-DSA-87 signature",
                source,
            })?;
        if decoded.len() != MLDSA87_SIG_LEN {
            return Err(CryptoError::InvalidLength {
                what: "ML-DSA-87 signature",
                expected: MLDSA87_SIG_LEN,
                found: decoded.len(),
            });
        }
        Ok(Self {
            fingerprint: fp.to_ascii_uppercase(),
            raw: decoded.into_boxed_slice(),
        })
    }

    /// Serializes this signature as `hopak-mldsa87-sig-v1:<fingerprint>:<base64>\n`.
    pub fn to_armored(&self) -> String {
        format!(
            "{SIG_ARMOR_PREFIX}{}:{}\n",
            self.fingerprint,
            BASE64_STD.encode(&self.raw)
        )
    }

    /// Declared uppercase hexadecimal fingerprint of the signing key.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

impl fmt::Debug for ReleaseSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ReleaseSignature(ML-DSA-87:{}, {} bytes)",
            self.fingerprint,
            self.raw.len()
        )
    }
}

/// Verified map of release asset filename -> expected `SHA-384` digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedManifest {
    /// Release tag bound to the verified signature.
    pub tag: String,
    /// Uppercase fingerprint of the trusted `ML-DSA-87` key that verified this manifest.
    pub verified_by_fingerprint: String,
    /// Signed issuance Unix timestamp parsed from `# hopak-issued-at: <unix_ts>`, when present.
    pub issued_at: Option<u64>,
    /// Asset filename -> `SHA-384` digest mapping (deterministic `BTreeMap` order).
    pub digests: BTreeMap<String, Sha384Digest>,
}

/// Formats a canonical `# hopak-issued-at: <unix_ts>\n` header line for inclusion inside
/// `SHA384SUMS` before `ML-DSA-87` signing.
pub fn format_issued_at_header(unix_ts: u64) -> String {
    format!("{ISSUED_AT_HEADER_PREFIX} {unix_ts}\n")
}

impl VerifiedManifest {
    /// Looks up the expected `SHA-384` digest for `asset_name`.
    pub fn digest_for(&self, asset_name: &str) -> Result<Sha384Digest, CryptoError> {
        self.digests
            .get(asset_name)
            .copied()
            .ok_or_else(|| CryptoError::AssetMissingFromManifest {
                asset: asset_name.to_owned(),
            })
    }
}

/// Verifies `signature` over `(tag, raw_sums)` against `trusted_keys` **before** parsing `raw_sums`
/// into a [`VerifiedManifest`].
pub fn verify_and_parse_manifest(
    tag: &str,
    raw_sums: &[u8],
    signature: &ReleaseSignature,
    trusted_keys: &[ReleasePublicKey],
) -> Result<VerifiedManifest, CryptoError> {
    if trusted_keys.is_empty() {
        return Err(CryptoError::NoTrustedKeys);
    }
    let mut matched_fp: Option<String> = None;
    for key in trusted_keys {
        if key.verify_manifest(tag, raw_sums, signature).is_ok() {
            matched_fp = Some(key.fingerprint().to_owned());
            break;
        }
    }
    let Some(verified_by_fingerprint) = matched_fp else {
        return Err(CryptoError::SignatureRejected {
            tag: tag.to_owned(),
            fingerprint: signature.fingerprint().to_owned(),
        });
    };
    let text = std::str::from_utf8(raw_sums).map_err(|_err| CryptoError::InvalidManifest {
        line: 1,
        reason: "SHA384SUMS is not valid UTF-8",
    })?;
    let (digests, issued_at) = parse_sha384sums_with_metadata(text)?;
    Ok(VerifiedManifest {
        tag: tag.to_owned(),
        verified_by_fingerprint,
        issued_at,
        digests,
    })
}

/// Parses standard `sha384sum` lines (`<96 hex>  <filename>`) strictly, rejecting path traversal and
/// duplicate entries.
pub fn parse_sha384sums(text: &str) -> Result<BTreeMap<String, Sha384Digest>, CryptoError> {
    parse_sha384sums_with_metadata(text).map(|(digests, _issued_at)| digests)
}

/// Parses standard `sha384sum` lines together with an optional signed
/// `# hopak-issued-at: <unix_ts>` header comment.
pub fn parse_sha384sums_with_metadata(
    text: &str,
) -> Result<(BTreeMap<String, Sha384Digest>, Option<u64>), CryptoError> {
    let mut map = BTreeMap::new();
    let mut issued_at: Option<u64> = None;
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(raw_ts) = line.strip_prefix(ISSUED_AT_HEADER_PREFIX) {
            if issued_at.is_some() {
                return Err(CryptoError::InvalidManifest {
                    line: line_no,
                    reason: "duplicate # hopak-issued-at header",
                });
            }
            let ts = raw_ts
                .trim()
                .parse::<u64>()
                .map_err(|_err| CryptoError::InvalidManifest {
                    line: line_no,
                    reason: "invalid # hopak-issued-at Unix timestamp",
                })?;
            if ts == 0 {
                return Err(CryptoError::InvalidManifest {
                    line: line_no,
                    reason: "# hopak-issued-at timestamp must be positive",
                });
            }
            issued_at = Some(ts);
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if map.len() >= MAX_MANIFEST_ENTRIES {
            return Err(CryptoError::InvalidManifest {
                line: line_no,
                reason: "manifest exceeds maximum entry count",
            });
        }
        let Some((hex_part, rest)) = line.split_once(char::is_whitespace) else {
            return Err(CryptoError::InvalidManifest {
                line: line_no,
                reason: "expected '<sha384-hex>  <filename>'",
            });
        };
        let filename = rest.trim_start().trim_start_matches('*');
        validate_asset_filename(filename, line_no)?;
        let digest = Sha384Digest::from_hex(hex_part).map_err(|_err| CryptoError::InvalidManifest {
            line: line_no,
            reason: "invalid 96-character SHA-384 hex digest",
        })?;
        if map.insert(filename.to_owned(), digest).is_some() {
            return Err(CryptoError::InvalidManifest {
                line: line_no,
                reason: "duplicate asset filename",
            });
        }
    }
    if map.is_empty() {
        return Err(CryptoError::InvalidManifest {
            line: 1,
            reason: "manifest contains no asset entries",
        });
    }
    Ok((map, issued_at))
}

/// Loads all trusted `ML-DSA-87` release public keys from compiled-in [`OFFICIAL_RELEASE_KEYS`],
/// optional `extra_key_path`, and `keys_dir` (`*.pub`).
pub fn load_trusted_release_keys(
    extra_key_path: Option<&Path>,
    keys_dir: Option<&Path>,
) -> Result<Vec<ReleasePublicKey>, CryptoError> {
    let mut keys = Vec::new();
    for &armored in OFFICIAL_RELEASE_KEYS {
        keys.push(ReleasePublicKey::from_armored(armored)?);
    }
    if let Some(path) = extra_key_path {
        let text = std::fs::read_to_string(path).map_err(|source| CryptoError::ReadKeyFile {
            path: path.to_owned(),
            source,
        })?;
        keys.push(ReleasePublicKey::from_armored(&text)?);
    }
    if let Some(dir) = keys_dir
        && dir.is_dir()
    {
        let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
            .map_err(|source| CryptoError::ReadKeyFile {
                path: dir.to_owned(),
                source,
            })?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("pub"))
            .collect();
        entries.sort();
        for path in entries {
            let text = std::fs::read_to_string(&path).map_err(|source| CryptoError::ReadKeyFile {
                path: path.clone(),
                source,
            })?;
            keys.push(ReleasePublicKey::from_armored(&text)?);
        }
    }
    Ok(keys)
}

/// Strict semantic version (`MAJOR.MINOR.PATCH[-PRERELEASE]`) with `SemVer` 2.0.0 precedence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    /// Major version component.
    pub major: u64,
    /// Minor version component.
    pub minor: u64,
    /// Patch version component.
    pub patch: u64,
    /// Optional dot-separated pre-release identifiers (e.g. `rc.1`).
    pub pre: Vec<PreIdent>,
}

/// One dot-separated pre-release identifier in a [`SemVer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreIdent {
    /// Purely numeric identifier (compared numerically).
    Numeric(u64),
    /// Alphanumeric identifier (compared lexicographically in ASCII order).
    Alpha(String),
}

impl Ord for PreIdent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
            // SemVer 2.0.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric.
            (Self::Numeric(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Numeric(_)) => Ordering::Greater,
        }
    }
}

impl PartialOrd for PreIdent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl SemVer {
    /// Returns `true` if this version carries a pre-release suffix.
    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }

    /// Canonical version string without leading `v` (e.g. `0.2.0` or `0.2.0-rc.1`).
    pub fn to_version_string(&self) -> String {
        let mut out = format!("{}.{}.{}", self.major, self.minor, self.patch);
        if !self.pre.is_empty() {
            out.push('-');
            for (idx, ident) in self.pre.iter().enumerate() {
                if idx > 0 {
                    out.push('.');
                }
                match ident {
                    PreIdent::Numeric(n) => {
                        let _infallible = std::fmt::Write::write_fmt(&mut out, format_args!("{n}"));
                    }
                    PreIdent::Alpha(s) => out.push_str(s),
                }
            }
        }
        out
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_version_string())
    }
}

impl FromStr for SemVer {
    type Err = CryptoError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let trimmed = input.trim();
        let stripped = trimmed.strip_prefix('v').unwrap_or(trimmed);
        // Strip optional build metadata (`+...`), which does not affect precedence (SemVer §10).
        let (core_and_pre, _build) = stripped
            .split_once('+')
            .map_or_else(|| (stripped, None), |(left, right)| (left, Some(right)));
        let (core, pre_str) = core_and_pre
            .split_once('-')
            .map_or_else(|| (core_and_pre, None), |(left, right)| (left, Some(right)));
        let mut parts = core.split('.');
        let parse_num = |part: Option<&str>| -> Result<u64, CryptoError> {
            let s = part.ok_or_else(|| CryptoError::InvalidVersion {
                input: input.to_owned(),
            })?;
            if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
                return Err(CryptoError::InvalidVersion {
                    input: input.to_owned(),
                });
            }
            s.parse::<u64>().map_err(|_err| CryptoError::InvalidVersion {
                input: input.to_owned(),
            })
        };
        let major = parse_num(parts.next())?;
        let minor = parse_num(parts.next())?;
        let patch = parse_num(parts.next())?;
        if parts.next().is_some() {
            return Err(CryptoError::InvalidVersion {
                input: input.to_owned(),
            });
        }
        let mut pre = Vec::new();
        if let Some(pre_str) = pre_str {
            if pre_str.is_empty() {
                return Err(CryptoError::InvalidVersion {
                    input: input.to_owned(),
                });
            }
            for seg in pre_str.split('.') {
                if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    return Err(CryptoError::InvalidVersion {
                        input: input.to_owned(),
                    });
                }
                if seg.bytes().all(|b| b.is_ascii_digit()) {
                    if seg.len() > 1 && seg.starts_with('0') {
                        return Err(CryptoError::InvalidVersion {
                            input: input.to_owned(),
                        });
                    }
                    let num = seg.parse::<u64>().map_err(|_err| CryptoError::InvalidVersion {
                        input: input.to_owned(),
                    })?;
                    pre.push(PreIdent::Numeric(num));
                } else {
                    pre.push(PreIdent::Alpha(seg.to_owned()));
                }
            }
        }
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)) {
            Ordering::Equal => match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            },
            ord => ord,
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn manifest_transcript(tag: &str, raw_sums: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(CryptoError::MalformedFormat {
            what: "release tag",
            reason: "tag must be non-empty, <= 64 bytes, without NUL or control characters",
        });
    }
    let mut buf = Vec::with_capacity(MANIFEST_DOMAIN.len() + tag.len() + 1 + raw_sums.len());
    buf.extend_from_slice(MANIFEST_DOMAIN);
    buf.extend_from_slice(tag.as_bytes());
    buf.push(0);
    buf.extend_from_slice(raw_sums);
    Ok(buf)
}

fn validate_asset_filename(name: &str, line: usize) -> Result<(), CryptoError> {
    if name.is_empty() || name.len() > MAX_FILENAME_LEN {
        return Err(CryptoError::InvalidManifest {
            line,
            reason: "asset filename length out of bounds",
        });
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.starts_with('.') {
        return Err(CryptoError::InvalidManifest {
            line,
            reason: "asset filename contains forbidden path characters",
        });
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(CryptoError::InvalidManifest {
            line,
            reason: "asset filename contains disallowed character",
        });
    }
    Ok(())
}

fn key_fingerprint(raw_pub: &[u8]) -> String {
    let digest = Sha384::digest(raw_pub);
    let mut out = String::with_capacity(32);
    for &byte in digest.iter().take(16) {
        out.push(hex_nibble_upper(byte >> 4));
        out.push(hex_nibble_upper(byte & 0x0F));
    }
    out
}

fn first_content_line(text: &str) -> Option<&str> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
}

const fn hex_nibble_lower(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0',
    }
}

const fn hex_nibble_upper(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'A' + (n - 10)) as char,
        _ => '0',
    }
}

fn parse_hex_nibble(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CryptoError::MalformedFormat {
            what: "hex digest",
            reason: "non-hex character",
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa87_sign_verify_and_tag_binding() {
        let seed = ReleaseSigningSeed::generate().expect("generate ML-DSA-87 seed");
        let pub_key = seed.public_key().expect("derive public key");
        let pub_roundtrip =
            ReleasePublicKey::from_armored(&pub_key.to_armored()).expect("roundtrip armored pub");
        assert_eq!(pub_key, pub_roundtrip);

        let digest = Sha384Digest::of(b"fake-release-artifact-bytes");
        let sums = format!("{digest}  hopak_0.2.0_amd64.deb\n");
        let sig = seed
            .sign_manifest("v0.2.0", sums.as_bytes())
            .expect("sign manifest");
        let sig_roundtrip = ReleaseSignature::from_armored(&sig.to_armored()).expect("roundtrip armored sig");
        assert_eq!(sig, sig_roundtrip);

        let verified = verify_and_parse_manifest(
            "v0.2.0",
            sums.as_bytes(),
            &sig_roundtrip,
            std::slice::from_ref(&pub_key),
        )
        .expect("verify manifest");
        assert_eq!(verified.tag, "v0.2.0");
        assert_eq!(verified.verified_by_fingerprint, pub_key.fingerprint());
        assert_eq!(
            verified
                .digest_for("hopak_0.2.0_amd64.deb")
                .expect("lookup digest"),
            digest
        );

        // Tag substitution MUST fail cryptographically.
        let swapped = verify_and_parse_manifest(
            "v0.3.0",
            sums.as_bytes(),
            &sig_roundtrip,
            std::slice::from_ref(&pub_key),
        );
        assert!(
            matches!(swapped, Err(CryptoError::SignatureRejected { .. })),
            "{swapped:?}"
        );

        // Tampered manifest MUST fail before parsing.
        let tampered = format!("{digest}  hopak_0.2.0_arm64.deb\n");
        let bad = verify_and_parse_manifest("v0.2.0", tampered.as_bytes(), &sig_roundtrip, &[pub_key]);
        assert!(
            matches!(bad, Err(CryptoError::SignatureRejected { .. })),
            "{bad:?}"
        );
    }

    #[test]
    fn seed_debug_never_leaks_bytes_and_armored_roundtrips() {
        let seed = ReleaseSigningSeed::from_bytes([0x5A; MLDSA87_SEED_LEN]).expect("from bytes");
        let dbg = format!("{seed:?}");
        assert!(dbg.starts_with("ReleaseSigningSeed(ML-DSA-87:"), "{dbg}");
        assert!(!dbg.contains("5a5a"), "secret leaked in Debug: {dbg}");

        let armored = seed.to_armored();
        let reloaded = ReleaseSigningSeed::from_armored(&armored).expect("reload armored seed");
        assert_eq!(
            seed.public_key().expect("pk1").fingerprint(),
            reloaded.public_key().expect("pk2").fingerprint()
        );
    }

    #[test]
    fn sha384sums_rejects_path_traversal_and_duplicates() {
        let d = Sha384Digest::of(b"hello");
        let traversal = format!("{d}  ../etc/passwd\n");
        let _err = parse_sha384sums(&traversal).unwrap_err();

        let dup = format!("{d}  hopak.deb\n{d}  hopak.deb\n");
        let _err = parse_sha384sums(&dup).unwrap_err();
    }

    #[test]
    fn semver_ordering_follows_spec() {
        let v010: SemVer = "v0.1.0".parse().expect("v0.1.0");
        let v020_rc1: SemVer = "v0.2.0-rc.1".parse().expect("rc1");
        let v020_rc2: SemVer = "0.2.0-rc.2".parse().expect("rc2");
        let v020: SemVer = "v0.2.0".parse().expect("v0.2.0");
        let v100: SemVer = "1.0.0+build.42".parse().expect("v1.0.0");
        assert!(v010 < v020_rc1);
        assert!(v020_rc1 < v020_rc2);
        assert!(v020_rc2 < v020);
        assert!(v020 < v100);
        assert!(v020_rc1.is_prerelease());
        assert!(!v020.is_prerelease());
    }

    #[test]
    fn official_release_keys_parse_and_empty_keyset_fails_closed() {
        assert_eq!(OFFICIAL_RELEASE_KEYS.len(), 1);
        let keys = load_trusted_release_keys(None, None).expect("load compiled-in official keys");
        assert_eq!(keys.len(), OFFICIAL_RELEASE_KEYS.len());
        assert_eq!(keys[0].fingerprint(), "CB959B7DDC05AC9CC967EE76EADB919A");

        let seed = ReleaseSigningSeed::generate().expect("keygen");
        let sums = format!("{}  hopak.deb\n", Sha384Digest::of(b"payload"));
        let sig = seed.sign_manifest("v0.2.0", sums.as_bytes()).expect("sign");
        let err = verify_and_parse_manifest("v0.2.0", sums.as_bytes(), &sig, &[]).unwrap_err();
        assert!(matches!(err, CryptoError::NoTrustedKeys), "{err:?}");
    }
}
