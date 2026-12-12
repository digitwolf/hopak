//! Deterministic pure-Rust ASN.1 DER X.509 v3 certificate builder for `SelfIssued` and `OwnerCa`
//! `ML-DSA` participant certificates.

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, EcdsaKeyPair, KeyPair as _, PqdsaKeyPair, PqdsaSigningAlgorithm};
use hkdf::Hkdf;
use hopak_pki::{
    ChainVerifyError, LeafClaims, LeafUsage, PkiError, PkiKeyPair, PkiSigAlg, SignedCsr, SubjectAltName,
    TrustPolicy, TrustStore, build_csr, peer_mesh_dns_name,
};
use hopak_proto::{MeshId, SecurityPosture, WgPublicKey};
use hopak_trust::WgSecretKey;
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime, alg_id,
};
use sha2::{Digest as _, Sha256, Sha384};
use webpki::{
    BorrowedCertRevocationList, CertRevocationList, EndEntityCert, ExpirationPolicy, KeyUsage,
    RevocationCheckDepth, RevocationOptionsBuilder, UnknownStatusPolicy, anchor_from_trusted_cert,
};
use zeroize::Zeroizing;

use crate::error::QuinnError;
use crate::settings::{
    CaSecretSeed, CertMode, PqSig, QuicIdentitySeed, QuicSpkiCommit, QuinnSettings, SECRET_LEN,
};

/// Common Name of the offline Owner Root CA in `CertMode::OwnerCa`.
const ROOT_CA_CN: &str = "hopak-mesh-root-ca";
/// DNS Subject Alternative Name carried by every mesh participant certificate (`ServerName` for QUIC).
pub const PEER_SAN_DNS: &str = "peer.hopak.internal";
/// Prefix of the URI Subject Alternative Name binding a certificate to its `WgPublicKey`.
pub const PEER_URI_PREFIX: &str = "urn:hopak:peer:";

/// Legacy HKDF label deriving a node's `ML-DSA` keypair seed from its classical `WgSecretKey`.
const NODE_PQDSA_LABEL: &[u8] = b"hopak/v1/quic-node-mldsa";
/// Post-quantum v2 HKDF-SHA384 salt deriving a node's `ML-DSA` keypair seed from its independent
/// [`QuicIdentitySeed`] (`CRYPTO-01`).
const NODE_PQDSA_V2_SALT: &[u8] = b"hopak/v2/quic-node-mldsa";
/// HKDF label deriving an Owner Root CA's `ML-DSA` keypair seed.
const CA_PQDSA_LABEL: &[u8] = b"hopak/v1/quic-owner-ca-mldsa";
/// Serial-number hash label for Root CA certificates.
const CA_SERIAL_LABEL: &[u8] = b"hopak/v1/quic-ca-serial";
/// Serial-number hash label for participant leaf certificates.
const LEAF_SERIAL_LABEL: &[u8] = b"hopak/v1/quic-leaf-serial";
/// Serial-number hash label for outer TCP/443 TLS 1.3 cover certificates.
const TCP_COVER_SERIAL_LABEL: &[u8] = b"hopak/v1/tcp-cover-serial";

/// OID `2.5.4.3` (`id-at-commonName`).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.29.15` (`id-ce-keyUsage`).
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
/// OID `2.5.29.17` (`id-ce-subjectAltName`).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// OID `2.5.29.19` (`id-ce-basicConstraints`).
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
/// OID `2.5.29.20` (`id-ce-cRLNumber`).
const OID_CRL_NUMBER: &[u8] = &[0x55, 0x1D, 0x14];
/// OID `2.5.29.21` (`id-ce-cRLReasons`).
const OID_CRL_REASON: &[u8] = &[0x55, 0x1D, 0x15];
/// OID `2.5.29.37` (`id-ce-extKeyUsage`).
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
/// OID `1.3.6.1.5.5.7.3.1` (`id-kp-serverAuth`).
const OID_EKU_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// OID `1.3.6.1.5.5.7.3.2` (`id-kp-clientAuth`).
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// Soft periodic key/certificate rotation interval (90 days in seconds).
pub const CERT_ROTATION_SECS: u64 = 90 * 86_400;
/// Mandatory maximum lifetime of a participant certificate or CRL (360 days in seconds).
pub const CERT_MAX_LIFETIME_SECS: u64 = 360 * 86_400;
/// Minimum accepted participant certificate lifetime (1 day in seconds).
pub const MIN_CERT_LIFETIME_SECS: u64 = 86_400;
/// Maximum RFC 5280 certificate serial number length in bytes.
const MAX_CERT_SERIAL_LEN: usize = 20;

/// Fixed RFC 5280 `UTCTime` validity start for offline Root CA anchors (`2025-01-01T00:00:00Z`).
const ROOT_CA_NOT_BEFORE_UTC: &[u8] = b"250101000000Z";
/// Fixed RFC 5280 `UTCTime` validity end for offline Root CA anchors (`2049-12-31T23:59:59Z`).
const ROOT_CA_NOT_AFTER_UTC: &[u8] = b"491231235959Z";
/// Clock-skew grace subtracted from `notBefore` when minting short-lived leaf certificates (60 s).
const LEAF_CLOCK_SKEW_GRACE_SECS: u64 = 60;
/// Fallback Unix timestamp (`2026-01-01T00:00:00Z`) if system clock is before Unix epoch.
const FALLBACK_UNIX_SECS: u64 = 1_767_225_600;

/// Returns the current Unix wall-clock timestamp in seconds, falling back cleanly if pre-epoch.
fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(FALLBACK_UNIX_SECS, |d| d.as_secs())
}

/// Specific reason a leaf certificate's `notBefore`/`notAfter` validity window failed checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertValidityError {
    Malformed,
    ExceedsMaxLifetime,
    NotValidYet,
    Expired,
}

/// A single revoked certificate serial entry placed in an Owner-CA RFC 5280 X.509 v2 CRL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedCertEntry {
    /// Positive big-endian certificate serial number bytes (`1..=20` bytes, no leading zero sign byte).
    pub serial: Vec<u8>,
    /// Unix timestamp (seconds) when the certificate was revoked.
    pub revoked_at: u64,
    /// Optional RFC 5280 §5.3.1 `CRLReason` code (`0..=6`, excluding `7`).
    pub reason: Option<u8>,
}

/// A signed RFC 5280 X.509 v2 CRL issued by an [`OwnerCaSigner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedQuicCrl {
    /// Monotonically increasing RFC 5280 `cRLNumber` (`>= 1`).
    pub crl_number: u64,
    /// Unix timestamp (seconds) of `thisUpdate`.
    pub this_update: u64,
    /// Unix timestamp (seconds) of `nextUpdate`.
    pub next_update: u64,
    /// DER-encoded RFC 5280 `CertificateList`.
    pub crl_der: Vec<u8>,
    /// PEM-encoded RFC 5280 `CertificateList` (`-----BEGIN X509 CRL-----`).
    pub crl_pem: String,
}

/// Supported `webpki` verification algorithms for X.509 chains.
pub(crate) static WEBPKI_PQ_ALGS: &[&dyn rustls_pki_types::SignatureVerificationAlgorithm] =
    &[webpki::aws_lc_rs::ML_DSA_87, webpki::aws_lc_rs::ML_DSA_65];

/// A node's ready-to-use TLS 1.3 X.509 certificate chain, PKCS#8 v1 private key, and SPKI commitment.
#[derive(Debug)]
pub struct NodeCertBundle {
    /// DER-encoded X.509 v3 leaf certificate presented first in TLS 1.3 handshakes.
    pub cert_der: CertificateDer<'static>,
    /// Full ordered DER chain (`[leaf, intermediates...]`) transmitted in TLS 1.3 `Certificate`.
    pub chain_der: Vec<CertificateDer<'static>>,
    /// Seed-form PKCS#8 v1 private key handed to `rustls`.
    pub pkcs8_der: PrivatePkcs8KeyDer<'static>,
    /// DER-encoded `SubjectPublicKeyInfo` of the node's `ML-DSA` keypair.
    pub spki_der: Vec<u8>,
    /// 32-byte commitment over `spki_der`.
    pub spki_commit: QuicSpkiCommit,
}

/// Offline Owner Root CA signer used by `hopak admin` and tests to mint `CertMode::OwnerCa` certs.
#[derive(Debug)]
pub struct OwnerCaSigner {
    seed: CaSecretSeed,
    sig_alg: PqSig,
}

impl OwnerCaSigner {
    /// Creates an offline Owner Root CA signer from a 32-byte secret seed and `ML-DSA` variant.
    pub const fn new(seed: CaSecretSeed, sig_alg: PqSig) -> Self {
        Self { seed, sig_alg }
    }

    /// Deterministically builds the self-signed X.509 v3 Root CA certificate DER.
    ///
    /// # Errors
    ///
    /// Returns [`QuinnError::Crypto`] if `ML-DSA` key derivation or signing fails.
    pub fn root_ca_cert_der(&self) -> Result<CertificateDer<'static>, QuinnError> {
        let key_pair = self.key_pair()?;
        let alg = alg_identifier(self.sig_alg);
        let spki = encode_spki(alg, key_pair.public_key().as_ref());
        let serial = deterministic_serial(CA_SERIAL_LABEL, &spki);
        let dn = encode_common_name(ROOT_CA_CN);
        let extensions = encode_ca_extensions();
        let tbs = encode_tbs(
            &serial,
            alg,
            &dn,
            &encode_root_ca_validity(),
            &dn,
            &spki,
            &extensions,
        );
        let cert = sign_tbs(&key_pair, alg, &tbs)?;
        Ok(CertificateDer::from(cert))
    }

    /// Signs a participant X.509 v3 leaf certificate binding `peer_key` to `participant_spki_der`
    /// with a default [`CERT_ROTATION_SECS`] (90-day) validity window starting at current wall time.
    ///
    /// Deprecated in favor of [`Self::issue_participant_cert_at`] so callers pass an explicit
    /// timestamp and lifetime (`CRYPTO-07`).
    ///
    /// # Errors
    ///
    /// Returns [`QuinnError::Crypto`] or [`QuinnError::Certificate`] if signing or `webpki` chain
    /// self-verification fails.
    #[deprecated(
        note = "use issue_participant_cert_at with explicit timestamp and lifetime <= CERT_MAX_LIFETIME_SECS"
    )]
    pub fn issue_participant_cert(
        &self,
        peer_key: WgPublicKey,
        participant_spki_der: &[u8],
    ) -> Result<CertificateDer<'static>, QuinnError> {
        let not_before = current_unix_secs().saturating_sub(LEAF_CLOCK_SKEW_GRACE_SECS);
        self.issue_participant_cert_at(peer_key, participant_spki_der, not_before, CERT_ROTATION_SECS)
    }

    /// Signs a participant X.509 v3 leaf certificate with an explicit `[now_unix, now_unix + lifetime_secs]`
    /// validity window enforcing Hopak's 90-day soft rotation / 360-day mandatory maximum lifetime policy.
    ///
    /// Including `now_unix` in the deterministic serial input ensures every rotated certificate receives
    /// a distinct serial number so revoking an older certificate never collides with its replacement.
    ///
    /// # Errors
    ///
    /// Returns [`QuinnError::Certificate`] if `lifetime_secs` is outside
    /// `[MIN_CERT_LIFETIME_SECS, CERT_MAX_LIFETIME_SECS]` (`1..=360` days), if timestamps overflow,
    /// or if `webpki` chain self-verification fails.
    pub fn issue_participant_cert_at(
        &self,
        peer_key: WgPublicKey,
        participant_spki_der: &[u8],
        now_unix: u64,
        lifetime_secs: u64,
    ) -> Result<CertificateDer<'static>, QuinnError> {
        if !(MIN_CERT_LIFETIME_SECS..=CERT_MAX_LIFETIME_SECS).contains(&lifetime_secs) {
            return Err(QuinnError::Certificate {
                what: "participant certificate lifetime must be between 1 and 360 days",
            });
        }
        let not_after = now_unix
            .checked_add(lifetime_secs)
            .ok_or(QuinnError::Certificate {
                what: "participant certificate validity timestamp overflow",
            })?;
        let ca_pair = self.key_pair()?;
        let ca_cert = self.root_ca_cert_der()?;
        let alg = alg_identifier(self.sig_alg);
        let issuer_dn = encode_common_name(ROOT_CA_CN);
        let subject_dn = encode_common_name(&peer_cn(peer_key));
        let mut serial_input = Vec::with_capacity(32 + 8 + participant_spki_der.len());
        serial_input.extend_from_slice(peer_key.as_bytes());
        serial_input.extend_from_slice(&now_unix.to_be_bytes());
        serial_input.extend_from_slice(participant_spki_der);
        let serial = deterministic_serial(LEAF_SERIAL_LABEL, &serial_input);
        let validity = encode_validity_window(now_unix, not_after)?;
        let extensions = encode_leaf_extensions(peer_key);
        let tbs = encode_tbs(
            &serial,
            alg,
            &issuer_dn,
            &validity,
            &subject_dn,
            participant_spki_der,
            &extensions,
        );
        let leaf = CertificateDer::from(sign_tbs(&ca_pair, alg, &tbs)?);
        let check_now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(now_unix));
        verify_owner_ca_chain(&leaf, &ca_cert, check_now)?;
        Ok(leaf)
    }

    /// Signs a strict RFC 5280 X.509 v2 Certificate Revocation List (`CertificateList`) under this
    /// Owner Root CA's `ML-DSA` key.
    ///
    /// # Errors
    ///
    /// Returns [`QuinnError::Certificate`] if `crl_number == 0`, if `next_update <= this_update`, if
    /// the validity span exceeds `360` days, if any entry has an invalid serial/reason, or if the
    /// generated DER fails `webpki` structural parsing; returns [`QuinnError::Crypto`] on signing error.
    pub fn issue_crl(
        &self,
        crl_number: u64,
        this_update: u64,
        next_update: u64,
        entries: &[RevokedCertEntry],
    ) -> Result<SignedQuicCrl, QuinnError> {
        if crl_number == 0 {
            return Err(QuinnError::Certificate {
                what: "CRL number must be >= 1",
            });
        }
        let span =
            next_update
                .checked_sub(this_update)
                .filter(|&d| d > 0)
                .ok_or(QuinnError::Certificate {
                    what: "CRL nextUpdate must be strictly after thisUpdate",
                })?;
        if span > CERT_MAX_LIFETIME_SECS {
            return Err(QuinnError::Certificate {
                what: "CRL validity window must not exceed 360 days",
            });
        }

        let ca_pair = self.key_pair()?;
        let alg = alg_identifier(self.sig_alg);
        let issuer_dn = encode_common_name(ROOT_CA_CN);
        let this_update_der = encode_x509_time(this_update)?;
        let next_update_der = encode_x509_time(next_update)?;

        let mut tbs_body = Vec::with_capacity(256 + entries.len() * 48);
        // TBSCertList.version = v2 (INTEGER 1).
        tbs_body.extend_from_slice(&[0x02, 0x01, 0x01]);
        tbs_body.extend_from_slice(&der_tlv(0x30, alg.as_ref()));
        tbs_body.extend_from_slice(&issuer_dn);
        tbs_body.extend_from_slice(&this_update_der);
        tbs_body.extend_from_slice(&next_update_der);

        if !entries.is_empty() {
            let mut revoked_seq = Vec::with_capacity(entries.len() * 40);
            for entry in entries {
                let serial_der = encode_der_positive_int_bytes(&entry.serial)?;
                let rev_time_der = encode_x509_time(entry.revoked_at)?;
                let mut row = Vec::with_capacity(serial_der.len() + rev_time_der.len() + 24);
                row.extend_from_slice(&serial_der);
                row.extend_from_slice(&rev_time_der);
                if let Some(reason) = entry.reason {
                    if reason > 10 || reason == 7 {
                        return Err(QuinnError::Certificate {
                            what: "invalid RFC 5280 CRLReason code",
                        });
                    }
                    let reason_ext = encode_extension(OID_CRL_REASON, false, &[0x0A, 0x01, reason]);
                    row.extend_from_slice(&der_tlv(0x30, &reason_ext));
                }
                revoked_seq.extend_from_slice(&der_tlv(0x30, &row));
            }
            tbs_body.extend_from_slice(&der_tlv(0x30, &revoked_seq));
        }

        let crl_num_der = encode_der_u64(crl_number);
        let crl_num_ext = encode_extension(OID_CRL_NUMBER, false, &crl_num_der);
        let crl_exts = der_tlv(0xA0, &der_tlv(0x30, &crl_num_ext));
        tbs_body.extend_from_slice(&crl_exts);

        let tbs = der_tlv(0x30, &tbs_body);
        let crl_der = sign_tbs(&ca_pair, alg, &tbs)?;

        // Self-check DER structure with rustls-webpki.
        let _parsed =
            BorrowedCertRevocationList::from_der(&crl_der).map_err(|_err| QuinnError::Certificate {
                what: "generated X.509 v2 CRL failed webpki parsing",
            })?;

        let crl_pem = encode_pem("X509 CRL", &crl_der);
        Ok(SignedQuicCrl {
            crl_number,
            this_update,
            next_update,
            crl_der,
            crl_pem,
        })
    }

    fn key_pair(&self) -> Result<PqdsaKeyPair, QuinnError> {
        let derived = derive_seed(
            self.seed.expose_bytes(),
            CA_PQDSA_LABEL,
            self.sig_alg.as_str().as_bytes(),
        )?;
        PqdsaKeyPair::from_seed(signing_alg(self.sig_alg), derived.as_slice()).map_err(|_err| {
            QuinnError::Crypto {
                what: "CA ML-DSA keypair",
            }
        })
    }
}

/// Derives a node's post-quantum `ML-DSA` `SubjectPublicKeyInfo` DER from an independent
/// [`QuicIdentitySeed`] (`CRYPTO-01`), decoupling `ML-DSA` key material from the publicly exposed
/// `X25519` [`WgSecretKey`].
///
/// # Errors
///
/// Returns [`QuinnError::Crypto`] if `HKDF-SHA384` expansion or `ML-DSA` keypair derivation fails.
pub fn derive_participant_spki_from_seed(
    identity_seed: &QuicIdentitySeed,
    peer_key: WgPublicKey,
    sig_alg: PqSig,
) -> Result<Vec<u8>, QuinnError> {
    let key_pair = node_key_pair_from_seed(identity_seed, peer_key, sig_alg)?;
    Ok(encode_spki(
        alg_identifier(sig_alg),
        key_pair.public_key().as_ref(),
    ))
}

/// Builds a [`NodeCertBundle`] for `peer_key` using an independent [`QuicIdentitySeed`] according
/// to `settings` (`SelfIssued` or `OwnerCa`) (`CRYPTO-01`, `CRYPTO-07`).
///
/// `SelfIssued` leaf certificates carry a [`CERT_ROTATION_SECS`] (90-day) validity window;
/// `OwnerCa` leaf certificates are validated against the Owner Root CA, CRLs, and the mandatory
/// [`CERT_MAX_LIFETIME_SECS`] (360-day) cap.
///
/// # Errors
///
/// Returns [`QuinnError`] if `OwnerCa` material is missing, expired, exceeds 360 days, or does not
/// match `identity_seed`/`peer_key`, or if key generation fails.
pub fn build_node_cert_with_seed(
    peer_key: WgPublicKey,
    identity_seed: &QuicIdentitySeed,
    settings: &QuinnSettings,
) -> Result<NodeCertBundle, QuinnError> {
    let key_pair = node_key_pair_from_seed(identity_seed, peer_key, settings.pq_sig)?;
    build_node_cert_from_key_pair(peer_key, &key_pair, settings)
}

/// Legacy helper deriving a node's `SubjectPublicKeyInfo` DER from its classical [`WgSecretKey`].
///
/// **Security warning (`CRYPTO-01`):** Deriving `ML-DSA` keys directly from an `X25519`-exposed
/// `WgSecretKey` collapses post-quantum security to classical Curve25519 against a quantum
/// adversary. New callers MUST use [`QuicIdentitySeed`] with [`derive_participant_spki_from_seed`]
/// and [`build_node_cert_with_seed`].
///
/// # Errors
///
/// Returns [`QuinnError::Crypto`] if `ML-DSA` keypair derivation fails.
pub fn derive_participant_spki(secret: &WgSecretKey, sig_alg: PqSig) -> Result<Vec<u8>, QuinnError> {
    let peer_key = secret.public_key();
    let seed = derive_seed(secret.expose_bytes(), NODE_PQDSA_LABEL, peer_key.as_bytes())?;
    let key_pair = PqdsaKeyPair::from_seed(signing_alg(sig_alg), seed.as_slice()).map_err(|_err| {
        QuinnError::Crypto {
            what: "node ML-DSA keypair",
        }
    })?;
    Ok(encode_spki(
        alg_identifier(sig_alg),
        key_pair.public_key().as_ref(),
    ))
}

/// Legacy helper building a [`NodeCertBundle`] from a classical [`WgSecretKey`].
///
/// **Security warning (`CRYPTO-01`):** Prefer [`build_node_cert_with_seed`] with an independent
/// [`QuicIdentitySeed`] so `X25519` key compromise never exposes `ML-DSA` signing keys.
///
/// # Errors
///
/// Returns [`QuinnError`] if `OwnerCa` material is missing or mismatched, or if key generation fails.
pub fn build_node_cert(secret: &WgSecretKey, settings: &QuinnSettings) -> Result<NodeCertBundle, QuinnError> {
    let peer_key = secret.public_key();
    let seed = derive_seed(secret.expose_bytes(), NODE_PQDSA_LABEL, peer_key.as_bytes())?;
    let key_pair =
        PqdsaKeyPair::from_seed(signing_alg(settings.pq_sig), seed.as_slice()).map_err(|_err| {
            QuinnError::Crypto {
                what: "node ML-DSA keypair",
            }
        })?;
    build_node_cert_from_key_pair(peer_key, &key_pair, settings)
}

fn node_pqdsa_seed(
    identity_seed: &QuicIdentitySeed,
    peer_key: WgPublicKey,
    sig_alg: PqSig,
) -> Result<Zeroizing<[u8; SECRET_LEN]>, QuinnError> {
    let sig_label = sig_alg.as_str().as_bytes();
    let mut info = Vec::with_capacity(32 + sig_label.len());
    info.extend_from_slice(peer_key.as_bytes());
    info.extend_from_slice(sig_label);
    derive_seed_sha384(identity_seed.expose_bytes(), NODE_PQDSA_V2_SALT, &info)
}

fn node_key_pair_from_seed(
    identity_seed: &QuicIdentitySeed,
    peer_key: WgPublicKey,
    sig_alg: PqSig,
) -> Result<PqdsaKeyPair, QuinnError> {
    let derived = node_pqdsa_seed(identity_seed, peer_key, sig_alg)?;
    PqdsaKeyPair::from_seed(signing_alg(sig_alg), derived.as_slice()).map_err(|_err| QuinnError::Crypto {
        what: "node ML-DSA keypair",
    })
}

/// Builds a self-signed RFC 2986 PKCS#10 CSR (`CertificationRequest`) for `peer_key` from its
/// local [`QuicIdentitySeed`] without exposing any private key material.
///
/// When `mesh_id` is `Some(mid)`, the CSR requests
/// `<peer_hi>.<peer_lo>.m-<mesh_hi>.<mesh_lo>.mesh.hopak.internal` so a Name-Constrained Mesh
/// Sub-CA (`Option C`) can issue a mesh-isolated leaf certificate.
///
/// # Errors
///
/// Returns [`QuinnError::Crypto`] or [`QuinnError::Certificate`] if key derivation or CSR signing fails.
pub fn build_participant_csr(
    identity_seed: &QuicIdentitySeed,
    peer_key: WgPublicKey,
    sig_alg: PqSig,
    mesh_id: Option<MeshId>,
) -> Result<SignedCsr, QuinnError> {
    let derived = node_pqdsa_seed(identity_seed, peer_key, sig_alg)?;
    let pki_alg = match sig_alg {
        PqSig::MlDsa87 => PkiSigAlg::MlDsa87,
        PqSig::MlDsa65 => PkiSigAlg::MlDsa65,
    };
    let kp = PkiKeyPair::from_mldsa_seed(pki_alg, &derived).map_err(|_err| QuinnError::Crypto {
        what: "CSR ML-DSA keypair",
    })?;
    let dns = match mesh_id {
        Some(mid) => peer_mesh_dns_name(peer_key, mid),
        None => PEER_SAN_DNS.to_owned(),
    };
    let mut sans = vec![SubjectAltName::Dns(dns), SubjectAltName::Uri(peer_uri(peer_key))];
    if let Some(mid) = mesh_id {
        let mut mesh_sans = hopak_pki::LeafClaims::new()
            .with_mesh_id(mid)
            .to_uri_sans()
            .map_err(|_err| QuinnError::Certificate {
                what: "encoding mesh_id URI SAN for participant CSR",
            })?;
        sans.append(&mut mesh_sans);
    }
    build_csr(&kp, &peer_cn(peer_key), &sans).map_err(|_err| QuinnError::Certificate {
        what: "building participant PKCS#10 CSR",
    })
}

/// Resolves the effective plural [`TrustStore`] for `CertMode::OwnerCa` from `settings`.
pub(crate) fn resolve_owner_ca_trust_store(settings: &QuinnSettings) -> Result<TrustStore, QuinnError> {
    let store = if matches!(settings.ca_trust, TrustPolicy::OfficialOnly)
        && let Some(mat) = settings.owner_ca.as_ref()
        && !mat.root_ca_cert_der.is_empty()
    {
        TrustStore::from_policy(&TrustPolicy::Explicit {
            roots_der: vec![mat.root_ca_cert_der.clone()],
        })
        .map_err(|_err| QuinnError::Certificate {
            what: "owner-CA root certificate failed trust-anchor parsing",
        })?
    } else {
        TrustStore::from_policy(&settings.ca_trust).map_err(|_err| QuinnError::Certificate {
            what: "loading multi-root CA trust store failed",
        })?
    };
    Ok(store.with_require_three_tier(settings.require_three_tier))
}

pub(crate) fn verify_local_owner_ca_chain(
    store: &TrustStore,
    leaf: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    crl_ders: &[Vec<u8>],
    expected_mesh: Option<(WgPublicKey, MeshId)>,
    now: UnixTime,
) -> Result<(), QuinnError> {
    verify_cert_validity_window(leaf.as_ref(), now.as_secs(), CERT_MAX_LIFETIME_SECS).map_err(
        |err| match err {
            CertValidityError::Malformed => QuinnError::Certificate {
                what: "owner-CA certificate validity window is malformed",
            },
            CertValidityError::ExceedsMaxLifetime => QuinnError::Certificate {
                what: "owner-CA certificate validity exceeds 360-day maximum",
            },
            CertValidityError::NotValidYet => QuinnError::Certificate {
                what: "owner-CA certificate not valid yet",
            },
            CertValidityError::Expired => QuinnError::Certificate {
                what: "owner-CA certificate expired",
            },
        },
    )?;
    let mesh_sn = match expected_mesh {
        Some((pk, mid)) => Some(ServerName::try_from(peer_mesh_dns_name(pk, mid)).map_err(|_err| {
            QuinnError::Certificate {
                what: "invalid mesh DNS name",
            }
        })?),
        None => None,
    };
    store
        .verify_chain(
            leaf,
            intermediates,
            crl_ders,
            LeafUsage::MutualPeerAuth,
            mesh_sn.as_ref(),
            now,
        )
        .map_err(|err| match err {
            PkiError::Chain {
                kind: ChainVerifyError::Revoked,
            } => QuinnError::Certificate {
                what: "owner-CA certificate or intermediate CA revoked by CRL",
            },
            PkiError::Chain {
                kind: ChainVerifyError::CertExpired,
            } => QuinnError::Certificate {
                what: "owner-CA certificate expired",
            },
            PkiError::Chain {
                kind: ChainVerifyError::CrlExpired,
            } => QuinnError::Certificate {
                what: "owner-CA CRL expired",
            },
            PkiError::Chain {
                kind: ChainVerifyError::NameConstraintViolation,
            } => QuinnError::Certificate {
                what: "owner-CA certificate violated Sub-CA NameConstraints",
            },
            _ => QuinnError::Certificate {
                what: "owner-CA chain or CRL verification failed",
            },
        })
}

fn build_node_cert_from_key_pair(
    peer_key: WgPublicKey,
    key_pair: &PqdsaKeyPair,
    settings: &QuinnSettings,
) -> Result<NodeCertBundle, QuinnError> {
    let pkcs8_doc = key_pair.to_pkcs8v1().map_err(|_err| QuinnError::Crypto {
        what: "node PKCS#8 v1 key",
    })?;
    let pkcs8_der = PrivatePkcs8KeyDer::from(pkcs8_doc.as_ref().to_vec());
    let alg = alg_identifier(settings.pq_sig);
    let spki_der = encode_spki(alg, key_pair.public_key().as_ref());
    let spki_commit = QuicSpkiCommit::compute(&spki_der);

    let (cert_der, chain_der) = match settings.cert_mode {
        CertMode::SelfIssued => {
            let not_before = current_unix_secs().saturating_sub(LEAF_CLOCK_SKEW_GRACE_SECS);
            let not_after = not_before
                .checked_add(CERT_ROTATION_SECS)
                .ok_or(QuinnError::Certificate {
                    what: "self-issued certificate validity overflow",
                })?;
            let validity = encode_validity_window(not_before, not_after)?;
            let dn = encode_common_name(&peer_cn(peer_key));
            let mut serial_input = Vec::with_capacity(32 + 8 + spki_der.len());
            serial_input.extend_from_slice(peer_key.as_bytes());
            serial_input.extend_from_slice(&not_before.to_be_bytes());
            serial_input.extend_from_slice(&spki_der);
            let serial = deterministic_serial(LEAF_SERIAL_LABEL, &serial_input);
            let extensions = encode_leaf_extensions_with_posture(peer_key, settings.local_posture.as_ref());
            let tbs = encode_tbs(&serial, alg, &dn, &validity, &dn, &spki_der, &extensions);
            let cert = CertificateDer::from(sign_tbs(key_pair, alg, &tbs)?);
            let parsed = EndEntityCert::try_from(&cert).map_err(|_err| QuinnError::Certificate {
                what: "self-issued X.509 DER failed webpki parsing",
            })?;
            if parsed.subject_public_key_info().as_ref() != spki_der.as_slice() {
                return Err(QuinnError::Certificate {
                    what: "self-issued SPKI roundtrip mismatch",
                });
            }
            let chain = vec![cert.clone()];
            (cert, chain)
        }
        CertMode::OwnerCa => {
            let (leaf, intermediates) =
                if let Some((first, rest)) = settings.participant_chain_der.split_first() {
                    let inter: Vec<CertificateDer<'static>> =
                        rest.iter().map(|d| CertificateDer::from(d.clone())).collect();
                    (CertificateDer::from(first.clone()), inter)
                } else if let Some(material) = settings.owner_ca.as_ref() {
                    (
                        CertificateDer::from(material.participant_cert_der.clone()),
                        Vec::new(),
                    )
                } else {
                    return Err(QuinnError::MissingOwnerCaMaterial);
                };
            let parsed = EndEntityCert::try_from(&leaf).map_err(|_err| QuinnError::Certificate {
                what: "participant certificate DER is malformed",
            })?;
            if parsed.subject_public_key_info().as_ref() != spki_der.as_slice() {
                return Err(QuinnError::Certificate {
                    what: "participant certificate SPKI does not match node identity key",
                });
            }
            let extracted = extract_peer_key(&parsed).ok_or(QuinnError::Certificate {
                what: "participant certificate lacks urn:hopak:peer SAN URI",
            })?;
            if extracted != peer_key {
                return Err(QuinnError::PeerKeyMismatch {
                    expected: peer_key,
                    found: extracted,
                });
            }
            let store = resolve_owner_ca_trust_store(settings)?;
            let expected_mesh = settings.mesh_id.map(|mid| (peer_key, mid));
            verify_local_owner_ca_chain(
                &store,
                &leaf,
                &intermediates,
                &settings.owner_ca_crls,
                expected_mesh,
                UnixTime::now(),
            )?;
            let mut chain = Vec::with_capacity(1 + intermediates.len());
            chain.push(leaf.clone());
            chain.extend(intermediates);
            (leaf, chain)
        }
    };

    Ok(NodeCertBundle {
        cert_der,
        chain_der,
        pkcs8_der,
        spki_der,
        spki_commit,
    })
}

/// Builds a fresh, RFC 5280-valid self-signed ECDSA P-256 cover certificate for the outer TLS 1.3
/// TCP/443 fallback carrier (`designs/tcp-443-fallback.md` §2.1).
///
/// The outer certificate provides standard HTTPS transport camouflage only; cryptographic peer
/// authentication and CNSA 2.0 confidentiality remain enforced by `PeerStealthKeys` static-DH GMAC
/// and the inner `quinn` mTLS session.
pub(crate) fn build_tcp_cover_cert(
    sni: &str,
) -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>), QuinnError> {
    let rng = SystemRandom::new();
    let pkcs8_doc =
        EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng).map_err(|_err| {
            QuinnError::Crypto {
                what: "TCP fallback ECDSA P-256 keypair",
            }
        })?;
    let key_pair = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_doc.as_ref())
        .map_err(|_err| QuinnError::Crypto {
        what: "parsing TCP fallback ECDSA P-256 PKCS#8",
    })?;
    let spki_der = encode_spki(alg_id::ECDSA_P256, key_pair.public_key().as_ref());
    let cn = if sni.is_empty() {
        crate::settings::DEFAULT_TCP_FALLBACK_SNI
    } else {
        sni
    };
    let dn = encode_common_name(cn);
    let serial = deterministic_serial(TCP_COVER_SERIAL_LABEL, &spki_der);
    let extensions = encode_cover_leaf_extensions(cn);
    let not_before = current_unix_secs().saturating_sub(LEAF_CLOCK_SKEW_GRACE_SECS);
    let not_after = not_before
        .checked_add(CERT_ROTATION_SECS)
        .ok_or(QuinnError::Certificate {
            what: "TCP cover certificate validity overflow",
        })?;
    let validity = encode_validity_window(not_before, not_after)?;
    let tbs = encode_tbs(
        &serial,
        alg_id::ECDSA_SHA256,
        &dn,
        &validity,
        &dn,
        &spki_der,
        &extensions,
    );
    let sig = key_pair.sign(&rng, &tbs).map_err(|_err| QuinnError::Crypto {
        what: "signing TCP fallback ECDSA cover certificate",
    })?;
    let sig_alg = der_tlv(0x30, alg_id::ECDSA_SHA256.as_ref());
    let sig_bits = der_bit_string(0, sig.as_ref());
    let mut cert = Vec::with_capacity(tbs.len() + sig_alg.len() + sig_bits.len());
    cert.extend_from_slice(&tbs);
    cert.extend_from_slice(&sig_alg);
    cert.extend_from_slice(&sig_bits);
    let cert_der = CertificateDer::from(der_tlv(0x30, &cert));
    let _parsed = EndEntityCert::try_from(&cert_der).map_err(|_err| QuinnError::Certificate {
        what: "TCP fallback ECDSA cover cert failed webpki parsing",
    })?;
    let pkcs8_der = PrivatePkcs8KeyDer::from(pkcs8_doc.as_ref().to_vec());
    Ok((cert_der, pkcs8_der))
}

/// Verifies that `leaf` chains to `root_ca` under `ML-DSA` for both server and client auth.
pub(crate) fn verify_owner_ca_chain(
    leaf: &CertificateDer<'_>,
    root_ca: &CertificateDer<'_>,
    now: UnixTime,
) -> Result<(), QuinnError> {
    verify_owner_ca_chain_with_crls(leaf, root_ca, &[], now)
}

/// Verifies that `leaf` chains to `root_ca` under `ML-DSA` for both `serverAuth` and `clientAuth`,
/// enforcing any provided DER-encoded RFC 5280 X.509 v2 CRLs (checking CRL signature, `nextUpdate`,
/// and serial revocation status).
///
/// # Errors
///
/// Returns [`QuinnError::Certificate`] if the chain, validity window, CRL signature/freshness, or
/// revocation status check fails.
pub fn verify_owner_ca_chain_with_crls(
    leaf: &CertificateDer<'_>,
    root_ca: &CertificateDer<'_>,
    crl_ders: &[Vec<u8>],
    now: UnixTime,
) -> Result<(), QuinnError> {
    verify_cert_validity_window(leaf.as_ref(), now.as_secs(), CERT_MAX_LIFETIME_SECS).map_err(
        |err| match err {
            CertValidityError::Malformed => QuinnError::Certificate {
                what: "owner-CA certificate validity window is malformed",
            },
            CertValidityError::ExceedsMaxLifetime => QuinnError::Certificate {
                what: "owner-CA certificate validity exceeds 360-day maximum",
            },
            CertValidityError::NotValidYet => QuinnError::Certificate {
                what: "owner-CA certificate not valid yet",
            },
            CertValidityError::Expired => QuinnError::Certificate {
                what: "owner-CA certificate expired",
            },
        },
    )?;
    verify_owner_ca_chain_webpki(leaf, root_ca, crl_ders, now).map_err(|err| match err {
        webpki::Error::CertRevoked => QuinnError::Certificate {
            what: "owner-CA certificate revoked by CRL",
        },
        webpki::Error::CertExpired { .. } => QuinnError::Certificate {
            what: "owner-CA certificate expired",
        },
        webpki::Error::CertNotValidYet { .. } => QuinnError::Certificate {
            what: "owner-CA certificate not valid yet",
        },
        webpki::Error::CrlExpired { .. } => QuinnError::Certificate {
            what: "owner-CA CRL expired",
        },
        _ => QuinnError::Certificate {
            what: "owner-CA chain or CRL verification failed",
        },
    })
}

pub(crate) fn verify_owner_ca_chain_webpki(
    leaf: &CertificateDer<'_>,
    root_ca: &CertificateDer<'_>,
    crl_ders: &[Vec<u8>],
    now: UnixTime,
) -> Result<(), webpki::Error> {
    let anchor = anchor_from_trusted_cert(root_ca)?;
    let ee = EndEntityCert::try_from(leaf)?;
    let anchors = [anchor];

    let parsed_crls: Vec<CertRevocationList<'_>> = crl_ders
        .iter()
        .map(|der| BorrowedCertRevocationList::from_der(der).map(CertRevocationList::Borrowed))
        .collect::<Result<Vec<_>, _>>()?;
    let crl_refs: Vec<&CertRevocationList<'_>> = parsed_crls.iter().collect();

    for usage in [KeyUsage::server_auth(), KeyUsage::client_auth()] {
        let rev_opts = if crl_refs.is_empty() {
            None
        } else {
            let builder = RevocationOptionsBuilder::new(&crl_refs)
                .map_err(|_err| webpki::Error::UnknownRevocationStatus)?;
            Some(
                builder
                    .with_depth(RevocationCheckDepth::EndEntity)
                    .with_status_policy(UnknownStatusPolicy::Deny)
                    .with_expiration_policy(ExpirationPolicy::Enforce)
                    .build(),
            )
        };
        ee.verify_for_usage(WEBPKI_PQ_ALGS, &anchors, &[], now, usage, rev_opts, None)?;
    }
    Ok(())
}

/// Extracts the canonical minimal positive big-endian `serialNumber` bytes (without DER leading
/// sign `0x00`) from a DER-encoded X.509 certificate, enforcing strict ITU-T X.690 DER length and
/// minimal positive `INTEGER` encoding (`CRYPTO-15`).
///
/// # Errors
///
/// Returns [`QuinnError::Certificate`] if the DER structure is truncated, non-canonical, carries
/// trailing bytes, or holds a non-positive or oversized (`> 20` bytes) serial number.
pub fn extract_cert_serial(cert_der: impl AsRef<[u8]>) -> Result<Vec<u8>, QuinnError> {
    let (outer_tag, outer_val, outer_tail) = read_der_tlv(cert_der.as_ref())?;
    if outer_tag != 0x30 || !outer_tail.is_empty() {
        return Err(QuinnError::Certificate {
            what: "X.509 certificate outer tag is not a single SEQUENCE",
        });
    }
    let (tbs_tag, tbs_val, _) = read_der_tlv(outer_val)?;
    if tbs_tag != 0x30 {
        return Err(QuinnError::Certificate {
            what: "X.509 TBSCertificate is not SEQUENCE",
        });
    }
    let (first_tag, first_val, after_first) = read_der_tlv(tbs_val)?;
    let serial_bytes = if first_tag == 0xA0 {
        let (serial_tag, serial_val, _) = read_der_tlv(after_first)?;
        if serial_tag != 0x02 {
            return Err(QuinnError::Certificate {
                what: "X.509 serialNumber is not INTEGER",
            });
        }
        serial_val
    } else if first_tag == 0x02 {
        first_val
    } else {
        return Err(QuinnError::Certificate {
            what: "unexpected tag at start of TBSCertificate",
        });
    };
    let (&first_byte, rest) = serial_bytes.split_first().ok_or(QuinnError::Certificate {
        what: "X.509 serialNumber is empty",
    })?;
    // RFC 5280 §4.1.2.2 requires strictly positive serials; bit 7 set means negative two's complement.
    if (first_byte & 0x80) != 0 {
        return Err(QuinnError::Certificate {
            what: "X.509 serialNumber must be positive",
        });
    }
    // ITU-T X.690 §8.3 minimal DER INTEGER: leading 0x00 is legal ONLY when immediately followed by
    // a byte with bit 7 set (sign disambiguation).
    let trimmed = if first_byte == 0x00 {
        let Some(&second) = rest.first() else {
            return Err(QuinnError::Certificate {
                what: "X.509 serialNumber is zero",
            });
        };
        if (second & 0x80) == 0 {
            return Err(QuinnError::Certificate {
                what: "X.509 serialNumber has non-minimal DER leading zero",
            });
        }
        rest
    } else {
        serial_bytes
    };
    if trimmed.is_empty() || trimmed.len() > MAX_CERT_SERIAL_LEN {
        return Err(QuinnError::Certificate {
            what: "X.509 serialNumber is empty or exceeds 20 bytes",
        });
    }
    Ok(trimmed.to_vec())
}

/// Extracts `(not_before_unix, not_after_unix)` from a DER-encoded X.509 certificate's `Validity`
/// sequence (`CRYPTO-07`).
///
/// # Errors
///
/// Returns [`QuinnError::Certificate`] if the DER structure or RFC 5280 timestamps are malformed.
pub fn extract_cert_validity(cert_der: impl AsRef<[u8]>) -> Result<(u64, u64), QuinnError> {
    let (outer_tag, outer_val, outer_tail) = read_der_tlv(cert_der.as_ref())?;
    if outer_tag != 0x30 || !outer_tail.is_empty() {
        return Err(QuinnError::Certificate {
            what: "X.509 certificate outer tag is not a single SEQUENCE",
        });
    }
    let (tbs_tag, tbs_val, _) = read_der_tlv(outer_val)?;
    if tbs_tag != 0x30 {
        return Err(QuinnError::Certificate {
            what: "X.509 TBSCertificate is not SEQUENCE",
        });
    }
    let (first_tag, _first_val, after_first) = read_der_tlv(tbs_val)?;
    let after_serial = if first_tag == 0xA0 {
        let (serial_tag, _serial_val, rest) = read_der_tlv(after_first)?;
        if serial_tag != 0x02 {
            return Err(QuinnError::Certificate {
                what: "X.509 serialNumber is not INTEGER",
            });
        }
        rest
    } else if first_tag == 0x02 {
        after_first
    } else {
        return Err(QuinnError::Certificate {
            what: "unexpected tag at start of TBSCertificate",
        });
    };
    // signature AlgorithmIdentifier (SEQUENCE)
    let (sig_tag, _sig_val, after_sig) = read_der_tlv(after_serial)?;
    if sig_tag != 0x30 {
        return Err(QuinnError::Certificate {
            what: "X.509 signature AlgorithmIdentifier is not SEQUENCE",
        });
    }
    // issuer Name (SEQUENCE)
    let (issuer_tag, _issuer_val, after_issuer) = read_der_tlv(after_sig)?;
    if issuer_tag != 0x30 {
        return Err(QuinnError::Certificate {
            what: "X.509 issuer is not SEQUENCE",
        });
    }
    // validity Validity (SEQUENCE { notBefore Time, notAfter Time })
    let (val_tag, val_body, _) = read_der_tlv(after_issuer)?;
    if val_tag != 0x30 {
        return Err(QuinnError::Certificate {
            what: "X.509 validity is not SEQUENCE",
        });
    }
    let (start_tag, start_bytes, after_start) = read_der_tlv(val_body)?;
    let (end_tag, end_bytes, trailing) = read_der_tlv(after_start)?;
    if !trailing.is_empty() {
        return Err(QuinnError::Certificate {
            what: "X.509 validity has trailing fields",
        });
    }
    let not_before = parse_x509_time(start_tag, start_bytes)?;
    let not_after = parse_x509_time(end_tag, end_bytes)?;
    Ok((not_before, not_after))
}

/// Validates that a leaf certificate's validity window is well-formed, does not exceed
/// `max_lifetime_secs`, and covers `now_unix` (`CRYPTO-07`).
pub(crate) fn verify_cert_validity_window(
    cert_der: &[u8],
    now_unix: u64,
    max_lifetime_secs: u64,
) -> Result<(), CertValidityError> {
    let (not_before, not_after) =
        extract_cert_validity(cert_der).map_err(|_err| CertValidityError::Malformed)?;
    let Some(span) = not_after.checked_sub(not_before).filter(|&s| s > 0) else {
        return Err(CertValidityError::Malformed);
    };
    if span > max_lifetime_secs {
        return Err(CertValidityError::ExceedsMaxLifetime);
    }
    if now_unix < not_before {
        return Err(CertValidityError::NotValidYet);
    }
    if now_unix >= not_after {
        return Err(CertValidityError::Expired);
    }
    Ok(())
}

/// Formats a target-bound RFC 1035 DNS `ServerName` binding an outbound QUIC TLS 1.3 handshake to
/// the exact target `WgPublicKey` (and optional `MeshId` for Name-Constrained Mesh Sub-CAs).
pub(crate) fn peer_server_name_for(key: WgPublicKey, mesh_id: Option<MeshId>) -> String {
    match mesh_id {
        Some(mid) => peer_mesh_dns_name(key, mid),
        None => peer_server_name(key),
    }
}

/// Formats `<hex[0..32]>.<hex[32..64]>.peer.hopak.internal` (`CRYPTO-02`).
pub(crate) fn peer_server_name(key: WgPublicKey) -> String {
    use std::fmt::Write as _;

    let bytes = key.as_bytes();
    let mut out = String::with_capacity(64 + 2 + PEER_SAN_DNS.len());
    for byte in bytes.iter().take(16) {
        let _infallible = write!(out, "{byte:02x}");
    }
    out.push('.');
    for byte in bytes.iter().skip(16) {
        let _infallible = write!(out, "{byte:02x}");
    }
    out.push('.');
    out.push_str(PEER_SAN_DNS);
    out
}

/// Extracts `(WgPublicKey, Option<MeshId>)` from a `ServerName` produced by [`peer_server_name`] or
/// [`peer_server_name_for`] (`CRYPTO-02`).
pub(crate) fn parse_peer_server_name_with_mesh(
    server_name: &ServerName<'_>,
) -> Option<(WgPublicKey, Option<MeshId>)> {
    let ServerName::DnsName(dns) = server_name else {
        return None;
    };
    let host = dns.as_ref();
    if let Some(prefix) = host.strip_suffix(PEER_SAN_DNS).and_then(|s| s.strip_suffix('.')) {
        let (hi_hex, lo_hex) = prefix.split_once('.')?;
        if hi_hex.len() != 32 || lo_hex.len() != 32 {
            return None;
        }
        let mut combined = String::with_capacity(64);
        combined.push_str(hi_hex);
        combined.push_str(lo_hex);
        let bytes = decode_hex_32(&combined)?;
        return Some((WgPublicKey::from_bytes(bytes), None));
    }
    if let Some(prefix) = host
        .strip_suffix(hopak_pki::MESH_DNS_ZONE_SUFFIX)
        .and_then(|s| s.strip_suffix('.'))
    {
        let mut parts = prefix.split('.');
        let peer_hi = parts.next()?;
        let peer_lo = parts.next()?;
        let mesh_hi_prefixed = parts.next()?;
        let mesh_lo = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let mesh_hi = mesh_hi_prefixed.strip_prefix("m-")?;
        if peer_hi.len() != 32 || peer_lo.len() != 32 || mesh_hi.len() != 32 || mesh_lo.len() != 32 {
            return None;
        }
        let mut peer_hex = String::with_capacity(64);
        peer_hex.push_str(peer_hi);
        peer_hex.push_str(peer_lo);
        let mut mesh_hex = String::with_capacity(64);
        mesh_hex.push_str(mesh_hi);
        mesh_hex.push_str(mesh_lo);
        let peer_bytes = decode_hex_32(&peer_hex)?;
        let mesh_bytes = decode_hex_32(&mesh_hex)?;
        return Some((
            WgPublicKey::from_bytes(peer_bytes),
            Some(MeshId::from_bytes(mesh_bytes)),
        ));
    }
    None
}

/// Extracts the target `WgPublicKey` from a `ServerName` produced by [`peer_server_name`] (`CRYPTO-02`).
#[cfg(test)]
pub(crate) fn parse_peer_server_name(server_name: &ServerName<'_>) -> Option<WgPublicKey> {
    parse_peer_server_name_with_mesh(server_name).map(|(pk, _mesh)| pk)
}

/// Extracts the unique `WgPublicKey` encoded in `urn:hopak:peer:<HEX64>` of `cert`'s SAN URI
/// list. Returns `None` if absent, malformed, or duplicated (eliminating first-wins vs last-wins
/// parser differentials with `hopak_pki::extract_leaf_claims`).
pub(crate) fn extract_peer_key(cert: &EndEntityCert<'_>) -> Option<WgPublicKey> {
    let mut found: Option<WgPublicKey> = None;
    for uri in cert.valid_uri_names() {
        if let Some(hex_key) = uri.strip_prefix(PEER_URI_PREFIX) {
            let bytes = decode_hex_32(hex_key)?;
            let key = WgPublicKey::from_bytes(bytes);
            if found.is_some() {
                return None;
            }
            found = Some(key);
        }
    }
    found
}

/// Formats `urn:hopak:peer:<HEX64>`.
pub fn peer_uri(key: WgPublicKey) -> String {
    let mut out = String::with_capacity(PEER_URI_PREFIX.len() + 64);
    out.push_str(PEER_URI_PREFIX);
    for byte in key.as_bytes() {
        use std::fmt::Write as _;
        let _infallible = write!(out, "{byte:02X}");
    }
    out
}

fn peer_cn(key: WgPublicKey) -> String {
    let mut out = String::from("hopak-peer-");
    for byte in key.as_bytes().iter().take(8) {
        use std::fmt::Write as _;
        let _infallible = write!(out, "{byte:02X}");
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = [0_u8; 32];
    for (slot, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

const fn signing_alg(alg: PqSig) -> &'static PqdsaSigningAlgorithm {
    match alg {
        PqSig::MlDsa87 => &signature::ML_DSA_87_SIGNING,
        PqSig::MlDsa65 => &signature::ML_DSA_65_SIGNING,
    }
}

const fn alg_identifier(alg: PqSig) -> AlgorithmIdentifier {
    match alg {
        PqSig::MlDsa87 => alg_id::ML_DSA_87,
        PqSig::MlDsa65 => alg_id::ML_DSA_65,
    }
}

fn derive_seed(
    ikm: &[u8; SECRET_LEN],
    label: &[u8],
    context: &[u8],
) -> Result<Zeroizing<[u8; SECRET_LEN]>, QuinnError> {
    let hkdf = Hkdf::<Sha256>::new(Some(label), ikm);
    let mut out = Zeroizing::new([0_u8; SECRET_LEN]);
    hkdf.expand(context, out.as_mut_slice())
        .map_err(|_err| QuinnError::Crypto {
            what: "HKDF seed expansion",
        })?;
    Ok(out)
}

fn derive_seed_sha384(
    ikm: &[u8; SECRET_LEN],
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; SECRET_LEN]>, QuinnError> {
    let hkdf = Hkdf::<Sha384>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0_u8; SECRET_LEN]);
    hkdf.expand(info, out.as_mut_slice())
        .map_err(|_err| QuinnError::Crypto {
            what: "HKDF-SHA384 seed expansion",
        })?;
    Ok(out)
}

fn deterministic_serial(label: &[u8], data: &[u8]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(label);
    hasher.update(data);
    let digest = hasher.finalize();
    let mut serial = [0_u8; 16];
    for (dst, src) in serial.iter_mut().zip(digest.iter()) {
        *dst = *src;
    }
    // Clear bit 7 (positive two's-complement INTEGER) and set bit 0 (non-zero, minimal encoding).
    if let Some(first) = serial.first_mut() {
        *first = (*first & 0x7F) | 0x01;
    }
    serial
}

/// Encodes `SubjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier, BIT STRING }`.
fn encode_spki(alg: AlgorithmIdentifier, public_key: &[u8]) -> Vec<u8> {
    let alg_seq = der_tlv(0x30, alg.as_ref());
    let bit_string = der_bit_string(0, public_key);
    let mut inner = Vec::with_capacity(alg_seq.len() + bit_string.len());
    inner.extend_from_slice(&alg_seq);
    inner.extend_from_slice(&bit_string);
    der_tlv(0x30, &inner)
}

fn encode_common_name(cn: &str) -> Vec<u8> {
    let oid = der_tlv(0x06, OID_COMMON_NAME);
    let val = der_tlv(0x0C, cn.as_bytes());
    let mut atv = Vec::with_capacity(oid.len() + val.len());
    atv.extend_from_slice(&oid);
    atv.extend_from_slice(&val);
    let seq = der_tlv(0x30, &atv);
    let set = der_tlv(0x31, &seq);
    der_tlv(0x30, &set)
}

fn encode_root_ca_validity() -> Vec<u8> {
    let nb = der_tlv(0x17, ROOT_CA_NOT_BEFORE_UTC);
    let na = der_tlv(0x17, ROOT_CA_NOT_AFTER_UTC);
    let mut inner = Vec::with_capacity(nb.len() + na.len());
    inner.extend_from_slice(&nb);
    inner.extend_from_slice(&na);
    der_tlv(0x30, &inner)
}

fn encode_validity_window(not_before: u64, not_after: u64) -> Result<Vec<u8>, QuinnError> {
    let nb = encode_x509_time(not_before)?;
    let na = encode_x509_time(not_after)?;
    let mut inner = Vec::with_capacity(nb.len() + na.len());
    inner.extend_from_slice(&nb);
    inner.extend_from_slice(&na);
    Ok(der_tlv(0x30, &inner))
}

fn encode_x509_time(unix_secs: u64) -> Result<Vec<u8>, QuinnError> {
    use std::fmt::Write as _;

    let days = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days)?;
    let mut text = String::with_capacity(15);
    if (1950..=2049).contains(&year) {
        let yy = year % 100;
        let _infallible = write!(text, "{yy:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x17, text.as_bytes()))
    } else if (2050..=9999).contains(&year) {
        let _infallible = write!(
            text,
            "{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z"
        );
        Ok(der_tlv(0x18, text.as_bytes()))
    } else {
        Err(QuinnError::Certificate {
            what: "X.509 timestamp year out of RFC 5280 range",
        })
    }
}

fn civil_from_days(days_since_epoch: u64) -> Result<(u32, u32, u32), QuinnError> {
    let z = i64::try_from(days_since_epoch)
        .ok()
        .and_then(|d| d.checked_add(719_468))
        .ok_or(QuinnError::Certificate {
            what: "X.509 timestamp overflow",
        })?;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z.rem_euclid(146_097)).map_err(|_err| QuinnError::Certificate {
        what: "X.509 timestamp calculation",
    })?;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe)
        .ok()
        .and_then(|val| era.checked_mul(400).and_then(|base| base.checked_add(val)))
        .ok_or(QuinnError::Certificate {
            what: "X.509 timestamp year overflow",
        })?;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    let year_u32 = u32::try_from(year).map_err(|_err| QuinnError::Certificate {
        what: "X.509 timestamp year negative",
    })?;
    let month_u32 = u32::try_from(month).map_err(|_err| QuinnError::Certificate {
        what: "X.509 timestamp month invalid",
    })?;
    let day_u32 = u32::try_from(day).map_err(|_err| QuinnError::Certificate {
        what: "X.509 timestamp day invalid",
    })?;
    Ok((year_u32, month_u32, day_u32))
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    let mut acc = 0_u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn days_from_civil(year: u32, month: u32, day: u32) -> Result<u64, QuinnError> {
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return Err(QuinnError::Certificate {
            what: "X.509 calendar date out of range",
        });
    }
    let y_base = i64::from(year) - i64::from(month <= 2);
    let era = y_base.div_euclid(400);
    let yoe = u64::try_from(y_base.rem_euclid(400)).map_err(|_err| QuinnError::Certificate {
        what: "X.509 year-of-era invalid",
    })?;
    let m = u64::from(if month > 2 { month - 3 } else { month + 9 });
    let doy = (153 * m + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era
        .checked_mul(146_097)
        .and_then(|v| v.checked_add(i64::try_from(doe).ok()?))
        .and_then(|v| v.checked_sub(719_468))
        .ok_or(QuinnError::Certificate {
            what: "X.509 timestamp overflow",
        })?;
    u64::try_from(days).map_err(|_err| QuinnError::Certificate {
        what: "X.509 timestamp precedes Unix epoch",
    })
}

fn parse_x509_time(tag: u8, bytes: &[u8]) -> Result<u64, QuinnError> {
    let (year, rest) = match tag {
        0x17 => {
            // RFC 5280 §4.1.2.5.1 UTCTime: YYMMDDHHMMSSZ (13 bytes), 1950..=2049.
            if bytes.len() != 13 || bytes.last() != Some(&b'Z') {
                return Err(QuinnError::Certificate {
                    what: "malformed X.509 UTCTime",
                });
            }
            let yy = bytes
                .get(..2)
                .and_then(parse_ascii_digits)
                .ok_or(QuinnError::Certificate {
                    what: "non-numeric X.509 UTCTime year",
                })?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, bytes.get(2..12).unwrap_or_default())
        }
        0x18 => {
            // RFC 5280 §4.1.2.5.2 GeneralizedTime: YYYYMMDDHHMMSSZ (15 bytes), >= 2050.
            if bytes.len() != 15 || bytes.last() != Some(&b'Z') {
                return Err(QuinnError::Certificate {
                    what: "malformed X.509 GeneralizedTime",
                });
            }
            let year = bytes
                .get(..4)
                .and_then(parse_ascii_digits)
                .ok_or(QuinnError::Certificate {
                    what: "non-numeric X.509 GeneralizedTime year",
                })?;
            if year < 2050 {
                return Err(QuinnError::Certificate {
                    what: "RFC 5280 requires UTCTime for years before 2050",
                });
            }
            (year, bytes.get(4..14).unwrap_or_default())
        }
        _ => {
            return Err(QuinnError::Certificate {
                what: "unexpected ASN.1 tag in X.509 Validity",
            });
        }
    };
    let month = rest
        .get(0..2)
        .and_then(parse_ascii_digits)
        .ok_or(QuinnError::Certificate {
            what: "invalid X.509 month",
        })?;
    let day = rest
        .get(2..4)
        .and_then(parse_ascii_digits)
        .ok_or(QuinnError::Certificate {
            what: "invalid X.509 day",
        })?;
    let hour = rest
        .get(4..6)
        .and_then(parse_ascii_digits)
        .ok_or(QuinnError::Certificate {
            what: "invalid X.509 hour",
        })?;
    let minute = rest
        .get(6..8)
        .and_then(parse_ascii_digits)
        .ok_or(QuinnError::Certificate {
            what: "invalid X.509 minute",
        })?;
    let second = rest
        .get(8..10)
        .and_then(parse_ascii_digits)
        .ok_or(QuinnError::Certificate {
            what: "invalid X.509 second",
        })?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err(QuinnError::Certificate {
            what: "X.509 time-of-day out of range",
        });
    }
    let days = days_from_civil(year, month, day)?;
    days.checked_mul(86_400)
        .and_then(|s| s.checked_add(u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second)))
        .ok_or(QuinnError::Certificate {
            what: "X.509 timestamp seconds overflow",
        })
}

fn encode_der_positive_int_bytes(raw: &[u8]) -> Result<Vec<u8>, QuinnError> {
    let first_nonzero = raw.iter().position(|&b| b != 0);
    let Some(start) = first_nonzero else {
        return Err(QuinnError::Certificate {
            what: "certificate serial must be positive and non-empty",
        });
    };
    let trimmed = raw.get(start..).unwrap_or_default();
    if trimmed.is_empty() || trimmed.len() > MAX_CERT_SERIAL_LEN {
        return Err(QuinnError::Certificate {
            what: "certificate serial length must be 1..=20 bytes",
        });
    }
    let needs_pad = trimmed.first().is_some_and(|&b| b & 0x80 != 0);
    let mut payload = Vec::with_capacity(trimmed.len() + usize::from(needs_pad));
    if needs_pad {
        payload.push(0x00);
    }
    payload.extend_from_slice(trimmed);
    Ok(der_tlv(0x02, &payload))
}

fn encode_der_u64(val: u64) -> Vec<u8> {
    if val == 0 {
        return der_tlv(0x02, &[0x00]);
    }
    let be = val.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    let trimmed = be.get(start..).unwrap_or(&[0x00]);
    let needs_pad = trimmed.first().is_some_and(|&b| b & 0x80 != 0);
    let mut payload = Vec::with_capacity(trimmed.len() + usize::from(needs_pad));
    if needs_pad {
        payload.push(0x00);
    }
    payload.extend_from_slice(trimmed);
    der_tlv(0x02, &payload)
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), QuinnError> {
    let (&tag, rest) = input.split_first().ok_or(QuinnError::Certificate {
        what: "truncated DER TLV tag",
    })?;
    let (&first_len, rest) = rest.split_first().ok_or(QuinnError::Certificate {
        what: "truncated DER TLV length",
    })?;
    let (len, after_len) = if first_len < 0x80 {
        (usize::from(first_len), rest)
    } else {
        let num_octets = usize::from(first_len & 0x7F);
        if num_octets == 0 || num_octets > 4 {
            return Err(QuinnError::Certificate {
                what: "invalid DER TLV definite length",
            });
        }
        let (len_bytes, tail) = rest.split_at_checked(num_octets).ok_or(QuinnError::Certificate {
            what: "truncated DER TLV multi-byte length",
        })?;
        // ITU-T X.690 §10.1 canonical DER length: no leading zero length octets, and long form
        // is forbidden for lengths < 128.
        if len_bytes.first() == Some(&0x00) {
            return Err(QuinnError::Certificate {
                what: "non-minimal DER TLV length (leading zero octet)",
            });
        }
        let mut acc: usize = 0;
        for &b in len_bytes {
            acc = (acc << 8) | usize::from(b);
        }
        if acc < 0x80 {
            return Err(QuinnError::Certificate {
                what: "non-minimal DER TLV length (long form for < 128)",
            });
        }
        (acc, tail)
    };
    let (value, trailing) = after_len.split_at_checked(len).ok_or(QuinnError::Certificate {
        what: "truncated DER TLV payload",
    })?;
    Ok((tag, value, trailing))
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    let (chunks, rem) = der.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        for shift in [18, 12, 6, 0] {
            let idx = usize::try_from((n >> shift) & 0x3F).unwrap_or(0);
            if let Some(&ch) = TABLE.get(idx) {
                b64.push(char::from(ch));
            }
        }
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            for shift in [18, 12] {
                let idx = usize::try_from((n >> shift) & 0x3F).unwrap_or(0);
                if let Some(&ch) = TABLE.get(idx) {
                    b64.push(char::from(ch));
                }
            }
            b64.push_str("==");
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            for shift in [18, 12, 6] {
                let idx = usize::try_from((n >> shift) & 0x3F).unwrap_or(0);
                if let Some(&ch) = TABLE.get(idx) {
                    b64.push(char::from(ch));
                }
            }
            b64.push('=');
        }
        _ => {}
    }

    let mut out = String::with_capacity(label.len() * 2 + b64.len() + b64.len() / 64 + 32);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for line in b64.as_bytes().chunks(64) {
        if let Ok(s) = std::str::from_utf8(line) {
            out.push_str(s);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

fn encode_ca_extensions() -> Vec<u8> {
    // BasicConstraints: cA = TRUE, pathLenConstraint = 0.
    let bc_val = der_tlv(0x30, &[0x01, 0x01, 0xFF, 0x02, 0x01, 0x00]);
    let bc_ext = encode_extension(OID_BASIC_CONSTRAINTS, true, &bc_val);
    // KeyUsage: keyCertSign (bit 5) | cRLSign (bit 6) -> 0x06 with 1 unused bit.
    let ku_val = der_bit_string(1, &[0x06]);
    let ku_ext = encode_extension(OID_KEY_USAGE, true, &ku_val);
    let mut seq = Vec::with_capacity(bc_ext.len() + ku_ext.len());
    seq.extend_from_slice(&bc_ext);
    seq.extend_from_slice(&ku_ext);
    der_tlv(0xA3, &der_tlv(0x30, &seq))
}

fn encode_leaf_extensions(peer_key: WgPublicKey) -> Vec<u8> {
    encode_leaf_extensions_with_posture(peer_key, None)
}

fn encode_leaf_extensions_with_posture(
    peer_key: WgPublicKey,
    local_posture: Option<&SecurityPosture>,
) -> Vec<u8> {
    // BasicConstraints: cA = FALSE (omitted per DER DEFAULT rule -> empty SEQUENCE).
    let bc_val = der_tlv(0x30, &[]);
    let bc_ext = encode_extension(OID_BASIC_CONSTRAINTS, true, &bc_val);
    // KeyUsage: digitalSignature (bit 0) -> 0x80 with 7 unused bits.
    let ku_val = der_bit_string(7, &[0x80]);
    let ku_ext = encode_extension(OID_KEY_USAGE, true, &ku_val);
    // ExtKeyUsage: serverAuth + clientAuth.
    let server_auth = der_tlv(0x06, OID_EKU_SERVER_AUTH);
    let client_auth = der_tlv(0x06, OID_EKU_CLIENT_AUTH);
    let mut eku_inner = Vec::with_capacity(server_auth.len() + client_auth.len());
    eku_inner.extend_from_slice(&server_auth);
    eku_inner.extend_from_slice(&client_auth);
    let eku_ext = encode_extension(OID_EXT_KEY_USAGE, false, &der_tlv(0x30, &eku_inner));
    // SubjectAltName: dNSName [2] + uniformResourceIdentifier [6] (+ optional SPV posture URIs).
    let dns_gn = der_tlv(0x82, PEER_SAN_DNS.as_bytes());
    let uri = peer_uri(peer_key);
    let uri_gn = der_tlv(0x86, uri.as_bytes());
    let mut san_inner = Vec::with_capacity(dns_gn.len() + uri_gn.len() + 128);
    san_inner.extend_from_slice(&dns_gn);
    san_inner.extend_from_slice(&uri_gn);
    if let Some(posture) = local_posture
        && let Ok(extra_sans) = LeafClaims::new().with_posture(posture.clone()).to_uri_sans()
    {
        for san in extra_sans {
            if let Ok(encoded) = san.to_der() {
                san_inner.extend_from_slice(&encoded);
            }
        }
    }
    let san_ext = encode_extension(OID_SUBJECT_ALT_NAME, false, &der_tlv(0x30, &san_inner));

    let mut seq = Vec::with_capacity(bc_ext.len() + ku_ext.len() + eku_ext.len() + san_ext.len());
    seq.extend_from_slice(&bc_ext);
    seq.extend_from_slice(&ku_ext);
    seq.extend_from_slice(&eku_ext);
    seq.extend_from_slice(&san_ext);
    der_tlv(0xA3, &der_tlv(0x30, &seq))
}

fn encode_cover_leaf_extensions(dns_name: &str) -> Vec<u8> {
    let bc_val = der_tlv(0x30, &[]);
    let bc_ext = encode_extension(OID_BASIC_CONSTRAINTS, true, &bc_val);
    let ku_val = der_bit_string(7, &[0x80]);
    let ku_ext = encode_extension(OID_KEY_USAGE, true, &ku_val);
    let server_auth = der_tlv(0x06, OID_EKU_SERVER_AUTH);
    let eku_ext = encode_extension(OID_EXT_KEY_USAGE, false, &der_tlv(0x30, &server_auth));
    let dns_gn = der_tlv(0x82, dns_name.as_bytes());
    let san_ext = encode_extension(OID_SUBJECT_ALT_NAME, false, &der_tlv(0x30, &dns_gn));
    let mut seq = Vec::with_capacity(bc_ext.len() + ku_ext.len() + eku_ext.len() + san_ext.len());
    seq.extend_from_slice(&bc_ext);
    seq.extend_from_slice(&ku_ext);
    seq.extend_from_slice(&eku_ext);
    seq.extend_from_slice(&san_ext);
    der_tlv(0xA3, &der_tlv(0x30, &seq))
}

fn encode_extension(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid = der_tlv(0x06, oid_bytes);
    let octets = der_tlv(0x04, value_der);
    let mut inner = Vec::with_capacity(oid.len() + 4 + octets.len());
    inner.extend_from_slice(&oid);
    if critical {
        inner.extend_from_slice(&[0x01, 0x01, 0xFF]);
    }
    inner.extend_from_slice(&octets);
    der_tlv(0x30, &inner)
}

fn encode_tbs(
    serial: &[u8; 16],
    alg: AlgorithmIdentifier,
    issuer_dn: &[u8],
    validity: &[u8],
    subject_dn: &[u8],
    spki_der: &[u8],
    extensions: &[u8],
) -> Vec<u8> {
    let version = [0xA0, 0x03, 0x02, 0x01, 0x02];
    let serial_der = der_tlv(0x02, serial);
    let sig_alg = der_tlv(0x30, alg.as_ref());
    let mut body = Vec::with_capacity(
        version.len()
            + serial_der.len()
            + sig_alg.len()
            + issuer_dn.len()
            + validity.len()
            + subject_dn.len()
            + spki_der.len()
            + extensions.len(),
    );
    body.extend_from_slice(&version);
    body.extend_from_slice(&serial_der);
    body.extend_from_slice(&sig_alg);
    body.extend_from_slice(issuer_dn);
    body.extend_from_slice(validity);
    body.extend_from_slice(subject_dn);
    body.extend_from_slice(spki_der);
    body.extend_from_slice(extensions);
    der_tlv(0x30, &body)
}

fn sign_tbs(key_pair: &PqdsaKeyPair, alg: AlgorithmIdentifier, tbs: &[u8]) -> Result<Vec<u8>, QuinnError> {
    let sig_len = key_pair.algorithm().signature_len();
    let mut sig = vec![0_u8; sig_len];
    let written = key_pair.sign(tbs, &mut sig).map_err(|_err| QuinnError::Crypto {
        what: "signing X.509 TBSCertificate",
    })?;
    sig.truncate(written);
    let sig_alg = der_tlv(0x30, alg.as_ref());
    let sig_bits = der_bit_string(0, &sig);
    let mut cert = Vec::with_capacity(tbs.len() + sig_alg.len() + sig_bits.len());
    cert.extend_from_slice(tbs);
    cert.extend_from_slice(&sig_alg);
    cert.extend_from_slice(&sig_bits);
    Ok(der_tlv(0x30, &cert))
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + bytes.len());
    payload.push(unused_bits);
    payload.extend_from_slice(bytes);
    der_tlv(0x03, &payload)
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(5 + len);
    out.push(tag);
    if let Ok(short) = u8::try_from(len) {
        if short < 128 {
            out.push(short);
        } else {
            out.push(0x81);
            out.push(short);
        }
    } else if let Ok(med) = u16::try_from(len) {
        out.push(0x82);
        out.extend_from_slice(&med.to_be_bytes());
    } else {
        out.push(0x83);
        let [_, b1, b2, b3] = u32::try_from(len).unwrap_or(0).to_be_bytes();
        out.extend_from_slice(&[b1, b2, b3]);
    }
    out.extend_from_slice(value);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_cert_with_serial_tlv(serial_tlv: &[u8]) -> Vec<u8> {
        let tbs = der_tlv(0x30, serial_tlv);
        der_tlv(0x30, &tbs)
    }

    #[test]
    fn der_length_and_serial_parsing_enforce_canonical_minimal_encoding() {
        // Non-minimal long-form length for < 128 (`0x81 0x05`) must be rejected (CRYPTO-15).
        let non_minimal_short = [0x02, 0x81, 0x01, 0x01];
        let _err = read_der_tlv(&non_minimal_short).expect_err("non-minimal short length rejected");

        // Leading zero octet in multi-byte length (`0x82 0x00 0x80`) must be rejected.
        let mut leading_zero_len = vec![0x04, 0x82, 0x00, 0x80];
        leading_zero_len.resize(leading_zero_len.len() + 0x80, 0xAA);
        let _err = read_der_tlv(&leading_zero_len).expect_err("leading zero length rejected");

        // Valid minimal 128-byte length (`0x81 0x80`) succeeds.
        let mut minimal_128 = vec![0x04, 0x81, 0x80];
        minimal_128.resize(minimal_128.len() + 0x80, 0xBB);
        let (tag, val, tail) = read_der_tlv(&minimal_128).expect("canonical 128-byte TLV");
        assert_eq!(tag, 0x04);
        assert_eq!(val.len(), 0x80);
        assert!(tail.is_empty(), "{tail:?}");

        // Canonical sign-padded positive serial (`0x00 0x80`) normalizes to `[0x80]`.
        let valid_padded = wrap_cert_with_serial_tlv(&[0x02, 0x02, 0x00, 0x80]);
        assert_eq!(
            extract_cert_serial(&valid_padded).expect("valid padded"),
            vec![0x80]
        );

        // Non-minimal leading zero (`0x00 0x01`) is rejected.
        let non_minimal_serial = wrap_cert_with_serial_tlv(&[0x02, 0x02, 0x00, 0x01]);
        let _err = extract_cert_serial(&non_minimal_serial).expect_err("non-minimal serial rejected");

        // Negative two's-complement serial (`0x80`) is rejected.
        let negative_serial = wrap_cert_with_serial_tlv(&[0x02, 0x01, 0x80]);
        let _err = extract_cert_serial(&negative_serial).expect_err("negative serial rejected");

        // Zero serial (`0x00`) is rejected.
        let zero_serial = wrap_cert_with_serial_tlv(&[0x02, 0x01, 0x00]);
        let _err = extract_cert_serial(&zero_serial).expect_err("zero serial rejected");

        // Trailing garbage after outer Certificate SEQUENCE is rejected.
        let mut with_trailing = valid_padded;
        with_trailing.push(0x00);
        let _err = extract_cert_serial(&with_trailing).expect_err("trailing garbage rejected");
    }

    #[test]
    fn owner_ca_chain_rejects_leaf_cert_exceeding_360_day_lifetime_cap() {
        let ca = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x44; 32]), PqSig::MlDsa87);
        let root = ca.root_ca_cert_der().expect("root");
        let sk = WgSecretKey::from_bytes(&[0x15; 32]);
        let pk = sk.public_key();
        let id_seed = QuicIdentitySeed::from_bytes(&[0x95; 32]);
        let spki = derive_participant_spki_from_seed(&id_seed, pk, PqSig::MlDsa87).expect("spki");

        // Mint a genuinely signed 25-year leaf cert directly via internal helpers (simulating a
        // misconfigured or compromised CA bypassing `issue_participant_cert_at`).
        let ca_pair = ca.key_pair().expect("ca pair");
        let alg = alg_identifier(PqSig::MlDsa87);
        let issuer_dn = encode_common_name(ROOT_CA_CN);
        let subject_dn = encode_common_name(&peer_cn(pk));
        let serial = deterministic_serial(LEAF_SERIAL_LABEL, &spki);
        let extensions = encode_leaf_extensions(pk);
        let tbs = encode_tbs(
            &serial,
            alg,
            &issuer_dn,
            &encode_root_ca_validity(),
            &subject_dn,
            &spki,
            &extensions,
        );
        let long_lived_leaf = CertificateDer::from(sign_tbs(&ca_pair, alg, &tbs).expect("sign"));
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_800_000_001));

        // Raw webpki alone would accept the 25-year cert, proving our CRYPTO-07 check does the work.
        verify_owner_ca_chain_webpki(&long_lived_leaf, &root, &[], now).expect("webpki accepts 25y");
        let _err = verify_owner_ca_chain_with_crls(&long_lived_leaf, &root, &[], now).expect_err(
            "verify_owner_ca_chain_with_crls must reject >360-day OwnerCa leaf certs (CRYPTO-07)",
        );
        assert_eq!(
            verify_cert_validity_window(long_lived_leaf.as_ref(), now.as_secs(), CERT_MAX_LIFETIME_SECS),
            Err(CertValidityError::ExceedsMaxLifetime)
        );
    }

    #[test]
    fn peer_server_name_roundtrips_and_rejects_generic_or_malformed_names() {
        let key = WgSecretKey::from_bytes(&[0x3C; 32]).public_key();
        let dns = peer_server_name(key);
        let sn = ServerName::try_from(dns.as_str()).expect("valid RFC 1035 DNS name");
        assert_eq!(parse_peer_server_name(&sn), Some(key));

        let generic = ServerName::try_from(PEER_SAN_DNS).expect("generic dns");
        assert_eq!(parse_peer_server_name(&generic), None);
    }
}
