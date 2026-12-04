//! Deterministic pure-Rust ASN.1 DER X.509 v3 certificate builder for `SelfIssued` and `OwnerCa`
//! `ML-DSA` participant certificates.

use aws_lc_rs::signature::{self, KeyPair as _, PqdsaKeyPair, PqdsaSigningAlgorithm};
use hkdf::Hkdf;
use hopak_proto::WgPublicKey;
use hopak_trust::WgSecretKey;
use rustls_pki_types::{AlgorithmIdentifier, CertificateDer, PrivatePkcs8KeyDer, UnixTime, alg_id};
use sha2::{Digest as _, Sha256};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};
use zeroize::Zeroizing;

use crate::error::QuinnError;
use crate::settings::{CaSecretSeed, CertMode, PqSig, QuicSpkiCommit, QuinnSettings, SECRET_LEN};

/// Common Name of the offline Owner Root CA in `CertMode::OwnerCa`.
const ROOT_CA_CN: &str = "hopak-mesh-root-ca";
/// DNS Subject Alternative Name carried by every mesh participant certificate (`ServerName` for QUIC).
pub const PEER_SAN_DNS: &str = "peer.hopak.internal";
/// Prefix of the URI Subject Alternative Name binding a certificate to its `WgPublicKey`.
pub const PEER_URI_PREFIX: &str = "urn:hopak:peer:";

/// HKDF label deriving a node's `ML-DSA` keypair seed from its secret key.
const NODE_PQDSA_LABEL: &[u8] = b"hopak/v1/quic-node-mldsa";
/// HKDF label deriving an Owner Root CA's `ML-DSA` keypair seed.
const CA_PQDSA_LABEL: &[u8] = b"hopak/v1/quic-owner-ca-mldsa";
/// Serial-number hash label for Root CA certificates.
const CA_SERIAL_LABEL: &[u8] = b"hopak/v1/quic-ca-serial";
/// Serial-number hash label for participant leaf certificates.
const LEAF_SERIAL_LABEL: &[u8] = b"hopak/v1/quic-leaf-serial";

/// OID `2.5.4.3` (`id-at-commonName`).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.29.15` (`id-ce-keyUsage`).
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
/// OID `2.5.29.17` (`id-ce-subjectAltName`).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// OID `2.5.29.19` (`id-ce-basicConstraints`).
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
/// OID `2.5.29.37` (`id-ce-extKeyUsage`).
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
/// OID `1.3.6.1.5.5.7.3.1` (`id-kp-serverAuth`).
const OID_EKU_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// OID `1.3.6.1.5.5.7.3.2` (`id-kp-clientAuth`).
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// Fixed RFC 5280 `UTCTime` validity start (`2025-01-01T00:00:00Z`).
const NOT_BEFORE_UTC: &[u8] = b"250101000000Z";
/// Fixed RFC 5280 `UTCTime` validity end (`2049-12-31T23:59:59Z`); live expiry is enforced by `Roster`.
const NOT_AFTER_UTC: &[u8] = b"491231235959Z";
/// Reference timestamp inside `[NOT_BEFORE_UTC, NOT_AFTER_UTC]` used for structural self-checks.
const SELF_CHECK_UNIX_SECS: u64 = 1_800_000_000;

/// Supported `webpki` verification algorithms for X.509 chains.
pub(crate) static WEBPKI_PQ_ALGS: &[&dyn rustls_pki_types::SignatureVerificationAlgorithm] =
    &[webpki::aws_lc_rs::ML_DSA_87, webpki::aws_lc_rs::ML_DSA_65];

/// A node's ready-to-use TLS 1.3 X.509 certificate, PKCS#8 v1 private key, and SPKI commitment.
#[derive(Debug)]
pub struct NodeCertBundle {
    /// DER-encoded X.509 v3 leaf certificate presented in TLS 1.3 handshakes.
    pub cert_der: CertificateDer<'static>,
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
        let tbs = encode_tbs(&serial, alg, &dn, &dn, &spki, &extensions);
        let cert = sign_tbs(&key_pair, alg, &tbs)?;
        Ok(CertificateDer::from(cert))
    }

    /// Signs a participant X.509 v3 leaf certificate binding `peer_key` to `participant_spki_der`.
    ///
    /// # Errors
    ///
    /// Returns [`QuinnError::Crypto`] or [`QuinnError::Certificate`] if signing or `webpki` chain
    /// self-verification fails.
    pub fn issue_participant_cert(
        &self,
        peer_key: WgPublicKey,
        participant_spki_der: &[u8],
    ) -> Result<CertificateDer<'static>, QuinnError> {
        let ca_pair = self.key_pair()?;
        let ca_cert = self.root_ca_cert_der()?;
        let alg = alg_identifier(self.sig_alg);
        let issuer_dn = encode_common_name(ROOT_CA_CN);
        let subject_dn = encode_common_name(&peer_cn(peer_key));
        let mut serial_input = Vec::with_capacity(32 + participant_spki_der.len());
        serial_input.extend_from_slice(peer_key.as_bytes());
        serial_input.extend_from_slice(participant_spki_der);
        let serial = deterministic_serial(LEAF_SERIAL_LABEL, &serial_input);
        let extensions = encode_leaf_extensions(peer_key);
        let tbs = encode_tbs(
            &serial,
            alg,
            &issuer_dn,
            &subject_dn,
            participant_spki_der,
            &extensions,
        );
        let leaf = CertificateDer::from(sign_tbs(&ca_pair, alg, &tbs)?);
        let check_now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(SELF_CHECK_UNIX_SECS));
        verify_owner_ca_chain(&leaf, &ca_cert, check_now)?;
        Ok(leaf)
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

/// Derives a node's deterministic `SubjectPublicKeyInfo` DER from its tunnel secret key without
/// exposing the private key, so an offline Owner CA can sign a participant certificate for it.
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

/// Builds a [`NodeCertBundle`] for `secret` according to `settings` (`SelfIssued` or `OwnerCa`).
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
    let pkcs8_doc = key_pair.to_pkcs8v1().map_err(|_err| QuinnError::Crypto {
        what: "node PKCS#8 v1 key",
    })?;
    let pkcs8_der = PrivatePkcs8KeyDer::from(pkcs8_doc.as_ref().to_vec());
    let alg = alg_identifier(settings.pq_sig);
    let spki_der = encode_spki(alg, key_pair.public_key().as_ref());
    let spki_commit = QuicSpkiCommit::compute(&spki_der);

    let cert_der = match settings.cert_mode {
        CertMode::SelfIssued => {
            let dn = encode_common_name(&peer_cn(peer_key));
            let mut serial_input = Vec::with_capacity(32 + spki_der.len());
            serial_input.extend_from_slice(peer_key.as_bytes());
            serial_input.extend_from_slice(&spki_der);
            let serial = deterministic_serial(LEAF_SERIAL_LABEL, &serial_input);
            let extensions = encode_leaf_extensions(peer_key);
            let tbs = encode_tbs(&serial, alg, &dn, &dn, &spki_der, &extensions);
            let cert = CertificateDer::from(sign_tbs(&key_pair, alg, &tbs)?);
            // Parse once with webpki to guarantee strict RFC 5280 structural validity.
            let parsed = EndEntityCert::try_from(&cert).map_err(|_err| QuinnError::Certificate {
                what: "self-issued X.509 DER failed webpki parsing",
            })?;
            if parsed.subject_public_key_info().as_ref() != spki_der.as_slice() {
                return Err(QuinnError::Certificate {
                    what: "self-issued SPKI roundtrip mismatch",
                });
            }
            cert
        }
        CertMode::OwnerCa => {
            let material = settings
                .owner_ca
                .as_ref()
                .ok_or(QuinnError::MissingOwnerCaMaterial)?;
            let leaf = CertificateDer::from(material.participant_cert_der.clone());
            let root = CertificateDer::from(material.root_ca_cert_der.clone());
            let parsed = EndEntityCert::try_from(&leaf).map_err(|_err| QuinnError::Certificate {
                what: "participant certificate DER is malformed",
            })?;
            if parsed.subject_public_key_info().as_ref() != spki_der.as_slice() {
                return Err(QuinnError::Certificate {
                    what: "participant certificate SPKI does not match node secret key",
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
            verify_owner_ca_chain(
                &leaf,
                &root,
                UnixTime::since_unix_epoch(std::time::Duration::from_secs(SELF_CHECK_UNIX_SECS)),
            )?;
            leaf
        }
    };

    Ok(NodeCertBundle {
        cert_der,
        pkcs8_der,
        spki_der,
        spki_commit,
    })
}

/// Verifies that `leaf` chains to `root_ca` under `ML-DSA` for both server and client auth.
pub(crate) fn verify_owner_ca_chain(
    leaf: &CertificateDer<'_>,
    root_ca: &CertificateDer<'_>,
    now: UnixTime,
) -> Result<(), QuinnError> {
    let anchor = anchor_from_trusted_cert(root_ca).map_err(|_err| QuinnError::Certificate {
        what: "root CA certificate rejected as trust anchor",
    })?;
    let ee = EndEntityCert::try_from(leaf).map_err(|_err| QuinnError::Certificate {
        what: "end-entity certificate rejected by webpki",
    })?;
    let anchors = [anchor];
    ee.verify_for_usage(
        WEBPKI_PQ_ALGS,
        &anchors,
        &[],
        now,
        KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|_err| QuinnError::Certificate {
        what: "owner-CA serverAuth chain verification failed",
    })?;
    ee.verify_for_usage(
        WEBPKI_PQ_ALGS,
        &anchors,
        &[],
        now,
        KeyUsage::client_auth(),
        None,
        None,
    )
    .map_err(|_err| QuinnError::Certificate {
        what: "owner-CA clientAuth chain verification failed",
    })?;
    Ok(())
}

/// Extracts the `WgPublicKey` encoded in `urn:hopak:peer:<HEX64>` of `cert`'s SAN URI list.
pub(crate) fn extract_peer_key(cert: &EndEntityCert<'_>) -> Option<WgPublicKey> {
    for uri in cert.valid_uri_names() {
        if let Some(hex_key) = uri.strip_prefix(PEER_URI_PREFIX)
            && let Some(bytes) = decode_hex_32(hex_key)
        {
            return Some(WgPublicKey::from_bytes(bytes));
        }
    }
    None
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

fn encode_validity() -> Vec<u8> {
    let nb = der_tlv(0x17, NOT_BEFORE_UTC);
    let na = der_tlv(0x17, NOT_AFTER_UTC);
    let mut inner = Vec::with_capacity(nb.len() + na.len());
    inner.extend_from_slice(&nb);
    inner.extend_from_slice(&na);
    der_tlv(0x30, &inner)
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
    // SubjectAltName: dNSName [2] + uniformResourceIdentifier [6].
    let dns_gn = der_tlv(0x82, PEER_SAN_DNS.as_bytes());
    let uri = peer_uri(peer_key);
    let uri_gn = der_tlv(0x86, uri.as_bytes());
    let mut san_inner = Vec::with_capacity(dns_gn.len() + uri_gn.len());
    san_inner.extend_from_slice(&dns_gn);
    san_inner.extend_from_slice(&uri_gn);
    let san_ext = encode_extension(OID_SUBJECT_ALT_NAME, false, &der_tlv(0x30, &san_inner));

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
    subject_dn: &[u8],
    spki_der: &[u8],
    extensions: &[u8],
) -> Vec<u8> {
    let version = [0xA0, 0x03, 0x02, 0x01, 0x02];
    let serial_der = der_tlv(0x02, serial);
    let sig_alg = der_tlv(0x30, alg.as_ref());
    let validity = encode_validity();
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
    body.extend_from_slice(&validity);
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
