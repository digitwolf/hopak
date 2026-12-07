//! Zero-dependency RFC 8555 `ACMEv2` client (`ES512` `ECDSA P-521 + SHA-512` JWS), RFC 8737
//! `TLS-ALPN-01` (`acme-tls/1`) validation certificate generator, RFC 8555 `HTTP-01` challenge
//! responder, and live SNI certificate registry for `hopak-web`.
//!
//! Standard browsers reaching `hopak-web` via a public FQDN (`--acme-domain hub.example.net`)
//! receive a publicly trusted ACME certificate over SNI with zero browser warnings, while mesh
//! IPs, `.mesh.internal` names, and iOS mTLS clients continue using Hopak's `ECDSA P-521` PKI.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P521_SHA512_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use hopak_pki::der::{
    der_bit_string, der_boolean, der_explicit_context, der_implicit_context, der_octet_string, der_oid,
    der_sequence, der_set, der_utf8_string, encode_der_u64,
};
use hopak_pki::{
    PkiKeyPair, PkiSigAlg, SubjectAltName, build_csr, decode_pem_cert_chain_or_der, encode_validity_window,
    extract_cert_validity, read_der_tlv,
};
use hyper::client::conn::http1;
use hyper::header::{CONTENT_TYPE, HOST, LOCATION, USER_AGENT};
use hyper::{Method, Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::error::WebError;
use crate::pki::SERVER_RENEW_BEFORE_EXPIRY_SECS;

/// Default Let's Encrypt v2 production ACME directory URL.
pub const LETS_ENCRYPT_V2_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// TLS ALPN protocol identifier for RFC 8737 `TLS-ALPN-01` validation (`acme-tls/1`).
pub const ACME_TLS_ALPN_PROTO: &[u8] = b"acme-tls/1";

/// OID `1.3.6.1.5.5.7.1.31` (`id-pe-acmeIdentifier`, RFC 8737 §3).
const OID_PE_ACME_IDENTIFIER: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1F];
/// OID `2.5.4.3` (`id-at-commonName`).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.29.17` (`id-ce-subjectAltName`).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// OID `1.2.840.10045.4.3.4` (`ecdsa-with-SHA512`).
const OID_ECDSA_WITH_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];
/// OID `1.2.840.10045.2.1` (`id-ecPublicKey`).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// OID `1.3.132.0.35` (`secp521r1`).
const OID_SECP521R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];

/// Maximum ACME HTTP response body size (128 KiB).
const MAX_ACME_BODY_BYTES: usize = 128 * 1024;
/// Per-request network timeout when speaking to an ACME directory.
const ACME_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
/// Standard Linux system CA bundle locations for outbound ACME HTTPS requests.
const SYSTEM_CA_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Persisted ACME certificate chain + private key for one or more public DNS names.
pub struct AcmeCertBundle {
    /// Ordered DER certificate chain (`[leaf_der, intermediates...]`).
    pub chain_der: Vec<Vec<u8>>,
    /// DER-encoded PKCS#8 `ECDSA P-521` private key (wiped on drop).
    pub key_pkcs8: Zeroizing<Vec<u8>>,
    /// Lowercase DNS names covered by this certificate.
    pub domains: Vec<String>,
    /// Unix timestamp (seconds) when obtained.
    pub issued_at: u64,
    /// Unix timestamp (seconds) when the leaf expires (`notAfter`).
    pub not_after: u64,
}

impl std::fmt::Debug for AcmeCertBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeCertBundle")
            .field("domains", &self.domains)
            .field("issued_at", &self.issued_at)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl AcmeCertBundle {
    /// Returns `true` if `self` covers all `wanted_domains` and has more than 30 days left.
    pub fn is_fresh_for(&self, wanted_domains: &[String], now_unix: u64) -> bool {
        if self.chain_der.is_empty() || self.not_after <= now_unix {
            return false;
        }
        if self.not_after.saturating_sub(now_unix) <= SERVER_RENEW_BEFORE_EXPIRY_SECS {
            return false;
        }
        wanted_domains.iter().all(|want| {
            let norm = want.trim().to_ascii_lowercase();
            self.domains.iter().any(|have| have == &norm)
        })
    }

    /// Converts this bundle into a `rustls::sign::CertifiedKey` for live SNI serving.
    pub fn to_certified_key(&self, provider: &CryptoProvider) -> Result<Arc<CertifiedKey>, WebError> {
        let certs: Vec<CertificateDer<'static>> = self
            .chain_der
            .iter()
            .map(|d| CertificateDer::from(d.clone()))
            .collect();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8.as_slice().to_vec()));
        let signing_key = provider
            .key_provider
            .load_private_key(key_der)
            .map_err(|err| WebError::Tls {
                what: "loading ACME server private key",
                source: Box::new(err),
            })?;
        Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
    }
}

/// Configuration for automated RFC 8555 `ACMEv2` certificate provisioning and renewal.
#[derive(Debug, Clone)]
pub struct AcmeConfig {
    /// `ACMEv2` directory URL (defaults to [`LETS_ENCRYPT_V2_DIRECTORY`]).
    pub directory_url: String,
    /// Public DNS hostnames to request in the ACME order.
    pub domains: Vec<String>,
    /// Optional contact email (`mailto:<email>`).
    pub contact_email: Option<String>,
    /// Optional extra trust anchor DER certificates (for local Pebble/staging ACME servers).
    pub extra_roots_der: Vec<Vec<u8>>,
}

#[derive(Debug, Default)]
struct RegistryInner {
    http01_tokens: BTreeMap<String, String>,
    tls_alpn01_certs: BTreeMap<String, Arc<CertifiedKey>>,
    domain_certs: BTreeMap<String, Arc<CertifiedKey>>,
}

/// Thread-safe registry shared between the `ACMEv2` client, the `HTTP-01` Axum route, and
/// `LiveServerCertResolver` (`TLS-ALPN-01` + SNI `WebPKI` certificate selection).
#[derive(Debug, Default, Clone)]
pub struct AcmeChallengeRegistry {
    inner: Arc<RwLock<RegistryInner>>,
}

impl AcmeChallengeRegistry {
    /// Creates an empty ACME challenge and certificate registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an active `HTTP-01` token (`/.well-known/acme-challenge/{token}`).
    pub fn set_http01(&self, token: String, key_authorization: String) {
        let mut g = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.http01_tokens.insert(token, key_authorization);
    }

    /// Removes a completed `HTTP-01` challenge token.
    pub fn remove_http01(&self, token: &str) {
        let mut g = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.http01_tokens.remove(token);
    }

    /// Looks up the `keyAuthorization` string for an `HTTP-01` token.
    pub fn get_http01(&self, token: &str) -> Option<String> {
        let g = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.http01_tokens.get(token).cloned()
    }

    /// Registers an active RFC 8737 `TLS-ALPN-01` validation certificate for `domain`.
    pub fn set_tls_alpn01(&self, domain: &str, cert: Arc<CertifiedKey>) {
        let mut g = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.tls_alpn01_certs
            .insert(domain.trim().to_ascii_lowercase(), cert);
    }

    /// Removes a completed `TLS-ALPN-01` validation certificate for `domain`.
    pub fn remove_tls_alpn01(&self, domain: &str) {
        let mut g = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.tls_alpn01_certs.remove(&domain.trim().to_ascii_lowercase());
    }

    /// Resolves an active `TLS-ALPN-01` validation certificate for `sni`.
    pub fn get_tls_alpn01(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        let g = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.tls_alpn01_certs.get(&sni.trim().to_ascii_lowercase()).cloned()
    }

    /// Installs a live `WebPKI` ACME certificate for all `domains` so matching browser SNI
    /// handshakes receive the ACME certificate instead of the private Hub Admin CA leaf.
    pub fn install_acme_bundle(
        &self,
        bundle: &AcmeCertBundle,
        provider: &CryptoProvider,
    ) -> Result<(), WebError> {
        let ck = bundle.to_certified_key(provider)?;
        let mut g = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for d in &bundle.domains {
            g.domain_certs
                .insert(d.trim().to_ascii_lowercase(), Arc::clone(&ck));
        }
        Ok(())
    }

    /// Installs a live `WebPKI` ACME certificate using the default `aws-lc-rs` crypto provider.
    pub fn install_acme_bundle_default(&self, bundle: &AcmeCertBundle) -> Result<(), WebError> {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        self.install_acme_bundle(bundle, &provider)
    }

    /// Resolves an installed `WebPKI` ACME certificate matching `sni`, if any.
    pub fn get_domain_cert(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        let g = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.domain_certs.get(&sni.trim().to_ascii_lowercase()).cloned()
    }
}

/// RFC 8555 `ES512` (`ECDSA P-521 + SHA-512`) ACME account signing key.
pub struct AcmeAccountKey {
    pkcs8: Zeroizing<Vec<u8>>,
    pair: EcdsaKeyPair,
    x_b64: String,
    y_b64: String,
    thumbprint: String,
}

impl std::fmt::Debug for AcmeAccountKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeAccountKey")
            .field("thumbprint", &self.thumbprint)
            .finish_non_exhaustive()
    }
}

impl AcmeAccountKey {
    /// Generates a fresh `ECDSA P-521` ACME account key.
    pub fn generate() -> Result<Self, WebError> {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, &rng).map_err(|_err| {
            WebError::Crypto {
                what: "generating ACME ES512 P-521 account key",
            }
        })?;
        Self::from_pkcs8(doc.as_ref().to_vec())
    }

    /// Loads an existing `ECDSA P-521` ACME account key from PKCS#8 DER bytes.
    pub fn from_pkcs8(pkcs8_bytes: Vec<u8>) -> Result<Self, WebError> {
        let pkcs8 = Zeroizing::new(pkcs8_bytes);
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, &pkcs8).map_err(|_err| {
            WebError::Crypto {
                what: "loading ACME ES512 P-521 account PKCS#8",
            }
        })?;
        let pub_bytes = pair.public_key().as_ref();
        if pub_bytes.len() != 133 || pub_bytes.first() != Some(&0x04) {
            return Err(WebError::Crypto {
                what: "unexpected ACME P-521 public key length",
            });
        }
        let x_b64 = B64_URL.encode(pub_bytes.get(1..67).unwrap_or_default());
        let y_b64 = B64_URL.encode(pub_bytes.get(67..133).unwrap_or_default());
        // RFC 7638 canonical lexicographic JSON member order: `crv`, `kty`, `x`, `y`.
        let canonical_jwk = format!(r#"{{"crv":"P-521","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#);
        let thumbprint = B64_URL.encode(Sha256::digest(canonical_jwk.as_bytes()));
        Ok(Self {
            pkcs8,
            pair,
            x_b64,
            y_b64,
            thumbprint,
        })
    }

    /// Raw PKCS#8 DER bytes (for `0600` persistence).
    pub fn pkcs8_bytes(&self) -> &[u8] {
        &self.pkcs8
    }

    /// RFC 7638 SHA-256 JWK thumbprint (base64url without padding).
    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// Computes `token.thumbprint` (`keyAuthorization`, RFC 8555 §8.1).
    pub fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint)
    }

    /// Signs an RFC 8555 flattened JWS JSON body using `ES512` (`R(66) || S(66)` fixed-width).
    pub fn sign_flattened_jws(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload: Option<&Value>,
    ) -> Result<Vec<u8>, WebError> {
        let protected_json = match kid {
            Some(account_url) => json!({
                "alg": "ES512",
                "kid": account_url,
                "nonce": nonce,
                "url": url,
            }),
            None => json!({
                "alg": "ES512",
                "jwk": {
                    "kty": "EC",
                    "crv": "P-521",
                    "x": self.x_b64,
                    "y": self.y_b64,
                },
                "nonce": nonce,
                "url": url,
            }),
        };
        let protected_bytes = serde_json::to_vec(&protected_json).map_err(|_err| WebError::Crypto {
            what: "encoding ACME JWS protected header",
        })?;
        let protected_b64 = B64_URL.encode(&protected_bytes);
        let payload_b64 = match payload {
            Some(val) => {
                let raw = serde_json::to_vec(val).map_err(|_err| WebError::Crypto {
                    what: "encoding ACME JWS payload",
                })?;
                B64_URL.encode(&raw)
            }
            // RFC 8555 §6.3 POST-as-GET uses empty payload `""`.
            None => String::new(),
        };
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let rng = SystemRandom::new();
        let asn1_sig = self
            .pair
            .sign(&rng, signing_input.as_bytes())
            .map_err(|_err| WebError::Crypto {
                what: "signing ACME ES512 JWS",
            })?;
        let raw_rs = ecdsa_der_to_p521_fixed_rs(asn1_sig.as_ref())?;
        let body = json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": B64_URL.encode(raw_rs),
        });
        serde_json::to_vec(&body).map_err(|_err| WebError::Crypto {
            what: "serializing ACME flattened JWS",
        })
    }
}

/// Converts an ASN.1 DER `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` into RFC 7518
/// §3.4 fixed-width 132-byte `R(66) || S(66)` big-endian format for `ES512`.
pub fn ecdsa_der_to_p521_fixed_rs(asn1_sig: &[u8]) -> Result<[u8; 132], WebError> {
    let (seq_tag, seq_body, tail) = read_der_tlv(asn1_sig).map_err(|_err| WebError::Crypto {
        what: "parsing ES512 ASN.1 signature SEQUENCE",
    })?;
    if seq_tag != 0x30 || !tail.is_empty() {
        return Err(WebError::Crypto {
            what: "malformed ES512 ASN.1 signature container",
        });
    }
    let (r_tag, r_bytes, after_r) = read_der_tlv(seq_body).map_err(|_err| WebError::Crypto {
        what: "parsing ES512 r INTEGER",
    })?;
    let (s_tag, s_bytes, s_tail) = read_der_tlv(after_r).map_err(|_err| WebError::Crypto {
        what: "parsing ES512 s INTEGER",
    })?;
    if r_tag != 0x02 || s_tag != 0x02 || !s_tail.is_empty() {
        return Err(WebError::Crypto {
            what: "malformed ES512 (r, s) INTEGERs",
        });
    }
    let mut out = [0_u8; 132];
    copy_padded_66(r_bytes, out.get_mut(..66).unwrap_or_default())?;
    copy_padded_66(s_bytes, out.get_mut(66..132).unwrap_or_default())?;
    Ok(out)
}

fn copy_padded_66(int_bytes: &[u8], dst: &mut [u8]) -> Result<(), WebError> {
    let stripped = match int_bytes {
        [0x00, rest @ ..] => rest,
        other => other,
    };
    if stripped.is_empty() || stripped.len() > 66 || dst.len() != 66 {
        return Err(WebError::Crypto {
            what: "ES512 coordinate exceeds 66 bytes",
        });
    }
    let offset = 66_usize.saturating_sub(stripped.len());
    if let Some(target) = dst.get_mut(offset..) {
        target.copy_from_slice(stripped);
    }
    Ok(())
}

/// Builds a self-signed RFC 8737 `TLS-ALPN-01` validation [`CertifiedKey`] for `domain` carrying
/// the critical `id-pe-acmeIdentifier` (`1.3.6.1.5.5.7.1.31`) extension over
/// `SHA-256(keyAuthorization)`.
pub fn build_tls_alpn_01_certified_key(
    domain: &str,
    key_authorization: &str,
    now_unix: u64,
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, WebError> {
    let trimmed = domain.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() {
        return Err(WebError::InvalidInput {
            message: "TLS-ALPN-01 domain must be non-empty ASCII".to_owned(),
        });
    }
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, &rng).map_err(|_err| {
        WebError::Crypto {
            what: "generating TLS-ALPN-01 P-521 keypair",
        }
    })?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, pkcs8.as_ref()).map_err(|_err| {
        WebError::Crypto {
            what: "loading TLS-ALPN-01 P-521 keypair",
        }
    })?;

    let mut spki_alg = der_oid(OID_EC_PUBLIC_KEY);
    spki_alg.extend_from_slice(&der_oid(OID_SECP521R1));
    let mut spki_inner = der_sequence(&spki_alg);
    spki_inner.extend_from_slice(&der_bit_string(0, pair.public_key().as_ref()));
    let spki = der_sequence(&spki_inner);

    let mut atv = der_oid(OID_COMMON_NAME);
    atv.extend_from_slice(&der_utf8_string(trimmed));
    let dn = der_sequence(&der_set(&der_sequence(&atv)));

    let san_val = der_sequence(&der_implicit_context(2, trimmed.as_bytes()));
    let mut san_ext_inner = der_oid(OID_SUBJECT_ALT_NAME);
    san_ext_inner.extend_from_slice(&der_octet_string(&san_val));
    let san_ext = der_sequence(&san_ext_inner);

    // RFC 8737 §3: id-pe-acmeIdentifier MUST be critical and contain OCTET STRING (SIZE(32)).
    let digest = Sha256::digest(key_authorization.as_bytes());
    let acme_val = der_octet_string(digest.as_slice());
    let mut acme_ext_inner = der_oid(OID_PE_ACME_IDENTIFIER);
    acme_ext_inner.extend_from_slice(&der_boolean(true));
    acme_ext_inner.extend_from_slice(&der_octet_string(&acme_val));
    let acme_ext = der_sequence(&acme_ext_inner);

    let mut exts = Vec::with_capacity(san_ext.len() + acme_ext.len());
    exts.extend_from_slice(&san_ext);
    exts.extend_from_slice(&acme_ext);

    let sig_alg = der_sequence(&der_oid(OID_ECDSA_WITH_SHA512));
    let validity = encode_validity_window(now_unix.saturating_sub(300), now_unix.saturating_add(7 * 86_400))
        .map_err(|_err| WebError::Crypto {
            what: "encoding TLS-ALPN-01 validity",
        })?;
    let mut tbs_inner = Vec::with_capacity(512);
    tbs_inner.extend_from_slice(&der_explicit_context(0, &encode_der_u64(2)));
    tbs_inner.extend_from_slice(&encode_der_u64(1));
    tbs_inner.extend_from_slice(&sig_alg);
    tbs_inner.extend_from_slice(&dn);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&dn);
    tbs_inner.extend_from_slice(&spki);
    tbs_inner.extend_from_slice(&der_explicit_context(3, &der_sequence(&exts)));
    let tbs = der_sequence(&tbs_inner);

    let sig = pair.sign(&rng, &tbs).map_err(|_err| WebError::Crypto {
        what: "signing TLS-ALPN-01 certificate",
    })?;
    let mut cert_inner = Vec::with_capacity(tbs.len() + sig_alg.len() + sig.as_ref().len() + 8);
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&sig_alg);
    cert_inner.extend_from_slice(&der_bit_string(0, sig.as_ref()));
    let cert_der = CertificateDer::from(der_sequence(&cert_inner));

    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()));
    let signing_key = provider
        .key_provider
        .load_private_key(key_der)
        .map_err(|err| WebError::Tls {
            what: "loading TLS-ALPN-01 signing key",
            source: Box::new(err),
        })?;
    Ok(Arc::new(CertifiedKey::new(vec![cert_der], signing_key)))
}

#[derive(Deserialize)]
struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    nonce: String,
    #[serde(rename = "newAccount")]
    account: String,
    #[serde(rename = "newOrder")]
    order: String,
}

#[derive(Deserialize)]
struct AcmeOrder {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
}

#[derive(Deserialize)]
struct AcmeAuthz {
    status: String,
    identifier: AcmeIdentifier,
    challenges: Vec<AcmeChallengeDesc>,
}

#[derive(Deserialize, Serialize)]
struct AcmeIdentifier {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

#[derive(Deserialize)]
struct AcmeChallengeDesc {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    token: String,
}

struct AcmeHttpResp {
    status: StatusCode,
    replay_nonce: Option<String>,
    location: Option<String>,
    body: Vec<u8>,
}

fn build_acme_tls_client(extra_roots_der: &[Vec<u8>]) -> Result<Arc<ClientConfig>, WebError> {
    let mut roots = RootCertStore::empty();
    for der in extra_roots_der {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|err| WebError::Tls {
                what: "adding extra ACME root CA",
                source: Box::new(err),
            })?;
    }
    for path in SYSTEM_CA_PATHS {
        let p = std::path::Path::new(path);
        if let Ok(pem_bytes) = std::fs::read(p) {
            for cert in CertificateDer::pem_slice_iter(&pem_bytes).flatten() {
                let _ignore = roots.add(cert);
            }
        }
    }
    if roots.is_empty() {
        return Err(WebError::InvalidInput {
            message: "no system CA certificates found for outbound ACME HTTPS".to_owned(),
        });
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|err| WebError::Tls {
            what: "configuring ACME HTTPS client",
            source: Box::new(err),
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn parse_https_endpoint(url: &str) -> Result<(String, u16, String), WebError> {
    let uri: Uri = url.parse().map_err(|_err| WebError::InvalidInput {
        message: format!("invalid ACME URL {url:?}"),
    })?;
    if uri.scheme_str() != Some("https") {
        return Err(WebError::InvalidInput {
            message: format!("ACME URL {url:?} must use https://"),
        });
    }
    let authority = uri.authority().ok_or_else(|| WebError::InvalidInput {
        message: format!("ACME URL {url:?} lacks host"),
    })?;
    let host = authority.host().to_owned();
    let port = authority.port_u16().unwrap_or(443);
    let path_pq = match uri.path_and_query() {
        Some(pq) => pq.as_str().to_owned(),
        None => "/".to_owned(),
    };
    Ok((host, port, path_pq))
}

async fn open_https_sender(
    tls: &Arc<ClientConfig>,
    host: &str,
    port: u16,
) -> Result<(http1::SendRequest<Body>, tokio::task::JoinHandle<()>), WebError> {
    let tcp = tokio::time::timeout(ACME_HTTP_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_e| WebError::InvalidInput {
            message: format!("timeout connecting to ACME host {host}:{port}"),
        })?
        .map_err(|err| WebError::Tls {
            what: "connecting TCP to ACME server",
            source: Box::new(err),
        })?;
    let sn = ServerName::try_from(host.to_owned()).map_err(|err| WebError::Tls {
        what: "parsing ACME ServerName",
        source: Box::new(err),
    })?;
    let connector = TlsConnector::from(Arc::clone(tls));
    let tls_stream = tokio::time::timeout(ACME_HTTP_TIMEOUT, connector.connect(sn, tcp))
        .await
        .map_err(|_e| WebError::InvalidInput {
            message: format!("TLS handshake timeout with ACME host {host}"),
        })?
        .map_err(|err| WebError::Tls {
            what: "TLS handshake with ACME server",
            source: Box::new(err),
        })?;
    let (sender, conn) = http1::handshake(TokioIo::new(tls_stream))
        .await
        .map_err(|err| WebError::Tls {
            what: "HTTP/1.1 handshake with ACME server",
            source: Box::new(err),
        })?;
    let conn_handle = tokio::spawn(async move {
        let _done = conn.await;
    });
    Ok((sender, conn_handle))
}

async fn send_https_request(
    tls: &Arc<ClientConfig>,
    method: Method,
    url: &str,
    content_type: Option<&'static str>,
    body_bytes: Vec<u8>,
) -> Result<AcmeHttpResp, WebError> {
    let (host, port, path_pq) = parse_https_endpoint(url)?;
    let (mut sender, conn_handle) = open_https_sender(tls, &host, port).await?;
    let host_hdr = if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(path_pq)
        .header(HOST, host_hdr)
        .header(USER_AGENT, concat!("hopak-web/", env!("CARGO_PKG_VERSION")));
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    let req = builder
        .body(Body::from(body_bytes))
        .map_err(|err| WebError::Tls {
            what: "building ACME HTTP request",
            source: Box::new(err),
        })?;

    let resp = tokio::time::timeout(ACME_HTTP_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_e| WebError::InvalidInput {
            message: "timeout waiting for ACME HTTP response".to_owned(),
        })?
        .map_err(|err| WebError::Tls {
            what: "reading ACME HTTP response",
            source: Box::new(err),
        })?;
    let status = resp.status();
    let replay_nonce = resp
        .headers()
        .get("replay-nonce")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let location = resp
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = axum::body::to_bytes(Body::new(resp.into_body()), MAX_ACME_BODY_BYTES)
        .await
        .map_err(|err| WebError::Tls {
            what: "reading ACME response body",
            source: Box::new(err),
        })?
        .to_vec();
    conn_handle.abort();
    Ok(AcmeHttpResp {
        status,
        replay_nonce,
        location,
        body,
    })
}

struct AcmeSession<'a> {
    tls: &'a Arc<ClientConfig>,
    acct: &'a AcmeAccountKey,
    dir: &'a AcmeDirectory,
    nonce: String,
    kid: Option<String>,
}

impl AcmeSession<'_> {
    async fn post_jws(&mut self, url: &str, payload: Option<&Value>) -> Result<AcmeHttpResp, WebError> {
        if self.nonce.is_empty() {
            let head = send_https_request(self.tls, Method::HEAD, &self.dir.nonce, None, Vec::new()).await?;
            self.nonce = head.replay_nonce.unwrap_or_default();
        }
        let jws_bytes = self
            .acct
            .sign_flattened_jws(url, &self.nonce, self.kid.as_deref(), payload)?;
        let resp = send_https_request(
            self.tls,
            Method::POST,
            url,
            Some("application/jose+json"),
            jws_bytes,
        )
        .await?;
        self.nonce = resp.replay_nonce.clone().unwrap_or_default();
        Ok(resp)
    }
}

async fn fulfill_authorization(
    session: &mut AcmeSession<'_>,
    authz_url: &str,
    registry: &AcmeChallengeRegistry,
    now_unix: u64,
) -> Result<(), WebError> {
    let resp = session.post_jws(authz_url, None).await?;
    let authz: AcmeAuthz = serde_json::from_slice(&resp.body).map_err(|_err| WebError::InvalidInput {
        message: "malformed ACME authorization JSON".to_owned(),
    })?;
    if authz.status == "valid" {
        return Ok(());
    }
    let chosen = authz
        .challenges
        .iter()
        .find(|c| c.kind == "tls-alpn-01")
        .or_else(|| authz.challenges.iter().find(|c| c.kind == "http-01"))
        .ok_or_else(|| WebError::InvalidInput {
            message: format!(
                "ACME server offered neither tls-alpn-01 nor http-01 for {}",
                authz.identifier.value
            ),
        })?;

    let domain = authz.identifier.value.trim().to_ascii_lowercase();
    let key_auth = session.acct.key_authorization(&chosen.token);
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    if chosen.kind == "tls-alpn-01" {
        let ck = build_tls_alpn_01_certified_key(&domain, &key_auth, now_unix, &provider)?;
        registry.set_tls_alpn01(&domain, ck);
    } else {
        registry.set_http01(chosen.token.clone(), key_auth);
    }

    let empty_obj = json!({});
    let _ack = session.post_jws(&chosen.url, Some(&empty_obj)).await?;

    let mut validated = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let poll = session.post_jws(authz_url, None).await?;
        let state: AcmeAuthz = serde_json::from_slice(&poll.body).map_err(|_err| WebError::InvalidInput {
            message: "malformed ACME authorization poll JSON".to_owned(),
        })?;
        if state.status == "valid" {
            validated = true;
            break;
        }
        if state.status == "invalid" {
            break;
        }
    }
    registry.remove_tls_alpn01(&domain);
    registry.remove_http01(&chosen.token);

    if !validated {
        return Err(WebError::InvalidInput {
            message: format!("ACME challenge validation did not succeed for {domain}"),
        });
    }
    Ok(())
}

async fn finalize_and_download_cert(
    session: &mut AcmeSession<'_>,
    mut order: AcmeOrder,
    order_url: &str,
    norm_domains: Vec<String>,
    now_unix: u64,
) -> Result<AcmeCertBundle, WebError> {
    let cert_key = PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).map_err(|_err| WebError::Crypto {
        what: "generating ACME server P-521 keypair",
    })?;
    let sans: Vec<SubjectAltName> = norm_domains
        .iter()
        .map(|d| SubjectAltName::Dns(d.clone()))
        .collect();
    let primary_cn = norm_domains.first().map(String::as_str).unwrap_or("hopak");
    let csr = build_csr(&cert_key, primary_cn, &sans).map_err(|_err| WebError::Crypto {
        what: "building ACME PKCS#10 CSR",
    })?;
    let finalize_payload = json!({ "csr": B64_URL.encode(&csr.csr_der) });
    let fin_resp = session.post_jws(&order.finalize, Some(&finalize_payload)).await?;
    if let Ok(updated) = serde_json::from_slice::<AcmeOrder>(&fin_resp.body) {
        order = updated;
    }

    if order.certificate.is_none() && !order_url.is_empty() {
        for _ in 0..20 {
            if order.status == "valid" && order.certificate.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            let poll = session.post_jws(order_url, None).await?;
            order = serde_json::from_slice(&poll.body).map_err(|_err| WebError::InvalidInput {
                message: "malformed ACME order poll JSON".to_owned(),
            })?;
        }
    }
    let cert_url = order.certificate.ok_or_else(|| WebError::InvalidInput {
        message: "ACME order did not yield a certificate URL".to_owned(),
    })?;
    let cert_resp = session.post_jws(&cert_url, None).await?;
    let chain_der = decode_pem_cert_chain_or_der(&cert_resp.body).map_err(|_err| WebError::InvalidInput {
        message: "ACME server returned invalid PEM certificate chain".to_owned(),
    })?;
    let leaf = chain_der.first().ok_or_else(|| WebError::InvalidInput {
        message: "ACME certificate chain was empty".to_owned(),
    })?;
    let (_nb, not_after) = extract_cert_validity(leaf).map_err(|_err| WebError::InvalidInput {
        message: "ACME leaf certificate validity was unreadable".to_owned(),
    })?;
    let pkcs8 = cert_key.to_pkcs8_der().map_err(|_err| WebError::Crypto {
        what: "exporting ACME server PKCS#8 key",
    })?;

    Ok(AcmeCertBundle {
        chain_der,
        key_pkcs8: Zeroizing::new(pkcs8.secret_pkcs8_der().to_vec()),
        domains: norm_domains,
        issued_at: now_unix,
        not_after,
    })
}

/// Runs an automated RFC 8555 `ACMEv2` certificate order (`newAccount` -> `newOrder` ->
/// `tls-alpn-01`/`http-01` -> `finalize` with `ECDSA P-521` CSR -> certificate download).
pub async fn order_acme_certificate(
    acct: &AcmeAccountKey,
    cfg: &AcmeConfig,
    registry: &AcmeChallengeRegistry,
    now_unix: u64,
) -> Result<AcmeCertBundle, WebError> {
    let norm_domains: Vec<String> = cfg
        .domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    if norm_domains.is_empty() {
        return Err(WebError::InvalidInput {
            message: "ACME configuration requires at least one DNS domain".to_owned(),
        });
    }
    let tls = build_acme_tls_client(&cfg.extra_roots_der)?;
    let dir_resp = send_https_request(&tls, Method::GET, &cfg.directory_url, None, Vec::new()).await?;
    if !dir_resp.status.is_success() {
        return Err(WebError::InvalidInput {
            message: format!("ACME directory returned HTTP {}", dir_resp.status),
        });
    }
    let dir: AcmeDirectory =
        serde_json::from_slice(&dir_resp.body).map_err(|_err| WebError::InvalidInput {
            message: "malformed ACME directory JSON".to_owned(),
        })?;
    let mut session = AcmeSession {
        tls: &tls,
        acct,
        dir: &dir,
        nonce: dir_resp.replay_nonce.unwrap_or_default(),
        kid: None,
    };

    let acct_payload = match &cfg.contact_email {
        Some(email) if !email.trim().is_empty() => json!({
            "termsOfServiceAgreed": true,
            "contact": [format!("mailto:{}", email.trim())],
        }),
        _ => json!({ "termsOfServiceAgreed": true }),
    };
    let acct_url = dir.account.clone();
    let acct_resp = session.post_jws(&acct_url, Some(&acct_payload)).await?;
    let kid = acct_resp.location.ok_or_else(|| WebError::InvalidInput {
        message: "ACME newAccount response lacked Location header".to_owned(),
    })?;
    session.kid = Some(kid);

    let identifiers: Vec<AcmeIdentifier> = norm_domains
        .iter()
        .map(|d| AcmeIdentifier {
            kind: "dns".to_owned(),
            value: d.clone(),
        })
        .collect();
    let order_payload = json!({ "identifiers": identifiers });
    let new_order_url = dir.order.clone();
    let order_resp = session.post_jws(&new_order_url, Some(&order_payload)).await?;
    let order_url = order_resp.location.unwrap_or_default();
    let order: AcmeOrder =
        serde_json::from_slice(&order_resp.body).map_err(|_err| WebError::InvalidInput {
            message: "malformed ACME newOrder JSON".to_owned(),
        })?;

    for authz_url in &order.authorizations {
        fulfill_authorization(&mut session, authz_url, registry, now_unix).await?;
    }
    finalize_and_download_cert(&mut session, order, &order_url, norm_domains, now_unix).await
}
