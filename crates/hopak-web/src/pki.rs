//! Pure-Rust ECDSA P-521 + SHA-512 (with legacy P-256 read compatibility) X.509 v3 PKI for
//! `hopak-web` HTTPS, `hpkadm2.` CSR enrollment, and iOS mTLS admin certificates.
//!
//! ECDSA P-521 (`secp521r1` / `ecdsa-with-SHA512`) is the classical anchor tier alongside Hopak's
//! hardcoded `HOPAK_ROOT_E1_P521_DER` Root CA, supported natively by both `rustls` (`aws-lc-rs`)
//! and Apple's iOS `Security.framework` (`SecKeyCreateRandomKey` / `SecKeyCreateWithData` +
//! `SecIdentity` + `URLSession` mTLS).
//!
//! Every issued server and client certificate is immediately self-verified with `rustls-webpki`
//! against the Hub Admin CA before being returned or persisted.

use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P521_SHA512_ASN1_SIGNING, EcdsaKeyPair, EcdsaSigningAlgorithm,
    KeyPair,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use hopak_pki::{
    CLAIM_EPOCH_PREFIX, CLAIM_ROLE_PREFIX, OFFICIAL_ROOT_CAS, PkiSigAlg, SecurityPosture, VerifiedCsr,
};
use qrcode::{Color as QrColor, QrCode};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use webpki::{
    BorrowedCertRevocationList, CertRevocationList, EndEntityCert, ExpirationPolicy, KeyUsage,
    RevocationCheckDepth, RevocationOptionsBuilder, UnknownStatusPolicy, anchor_from_trusted_cert,
};
use zeroize::Zeroizing;

use crate::error::WebError;
use crate::perms::PermissionSet;

/// Prefix for legacy portable iOS/CLI admin certificate bundles (`hpkadm1.<base64url(json)>`).
pub const ADMIN_BUNDLE_PREFIX: &str = "hpkadm1.";

/// Prefix for private-key-free CSR enrollment tokens (`hpkadm2.<base64url(json)>`).
pub const ADMIN_ENROLL_PREFIX: &str = "hpkadm2.";

/// Common Name of the Hub Admin CA.
const ADMIN_CA_CN: &str = "hopak-admin-ca";

/// Common Name of the Hub HTTPS server certificate.
const SERVER_CERT_CN: &str = "hopak-hub-admin";

/// Prefix for X.509 URI SAN identifying an issued admin certificate ID.
pub const ADMIN_CERT_URI_PREFIX: &str = "urn:hopak:admin:";

/// Prefix for X.509 URI SAN recording granted permissions on the certificate.
pub const ADMIN_PERMS_URI_PREFIX: &str = "urn:hopak:perms:";

/// Backdate `notBefore` by 5 minutes so small hub/iOS clock skew never breaks newly issued certs;
/// reducing to 0 risks TLS `NOT_YET_VALID` failures right after QR provisioning.
const CERT_CLOCK_SKEW_SECS: u64 = 300;

/// Expected byte length of an uncompressed SEC1 ECDSA P-256 public key (`0x04 || X(32) || Y(32)`).
const UNCOMPRESSED_P256_PUB_LEN: usize = 65;

/// Expected byte length of an ECDSA P-256 private scalar `D`.
const P256_SCALAR_LEN: usize = 32;

/// Expected byte length of an uncompressed SEC1 ECDSA P-521 public key (`0x04 || X(66) || Y(66)`).
const UNCOMPRESSED_P521_PUB_LEN: usize = 133;

/// Expected byte length of an ECDSA P-521 private scalar `D`.
const P521_SCALAR_LEN: usize = 66;

/// CA validity lifetime (10 years in seconds).
const CA_LIFETIME_SECS: u64 = 10 * 365 * 86_400;

/// Soft periodic rotation age for the HTTPS server certificate (90 days in seconds).
pub const SERVER_ROTATION_SECS: u64 = 90 * 86_400;

/// Server TLS certificate mandatory hard expiration lifetime (360 days in seconds).
pub const SERVER_LIFETIME_SECS: u64 = 360 * 86_400;

/// Auto-renewal lead window before server TLS certificate expiry (30 days in seconds).
pub const SERVER_RENEW_BEFORE_EXPIRY_SECS: u64 = 30 * 86_400;

/// Minimum client admin certificate lifetime (1 day).
pub const MIN_CLIENT_CERT_DAYS: u32 = 1;

/// Soft periodic rotation threshold for client admin certificates (90 days).
pub const ROTATION_CLIENT_CERT_DAYS: u32 = 90;

/// Maximum client admin certificate lifetime (360 days mandatory hard cap).
pub const MAX_CLIENT_CERT_DAYS: u32 = 360;

/// Default client admin certificate lifetime (90 days).
pub const DEFAULT_CLIENT_CERT_DAYS: u32 = 90;

/// Default RFC 5280 CRL `nextUpdate` validity span (7 days in seconds).
pub const DEFAULT_CRL_VALIDITY_SECS: u64 = 7 * 86_400;

/// Maximum RFC 5280 CRL `nextUpdate` validity span (360 days in seconds).
pub const MAX_CRL_VALIDITY_SECS: u64 = 360 * 86_400;

/// Payloads above this byte threshold use `EcLevel::L` (7% recovery) instead of `EcLevel::M`
/// (15%) so screen-rendered QR codes stay at a lower version with larger physical modules,
/// which mobile cameras focus and decode far more reliably than dense high-ECC grids.
const QR_LOW_ECC_THRESHOLD_BYTES: usize = 220;

/// ISO/IEC 18004 minimum quiet-zone margin in modules on all four sides of the QR matrix.
const QR_QUIET_ZONE_MODULES: usize = 4;

/// Minimum intrinsic SVG size in CSS pixels so low-version QR codes remain easy to scan.
const QR_MIN_RENDER_PX: usize = 280;

/// Maximum intrinsic SVG size in CSS pixels so QR codes fit comfortably inside admin modals
/// while choosing an exact integer pixel-per-module scale whenever possible.
const QR_MAX_RENDER_PX: usize = 380;

/// Maximum pixel-per-module multiplier for very small QR matrices.
const QR_MAX_PX_PER_MODULE: usize = 8;

/// Minimum pixel-per-module multiplier so even dense fallback QR codes stay legible.
const QR_MIN_PX_PER_MODULE: usize = 2;

/// Maximum RFC 5280 certificate serial length in bytes.
const MAX_CERT_SERIAL_LEN: usize = 20;

/// OID `1.2.840.10045.4.3.2` (`ecdsa-with-SHA256`).
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
/// OID `1.2.840.10045.4.3.4` (`ecdsa-with-SHA512`).
const OID_ECDSA_WITH_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];
/// OID `1.2.840.10045.2.1` (`id-ecPublicKey`).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// OID `1.2.840.10045.3.1.7` (`prime256v1` / `secp256r1`).
const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
/// OID `1.3.132.0.35` (`secp521r1` / NIST P-521).
const OID_SECP521R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];
/// OID `2.5.4.3` (`id-at-commonName`).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.29.14` (`id-ce-subjectKeyIdentifier`).
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1D, 0x0E];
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

/// Supported `webpki` verification algorithms for the Hub Admin PKI (`ECDSA P-521` primary +
/// `ECDSA P-256` compatibility for Secure Enclave CSRs and pre-upgrade databases).
static WEBPKI_ECDSA_ALGS: &[&dyn rustls_pki_types::SignatureVerificationAlgorithm] = &[
    webpki::aws_lc_rs::ECDSA_P521_SHA512,
    webpki::aws_lc_rs::ECDSA_P256_SHA256,
];

/// Elliptic curve used by an [`AdminCa`] instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminCurve {
    /// Primary NIST `secp521r1` (`ECDSA P-521 + SHA-512`).
    P521,
    /// Legacy compatibility `secp256r1` (`ECDSA P-256 + SHA-256`) for pre-upgrade stores.
    P256,
}

impl AdminCurve {
    const fn signing_alg(self) -> &'static EcdsaSigningAlgorithm {
        match self {
            Self::P521 => &ECDSA_P521_SHA512_ASN1_SIGNING,
            Self::P256 => &ECDSA_P256_SHA256_ASN1_SIGNING,
        }
    }

    const fn curve_oid(self) -> &'static [u8] {
        match self {
            Self::P521 => OID_SECP521R1,
            Self::P256 => OID_PRIME256V1,
        }
    }

    const fn sig_oid(self) -> &'static [u8] {
        match self {
            Self::P521 => OID_ECDSA_WITH_SHA512,
            Self::P256 => OID_ECDSA_WITH_SHA256,
        }
    }

    const fn uncompressed_pub_len(self) -> usize {
        match self {
            Self::P521 => UNCOMPRESSED_P521_PUB_LEN,
            Self::P256 => UNCOMPRESSED_P256_PUB_LEN,
        }
    }

    const fn scalar_len(self) -> usize {
        match self {
            Self::P521 => P521_SCALAR_LEN,
            Self::P256 => P256_SCALAR_LEN,
        }
    }
}

/// Hub Admin CA certificate and private key (`ECDSA P-521 + SHA-512` by default).
pub struct AdminCa {
    /// DER-encoded X.509 v3 Hub Admin CA certificate.
    pub cert_der: Vec<u8>,
    /// DER-encoded PKCS#8 private key (wiped on drop).
    pub key_pkcs8: Zeroizing<Vec<u8>>,
    /// Elliptic curve of `key_pkcs8` (`P521` for all newly generated CAs).
    pub curve: AdminCurve,
}

impl std::fmt::Debug for AdminCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminCa")
            .field("fingerprint", &cert_fingerprint(&self.cert_der))
            .finish_non_exhaustive()
    }
}

/// HTTPS server certificate and private key signed by [`AdminCa`].
pub struct ServerCertBundle {
    /// DER-encoded X.509 v3 server leaf certificate.
    pub cert_der: Vec<u8>,
    /// DER-encoded PKCS#8 private key (wiped on drop).
    pub key_pkcs8: Zeroizing<Vec<u8>>,
    /// Subject Alternative Names included in the certificate.
    pub sans: Vec<String>,
    /// Unix timestamp (seconds) when this server certificate was issued.
    pub issued_at: u64,
}

/// A single revoked certificate entry included in an Admin-CA RFC 5280 X.509 v2 CRL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedCertEntry {
    /// Positive big-endian certificate serial bytes (`1..=20` bytes, no leading `0x00` sign pad).
    pub serial: Vec<u8>,
    /// Unix timestamp (seconds) when the certificate was revoked.
    pub revoked_at: u64,
    /// Optional RFC 5280 §5.3.1 `CRLReason` code (`0..=6`, excluding `7`).
    pub reason: Option<u8>,
}

/// Signed RFC 5280 X.509 v2 Certificate Revocation List issued by [`AdminCa`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedWebCrl {
    /// Monotonically increasing `cRLNumber` (`>= 1`).
    pub crl_number: u64,
    /// Unix timestamp (seconds) of `thisUpdate`.
    pub this_update: u64,
    /// Unix timestamp (seconds) of `nextUpdate`.
    pub next_update: u64,
    /// Number of revoked certificate serials carried in this CRL.
    pub entries_count: usize,
    /// DER-encoded RFC 5280 `CertificateList` (omitted from JSON responses).
    #[serde(skip)]
    pub crl_der: Vec<u8>,
    /// PEM-encoded RFC 5280 `CertificateList` (`-----BEGIN X509 CRL-----`).
    pub crl_pem: String,
}

impl std::fmt::Debug for ServerCertBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerCertBundle")
            .field("fingerprint", &cert_fingerprint(&self.cert_der))
            .field("sans", &self.sans)
            .finish_non_exhaustive()
    }
}

/// Newly minted client mTLS admin certificate + private key + iOS bundle.
///
/// The private key is returned once to the administrator and is never persisted by the hub.
pub struct IssuedClientCert {
    /// Unique hub-assigned certificate identifier (`adm-...`).
    pub cert_id: String,
    /// Human-readable device label.
    pub name: String,
    /// Optional spoke/device name on the mesh.
    pub spoke_name: Option<String>,
    /// Granted permissions.
    pub permissions: PermissionSet,
    /// Unix timestamp when issued.
    pub issued_at: u64,
    /// Unix timestamp when the certificate expires.
    pub not_after: u64,
    /// SHA-256 uppercase hex fingerprint of `cert_der`.
    pub fingerprint: String,
    /// Positive big-endian X.509 certificate serial number bytes (for RFC 5280 CRLs).
    pub cert_serial: Vec<u8>,
    /// DER-encoded X.509 v3 client leaf certificate.
    pub cert_der: Vec<u8>,
    /// DER-encoded PKCS#8 private key (wiped on drop).
    pub key_pkcs8: Zeroizing<Vec<u8>>,
    /// 97-byte Apple `SecKeyCreateWithData` ECDSA P-256 private key (`0x04 || X || Y || D`).
    pub sec_key_raw: Zeroizing<Vec<u8>>,
    /// Portable `hpkadm1.<base64url(json)>` bundle for iOS QR scan, paste, or file import.
    pub ios_bundle: Zeroizing<String>,
    /// PEM-encoded client certificate.
    pub cert_pem: String,
    /// PEM-encoded PKCS#8 private key.
    pub key_pem: Zeroizing<String>,
    /// PEM-encoded Hub Admin CA certificate.
    pub ca_pem: String,
    /// SVG QR code of `ios_bundle` (wiped on drop because it encodes the secret client key).
    pub qr_svg: Zeroizing<String>,
}

impl std::fmt::Debug for IssuedClientCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedClientCert")
            .field("cert_id", &self.cert_id)
            .field("name", &self.name)
            .field("fingerprint", &self.fingerprint)
            .field("permissions", &self.permissions)
            .finish_non_exhaustive()
    }
}

/// Wire JSON schema embedded inside an `hpkadm1.<base64url>` iOS admin certificate bundle.
#[derive(Clone, Serialize, Deserialize)]
pub struct IosAdminBundlePayload {
    /// Schema version (`1`).
    pub v: u32,
    /// Hub HTTPS base URL (e.g. `https://100.80.7.1:8443`).
    pub hub_url: String,
    /// Hub-assigned certificate identifier.
    pub cert_id: String,
    /// Human-readable device label.
    pub name: String,
    /// Optional mesh spoke name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spoke_name: Option<String>,
    /// Granted permissions.
    pub permissions: Vec<String>,
    /// Expiration timestamp (Unix seconds).
    pub not_after: u64,
    /// Hub Admin CA certificate SHA-256 fingerprint (uppercase hex; derived from `ca_cert_der`
    /// when omitted on the wire to keep `ECDSA P-521` QR codes compact).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ca_fingerprint: String,
    /// Client certificate SHA-256 fingerprint (uppercase hex; derived from `client_cert_der`
    /// when omitted on the wire to keep `ECDSA P-521` QR codes compact).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cert_fingerprint: String,
    /// Standard base64 of the Hub Admin CA X.509 DER bytes (for server trust pinning).
    pub ca_cert_der: String,
    /// Standard base64 of the client X.509 DER bytes.
    pub client_cert_der: String,
    /// Standard base64 of the 97-byte Apple `SecKeyCreateWithData` P-256 private key (wiped on drop).
    #[serde(with = "crate::backend::serde_zeroizing")]
    pub client_key_sec: Zeroizing<String>,
}

impl std::fmt::Debug for IosAdminBundlePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IosAdminBundlePayload")
            .field("v", &self.v)
            .field("hub_url", &self.hub_url)
            .field("cert_id", &self.cert_id)
            .field("name", &self.name)
            .field("spoke_name", &self.spoke_name)
            .field("permissions", &self.permissions)
            .field("not_after", &self.not_after)
            .field("ca_fingerprint", &self.ca_fingerprint)
            .field("cert_fingerprint", &self.cert_fingerprint)
            .finish_non_exhaustive()
    }
}

/// Wire JSON schema embedded inside a private-key-free `hpkadm2.<base64url>` CSR enrollment token.
///
/// The mobile/CLI client generates its own non-exportable `ECDSA P-521` (or `P-256`) keypair locally,
/// signs a PKCS#10 CSR, and exchanges this one-time token for a signed client certificate over
/// `POST /api/v1/admin/certs/enroll`. Zero private keys ever cross the network or QR code.
///
/// Newly minted tokens omit `ca_cert_der`, `spoke_name`, `permissions`, and `expires_at` so the
/// QR code stays compact (~340 chars, QR version ~12) while keeping full 256-bit TLS pinning via
/// `ca_fingerprint` and server-side enforcement of permissions and expiry. Legacy tokens carrying
/// those fields remain accepted on decode.
#[derive(Clone, Serialize, Deserialize)]
pub struct IosEnrollTokenPayload {
    /// Schema version (`2`).
    pub v: u32,
    /// Hub HTTPS base URL (e.g. `https://100.80.7.1:8443`).
    pub hub_url: String,
    /// One-time enrollment invite identifier (`inv-...`).
    pub invite_id: String,
    /// One-time 32-byte base64url enrollment secret (hashed with SHA-256 in `web.db`; wiped on drop).
    #[serde(with = "crate::backend::serde_zeroizing")]
    pub secret: Zeroizing<String>,
    /// Human-readable device label.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Optional mesh spoke name (authoritatively stored on the hub; omitted in compact QR tokens).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spoke_name: Option<String>,
    /// Granted permissions encoded into the issued certificate (authoritatively enforced on the hub;
    /// omitted in compact QR tokens).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    /// Optional one-time invite expiration timestamp in Unix seconds (authoritatively enforced on the
    /// hub; omitted when zero in compact QR tokens).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub expires_at: u64,
    /// Hub Admin CA certificate SHA-256 fingerprint (uppercase hex; pins TLS bootstrap).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ca_fingerprint: String,
    /// Optional standard base64 of the Hub Admin CA X.509 DER bytes (omitted in compact QR tokens;
    /// clients pin the presented TLS chain to `ca_fingerprint` and verify the returned CA DER).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ca_cert_der: String,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if predicate requires &T"
)]
const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

impl std::fmt::Debug for IosEnrollTokenPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IosEnrollTokenPayload")
            .field("v", &self.v)
            .field("hub_url", &self.hub_url)
            .field("invite_id", &self.invite_id)
            .field("name", &self.name)
            .field("expires_at", &self.expires_at)
            .field("ca_fingerprint", &self.ca_fingerprint)
            .finish_non_exhaustive()
    }
}

/// Client mTLS certificate signed from a client-generated PKCS#10 CSR (contains zero private keys).
#[derive(Debug, Clone)]
pub struct EnrolledCertArtifact {
    /// Unique hub-assigned certificate identifier (`adm-...`).
    pub cert_id: String,
    /// Human-readable device label.
    pub name: String,
    /// Optional spoke/device name on the mesh.
    pub spoke_name: Option<String>,
    /// Granted permissions.
    pub permissions: PermissionSet,
    /// Unix timestamp when issued.
    pub issued_at: u64,
    /// Unix timestamp when the certificate expires.
    pub not_after: u64,
    /// SHA-256 uppercase hex fingerprint of `cert_der`.
    pub fingerprint: String,
    /// Positive big-endian X.509 certificate serial number bytes.
    pub cert_serial: Vec<u8>,
    /// DER-encoded X.509 v3 client leaf certificate.
    pub cert_der: Vec<u8>,
    /// PEM-encoded client certificate.
    pub cert_pem: String,
    /// PEM-encoded Hub Admin CA certificate.
    pub ca_pem: String,
    /// PEM bundle of Hopak's compiled-in classical Root CA trust anchors (`E1`).
    pub official_roots_pem: String,
}

/// Subject Alternative Name entry for a server or client certificate.
enum SanEntry<'a> {
    Dns(&'a str),
    Ip(IpAddr),
    Uri(&'a str),
}

impl AdminCa {
    /// Generates a fresh `ECDSA P-521 + SHA-512` Hub Admin CA certificate and private key.
    pub fn generate(now_unix: u64) -> Result<Self, WebError> {
        let curve = AdminCurve::P521;
        let rng = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(curve.signing_alg(), &rng).map_err(|_err| WebError::Crypto {
                what: "generating Hub Admin CA P-521 keypair",
            })?;
        let key_pkcs8 = Zeroizing::new(pkcs8.as_ref().to_vec());
        let key_pair =
            EcdsaKeyPair::from_pkcs8(curve.signing_alg(), &key_pkcs8).map_err(|_err| WebError::Crypto {
                what: "loading Hub Admin CA P-521 keypair",
            })?;

        let spki = encode_ecdsa_spki(curve, key_pair.public_key().as_ref());
        let serial = random_serial()?;
        let dn = encode_common_name(ADMIN_CA_CN);
        let not_before = now_unix.saturating_sub(CERT_CLOCK_SKEW_SECS);
        let not_after = now_unix.saturating_add(CA_LIFETIME_SECS);
        let extensions = encode_ca_extensions(key_pair.public_key().as_ref());
        let tbs = encode_tbs(
            curve,
            &serial,
            &dn,
            &dn,
            not_before,
            not_after,
            &spki,
            &extensions,
        )?;
        let cert_der = sign_ecdsa_tbs(curve, &key_pair, &rng, &tbs)?;

        Ok(Self {
            cert_der,
            key_pkcs8,
            curve,
        })
    }

    /// Reconstructs an [`AdminCa`] from persisted DER bytes (`ECDSA P-521` primary or legacy `P-256`).
    pub fn from_der(cert_der: Vec<u8>, key_pkcs8: Vec<u8>) -> Result<Self, WebError> {
        let key_pkcs8 = Zeroizing::new(key_pkcs8);
        if EcdsaKeyPair::from_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, &key_pkcs8).is_ok() {
            return Ok(Self {
                cert_der,
                key_pkcs8,
                curve: AdminCurve::P521,
            });
        }
        let _legacy =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_pkcs8).map_err(|_err| {
                WebError::Crypto {
                    what: "loading persisted Hub Admin CA key",
                }
            })?;
        Ok(Self {
            cert_der,
            key_pkcs8,
            curve: AdminCurve::P256,
        })
    }

    /// SHA-256 uppercase hex fingerprint of the CA certificate.
    pub fn fingerprint(&self) -> String {
        cert_fingerprint(&self.cert_der)
    }

    /// PEM representation of the CA certificate.
    pub fn cert_pem(&self) -> String {
        encode_pem("CERTIFICATE", &self.cert_der)
    }

    /// Issues an HTTPS server certificate covering `sans` (IP addresses and DNS hostnames).
    pub fn issue_server_cert(&self, sans: &[String], now_unix: u64) -> Result<ServerCertBundle, WebError> {
        let rng = SystemRandom::new();
        let ca_pair = self.ca_key_pair()?;

        let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(self.curve.signing_alg(), &rng).map_err(|_err| {
            WebError::Crypto {
                what: "generating server TLS ECDSA keypair",
            }
        })?;
        let key_pkcs8 = Zeroizing::new(leaf_pkcs8.as_ref().to_vec());
        let leaf_pair = EcdsaKeyPair::from_pkcs8(self.curve.signing_alg(), &key_pkcs8).map_err(|_err| {
            WebError::Crypto {
                what: "loading server TLS ECDSA keypair",
            }
        })?;

        let mut normalized_sans = Vec::new();
        for raw in sans {
            let trimmed = raw.trim();
            if !trimmed.is_empty()
                && !normalized_sans
                    .iter()
                    .any(|existing: &String| existing == trimmed)
            {
                normalized_sans.push(trimmed.to_owned());
            }
        }
        for default_san in ["localhost", "127.0.0.1", "::1"] {
            if !normalized_sans.iter().any(|s| s == default_san) {
                normalized_sans.push(default_san.to_owned());
            }
        }

        let mut san_entries = Vec::with_capacity(normalized_sans.len());
        for entry in &normalized_sans {
            if let Ok(ip) = entry.parse::<IpAddr>() {
                san_entries.push(SanEntry::Ip(ip));
            } else {
                san_entries.push(SanEntry::Dns(entry.as_str()));
            }
        }

        let spki = encode_ecdsa_spki(self.curve, leaf_pair.public_key().as_ref());
        let serial = random_serial()?;
        let issuer_dn = encode_common_name(ADMIN_CA_CN);
        let subject_dn = encode_common_name(SERVER_CERT_CN);
        let not_before = now_unix.saturating_sub(CERT_CLOCK_SKEW_SECS);
        let max_not_after = not_before.saturating_add(hopak_pki::CERT_MAX_LIFETIME_SECS);
        let not_after = now_unix.saturating_add(SERVER_LIFETIME_SECS).min(max_not_after);
        let extensions = encode_leaf_extensions(OID_EKU_SERVER_AUTH, &san_entries);
        let tbs = encode_tbs(
            self.curve,
            &serial,
            &issuer_dn,
            &subject_dn,
            not_before,
            not_after,
            &spki,
            &extensions,
        )?;
        let cert_der = sign_ecdsa_tbs(self.curve, &ca_pair, &rng, &tbs)?;

        verify_leaf_cert(&cert_der, &self.cert_der, KeyUsage::server_auth(), now_unix)?;
        // Verify DNS SAN check for localhost to ensure SAN extension encoding is accepted by webpki.
        let cert_ref = CertificateDer::from(cert_der.as_slice());
        let end = EndEntityCert::try_from(&cert_ref).map_err(|_err| WebError::Crypto {
            what: "parsing self-signed server certificate",
        })?;
        let localhost = ServerName::try_from("localhost").map_err(|_err| WebError::Crypto {
            what: "parsing localhost server name",
        })?;
        end.verify_is_valid_for_subject_name(&localhost)
            .map_err(|_err| WebError::Crypto {
                what: "verifying server SAN extension",
            })?;

        Ok(ServerCertBundle {
            cert_der,
            key_pkcs8,
            sans: normalized_sans,
            issued_at: now_unix,
        })
    }

    /// Signs a strict RFC 5280 X.509 v2 CRL under this Hub Admin CA's ECDSA P-256 key.
    pub fn issue_crl(
        &self,
        crl_number: u64,
        now_unix: u64,
        validity_secs: u64,
        entries: &[RevokedCertEntry],
    ) -> Result<SignedWebCrl, WebError> {
        if crl_number == 0 {
            return Err(WebError::InvalidInput {
                message: "CRL number must be >= 1".to_owned(),
            });
        }
        if !(60..=MAX_CRL_VALIDITY_SECS).contains(&validity_secs) {
            return Err(WebError::InvalidInput {
                message: format!("CRL validity must be between 60 and {MAX_CRL_VALIDITY_SECS} seconds"),
            });
        }
        let next_update = now_unix.saturating_add(validity_secs);
        let rng = SystemRandom::new();
        let ca_pair = self.ca_key_pair()?;
        let issuer_dn = encode_common_name(ADMIN_CA_CN);
        let this_update_der = encode_x509_time(now_unix)?;
        let next_update_der = encode_x509_time(next_update)?;

        let mut tbs_body = Vec::with_capacity(256 + entries.len() * 48);
        // TBSCertList.version = v2 (INTEGER 1)
        tbs_body.extend_from_slice(&der_integer(&[0x01]));
        tbs_body.extend_from_slice(&encode_ecdsa_sig_alg_id(self.curve));
        tbs_body.extend_from_slice(&issuer_dn);
        tbs_body.extend_from_slice(&this_update_der);
        tbs_body.extend_from_slice(&next_update_der);

        if !entries.is_empty() {
            let mut revoked_seq = Vec::with_capacity(entries.len() * 40);
            for entry in entries {
                if entry.serial.is_empty()
                    || entry.serial.len() > MAX_CERT_SERIAL_LEN
                    || entry.serial.iter().all(|&b| b == 0)
                {
                    return Err(WebError::InvalidInput {
                        message: "revoked certificate serial must be 1..=20 positive bytes".to_owned(),
                    });
                }
                let mut row = der_integer(&entry.serial);
                row.extend_from_slice(&encode_x509_time(entry.revoked_at)?);
                if let Some(reason) = entry.reason {
                    if reason > 10 || reason == 7 {
                        return Err(WebError::InvalidInput {
                            message: "invalid RFC 5280 CRLReason code".to_owned(),
                        });
                    }
                    let ext = encode_extension(OID_CRL_REASON, false, &[0x0A, 0x01, reason]);
                    row.extend_from_slice(&der_sequence(&ext));
                }
                revoked_seq.extend_from_slice(&der_sequence(&row));
            }
            tbs_body.extend_from_slice(&der_sequence(&revoked_seq));
        }

        let num_bytes = crl_number.to_be_bytes();
        let crl_num_ext = encode_extension(OID_CRL_NUMBER, false, &der_integer(&num_bytes));
        tbs_body.extend_from_slice(&der_explicit_context(0, &der_sequence(&crl_num_ext)));

        let tbs = der_sequence(&tbs_body);
        let crl_der = sign_ecdsa_tbs(self.curve, &ca_pair, &rng, &tbs)?;
        // Self-check DER structure with rustls-webpki.
        let _parsed = BorrowedCertRevocationList::from_der(&crl_der).map_err(|_err| WebError::Crypto {
            what: "generated Admin-CA X.509 v2 CRL failed webpki parsing",
        })?;
        let crl_pem = encode_pem("X509 CRL", &crl_der);
        Ok(SignedWebCrl {
            crl_number,
            this_update: now_unix,
            next_update,
            entries_count: entries.len(),
            crl_der,
            crl_pem,
        })
    }

    /// Issues an ECDSA P-256 mTLS client certificate and portable iOS admin bundle.
    pub fn issue_client_cert(
        &self,
        name: &str,
        spoke_name: Option<&str>,
        permissions: PermissionSet,
        hub_url: &str,
        valid_days: u32,
        now_unix: u64,
    ) -> Result<IssuedClientCert, WebError> {
        let (trimmed_name, hub_url_trimmed) =
            validate_client_cert_request(name, permissions, hub_url, valid_days)?;

        let rng = SystemRandom::new();
        let ca_pair = self.ca_key_pair()?;

        let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(self.curve.signing_alg(), &rng).map_err(|_err| {
            WebError::Crypto {
                what: "generating client mTLS ECDSA keypair",
            }
        })?;
        let key_pkcs8 = Zeroizing::new(leaf_pkcs8.as_ref().to_vec());
        let leaf_pair = EcdsaKeyPair::from_pkcs8(self.curve.signing_alg(), &key_pkcs8).map_err(|_err| {
            WebError::Crypto {
                what: "loading client mTLS ECDSA keypair",
            }
        })?;

        let sec_key_raw =
            extract_apple_ecdsa_sec_key(self.curve, &key_pkcs8, leaf_pair.public_key().as_ref())?;
        let cert_id = random_cert_id()?;
        let id_uri = format!("{ADMIN_CERT_URI_PREFIX}{cert_id}");
        let perms_uri = format!("{ADMIN_PERMS_URI_PREFIX}{}", permissions.to_csv());
        let role_uri = format!("{CLAIM_ROLE_PREFIX}admin");
        let cn = format!("hopak-admin:{trimmed_name}");

        let spki = encode_ecdsa_spki(self.curve, leaf_pair.public_key().as_ref());
        let serial = random_serial()?;
        let issuer_dn = encode_common_name(ADMIN_CA_CN);
        let subject_dn = encode_common_name(&cn);
        let not_before = now_unix.saturating_sub(CERT_CLOCK_SKEW_SECS);
        let max_not_after = not_before.saturating_add(hopak_pki::CERT_MAX_LIFETIME_SECS);
        let not_after = now_unix
            .saturating_add(u64::from(valid_days).saturating_mul(86_400))
            .min(max_not_after);
        let san_entries = [
            SanEntry::Uri(&id_uri),
            SanEntry::Uri(&perms_uri),
            SanEntry::Uri(&role_uri),
        ];
        let extensions = encode_leaf_extensions(OID_EKU_CLIENT_AUTH, &san_entries);
        let tbs = encode_tbs(
            self.curve,
            &serial,
            &issuer_dn,
            &subject_dn,
            not_before,
            not_after,
            &spki,
            &extensions,
        )?;
        let cert_der = sign_ecdsa_tbs(self.curve, &ca_pair, &rng, &tbs)?;
        verify_leaf_cert(&cert_der, &self.cert_der, KeyUsage::client_auth(), now_unix)?;

        let fingerprint = cert_fingerprint(&cert_der);
        let spoke_opt = spoke_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let payload = IosAdminBundlePayload {
            v: 1,
            hub_url: hub_url_trimmed.to_owned(),
            cert_id: cert_id.clone(),
            name: trimmed_name.to_owned(),
            spoke_name: spoke_opt.clone(),
            permissions: permissions
                .list()
                .into_iter()
                .map(|p| p.as_str().to_owned())
                .collect(),
            not_after,
            ca_fingerprint: String::new(),
            cert_fingerprint: String::new(),
            ca_cert_der: B64_STD.encode(&self.cert_der),
            client_cert_der: B64_STD.encode(&cert_der),
            client_key_sec: Zeroizing::new(B64_STD.encode(sec_key_raw.as_slice())),
        };
        let payload_json = Zeroizing::new(serde_json::to_vec(&payload).map_err(|_err| WebError::Crypto {
            what: "serializing iOS admin bundle",
        })?);
        let ios_bundle = Zeroizing::new(format!(
            "{ADMIN_BUNDLE_PREFIX}{}",
            B64_URL.encode(payload_json.as_slice())
        ));
        let qr_svg = Zeroizing::new(render_qr_svg(&ios_bundle)?);

        Ok(IssuedClientCert {
            cert_id,
            name: trimmed_name.to_owned(),
            spoke_name: spoke_opt,
            permissions,
            issued_at: now_unix,
            not_after,
            fingerprint,
            cert_serial: serial.to_vec(),
            cert_pem: encode_pem("CERTIFICATE", &cert_der),
            key_pem: Zeroizing::new(encode_pem("PRIVATE KEY", &key_pkcs8)),
            ca_pem: self.cert_pem(),
            cert_der,
            key_pkcs8,
            sec_key_raw,
            ios_bundle,
            qr_svg,
        })
    }

    /// Verifies cryptographic Proof-of-Possession on a client-generated PKCS#10 CSR (`ECDSA P-521`
    /// or hardware-enclave `ECDSA P-256`) and signs a client mTLS certificate without ever seeing
    /// or handling a client private key (`hpkadm2.` enrollment flow).
    pub fn issue_client_cert_from_csr(
        &self,
        csr_pem_or_der: &[u8],
        name: &str,
        spoke_name: Option<&str>,
        permissions: PermissionSet,
        valid_days: u32,
        now_unix: u64,
    ) -> Result<EnrolledCertArtifact, WebError> {
        self.issue_client_cert_from_csr_with_posture(
            csr_pem_or_der,
            name,
            spoke_name,
            permissions,
            None,
            valid_days,
            now_unix,
        )
    }

    /// Like [`Self::issue_client_cert_from_csr`], additionally stamping an attested
    /// [`SecurityPosture`] into the issued Tier-2 client leaf certificate.
    #[expect(
        clippy::too_many_arguments,
        reason = "CSR enrollment explicitly binds CSR, subject, permissions, posture, validity, and clock"
    )]
    pub fn issue_client_cert_from_csr_with_posture(
        &self,
        csr_pem_or_der: &[u8],
        name: &str,
        spoke_name: Option<&str>,
        permissions: PermissionSet,
        posture: Option<&SecurityPosture>,
        valid_days: u32,
        now_unix: u64,
    ) -> Result<EnrolledCertArtifact, WebError> {
        let (trimmed_name, _) =
            validate_client_cert_request(name, permissions, "https://localhost", valid_days)?;
        let verified_csr =
            VerifiedCsr::parse_and_verify(csr_pem_or_der).map_err(|err| WebError::InvalidInput {
                message: format!("invalid PKCS#10 CSR: {err}"),
            })?;

        let cert_id = random_cert_id()?;
        self.issue_client_cert_for_spki_internal(
            verified_csr.spki_der(),
            cert_id,
            trimmed_name,
            spoke_name,
            permissions,
            1,
            posture,
            valid_days,
            now_unix,
        )
    }

    /// Re-issues a fresh Tier-2 admin client leaf certificate over an enrolled device's existing
    /// verified `spki_der` (private key never leaves the device!) with a brand-new serial number,
    /// incremented `epoch`, updated `urn:hopak:perms:` claim, and optional [`SecurityPosture`]
    /// claims. Used for automatic re-issuance & rotation on permission changes.
    #[expect(
        clippy::too_many_arguments,
        reason = "re-issuance binds SPKI, cert ID, name, spoke, perms, epoch, posture, validity, and clock"
    )]
    pub fn reissue_client_cert_for_spki(
        &self,
        spki_der: &[u8],
        cert_id: &str,
        name: &str,
        spoke_name: Option<&str>,
        permissions: PermissionSet,
        epoch: u64,
        posture: Option<&SecurityPosture>,
        valid_days: u32,
        now_unix: u64,
    ) -> Result<EnrolledCertArtifact, WebError> {
        let (trimmed_name, _) =
            validate_client_cert_request(name, permissions, "https://localhost", valid_days)?;
        self.issue_client_cert_for_spki_internal(
            spki_der,
            cert_id.to_owned(),
            trimmed_name,
            spoke_name,
            permissions,
            epoch.max(1),
            posture,
            valid_days,
            now_unix,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared internal SPKI client leaf issuer"
    )]
    fn issue_client_cert_for_spki_internal(
        &self,
        spki_der: &[u8],
        cert_id: String,
        trimmed_name: &str,
        spoke_name: Option<&str>,
        permissions: PermissionSet,
        epoch: u64,
        posture: Option<&SecurityPosture>,
        valid_days: u32,
        now_unix: u64,
    ) -> Result<EnrolledCertArtifact, WebError> {
        let rng = SystemRandom::new();
        let ca_pair = self.ca_key_pair()?;
        let id_uri = format!("{ADMIN_CERT_URI_PREFIX}{cert_id}");
        let perms_uri = format!("{ADMIN_PERMS_URI_PREFIX}{}", permissions.to_csv());
        let role_uri = format!("{CLAIM_ROLE_PREFIX}admin");
        let mut owned_uris = vec![id_uri, perms_uri, role_uri];
        if let Some(p) = posture {
            owned_uris.push(format!("{}{}", hopak_pki::CLAIM_ROT_PREFIX, p.rot));
            owned_uris.push(format!("{}{}", hopak_pki::CLAIM_OS_PREFIX, p.os.to_claim_value()));
            owned_uris.push(format!("{}{}", hopak_pki::CLAIM_SPV_PREFIX, p.attestation));
            owned_uris.push(format!("{CLAIM_EPOCH_PREFIX}{epoch}"));
            if let Some(digest) = p.attestation_digest {
                owned_uris.push(format!(
                    "{}{}",
                    hopak_pki::CLAIM_ATTEST_PREFIX,
                    encode_serial_hex(&digest)
                ));
            }
        }
        let san_entries: Vec<SanEntry<'_>> = owned_uris.iter().map(|u| SanEntry::Uri(u)).collect();
        let cn = format!("hopak-admin:{trimmed_name}");

        let serial = random_serial()?;
        let issuer_dn = encode_common_name(ADMIN_CA_CN);
        let subject_dn = encode_common_name(&cn);
        let not_before = now_unix.saturating_sub(CERT_CLOCK_SKEW_SECS);
        let max_not_after = not_before.saturating_add(hopak_pki::CERT_MAX_LIFETIME_SECS);
        let not_after = now_unix
            .saturating_add(u64::from(valid_days).saturating_mul(86_400))
            .min(max_not_after);
        let extensions = encode_leaf_extensions(OID_EKU_CLIENT_AUTH, &san_entries);
        let tbs = encode_tbs(
            self.curve,
            &serial,
            &issuer_dn,
            &subject_dn,
            not_before,
            not_after,
            spki_der,
            &extensions,
        )?;
        let cert_der = sign_ecdsa_tbs(self.curve, &ca_pair, &rng, &tbs)?;
        verify_leaf_cert(&cert_der, &self.cert_der, KeyUsage::client_auth(), now_unix)?;

        let fingerprint = cert_fingerprint(&cert_der);
        let spoke_opt = spoke_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        Ok(EnrolledCertArtifact {
            cert_id,
            name: trimmed_name.to_owned(),
            spoke_name: spoke_opt,
            permissions,
            issued_at: now_unix,
            not_after,
            fingerprint,
            cert_serial: serial.to_vec(),
            cert_pem: encode_pem("CERTIFICATE", &cert_der),
            ca_pem: self.cert_pem(),
            official_roots_pem: official_classical_roots_pem(),
            cert_der,
        })
    }

    fn ca_key_pair(&self) -> Result<EcdsaKeyPair, WebError> {
        EcdsaKeyPair::from_pkcs8(self.curve.signing_alg(), &self.key_pkcs8).map_err(|_err| WebError::Crypto {
            what: "loading Hub Admin CA ECDSA keypair",
        })
    }

    /// Test-only helper that signs an arbitrary client leaf certificate with caller-supplied
    /// validity timestamps and URI SANs (used to verify >360d lifetime rejection and malformed
    /// Hopak SAN rejection at the TLS verifier boundary).
    #[cfg(test)]
    pub(crate) fn issue_raw_client_cert_for_test(
        &self,
        not_before: u64,
        not_after: u64,
        uri_sans: &[&str],
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), WebError> {
        let rng = SystemRandom::new();
        let ca_pair = self.ca_key_pair()?;
        let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(self.curve.signing_alg(), &rng).map_err(|_err| {
            WebError::Crypto {
                what: "generating test client keypair",
            }
        })?;
        let key_pkcs8 = Zeroizing::new(leaf_pkcs8.as_ref().to_vec());
        let leaf_pair = EcdsaKeyPair::from_pkcs8(self.curve.signing_alg(), &key_pkcs8).map_err(|_err| {
            WebError::Crypto {
                what: "loading test client keypair",
            }
        })?;
        let spki = encode_ecdsa_spki(self.curve, leaf_pair.public_key().as_ref());
        let serial = random_serial()?;
        let issuer_dn = encode_common_name(ADMIN_CA_CN);
        let subject_dn = encode_common_name("hopak-admin:test-raw");
        let san_entries: Vec<SanEntry<'_>> = uri_sans.iter().map(|u| SanEntry::Uri(u)).collect();
        let extensions = encode_leaf_extensions(OID_EKU_CLIENT_AUTH, &san_entries);
        let tbs = encode_tbs(
            self.curve,
            &serial,
            &issuer_dn,
            &subject_dn,
            not_before,
            not_after,
            &spki,
            &extensions,
        )?;
        let cert_der = sign_ecdsa_tbs(self.curve, &ca_pair, &rng, &tbs)?;
        Ok((cert_der, key_pkcs8))
    }
}

fn validate_client_cert_request<'a>(
    name: &'a str,
    permissions: PermissionSet,
    hub_url: &'a str,
    valid_days: u32,
) -> Result<(&'a str, &'a str), WebError> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() || trimmed_name.len() > 64 {
        return Err(WebError::InvalidInput {
            message: "certificate name must be 1 to 64 characters".to_owned(),
        });
    }
    if !trimmed_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b' '))
    {
        return Err(WebError::InvalidInput {
            message: "certificate name contains unsupported characters".to_owned(),
        });
    }
    if !(MIN_CLIENT_CERT_DAYS..=MAX_CLIENT_CERT_DAYS).contains(&valid_days) {
        return Err(WebError::InvalidInput {
            message: format!(
                "validity must be between {MIN_CLIENT_CERT_DAYS} and {MAX_CLIENT_CERT_DAYS} days"
            ),
        });
    }
    if permissions.is_empty() {
        return Err(WebError::InvalidInput {
            message: "certificate must grant at least one permission".to_owned(),
        });
    }
    let hub_url_trimmed = hub_url.trim().trim_end_matches('/');
    if !hub_url_trimmed.starts_with("https://") {
        return Err(WebError::InvalidInput {
            message: "hub_url must start with https://".to_owned(),
        });
    }
    Ok((trimmed_name, hub_url_trimmed))
}

/// Encodes a private-key-free `hpkadm2.<base64url(json)>` CSR enrollment token.
pub fn encode_enroll_token(payload: &IosEnrollTokenPayload) -> Result<Zeroizing<String>, WebError> {
    let json_bytes = Zeroizing::new(serde_json::to_vec(payload).map_err(|_err| WebError::Crypto {
        what: "serializing hpkadm2 enrollment token",
    })?);
    Ok(Zeroizing::new(format!(
        "{ADMIN_ENROLL_PREFIX}{}",
        B64_URL.encode(json_bytes.as_slice())
    )))
}

/// Decodes and validates an `hpkadm2.<base64url(json)>` CSR enrollment token.
pub fn parse_enroll_token(text: &str) -> Result<IosEnrollTokenPayload, WebError> {
    let trimmed = text.trim();
    let encoded = trimmed
        .strip_prefix(ADMIN_ENROLL_PREFIX)
        .ok_or_else(|| WebError::InvalidInput {
            message: format!("enrollment token must start with {ADMIN_ENROLL_PREFIX}"),
        })?;
    let bytes = Zeroizing::new(B64_URL.decode(encoded).map_err(|_err| WebError::InvalidInput {
        message: "enrollment token is not valid base64url".to_owned(),
    })?);
    let mut payload: IosEnrollTokenPayload =
        serde_json::from_slice(&bytes).map_err(|_err| WebError::InvalidInput {
            message: "enrollment token JSON is malformed".to_owned(),
        })?;
    if payload.v != 2 {
        return Err(WebError::InvalidInput {
            message: format!("unsupported enrollment token version {}", payload.v),
        });
    }
    if payload.ca_fingerprint.is_empty() {
        if payload.ca_cert_der.is_empty() {
            return Err(WebError::InvalidInput {
                message: "enrollment token must include ca_fingerprint or ca_cert_der".to_owned(),
            });
        }
        let ca_der = B64_STD
            .decode(&payload.ca_cert_der)
            .map_err(|_err| WebError::InvalidInput {
                message: "enrollment token ca_cert_der is not valid base64".to_owned(),
            })?;
        payload.ca_fingerprint = cert_fingerprint(&ca_der);
    }
    Ok(payload)
}

/// Returns PEM blocks for Hopak's compiled-in classical `ECDSA P-521` Root CA trust anchor(s).
pub fn official_classical_roots_pem() -> String {
    let mut out = String::new();
    for root in OFFICIAL_ROOT_CAS {
        if root.alg == PkiSigAlg::EcdsaP521Sha512 {
            out.push_str(&encode_pem("CERTIFICATE", root.cert_der));
        }
    }
    out
}

/// Decodes and validates an `hpkadm1.<base64url(json)>` iOS admin bundle.
pub fn parse_ios_bundle(text: &str) -> Result<IosAdminBundlePayload, WebError> {
    let trimmed = text.trim();
    let encoded = trimmed
        .strip_prefix(ADMIN_BUNDLE_PREFIX)
        .ok_or_else(|| WebError::InvalidInput {
            message: format!("bundle must start with {ADMIN_BUNDLE_PREFIX}"),
        })?;
    let bytes = Zeroizing::new(B64_URL.decode(encoded).map_err(|_err| WebError::InvalidInput {
        message: "bundle is not valid base64url".to_owned(),
    })?);
    let mut payload: IosAdminBundlePayload =
        serde_json::from_slice(&bytes).map_err(|_err| WebError::InvalidInput {
            message: "bundle JSON is malformed".to_owned(),
        })?;
    if payload.v != 1 {
        return Err(WebError::InvalidInput {
            message: format!("unsupported bundle version {}", payload.v),
        });
    }
    if payload.ca_fingerprint.is_empty() {
        let ca_der = B64_STD
            .decode(&payload.ca_cert_der)
            .map_err(|_err| WebError::InvalidInput {
                message: "bundle ca_cert_der is not valid base64".to_owned(),
            })?;
        payload.ca_fingerprint = cert_fingerprint(&ca_der);
    }
    if payload.cert_fingerprint.is_empty() {
        let client_der = B64_STD
            .decode(&payload.client_cert_der)
            .map_err(|_err| WebError::InvalidInput {
                message: "bundle client_cert_der is not valid base64".to_owned(),
            })?;
        payload.cert_fingerprint = cert_fingerprint(&client_der);
    }
    Ok(payload)
}

/// Computes the uppercase SHA-256 hex fingerprint of a DER-encoded X.509 certificate.
pub fn cert_fingerprint(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _infallible = write!(out, "{byte:02X}");
    }
    out
}

/// Converts a DER payload into a standard 64-column PEM block.
pub fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = B64_STD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Renders a self-contained high-contrast SVG QR code string for `text` directly from the QR matrix.
///
/// Uses `EcLevel::L` for payloads longer than 220 bytes to minimize QR version and maximize
/// on-screen module size, merges contiguous horizontal dark runs to prevent sub-pixel seams, and
/// chooses an exact integer pixel-per-module scale within `[280, 380]` CSS pixels.
pub fn render_qr_svg(text: &str) -> Result<String, WebError> {
    use std::fmt::Write as _;

    let payload = text.as_bytes();
    let code = if payload.len() <= QR_LOW_ECC_THRESHOLD_BYTES {
        QrCode::with_error_correction_level(payload, qrcode::EcLevel::M)
            .or_else(|_err| QrCode::with_error_correction_level(payload, qrcode::EcLevel::L))
    } else {
        QrCode::with_error_correction_level(payload, qrcode::EcLevel::L)
    }
    .map_err(|_err| WebError::InvalidInput {
        message: "payload is too large for a QR code".to_owned(),
    })?;
    let width = code.width();
    let quiet = QR_QUIET_ZONE_MODULES;
    let total = width.saturating_add(quiet.saturating_mul(2));
    let px_per_module = (QR_MAX_RENDER_PX / total.max(1)).clamp(QR_MIN_PX_PER_MODULE, QR_MAX_PX_PER_MODULE);
    let render_px = total
        .saturating_mul(px_per_module)
        .clamp(QR_MIN_RENDER_PX, QR_MAX_RENDER_PX);

    let colors = code.to_colors();
    let mut path = String::with_capacity(colors.len().saturating_mul(3));
    for (row_idx, row) in colors.chunks_exact(width).enumerate() {
        let y = row_idx.saturating_add(quiet);
        let mut run_start: Option<usize> = None;
        for (col_idx, &color) in row.iter().enumerate() {
            if color == QrColor::Dark {
                if run_start.is_none() {
                    run_start = Some(col_idx);
                }
            } else if let Some(start) = run_start.take() {
                let x = start.saturating_add(quiet);
                let run_len = col_idx.saturating_sub(start);
                let _infallible = write!(path, "M{x} {y}h{run_len}v1h-{run_len}z");
            }
        }
        if let Some(start) = run_start {
            let x = start.saturating_add(quiet);
            let run_len = width.saturating_sub(start);
            let _infallible = write!(path, "M{x} {y}h{run_len}v1h-{run_len}z");
        }
    }
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" role=\"img\" aria-label=\"QR code\" \
         viewBox=\"0 0 {total} {total}\" width=\"{render_px}\" height=\"{render_px}\" \
         shape-rendering=\"crispEdges\">\
         <rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>\
         <path d=\"{path}\" fill=\"#000000\"/></svg>"
    ))
}

/// Current wall-clock Unix timestamp in seconds.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Builds `rustls` certificate chain and private key types from DER buffers.
pub fn server_rustls_credentials(
    server_cert_der: &[u8],
    ca_cert_der: &[u8],
    server_key_pkcs8: &[u8],
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let chain = vec![
        CertificateDer::from(server_cert_der.to_vec()),
        CertificateDer::from(ca_cert_der.to_vec()),
    ];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key_pkcs8.to_vec()));
    (chain, key)
}

/// Verifies a leaf certificate against `ca_cert_der` for `usage` at `now_unix`.
pub fn verify_leaf_cert(
    leaf_der: &[u8],
    ca_cert_der: &[u8],
    usage: KeyUsage,
    now_unix: u64,
) -> Result<(), WebError> {
    verify_leaf_cert_with_crl(leaf_der, ca_cert_der, None, usage, now_unix)
}

/// Verifies a leaf certificate against `ca_cert_der` for `usage` at `now_unix`, enforcing an
/// optional DER-encoded RFC 5280 X.509 v2 CRL (signature, `nextUpdate`, and revocation status).
pub fn verify_leaf_cert_with_crl(
    leaf_der: &[u8],
    ca_cert_der: &[u8],
    crl_der: Option<&[u8]>,
    usage: KeyUsage,
    now_unix: u64,
) -> Result<(), WebError> {
    let now = UnixTime::since_unix_epoch(Duration::from_secs(now_unix));
    verify_leaf_cert_webpki(leaf_der, ca_cert_der, crl_der, usage, now).map_err(|err| match err {
        webpki::Error::CertRevoked => WebError::Unauthorized {
            reason: "certificate revoked by CRL",
        },
        webpki::Error::CertExpired { .. } => WebError::Unauthorized {
            reason: "certificate expired",
        },
        webpki::Error::CrlExpired { .. } => WebError::Crypto {
            what: "Admin-CA CRL expired",
        },
        _ => WebError::Crypto {
            what: "verifying leaf certificate chain",
        },
    })
}

pub(crate) fn verify_leaf_cert_webpki(
    leaf_der: &[u8],
    ca_cert_der: &[u8],
    crl_der: Option<&[u8]>,
    usage: KeyUsage,
    now: UnixTime,
) -> Result<(), webpki::Error> {
    let ca_ref = CertificateDer::from(ca_cert_der);
    let anchor = anchor_from_trusted_cert(&ca_ref)?;
    let leaf_ref = CertificateDer::from(leaf_der);
    let end = EndEntityCert::try_from(&leaf_ref)?;
    let parsed_crl = crl_der
        .map(|der| BorrowedCertRevocationList::from_der(der).map(CertRevocationList::Borrowed))
        .transpose()?;
    let crl_slice: Vec<&CertRevocationList<'_>> = parsed_crl.iter().collect();
    let rev_opts = if crl_slice.is_empty() {
        None
    } else {
        let builder = RevocationOptionsBuilder::new(&crl_slice)
            .map_err(|_err| webpki::Error::UnknownRevocationStatus)?;
        Some(
            builder
                .with_depth(RevocationCheckDepth::EndEntity)
                .with_status_policy(UnknownStatusPolicy::Deny)
                .with_expiration_policy(ExpirationPolicy::Enforce)
                .build(),
        )
    };
    end.verify_for_usage(WEBPKI_ECDSA_ALGS, &[anchor], &[], now, usage, rev_opts, None)
        .map(|_| ())
}

/// Extracts the positive big-endian `serialNumber` bytes (without any leading `0x00` sign byte)
/// from a DER-encoded X.509 certificate.
pub fn extract_cert_serial(cert_der: &[u8]) -> Result<Vec<u8>, WebError> {
    let (_, outer_body) = read_der_tlv(cert_der, 0x30)?;
    let (_, tbs_body) = read_der_tlv(outer_body, 0x30)?;
    let rest = if tbs_body.first() == Some(&0xA0) {
        let (after_ver, _) = read_der_tlv(tbs_body, 0xA0)?;
        after_ver
    } else {
        tbs_body
    };
    let (_, serial_raw) = read_der_tlv(rest, 0x02)?;
    let trimmed = match serial_raw {
        [0x00, tail @ ..] if !tail.is_empty() => tail,
        other => other,
    };
    if trimmed.is_empty() || trimmed.len() > MAX_CERT_SERIAL_LEN || trimmed.iter().all(|&b| b == 0) {
        return Err(WebError::Crypto {
            what: "certificate serialNumber is empty, zero, or exceeds 20 bytes",
        });
    }
    Ok(trimmed.to_vec())
}

/// Encodes a positive certificate serial byte slice as uppercase hexadecimal.
pub fn encode_serial_hex(serial: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(serial.len() * 2);
    for byte in serial {
        let _infallible = write!(out, "{byte:02X}");
    }
    out
}

/// Extracts Apple's `SecKeyCreateWithData` ECDSA private key (`0x04 || X || Y || D`: 199 bytes for
/// `P-521`, 97 bytes for legacy `P-256`) from PKCS#8 DER.
fn extract_apple_ecdsa_sec_key(
    curve: AdminCurve,
    pkcs8_der: &[u8],
    expected_uncompressed_pub: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WebError> {
    let pub_len = curve.uncompressed_pub_len();
    let scalar_len = curve.scalar_len();
    if expected_uncompressed_pub.len() != pub_len || expected_uncompressed_pub.first() != Some(&0x04) {
        return Err(WebError::Crypto {
            what: "unexpected ECDSA uncompressed public key length",
        });
    }
    let (_, outer_body) = read_der_tlv(pkcs8_der, 0x30)?;
    let (rest, _ver) = read_der_tlv(outer_body, 0x02)?;
    let (rest, _alg_id) = read_der_tlv(rest, 0x30)?;
    let (_, ec_priv_octet) = read_der_tlv(rest, 0x04)?;
    let (_, ec_priv_seq) = read_der_tlv(ec_priv_octet, 0x30)?;
    let (rest, _ec_ver) = read_der_tlv(ec_priv_seq, 0x02)?;
    let (_, scalar_d) = read_der_tlv(rest, 0x04)?;
    if scalar_d.is_empty() || scalar_d.len() > scalar_len {
        return Err(WebError::Crypto {
            what: "unexpected ECDSA private scalar length",
        });
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(pub_len + scalar_len));
    raw.extend_from_slice(expected_uncompressed_pub);
    for _ in 0..scalar_len.saturating_sub(scalar_d.len()) {
        raw.push(0x00);
    }
    raw.extend_from_slice(scalar_d);
    Ok(raw)
}

/// Reads one ASN.1 DER Tag-Length-Value, returning `(remaining_bytes, value_bytes)`.
fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), WebError> {
    let (&tag, rest) = input.split_first().ok_or(WebError::Crypto {
        what: "truncated ASN.1 DER input",
    })?;
    if tag != expected_tag {
        return Err(WebError::Crypto {
            what: "unexpected ASN.1 DER tag",
        });
    }
    let (&len_byte, rest) = rest.split_first().ok_or(WebError::Crypto {
        what: "truncated ASN.1 DER length",
    })?;
    let (len, rest) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), rest)
    } else {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 {
            return Err(WebError::Crypto {
                what: "invalid ASN.1 DER length octets",
            });
        }
        let (len_bytes, after) = rest.split_at_checked(count).ok_or(WebError::Crypto {
            what: "truncated ASN.1 DER multi-byte length",
        })?;
        let mut val = 0_usize;
        for &b in len_bytes {
            val = (val << 8) | usize::from(b);
        }
        (val, after)
    };
    let (value, remaining) = rest.split_at_checked(len).ok_or(WebError::Crypto {
        what: "truncated ASN.1 DER value",
    })?;
    Ok((remaining, value))
}

fn random_serial() -> Result<[u8; 16], WebError> {
    let mut serial = [0_u8; 16];
    getrandom::fill(&mut serial).map_err(|_err| WebError::Crypto {
        what: "generating X.509 serial number",
    })?;
    // Ensure strictly positive ASN.1 INTEGER with MSB bit 7 = 0 and bit 6 = 1.
    let [first, ..] = &mut serial;
    *first = (*first & 0x3F) | 0x40;
    Ok(serial)
}

fn random_cert_id() -> Result<String, WebError> {
    let mut bytes = [0_u8; 8];
    getrandom::fill(&mut bytes).map_err(|_err| WebError::Crypto {
        what: "generating client certificate id",
    })?;
    let mut out = String::from("adm-");
    for byte in bytes {
        use std::fmt::Write as _;
        let _infallible = write!(out, "{byte:02x}");
    }
    Ok(out)
}

fn sign_ecdsa_tbs(
    curve: AdminCurve,
    key_pair: &EcdsaKeyPair,
    rng: &SystemRandom,
    tbs: &[u8],
) -> Result<Vec<u8>, WebError> {
    let sig = key_pair.sign(rng, tbs).map_err(|_err| WebError::Crypto {
        what: "signing X.509 certificate with ECDSA",
    })?;
    let alg = encode_ecdsa_sig_alg_id(curve);
    let mut cert_body = Vec::with_capacity(tbs.len() + alg.len() + sig.as_ref().len() + 16);
    cert_body.extend_from_slice(tbs);
    cert_body.extend_from_slice(&alg);
    cert_body.extend_from_slice(&der_bit_string(sig.as_ref()));
    Ok(der_sequence(&cert_body))
}

fn encode_ecdsa_sig_alg_id(curve: AdminCurve) -> Vec<u8> {
    // RFC 5758: ECDSA with SHA-256/SHA-512 AlgorithmIdentifier MUST omit parameters (no NULL).
    der_sequence(&der_oid(curve.sig_oid()))
}

fn encode_ecdsa_spki(curve: AdminCurve, uncompressed_pub: &[u8]) -> Vec<u8> {
    let mut alg_body = der_oid(OID_EC_PUBLIC_KEY);
    alg_body.extend_from_slice(&der_oid(curve.curve_oid()));
    let mut spki_body = der_sequence(&alg_body);
    spki_body.extend_from_slice(&der_bit_string(uncompressed_pub));
    der_sequence(&spki_body)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal TBSCertificate encoder binds curve + 7 X.509 fields explicitly"
)]
fn encode_tbs(
    curve: AdminCurve,
    serial: &[u8],
    issuer_dn: &[u8],
    subject_dn: &[u8],
    not_before_unix: u64,
    not_after_unix: u64,
    spki: &[u8],
    extensions: &[u8],
) -> Result<Vec<u8>, WebError> {
    let mut body = Vec::with_capacity(spki.len() + extensions.len() + 160);
    // [0] EXPLICIT Version ::= INTEGER { v3(2) }
    body.extend_from_slice(&der_explicit_context(0, &der_integer(&[0x02])));
    body.extend_from_slice(&der_integer(serial));
    body.extend_from_slice(&encode_ecdsa_sig_alg_id(curve));
    body.extend_from_slice(issuer_dn);
    let mut validity = encode_x509_time(not_before_unix)?;
    validity.extend_from_slice(&encode_x509_time(not_after_unix)?);
    body.extend_from_slice(&der_sequence(&validity));
    body.extend_from_slice(subject_dn);
    body.extend_from_slice(spki);
    // [3] EXPLICIT Extensions
    body.extend_from_slice(&der_explicit_context(3, extensions));
    Ok(der_sequence(&body))
}

fn encode_common_name(cn: &str) -> Vec<u8> {
    let mut atv = der_oid(OID_COMMON_NAME);
    atv.extend_from_slice(&der_utf8_string(cn.as_bytes()));
    let rdn = der_set(&der_sequence(&atv));
    der_sequence(&rdn)
}

fn encode_ca_extensions(ca_pub_bytes: &[u8]) -> Vec<u8> {
    let mut exts = Vec::new();
    // BasicConstraints: critical, cA = TRUE, pathLenConstraint = 0
    let mut bc = der_boolean(true);
    bc.extend_from_slice(&der_integer(&[0x00]));
    exts.extend_from_slice(&encode_extension(OID_BASIC_CONSTRAINTS, true, &der_sequence(&bc)));
    // KeyUsage: critical, keyCertSign (bit 5) | cRLSign (bit 6) => 0x06 with 1 unused bit
    exts.extend_from_slice(&encode_extension(
        OID_KEY_USAGE,
        true,
        &der_bit_string_with_unused(1, &[0x06]),
    ));
    // SubjectKeyIdentifier: SHA-256 truncated to 20 bytes
    let digest = Sha256::digest(ca_pub_bytes);
    let ski = digest.get(..20).unwrap_or(digest.as_slice());
    exts.extend_from_slice(&encode_extension(
        OID_SUBJECT_KEY_ID,
        false,
        &der_octet_string(ski),
    ));
    der_sequence(&exts)
}

fn encode_leaf_extensions(eku_oid: &[u8], sans: &[SanEntry<'_>]) -> Vec<u8> {
    let mut exts = Vec::new();
    // BasicConstraints: critical, cA = FALSE (empty sequence)
    exts.extend_from_slice(&encode_extension(OID_BASIC_CONSTRAINTS, true, &der_sequence(&[])));
    // KeyUsage: critical, digitalSignature (bit 0 => 0x80 with 7 unused bits)
    exts.extend_from_slice(&encode_extension(
        OID_KEY_USAGE,
        true,
        &der_bit_string_with_unused(7, &[0x80]),
    ));
    // ExtKeyUsage
    exts.extend_from_slice(&encode_extension(
        OID_EXT_KEY_USAGE,
        false,
        &der_sequence(&der_oid(eku_oid)),
    ));
    // SubjectAltName
    if !sans.is_empty() {
        let mut san_body = Vec::new();
        for entry in sans {
            match entry {
                SanEntry::Dns(dns) => san_body.extend_from_slice(&der_tlv(0x82, dns.as_bytes())),
                SanEntry::Uri(uri) => san_body.extend_from_slice(&der_tlv(0x86, uri.as_bytes())),
                SanEntry::Ip(IpAddr::V4(v4)) => san_body.extend_from_slice(&der_tlv(0x87, &v4.octets())),
                SanEntry::Ip(IpAddr::V6(v6)) => san_body.extend_from_slice(&der_tlv(0x87, &v6.octets())),
            }
        }
        exts.extend_from_slice(&encode_extension(
            OID_SUBJECT_ALT_NAME,
            false,
            &der_sequence(&san_body),
        ));
    }
    der_sequence(&exts)
}

fn encode_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut body = der_oid(oid);
    if critical {
        body.extend_from_slice(&der_boolean(true));
    }
    body.extend_from_slice(&der_octet_string(value_der));
    der_sequence(&body)
}

/// Encodes Unix seconds as RFC 5280 `UTCTime` (years 1950–2049) or `GeneralizedTime` (2050+).
fn encode_x509_time(unix_secs: u64) -> Result<Vec<u8>, WebError> {
    let (year, month, day, hour, min, sec) = civil_from_unix(unix_secs);
    if (1950..=2049).contains(&year) {
        let yy = year % 100;
        let text = format!("{yy:02}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z");
        Ok(der_tlv(0x17, text.as_bytes()))
    } else if (2050..=9999).contains(&year) {
        let text = format!("{year:04}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z");
        Ok(der_tlv(0x18, text.as_bytes()))
    } else {
        Err(WebError::Crypto {
            what: "timestamp outside RFC 5280 range",
        })
    }
}

/// Howard Hinnant's civil-from-days algorithm converting Unix seconds to UTC `(Y, M, D, h, m, s)`.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    reason = "year/month/day/clock components are bounded by civil calendar arithmetic"
)]
fn civil_from_unix(unix_secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (unix_secs / 86_400) as i64;
    let sod = (unix_secs % 86_400) as u32;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32, hour, min, sec)
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        #[expect(clippy::cast_possible_truncation, reason = "len < 128 checked above")]
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        #[expect(clippy::cast_possible_truncation, reason = "len <= 255 checked above")]
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        #[expect(clippy::cast_possible_truncation, reason = "len <= 65535 checked above")]
        out.push((len >> 8) as u8);
        #[expect(clippy::cast_possible_truncation, reason = "low byte of len")]
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        #[expect(clippy::cast_possible_truncation, reason = "DER payloads fit under 16 MiB")]
        out.push((len >> 16) as u8);
        #[expect(clippy::cast_possible_truncation, reason = "middle byte of len")]
        out.push(((len >> 8) & 0xFF) as u8);
        #[expect(clippy::cast_possible_truncation, reason = "low byte of len")]
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_sequence(content: &[u8]) -> Vec<u8> {
    der_tlv(0x30, content)
}

fn der_set(content: &[u8]) -> Vec<u8> {
    der_tlv(0x31, content)
}

fn der_explicit_context(tag_number: u8, content: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | tag_number, content)
}

fn der_oid(encoded: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded)
}

fn der_octet_string(content: &[u8]) -> Vec<u8> {
    der_tlv(0x04, content)
}

fn der_utf8_string(content: &[u8]) -> Vec<u8> {
    der_tlv(0x0C, content)
}

fn der_boolean(val: bool) -> Vec<u8> {
    der_tlv(0x01, &[if val { 0xFF } else { 0x00 }])
}

fn der_integer(unsigned_big_endian: &[u8]) -> Vec<u8> {
    let trimmed = unsigned_big_endian
        .iter()
        .position(|&b| b != 0)
        .map(|idx| unsigned_big_endian.get(idx..).unwrap_or(&[0]))
        .unwrap_or(&[0]);
    if trimmed.first().is_some_and(|&b| b & 0x80 != 0) {
        let mut padded = Vec::with_capacity(trimmed.len() + 1);
        padded.push(0x00);
        padded.extend_from_slice(trimmed);
        der_tlv(0x02, &padded)
    } else {
        der_tlv(0x02, trimmed)
    }
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    der_bit_string_with_unused(0, bytes)
}

fn der_bit_string_with_unused(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(bytes.len() + 1);
    payload.push(unused_bits);
    payload.extend_from_slice(bytes);
    der_tlv(0x03, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_issues_valid_server_and_client_certs_and_ios_bundle() {
        let now = 1_780_000_000;
        let ca = AdminCa::generate(now).unwrap();
        let server = ca
            .issue_server_cert(
                &[
                    "100.80.7.1".to_owned(),
                    "192.0.2.10".to_owned(),
                    "hub.mesh.internal".to_owned(),
                ],
                now,
            )
            .unwrap();
        verify_leaf_cert(&server.cert_der, &ca.cert_der, KeyUsage::server_auth(), now).unwrap();

        let perms = PermissionSet::parse_spec("read,devices,defense").unwrap();
        let issued = ca
            .issue_client_cert(
                "my-iphone",
                Some("phone-stock"),
                perms,
                "https://100.80.7.1:8443",
                90,
                now,
            )
            .unwrap();
        verify_leaf_cert(&issued.cert_der, &ca.cert_der, KeyUsage::client_auth(), now).unwrap();
        assert_eq!(ca.curve, AdminCurve::P521);
        assert_eq!(issued.sec_key_raw.len(), 199);
        assert_eq!(issued.sec_key_raw[0], 0x04);
        assert!(issued.ios_bundle.starts_with(ADMIN_BUNDLE_PREFIX));
        assert!(issued.qr_svg.contains("<svg"));

        let parsed = parse_ios_bundle(&issued.ios_bundle).unwrap();
        assert_eq!(parsed.v, 1);
        assert_eq!(parsed.hub_url, "https://100.80.7.1:8443");
        assert_eq!(parsed.cert_id, issued.cert_id);
        assert_eq!(parsed.name, "my-iphone");
        assert_eq!(parsed.spoke_name.as_deref(), Some("phone-stock"));
        assert_eq!(parsed.permissions, vec!["read", "devices", "defense"]);
        assert_eq!(parsed.cert_fingerprint, issued.fingerprint);
        assert_eq!(parsed.ca_fingerprint, ca.fingerprint());

        let full_issued = ca
            .issue_client_cert(
                "owner-full-cert",
                Some("phone-stock-pro"),
                PermissionSet::FULL,
                "https://hub.example.net:8443",
                90,
                now,
            )
            .unwrap();
        assert!(full_issued.qr_svg.contains("<svg"));
    }

    #[test]
    fn client_cert_fails_verification_after_expiry_or_against_other_ca() {
        let now = 1_780_000_000;
        let ca1 = AdminCa::generate(now).unwrap();
        let ca2 = AdminCa::generate(now).unwrap();
        let issued = ca1
            .issue_client_cert(
                "iphone",
                None,
                PermissionSet::VIEWER,
                "https://100.80.7.1:8443",
                7,
                now,
            )
            .unwrap();

        assert!(verify_leaf_cert(&issued.cert_der, &ca2.cert_der, KeyUsage::client_auth(), now).is_err());
        assert!(
            verify_leaf_cert(
                &issued.cert_der,
                &ca1.cert_der,
                KeyUsage::client_auth(),
                issued.not_after + 60,
            )
            .is_err()
        );
    }

    #[test]
    fn civil_time_matches_known_utc_timestamps() {
        assert_eq!(civil_from_unix(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(civil_from_unix(1_735_689_600), (2025, 1, 1, 0, 0, 0));
    }

    #[test]
    fn compact_enroll_token_keeps_qr_low_density_and_accepts_legacy_tokens() {
        let now = 1_780_000_000;
        let ca = AdminCa::generate(now).unwrap();
        let compact = IosEnrollTokenPayload {
            v: 2,
            hub_url: "https://100.80.7.1:8443".to_owned(),
            invite_id: "inv-0123456789abcdef".to_owned(),
            secret: Zeroizing::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()),
            name: "owner-phone".to_owned(),
            spoke_name: None,
            permissions: Vec::new(),
            expires_at: 0,
            ca_fingerprint: ca.fingerprint(),
            ca_cert_der: String::new(),
        };
        let encoded = encode_enroll_token(&compact).unwrap();
        assert!(
            encoded.len() < 420,
            "compact hpkadm2 token should stay under 420 chars for low-version QR, got {}",
            encoded.len()
        );
        let parsed = parse_enroll_token(&encoded).unwrap();
        assert_eq!(parsed.v, 2);
        assert_eq!(parsed.invite_id, "inv-0123456789abcdef");
        assert_eq!(parsed.ca_fingerprint, ca.fingerprint());
        assert_eq!(parsed.ca_cert_der, "");

        let svg = render_qr_svg(&encoded).unwrap();
        assert!(svg.contains("fill=\"#000000\""), "{svg}");
        assert!(svg.contains("role=\"img\""), "{svg}");
        // Extract viewBox total dimension: "viewBox=\"0 0 N N\"".
        let (_, after_vb) = svg.split_once("viewBox=\"0 0 ").expect("viewBox");
        let total: usize = after_vb
            .split_whitespace()
            .next()
            .expect("total modules")
            .parse()
            .expect("usize");
        assert!(
            total <= 85,
            "compact hpkadm2 QR should stay low-density (<= 85 modules incl. quiet zone), got {total}"
        );

        // Legacy hpkadm2 token carrying ca_cert_der without ca_fingerprint still parses and derives it.
        let legacy = IosEnrollTokenPayload {
            v: 2,
            hub_url: "https://100.80.7.1:8443".to_owned(),
            invite_id: "inv-fedcba9876543210".to_owned(),
            secret: Zeroizing::new("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_owned()),
            name: "legacy-phone".to_owned(),
            spoke_name: Some("phone-spoke".to_owned()),
            permissions: vec!["read".to_owned(), "devices".to_owned()],
            expires_at: now + 900,
            ca_fingerprint: String::new(),
            ca_cert_der: B64_STD.encode(&ca.cert_der),
        };
        let legacy_tok = encode_enroll_token(&legacy).unwrap();
        let legacy_parsed = parse_enroll_token(&legacy_tok).unwrap();
        assert_eq!(legacy_parsed.ca_fingerprint, ca.fingerprint());
        assert_ne!(legacy_parsed.ca_cert_der, "");

        // Token omitting both ca_fingerprint and ca_cert_der must be rejected.
        let unpinned = IosEnrollTokenPayload {
            ca_fingerprint: String::new(),
            ca_cert_der: String::new(),
            ..compact
        };
        let unpinned_tok = encode_enroll_token(&unpinned).unwrap();
        let _err = parse_enroll_token(&unpinned_tok).unwrap_err();
    }

    proptest::proptest! {
        #[test]
        fn parse_ios_bundle_never_panics_on_hostile_strings(raw in ".*") {
            let _res = parse_ios_bundle(&raw);
        }

        #[test]
        fn parse_enroll_token_never_panics_on_hostile_strings(raw in ".*") {
            let _res = parse_enroll_token(&raw);
        }

        #[test]
        fn read_der_tlv_never_panics_on_arbitrary_bytes(
            tag in proptest::prelude::any::<u8>(),
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
        ) {
            let _res = read_der_tlv(&data, tag);
        }
    }
}
