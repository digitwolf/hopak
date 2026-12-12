//! Three-tier X.509 v3 Certificate Authority engine: offline Root CAs (`GeneralizedTime`),
//! Intermediate Issuing CAs with critical `NameConstraints` (`dNSName` + `iPAddress`), CSR-based
//! leaf certificate issuance, and RFC 5280 X.509 v2 CRLs.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use hopak_proto::{MeshId, OsPosture, SecurityPosture, WgPublicKey};
use rustls_pki_types::{CertificateDer, UnixTime};
use sha2::{Digest as _, Sha256};
use webpki::{BorrowedCertRevocationList, EndEntityCert};

use crate::alg::{PkiKeyPair, compute_ski_from_spki};
use crate::claims::{
    AttestationTrustAnchors, KeyAttestationEvidence, LeafClaims, verify_key_attestation_with_anchors,
};
use crate::csr::{SubjectAltName, VerifiedCsr, encode_common_name_dn};
use crate::der::{
    der_bit_string, der_explicit_context, der_implicit_context, der_octet_string, der_oid, der_sequence,
    encode_der_positive_int_bytes, encode_der_u64, encode_pem, encode_validity_window, encode_x509_time,
    extract_basic_constraints, extract_cert_spki,
};
use crate::error::PkiError;

/// Soft periodic key and leaf certificate rotation threshold (90 days in seconds).
pub const CERT_ROTATION_SECS: u64 = 90 * 86_400;
/// Mandatory hard maximum lifetime for any leaf certificate or CRL (360 days in seconds).
pub const CERT_MAX_LIFETIME_SECS: u64 = 360 * 86_400;
/// Minimum accepted leaf certificate lifetime (1 day in seconds).
pub const MIN_CERT_LIFETIME_SECS: u64 = 86_400;
/// Default offline Root CA validity span (25 years in seconds, exercising `GeneralizedTime`).
pub const DEFAULT_ROOT_CA_LIFETIME_SECS: u64 = 25 * 365 * 86_400;
/// Default Intermediate Issuing CA validity span (3 years in seconds).
pub const DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS: u64 = 3 * 365 * 86_400;
/// DNS zone suffix under which per-mesh `NameConstraints` subtrees live (`mesh.hopak.internal`).
pub const MESH_DNS_ZONE_SUFFIX: &str = "mesh.hopak.internal";

const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1D, 0x0E];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
const OID_CRL_NUMBER: &[u8] = &[0x55, 0x1D, 0x14];
const OID_CRL_REASON: &[u8] = &[0x55, 0x1D, 0x15];
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x1E];
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1D, 0x23];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
const OID_EKU_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// IP subnet constraint (`IPv4` or `IPv6` network + prefix length) encoded inside X.509
/// `NameConstraints` (`RFC 5280 §4.2.1.10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpSubtree {
    /// IPv4 network address and prefix length (`0..=32`).
    V4 {
        /// Base IPv4 address.
        network: Ipv4Addr,
        /// Prefix bit length (`0..=32`).
        prefix_len: u8,
    },
    /// IPv6 network address and prefix length (`0..=128`).
    V6 {
        /// Base IPv6 address.
        network: Ipv6Addr,
        /// Prefix bit length (`0..=128`).
        prefix_len: u8,
    },
}

impl IpSubtree {
    fn to_der_bytes(self) -> Result<Vec<u8>, PkiError> {
        match self {
            Self::V4 { network, prefix_len } => {
                if prefix_len > 32 {
                    return Err(PkiError::InvalidInput {
                        message: "IPv4 NameConstraint prefix_len must be <= 32".to_owned(),
                    });
                }
                let mask = if prefix_len == 0 {
                    0_u32
                } else {
                    !0_u32 << (32 - prefix_len)
                };
                let net_bits = u32::from(network) & mask;
                let mut octs = [0_u8; 8];
                let (net_dst, mask_dst) = octs.split_at_mut(4);
                net_dst.copy_from_slice(&net_bits.to_be_bytes());
                mask_dst.copy_from_slice(&mask.to_be_bytes());
                Ok(der_implicit_context(7, &octs))
            }
            Self::V6 { network, prefix_len } => {
                if prefix_len > 128 {
                    return Err(PkiError::InvalidInput {
                        message: "IPv6 NameConstraint prefix_len must be <= 128".to_owned(),
                    });
                }
                let mask = if prefix_len == 0 {
                    0_u128
                } else {
                    !0_u128 << (128 - prefix_len)
                };
                let net_bits = u128::from(network) & mask;
                let mut octs = [0_u8; 32];
                let (net_dst, mask_dst) = octs.split_at_mut(16);
                net_dst.copy_from_slice(&net_bits.to_be_bytes());
                mask_dst.copy_from_slice(&mask.to_be_bytes());
                Ok(der_implicit_context(7, &octs))
            }
        }
    }
}

/// Critical RFC 5280 §4.2.1.10 `NameConstraints` scoping an Intermediate Sub-CA to permitted DNS
/// domains and IP CIDRs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NameConstraintsSpec {
    /// Permitted DNS domain suffixes (without leading `.`, e.g. `m-<hi>.<lo>.mesh.hopak.internal`).
    pub permitted_dns_domains: Vec<String>,
    /// Permitted IPv4 and IPv6 CIDR ranges (e.g. `mesh4` and `ula /48`).
    pub permitted_ip_cidrs: Vec<IpSubtree>,
}

impl NameConstraintsSpec {
    /// Builds a Mesh Sub-CA constraint locking issuance strictly to `mesh_id`'s DNS zone (and
    /// optional `mesh4` / `ula` IP prefixes).
    pub fn for_mesh(mesh_id: MeshId, ip_cidrs: Vec<IpSubtree>) -> Self {
        Self {
            permitted_dns_domains: vec![mesh_dns_zone(mesh_id)],
            permitted_ip_cidrs: ip_cidrs,
        }
    }

    /// Whether no constraints were specified.
    pub fn is_empty(&self) -> bool {
        self.permitted_dns_domains.is_empty() && self.permitted_ip_cidrs.is_empty()
    }

    fn to_extension_der(&self) -> Result<Vec<u8>, PkiError> {
        let mut subtrees = Vec::new();
        for dns in &self.permitted_dns_domains {
            if dns.is_empty() || dns.starts_with('.') || dns.ends_with('.') || !dns.is_ascii() {
                return Err(PkiError::InvalidInput {
                    message: format!("invalid NameConstraints DNS domain {dns:?}"),
                });
            }
            let gn = der_implicit_context(2, dns.as_bytes());
            subtrees.extend_from_slice(&der_sequence(&gn));
        }
        for ip in &self.permitted_ip_cidrs {
            let gn = ip.to_der_bytes()?;
            subtrees.extend_from_slice(&der_sequence(&gn));
        }
        let nc_seq = der_sequence(&der_explicit_context(0, &subtrees));
        Ok(encode_extension(OID_NAME_CONSTRAINTS, true, &nc_seq))
    }
}

/// Extended Key Usage profile stamped onto an end-entity leaf certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafUsage {
    /// Server TLS authentication (`id-kp-serverAuth`).
    ServerAuth,
    /// Client mTLS authentication (`id-kp-clientAuth`).
    ClientAuth,
    /// Peer-to-peer mutual TLS authentication (`serverAuth` + `clientAuth`, e.g. `hopak-quinn`).
    MutualPeerAuth,
}

/// Revoked certificate serial entry placed inside an RFC 5280 X.509 v2 CRL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedSerialEntry {
    /// Positive big-endian serial bytes (`1..=20` bytes, no leading `0x00` sign byte).
    pub serial: Vec<u8>,
    /// Unix timestamp (seconds) when the certificate was revoked.
    pub revoked_at: u64,
    /// Optional RFC 5280 §5.3.1 `CRLReason` (`0..=10`, excluding `7`).
    pub reason: Option<u8>,
}

/// Signed RFC 5280 X.509 v2 Certificate Revocation List (`CertificateList`) in DER and PEM forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCrl {
    /// Monotonic `cRLNumber` (`>= 1`).
    pub crl_number: u64,
    /// `thisUpdate` Unix timestamp (seconds).
    pub this_update: u64,
    /// `nextUpdate` Unix timestamp (seconds).
    pub next_update: u64,
    /// Number of revoked serials in this CRL.
    pub entries_count: usize,
    /// DER-encoded `CertificateList`.
    pub crl_der: Vec<u8>,
    /// PEM-encoded `CertificateList` (`-----BEGIN X509 CRL-----`).
    pub crl_pem: String,
}

/// Active Certificate Authority signer (either Tier-0 Root CA or Tier-1 Intermediate Issuing CA).
#[derive(Debug)]
pub struct CaSigner {
    key_pair: PkiKeyPair,
    cert_der: Vec<u8>,
    subject_dn: Vec<u8>,
    ski: [u8; 20],
}

impl CaSigner {
    /// Mints a self-signed Tier-0 Root CA certificate (`pathLenConstraint = 1`, `keyCertSign |
    /// cRLSign`) over `key_pair` for `[not_before_unix, not_before_unix + lifetime_secs]`.
    pub fn new_root(
        key_pair: PkiKeyPair,
        common_name: &str,
        not_before_unix: u64,
        lifetime_secs: u64,
    ) -> Result<Self, PkiError> {
        let not_after = not_before_unix
            .checked_add(lifetime_secs)
            .ok_or(PkiError::Certificate {
                what: "Root CA validity timestamp overflow",
            })?;
        let subject_dn = encode_common_name_dn(common_name.trim());
        let ski = key_pair.subject_key_id();
        let serial = deterministic_or_random_serial(true, b"hopak/v2/root-serial", key_pair.spki_der())?;
        let validity = encode_validity_window(not_before_unix, not_after)?;

        let mut exts = encode_ca_basic_constraints(Some(1));
        exts.extend_from_slice(&encode_ca_key_usage());
        exts.extend_from_slice(&encode_ski_extension(&ski));

        let tbs = encode_tbs(
            &serial,
            &key_pair.alg().signature_alg_id_der(),
            &subject_dn,
            &validity,
            &subject_dn,
            key_pair.spki_der(),
            &exts,
        )?;
        let cert_der = key_pair.sign_asn1_container(&tbs)?;
        let anchor_ref = CertificateDer::from(cert_der.as_slice());
        let _verified_anchor =
            webpki::anchor_from_trusted_cert(&anchor_ref).map_err(|_err| PkiError::Certificate {
                what: "generated Root CA failed webpki TrustAnchor parsing",
            })?;

        Ok(Self {
            key_pair,
            cert_der,
            subject_dn,
            ski,
        })
    }

    /// Reconstructs an existing Root or Intermediate [`CaSigner`] from its `key_pair` and PEM- or
    /// DER-encoded CA certificate bytes, extracting the exact X.509 `subject` DN and verifying SPKI.
    pub fn from_key_and_cert(key_pair: PkiKeyPair, raw_pem_or_der: &[u8]) -> Result<Self, PkiError> {
        let cert_der = crate::der::decode_pem_or_der(raw_pem_or_der, "CERTIFICATE")?;
        if extract_cert_spki(&cert_der)? != key_pair.spki_der() {
            return Err(PkiError::Certificate {
                what: "CA certificate SPKI does not match CA private key",
            });
        }
        let subject_dn = extract_cert_subject_dn(&cert_der)?;
        let ski = compute_ski_from_spki(key_pair.spki_der());
        Ok(Self {
            key_pair,
            cert_der,
            subject_dn,
            ski,
        })
    }

    /// Reconstructs an existing Root or Intermediate [`CaSigner`] from its `key_pair`, persisted
    /// `cert_der`, and `common_name`, verifying that the certificate's SPKI matches `key_pair`.
    pub fn from_existing(
        key_pair: PkiKeyPair,
        cert_der: Vec<u8>,
        common_name: &str,
    ) -> Result<Self, PkiError> {
        let ski = compute_ski_from_spki(key_pair.spki_der());
        let subject_dn = encode_common_name_dn(common_name.trim());
        if extract_cert_spki(&cert_der)? != key_pair.spki_der() {
            return Err(PkiError::Certificate {
                what: "CA certificate SPKI does not match CA private key",
            });
        }
        Ok(Self {
            key_pair,
            cert_der,
            subject_dn,
            ski,
        })
    }

    /// Underlying [`PkiKeyPair`].
    pub const fn key_pair(&self) -> &PkiKeyPair {
        &self.key_pair
    }

    /// DER-encoded X.509 v3 certificate of this CA.
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// PEM-encoded X.509 v3 certificate of this CA.
    pub fn cert_pem(&self) -> String {
        encode_pem("CERTIFICATE", &self.cert_der)
    }

    /// Uppercase SHA-256 hex fingerprint of this CA's DER certificate.
    pub fn fingerprint_sha256(&self) -> String {
        cert_sha256_hex(&self.cert_der)
    }

    /// Issues a Tier-1 Intermediate Issuing CA (`BasicConstraints { cA: true, pathLen: 0 }`) over
    /// `sub_key_pair` with optional critical `NameConstraints`.
    pub fn issue_intermediate(
        &self,
        sub_key_pair: PkiKeyPair,
        common_name: &str,
        constraints: Option<&NameConstraintsSpec>,
        not_before_unix: u64,
        lifetime_secs: u64,
    ) -> Result<Self, PkiError> {
        if lifetime_secs < MIN_CERT_LIFETIME_SECS {
            return Err(PkiError::InvalidInput {
                message: "Intermediate CA lifetime must be at least 1 day".to_owned(),
            });
        }
        let not_after = not_before_unix
            .checked_add(lifetime_secs)
            .ok_or(PkiError::Certificate {
                what: "Intermediate CA validity timestamp overflow",
            })?;
        let sub_dn = encode_common_name_dn(common_name.trim());
        let sub_ski = sub_key_pair.subject_key_id();
        let serial = random_serial()?;
        let validity = encode_validity_window(not_before_unix, not_after)?;

        let mut exts = encode_ca_basic_constraints(Some(0));
        exts.extend_from_slice(&encode_ca_key_usage());
        exts.extend_from_slice(&encode_ski_extension(&sub_ski));
        exts.extend_from_slice(&encode_aki_extension(&self.ski));
        if let Some(nc) = constraints
            && !nc.is_empty()
        {
            exts.extend_from_slice(&nc.to_extension_der()?);
        }

        let tbs = encode_tbs(
            &serial,
            &self.key_pair.alg().signature_alg_id_der(),
            &self.subject_dn,
            &validity,
            &sub_dn,
            sub_key_pair.spki_der(),
            &exts,
        )?;
        let cert_der = self.key_pair.sign_asn1_container(&tbs)?;

        Ok(Self {
            key_pair: sub_key_pair,
            cert_der,
            subject_dn: sub_dn,
            ski: sub_ski,
        })
    }

    /// Issues a Tier-2 end-entity leaf certificate from a Proof-of-Possession [`VerifiedCsr`] and
    /// caller-approved `approved_sans` (`1..=360` days mandatory lifetime policy).
    pub fn issue_leaf_from_csr(
        &self,
        csr: &VerifiedCsr,
        common_name_override: Option<&str>,
        approved_sans: &[SubjectAltName],
        usage: LeafUsage,
        not_before_unix: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<u8>, PkiError> {
        let cn = common_name_override.unwrap_or_else(|| csr.common_name());
        self.issue_leaf_for_spki(
            csr.spki_der(),
            cn,
            approved_sans,
            usage,
            not_before_unix,
            lifetime_secs,
        )
    }

    /// Issues a Tier-2 end-entity leaf certificate directly over `spki_der` (used when signing
    /// verified SPKI commitments or local ephemeral server leaves).
    pub fn issue_leaf_for_spki(
        &self,
        spki_der: &[u8],
        common_name: &str,
        approved_sans: &[SubjectAltName],
        usage: LeafUsage,
        not_before_unix: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<u8>, PkiError> {
        if !(MIN_CERT_LIFETIME_SECS..=CERT_MAX_LIFETIME_SECS).contains(&lifetime_secs) {
            return Err(PkiError::InvalidInput {
                message: "leaf certificate lifetime must be between 1 and 360 days".to_owned(),
            });
        }
        if approved_sans.is_empty() {
            return Err(PkiError::InvalidInput {
                message: "leaf certificate requires at least one approved SubjectAltName".to_owned(),
            });
        }
        let not_after = not_before_unix
            .checked_add(lifetime_secs)
            .ok_or(PkiError::Certificate {
                what: "leaf certificate validity timestamp overflow",
            })?;

        let subject_dn = encode_common_name_dn(common_name.trim());
        let leaf_ski = compute_ski_from_spki(spki_der);
        let serial = random_serial()?;
        let validity = encode_validity_window(not_before_unix, not_after)?;

        let mut exts = encode_leaf_basic_constraints();
        exts.extend_from_slice(&encode_leaf_key_usage());
        exts.extend_from_slice(&encode_eku_extension(usage));
        exts.extend_from_slice(&encode_ski_extension(&leaf_ski));
        exts.extend_from_slice(&encode_aki_extension(&self.ski));
        exts.extend_from_slice(&crate::csr::encode_san_extension(approved_sans)?);

        let tbs = encode_tbs(
            &serial,
            &self.key_pair.alg().signature_alg_id_der(),
            &self.subject_dn,
            &validity,
            &subject_dn,
            spki_der,
            &exts,
        )?;
        let cert_der = self.key_pair.sign_asn1_container(&tbs)?;

        // Structural self-check with rustls-webpki.
        let cert_ref = CertificateDer::from(cert_der.as_slice());
        let _parsed = EndEntityCert::try_from(&cert_ref).map_err(|_err| PkiError::Certificate {
            what: "issued leaf certificate failed webpki parsing",
        })?;
        Ok(cert_der)
    }

    /// Signs a strict RFC 5280 X.509 v2 CRL (`CertificateList`) revoking `entries` (either
    /// Intermediate CAs when called on a Root CA, or end-entity leaves when called on an
    /// Intermediate CA).
    pub fn issue_crl(
        &self,
        crl_number: u64,
        this_update: u64,
        next_update: u64,
        entries: &[RevokedSerialEntry],
    ) -> Result<SignedCrl, PkiError> {
        if crl_number == 0 {
            return Err(PkiError::InvalidInput {
                message: "CRL number must be >= 1".to_owned(),
            });
        }
        let span = next_update
            .checked_sub(this_update)
            .filter(|&d| d > 0)
            .ok_or(PkiError::InvalidInput {
                message: "CRL nextUpdate must be strictly after thisUpdate".to_owned(),
            })?;
        if span > CERT_MAX_LIFETIME_SECS {
            return Err(PkiError::InvalidInput {
                message: "CRL validity window must not exceed 360 days".to_owned(),
            });
        }

        let mut tbs_body = Vec::with_capacity(256 + entries.len() * 48);
        // TBSCertList.version = v2 (INTEGER 1).
        tbs_body.extend_from_slice(&encode_der_u64(1));
        tbs_body.extend_from_slice(&self.key_pair.alg().signature_alg_id_der());
        tbs_body.extend_from_slice(&self.subject_dn);
        tbs_body.extend_from_slice(&encode_x509_time(this_update)?);
        tbs_body.extend_from_slice(&encode_x509_time(next_update)?);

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
                        return Err(PkiError::InvalidInput {
                            message: "invalid RFC 5280 CRLReason code".to_owned(),
                        });
                    }
                    let reason_ext = encode_extension(OID_CRL_REASON, false, &[0x0A, 0x01, reason]);
                    row.extend_from_slice(&der_sequence(&reason_ext));
                }
                revoked_seq.extend_from_slice(&der_sequence(&row));
            }
            tbs_body.extend_from_slice(&der_sequence(&revoked_seq));
        }

        let mut crl_exts = encode_extension(OID_CRL_NUMBER, false, &encode_der_u64(crl_number));
        crl_exts.extend_from_slice(&encode_aki_extension(&self.ski));
        tbs_body.extend_from_slice(&der_explicit_context(0, &der_sequence(&crl_exts)));

        let tbs_der = der_sequence(&tbs_body);
        let crl_der = self.key_pair.sign_asn1_container(&tbs_der)?;
        let _parsed =
            BorrowedCertRevocationList::from_der(&crl_der).map_err(|_err| PkiError::Certificate {
                what: "generated X.509 v2 CRL failed webpki parsing",
            })?;
        let crl_pem = encode_pem("X509 CRL", &crl_der);
        Ok(SignedCrl {
            crl_number,
            this_update,
            next_update,
            entries_count: entries.len(),
            crl_der,
            crl_pem,
        })
    }
}

/// Strictly-typed Tier-0 Offline Root CA (`BasicConstraints { cA: true, pathLen >= 1 }`).
///
/// By construction, a [`RootCa`] can ONLY sign Tier-1 [`IssuingCa`] certificates
/// ([`Self::issue_issuing_ca`]) and Root CRLs ([`Self::issue_crl`]). It exposes **no** method to
/// sign end-entity operational leaves, making `Root -> Leaf` shortcuts impossible at compile time.
#[derive(Debug)]
pub struct RootCa {
    inner: CaSigner,
}

impl RootCa {
    /// Mints a self-signed Tier-0 Root CA (`cA: true, pathLen: 1`).
    pub fn new_root(
        key_pair: PkiKeyPair,
        common_name: &str,
        not_before_unix: u64,
        lifetime_secs: u64,
    ) -> Result<Self, PkiError> {
        let inner = CaSigner::new_root(key_pair, common_name, not_before_unix, lifetime_secs)?;
        Ok(Self { inner })
    }

    /// Loads an existing Tier-0 Root CA, rejecting any certificate that is not a CA or has
    /// `pathLen == 0` (which belongs to a Tier-1 [`IssuingCa`]).
    pub fn from_key_and_cert(key_pair: PkiKeyPair, raw_pem_or_der: &[u8]) -> Result<Self, PkiError> {
        let inner = CaSigner::from_key_and_cert(key_pair, raw_pem_or_der)?;
        let (is_ca, path_len) = extract_basic_constraints(inner.cert_der())?;
        if !is_ca {
            return Err(PkiError::Certificate {
                what: "RootCa certificate must have BasicConstraints cA=true",
            });
        }
        if path_len == Some(0) {
            return Err(PkiError::Certificate {
                what: "pathLen=0 certificate is an IssuingCa, not a Tier-0 RootCa",
            });
        }
        Ok(Self { inner })
    }

    /// Underlying [`PkiKeyPair`].
    pub const fn key_pair(&self) -> &PkiKeyPair {
        self.inner.key_pair()
    }

    /// DER-encoded X.509 v3 Root CA certificate.
    pub fn cert_der(&self) -> &[u8] {
        self.inner.cert_der()
    }

    /// PEM-encoded X.509 v3 Root CA certificate.
    pub fn cert_pem(&self) -> String {
        self.inner.cert_pem()
    }

    /// Uppercase SHA-256 hex fingerprint of this Root CA's DER certificate.
    pub fn fingerprint_sha256(&self) -> String {
        self.inner.fingerprint_sha256()
    }

    /// Issues a Tier-1 [`IssuingCa`] (`BasicConstraints { cA: true, pathLen: 0 }`) with optional
    /// critical `NameConstraints`.
    pub fn issue_issuing_ca(
        &self,
        sub_key_pair: PkiKeyPair,
        common_name: &str,
        constraints: Option<&NameConstraintsSpec>,
        not_before_unix: u64,
        lifetime_secs: u64,
    ) -> Result<IssuingCa, PkiError> {
        let sub = self.inner.issue_intermediate(
            sub_key_pair,
            common_name,
            constraints,
            not_before_unix,
            lifetime_secs,
        )?;
        Ok(IssuingCa { inner: sub })
    }

    /// Signs a Tier-0 Root CA CRL revoking compromised Tier-1 [`IssuingCa`] serials.
    pub fn issue_crl(
        &self,
        crl_number: u64,
        this_update: u64,
        next_update: u64,
        entries: &[RevokedSerialEntry],
    ) -> Result<SignedCrl, PkiError> {
        self.inner
            .issue_crl(crl_number, this_update, next_update, entries)
    }
}

/// Strictly-typed Tier-1 Intermediate Issuing CA (`BasicConstraints { cA: true, pathLen: 0 }`).
///
/// An [`IssuingCa`] is the **only** CA tier permitted to mint Tier-2 operational leaf certificates
/// (`cA: false`) and Issuing CRLs. It exposes **no** method to issue subordinate CAs.
#[derive(Debug)]
pub struct IssuingCa {
    inner: CaSigner,
}

impl IssuingCa {
    /// Loads an existing Tier-1 Issuing CA, verifying `BasicConstraints { cA: true, pathLen: 0 }`.
    pub fn from_key_and_cert(key_pair: PkiKeyPair, raw_pem_or_der: &[u8]) -> Result<Self, PkiError> {
        let inner = CaSigner::from_key_and_cert(key_pair, raw_pem_or_der)?;
        let (is_ca, path_len) = extract_basic_constraints(inner.cert_der())?;
        if !is_ca || path_len != Some(0) {
            return Err(PkiError::Certificate {
                what: "IssuingCa certificate must have BasicConstraints cA=true and pathLen=0",
            });
        }
        Ok(Self { inner })
    }

    /// Underlying [`PkiKeyPair`].
    pub const fn key_pair(&self) -> &PkiKeyPair {
        self.inner.key_pair()
    }

    /// DER-encoded X.509 v3 Issuing CA certificate.
    pub fn cert_der(&self) -> &[u8] {
        self.inner.cert_der()
    }

    /// PEM-encoded X.509 v3 Issuing CA certificate.
    pub fn cert_pem(&self) -> String {
        self.inner.cert_pem()
    }

    /// Uppercase SHA-256 hex fingerprint of this Issuing CA's DER certificate.
    pub fn fingerprint_sha256(&self) -> String {
        self.inner.fingerprint_sha256()
    }

    /// Issues a Tier-2 end-entity leaf certificate from a Proof-of-Possession [`VerifiedCsr`].
    pub fn issue_leaf_from_csr(
        &self,
        csr: &VerifiedCsr,
        common_name_override: Option<&str>,
        approved_sans: &[SubjectAltName],
        usage: LeafUsage,
        not_before_unix: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<u8>, PkiError> {
        self.inner.issue_leaf_from_csr(
            csr,
            common_name_override,
            approved_sans,
            usage,
            not_before_unix,
            lifetime_secs,
        )
    }

    /// Issues a Tier-2 operational leaf certificate from a [`VerifiedCsr`] together with verified
    /// [`KeyAttestationEvidence`], stamping CA-authoritative `AuthN`, `AuthZ`, and SPV claims.
    ///
    /// With no vendor attestation anchors supplied, only [`KeyAttestationEvidence::SoftwareOnly`]
    /// succeeds; all hardware attestation variants fail closed unless verified via
    /// [`Self::issue_leaf_from_attested_csr_with_anchors`].
    #[expect(
        clippy::too_many_arguments,
        reason = "attested leaf issuance binds verified CSR, hardware evidence, OS posture, claims, transport SANs, EKU, and validity"
    )]
    pub fn issue_leaf_from_attested_csr(
        &self,
        csr: &VerifiedCsr,
        evidence: &KeyAttestationEvidence,
        os_posture: OsPosture,
        posture_epoch: u64,
        approved_claims: LeafClaims,
        transport_sans: &[SubjectAltName],
        usage: LeafUsage,
        not_before_unix: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<u8>, PkiError> {
        self.issue_leaf_from_attested_csr_with_anchors(
            csr,
            evidence,
            &AttestationTrustAnchors::default(),
            os_posture,
            posture_epoch,
            approved_claims,
            transport_sans,
            usage,
            not_before_unix,
            lifetime_secs,
        )
    }

    /// Issues a Tier-2 operational leaf certificate from a [`VerifiedCsr`] and
    /// [`KeyAttestationEvidence`] verified cryptographically against vendor `anchors` at
    /// `not_before_unix`.
    ///
    /// Untrusted `urn:hopak:*` claims inside the client's CSR are ignored; the Issuing CA derives
    /// `HardwareRot`, `AttestationLevel`, and attestation binding digest strictly from
    /// [`verify_key_attestation_with_anchors`].
    #[expect(
        clippy::too_many_arguments,
        reason = "attested issuance binds CSR, evidence, anchors, OS, claims, SANs, EKU, and time"
    )]
    pub fn issue_leaf_from_attested_csr_with_anchors(
        &self,
        csr: &VerifiedCsr,
        evidence: &KeyAttestationEvidence,
        anchors: &AttestationTrustAnchors,
        os_posture: OsPosture,
        posture_epoch: u64,
        mut approved_claims: LeafClaims,
        transport_sans: &[SubjectAltName],
        usage: LeafUsage,
        not_before_unix: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<u8>, PkiError> {
        let now = UnixTime::since_unix_epoch(Duration::from_secs(not_before_unix));
        let verified_attest = verify_key_attestation_with_anchors(evidence, csr.spki_der(), anchors, now)?;
        let mut posture = SecurityPosture::new(
            os_posture,
            verified_attest.rot,
            verified_attest.level,
            posture_epoch.max(1),
        );
        if let Some(digest) = verified_attest.digest {
            posture = posture.with_attestation_digest(digest);
        }
        approved_claims.posture = Some(posture);
        self.issue_operational_leaf(
            csr.spki_der(),
            csr.common_name(),
            transport_sans,
            &approved_claims,
            usage,
            not_before_unix,
            lifetime_secs,
        )
    }

    /// Issues a Tier-2 operational leaf certificate over a verified `spki_der`, combining
    /// `transport_sans` (DNS / IP) with all structured `urn:hopak:*` claims in `claims`.
    #[expect(
        clippy::too_many_arguments,
        reason = "operational leaf issuance explicitly binds SPKI, CN, transport SANs, structured claims, EKU, clock, and lifetime"
    )]
    pub fn issue_operational_leaf(
        &self,
        spki_der: &[u8],
        common_name: &str,
        transport_sans: &[SubjectAltName],
        claims: &LeafClaims,
        usage: LeafUsage,
        not_before_unix: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<u8>, PkiError> {
        let mut all_sans = Vec::with_capacity(transport_sans.len() + 8);
        all_sans.extend_from_slice(transport_sans);
        all_sans.extend(claims.to_uri_sans()?);
        self.inner.issue_leaf_for_spki(
            spki_der,
            common_name,
            &all_sans,
            usage,
            not_before_unix,
            lifetime_secs,
        )
    }

    /// Issues a Tier-2 end-entity leaf certificate directly over `spki_der` and `approved_sans`.
    pub fn issue_leaf_for_spki(
        &self,
        spki_der: &[u8],
        common_name: &str,
        approved_sans: &[SubjectAltName],
        usage: LeafUsage,
        not_before_unix: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<u8>, PkiError> {
        self.inner.issue_leaf_for_spki(
            spki_der,
            common_name,
            approved_sans,
            usage,
            not_before_unix,
            lifetime_secs,
        )
    }

    /// Signs a Tier-1 Issuing CA CRL revoking end-entity leaf serials.
    pub fn issue_crl(
        &self,
        crl_number: u64,
        this_update: u64,
        next_update: u64,
        entries: &[RevokedSerialEntry],
    ) -> Result<SignedCrl, PkiError> {
        self.inner
            .issue_crl(crl_number, this_update, next_update, entries)
    }
}

/// Formats the canonical 256-bit mesh DNS zone (`m-<hi32>.<lo32>.mesh.hopak.internal`, every label
/// `<= 34` characters) used in Delegated Mesh Sub-CA `NameConstraints`.
pub fn mesh_dns_zone(mesh_id: MeshId) -> String {
    let bytes = mesh_id.as_bytes();
    let mut hi = String::with_capacity(34);
    hi.push_str("m-");
    push_hex(&mut hi, bytes.get(..16).unwrap_or(&[]), false);
    let mut lo = String::with_capacity(32);
    push_hex(&mut lo, bytes.get(16..).unwrap_or(&[]), false);
    format!("{hi}.{lo}.mesh.hopak.internal")
}

/// Formats `<peer_hi32>.<peer_lo32>.m-<mesh_hi32>.<mesh_lo32>.mesh.hopak.internal` for a QUIC peer
/// inside `mesh_id`.
pub fn peer_mesh_dns_name(peer_key: WgPublicKey, mesh_id: MeshId) -> String {
    let bytes = peer_key.as_bytes();
    let mut hi = String::with_capacity(32);
    push_hex(&mut hi, bytes.get(..16).unwrap_or(&[]), false);
    let mut lo = String::with_capacity(32);
    push_hex(&mut lo, bytes.get(16..).unwrap_or(&[]), false);
    format!("{hi}.{lo}.{}", mesh_dns_zone(mesh_id))
}

/// Uppercase SHA-256 hex digest of a DER-encoded X.509 certificate.
pub fn cert_sha256_hex(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    let mut hex = String::with_capacity(64);
    push_hex(&mut hex, digest.as_slice(), true);
    hex
}

fn push_hex(dst: &mut String, bytes: &[u8], upper: bool) {
    let table: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        if let (Some(&c_hi), Some(&c_lo)) = (table.get(hi), table.get(lo)) {
            dst.push(char::from(c_hi));
            dst.push(char::from(c_lo));
        }
    }
}

fn encode_tbs(
    serial_bytes: &[u8],
    sig_alg_der: &[u8],
    issuer_dn: &[u8],
    validity_der: &[u8],
    subject_dn: &[u8],
    spki_der: &[u8],
    extensions_inner: &[u8],
) -> Result<Vec<u8>, PkiError> {
    let version = der_explicit_context(0, &encode_der_u64(2));
    let serial = encode_der_positive_int_bytes(serial_bytes)?;
    let exts_wrapped = der_explicit_context(3, &der_sequence(extensions_inner));

    let mut tbs = Vec::with_capacity(
        version.len()
            + serial.len()
            + sig_alg_der.len()
            + issuer_dn.len()
            + validity_der.len()
            + subject_dn.len()
            + spki_der.len()
            + exts_wrapped.len(),
    );
    tbs.extend_from_slice(&version);
    tbs.extend_from_slice(&serial);
    tbs.extend_from_slice(sig_alg_der);
    tbs.extend_from_slice(issuer_dn);
    tbs.extend_from_slice(validity_der);
    tbs.extend_from_slice(subject_dn);
    tbs.extend_from_slice(spki_der);
    tbs.extend_from_slice(&exts_wrapped);
    Ok(der_sequence(&tbs))
}

fn encode_extension(oid_body: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut inner = der_oid(oid_body);
    if critical {
        inner.extend_from_slice(&[0x01, 0x01, 0xFF]);
    }
    inner.extend_from_slice(&der_octet_string(value_der));
    der_sequence(&inner)
}

fn encode_ca_basic_constraints(path_len: Option<u64>) -> Vec<u8> {
    let mut bc = vec![0x01, 0x01, 0xFF];
    if let Some(limit) = path_len {
        bc.extend_from_slice(&encode_der_u64(limit));
    }
    encode_extension(OID_BASIC_CONSTRAINTS, true, &der_sequence(&bc))
}

fn encode_leaf_basic_constraints() -> Vec<u8> {
    encode_extension(OID_BASIC_CONSTRAINTS, true, &der_sequence(&[]))
}

fn encode_ca_key_usage() -> Vec<u8> {
    // keyCertSign (bit 5) | cRLSign (bit 6) -> 0b0000_0110 (0x06), 1 trailing unused bit.
    encode_extension(OID_KEY_USAGE, true, &der_bit_string(1, &[0x06]))
}

fn encode_leaf_key_usage() -> Vec<u8> {
    // digitalSignature (bit 0) -> 0b1000_0000 (0x80), 7 trailing unused bits.
    encode_extension(OID_KEY_USAGE, true, &der_bit_string(7, &[0x80]))
}

fn encode_eku_extension(usage: LeafUsage) -> Vec<u8> {
    let mut oids = Vec::new();
    match usage {
        LeafUsage::ServerAuth => oids.extend_from_slice(&der_oid(OID_EKU_SERVER_AUTH)),
        LeafUsage::ClientAuth => oids.extend_from_slice(&der_oid(OID_EKU_CLIENT_AUTH)),
        LeafUsage::MutualPeerAuth => {
            oids.extend_from_slice(&der_oid(OID_EKU_SERVER_AUTH));
            oids.extend_from_slice(&der_oid(OID_EKU_CLIENT_AUTH));
        }
    }
    encode_extension(OID_EXT_KEY_USAGE, false, &der_sequence(&oids))
}

fn encode_ski_extension(ski: &[u8; 20]) -> Vec<u8> {
    encode_extension(OID_SUBJECT_KEY_ID, false, &der_octet_string(ski))
}

fn encode_aki_extension(issuer_ski: &[u8; 20]) -> Vec<u8> {
    let key_id = der_implicit_context(0, issuer_ski);
    encode_extension(OID_AUTHORITY_KEY_ID, false, &der_sequence(&key_id))
}

fn extract_cert_subject_dn(cert_der: &[u8]) -> Result<Vec<u8>, PkiError> {
    let (outer_tag, outer_body, outer_tail) = crate::der::read_der_tlv(cert_der)?;
    if outer_tag != 0x30 || !outer_tail.is_empty() {
        return Err(PkiError::Certificate {
            what: "X.509 certificate outer container must be SEQUENCE",
        });
    }
    let (tbs_tag, tbs_body, _) = crate::der::read_der_tlv(outer_body)?;
    if tbs_tag != 0x30 {
        return Err(PkiError::Certificate {
            what: "TBSCertificate must be SEQUENCE",
        });
    }
    let after_ver = if tbs_body.first() == Some(&0xA0) {
        let (_, _, rest) = crate::der::read_der_tlv(tbs_body)?;
        rest
    } else {
        tbs_body
    };
    let (_, _, after_serial) = crate::der::read_der_tlv(after_ver)?;
    let (_, _, after_sig_alg) = crate::der::read_der_tlv(after_serial)?;
    let (_, _, after_issuer) = crate::der::read_der_tlv(after_sig_alg)?;
    let (_, _, after_validity) = crate::der::read_der_tlv(after_issuer)?;
    let (subj_tag, _, after_subj) = crate::der::read_der_tlv(after_validity)?;
    if subj_tag != 0x30 {
        return Err(PkiError::Certificate {
            what: "TBSCertificate subject must be Name SEQUENCE",
        });
    }
    let subj_len = after_validity.len().saturating_sub(after_subj.len());
    after_validity
        .get(..subj_len)
        .map(<[u8]>::to_vec)
        .ok_or(PkiError::Certificate {
            what: "TBSCertificate subject slice bounds invalid",
        })
}

fn random_serial() -> Result<[u8; 16], PkiError> {
    deterministic_or_random_serial(false, &[], &[])
}

fn deterministic_or_random_serial(
    deterministic: bool,
    label: &[u8],
    spki_der: &[u8],
) -> Result<[u8; 16], PkiError> {
    let mut serial = [0_u8; 16];
    if deterministic {
        let mut hasher = Sha256::new();
        hasher.update(label);
        hasher.update(spki_der);
        let digest = hasher.finalize();
        if let Some(prefix) = digest.as_slice().get(..16) {
            serial.copy_from_slice(prefix);
        }
    } else {
        aws_lc_rs::rand::fill(&mut serial).map_err(|_err| PkiError::Crypto {
            what: "drawing CSPRNG X.509 serial number",
        })?;
    }
    let [first, ..] = &mut serial;
    *first = (*first & 0x7F) | 0x01;
    Ok(serial)
}
