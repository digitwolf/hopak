//! Certificate-bound identity (`AuthN`), authorization (`AuthZ`), Security Posture Verification
//! (SPV), Hardware Root of Trust (`RoT`) key attestation, and certificate-bound object signatures
//! (`DESIGN.md` sections 3.6 and 10.4).
//!
//! Every operational node in Hopak (hub, mobile spoke, gateway, exit, authority, web server, or
//! admin client) authenticates and authorizes peers via an Issuing-CA-signed Tier-2 leaf
//! certificate carrying structured `urn:hopak:*` URI SANs verified at TLS 1.3 handshake time and
//! re-verified on live sessions (`CRYPTO-04`).

use std::collections::BTreeSet;

use hopak_proto::{
    AttestationLevel, CertRole, HardwareRot, MeshId, NodeId, OsFamily, OsPosture, OsVersion, PosturePolicy,
    SecurityPosture, WgPublicKey,
};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use sha2::{Digest as _, Sha256};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use crate::alg::{PkiKeyPair, PkiSigAlg, verify_spki_signature};
use crate::ca::LeafUsage;
use crate::csr::SubjectAltName;
use crate::der::{
    extract_basic_constraints, extract_cert_san_uris, extract_cert_serial, extract_cert_spki,
    extract_cert_validity, find_cert_extension, read_der_tlv,
};
use crate::error::PkiError;
use crate::roots::TrustStore;

/// URI SAN prefix binding a certificate to its 256-bit `MeshId` (`urn:hopak:mesh:<HEX64>`).
pub const CLAIM_MESH_PREFIX: &str = "urn:hopak:mesh:";
/// URI SAN prefix binding a certificate to its `NodeId` (`urn:hopak:node:<u32>`).
pub const CLAIM_NODE_PREFIX: &str = "urn:hopak:node:";
/// URI SAN prefix binding a certificate to its peer public key (`urn:hopak:peer:<HEX64>`).
pub const CLAIM_PEER_PREFIX: &str = "urn:hopak:peer:";
/// URI SAN prefix binding an admin leaf certificate to its admin cert ID (`urn:hopak:admin:<id>`).
pub const CLAIM_ADMIN_PREFIX: &str = "urn:hopak:admin:";
/// URI SAN prefix declaring an authorized operational role (`urn:hopak:role:<role>`).
pub const CLAIM_ROLE_PREFIX: &str = "urn:hopak:role:";
/// URI SAN prefix declaring an authorized policy tag (`urn:hopak:tag:<tag>`).
pub const CLAIM_TAG_PREFIX: &str = "urn:hopak:tag:";
/// URI SAN prefix declaring admin RBAC permissions (`urn:hopak:perms:<csv>`).
pub const CLAIM_PERMS_PREFIX: &str = "urn:hopak:perms:";
/// URI SAN prefix declaring verified Hardware Root of Trust (`urn:hopak:rot:<rot>`).
pub const CLAIM_ROT_PREFIX: &str = "urn:hopak:rot:";
/// URI SAN prefix declaring reported OS family & version (`urn:hopak:os:<family>:<ver>`).
pub const CLAIM_OS_PREFIX: &str = "urn:hopak:os:";
/// URI SAN prefix declaring verified SPV attestation level (`urn:hopak:spv:<level>`).
pub const CLAIM_SPV_PREFIX: &str = "urn:hopak:spv:";
/// URI SAN prefix declaring monotonic permission/posture rotation epoch (`urn:hopak:epoch:<u64>`).
pub const CLAIM_EPOCH_PREFIX: &str = "urn:hopak:epoch:";
/// URI SAN prefix declaring SHA-256 digest of verified hardware attestation (`urn:hopak:attest:<HEX64>`).
pub const CLAIM_ATTEST_PREFIX: &str = "urn:hopak:attest:";

/// Domain-separation prefix for certificate-bound operational signatures (Rosters, Policies,
/// `NodeRecord`s, and peer posture statements).
const CERT_BOUND_SIG_DOMAIN: &[u8] = b"hopak/v2/cert-bound-sig\0";
/// Domain-separation prefix for TPM 2.0 EK/AK attestation signatures binding a CSR SPKI and PCR quote.
const TPM2_ATTEST_SIG_DOMAIN: &[u8] = b"hopak/v2/tpm2-attest\0";
/// Android Key Attestation `KeyDescription` extension OID `1.3.6.1.4.1.11129.2.1.17`.
pub const OID_ANDROID_KEY_ATTESTATION: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x01, 0x11];

/// TCG `tcg-kp-EKCertificate` `ExtendedKeyUsage` OID `2.23.133.8.1` (DER value bytes), carried by
/// TPM 2.0 Endorsement Key certificates instead of `clientAuth`.
const OID_TCG_KP_EK_CERTIFICATE: &[u8] = &[0x67, 0x81, 0x05, 0x08, 0x01];

/// Maximum accepted size of a hardware attestation DER certificate entry (16 KiB).
const MAX_ATTEST_CERT_BYTES: usize = 16 * 1024;
/// Maximum number of certificates accepted in a hardware attestation certificate chain.
const MAX_ATTEST_CHAIN_LEN: usize = 8;

/// Signature verification algorithms permitted on external hardware vendor attestation certificate
/// chains (TPM 2.0 EK/AK, Apple App Attest, Google Android Key Attestation, and external HSMs).
static ATTESTATION_VENDOR_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::aws_lc_rs::ML_DSA_87,
    webpki::aws_lc_rs::ML_DSA_65,
    webpki::aws_lc_rs::ECDSA_P521_SHA512,
    webpki::aws_lc_rs::ECDSA_P384_SHA384,
    webpki::aws_lc_rs::ECDSA_P256_SHA256,
];

/// Structured `AuthN`, `AuthZ`, and Security Posture Verification (SPV) claims carried inside a
/// Tier-2 operational leaf certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeafClaims {
    /// Mesh identifier (`urn:hopak:mesh:<HEX64>`).
    pub mesh_id: Option<MeshId>,
    /// Numeric node identifier (`urn:hopak:node:<u32>`).
    pub node_id: Option<NodeId>,
    /// Peer public key (`urn:hopak:peer:<HEX64>`).
    pub peer_key: Option<WgPublicKey>,
    /// Admin certificate identifier (`urn:hopak:admin:<id>`).
    pub admin_id: Option<String>,
    /// Authorized operational roles (`urn:hopak:role:<role>`).
    pub roles: BTreeSet<CertRole>,
    /// Authorized policy tags (`urn:hopak:tag:<tag>`).
    pub tags: BTreeSet<String>,
    /// Authorized admin RBAC permission tokens (`urn:hopak:perms:<csv>`).
    pub perms: BTreeSet<String>,
    /// Verified Security Posture Verification (SPV) claims (`os`, `rot`, `spv`, `epoch`).
    pub posture: Option<SecurityPosture>,
    /// Positive big-endian X.509 certificate serial bytes (populated on extraction).
    pub serial: Vec<u8>,
    /// Certificate `notBefore` Unix timestamp (populated on extraction).
    pub not_before: u64,
    /// Certificate `notAfter` Unix timestamp (populated on extraction).
    pub not_after: u64,
    /// DER-encoded `SubjectPublicKeyInfo` of the leaf certificate (populated on extraction).
    pub spki_der: Vec<u8>,
}

impl LeafClaims {
    /// Creates an empty [`LeafClaims`] builder for an operational leaf.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the `MeshId` claim.
    #[must_use]
    pub const fn with_mesh_id(mut self, mesh_id: MeshId) -> Self {
        self.mesh_id = Some(mesh_id);
        self
    }

    /// Sets the `NodeId` claim.
    #[must_use]
    pub const fn with_node_id(mut self, node_id: NodeId) -> Self {
        self.node_id = Some(node_id);
        self
    }

    /// Sets the peer `WgPublicKey` claim.
    #[must_use]
    pub const fn with_peer_key(mut self, peer_key: WgPublicKey) -> Self {
        self.peer_key = Some(peer_key);
        self
    }

    /// Sets the admin certificate ID claim.
    #[must_use]
    pub fn with_admin_id(mut self, admin_id: impl Into<String>) -> Self {
        self.admin_id = Some(admin_id.into());
        self
    }

    /// Grants an operational [`CertRole`] in the leaf certificate.
    #[must_use]
    pub fn with_role(mut self, role: CertRole) -> Self {
        self.roles.insert(role);
        self
    }

    /// Grants a policy tag in the leaf certificate.
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.insert(tag.into());
        self
    }

    /// Grants an admin RBAC permission token in the leaf certificate.
    #[must_use]
    pub fn with_perm(mut self, perm: impl Into<String>) -> Self {
        self.perms.insert(perm.into());
        self
    }

    /// Attaches the CA-verified [`SecurityPosture`] (OS version, hardware `RoT`, attestation
    /// level, and monotonic rotation epoch).
    #[must_use]
    pub fn with_posture(mut self, posture: SecurityPosture) -> Self {
        self.posture = Some(posture);
        self
    }

    /// Encodes all populated claims into canonical, deterministic `SubjectAltName::Uri` entries
    /// ready to embed into a Tier-2 operational leaf certificate.
    pub fn to_uri_sans(&self) -> Result<Vec<SubjectAltName>, PkiError> {
        let mut out = Vec::new();
        if let Some(mesh_id) = self.mesh_id {
            out.push(SubjectAltName::Uri(format!(
                "{CLAIM_MESH_PREFIX}{}",
                encode_hex_upper(mesh_id.as_bytes())
            )));
        }
        if let Some(node_id) = self.node_id {
            out.push(SubjectAltName::Uri(format!(
                "{CLAIM_NODE_PREFIX}{}",
                node_id.get()
            )));
        }
        if let Some(peer_key) = self.peer_key {
            out.push(SubjectAltName::Uri(format!(
                "{CLAIM_PEER_PREFIX}{}",
                encode_hex_upper(peer_key.as_bytes())
            )));
        }
        if let Some(admin_id) = &self.admin_id {
            validate_claim_token("admin_id", admin_id)?;
            out.push(SubjectAltName::Uri(format!("{CLAIM_ADMIN_PREFIX}{admin_id}")));
        }
        for role in &self.roles {
            out.push(SubjectAltName::Uri(format!("{CLAIM_ROLE_PREFIX}{role}")));
        }
        for tag in &self.tags {
            validate_claim_token("tag", tag)?;
            out.push(SubjectAltName::Uri(format!("{CLAIM_TAG_PREFIX}{tag}")));
        }
        if !self.perms.is_empty() {
            let mut csv = String::new();
            for (idx, perm) in self.perms.iter().enumerate() {
                validate_claim_token("perm", perm)?;
                if idx > 0 {
                    csv.push(',');
                }
                csv.push_str(perm);
            }
            out.push(SubjectAltName::Uri(format!("{CLAIM_PERMS_PREFIX}{csv}")));
        }
        if let Some(posture) = &self.posture {
            out.push(SubjectAltName::Uri(format!("{CLAIM_ROT_PREFIX}{}", posture.rot)));
            out.push(SubjectAltName::Uri(format!(
                "{CLAIM_OS_PREFIX}{}",
                posture.os.to_claim_value()
            )));
            out.push(SubjectAltName::Uri(format!(
                "{CLAIM_SPV_PREFIX}{}",
                posture.attestation
            )));
            out.push(SubjectAltName::Uri(format!(
                "{CLAIM_EPOCH_PREFIX}{}",
                posture.posture_epoch
            )));
            if let Some(digest) = posture.attestation_digest {
                out.push(SubjectAltName::Uri(format!(
                    "{CLAIM_ATTEST_PREFIX}{}",
                    encode_hex_upper(&digest)
                )));
            }
        }
        Ok(out)
    }

    /// Evaluates this leaf's SPV posture, roles, and tags against `policy`.
    pub fn evaluate_policy(&self, policy: &PosturePolicy) -> Result<(), PkiError> {
        policy
            .evaluate(self.posture.as_ref(), &self.roles, &self.tags)
            .map_err(|violation| PkiError::Posture {
                violation: Box::new(violation),
            })
    }
}

/// Helper keeping singleton `urn:hopak:*` claim parsing concise and duplicate-free.
fn set_singleton<T>(slot: &mut Option<T>, val: T, dup_err: &'static str) -> Result<(), PkiError> {
    if slot.is_some() {
        return Err(PkiError::Certificate { what: dup_err });
    }
    *slot = Some(val);
    Ok(())
}

#[derive(Default)]
struct RawSpvClaims {
    rot: Option<HardwareRot>,
    os: Option<OsPosture>,
    attestation: Option<AttestationLevel>,
    epoch: Option<u64>,
    attestation_digest: Option<[u8; 32]>,
}

impl RawSpvClaims {
    fn parse_uri(&mut self, uri: &str) -> Result<bool, PkiError> {
        if let Some(rot_raw) = uri.strip_prefix(CLAIM_ROT_PREFIX) {
            let parsed = rot_raw.parse().map_err(|_err| PkiError::Certificate {
                what: "unknown urn:hopak:rot claim",
            })?;
            set_singleton(&mut self.rot, parsed, "duplicate urn:hopak:rot claim")?;
            Ok(true)
        } else if let Some(os_raw) = uri.strip_prefix(CLAIM_OS_PREFIX) {
            let parsed = os_raw.parse().map_err(|_err| PkiError::Certificate {
                what: "malformed urn:hopak:os claim",
            })?;
            set_singleton(&mut self.os, parsed, "duplicate urn:hopak:os claim")?;
            Ok(true)
        } else if let Some(spv_raw) = uri.strip_prefix(CLAIM_SPV_PREFIX) {
            let parsed = spv_raw.parse().map_err(|_err| PkiError::Certificate {
                what: "unknown urn:hopak:spv claim",
            })?;
            set_singleton(&mut self.attestation, parsed, "duplicate urn:hopak:spv claim")?;
            Ok(true)
        } else if let Some(epoch_raw) = uri.strip_prefix(CLAIM_EPOCH_PREFIX) {
            let parsed = epoch_raw.parse().map_err(|_err| PkiError::Certificate {
                what: "malformed urn:hopak:epoch claim",
            })?;
            set_singleton(&mut self.epoch, parsed, "duplicate urn:hopak:epoch claim")?;
            Ok(true)
        } else if let Some(hex) = uri.strip_prefix(CLAIM_ATTEST_PREFIX) {
            let bytes = decode_hex_32(hex).ok_or(PkiError::Certificate {
                what: "malformed urn:hopak:attest claim",
            })?;
            set_singleton(
                &mut self.attestation_digest,
                bytes,
                "duplicate urn:hopak:attest claim",
            )?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn finalize(self) -> Result<Option<SecurityPosture>, PkiError> {
        let has_any = self.rot.is_some()
            || self.os.is_some()
            || self.attestation.is_some()
            || self.epoch.is_some()
            || self.attestation_digest.is_some();
        if !has_any {
            return Ok(None);
        }
        let (Some(os_val), Some(rot_val)) = (self.os, self.rot) else {
            return Err(PkiError::Certificate {
                what: "partial SPV claims: both urn:hopak:os and urn:hopak:rot are required",
            });
        };
        let level = self.attestation.unwrap_or(AttestationLevel::SelfReported);
        if level.is_hardware_attested() && self.attestation_digest.is_none() {
            return Err(PkiError::Certificate {
                what: "hardware-attested SPV claim requires urn:hopak:attest digest",
            });
        }
        if level.is_hardware_attested() && !rot_val.is_hardware() {
            return Err(PkiError::Certificate {
                what: "software RoT cannot carry hardware-attested SPV level",
            });
        }
        let mut posture = SecurityPosture::new(os_val, rot_val, level, self.epoch.unwrap_or(1));
        if let Some(d) = self.attestation_digest {
            posture = posture.with_attestation_digest(d);
        }
        Ok(Some(posture))
    }
}

/// Extracts and validates all Hopak `AuthN`, `AuthZ`, and SPV [`LeafClaims`] from a DER-encoded
/// X.509 v3 leaf certificate.
pub fn extract_leaf_claims(cert_der: impl AsRef<[u8]>) -> Result<LeafClaims, PkiError> {
    let raw = cert_der.as_ref();
    let serial = extract_cert_serial(raw)?;
    let (not_before, not_after) = extract_cert_validity(raw)?;
    let spki_der = extract_cert_spki(raw)?;
    let uris = extract_cert_san_uris(raw)?;

    let mut claims = LeafClaims {
        serial,
        not_before,
        not_after,
        spki_der,
        ..LeafClaims::default()
    };
    let mut spv = RawSpvClaims::default();

    for uri in uris {
        if spv.parse_uri(&uri)? {
            continue;
        }
        if let Some(hex) = uri.strip_prefix(CLAIM_MESH_PREFIX) {
            let bytes = decode_hex_32(hex).ok_or(PkiError::Certificate {
                what: "malformed urn:hopak:mesh claim",
            })?;
            set_singleton(
                &mut claims.mesh_id,
                MeshId::from_bytes(bytes),
                "duplicate urn:hopak:mesh claim",
            )?;
        } else if let Some(num) = uri.strip_prefix(CLAIM_NODE_PREFIX) {
            let id_u32: u32 = num.parse().map_err(|_err| PkiError::Certificate {
                what: "malformed urn:hopak:node claim",
            })?;
            let node_id = NodeId::try_from(id_u32).map_err(|_err| PkiError::Certificate {
                what: "out-of-range urn:hopak:node claim",
            })?;
            set_singleton(&mut claims.node_id, node_id, "duplicate urn:hopak:node claim")?;
        } else if let Some(hex) = uri.strip_prefix(CLAIM_PEER_PREFIX) {
            let bytes = decode_hex_32(hex).ok_or(PkiError::Certificate {
                what: "malformed urn:hopak:peer claim",
            })?;
            set_singleton(
                &mut claims.peer_key,
                WgPublicKey::from_bytes(bytes),
                "duplicate urn:hopak:peer claim",
            )?;
        } else if let Some(id) = uri.strip_prefix(CLAIM_ADMIN_PREFIX) {
            if id.is_empty() {
                return Err(PkiError::Certificate {
                    what: "empty urn:hopak:admin claim",
                });
            }
            set_singleton(
                &mut claims.admin_id,
                id.to_owned(),
                "duplicate urn:hopak:admin claim",
            )?;
        } else if let Some(role_raw) = uri.strip_prefix(CLAIM_ROLE_PREFIX) {
            let role: CertRole = role_raw.parse().map_err(|_err| PkiError::Certificate {
                what: "unknown urn:hopak:role claim",
            })?;
            claims.roles.insert(role);
        } else if let Some(tag) = uri.strip_prefix(CLAIM_TAG_PREFIX) {
            if !tag.is_empty() {
                claims.tags.insert(tag.to_owned());
            }
        } else if let Some(csv) = uri.strip_prefix(CLAIM_PERMS_PREFIX) {
            for perm in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                claims.perms.insert(perm.to_owned());
            }
        }
    }

    claims.posture = spv.finalize()?;
    Ok(claims)
}

/// Caller-supplied vendor hardware attestation Root CA trust anchors (DER-encoded X.509
/// certificates) used by [`verify_key_attestation_with_anchors`] to cryptographically validate
/// hardware key provenance.
///
/// Defaults to empty so all hardware attestation requests fail closed unless explicit vendor root
/// anchors are configured.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttestationTrustAnchors {
    /// TPM 2.0 manufacturer Endorsement/Attestation Key Root CA DER certificates.
    pub tpm2_ek_roots_der: Vec<Vec<u8>>,
    /// Apple App Attest / Secure Enclave Root CA DER certificates.
    pub apple_roots_der: Vec<Vec<u8>>,
    /// Google Hardware Key Attestation Root CA DER certificates (Android TEE / `StrongBox`).
    pub android_roots_der: Vec<Vec<u8>>,
    /// External HSM / smartcard (`YubiKey PIV` / `PKCS#11`) vendor attestation Root CA DERs.
    pub hsm_roots_der: Vec<Vec<u8>>,
}

/// Hardware Root of Trust (`RoT`) attestation evidence submitted alongside a PKCS#10 CSR so the
/// Tier-1 Issuing CA cryptographically verifies key provenance before stamping `urn:hopak:rot:`
/// and `urn:hopak:spv:` into the issued Tier-2 leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAttestationEvidence {
    /// Linux / server TPM 2.0 attestation backed by an EK/AK X.509 certificate chain
    /// (`[attest_cert, intermediates...]`) rooted at a vendor TPM Root CA and a signature from
    /// `ek_cert_chain_der[0]` over [`tpm2_attestation_signing_input`].
    Tpm2 {
        /// Ordered DER attestation certificate chain (`[attest_cert, intermediates...]`).
        ek_cert_chain_der: Vec<Vec<u8>>,
        /// Signature algorithm used by `ek_cert_chain_der[0]` for `attest_signature`.
        sig_alg: PkiSigAlg,
        /// Cryptographic signature by `ek_cert_chain_der[0]` binding `spki_der`, `quote_digest`,
        /// and `pcr_mask`.
        attest_signature: Vec<u8>,
        /// SHA-256 digest of the TPM 2.0 `TPMS_ATTEST` quote binding the CSR SPKI & PCRs.
        quote_digest: [u8; 32],
        /// Bitmask of measured-boot PCRs included in the quote (e.g. `0b1000_0101` for PCR `[0, 2, 7]`).
        pcr_mask: u32,
    },
    /// Apple Secure Enclave (`iOS` / `macOS`) key attestation backed by an App Attest X.509
    /// certificate chain whose leaf carries the CSR's `spki_der`.
    AppleSecureEnclave {
        /// Ordered DER certificate chain (`[cred_cert, intermediates...]`) rooted at Apple App
        /// Attest Root CA. `cred_cert`'s SPKI must equal the CSR's `spki_der`.
        cert_chain_der: Vec<Vec<u8>>,
        /// SHA-256 commitment over the Secure Enclave key identifier and App Attest object.
        app_attest_digest: [u8; 32],
    },
    /// Android Keystore / `StrongBox` key attestation certificate chain (`OID 1.3.6.1.4.1.11129.2.1.17`).
    ///
    /// Security level (`StrongBox` vs `AndroidTee`) is parsed strictly from the verified leaf's
    /// `KeyDescription` extension—never from a caller-supplied boolean.
    AndroidKeyAttestation {
        /// Ordered DER attestation certificate chain (`[leaf, intermediates...]`) rooted at Google
        /// Hardware Attestation Root. `cert_chain_der[0]`'s SPKI must equal the CSR's `spki_der`.
        cert_chain_der: Vec<Vec<u8>>,
    },
    /// External hardware security module or smartcard (`YubiKey PIV` / `PKCS#11`) attestation
    /// backed by a vendor X.509 attestation certificate chain whose leaf carries the CSR's
    /// `spki_der`.
    Hsm {
        /// ASCII vendor / device model label (e.g. `"yubikey-5"`).
        vendor_id: String,
        /// Ordered DER attestation certificate chain (`[slot_attest_cert, intermediates...]`)
        /// rooted at the HSM vendor Root CA. `slot_attest_cert`'s SPKI must equal `spki_der`.
        cert_chain_der: Vec<Vec<u8>>,
        /// SHA-256 digest of the HSM attestation certificate & statement.
        attestation_digest: [u8; 32],
    },
    /// No hardware attestation evidence (software-only key with CSR Proof of Possession).
    SoftwareOnly,
}

/// Authoritative key-origin result produced by [`verify_key_attestation_with_anchors`] and stamped
/// into the leaf certificate by [`crate::IssuingCa`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAttestation {
    /// Verified Hardware Root of Trust custody class.
    pub rot: HardwareRot,
    /// Verified attestation strength.
    pub level: AttestationLevel,
    /// Optional SHA-256 commitment binding the attestation evidence to the CSR SPKI.
    pub digest: Option<[u8; 32]>,
}

/// Builds the canonical domain-separated byte input signed by a TPM 2.0 attestation certificate
/// (`KeyAttestationEvidence::Tpm2::attest_signature`) to bind `spki_der`, `quote_digest`, and
/// `pcr_mask`.
pub fn tpm2_attestation_signing_input(spki_der: &[u8], quote_digest: &[u8; 32], pcr_mask: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(TPM2_ATTEST_SIG_DOMAIN.len() + 4 + spki_der.len() + 32 + 4);
    out.extend_from_slice(TPM2_ATTEST_SIG_DOMAIN);
    let spki_len = u32::try_from(spki_der.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&spki_len.to_be_bytes());
    out.extend_from_slice(spki_der);
    out.extend_from_slice(quote_digest);
    out.extend_from_slice(&pcr_mask.to_be_bytes());
    out
}

/// Verifies `evidence` against `spki_der` with **no** hardware vendor trust anchors configured.
///
/// [`KeyAttestationEvidence::SoftwareOnly`] returns `(HardwareRot::Software,
/// AttestationLevel::SelfReported, None)`. All hardware attestation variants (`Tpm2`,
/// `AppleSecureEnclave`, `AndroidKeyAttestation`, `Hsm`) **fail closed** (`Err(PkiError::Csr)`)
/// unless verified via [`verify_key_attestation_with_anchors`] against explicit vendor Root CAs.
pub fn verify_key_attestation(
    evidence: &KeyAttestationEvidence,
    spki_der: &[u8],
) -> Result<VerifiedAttestation, PkiError> {
    verify_key_attestation_with_anchors(
        evidence,
        spki_der,
        &AttestationTrustAnchors::default(),
        UnixTime::now(),
    )
}

/// Cryptographically verifies `evidence` against `spki_der` and caller-supplied vendor trust
/// `anchors` at `now`, returning the authoritative [`VerifiedAttestation`] stamped onto the issued
/// Tier-2 leaf certificate.
///
/// Clients cannot self-declare a hardware `RoT`: every hardware evidence variant must pass full
/// `rustls-webpki` X.509 certificate-chain verification against `anchors` and bind cryptographically
/// to `spki_der`. Any missing anchor, forged chain, SPKI mismatch, bad signature, or software-level
/// Android `KeyDescription` is rejected fail-closed.
pub fn verify_key_attestation_with_anchors(
    evidence: &KeyAttestationEvidence,
    spki_der: &[u8],
    anchors: &AttestationTrustAnchors,
    now: UnixTime,
) -> Result<VerifiedAttestation, PkiError> {
    if spki_der.is_empty() {
        return Err(PkiError::Csr {
            what: "CSR SPKI must not be empty for key attestation",
        });
    }
    match evidence {
        KeyAttestationEvidence::Tpm2 {
            ek_cert_chain_der,
            sig_alg,
            attest_signature,
            quote_digest,
            pcr_mask,
        } => verify_tpm2_attestation(
            ek_cert_chain_der,
            *sig_alg,
            attest_signature,
            quote_digest,
            *pcr_mask,
            &anchors.tpm2_ek_roots_der,
            spki_der,
            now,
        ),
        KeyAttestationEvidence::AppleSecureEnclave {
            cert_chain_der,
            app_attest_digest,
        } => verify_apple_attestation(
            cert_chain_der,
            app_attest_digest,
            &anchors.apple_roots_der,
            spki_der,
            now,
        ),
        KeyAttestationEvidence::AndroidKeyAttestation { cert_chain_der } => {
            verify_android_attestation_chain(cert_chain_der, &anchors.android_roots_der, spki_der, now)
        }
        KeyAttestationEvidence::Hsm {
            vendor_id,
            cert_chain_der,
            attestation_digest,
        } => verify_hsm_attestation(
            vendor_id,
            cert_chain_der,
            attestation_digest,
            &anchors.hsm_roots_der,
            spki_der,
            now,
        ),
        KeyAttestationEvidence::SoftwareOnly => Ok(VerifiedAttestation {
            rot: HardwareRot::Software,
            level: AttestationLevel::SelfReported,
            digest: None,
        }),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "TPM 2.0 verifier binds EK/AK chain, sig, quote, PCRs, anchors, SPKI, and clock"
)]
fn verify_tpm2_attestation(
    ek_cert_chain_der: &[Vec<u8>],
    sig_alg: PkiSigAlg,
    attest_signature: &[u8],
    quote_digest: &[u8; 32],
    pcr_mask: u32,
    tpm2_ek_roots_der: &[Vec<u8>],
    spki_der: &[u8],
    now: UnixTime,
) -> Result<VerifiedAttestation, PkiError> {
    if *quote_digest == [0_u8; 32] {
        return Err(PkiError::Csr {
            what: "TPM 2.0 quote digest must be non-zero",
        });
    }
    if attest_signature.is_empty() {
        return Err(PkiError::Csr {
            what: "TPM 2.0 attestation signature must not be empty",
        });
    }
    verify_vendor_attestation_chain(
        ek_cert_chain_der,
        tpm2_ek_roots_der,
        now,
        "TPM 2.0 EK/AK attestation chain must contain 1..=8 DER certificates",
        true,
    )?;
    let Some(ek_leaf) = ek_cert_chain_der.first() else {
        return Err(PkiError::Csr {
            what: "TPM 2.0 EK/AK attestation chain is empty",
        });
    };
    let attest_spki = extract_cert_spki(ek_leaf)?;
    let signing_input = tpm2_attestation_signing_input(spki_der, quote_digest, pcr_mask);
    verify_raw_spki_signature(&attest_spki, sig_alg, &signing_input, attest_signature).map_err(|_err| {
        PkiError::Csr {
            what: "TPM 2.0 attestation signature over CSR SPKI and quote failed",
        }
    })?;
    let level = if pcr_mask != 0 {
        AttestationLevel::MeasuredBoot
    } else {
        AttestationLevel::HardwareAttested
    };
    let digest = compute_attestation_binding(b"tpm2", spki_der, ek_leaf, quote_digest);
    Ok(VerifiedAttestation {
        rot: HardwareRot::Tpm2,
        level,
        digest: Some(digest),
    })
}

fn verify_apple_attestation(
    cert_chain_der: &[Vec<u8>],
    app_attest_digest: &[u8; 32],
    apple_roots_der: &[Vec<u8>],
    spki_der: &[u8],
    now: UnixTime,
) -> Result<VerifiedAttestation, PkiError> {
    if *app_attest_digest == [0_u8; 32] {
        return Err(PkiError::Csr {
            what: "Apple Secure Enclave App Attest digest must be non-zero",
        });
    }
    verify_spki_bound_vendor_chain(
        cert_chain_der,
        apple_roots_der,
        spki_der,
        now,
        "Apple Secure Enclave attestation chain must contain 1..=8 DER certificates",
    )?;
    let leaf = cert_chain_der.first().map(Vec::as_slice).unwrap_or(&[]);
    let digest = compute_attestation_binding(b"secure-enclave", spki_der, leaf, app_attest_digest);
    Ok(VerifiedAttestation {
        rot: HardwareRot::SecureEnclave,
        level: AttestationLevel::HardwareAttested,
        digest: Some(digest),
    })
}

fn verify_hsm_attestation(
    vendor_id: &str,
    cert_chain_der: &[Vec<u8>],
    attestation_digest: &[u8; 32],
    hsm_roots_der: &[Vec<u8>],
    spki_der: &[u8],
    now: UnixTime,
) -> Result<VerifiedAttestation, PkiError> {
    validate_claim_token("hsm vendor_id", vendor_id)?;
    if *attestation_digest == [0_u8; 32] {
        return Err(PkiError::Csr {
            what: "HSM attestation digest must be non-zero",
        });
    }
    verify_spki_bound_vendor_chain(
        cert_chain_der,
        hsm_roots_der,
        spki_der,
        now,
        "HSM attestation chain must contain 1..=8 DER certificates",
    )?;
    let digest = compute_attestation_binding(b"hsm", spki_der, vendor_id.as_bytes(), attestation_digest);
    Ok(VerifiedAttestation {
        rot: HardwareRot::Hsm,
        level: AttestationLevel::HardwareAttested,
        digest: Some(digest),
    })
}

fn verify_vendor_attestation_chain(
    cert_chain_der: &[Vec<u8>],
    vendor_roots_der: &[Vec<u8>],
    now: UnixTime,
    chain_len_err: &'static str,
    allow_tpm_ek_eku: bool,
) -> Result<(), PkiError> {
    if cert_chain_der.is_empty() || cert_chain_der.len() > MAX_ATTEST_CHAIN_LEN {
        return Err(PkiError::Csr { what: chain_len_err });
    }
    for cert in cert_chain_der {
        if cert.is_empty() || cert.len() > MAX_ATTEST_CERT_BYTES {
            return Err(PkiError::Csr {
                what: "hardware attestation certificate is empty or oversized",
            });
        }
        let (tag, _, tail) = read_der_tlv(cert)?;
        if tag != 0x30 || !tail.is_empty() {
            return Err(PkiError::Csr {
                what: "hardware attestation certificate must be valid ASN.1 DER SEQUENCE",
            });
        }
    }
    if vendor_roots_der.is_empty() {
        return Err(PkiError::Csr {
            what: "hardware attestation requires explicit vendor trust anchors (fail-closed)",
        });
    }
    let Some((leaf_der, inter_slice)) = cert_chain_der.split_first() else {
        return Err(PkiError::Csr { what: chain_len_err });
    };
    let (leaf_is_ca, _) = extract_basic_constraints(leaf_der)?;
    if leaf_is_ca {
        return Err(PkiError::Csr {
            what: "hardware attestation leaf certificate must not have BasicConstraints cA=true",
        });
    }
    let anchor_ders: Vec<CertificateDer<'_>> = vendor_roots_der
        .iter()
        .map(|raw| CertificateDer::from(raw.as_slice()))
        .collect();
    let anchors: Vec<TrustAnchor<'_>> = anchor_ders
        .iter()
        .map(anchor_from_trusted_cert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_err| PkiError::Csr {
            what: "invalid hardware attestation vendor trust anchor",
        })?;
    let ee_der = CertificateDer::from(leaf_der.as_slice());
    let ee = EndEntityCert::try_from(&ee_der).map_err(|_err| PkiError::Csr {
        what: "hardware attestation leaf failed X.509 parsing",
    })?;
    let intermediates: Vec<CertificateDer<'_>> = inter_slice
        .iter()
        .map(|raw| CertificateDer::from(raw.as_slice()))
        .collect();
    let verify_with = |usage: KeyUsage| {
        ee.verify_for_usage(
            ATTESTATION_VENDOR_ALGS,
            &anchors,
            &intermediates,
            now,
            usage,
            None,
            None,
        )
    };
    let mut verified = verify_with(KeyUsage::client_auth());
    if verified.is_err() && allow_tpm_ek_eku {
        // Real TPM 2.0 EK certificates carry only `tcg-kp-EKCertificate` (`2.23.133.8.1`) in their
        // ExtendedKeyUsage, never `clientAuth`; accept exactly that purpose for TPM chains.
        verified = verify_with(KeyUsage::required(OID_TCG_KP_EK_CERTIFICATE));
    }
    verified.map(|_path| ()).map_err(|_err| PkiError::Csr {
        what: "hardware attestation chain failed cryptographic vendor root verification",
    })
}

fn verify_spki_bound_vendor_chain(
    cert_chain_der: &[Vec<u8>],
    vendor_roots_der: &[Vec<u8>],
    spki_der: &[u8],
    now: UnixTime,
    chain_len_err: &'static str,
) -> Result<(), PkiError> {
    verify_vendor_attestation_chain(cert_chain_der, vendor_roots_der, now, chain_len_err, false)?;
    let Some(leaf_der) = cert_chain_der.first() else {
        return Err(PkiError::Csr { what: chain_len_err });
    };
    let leaf_spki = extract_cert_spki(leaf_der)?;
    if leaf_spki != spki_der {
        return Err(PkiError::Csr {
            what: "hardware attestation leaf SPKI does not match CSR SPKI",
        });
    }
    Ok(())
}

fn verify_android_attestation_chain(
    cert_chain_der: &[Vec<u8>],
    android_roots_der: &[Vec<u8>],
    spki_der: &[u8],
    now: UnixTime,
) -> Result<VerifiedAttestation, PkiError> {
    verify_spki_bound_vendor_chain(
        cert_chain_der,
        android_roots_der,
        spki_der,
        now,
        "Android Key Attestation chain must contain 1..=8 DER certificates",
    )?;
    let Some(leaf_der) = cert_chain_der.first() else {
        return Err(PkiError::Csr {
            what: "Android Key Attestation chain is empty",
        });
    };
    let rot = parse_android_key_description(leaf_der)?;

    let mut hasher = Sha256::new();
    hasher.update(b"hopak/v2/attest/android");
    hasher.update(spki_der);
    for cert in cert_chain_der {
        hasher.update(cert);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(VerifiedAttestation {
        rot,
        level: AttestationLevel::HardwareAttested,
        digest: Some(digest),
    })
}

fn parse_android_key_description(leaf_der: &[u8]) -> Result<HardwareRot, PkiError> {
    let Some(ext_val) = find_cert_extension(leaf_der, OID_ANDROID_KEY_ATTESTATION)? else {
        return Err(PkiError::Csr {
            what: "Android Key Attestation leaf missing KeyDescription extension (1.3.6.1.4.1.11129.2.1.17)",
        });
    };
    let (seq_tag, body, tail) = read_der_tlv(ext_val)?;
    if seq_tag != 0x30 || !tail.is_empty() {
        return Err(PkiError::Csr {
            what: "Android KeyDescription extension is not a single SEQUENCE",
        });
    }
    // KeyDescription ::= SEQUENCE {
    //   attestationVersion       INTEGER,
    //   attestationSecurityLevel SecurityLevel (ENUMERATED),
    //   keymasterVersion         INTEGER,
    //   keymasterSecurityLevel   SecurityLevel (ENUMERATED),
    //   ...
    // }
    let (v1_tag, _, rest) = read_der_tlv(body)?;
    if v1_tag != 0x02 {
        return Err(PkiError::Csr {
            what: "Android KeyDescription attestationVersion is not INTEGER",
        });
    }
    let (att_lvl_tag, att_lvl_bytes, rest) = read_der_tlv(rest)?;
    let att_lvl = parse_android_security_level(att_lvl_tag, att_lvl_bytes)?;
    let (v2_tag, _, rest) = read_der_tlv(rest)?;
    if v2_tag != 0x02 {
        return Err(PkiError::Csr {
            what: "Android KeyDescription keymasterVersion is not INTEGER",
        });
    }
    let (km_lvl_tag, km_lvl_bytes, _rest) = read_der_tlv(rest)?;
    let km_lvl = parse_android_security_level(km_lvl_tag, km_lvl_bytes)?;

    match att_lvl.min(km_lvl) {
        2 => Ok(HardwareRot::StrongBox),
        1 => Ok(HardwareRot::AndroidTee),
        _ => Err(PkiError::Csr {
            what: "Android KeyDescription reports software-only security level (not TEE or StrongBox)",
        }),
    }
}

fn parse_android_security_level(tag: u8, bytes: &[u8]) -> Result<u8, PkiError> {
    // SecurityLevel is ASN.1 ENUMERATED (0x0A): 0 = Software, 1 = TrustedEnvironment, 2 = StrongBox.
    if tag != 0x0A {
        return Err(PkiError::Csr {
            what: "Android KeyDescription SecurityLevel is not ENUMERATED",
        });
    }
    let [level] = bytes else {
        return Err(PkiError::Csr {
            what: "Android KeyDescription SecurityLevel must be a single octet",
        });
    };
    if *level > 2 {
        return Err(PkiError::Csr {
            what: "unknown Android KeyDescription SecurityLevel",
        });
    }
    Ok(*level)
}

/// Detects the current host's OS family and kernel/OS version for SPV posture reporting.
pub fn detect_local_os_posture() -> OsPosture {
    let family = match std::env::consts::OS {
        "linux" => OsFamily::Linux,
        "ios" => OsFamily::Ios,
        "android" => OsFamily::Android,
        "macos" => OsFamily::MacOs,
        "windows" => OsFamily::Windows,
        _ => OsFamily::Other,
    };

    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            let trimmed = raw.trim();
            if let Ok(ver) = trimmed.parse::<OsVersion>() {
                return OsPosture::new(family, ver);
            }
        }
    }

    OsPosture::new(family, OsVersion::new(0, 0, 0))
}

/// A cryptographic signature produced by a Tier-2 operational leaf certificate (`cA=false`)
/// together with its full certificate chain `[leaf_der, issuing_ca_der, ...]`.
///
/// Used so control-plane authority operations (`CertRole::Authority`) and hub operations
/// (`CertRole::Hub`) are always bound to an attested 3-tier certificate chain anchored in an
/// embedded Root CA rather than a standalone unattested key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertBoundSignature {
    /// Signature algorithm of the operational leaf key.
    pub alg: PkiSigAlg,
    /// Ordered DER certificate chain (`[leaf_der, issuing_ca_der, ...]`).
    pub cert_chain_der: Vec<Vec<u8>>,
    /// Raw signature over `CERT_BOUND_SIG_DOMAIN || context || payload`.
    pub signature: Vec<u8>,
}

/// Signs `payload` under domain `context` using an operational Tier-2 leaf `leaf_key` and its
/// verified chain `[leaf_der, issuing_ca_der, ...]`.
pub fn sign_with_operational_leaf(
    leaf_key: &PkiKeyPair,
    cert_chain_der: Vec<Vec<u8>>,
    context: &[u8],
    payload: &[u8],
) -> Result<CertBoundSignature, PkiError> {
    let Some(leaf_der) = cert_chain_der.first() else {
        return Err(PkiError::InvalidInput {
            message: "certificate chain must contain at least [leaf, issuing_ca]".to_owned(),
        });
    };
    let leaf_spki = extract_cert_spki(leaf_der)?;
    if leaf_spki != leaf_key.spki_der() {
        return Err(PkiError::Certificate {
            what: "operational leaf certificate SPKI does not match signing private key",
        });
    }
    let signing_input = build_cert_bound_signing_input(context, payload);
    let signature = leaf_key.sign(&signing_input)?;
    Ok(CertBoundSignature {
        alg: leaf_key.alg(),
        cert_chain_der,
        signature,
    })
}

/// Verifies a [`CertBoundSignature`] end-to-end against `trust_store`, `crl_ders`, required
/// `expected_role` (`CertRole::Authority`, `CertRole::Hub`, etc.), `posture_policy`, and `now`,
/// returning the verified [`LeafClaims`] of the signer.
///
/// Enforces:
/// 1. Full 3-tier X.509 chain validation (`Root -> Issuing CA -> Leaf`, `cA=false`, `<= 360d`).
/// 2. Multi-tier RFC 5280 CRL verification (`RevocationCheckDepth::Chain`).
/// 3. Required operational role (`expected_role`), optional `expected_mesh`, and `posture_policy`.
/// 4. Cryptographic signature verification against the verified leaf certificate's SPKI.
#[expect(
    clippy::too_many_arguments,
    reason = "complete stateless verification seam covering trust store, CRLs, role, mesh, SPV policy, payload, and explicit clock"
)]
pub fn verify_cert_bound_signature(
    bound: &CertBoundSignature,
    trust_store: &TrustStore,
    crl_ders: &[Vec<u8>],
    expected_role: CertRole,
    expected_mesh: Option<MeshId>,
    posture_policy: &PosturePolicy,
    context: &[u8],
    payload: &[u8],
    now: UnixTime,
) -> Result<LeafClaims, PkiError> {
    let Some((leaf_der, inter_slice)) = bound.cert_chain_der.split_first() else {
        return Err(PkiError::Certificate {
            what: "CertBoundSignature chain is empty",
        });
    };
    let ee = CertificateDer::from(leaf_der.as_slice());
    let intermediates: Vec<CertificateDer<'_>> = inter_slice
        .iter()
        .map(|raw| CertificateDer::from(raw.as_slice()))
        .collect();

    let mut effective_policy = posture_policy.clone();
    effective_policy.required_roles.insert(expected_role);

    let claims = trust_store.verify_chain_with_claims(
        &ee,
        &intermediates,
        crl_ders,
        LeafUsage::ClientAuth,
        None,
        expected_mesh,
        &effective_policy,
        now,
    )?;

    let signing_input = build_cert_bound_signing_input(context, payload);
    verify_raw_spki_signature(&claims.spki_der, bound.alg, &signing_input, &bound.signature).map_err(
        |_err| PkiError::Crypto {
            what: "certificate-bound operational signature verification failed",
        },
    )?;

    Ok(claims)
}

fn verify_raw_spki_signature(
    spki_der: &[u8],
    alg: PkiSigAlg,
    message: &[u8],
    signature: &[u8],
) -> Result<(), PkiError> {
    let (spki_tag, spki_body, spki_tail) = read_der_tlv(spki_der)?;
    if spki_tag != 0x30 || !spki_tail.is_empty() {
        return Err(PkiError::Certificate {
            what: "SPKI must be a single SEQUENCE",
        });
    }
    let (alg_tag, spki_alg_body, after_alg) = read_der_tlv(spki_body)?;
    if alg_tag != 0x30 {
        return Err(PkiError::Certificate {
            what: "SPKI AlgorithmIdentifier must be SEQUENCE",
        });
    }
    let (pk_tag, pk_bits, pk_tail) = read_der_tlv(after_alg)?;
    if pk_tag != 0x03 || !pk_tail.is_empty() {
        return Err(PkiError::Certificate {
            what: "SPKI public key must be BIT STRING",
        });
    }
    let (&unused, pubkey_raw) = pk_bits.split_first().ok_or(PkiError::Certificate {
        what: "SPKI BIT STRING is empty",
    })?;
    if unused != 0 {
        return Err(PkiError::Certificate {
            what: "SPKI BIT STRING must have 0 unused bits",
        });
    }
    let sig_alg_seq = alg.signature_alg_id_der();
    let (_, sig_alg_body, _) = read_der_tlv(&sig_alg_seq)?;
    verify_spki_signature(spki_alg_body, sig_alg_body, pubkey_raw, message, signature)
}

fn build_cert_bound_signing_input(context: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CERT_BOUND_SIG_DOMAIN.len() + 8 + context.len() + payload.len());
    out.extend_from_slice(CERT_BOUND_SIG_DOMAIN);
    let ctx_len = u32::try_from(context.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&ctx_len.to_be_bytes());
    out.extend_from_slice(context);
    out.extend_from_slice(payload);
    out
}

fn compute_attestation_binding(kind: &[u8], spki_der: &[u8], aux: &[u8], digest_in: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"hopak/v2/attest/");
    hasher.update(kind);
    hasher.update(spki_der);
    hasher.update(aux);
    hasher.update(digest_in);
    hasher.finalize().into()
}

fn validate_claim_token(label: &'static str, token: &str) -> Result<(), PkiError> {
    if token.is_empty()
        || token.len() > 64
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(PkiError::InvalidInput {
            message: format!("invalid certificate claim {label}"),
        });
    }
    Ok(())
}

fn encode_hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if let (Some(&hi), Some(&lo)) = (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 0x0F))) {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() || pairs.len() != 32 {
        return None;
    }
    let mut out = [0_u8; 32];
    for (dst, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
