//! Multi-root X.509 v3 PKI, Intermediate Issuing CAs with critical `NameConstraints`, PKCS#10
//! Certificate Signing Requests (`CSR`), and RFC 5280 X.509 v2 CRLs (`DESIGN.md` sections 3.6 and
//! 10.4).
//!
//! # Architecture & Guarantees
//!
//! - **Hardcoded Multi-Root Trust Store ([`OFFICIAL_ROOT_CAS`], [`TrustStore`]):** Embeds two
//!   independent post-quantum `ML-DSA-87` Root CAs (`G1` primary + `G2` backup) and one classical
//!   `ECDSA P-521 + SHA-512` Root CA (`E1`), with an explicit guarded opt-in seam
//!   ([`TrustPolicy::OfficialPlusCustom`] / [`TrustPolicy::CustomOnly`]) for sovereign deployments.
//! - **Three-Tier Issuance (`Root -> Intermediate -> Leaf`):** Offline Root CAs sign `pathLen = 0`
//!   Intermediate Issuing CAs—optionally locked to a single mesh via critical `dNSName` and
//!   `iPAddress` `NameConstraints` ([`NameConstraintsSpec::for_mesh`])—and Intermediate CAs sign
//!   short-lived (`<= 360d`) end-entity leaves.
//! - **CSR-Only Client Issuance ([`build_csr`], [`VerifiedCsr`]):** Private keys stay on the
//!   originating device; the CA verifies the PKCS#10 self-signature (Proof of Possession) before
//!   minting any leaf certificate.
//! - **Safe, Panic-Free Rust:** `#![forbid(unsafe_code)]`, zero production panics, and `hpkseal`
//!   Argon2id protection for persisted CA keys ([`PkiKeyPair::seal`]).
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "unit tests may panic to pinpoint assertion failures"
    )
)]

pub mod alg;
pub mod ca;
pub mod claims;
pub mod csr;
pub mod der;
pub mod error;
pub mod roots;
pub mod rotation;

pub use alg::{
    PKI_SEED_LEN, PkiKeyPair, PkiSigAlg, UNCOMPRESSED_P521_PUB_LEN, WEBPKI_COMPAT_ALGS, WEBPKI_PKI_ALGS,
    compute_ski_from_spki, encode_p521_spki, encode_spki_from_alg_id,
};
pub use ca::{
    CERT_MAX_LIFETIME_SECS, CERT_ROTATION_SECS, CaSigner, DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
    DEFAULT_ROOT_CA_LIFETIME_SECS, IpSubtree, IssuingCa, LeafUsage, MESH_DNS_ZONE_SUFFIX,
    MIN_CERT_LIFETIME_SECS, NameConstraintsSpec, RevokedSerialEntry, RootCa, SignedCrl, cert_sha256_hex,
    mesh_dns_zone, peer_mesh_dns_name,
};
pub use claims::{
    AttestationTrustAnchors, CLAIM_ADMIN_PREFIX, CLAIM_ATTEST_PREFIX, CLAIM_EPOCH_PREFIX, CLAIM_MESH_PREFIX,
    CLAIM_NODE_PREFIX, CLAIM_OS_PREFIX, CLAIM_PEER_PREFIX, CLAIM_PERMS_PREFIX, CLAIM_ROLE_PREFIX,
    CLAIM_ROT_PREFIX, CLAIM_SPV_PREFIX, CLAIM_TAG_PREFIX, CertBoundSignature, KeyAttestationEvidence,
    LeafClaims, OID_ANDROID_KEY_ATTESTATION, VerifiedAttestation, detect_local_os_posture,
    extract_leaf_claims, sign_with_operational_leaf, tpm2_attestation_signing_input,
    verify_cert_bound_signature, verify_key_attestation, verify_key_attestation_with_anchors,
};
pub use csr::{MAX_CSR_DER_BYTES, SignedCsr, SubjectAltName, VerifiedCsr, build_csr};
pub use der::{
    MAX_CERT_SERIAL_LEN, decode_pem_blocks, decode_pem_cert_chain_or_der, decode_pem_or_der, encode_pem,
    encode_validity_window, encode_x509_time, extract_basic_constraints, extract_cert_san_uris,
    extract_cert_serial, extract_cert_spki, extract_cert_validity, has_critical_name_constraints,
    read_der_tlv, verify_cert_validity_window,
};
pub use error::{CertValidityError, ChainVerifyError, PkiError};
pub use hopak_proto::{
    AttestationLevel, CertRole, HardwareRot, OsFamily, OsPosture, OsVersion, PosturePolicy, PostureViolation,
    SecurityPosture,
};
pub use roots::{
    DEFAULT_CUSTOM_ROOTS_DIR, HOPAK_ROOT_E1_P521_DER, HOPAK_ROOT_G1_MLDSA87_DER, HOPAK_ROOT_G2_MLDSA87_DER,
    OFFICIAL_ROOT_CAS, OfficialRootInfo, TrustPolicy, TrustStore, load_guarded_custom_roots,
};
pub use rotation::{
    CRL_REASON_SUPERSEDED, CertRotationRegistry, DEFAULT_ROTATION_CRL_VALIDITY_SECS, IssuedLeafRecord,
    RotationOutcome,
};
