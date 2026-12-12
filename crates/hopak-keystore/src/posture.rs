//! Host Hardware Root of Trust (`RoT`) detection, local Security Posture Verification (SPV)
//! reporting, and certificate-bound Tier-2 authority signing (`DESIGN.md` sections 3.6 and 10.4).

use hopak_pki::{
    CertBoundSignature, LeafClaims, PkiKeyPair, TrustStore, detect_local_os_posture,
    sign_with_operational_leaf, verify_cert_bound_signature,
};
use hopak_proto::{AttestationLevel, CertRole, HardwareRot, MeshId, PosturePolicy, SecurityPosture};
use rustls_pki_types::UnixTime;

use crate::error::KeystoreError;
use crate::tpm_hardware_available;

/// Probes whether this host exposes a TPM 2.0 resource manager (`/dev/tpmrm0` or `TPM2TOOLS_TCTI`).
///
/// Host hardware capability is **not** key custody: a key held in RAM or a disk file (such as
/// `quic.key`) remains [`HardwareRot::Software`] + [`AttestationLevel::SelfReported`] even when
/// this function returns `true`. Only keys generated inside the TPM and cryptographically attested
/// to an `IssuingCa` may carry [`HardwareRot::Tpm2`].
pub fn detect_host_tpm_capability() -> bool {
    tpm_hardware_available()
}

/// Returns the honest key-custody Root of Trust (`RoT`) and SPV attestation level for an
/// unattested software/filesystem key (`(HardwareRot::Software, AttestationLevel::SelfReported)`).
///
/// Never upgrades to [`HardwareRot::Tpm2`] or [`AttestationLevel::MeasuredBoot`] merely because
/// `/dev/tpmrm0` exists on the host—use [`detect_host_tpm_capability`] to probe host TPM presence,
/// and prove TPM custody cryptographically via `hopak_pki::verify_key_attestation_with_anchors`.
pub const fn detect_local_hardware_rot() -> (HardwareRot, AttestationLevel) {
    (HardwareRot::Software, AttestationLevel::SelfReported)
}

/// Builds an honest [`SecurityPosture`] snapshot for an operational key stored in RAM or
/// filesystem storage (such as `quic.key`) at `posture_epoch`.
///
/// Always reports [`HardwareRot::Software`] and [`AttestationLevel::SelfReported`] so unattested
/// software keys never falsely claim TPM 2.0 custody or measured boot.
pub fn detect_local_software_key_posture(posture_epoch: u64) -> SecurityPosture {
    let os = detect_local_os_posture();
    let (rot, attestation) = detect_local_hardware_rot();
    SecurityPosture::new(os, rot, attestation, posture_epoch.max(1))
}

/// Builds a [`SecurityPosture`] snapshot describing this host's live OS family/version and honest
/// software key custody at `posture_epoch`.
///
/// Delegates to [`detect_local_software_key_posture`] so callers using plaintext RAM/disk keys
/// never report [`HardwareRot::Tpm2`] or [`AttestationLevel::MeasuredBoot`].
pub fn detect_local_security_posture(posture_epoch: u64) -> SecurityPosture {
    detect_local_software_key_posture(posture_epoch)
}

/// Control-plane authority signer bound strictly to a Tier-2 operational leaf certificate
/// (`CertRole::Authority`) chained through a Tier-1 Issuing CA to an embedded Root CA.
///
/// Unlike standalone unattested authority keys, every signature produced by
/// [`CertBoundAuthoritySigner`] carries its full certificate chain `[authority_leaf, issuing_ca]`
/// and is verifiable against `TrustStore` + CRLs + SPV [`PosturePolicy`].
#[derive(Debug)]
pub struct CertBoundAuthoritySigner {
    key_pair: PkiKeyPair,
    cert_chain_der: Vec<Vec<u8>>,
    claims: LeafClaims,
}

impl CertBoundAuthoritySigner {
    /// Constructs a [`CertBoundAuthoritySigner`], verifying at load time that `cert_chain_der`
    /// chains cleanly under `trust_store` (3-tier `Root -> Issuing CA -> Leaf`), passes `crl_ders`,
    /// carries [`CertRole::Authority`], matches `expected_mesh` (when `Some`), satisfies
    /// `posture_policy`, and matches `key_pair`'s SPKI.
    pub fn new_verified(
        key_pair: PkiKeyPair,
        cert_chain_der: Vec<Vec<u8>>,
        trust_store: &TrustStore,
        crl_ders: &[Vec<u8>],
        expected_mesh: Option<MeshId>,
        posture_policy: &PosturePolicy,
        now: UnixTime,
    ) -> Result<Self, KeystoreError> {
        let probe = sign_with_operational_leaf(&key_pair, cert_chain_der.clone(), b"init", b"probe")
            .map_err(|_err| KeystoreError::CryptoPrimitive {
                what: "signing authority leaf self-check probe",
            })?;
        let claims = verify_cert_bound_signature(
            &probe,
            trust_store,
            crl_ders,
            CertRole::Authority,
            expected_mesh,
            posture_policy,
            b"init",
            b"probe",
            now,
        )
        .map_err(|_err| KeystoreError::CryptoPrimitive {
            what: "verifying 3-tier Authority operational leaf chain",
        })?;
        Ok(Self {
            key_pair,
            cert_chain_der,
            claims,
        })
    }

    /// Returns the verified [`LeafClaims`] stamped into this authority leaf certificate.
    pub const fn claims(&self) -> &LeafClaims {
        &self.claims
    }

    /// Returns the ordered DER certificate chain (`[authority_leaf, control_issuing_ca, ...]`).
    pub fn cert_chain_der(&self) -> &[Vec<u8>] {
        &self.cert_chain_der
    }

    /// Signs a domain-separated control-plane payload (`context`, e.g. `b"roster"` or `b"policy"`)
    /// with the authority operational leaf certificate and returns a [`CertBoundSignature`].
    pub fn sign_object(&self, context: &[u8], payload: &[u8]) -> Result<CertBoundSignature, KeystoreError> {
        sign_with_operational_leaf(&self.key_pair, self.cert_chain_der.clone(), context, payload).map_err(
            |_err| KeystoreError::CryptoPrimitive {
                what: "signing object with Authority operational leaf",
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use hopak_pki::{
        CERT_ROTATION_SECS, DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS, DEFAULT_ROOT_CA_LIFETIME_SECS, LeafUsage,
        NameConstraintsSpec, PkiSigAlg, RootCa, SubjectAltName, TrustPolicy, mesh_dns_zone,
    };
    use hopak_proto::{OsFamily, OsPosture, OsVersion};

    use super::*;

    const NOW: u64 = 1_796_947_200;

    #[test]
    fn cert_bound_authority_signer_verifies_three_tier_chain_and_signs_roster() {
        let mesh = MeshId::from_bytes([0x44; 32]);
        let root = RootCa::new_root(
            PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("root"),
            "Test Embedded Root G1",
            NOW - 3600,
            DEFAULT_ROOT_CA_LIFETIME_SECS,
        )
        .expect("root ca");
        let issuing = root
            .issue_issuing_ca(
                PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("issuing"),
                "Control Issuing CA",
                Some(&NameConstraintsSpec::for_mesh(mesh, Vec::new())),
                NOW - 600,
                DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
            )
            .expect("issuing ca");
        let store = TrustStore::from_policy(&TrustPolicy::Explicit {
            roots_der: vec![root.cert_der().to_vec()],
        })
        .expect("store");

        let auth_key = PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("auth key");
        let dns = format!("auth.{}", mesh_dns_zone(mesh));
        let auth_leaf = issuing
            .issue_operational_leaf(
                auth_key.spki_der(),
                "authority-leaf",
                &[SubjectAltName::Dns(dns)],
                &LeafClaims::new()
                    .with_mesh_id(mesh)
                    .with_role(CertRole::Authority)
                    .with_posture(
                        SecurityPosture::new(
                            OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 4)),
                            HardwareRot::Tpm2,
                            AttestationLevel::MeasuredBoot,
                            1,
                        )
                        .with_attestation_digest([0xAB; 32]),
                    ),
                LeafUsage::ClientAuth,
                NOW - 60,
                CERT_ROTATION_SECS,
            )
            .expect("auth leaf");

        let signer = CertBoundAuthoritySigner::new_verified(
            auth_key,
            vec![auth_leaf, issuing.cert_der().to_vec()],
            &store,
            &[],
            Some(mesh),
            &PosturePolicy::strict_hardware_attested(),
            UnixTime::since_unix_epoch(Duration::from_secs(NOW)),
        )
        .expect("verified authority signer");

        let sig = signer.sign_object(b"roster", b"serial=99").expect("sign roster");
        let verified = verify_cert_bound_signature(
            &sig,
            &store,
            &[],
            CertRole::Authority,
            Some(mesh),
            &PosturePolicy::strict_hardware_attested(),
            b"roster",
            b"serial=99",
            UnixTime::since_unix_epoch(Duration::from_secs(NOW)),
        )
        .expect("verify roster sig");
        assert!(verified.roles.contains(&CertRole::Authority));

        let local = detect_local_security_posture(1);
        assert_eq!(local.posture_epoch, 1);
        assert_eq!(local.rot, HardwareRot::Software);
        assert_eq!(local.attestation, AttestationLevel::SelfReported);

        let sw = detect_local_software_key_posture(7);
        assert_eq!(sw.posture_epoch, 7);
        assert_eq!(sw.rot, HardwareRot::Software);
        assert_eq!(sw.attestation, AttestationLevel::SelfReported);
        let _host_tpm_present: bool = detect_host_tpm_capability();
    }
}
