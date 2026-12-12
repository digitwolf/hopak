//! Automatic Tier-2 leaf certificate re-issuance, permission-change rotation, and CRL publication
//! driven by an [`IssuingCa`] (`DESIGN.md` sections 3.6 and 10.4).
//!
//! Whenever a hub, mobile spoke, authority, or admin client changes roles, tags, permissions, or
//! reported security posture—or reaches the 90-day soft rotation threshold—[`CertRotationRegistry`]
//! atomically:
//! 1. Revokes the superseded certificate serial with RFC 5280 `CRLReason::Superseded` (`4`).
//! 2. Increments the subject's monotonic `posture_epoch`.
//! 3. Re-issues a replacement Tier-2 leaf certificate over the subject's existing attested SPKI
//!    (the device's private key never leaves its hardware `RoT`).
//! 4. Publishes a freshly signed RFC 5280 v2 CRL with incremented `cRLNumber`.

use std::collections::{BTreeMap, BTreeSet};

use hopak_proto::{CertRole, SecurityPosture};

use crate::ca::{CERT_ROTATION_SECS, IssuingCa, LeafUsage, RevokedSerialEntry, SignedCrl, cert_sha256_hex};
use crate::claims::LeafClaims;
use crate::csr::SubjectAltName;
use crate::der::extract_cert_serial;
use crate::error::PkiError;

/// RFC 5280 §5.3.1 `CRLReason::Superseded` (`4`), used when a leaf is rotated for permission,
/// role, posture, or periodic renewal.
pub const CRL_REASON_SUPERSEDED: u8 = 4;

/// Default CRL `nextUpdate` validity span emitted by [`CertRotationRegistry`] (7 days).
pub const DEFAULT_ROTATION_CRL_VALIDITY_SECS: u64 = 7 * 86_400;

/// Active tracked enrollment record for one subject managed by [`CertRotationRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedLeafRecord {
    /// Stable logical subject identifier (e.g. node ID, peer fingerprint, or admin cert ID).
    pub subject_id: String,
    /// Subject Common Name (`CN`) stamped onto issued leaves.
    pub common_name: String,
    /// Verified DER-encoded `SubjectPublicKeyInfo` kept across permission-change rotations.
    pub spki_der: Vec<u8>,
    /// Non-claim SANs (DNS / IP) required alongside the `urn:hopak:*` claim URI SANs.
    pub transport_sans: Vec<SubjectAltName>,
    /// Extended Key Usage profile for this subject's operational leaves.
    pub usage: LeafUsage,
    /// Current authoritative `AuthN`, `AuthZ`, and SPV claims stamped on the active leaf.
    pub claims: LeafClaims,
    /// Positive big-endian serial bytes of the currently active leaf certificate.
    pub active_serial: Vec<u8>,
    /// DER-encoded currently active leaf certificate.
    pub active_cert_der: Vec<u8>,
    /// Uppercase SHA-256 hex fingerprint of `active_cert_der`.
    pub active_fingerprint: String,
    /// Unix timestamp (seconds) when `active_cert_der` was issued.
    pub issued_at: u64,
    /// Unix timestamp (seconds) when `active_cert_der` expires.
    pub expires_at: u64,
}

/// Atomic output of one automatic leaf re-issuance & rotation event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationOutcome {
    /// Logical subject whose operational leaf rotated.
    pub subject_id: String,
    /// Previously active serial that has now been added to the Issuing CA CRL (`Superseded`).
    pub revoked_serial: Vec<u8>,
    /// Freshly minted replacement serial.
    pub new_serial: Vec<u8>,
    /// DER-encoded replacement Tier-2 operational leaf certificate.
    pub new_cert_der: Vec<u8>,
    /// Uppercase SHA-256 hex fingerprint of `new_cert_der`.
    pub new_fingerprint: String,
    /// New monotonic `posture_epoch` stamped into the replacement leaf.
    pub new_epoch: u64,
    /// Freshly signed RFC 5280 v2 Issuing CA CRL immediately invalidating `revoked_serial`.
    pub updated_crl: SignedCrl,
}

/// Deterministic, sans-clock rotation registry tracking active Tier-2 operational leaves issued by
/// a single [`IssuingCa`] and automatically revoking + re-issuing on permission/posture change.
#[derive(Debug, Clone, Default)]
pub struct CertRotationRegistry {
    subjects: BTreeMap<String, IssuedLeafRecord>,
    revoked: Vec<RevokedSerialEntry>,
    crl_number: u64,
}

impl CertRotationRegistry {
    /// Creates an empty [`CertRotationRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the currently active [`IssuedLeafRecord`] for `subject_id`, if enrolled.
    pub fn get(&self, subject_id: &str) -> Option<&IssuedLeafRecord> {
        self.subjects.get(subject_id)
    }

    /// Returns all currently enrolled subjects in deterministic key order.
    pub fn subjects(&self) -> &BTreeMap<String, IssuedLeafRecord> {
        &self.subjects
    }

    /// Returns all revoked serial entries recorded so far.
    pub fn revoked_entries(&self) -> &[RevokedSerialEntry] {
        &self.revoked
    }

    /// Returns the last published `cRLNumber` (`0` before the first CRL is issued).
    pub const fn crl_number(&self) -> u64 {
        self.crl_number
    }

    /// Enrolls `subject_id`, mints its initial Tier-2 leaf via `issuing_ca`, and records its
    /// verified SPKI so future permission or posture changes rotate automatically without
    /// touching the device's private key.
    #[expect(
        clippy::too_many_arguments,
        reason = "enrollment explicitly binds subject ID, SPKI, CN, transport SANs, claims, EKU, clock, and lifetime"
    )]
    pub fn enroll(
        &mut self,
        issuing_ca: &IssuingCa,
        subject_id: impl Into<String>,
        common_name: impl Into<String>,
        spki_der: Vec<u8>,
        transport_sans: Vec<SubjectAltName>,
        claims: LeafClaims,
        usage: LeafUsage,
        now_unix: u64,
        lifetime_secs: u64,
    ) -> Result<IssuedLeafRecord, PkiError> {
        let subject_id = subject_id.into();
        let common_name = common_name.into();
        let cert_der = issuing_ca.issue_operational_leaf(
            &spki_der,
            &common_name,
            &transport_sans,
            &claims,
            usage,
            now_unix,
            lifetime_secs,
        )?;
        let active_serial = extract_cert_serial(&cert_der)?;
        let active_fingerprint = cert_sha256_hex(&cert_der);
        let expires_at = now_unix.checked_add(lifetime_secs).ok_or(PkiError::Certificate {
            what: "leaf expiry timestamp overflow",
        })?;
        let record = IssuedLeafRecord {
            subject_id: subject_id.clone(),
            common_name,
            spki_der,
            transport_sans,
            usage,
            claims,
            active_serial,
            active_cert_der: cert_der,
            active_fingerprint,
            issued_at: now_unix,
            expires_at,
        };
        self.subjects.insert(subject_id, record.clone());
        Ok(record)
    }

    /// Automatically revokes `subject_id`'s current leaf (`CRLReason::Superseded`), increments its
    /// `posture_epoch`, re-issues a replacement Tier-2 leaf with updated roles/tags/permissions/
    /// posture over the same attested SPKI, and signs a fresh RFC 5280 v2 CRL immediately.
    #[expect(
        clippy::too_many_arguments,
        reason = "atomic permission/posture update needs explicit issuer, new AuthZ/SPV fields, clock, and validity windows"
    )]
    pub fn rotate_on_permission_change(
        &mut self,
        issuing_ca: &IssuingCa,
        subject_id: &str,
        new_roles: Option<BTreeSet<CertRole>>,
        new_tags: Option<BTreeSet<String>>,
        new_perms: Option<BTreeSet<String>>,
        new_posture: Option<SecurityPosture>,
        now_unix: u64,
        lifetime_secs: u64,
        crl_validity_secs: u64,
    ) -> Result<RotationOutcome, PkiError> {
        let existing = self
            .subjects
            .get(subject_id)
            .ok_or_else(|| PkiError::InvalidInput {
                message: format!("unknown enrolled subject `{subject_id}`"),
            })?;

        let mut next_claims = existing.claims.clone();
        if let Some(roles) = new_roles {
            next_claims.roles = roles;
        }
        if let Some(tags) = new_tags {
            next_claims.tags = tags;
        }
        if let Some(perms) = new_perms {
            next_claims.perms = perms;
        }
        let prev_epoch = existing
            .claims
            .posture
            .as_ref()
            .map(|p| p.posture_epoch)
            .unwrap_or(0);
        let next_epoch = prev_epoch.saturating_add(1);
        if let Some(mut posture) = new_posture {
            posture.posture_epoch = next_epoch.max(posture.posture_epoch);
            next_claims.posture = Some(posture);
        } else if let Some(posture) = next_claims.posture.as_mut() {
            posture.posture_epoch = next_epoch;
        }

        self.perform_rotation(
            issuing_ca,
            subject_id,
            next_claims,
            now_unix,
            lifetime_secs,
            crl_validity_secs,
        )
    }

    /// Rotates every enrolled subject whose active leaf has reached or passed `rotation_age_secs`
    /// (typically [`CERT_ROTATION_SECS`] = 90 days) or expires within `renew_before_expiry_secs`,
    /// revoking each superseded serial and emitting an updated CRL.
    pub fn rotate_due_leaves(
        &mut self,
        issuing_ca: &IssuingCa,
        now_unix: u64,
        rotation_age_secs: u64,
        renew_before_expiry_secs: u64,
        lifetime_secs: u64,
        crl_validity_secs: u64,
    ) -> Result<Vec<RotationOutcome>, PkiError> {
        let due_ids: Vec<String> = self
            .subjects
            .values()
            .filter(|rec| {
                let age = now_unix.saturating_sub(rec.issued_at);
                let remaining = rec.expires_at.saturating_sub(now_unix);
                age >= rotation_age_secs || remaining <= renew_before_expiry_secs
            })
            .map(|rec| rec.subject_id.clone())
            .collect();

        let mut outcomes = Vec::with_capacity(due_ids.len());
        for id in due_ids {
            let outcome = self.rotate_on_permission_change(
                issuing_ca,
                &id,
                None,
                None,
                None,
                None,
                now_unix,
                lifetime_secs,
                crl_validity_secs,
            )?;
            outcomes.push(outcome);
        }
        Ok(outcomes)
    }

    /// Signs a fresh CRL covering all currently revoked serials at `now_unix`.
    pub fn sign_current_crl(
        &mut self,
        issuing_ca: &IssuingCa,
        now_unix: u64,
        crl_validity_secs: u64,
    ) -> Result<SignedCrl, PkiError> {
        self.crl_number = self.crl_number.saturating_add(1);
        let next_update = now_unix
            .checked_add(crl_validity_secs)
            .ok_or(PkiError::Certificate {
                what: "CRL nextUpdate timestamp overflow",
            })?;
        issuing_ca.issue_crl(self.crl_number, now_unix, next_update, &self.revoked)
    }

    /// Convenience wrapper using Hopak's standard 90-day rotation threshold and 7-day CRL validity.
    pub fn rotate_due_default(
        &mut self,
        issuing_ca: &IssuingCa,
        now_unix: u64,
    ) -> Result<Vec<RotationOutcome>, PkiError> {
        const RENEW_BEFORE_EXPIRY_SECS: u64 = 14 * 86_400;
        self.rotate_due_leaves(
            issuing_ca,
            now_unix,
            CERT_ROTATION_SECS,
            RENEW_BEFORE_EXPIRY_SECS,
            CERT_ROTATION_SECS,
            DEFAULT_ROTATION_CRL_VALIDITY_SECS,
        )
    }

    fn perform_rotation(
        &mut self,
        issuing_ca: &IssuingCa,
        subject_id: &str,
        next_claims: LeafClaims,
        now_unix: u64,
        lifetime_secs: u64,
        crl_validity_secs: u64,
    ) -> Result<RotationOutcome, PkiError> {
        let (common_name, spki_der, transport_sans, usage, revoked_serial) = {
            let rec = self
                .subjects
                .get(subject_id)
                .ok_or_else(|| PkiError::InvalidInput {
                    message: format!("unknown enrolled subject `{subject_id}`"),
                })?;
            (
                rec.common_name.clone(),
                rec.spki_der.clone(),
                rec.transport_sans.clone(),
                rec.usage,
                rec.active_serial.clone(),
            )
        };

        let new_cert_der = issuing_ca.issue_operational_leaf(
            &spki_der,
            &common_name,
            &transport_sans,
            &next_claims,
            usage,
            now_unix,
            lifetime_secs,
        )?;
        let new_serial = extract_cert_serial(&new_cert_der)?;
        let new_fingerprint = cert_sha256_hex(&new_cert_der);
        let expires_at = now_unix.checked_add(lifetime_secs).ok_or(PkiError::Certificate {
            what: "rotated leaf expiry timestamp overflow",
        })?;

        self.revoked.push(RevokedSerialEntry {
            serial: revoked_serial.clone(),
            revoked_at: now_unix,
            reason: Some(CRL_REASON_SUPERSEDED),
        });
        let updated_crl = self.sign_current_crl(issuing_ca, now_unix, crl_validity_secs)?;

        let new_epoch = next_claims.posture.as_ref().map(|p| p.posture_epoch).unwrap_or(1);

        if let Some(rec) = self.subjects.get_mut(subject_id) {
            rec.claims = next_claims;
            rec.active_serial.clone_from(&new_serial);
            rec.active_cert_der.clone_from(&new_cert_der);
            rec.active_fingerprint.clone_from(&new_fingerprint);
            rec.issued_at = now_unix;
            rec.expires_at = expires_at;
        }

        Ok(RotationOutcome {
            subject_id: subject_id.to_owned(),
            revoked_serial,
            new_serial,
            new_cert_der,
            new_fingerprint,
            new_epoch,
            updated_crl,
        })
    }
}
