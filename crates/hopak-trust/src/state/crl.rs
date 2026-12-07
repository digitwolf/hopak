//! Mesh Certificate/Key Revocation List (CRL) acceptance and lookup rules (DESIGN.md section 3.6).
//!
//! - **Signer.** A CRL is signed by any authority listed in the roster in force. Verification happens before
//!   the payload is decoded. A revoked non-rank-0 authority cannot sign new live CRLs.
//! - **Step bound & rank override.** In live mode, a successor CRL may advance by at most
//!   [`CrlNumber::MAX_STEP`], preventing a compromised rank-1 key from saturating `u64::MAX`. A strictly
//!   higher-ranked authority (e.g. rank 0 overriding rank 1) may replace the held CRL even at an equal or
//!   lower `crl_number`, resetting the sequence floor.
//! - **Deterministic tie-breaking.** At equal rank and equal `crl_number` with different payloads, the CRL
//!   with the lexicographically smaller SHA-256 payload digest wins regardless of arrival order, raising
//!   [`Alarm::CrlConflict`](crate::Alarm::CrlConflict) either on [`CrlChange::alarm`] (when replacing a
//!   higher-hash CRL) or via [`CrlRejection::NumberConflict`] (when refused against a lower-hash CRL).
//! - **Enforcement.** Once applied, the active CRL immediately affects [`TrustState::peer_standing`],
//!   [`TrustState::spoke_standing`], [`TrustState::admit_spoke`], [`TrustState::open_invites`],
//!   [`TrustState::verify_redemption`], [`TrustState::verify_enrolment`], non-rank-0 rosters, and new
//!   records submitted via [`TrustState::apply_record`].

use std::cmp::Ordering;

use hopak_proto::{CrlNumber, KeyId, RevocationList, WgPublicKey};

use super::{Mode, TrustState};
use crate::error::CrlRejection;
use crate::hash;
use crate::outcome::{Alarm, Applied, CrlChange, CrlOutcome};
use crate::signed::{Signed, Verified};

impl TrustState {
    /// Applies an authority-signed mesh CRL that arrived.
    ///
    /// The signer is looked up in [`Self::authorities`] and verified before the payload is decoded. A CRL
    /// with a higher `crl_number` within [`CrlNumber::MAX_STEP`] (or signed by a strictly higher-ranked
    /// authority) replaces the one held.
    ///
    /// # Errors
    ///
    /// Returns [`CrlRejection`], leaving the state unchanged.
    pub fn apply_crl(&mut self, crl: Signed<RevocationList>) -> CrlOutcome {
        self.apply_crl_in(crl, Mode::Live)
    }

    /// [`Self::apply_crl`], in a mode. In [`Mode::Rebuild`] the [`CrlNumber::MAX_STEP`] bound is bypassed
    /// because [`TrustState::save`] stores only the latest CRL rather than intermediate bridge CRLs.
    pub(super) fn apply_crl_in(&mut self, crl: Signed<RevocationList>, mode: Mode) -> CrlOutcome {
        let Some(head) = self.head.as_ref() else {
            return Err(CrlRejection::NoRoster);
        };
        let key_id = crl.key_id();
        let (rank, key) = head
            .view
            .authorities
            .iter()
            .cloned()
            .enumerate()
            .find(|(_, authority)| authority.key_id() == key_id)
            .ok_or(CrlRejection::UnknownSigner { key_id })?;
        // A non-rank-0 authority whose signing key is already revoked in the active CRL cannot publish new
        // live CRLs. Rank 0 (offline recovery root) is never blocked by a CRL.
        if mode == Mode::Live && rank > 0 && self.is_sig_key_revoked(key_id) {
            return Err(CrlRejection::UnknownSigner { key_id });
        }
        let verified = crl
            .verify(self.mesh, key)
            .map_err(|source| CrlRejection::NotVerified { source })?;
        let object = verified.object();
        let number = object.crl_number();

        let (replaced, alarm) = match &self.crl {
            None => {
                if mode == Mode::Live && !CrlNumber::from(0).accepts_successor(number) {
                    return Err(CrlRejection::NumberJump {
                        held: CrlNumber::from(0),
                        got: number,
                    });
                }
                (None, None)
            }
            Some(current) => {
                let held_number = current.object().crl_number();
                let held_rank = head
                    .view
                    .authorities
                    .iter()
                    .position(|authority| *authority == current.signer())
                    .unwrap_or(usize::MAX);
                if rank < held_rank {
                    // Higher-ranked authority (e.g. rank 0 overriding rank 1): allowed even when
                    // `number <= held_number` or `held_number == u64::MAX`, resetting the floor.
                    if mode == Mode::Live && number > held_number && !held_number.accepts_successor(number) {
                        return Err(CrlRejection::NumberJump {
                            held: held_number,
                            got: number,
                        });
                    }
                    (Some(held_number), None)
                } else {
                    match number.cmp(&held_number) {
                        Ordering::Less => {
                            return Err(CrlRejection::LowerNumber {
                                held: held_number,
                                got: number,
                            });
                        }
                        Ordering::Equal => {
                            if current.object().payload() == object.payload() {
                                return Ok(Applied::Unchanged);
                            }
                            if rank > held_rank {
                                return Err(CrlRejection::Outranked {
                                    number,
                                    rank,
                                    held_rank,
                                });
                            }
                            // Equal rank, equal number, distinct payloads: converge deterministically to the
                            // lower SHA-256 payload digest so all nodes agree regardless of arrival order,
                            // raising `Alarm::CrlConflict` in both directions.
                            let held_hash = hash::sha256(&[current.object().payload()]);
                            let new_hash = hash::sha256(&[object.payload()]);
                            if new_hash < held_hash {
                                (Some(held_number), Some(Alarm::CrlConflict { number }))
                            } else {
                                return Err(CrlRejection::NumberConflict { number });
                            }
                        }
                        Ordering::Greater => {
                            if mode == Mode::Live && !held_number.accepts_successor(number) {
                                return Err(CrlRejection::NumberJump {
                                    held: held_number,
                                    got: number,
                                });
                            }
                            (Some(held_number), None)
                        }
                    }
                }
            }
        };

        let entries = object.entries().len();
        self.crl = Some(verified);
        Ok(Applied::Changed(CrlChange {
            number,
            replaced,
            entries,
            alarm,
        }))
    }

    /// The verified mesh CRL currently in force, if any.
    pub fn crl(&self) -> Option<&Verified<RevocationList>> {
        self.crl.as_ref()
    }

    /// The sequence number of the active CRL, if any.
    pub fn crl_number(&self) -> Option<CrlNumber> {
        self.crl.as_ref().map(|crl| crl.object().crl_number())
    }

    /// Whether WireGuard public key `key` is revoked by the active CRL.
    pub fn is_wg_key_revoked(&self, key: WgPublicKey) -> bool {
        self.crl
            .as_ref()
            .is_some_and(|crl| crl.object().is_wg_key_revoked(key))
    }

    /// Whether signing key id `key_id` is revoked by the active CRL.
    pub fn is_sig_key_revoked(&self, key_id: KeyId) -> bool {
        self.crl
            .as_ref()
            .is_some_and(|crl| crl.object().is_sig_key_revoked(key_id))
    }

    /// Whether X.509 certificate serial `serial` is revoked by the active CRL.
    pub fn is_cert_serial_revoked(&self, serial: &[u8]) -> bool {
        self.crl
            .as_ref()
            .is_some_and(|crl| crl.object().is_cert_serial_revoked(serial))
    }
}
