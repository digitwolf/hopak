//! Mesh Certificate/Key Revocation List (CRL) acceptance and lookup rules (DESIGN.md section 3.6).
//!
//! - **Signer.** A CRL is signed by any authority listed in the roster in force. Verification happens before
//!   the payload is decoded.
//! - **Monotonicity.** A CRL with a lower `crl_number` than the one held is refused. An equal `crl_number`
//!   with identical payload bytes is a no-op; an equal `crl_number` with different payload bytes is refused
//!   and raises [`Alarm::CrlConflict`](crate::Alarm::CrlConflict).
//! - **Enforcement.** Once applied, the active CRL immediately affects [`TrustState::peer_standing`],
//!   [`TrustState::spoke_standing`], [`TrustState::admit_spoke`], and new records submitted via
//!   [`TrustState::apply_record`].

use hopak_proto::{CrlNumber, KeyId, RevocationList, WgPublicKey};

use super::TrustState;
use crate::error::CrlRejection;
use crate::outcome::{Applied, CrlChange, CrlOutcome};
use crate::signed::{Signed, Verified};

impl TrustState {
    /// Applies an authority-signed mesh CRL that arrived.
    ///
    /// The signer is looked up in [`Self::authorities`] and verified before the payload is decoded. A CRL
    /// with a higher `crl_number` replaces the one held.
    ///
    /// # Errors
    ///
    /// Returns [`CrlRejection`], leaving the state unchanged.
    pub fn apply_crl(&mut self, crl: Signed<RevocationList>) -> CrlOutcome {
        let Some(head) = self.head.as_ref() else {
            return Err(CrlRejection::NoRoster);
        };
        let key_id = crl.key_id();
        let key = head
            .view
            .authorities
            .iter()
            .copied()
            .find(|authority| authority.key_id() == key_id)
            .ok_or(CrlRejection::UnknownSigner { key_id })?;
        let verified = crl
            .verify(self.mesh, key)
            .map_err(|source| CrlRejection::NotVerified { source })?;
        let object = verified.object();
        let number = object.crl_number();

        let replaced = match &self.crl {
            None => None,
            Some(current) => {
                let held_number = current.object().crl_number();
                if number < held_number {
                    return Err(CrlRejection::LowerNumber {
                        held: held_number,
                        got: number,
                    });
                }
                if number == held_number {
                    return if current.object().payload() == object.payload() {
                        Ok(Applied::Unchanged)
                    } else {
                        Err(CrlRejection::NumberConflict { number })
                    };
                }
                Some(held_number)
            }
        };

        let entries = object.entries().len();
        self.crl = Some(verified);
        Ok(Applied::Changed(CrlChange {
            number,
            replaced,
            entries,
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
