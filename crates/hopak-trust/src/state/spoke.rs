//! Spokes (DESIGN.md sections 9.1 to 9.3): when a gateway may install one, and when an entry has lapsed.
//!
//! A spoke is a stock WireGuard client. It signs nothing and receives nothing, so everything about it is
//! in its roster entry, and the one secret, its preshared key, never leaves the gateway.
//!
//! - **Install.** A gateway installs a spoke peer only from an entry of the verified roster in force that
//!   names this gateway, has not lapsed, and commits to the preshared key the gateway holds, bound to the
//!   spoke's node id or, for a device prepared on the gateway, to its public key (decision-log row 160).
//! - **Expiry.** An entry lapses at its `not_after`; every node drops the spoke then by itself. An entry
//!   with `not_after` 0 never lapses.
//! - **Renewal** is a new roster with a later `not_after`. Key and commitment are unchanged, so the same
//!   preshared key is admitted again and the phone needs no new QR code.
//!
//! A stale roster does not touch spokes: a gateway keeps its spokes until their `not_after` (section 10.3).

use hopak_proto::{NodeId, Spoke, WallTime};

use super::TrustState;
use crate::error::SpokeRefusal;
use crate::keys::Psk;

/// Whether a spoke's roster entry holds at some time (DESIGN.md section 9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpokeStanding {
    /// The entry holds.
    Active {
        /// The first second at which it no longer does, or `None` for an entry that never lapses.
        not_after: Option<WallTime>,
    },
    /// The entry has lapsed: nodes hold no route and no rule for the spoke, and its gateway no peer.
    Lapsed {
        /// When it lapsed.
        not_after: WallTime,
    },
    /// The spoke's WireGuard public key is revoked by the active mesh CRL.
    Revoked,
}

/// The time at which this entry lapsed, if it has at `now`.
fn lapsed_at(spoke: &Spoke, now: WallTime) -> Option<WallTime> {
    spoke.not_after().filter(|_| spoke.is_expired(now))
}

impl TrustState {
    /// Whether the entry of spoke `spoke` holds at `now`, or `None` if the roster in force lists no such
    /// spoke.
    pub fn spoke_standing(&self, spoke: NodeId, now: WallTime) -> Option<SpokeStanding> {
        let entry = self.spoke(spoke)?;
        if self.is_wg_key_revoked(entry.wg_key()) {
            return Some(SpokeStanding::Revoked);
        }
        Some(match lapsed_at(entry, now) {
            Some(not_after) => SpokeStanding::Lapsed { not_after },
            None => SpokeStanding::Active {
                not_after: entry.not_after(),
            },
        })
    }

    /// Whether gateway `gateway` may install spoke `spoke` with the preshared key `psk` at `now`, and store
    /// that key (DESIGN.md sections 9.1 and 9.2).
    ///
    /// The commitment binds the mesh and either the spoke's node id ([`Psk::commit`]) or, for a device
    /// prepared on its gateway, the device's WireGuard public key ([`Psk::commit_to_key`], decision-log row
    /// 160); the entry matches when one form does. A roster names a node id once and a spoke's key once, so
    /// a key that fits one entry fits no other. After a renewal the same key is admitted again; after `spoke
    /// rm` and `spoke add` it is not, because the new entry commits to a new key.
    ///
    /// # Errors
    ///
    /// A [`SpokeRefusal`]: no roster, no such spoke, a spoke of another gateway, a lapsed entry, or a key
    /// the entry does not commit to.
    pub fn admit_spoke(
        &self,
        gateway: NodeId,
        spoke: NodeId,
        psk: &Psk,
        now: WallTime,
    ) -> Result<&Spoke, SpokeRefusal> {
        if self.head.is_none() {
            return Err(SpokeRefusal::NoRoster);
        }
        let entry = self.spoke(spoke).ok_or(SpokeRefusal::NotASpoke { node: spoke })?;
        if entry.gateway() != gateway {
            let gateway = entry.gateway();
            return Err(SpokeRefusal::OtherGateway { spoke, gateway });
        }
        if let Some(not_after) = lapsed_at(entry, now) {
            return Err(SpokeRefusal::Lapsed { spoke, not_after });
        }
        if self.is_wg_key_revoked(entry.wg_key()) {
            return Err(SpokeRefusal::KeyRevoked { spoke });
        }
        // The entry commits in one of two forms: to the node id, when the authority machine made the key, or
        // to the device's public key, when its gateway did (section 9.1, shape 2; decision-log row 160). Both
        // sides are hashes that the roster makes public, so an ordinary comparison gives nothing away.
        let committed = entry.psk_commit();
        let to_node = psk.commit(self.mesh, spoke) == committed;
        if !to_node && psk.commit_to_key(self.mesh, entry.wg_key()) != committed {
            return Err(SpokeRefusal::PskMismatch { spoke });
        }
        Ok(entry)
    }

    /// Whether gateway `gateway` may install spoke `spoke` on its PQC QUIC X.509 gateway interface
    /// (`hpk-gw0` with `QuinnBackend`) at `now` using the authority-signed `quic_spki_commit` in the
    /// verified roster (DESIGN.md sections 9.1 and 10.4).
    ///
    /// Unlike stock WireGuard spokes (which require a gateway-local preshared key verified by
    /// [`Self::admit_spoke`]), a PQC QUIC spoke authenticates via TLS 1.3 mutual X.509 `ML-DSA`
    /// certificates whose SPKI commitment is signed by the mesh authority in the roster. Any gateway
    /// member named as `entry.gateway()` can therefore admit the spoke directly from the signed roster
    /// without out-of-band PSK transport.
    ///
    /// # Errors
    ///
    /// A [`SpokeRefusal`]: no roster, no such spoke, a spoke of another gateway, a lapsed entry, a
    /// CRL-revoked key, or an entry lacking `quic_spki_commit`.
    pub fn admit_quic_spoke(
        &self,
        gateway: NodeId,
        spoke: NodeId,
        now: WallTime,
    ) -> Result<&Spoke, SpokeRefusal> {
        if self.head.is_none() {
            return Err(SpokeRefusal::NoRoster);
        }
        let entry = self.spoke(spoke).ok_or(SpokeRefusal::NotASpoke { node: spoke })?;
        if entry.gateway() != gateway {
            let gateway = entry.gateway();
            return Err(SpokeRefusal::OtherGateway { spoke, gateway });
        }
        if let Some(not_after) = lapsed_at(entry, now) {
            return Err(SpokeRefusal::Lapsed { spoke, not_after });
        }
        if self.is_wg_key_revoked(entry.wg_key()) {
            return Err(SpokeRefusal::KeyRevoked { spoke });
        }
        if entry.quic_spki_commit().is_none() {
            return Err(SpokeRefusal::MissingQuicSpkiCommit { spoke });
        }
        Ok(entry)
    }
}
