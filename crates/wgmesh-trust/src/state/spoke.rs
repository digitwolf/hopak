//! Spokes (DESIGN.md sections 9.1 to 9.3): when a gateway may install one, and when an entry has lapsed.
//!
//! A spoke is a stock WireGuard client. It signs nothing and receives nothing, so everything about it is
//! in its roster entry, and the one secret, its preshared key, never leaves the gateway.
//!
//! - **Install.** A gateway installs a spoke peer only from an entry of the verified roster in force that
//!   names this gateway, has not lapsed, and commits to the preshared key the gateway holds.
//! - **Expiry.** An entry lapses at its `not_after`; every node drops the spoke then by itself. An entry
//!   with `not_after` 0 never lapses.
//! - **Renewal** is a new roster with a later `not_after`. Key and commitment are unchanged, so the same
//!   preshared key is admitted again and the phone needs no new QR code.
//!
//! A stale roster does not touch spokes: a gateway keeps its spokes until their `not_after` (section 10.3).

use wgmesh_proto::{NodeId, Spoke, WallTime};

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
    /// The commitment binds the mesh and the spoke's node id, so a key that fits one entry fits no other.
    /// After a renewal the same key is admitted again; after `spoke rm` and `spoke add` it is not, because
    /// the new entry commits to a new key.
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
        // Both sides are hashes that the roster makes public, so an ordinary comparison gives nothing away.
        if psk.commit(self.mesh, spoke) != entry.psk_commit() {
            return Err(SpokeRefusal::PskMismatch { spoke });
        }
        Ok(entry)
    }
}
