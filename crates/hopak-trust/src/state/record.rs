//! Node record acceptance, and what an expired record still gives (DESIGN.md section 3.2, "Node record
//! rules").
//!
//! - **Signer.** A record is signed by the identity key of the roster member with its node id, no other.
//!   An invited node is no member until a roster lists it as one (section 3.4).
//! - **Sequence.** A lower `seq` than the one held is refused. An equal `seq` with other content keeps the
//!   record held and raises an alarm. A `seq` below the member's `min_record_seq` is refused, and a roster
//!   that raises the minimum drops the record held. A record that another roster change takes out of force
//!   is held, hidden, as the floor of its node's sequence number (DESIGN.md section 3.2).
//! - **A contested host**, a member that every roster of a contested serial lists with the relay or the
//!   coordinator role and one identity key, keeps its record in force and stays a restricted peer.
//! - **Keys.** A record that claims a WireGuard key already held, by another node's record or by a spoke
//!   or an invite of the roster, is refused with an alarm. A record claims its mesh key, its gateway key
//!   and the next key it announces.
//! - **Expiry** is not a reason to refuse. A lapsed record stays as the last key known for its node; what
//!   it is good for at a given time is [`TrustState::peer_standing`].

use hopak_proto::{NodeId, NodeRecord, WallTime, WgPublicKey};

use super::{FreshnessVerdict, Head, Mode, TrustState};
use crate::error::RecordRejection;
use crate::outcome::{Alarm, Applied, KeyHolder, RecordChange, RecordDrop, RecordOutcome};
use crate::signed::{Signed, Verified};

/// The WireGuard keys a record claims for its node: the mesh key, the gateway key and the announced next
/// key (DESIGN.md sections 3.6 and 9.2).
pub(super) fn claims(record: &NodeRecord) -> impl Iterator<Item = WgPublicKey> {
    let gateway = record.gateway().map(|gateway| gateway.key());
    [Some(record.wg_key()), gateway, record.next_wg_key()]
        .into_iter()
        .flatten()
}

/// What a node may hold of another member at some time (DESIGN.md sections 3.2 and 10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerStanding {
    /// A peer entry with the keys of the member's record, for whatever policy allows.
    Full,
    /// A peer entry with the last key known for the member, restricted to the control and sync ports: the
    /// way by which signed objects are fetched and published when nothing else is left.
    ControlOnly,
    /// No peer entry.
    Dropped(PeerDrop),
}

/// Why a node holds no peer entry for another node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerDrop {
    /// The roster in force lists no such member.
    NotAMember,
    /// No record of the member is held, so no key is known for it.
    NoRecord,
    /// The rosters held at the serial disagree about the member's entry, and it is not a host that stays
    /// restricted (DESIGN.md section 3.2). Unlike [`Self::NotAMember`], the next serial may bring it back.
    Contested,
    /// The member's record has expired, and neither end is a relay or the coordinator host.
    RecordExpired,
    /// The roster is stale under the `enforce` freshness mode, and the peer is neither a relay nor the
    /// coordinator host.
    CutDown,
    /// The member's WireGuard key or identity signing key is revoked by the active mesh CRL.
    KeyRevoked,
    /// The member's WireGuard mesh key has reached its mandatory 360-day expiration deadline, and neither
    /// end is a relay or the coordinator host.
    KeyExpired,
}

impl Head {
    /// Whether the rosters held here admit a record that the state holds, judged as on the day it
    /// arrived: its node is a member, that member's identity key signed it, its sequence number is not
    /// below the member's minimum, and no spoke or invite holds a key it claims.
    ///
    /// A contested host (DESIGN.md section 3.2) counts as a member here: its record stays in force, as the
    /// last key known for it, under the identity key every roster gives it and the highest minimum any of
    /// them sets.
    pub(super) fn admits(&self, record: &Verified<NodeRecord>) -> Result<(), RecordDrop> {
        let object = record.object();
        let signer = self
            .record_signer(object.node_id())
            .ok_or(RecordDrop::NotAMember)?;
        if signer.key != record.signer() {
            return Err(RecordDrop::IdentityKey);
        }
        let min = signer.min;
        if object.seq() < min {
            return Err(RecordDrop::BelowMinSeq { min });
        }
        let held = claims(object).find_map(|key| Some((key, self.roster_key_holder(key)?)));
        match held {
            Some((key, holder)) => Err(RecordDrop::KeyHeld { key, holder }),
            None => Ok(()),
        }
    }
}

impl TrustState {
    /// The first key that `record` claims and that something else holds: a spoke or an invite of a roster
    /// held, or the record of a node other than `claimant`, in force or held as a floor. A record that is
    /// held keeps its keys from other nodes, so that it can return to force without a conflict.
    pub(super) fn key_holder(
        &self,
        head: &Head,
        claimant: NodeId,
        record: &NodeRecord,
    ) -> Option<(WgPublicKey, KeyHolder)> {
        claims(record).find_map(|key| {
            let by_roster = || head.roster_key_holder(key);
            let by_record = || {
                let all = self.records.iter().chain(&self.held);
                let others = all.filter(|(node, _)| **node != claimant);
                let mut holders =
                    others.filter(|(_, held)| claims(held.object()).any(|claimed| claimed == key));
                holders.next().map(|(node, _)| KeyHolder::Record(*node))
            };
            by_roster().or_else(by_record).map(|holder| (key, holder))
        })
    }

    /// Applies a node record that arrived.
    ///
    /// The envelope names its signer by key id. The member with that identity key is looked up in the
    /// roster in force, the signature is checked against that key, and only then is the record read: it
    /// must be about that member's own node.
    ///
    /// An expired record is taken like any other. It is the node's latest word about its keys, and for a
    /// relay or the coordinator host the last known key stays in use ([`Self::peer_standing`]).
    ///
    /// # Errors
    ///
    /// A [`RecordRejection`], after which the state is exactly as it was. [`RecordRejection::alarm`] gives
    /// the alarm for the two refusals that DESIGN.md section 3.2 wants the owner to hear of.
    pub fn apply_record(&mut self, record: Signed<NodeRecord>) -> RecordOutcome {
        self.apply_record_in(record, Mode::Live)
    }

    /// [`Self::apply_record`], in a mode. In [`Mode::Rebuild`] a record that the rosters do not admit is
    /// held, as it was saved, if every roster of the serial lists its node with the key that signed it.
    pub(super) fn apply_record_in(&mut self, record: Signed<NodeRecord>, mode: Mode) -> RecordOutcome {
        let Some(head) = self.head.as_ref() else {
            return Err(RecordRejection::NoRoster);
        };
        let key_id = record.key_id();
        let signer = head.record_signer_by_key_id(key_id);
        let signer_bounds = signer.as_ref().map(|s| (s.node, s.min));
        let key = match (signer, mode) {
            (Some(signer), _) => signer.key,
            (None, Mode::Rebuild) => self
                .listed_key(key_id)
                .ok_or(RecordRejection::UnknownSigner { key_id })?,
            (None, Mode::Live) => return Err(RecordRejection::UnknownSigner { key_id }),
        };
        let record = record
            .verify(self.mesh, key)
            .map_err(|source| RecordRejection::NotVerified { source })?;
        let object = record.object();
        let (node, seq) = (object.node_id(), object.seq());
        if mode == Mode::Live {
            if self.is_sig_key_revoked(key_id) {
                return Err(RecordRejection::SignerRevoked { node, key_id });
            }
            if let Some(revoked_key) = claims(object).find(|claimed| self.is_wg_key_revoked(*claimed)) {
                return Err(RecordRejection::KeyRevoked {
                    node,
                    key: revoked_key,
                });
            }
        }
        if let Some((signer_node, signer_min)) = signer_bounds {
            if node != signer_node {
                return Err(RecordRejection::WrongSigner {
                    node,
                    signer: signer_node,
                });
            }
            if seq < signer_min {
                return Err(RecordRejection::BelowMinSeq {
                    node,
                    seq,
                    min: signer_min,
                });
            }
        } else if !self.lists(node, &record.signer(), seq) {
            // Rebuilding: the key is a member's, and not one that every roster gives this node.
            return Err(RecordRejection::UnknownSigner { key_id });
        }
        // The floor is the record held for the node, in force or not.
        let last = self.records.get(&node).or_else(|| self.held.get(&node));
        let replaced = match last {
            None => None,
            Some(last) => {
                let last_seq = last.object().seq();
                if seq < last_seq {
                    return Err(RecordRejection::LowerSeq {
                        node,
                        held: last_seq,
                        got: seq,
                    });
                }
                if seq == last_seq {
                    // The same bytes are the same record, whatever signature came with them.
                    return if last.object().payload() == object.payload() {
                        Ok(Applied::Unchanged)
                    } else {
                        Err(RecordRejection::SeqConflict { node, seq })
                    };
                }
                check_key_age_continuity(node, last.object(), object)?;
                Some(last_seq)
            }
        };
        let in_force = match (head.admits(&record), self.key_holder(head, node, object)) {
            (_, Some((key, holder @ KeyHolder::Record(_)))) => {
                return Err(RecordRejection::KeyHeld { node, key, holder });
            }
            (Ok(()), None) => true,
            (Err(_), _) if mode == Mode::Rebuild && self.holds_back(&record) => false,
            (Ok(()) | Err(_), Some((key, holder))) => {
                return Err(RecordRejection::KeyHeld { node, key, holder });
            }
            // Rebuilding, a record below its node's minimum: the roster is the floor.
            (Err(RecordDrop::BelowMinSeq { min }), None) => {
                return Err(RecordRejection::BelowMinSeq { node, seq, min });
            }
            (Err(_), None) => return Err(RecordRejection::UnknownSigner { key_id }),
        };
        self.held.remove(&node);
        self.records.remove(&node);
        if in_force {
            self.records.insert(node, record);
        } else {
            self.held.insert(node, record);
        }
        Ok(Applied::Changed(RecordChange {
            node,
            seq,
            replaced,
            in_force,
        }))
    }

    /// The members in force whose record states a capability below the roster's `min_cap`, each as an
    /// [`Alarm::UpgradeRequired`], in the order of their node ids (DESIGN.md section 3.2).
    ///
    /// Such a record is taken and the peer kept: `min_cap` is owner-signed so that nobody can lock a client
    /// out (section 13.2), and an old node that loses its peers silently could not be told to upgrade
    /// (section 15.3). `status` lists these.
    pub fn upgrade_required(&self) -> impl Iterator<Item = Alarm> {
        let min_cap = self.head.as_ref().map(|head| head.roster().params().min_cap());
        self.records.iter().filter_map(move |(&node, record)| {
            let (cap, min_cap) = (record.object().cap(), min_cap?);
            (cap < min_cap).then_some(Alarm::UpgradeRequired { node, cap, min_cap })
        })
    }

    /// The members in force whose WireGuard mesh key has reached the 90-day soft-rotation threshold (and has
    /// not yet expired at 360 days), each as [`Alarm::KeyRotationDue`] in node-id order (DESIGN.md §3.6).
    pub fn key_rotation_due(&self, now: WallTime) -> impl Iterator<Item = Alarm> + '_ {
        self.records.iter().filter_map(move |(&node, record)| {
            let object = record.object();
            if object.key_lifecycle(now) != hopak_proto::KeyLifecycle::RotationDue {
                return None;
            }
            let key_issued_at = object.effective_key_issued_at();
            let expires_at = object.key_expires_at()?;
            Some(Alarm::KeyRotationDue {
                node,
                key_issued_at,
                expires_at,
            })
        })
    }

    /// What node `me` may hold of member `peer` at `now` (DESIGN.md sections 3.2 and 10.3).
    ///
    /// - While the peer's record is live, the entry is [`PeerStanding::Full`].
    /// - When the record has expired, the peer is dropped. The exception holds in both directions between
    ///   a node and its relays and coordinator host: if either end has the relay or the coordinator role,
    ///   the entry stays with the last known key as [`PeerStanding::ControlOnly`], so that a node which
    ///   returns after months can still fetch and publish records.
    /// - When `me` is cut down, because the roster is stale under the `enforce` mode
    ///   ([`Self::freshness`]), every peer but the relays and the coordinator host is dropped. A node that
    ///   is itself a relay or the coordinator host keeps the others as [`PeerStanding::ControlOnly`]: it
    ///   is where they bring the roster or the statements that end the cut.
    /// - While rosters of one serial disagree about an entry, a contested host
    ///   ([`Self::contested_host`]) is [`PeerStanding::ControlOnly`] on its last known key, in both
    ///   directions, whatever the clock says; any other member they disagree about is
    ///   [`PeerDrop::Contested`], not [`PeerDrop::NotAMember`] (DESIGN.md section 3.2).
    ///
    /// Spokes are not peers of the mesh interface and are judged by [`Self::spoke_standing`].
    pub fn peer_standing(&self, me: NodeId, peer: NodeId, now: WallTime) -> PeerStanding {
        let Some(head) = self.head.as_ref() else {
            return PeerStanding::Dropped(PeerDrop::NotAMember);
        };
        let contested = |node| head.contested_host(node).is_some();
        if head.member(peer).is_none() && !contested(peer) {
            let drop = if head.lists_member(peer) {
                PeerDrop::Contested
            } else {
                PeerDrop::NotAMember
            };
            return PeerStanding::Dropped(drop);
        }
        let Some(record) = self.records.get(&peer) else {
            return PeerStanding::Dropped(PeerDrop::NoRecord);
        };
        // A key revoked by the authority-signed mesh CRL is dropped immediately regardless of role:
        // a compromised identity key, mesh WireGuard key, or gateway WireGuard key must never remain an
        // active peer.
        if self.is_sig_key_revoked(record.signer().key_id())
            || self.is_wg_key_revoked(record.object().wg_key())
            || record
                .object()
                .gateway()
                .is_some_and(|gw| self.is_wg_key_revoked(gw.key()))
        {
            return PeerStanding::Dropped(PeerDrop::KeyRevoked);
        }
        // A host whose entry the rosters disagree about stays a peer as for an expired record, in both
        // directions: it is where the roster that settles the serial comes from.
        if contested(peer) || contested(me) {
            return PeerStanding::ControlOnly;
        }
        let record_expired = record.object().is_expired(now);
        let key_expired = record.object().is_key_expired(now);
        let cut_down = self
            .freshness(now)
            .is_some_and(|freshness| freshness.verdict == FreshnessVerdict::CutDown);
        let (to_static, from_static) = (head.is_static_host(peer), head.is_static_host(me));
        match (record_expired, key_expired, cut_down) {
            (false, false, false) => PeerStanding::Full,
            (false, false, true) if to_static => PeerStanding::Full,
            (true, _, _) | (_, true, _) | (false, false, true) if to_static || from_static => {
                PeerStanding::ControlOnly
            }
            (_, _, true) => PeerStanding::Dropped(PeerDrop::CutDown),
            (_, true, false) => PeerStanding::Dropped(PeerDrop::KeyExpired),
            (true, false, false) => PeerStanding::Dropped(PeerDrop::RecordExpired),
        }
    }
}

/// Key-age continuity (DESIGN.md section 3.6): when a successor keeps the same `wg_pub`, it must not advance
/// `key_issued_at` (nor strip a previously stated `key_issued_at`) to launder the mandatory 360-day key
/// lifetime.
fn check_key_age_continuity(
    node: NodeId,
    held: &NodeRecord,
    next: &NodeRecord,
) -> Result<(), RecordRejection> {
    if next.wg_key() == held.wg_key() {
        let prev_age = held.effective_key_issued_at();
        let next_age = next.effective_key_issued_at();
        let stripped = held.key_issued_at().is_some() && next.key_issued_at().is_none();
        if next_age > prev_age || stripped {
            return Err(RecordRejection::KeyAgeLaundered {
                node,
                held: prev_age,
                got: next_age,
            });
        }
    }
    Ok(())
}
