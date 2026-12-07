//! Roster acceptance (DESIGN.md section 3.2, "Roster rules").
//!
//! - **The first roster** is judged by the anchor: an authority key, or the roster a join token pins.
//! - **A successor** has a higher serial, by at most 2^32, and is signed by an authority of what the node
//!   holds. A lower serial is a rollback.
//! - **Rank.** The position of the signer among the authorities that judge a serial is its rank, and only
//!   rank 0 may sign a roster whose authority list differs from theirs.
//! - **One serial, two rosters.** The roster of the higher-ranked signer replaces the other. Two rosters
//!   of one signer are both kept: the node acts on what they have in common, with policy and parameters
//!   from the one with the lower hash, and raises an alarm until a higher serial settles it.
//! - **The path.** A roster is kept after it was replaced if its serial changed the authority list, so
//!   that a node which fell behind can follow from one such roster to the next, if a join token pinned
//!   it, or as a bridge where the next step would be longer than a successor may take. Bridges of at most
//!   [`MAX_BRIDGES`] serials are kept, the newest.
//! - **An unknown format** changes nothing and is reported as "upgrade required".
//!
//! The serial and the format of a roster are inside its payload, which stays closed until the signature
//! holds. So the key is chosen first, by the key id the envelope names, among the keys that could sign
//! anything this state would take; what the roster is, a rival or a successor, is read afterwards.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::{iter, mem};

use hopak_proto::{KeyId, MeshId, Roster, RosterHash, Serial, SigPublicKey, ValidationError};

use super::{Head, Held, Judges, Kept, MAX_BRIDGES, MAX_CONTENDERS, Mode, TrustState, View};
use crate::anchor::Anchor;
use crate::error::{RosterRejection, SignedError};
use crate::outcome::{Applied, RosterChange, RosterOutcome, RosterStep};
use crate::signed::{Signed, Verified};

/// A roster that was taken into the head: how, and which one.
struct Taken {
    step: RosterStep,
    serial: Serial,
    hash: RosterHash,
}

/// The key with this key id among `keys`, with its rank.
fn find(keys: &[SigPublicKey], key_id: KeyId) -> Option<(usize, SigPublicKey)> {
    keys.iter()
        .cloned()
        .enumerate()
        .find(|(_, key)| key.key_id() == key_id)
}

/// Checks the signature of a roster against `key`. A roster of a format this version does not read is told
/// apart here: its signature held, so the report comes from an authority and not from anyone who can send
/// bytes.
fn verify(
    roster: Signed<Roster>,
    mesh: MeshId,
    key: SigPublicKey,
) -> Result<Verified<Roster>, RosterRejection> {
    roster.verify(mesh, key).map_err(|source| match source {
        SignedError::Invalid {
            key_id,
            source: ref cause,
            ..
        } if let ValidationError::UnknownFormat { got } = **cause => {
            RosterRejection::UpgradeRequired { key_id, format: got }
        }
        // Every other way a roster fails verification, named so that a new one is decided on here.
        SignedError::Decode(_)
        | SignedError::Kind { .. }
        | SignedError::Envelope { .. }
        | SignedError::KeyId { .. }
        | SignedError::Alg { .. }
        | SignedError::Key { .. }
        | SignedError::Signature { .. }
        | SignedError::Invalid { .. }
        | SignedError::Mesh { .. } => RosterRejection::NotVerified { source },
    })
}

/// Drops the rosters of the oldest bridge serials until no more than [`MAX_BRIDGES`] serials of bridges are
/// kept. The rosters that changed the authority list and the pinned roster are never dropped.
fn drop_old_bridges(path: &mut Vec<Kept>) {
    // The path rises by serial, so the bridge serials come out in rising order, the oldest first.
    let mut serials: Vec<Serial> = path
        .iter()
        .filter(|kept| kept.bridge)
        .map(|kept| kept.roster.object().serial())
        .collect();
    serials.dedup();
    let excess = serials.len().saturating_sub(MAX_BRIDGES);
    let dropped: BTreeSet<Serial> = serials.into_iter().take(excess).collect();
    if !dropped.is_empty() {
        path.retain(|kept| !(kept.bridge && dropped.contains(&kept.roster.object().serial())));
    }
}

impl View {
    /// What `base` and the other rosters of its serial have in common. `base` is the one with the lowest
    /// hash, so the result does not depend on the order in which the rosters arrived.
    ///
    /// An entry is common when every roster holds it with every field equal. An entry that differs is
    /// withheld, whichever roster's version it is: the node cannot know which of the two the owner meant.
    /// A spoke goes with its gateway, without which it has no address to reach.
    fn of(base: &Roster, rivals: &[Held]) -> Self {
        let others = || rivals.iter().map(|held| held.roster.object());
        let authorities = base.authorities().iter().cloned();
        let authorities = authorities
            .filter(|key| others().all(|other| other.authorities().contains(key)))
            .collect();
        let mut withheld = BTreeSet::new();
        for member in base.members() {
            let node = member.node_id();
            if !others().all(|other| other.member(node) == Some(member)) {
                withheld.insert(node);
            }
        }
        for spoke in base.spokes() {
            let node = spoke.node_id();
            let agreed = others().all(|other| other.spoke(node) == Some(spoke));
            if !agreed || withheld.contains(&spoke.gateway()) {
                withheld.insert(node);
            }
        }
        for invite in base.invites() {
            let node = invite.node_id();
            if !others().all(|other| other.invite(node) == Some(invite)) {
                withheld.insert(node);
            }
        }
        Self {
            authorities,
            withheld,
        }
    }
}

impl Head {
    /// The head of a state that has just taken its first roster.
    fn first(
        anchor: &Anchor,
        roster: Signed<Roster>,
        mesh: MeshId,
    ) -> Result<(Self, Taken), RosterRejection> {
        let key_id = roster.key_id();
        let (judges, rank, key) = match anchor {
            Anchor::AuthorityKey { key } => {
                let keys = vec![key.clone()];
                let Some((rank, found)) = find(&keys, key_id) else {
                    return Err(RosterRejection::UnknownSigner { key_id });
                };
                (Judges { keys, pin: None }, rank, found)
            }
            Anchor::PinnedRoster { signer, hash, .. } => {
                let keys = vec![signer.clone()];
                let Some((rank, found)) = find(&keys, key_id) else {
                    return Err(RosterRejection::UnknownSigner { key_id });
                };
                (
                    Judges {
                        keys,
                        pin: Some(*hash),
                    },
                    rank,
                    found,
                )
            }
            Anchor::PinnedRosterCommit {
                signer_commit, hash, ..
            } => {
                // Locate the committed `SigPublicKey` inside `Roster.authorities` without decoding the rest
                // of the unverified payload, then verify `Signed<Roster>` before `Roster::from_payload` runs.
                let resolved =
                    hopak_proto::signed::scan_roster_authority_by_commit(roster.raw_payload(), signer_commit)
                        .map_err(|err| RosterRejection::NotVerified {
                            source: SignedError::Decode(err),
                        })?;
                let Some(found) = resolved.filter(|candidate| candidate.key_id() == key_id) else {
                    return Err(RosterRejection::UnknownSigner { key_id });
                };
                (
                    Judges {
                        keys: vec![found.clone()],
                        pin: Some(*hash),
                    },
                    0,
                    found,
                )
            }
        };
        let roster = verify(roster, mesh, key)?;
        let serial = roster.object().serial();
        let hash = crate::roster_hash(roster.object());
        // The hash names one payload and so one serial. A token whose serial is not that of the roster it
        // pins is a broken token, and nothing is taken on its word.
        if anchor.pin().is_some_and(|pin| pin != (serial, hash)) {
            return Err(RosterRejection::NotPinned { serial, hash });
        }
        let view = View::of(roster.object(), &[]);
        let head = Self {
            judges,
            rank,
            base: Held { roster, hash },
            rivals: Vec::new(),
            view,
        };
        let step = RosterStep::First;
        Ok((head, Taken { step, serial, hash }))
    }

    /// Judges a roster against this head, and takes it if the rules allow. `Ok(None)` is a roster the head
    /// already holds.
    fn take(
        &mut self,
        path: &mut Vec<Kept>,
        roster: Signed<Roster>,
        mesh: MeshId,
        mode: Mode,
        is_sig_key_revoked: impl Fn(KeyId) -> bool,
    ) -> Result<Option<Taken>, RosterRejection> {
        let key_id = roster.key_id();
        let revoked_non_root = |found: Option<(usize, SigPublicKey)>| -> Option<(usize, SigPublicKey)> {
            found.filter(|&(rank, _)| !(mode == Mode::Live && rank > 0 && is_sig_key_revoked(key_id)))
        };
        // A successor is judged by the authorities the rosters held agree on, a rival of those rosters by
        // the authorities that judged them. The envelope does not say which this is. Non-rank-0 authorities
        // revoked by the active mesh CRL are excluded in live mode (rank 0 is never blocked by a CRL).
        let as_successor = revoked_non_root(find(&self.view.authorities, key_id));
        let as_rival = revoked_non_root(find(&self.judges.keys, key_id));
        let Some((_, key)) = as_successor.as_ref().or(as_rival.as_ref()) else {
            return Err(RosterRejection::UnknownSigner { key_id });
        };
        let key = key.clone();
        let roster = verify(roster, mesh, key.clone())?;
        let (held, serial) = (self.serial(), roster.object().serial());
        // A key id names one key in each list; should two lists ever name different keys by one id, only
        // the key the signature was checked against has a rank.
        let rank = |found: Option<(usize, SigPublicKey)>| {
            let rank = found.filter(|(_, listed)| *listed == key).map(|(rank, _)| rank);
            rank.ok_or(RosterRejection::NotAnAuthority { key_id, serial })
        };
        match serial.cmp(&held) {
            Ordering::Less => Err(RosterRejection::Rollback { held, got: serial }),
            Ordering::Equal => self.take_rival(roster, rank(as_rival)?),
            Ordering::Greater => {
                let rank = rank(as_successor)?;
                self.take_successor(path, roster, rank, mode).map(Some)
            }
        }
    }

    /// A roster with the serial held, signed at `rank` among the judges of that serial.
    fn take_rival(
        &mut self,
        roster: Verified<Roster>,
        rank: usize,
    ) -> Result<Option<Taken>, RosterRejection> {
        let serial = self.serial();
        let hash = crate::roster_hash(roster.object());
        if self.holds(hash) {
            // One payload is one roster, whoever signed it (DESIGN.md section 13.1). A second signature
            // matters only if it ranks higher: then the roster stands at that rank, alone.
            if rank >= self.rank {
                return Ok(None);
            }
        } else {
            if self.judges.pin.is_some() {
                return Err(RosterRejection::NotPinned { serial, hash });
            }
            if rank != 0 && roster.object().authorities() != self.judges.keys {
                let key_id = roster.signer().key_id();
                return Err(RosterRejection::AuthorityChange { key_id, rank, serial });
            }
        }
        let held_rank = self.rank;
        let step = match rank.cmp(&held_rank) {
            Ordering::Greater => {
                return Err(RosterRejection::Outranked {
                    serial,
                    rank,
                    held_rank,
                });
            }
            Ordering::Less => {
                self.rank = rank;
                self.base = Held { roster, hash };
                self.rivals.clear();
                RosterStep::Outranked { rank, held_rank }
            }
            Ordering::Equal => {
                if 1 + self.rivals.len() >= MAX_CONTENDERS {
                    return Err(RosterRejection::TooManyRivals { serial });
                }
                self.add_rival(Held { roster, hash });
                let rosters = 1 + self.rivals.len();
                RosterStep::Contested { rosters }
            }
        };
        self.view = View::of(self.base.roster.object(), &self.rivals);
        Ok(Some(Taken { step, serial, hash }))
    }

    /// Adds a roster to those held, keeping the lowest hash as the base and the others in rising order.
    fn add_rival(&mut self, mut held: Held) {
        if held.hash < self.base.hash {
            mem::swap(&mut self.base, &mut held);
        }
        let at = self.rivals.partition_point(|rival| rival.hash < held.hash);
        self.rivals.insert(at, held);
    }

    /// A roster with a higher serial, signed at `rank` among the authorities that the rosters held agree
    /// on. It replaces them; they move to the path if a later node needs them to get here.
    ///
    /// In [`Mode::Rebuild`] the step bound is not applied: the path a state saved may lack a bridge it
    /// dropped ([`MAX_BRIDGES`]), and every roster on it was a successor of the one before when it came.
    fn take_successor(
        &mut self,
        path: &mut Vec<Kept>,
        roster: Verified<Roster>,
        rank: usize,
        mode: Mode,
    ) -> Result<Taken, RosterRejection> {
        let (from, serial) = (self.serial(), roster.object().serial());
        // Rank 0 (recovery key) may step up to `Serial::MAX_STEP` (2^32); working authorities (`rank > 0`)
        // are tightened to `Serial::WORKING_MAX_STEP` (1 024) so a compromised working key cannot evict
        // sync bridges past `MAX_BRIDGES` with repeated 2^32 jumps.
        let in_reach = match mode {
            Mode::Live if rank == 0 => from.accepts_successor(serial),
            Mode::Live => from.accepts_working_successor(serial),
            Mode::Rebuild => serial > from,
        };
        if !in_reach {
            return Err(RosterRejection::SerialJump {
                held: from,
                got: serial,
            });
        }
        if rank != 0 && roster.object().authorities() != self.view.authorities {
            let key_id = roster.signer().key_id();
            return Err(RosterRejection::AuthorityChange { key_id, rank, serial });
        }
        // What is replaced stays on the path in three cases. It is the roster a join token pins, by which
        // a rebuilt state starts. Its serial changed the authority list, so the successor's signer is
        // known only through it. Or the last roster kept is too far below the successor for the step
        // bound: without the one in between, a node could follow the path only by a step no node takes.
        let pinned = self.judges.pin.is_some();
        let changed = self.view.authorities != self.judges.keys;
        let gap = path.last().is_some_and(|kept| {
            let prev = kept.roster.object().serial();
            if rank == 0 {
                !prev.accepts_successor(serial)
            } else {
                !prev.accepts_working_successor(serial)
            }
        });
        let hash = crate::roster_hash(roster.object());
        let view = View::of(roster.object(), &[]);
        let judges = Judges {
            keys: mem::take(&mut self.view.authorities),
            pin: None,
        };
        let next = Self {
            judges,
            rank,
            base: Held { roster, hash },
            rivals: Vec::new(),
            view,
        };
        let replaced = mem::replace(self, next);
        if pinned || changed || gap {
            // A roster kept for the gap alone is a bridge. Only the step bound needs it, and an
            // authority that steps by the whole bound each time would make a node keep every roster it
            // signs, so the oldest bridges go beyond the limit (DESIGN.md section 3.2).
            let bridge = !(pinned || changed);
            let held = iter::once(replaced.base).chain(replaced.rivals);
            path.extend(held.map(|held| Kept {
                roster: held.roster,
                bridge,
            }));
            drop_old_bridges(path);
        }
        let step = RosterStep::Successor { from };
        Ok(Taken { step, serial, hash })
    }
}

impl TrustState {
    /// Applies a roster that arrived: from the coordinator, from a peer, from the admin tool or from the
    /// cache. The signature is the authorisation, whoever delivered it (DESIGN.md section 4.1).
    ///
    /// On [`Applied::Changed`] the node acts on the new roster at once. Node records and freshness
    /// statements that the new roster no longer admits leave with it and are listed in the change: the
    /// record of a member that was revoked, got another identity key or had its `min_record_seq` raised
    /// above it, and every statement about a roster that is no longer held. A record that leaves force is
    /// held as the floor of its node's sequence number where DESIGN.md section 3.2 says so, and returns
    /// when a later roster admits it ([`RosterChange::reinstated_records`]).
    ///
    /// # Errors
    ///
    /// A [`RosterRejection`], after which the state is exactly as it was. Two of them ask for something:
    /// [`RosterRejection::UnknownSigner`] for the path of rosters that changed the authority set
    /// ([`Self::rosters_since`] on a node that is ahead), and [`RosterRejection::UpgradeRequired`] for a
    /// newer version of this software.
    pub fn apply_roster(&mut self, roster: Signed<Roster>) -> RosterOutcome {
        self.apply_roster_in(roster, Mode::Live)
    }

    /// [`Self::apply_roster`], in a mode: [`Mode::Rebuild`] is the rebuild of a state from what it saved.
    pub(super) fn apply_roster_in(&mut self, roster: Signed<Roster>, mode: Mode) -> RosterOutcome {
        let mesh = self.mesh;
        let crl = &self.crl;
        let taken = if let Some(head) = self.head.as_mut() {
            head.take(&mut self.path, roster, mesh, mode, |key_id| {
                crl.as_ref()
                    .is_some_and(|active| active.object().is_sig_key_revoked(key_id))
            })?
        } else {
            let (head, taken) = Head::first(&self.anchor, roster, mesh)?;
            self.head = Some(head);
            Some(taken)
        };
        let Some(Taken { step, serial, hash }) = taken else {
            return Ok(Applied::Unchanged);
        };
        let (dropped_records, reinstated_records, dropped_statements) = self.reconcile();
        let alarm = match step {
            RosterStep::Contested { .. } => self.equivocation(),
            RosterStep::First | RosterStep::Successor { .. } | RosterStep::Outranked { .. } => None,
        };
        Ok(Applied::Changed(RosterChange {
            step,
            serial,
            hash,
            dropped_records,
            reinstated_records,
            dropped_statements,
            alarm,
        }))
    }
}
