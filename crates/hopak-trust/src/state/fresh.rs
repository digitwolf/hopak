//! Freshness (DESIGN.md section 10.3): the statements of witnesses, and whether the roster is fresh.
//!
//! A hostile coordinator cannot forge a roster; it can withhold a new one. A witness therefore signs, every
//! hour, which roster it holds. A node whose roster no witness has vouched for within the limit is stale.
//! Mode, limit and quorum are in the roster, owner-signed, so no server can switch them.
//!
//! - **A statement counts** when a member with the witness role signed it and it names the serial and the
//!   hash of a roster the node holds. One statement is kept for each witness, the newest by its time.
//! - **The age of the roster** counts from the later of its `issued_at` and the newest time for which a
//!   quorum of distinct witnesses vouch: with a quorum of 2, the second-newest statement.
//! - **The verdict** is fresh while that age is within the limit. Past it, a node in the `warn` mode is
//!   stale and keeps working; a node in the `enforce` mode is cut down to its relays and the coordinator
//!   host. Under `enforce` with a quorum of 1 the coordinator host's own statement does not count: that
//!   mode is meant for a coordinator outside the owner's custody.

use hopak_proto::{FreshnessMode, FreshnessStmt, Member, NodeId, Roles, WallTime};

use super::{Head, Mode, TrustState};
use crate::error::FreshnessRejection;
use crate::outcome::{Applied, FreshnessChange, FreshnessOutcome};
use crate::signed::{Signed, Verified};

/// Maximum forward clock skew tolerated on a witness [`FreshnessStmt`] (5 minutes).
///
/// Statements stamped further ahead of `now` are rejected by [`TrustState::apply_freshness_at`] and ignored
/// by [`TrustState::freshness`], preventing a jumped clock or compromised witness key from permanently
/// occupying a quorum slot or poisoning statement monotonicity with `time = u64::MAX`.
pub const MAX_FRESHNESS_FUTURE_SKEW_SECS: u64 = 300;

/// Whether a node's roster is current, as far as its witnesses say (DESIGN.md section 10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshnessVerdict {
    /// The roster is within the limit. The node works as its netmap says.
    Fresh,
    /// The roster is past the limit and the mode is `warn`: the node shows `STALE` in its status and keeps
    /// working.
    Stale,
    /// The roster is past the limit and the mode is `enforce`: the node removes all peers except relays
    /// and the coordinator host and keeps trying to sync; a gateway keeps its spokes until their
    /// `not_after`. [`TrustState::peer_standing`] applies this to each peer.
    CutDown,
}

/// What [`TrustState::freshness`] found at one time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Freshness {
    /// The verdict.
    pub verdict: FreshnessVerdict,
    /// The mode the roster sets.
    pub mode: FreshnessMode,
    /// The time the roster's age counts from: the later of its `issued_at` and the newest time a quorum of
    /// witnesses vouch for.
    pub as_of: WallTime,
    /// The last second at which the roster is fresh unless a newer statement arrives: `as_of` and the
    /// limit. `None` if that is past the last second a clock can show.
    pub fresh_until: Option<WallTime>,
    /// How many distinct witnesses have a statement that counts.
    pub witnesses: usize,
    /// How many the roster asks for.
    pub quorum: u32,
}

impl Freshness {
    /// The first second at which the roster is no longer fresh, unless a newer statement arrives.
    pub fn stale_from(&self) -> Option<WallTime> {
        self.fresh_until?.checked_add_secs(1)
    }
}

impl Head {
    /// Whether a statement that the state holds still counts: its signer is a witness in force with that
    /// identity key, and it names a roster held here.
    pub(super) fn counts(&self, witness: NodeId, statement: &Verified<FreshnessStmt>) -> bool {
        let object = statement.object();
        let signed_by_witness = self.member(witness).is_some_and(|member| {
            member.roles().contains(Roles::WITNESS) && member.identity_key() == statement.signer()
        });
        signed_by_witness && object.serial() == self.serial() && self.holds(object.roster_hash())
    }

    /// Strictest `(freshness_mode, freshness_ttl_s, freshness_quorum)` across all rosters held at this
    /// serial: `Enforce` dominates `Warn`, minimum `ttl_s`, and maximum `quorum`. Prevents a rival roster
    /// with a ground-down lower hash from weakening freshness enforcement (DESIGN.md section 10.3).
    pub(super) fn strictest_freshness_params(&self) -> (FreshnessMode, u32, u32) {
        let base = self.roster().params();
        let mut mode = base.freshness_mode();
        let mut ttl = base.freshness_ttl_s();
        let mut quorum = base.freshness_quorum();
        for rival in &self.rivals {
            let params = rival.roster.object().params();
            if params.freshness_mode() == FreshnessMode::Enforce {
                mode = FreshnessMode::Enforce;
            }
            ttl = ttl.min(params.freshness_ttl_s());
            quorum = quorum.max(params.freshness_quorum());
        }
        (mode, ttl, quorum)
    }

    /// Earliest `issued_at` across all rosters held at this serial so a rival cannot extend freshness by
    /// stamping a future `issued_at`.
    fn earliest_issued_at(&self) -> WallTime {
        self.held()
            .map(|held| held.roster.object().issued_at())
            .min()
            .unwrap_or_else(|| self.roster().issued_at())
    }

    /// The witness whose statement does not count: the coordinator host, under `enforce` with a quorum
    /// of 1 (DESIGN.md section 10.3).
    fn excluded_witness(&self) -> Option<NodeId> {
        let (mode, _, quorum) = self.strictest_freshness_params();
        match (mode, quorum) {
            (FreshnessMode::Enforce, 1) => {
                let coordinator = self.roster().coordinator().map(Member::node_id);
                coordinator.filter(|node| self.agreed(*node))
            }
            (FreshnessMode::Enforce | FreshnessMode::Warn, _) => None,
        }
    }
}

impl TrustState {
    /// Applies a freshness statement that arrived, without a local clock check (used by batch sync and
    /// cache rebuild). Prefer [`Self::apply_freshness_at`] on live paths when `now` is known; in either
    /// case [`Self::freshness`] ignores statements more than [`MAX_FRESHNESS_FUTURE_SKEW_SECS`] ahead of
    /// `now`.
    ///
    /// # Errors
    ///
    /// A [`FreshnessRejection`], after which the state is exactly as it was. Two of them say that this node
    /// lacks a roster the witness holds, and are a reason to sync with the peer that sent the statement:
    /// [`FreshnessRejection::NewerRoster`] and [`FreshnessRejection::OtherRoster`].
    pub fn apply_freshness(&mut self, statement: Signed<FreshnessStmt>) -> FreshnessOutcome {
        self.apply_freshness_in(statement, None, Mode::Live)
    }

    /// Applies a freshness statement at wall-clock time `now`, refusing statements dated more than
    /// [`MAX_FRESHNESS_FUTURE_SKEW_SECS`] ahead of `now`.
    ///
    /// If the state previously held a future-skewed statement for this witness (for example from a clockless
    /// batch), a valid in-bounds statement replaces it so a jumped clock cannot permanently poison the slot.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::apply_freshness`], plus [`FreshnessRejection::FutureTime`] when `statement` is
    /// dated past `now + MAX_FRESHNESS_FUTURE_SKEW_SECS`.
    pub fn apply_freshness_at(
        &mut self,
        statement: Signed<FreshnessStmt>,
        now: WallTime,
    ) -> FreshnessOutcome {
        self.apply_freshness_in(statement, Some(now), Mode::Live)
    }

    /// Shared freshness acceptance logic with optional wall-clock future-skew bound.
    pub(super) fn apply_freshness_in(
        &mut self,
        statement: Signed<FreshnessStmt>,
        now: Option<WallTime>,
        mode: Mode,
    ) -> FreshnessOutcome {
        let Some(head) = self.head.as_ref() else {
            return Err(FreshnessRejection::NoRoster);
        };
        let key_id = statement.key_id();
        if mode == Mode::Live && self.is_sig_key_revoked(key_id) {
            return Err(FreshnessRejection::UnknownSigner { key_id });
        }
        let Some(member) = head.member_by_key_id(key_id) else {
            return Err(FreshnessRejection::UnknownSigner { key_id });
        };
        let statement = statement
            .verify(self.mesh, member.identity_key())
            .map_err(|source| FreshnessRejection::NotVerified { source })?;
        // The key id of an envelope is a claim that anyone can make. Only now, with the signature checked,
        // is the statement that member's doing, and a refusal that names the member a true entry in a log.
        let witness = member.node_id();
        if !member.roles().contains(Roles::WITNESS) {
            return Err(FreshnessRejection::NotAWitness { node: witness });
        }
        let object = statement.object();
        let (current, got) = (head.serial(), object.serial());
        if got < current {
            return Err(FreshnessRejection::OlderRoster { held: current, got });
        }
        if got > current {
            return Err(FreshnessRejection::NewerRoster { held: current, got });
        }
        let hash = object.roster_hash();
        if !head.holds(hash) {
            return Err(FreshnessRejection::OtherRoster { serial: got, hash });
        }
        let time = object.time();
        let max_allowed =
            now.map(|clock| WallTime::from(clock.as_secs().saturating_add(MAX_FRESHNESS_FUTURE_SKEW_SECS)));
        if let (Some(clock), Some(ceiling)) = (now, max_allowed)
            && time > ceiling
        {
            return Err(FreshnessRejection::FutureTime {
                witness,
                now: clock,
                got: time,
            });
        }
        let replaced = match self.statements.get(&witness) {
            None => None,
            Some(last) => {
                let last_time = last.object().time();
                let held_is_future_skewed = max_allowed.is_some_and(|ceiling| last_time > ceiling);
                if time <= last_time && !held_is_future_skewed {
                    return if last.object().payload() == object.payload() {
                        Ok(Applied::Unchanged)
                    } else {
                        Err(FreshnessRejection::NotNewer {
                            witness,
                            held: last_time,
                            got: time,
                        })
                    };
                }
                Some(last_time)
            }
        };
        self.statements.insert(witness, statement);
        Ok(Applied::Changed(FreshnessChange {
            witness,
            time,
            replaced,
        }))
    }

    /// Whether the roster is fresh at `now`, or `None` while no roster is held.
    ///
    /// Statements dated more than [`MAX_FRESHNESS_FUTURE_SKEW_SECS`] ahead of `now` are ignored so a jumped
    /// clock or compromised witness cannot permanently satisfy a quorum slot. While the serial is contested,
    /// the strictest freshness mode, shortest TTL, highest quorum, and earliest `issued_at` across all held
    /// rivals apply.
    pub fn freshness(&self, now: WallTime) -> Option<Freshness> {
        let head = self.head.as_ref()?;
        let (mode, ttl_s, quorum) = head.strictest_freshness_params();
        let excluded = head.excluded_witness();
        let max_time = WallTime::from(now.as_secs().saturating_add(MAX_FRESHNESS_FUTURE_SKEW_SECS));
        let counted = self.statements.iter().filter(|(witness, statement)| {
            Some(**witness) != excluded
                && statement.object().time() <= max_time
                && !self.is_sig_key_revoked(statement.signer().key_id())
        });
        let mut times: Vec<WallTime> = counted.map(|(_, statement)| statement.object().time()).collect();
        times.sort_unstable_by(|a, b| b.cmp(a));
        // The newest time that `quorum` witnesses vouch for is the time of the quorum-th newest statement.
        let nth = usize::try_from(quorum)
            .ok()
            .and_then(|quorum| quorum.checked_sub(1));
        let vouched = nth.and_then(|nth| times.get(nth)).copied();
        let issued_at = head.earliest_issued_at();
        let as_of = vouched.map(|time| time.max(issued_at)).unwrap_or(issued_at);
        let limit = u64::from(ttl_s);
        let age = now.secs_since(as_of).unwrap_or(0);
        let verdict = match (age <= limit, mode) {
            (true, FreshnessMode::Warn | FreshnessMode::Enforce) => FreshnessVerdict::Fresh,
            (false, FreshnessMode::Warn) => FreshnessVerdict::Stale,
            (false, FreshnessMode::Enforce) => FreshnessVerdict::CutDown,
        };
        Some(Freshness {
            verdict,
            mode,
            as_of,
            fresh_until: as_of.checked_add_secs(limit),
            witnesses: times.len(),
            quorum,
        })
    }
}
