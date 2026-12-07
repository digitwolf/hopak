//! Enrolment (DESIGN.md sections 3.3 and 3.4): what a redemption proves, and what it does not.
//!
//! A newcomer holds a join token. It proves that with a redemption, signed by the credential key of its
//! invite, in which it presents the identity key it made for itself; with it comes its first node record.
//!
//! - **The redemption** is signed by the credential key of an invite of the roster in force, names that
//!   invite's node id, and arrives while the invite is open: the wall clock is before its `not_after`. The
//!   identity key it presents is a usable key and is not the identity key of a member.
//! - **The first record** is signed by that identity key, is about the invite's node and claims no
//!   WireGuard key that is held, the invite's own included.
//! - **Confirmation is the gate.** Neither makes the newcomer a member. Nothing here changes the state:
//!   redemptions are not distributed to nodes and not cached. The first record enters the state through
//!   [`TrustState::apply_record`] like any other, which takes it only once a roster lists the node as a
//!   member with that identity key.

use hopak_proto::{Invite, Member, NodeRecord, Redemption, WallTime};

use super::TrustState;
use super::record::claims;
use crate::error::{EnrolRejection, KeyError};
use crate::sig::check_signature_key;
use crate::signed::{Signed, Verified};

/// A redemption and the first node record of its newcomer, both verified: what a coordinator keeps until
/// the owner confirms, and what the waiting admin tool shows (DESIGN.md section 3.4).
///
/// It proves that the holder of the invite's token presented this identity key and signed this record with
/// it. It does not make the node a member: [`TrustState::confirmation`] says whether a roster has done
/// that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolment {
    redemption: Verified<Redemption>,
    record: Verified<NodeRecord>,
}

impl Enrolment {
    /// The redemption, signed by the invite's credential key.
    #[inline]
    pub fn redemption(&self) -> &Verified<Redemption> {
        &self.redemption
    }

    /// The newcomer's first node record, signed by the identity key the redemption presents.
    #[inline]
    pub fn record(&self) -> &Verified<NodeRecord> {
        &self.record
    }
}

/// Where a redemption stands against the roster in force (DESIGN.md section 3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    /// A roster lists the node as a member with the identity key the redemption presents. The newcomer is
    /// a member, and its first record can be applied.
    Confirmed,
    /// The roster still lists the invite. The redeemer has what the invite peer has and no more: the
    /// control port on the coordinator host.
    ///
    /// It is also the answer while rosters of one serial disagree about the invite or about the member
    /// entry that confirms it: the entry is not in force and not gone, and the next serial decides. Whoever
    /// keeps the redemption keeps it until then.
    Pending,
    /// No roster held lists that invite or that member: the invite was withdrawn, or the node id went to
    /// another identity key. The redemption is worth nothing.
    Void,
}

impl TrustState {
    /// The invites of the roster in force that are open at `now`: the wall clock is before their
    /// `not_after`, and neither their credential key nor their WireGuard key is revoked by the active CRL.
    /// The introducer and the coordinator host hold an invite peer for these and for no others (DESIGN.md
    /// section 3.4).
    pub fn open_invites(&self, now: WallTime) -> impl Iterator<Item = &Invite> {
        self.invites().filter(move |invite| {
            !invite.is_expired(now)
                && !self.is_sig_key_revoked(invite.cred_key().key_id())
                && !self.is_wg_key_revoked(invite.wg_key())
        })
    }

    /// Verifies a redemption against the invite it redeems, at `now`.
    ///
    /// The envelope names its signer by key id; the invite with that credential key is looked up in the
    /// roster in force and the signature checked against it before the redemption is read. Nothing in the
    /// state changes.
    ///
    /// # Errors
    ///
    /// An [`EnrolRejection`]: no such invite, a signature that does not hold, a redemption for another
    /// node id, an invite that has lapsed at `now`, or an identity key that cannot be used or belongs to a
    /// member.
    pub fn verify_redemption(
        &self,
        redemption: Signed<Redemption>,
        now: WallTime,
    ) -> Result<Verified<Redemption>, EnrolRejection> {
        let Some(head) = self.head.as_ref() else {
            return Err(EnrolRejection::NoRoster);
        };
        let key_id = redemption.key_id();
        let Some(invite) = head.invite_by_key_id(key_id) else {
            return Err(EnrolRejection::UnknownInvite { key_id });
        };
        let node = invite.node_id();
        if self.is_sig_key_revoked(invite.cred_key().key_id()) || self.is_wg_key_revoked(invite.wg_key()) {
            return Err(EnrolRejection::InviteRevoked { node });
        }
        let redemption = redemption
            .verify(self.mesh, invite.cred_key())
            .map_err(|source| EnrolRejection::NotVerified { source })?;
        let object = redemption.object();
        if object.node_id() != node {
            let got = object.node_id();
            return Err(EnrolRejection::WrongNode { invite: node, got });
        }
        if invite.is_expired(now) {
            let not_after = invite.not_after();
            return Err(EnrolRejection::InviteLapsed { node, not_after });
        }
        let identity = object.identity_key();
        check_signature_key(&identity).map_err(|source| EnrolRejection::IdentityKey { node, source })?;
        if self.is_sig_key_revoked(identity.key_id()) {
            return Err(EnrolRejection::IdentityKey {
                node,
                source: KeyError::Revoked {
                    key_id: identity.key_id(),
                },
            });
        }
        // Every member of every roster held at the serial counts here, also one that those rosters disagree
        // about: the roster that confirms the newcomer may not list one identity key twice (section 13.2),
        // and it may follow any of them.
        let listed = head
            .held()
            .find_map(|held| held.roster.object().member_by_key_id(identity.key_id()));
        if let Some(member) = listed {
            let member = member.node_id();
            return Err(EnrolRejection::IdentityKeyHeld { node, member });
        }
        Ok(redemption)
    }

    /// Verifies the two objects of an `Enrol` message at `now`: the redemption as
    /// [`Self::verify_redemption`] does, and the newcomer's first node record against the identity key the
    /// redemption presents.
    ///
    /// Nothing in the state changes, and the newcomer is no member by this. The caller keeps the result
    /// and applies its record with [`Self::apply_record`] once [`Self::confirmation`] says `Confirmed`.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::verify_redemption`], and for the record [`EnrolRejection::Record`],
    /// [`EnrolRejection::RecordNode`] and [`EnrolRejection::KeyHeld`].
    pub fn verify_enrolment(
        &self,
        redemption: Signed<Redemption>,
        record: Signed<NodeRecord>,
        now: WallTime,
    ) -> Result<Enrolment, EnrolRejection> {
        let Some(head) = self.head.as_ref() else {
            return Err(EnrolRejection::NoRoster);
        };
        let redemption = self.verify_redemption(redemption, now)?;
        let node = redemption.object().node_id();
        let record = record
            .verify(self.mesh, redemption.object().identity_key())
            .map_err(|source| EnrolRejection::Record { node, source })?;
        let got = record.object().node_id();
        if got != node {
            return Err(EnrolRejection::RecordNode { node, got });
        }
        if let Some(key) = claims(record.object()).find(|claimed| self.is_wg_key_revoked(*claimed)) {
            return Err(EnrolRejection::KeyRevoked { node, key });
        }
        if let Some((key, holder)) = self.key_holder(head, node, record.object()) {
            return Err(EnrolRejection::KeyHeld { node, key, holder });
        }
        Ok(Enrolment { redemption, record })
    }

    /// Whether the roster in force has confirmed a verified redemption (DESIGN.md section 3.4,
    /// "Confirmation is the gate").
    pub fn confirmation(&self, redemption: &Verified<Redemption>) -> Confirmation {
        let object = redemption.object();
        let node = object.node_id();
        let Some(head) = self.head.as_ref().filter(|_| object.mesh_id() == self.mesh) else {
            return Confirmation::Void;
        };
        let confirmed = |member: &Member| member.identity_key() == object.identity_key();
        let pending = |invite: &Invite| invite.cred_key() == redemption.signer();
        if head.member(node).is_some_and(confirmed) {
            return Confirmation::Confirmed;
        }
        // Only a member entry in force confirms. What voids is that no roster held lists the invite or the
        // member: an entry that rosters of one serial disagree about may be in force again at the next
        // serial, and a redemption dropped in between would be lost to an invite that has lapsed since.
        let listed = head.held().any(|held| {
            let roster = held.roster.object();
            roster.member(node).is_some_and(confirmed) || roster.invite(node).is_some_and(pending)
        });
        if listed {
            Confirmation::Pending
        } else {
            Confirmation::Void
        }
    }
}
