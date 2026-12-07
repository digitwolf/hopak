//! What applying a signed object did to the state (DESIGN.md sections 3.2 and 10.3): the change, which tells
//! the netmap builder that there is something to rebuild, and the alarms.
//!
//! A refusal is an error of its own kind, in `error.rs`. The types here are plain data: a driver logs them,
//! writes them to the audit table and decides nothing from them that the state does not also say.

use std::fmt;

use hopak_proto::{CrlNumber, KeyId, NodeId, RecordSeq, RosterHash, Serial, WallTime, WgPublicKey};

use crate::error::{CrlRejection, FreshnessRejection, RecordRejection, RosterRejection};

/// What [`TrustState::apply_roster`](crate::TrustState::apply_roster) returns.
pub type RosterOutcome = Result<Applied<RosterChange>, RosterRejection>;
/// What [`TrustState::apply_record`](crate::TrustState::apply_record) returns.
pub type RecordOutcome = Result<Applied<RecordChange>, RecordRejection>;
/// What [`TrustState::apply_freshness`](crate::TrustState::apply_freshness) returns.
pub type FreshnessOutcome = Result<Applied<FreshnessChange>, FreshnessRejection>;
/// What [`TrustState::apply_crl`](crate::TrustState::apply_crl) returns.
pub type CrlOutcome = Result<Applied<CrlChange>, CrlRejection>;

/// The result of applying an object that was not refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied<C> {
    /// The state changed: the netmap is rebuilt and the cache written.
    Changed(C),
    /// The state already held this object. Nothing changed, and nothing is wrong: a sync sends what the
    /// other side may lack.
    Unchanged,
}

impl<C> Applied<C> {
    /// Whether the state changed.
    pub fn is_changed(&self) -> bool {
        matches!(self, Self::Changed(_))
    }

    /// The change, if there was one.
    pub fn changed(self) -> Option<C> {
        match self {
            Self::Changed(change) => Some(change),
            Self::Unchanged => None,
        }
    }
}

/// How a roster came to be the one a node acts on, or one of them (DESIGN.md section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterStep {
    /// The first roster of this state, accepted by its anchor.
    First,
    /// A higher serial replaced the roster, or the rosters, of serial `from`.
    Successor {
        /// The serial that was held before.
        from: Serial,
    },
    /// A roster with the serial already held replaced what was held, because a higher-ranked authority
    /// signed it.
    Outranked {
        /// The rank of its signer: 0 is the first authority.
        rank: usize,
        /// The rank of the signer of what was held.
        held_rank: usize,
    },
    /// A second roster with the serial already held, signed by the same authority: the node now acts on
    /// what all rosters of this serial have in common, and [`RosterChange::alarm`] is set.
    Contested {
        /// How many different rosters the node now holds at this serial.
        rosters: usize,
    },
}

/// What an applied roster changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterChange {
    /// How the roster was taken.
    pub step: RosterStep,
    /// The serial of the roster that was applied, which is now the serial of the state.
    pub serial: Serial,
    /// The hash of the roster that was applied. After [`RosterStep::Contested`] the node may act on another
    /// one, the roster with the lowest hash: [`TrustState::hash`](crate::TrustState::hash) says which.
    pub hash: RosterHash,
    /// The node records that were in force and the new roster no longer admits, in the order of their
    /// node ids. Each says whether the state still holds it, out of force, as the floor of its node's
    /// sequence number.
    pub dropped_records: Vec<DroppedRecord>,
    /// The nodes whose record, held out of force, the new roster admits again, in the order of their node
    /// ids. Their records are in force once more.
    pub reinstated_records: Vec<NodeId>,
    /// The witnesses whose freshness statements were dropped, in the order of their node ids: statements
    /// for a roster that is no longer held, and statements of nodes that are no longer witnesses.
    pub dropped_statements: Vec<NodeId>,
    /// The alarm this roster raised: [`Alarm::Equivocation`] after [`RosterStep::Contested`].
    pub alarm: Option<Alarm>,
}

/// A node record that a new roster took out of force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DroppedRecord {
    /// The node whose record it was.
    pub node: NodeId,
    /// Why the roster no longer admits it.
    pub reason: RecordDrop,
    /// Whether the state still holds it, out of force, as the floor of its node's sequence number
    /// (DESIGN.md section 3.2): so it is while every roster of the serial lists its node with the key that
    /// signed it, unless the roster raised the node's minimum above it. A held record is in no netmap,
    /// and returns to force when a roster admits it again.
    pub held: bool,
}

/// Why a roster does not admit a node record that the state held (DESIGN.md section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordDrop {
    /// The roster lists no member with the record's node id: the node was revoked, or the rosters of one
    /// serial disagree about it.
    NotAMember,
    /// The member with that node id has another identity key than the one that signed the record.
    IdentityKey,
    /// The roster raised the member's `min_record_seq` above the record's sequence number, which is how a
    /// copied WireGuard key is killed at once.
    BelowMinSeq {
        /// The lowest sequence number the roster accepts from this node.
        min: RecordSeq,
    },
    /// The roster gives a WireGuard key that the record claims to a spoke or to an invite.
    KeyHeld {
        /// The key.
        key: WgPublicKey,
        /// The roster entry that holds it.
        holder: KeyHolder,
    },
}

impl fmt::Display for RecordDrop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAMember => f.write_str("its node is no member"),
            Self::IdentityKey => f.write_str("its node has another identity key"),
            Self::BelowMinSeq { min } => write!(f, "its sequence number is below the minimum {min}"),
            Self::KeyHeld { key, holder } => write!(f, "its WireGuard key {key} is held by {holder}"),
        }
    }
}

/// What an applied node record changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordChange {
    /// The node whose record it is.
    pub node: NodeId,
    /// The sequence number of the record now held.
    pub seq: RecordSeq,
    /// The sequence number of the record it replaced, in force or held, or `None` if the state held none
    /// for this node.
    pub replaced: Option<RecordSeq>,
    /// Whether the record is in force. It is always, for a record that arrived; only a state rebuilt from
    /// what it saved holds a record out of force from the start (DESIGN.md section 4.4).
    pub in_force: bool,
}

/// What an applied freshness statement changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessChange {
    /// The witness that signed the statement.
    pub witness: NodeId,
    /// The time of the statement now held.
    pub time: WallTime,
    /// The time of the statement it replaced, or `None` if the state held none of this witness.
    pub replaced: Option<WallTime>,
}

/// What an applied mesh CRL changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrlChange {
    /// The sequence number of the CRL now held.
    pub number: CrlNumber,
    /// The sequence number of the CRL it replaced, or `None` if no CRL was held before.
    pub replaced: Option<CrlNumber>,
    /// Number of revocation entries in the newly applied CRL.
    pub entries: usize,
    /// The alarm this CRL raised: [`Alarm::CrlConflict`] when replacing a distinct equal-number CRL.
    pub alarm: Option<Alarm>,
}

/// What holds a WireGuard public key, so that no node record of another node may claim it (DESIGN.md
/// section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyHolder {
    /// The node record of this member, as its mesh key, its gateway key or its announced next key.
    Record(NodeId),
    /// The roster entry of this spoke.
    Spoke(NodeId),
    /// The roster entry of this invite.
    Invite(NodeId),
}

impl fmt::Display for KeyHolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(node) => write!(f, "the record of node {node}"),
            Self::Spoke(node) => write!(f, "spoke {node}"),
            Self::Invite(node) => write!(f, "invite {node}"),
        }
    }
}

/// Something the owner must be told about: signed objects that contradict each other, or a member that
/// runs a version the roster has outgrown (DESIGN.md section 3.2). An alarm stops nothing. The node keeps a
/// safe state, says so, and goes on applying updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alarm {
    /// One authority signed two different rosters with one serial: racing signers, a restored backup or a
    /// stolen key. The node acts on what the rosters have in common until a higher serial settles it.
    Equivocation {
        /// The serial the rosters share.
        serial: Serial,
        /// The key id of the authority that signed them.
        signer: KeyId,
        /// How many different rosters of this serial the node holds.
        rosters: usize,
        /// The lowest of their hashes: policy and parameters are taken from that roster.
        lowest: RosterHash,
    },
    /// A node signed two different records with one sequence number. The node keeps the one it had.
    RecordConflict {
        /// The node whose identity key signed both.
        node: NodeId,
        /// The sequence number they share.
        seq: RecordSeq,
    },
    /// A record claims a WireGuard key that is already held. The node keeps what it had.
    KeyClaim {
        /// The key.
        key: WgPublicKey,
        /// What holds it.
        holder: KeyHolder,
        /// The node whose record claimed it.
        claimant: NodeId,
    },
    /// The record of a member in force states a capability below the roster's `min_cap`: that node runs a
    /// version older than the roster asks for. Its record is taken and its peer kept, and `status` says it
    /// needs an upgrade ([`TrustState::upgrade_required`](crate::TrustState::upgrade_required)).
    UpgradeRequired {
        /// The member.
        node: NodeId,
        /// The capability its record states.
        cap: u32,
        /// The capability the roster asks for.
        min_cap: u32,
    },
    /// Two different CRLs were signed with the same sequence number.
    CrlConflict {
        /// The conflicting CRL sequence number.
        number: CrlNumber,
    },
    /// A member's WireGuard mesh key has reached the 90-day soft-rotation threshold and is in its grace
    /// window before mandatory expiration at 360 days.
    KeyRotationDue {
        /// The member whose key is due for rotation.
        node: NodeId,
        /// When the key was originally created/activated.
        key_issued_at: WallTime,
        /// Mandatory hard expiration deadline (`key_issued_at + 360 days`).
        expires_at: WallTime,
    },
}

impl fmt::Display for Alarm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Equivocation {
                serial,
                signer,
                rosters,
                lowest,
            } => write!(
                f,
                "equivocation: key {signer} signed {rosters} different rosters with serial {serial}, \
                 the lowest hash is {lowest}"
            ),
            Self::RecordConflict { node, seq } => {
                write!(
                    f,
                    "node {node} signed two different records with sequence number {seq}"
                )
            }
            Self::KeyClaim {
                key,
                holder,
                claimant,
            } => write!(
                f,
                "a record of node {claimant} claims WireGuard key {key}, which {holder} holds"
            ),
            Self::UpgradeRequired { node, cap, min_cap } => write!(
                f,
                "upgrade required: node {node} states capability {cap} and the roster asks for {min_cap}"
            ),
            Self::CrlConflict { number } => write!(
                f,
                "CRL conflict: two different revocation lists share CRL number {number}"
            ),
            Self::KeyRotationDue {
                node,
                key_issued_at,
                expires_at,
            } => write!(
                f,
                "key rotation due: node {node} key issued at {key_issued_at} reaches mandatory expiration at \
                 {expires_at}"
            ),
        }
    }
}
