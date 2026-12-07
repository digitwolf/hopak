//! The signed state of a mesh as one node holds it: the roster, the rosters that changed the authority
//! set, the node records and the freshness statements (DESIGN.md sections 3.2, 4.4 and 10.3).
//!
//! [`TrustState`] is a state machine without I/O. Signed objects go in through one function for each kind;
//! each returns what changed or why the object was refused. Nothing in here reads a clock: an object is
//! taken or refused for what it says and for what the state holds, never for the time of day. The wall
//! clock is an argument of the questions that depend on it: whether an invite is open, whether a spoke or
//! a record has lapsed, whether the roster is fresh. So the state is a function of the objects it was
//! given, and saving it means saving those objects.
//!
//! The rules live in the submodules, one for each kind of object: `roster`, `record`, `enrol`, `spoke` and
//! `fresh`.

use std::collections::{BTreeMap, BTreeSet};
use std::iter;

use hopak_proto::{
    FreshnessMode, FreshnessStmt, Invite, KeyId, Member, MeshId, NodeId, NodeRecord, RecordSeq,
    RevocationList, Roles, Roster, RosterHash, Serial, SigPublicKey, Spoke, WallTime, WgPublicKey, wire,
};

use crate::anchor::Anchor;
use crate::error::{CrlRejection, FreshnessRejection, RecordRejection, RosterRejection};
use crate::outcome::{
    Alarm, Applied, CrlOutcome, DroppedRecord, FreshnessOutcome, KeyHolder, RecordOutcome, RosterOutcome,
};
use crate::signed::{Signed, Verified};

mod crl;
mod enrol;
mod fresh;
mod record;
mod roster;
mod spoke;

pub use enrol::{Confirmation, Enrolment};
pub use fresh::{Freshness, FreshnessVerdict, MAX_FRESHNESS_FUTURE_SKEW_SECS};
pub use record::{PeerDrop, PeerStanding};
pub use spoke::SpokeStanding;

/// How many different rosters with one serial, all signed by one authority, a node keeps (DESIGN.md
/// section 3.2). Honest causes, racing signers and a restored backup, make two. Only the holder of an
/// authority key can make more, and each may take 128 KiB, so a further one is refused. Up to this number
/// the order in which the rosters arrive changes nothing; past it a node holds the ones it saw first.
pub const MAX_CONTENDERS: usize = 4;

/// How many serials of bridges a node keeps on its path (DESIGN.md section 3.2): rosters kept only because
/// the last roster kept lies more than 2^32 serials below their successor. Beyond this number the oldest go.
/// An honest mesh never needs one, since a serial rises by one at a time; an authority that steps by the
/// whole bound each time could otherwise make every node keep every roster it signs. A node that fell
/// behind by more than this many bridges re-joins, or syncs from a peer that holds the path.
pub const MAX_BRIDGES: usize = 8;

/// Whether objects arrive from outside or are read back from what this state saved.
///
/// The rules are the same in both, but for two that exist because a node cannot see the past: a successor
/// further than the step bound is taken when the state is rebuilt, because the path it saved may lack a
/// bridge that [`MAX_BRIDGES`] made it drop; and a record that is not in force is held again, because that
/// is how it was saved (DESIGN.md sections 3.2 and 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// An object from the network, the admin tool or a peer.
    Live,
    /// An object of the cache, applied to an empty state by [`TrustState::restore`].
    Rebuild,
}

/// A roster kept on the path, and whether it is kept only as a bridge (DESIGN.md section 3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Kept {
    roster: Verified<Roster>,
    /// Kept only because the step bound needs it: not pinned, and its serial did not change the authority
    /// list. Bridges beyond [`MAX_BRIDGES`] serials are dropped, oldest first.
    bridge: bool,
}

/// Whose records the state keeps in force for a node id: the identity key that signs them and the lowest
/// sequence number taken (DESIGN.md sections 3.2 and 10.3).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordSigner {
    node: NodeId,
    key: SigPublicKey,
    min: RecordSeq,
}

/// What [`TrustState::withheld`] gives while there is nothing to withhold.
static NOTHING_WITHHELD: BTreeSet<NodeId> = BTreeSet::new();

/// A verified roster with its hash, which orders the rosters of one serial.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    roster: Verified<Roster>,
    hash: RosterHash,
}

/// What judges the rosters of one serial: the authorities in force before that serial, in rank order, and
/// the pin of a join token while the serial is the first one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Judges {
    keys: Vec<SigPublicKey>,
    pin: Option<RosterHash>,
}

/// What the rosters held at one serial have in common (DESIGN.md section 3.2). With one roster that is the
/// roster itself.
#[derive(Debug, Clone, PartialEq, Eq)]
struct View {
    /// The authorities that every roster lists, in the order of the roster with the lowest hash. They
    /// judge the next serial.
    authorities: Vec<SigPublicKey>,
    /// The members, spokes and invites of the roster with the lowest hash that some other roster does not
    /// hold as they are, and the spokes of such a member.
    withheld: BTreeSet<NodeId>,
}

/// The serial a node is at: the rosters it holds there and what follows from them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Head {
    judges: Judges,
    /// The rank, among the judges, of the key that signed the rosters held.
    rank: usize,
    /// The roster with the lowest hash, from which policy and parameters are taken.
    base: Held,
    /// The other rosters of this serial, signed by the same key, in the rising order of their hashes.
    rivals: Vec<Held>,
    view: View,
}

impl Head {
    /// The roster the node acts on.
    fn roster(&self) -> &Roster {
        self.base.roster.object()
    }

    /// The serial of every roster held here.
    fn serial(&self) -> Serial {
        self.roster().serial()
    }

    /// The rosters held, in the rising order of their hashes.
    fn held(&self) -> impl Iterator<Item = &Held> {
        iter::once(&self.base).chain(&self.rivals)
    }

    /// Whether a roster with this hash is held.
    fn holds(&self, hash: RosterHash) -> bool {
        self.held().any(|held| held.hash == hash)
    }

    /// Whether the rosters held agree on the entry with this node id.
    fn agreed(&self, node: NodeId) -> bool {
        !self.view.withheld.contains(&node)
    }

    /// The member with this node id, if the rosters held agree on it.
    fn member(&self, node: NodeId) -> Option<&Member> {
        self.roster().member(node).filter(|_| self.agreed(node))
    }

    /// The spoke with this node id, if the rosters held agree on it.
    fn spoke(&self, node: NodeId) -> Option<&Spoke> {
        self.roster().spoke(node).filter(|_| self.agreed(node))
    }

    /// The invite with this node id, if the rosters held agree on it.
    fn invite(&self, node: NodeId) -> Option<&Invite> {
        self.roster().invite(node).filter(|_| self.agreed(node))
    }

    /// The member whose identity key has this key id, if the rosters held agree on it.
    fn member_by_key_id(&self, key_id: KeyId) -> Option<&Member> {
        self.roster()
            .member_by_key_id(key_id)
            .filter(|member| self.agreed(member.node_id()))
    }

    /// The invite whose credential key has this key id, if the rosters held agree on it.
    fn invite_by_key_id(&self, key_id: KeyId) -> Option<&Invite> {
        self.roster()
            .invite_by_key_id(key_id)
            .filter(|invite| self.agreed(invite.node_id()))
    }

    /// Whether this node is a member with the relay role or the coordinator role: one of the hosts a node
    /// needs in order to fetch and publish signed objects (DESIGN.md sections 3.2 and 10.3).
    fn is_static_host(&self, node: NodeId) -> bool {
        self.member(node).is_some_and(|member| {
            let roles = member.roles();
            roles.contains(Roles::RELAY) || roles.contains(Roles::COORDINATOR)
        })
    }

    /// Whether every roster held here lists this node as a member with the relay or the coordinator role
    /// and with one identity key, while the rosters disagree about some other field of its entry: a host
    /// that stays a peer restricted to the control and sync ports (DESIGN.md section 3.2). Its key is
    /// returned, with the highest `min_record_seq` any of the rosters sets for it.
    fn contested_host(&self, node: NodeId) -> Option<RecordSigner> {
        if self.agreed(node) {
            return None;
        }
        let key = self.roster().member(node)?.identity_key();
        let mut min = RecordSeq::from(0);
        for held in self.held() {
            let member = held.roster.object().member(node)?;
            let roles = member.roles();
            let is_host = roles.contains(Roles::RELAY) || roles.contains(Roles::COORDINATOR);
            if !is_host || member.identity_key() != key {
                return None;
            }
            min = min.max(member.min_record_seq());
        }
        Some(RecordSigner { node, key, min })
    }

    /// Whose records are in force for this node id: a member in force, or a contested host.
    fn record_signer(&self, node: NodeId) -> Option<RecordSigner> {
        match self.member(node) {
            Some(member) => Some(RecordSigner {
                node,
                key: member.identity_key(),
                min: member.min_record_seq(),
            }),
            None => self.contested_host(node),
        }
    }

    /// [`Self::record_signer`] by the key id of the identity key.
    fn record_signer_by_key_id(&self, key_id: KeyId) -> Option<RecordSigner> {
        let node = self.roster().member_by_key_id(key_id)?.node_id();
        self.record_signer(node)
    }

    /// Whether some roster held here lists this node as a member, in force or not.
    fn lists_member(&self, node: NodeId) -> bool {
        self.held()
            .any(|held| held.roster.object().member(node).is_some())
    }

    /// The spoke or the invite that holds this WireGuard key in any roster held here. Every roster counts,
    /// not only what they have in common: a key that one of them gives away is not free.
    fn roster_key_holder(&self, key: WgPublicKey) -> Option<KeyHolder> {
        self.held().find_map(|held| {
            let roster = held.roster.object();
            let spoke = roster.spokes().iter().find(|spoke| spoke.wg_key() == key);
            let invite = roster.invites().iter().find(|invite| invite.wg_key() == key);
            spoke
                .map(|spoke| KeyHolder::Spoke(spoke.node_id()))
                .or_else(|| invite.map(|invite| KeyHolder::Invite(invite.node_id())))
        })
    }

    /// The alarm that stands while more than one roster is held here.
    fn equivocation(&self) -> Option<Alarm> {
        if self.rivals.is_empty() {
            return None;
        }
        Some(Alarm::Equivocation {
            serial: self.serial(),
            signer: self.base.roster.signer().key_id(),
            rosters: 1 + self.rivals.len(),
            lowest: self.base.hash,
        })
    }
}

/// Signed objects as they travel and as they are stored: the three lists of an `Update` (DESIGN.md section
/// 13.3), and what [`TrustState::save`] hands to the cache.
///
/// Nothing in a batch is verified. [`TrustState::apply_batch`] verifies each object as it applies it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Batch {
    /// Rosters, in rising order of their serials: the path of rosters that changed the authority set, then
    /// the current one.
    pub rosters: Vec<wire::Signed>,
    /// Node records.
    pub records: Vec<wire::Signed>,
    /// Freshness statements.
    pub freshness: Vec<wire::Signed>,
    /// Authority-signed mesh CRLs.
    pub crls: Vec<wire::Signed>,
}

/// What became of each object of a [`Batch`], in the order of its lists.
#[derive(Debug)]
pub struct BatchReport {
    /// One outcome for each roster.
    pub rosters: Vec<RosterOutcome>,
    /// One outcome for each node record.
    pub records: Vec<RecordOutcome>,
    /// One outcome for each freshness statement.
    pub freshness: Vec<FreshnessOutcome>,
    /// One outcome for each mesh CRL.
    pub crls: Vec<CrlOutcome>,
}

impl BatchReport {
    /// Whether any object changed the state, so that the netmap is rebuilt and the cache written.
    pub fn is_changed(&self) -> bool {
        self.rosters.iter().flatten().any(Applied::is_changed)
            || self.records.iter().flatten().any(Applied::is_changed)
            || self.freshness.iter().flatten().any(Applied::is_changed)
            || self.crls.iter().flatten().any(Applied::is_changed)
    }

    /// How many objects were refused.
    pub fn refused(&self) -> usize {
        let rosters = self.rosters.iter().filter(|outcome| outcome.is_err()).count();
        let records = self.records.iter().filter(|outcome| outcome.is_err()).count();
        let freshness = self.freshness.iter().filter(|outcome| outcome.is_err()).count();
        let crls = self.crls.iter().filter(|outcome| outcome.is_err()).count();
        rosters + records + freshness + crls
    }

    /// The alarms the batch raised, rosters first.
    pub fn alarms(&self) -> impl Iterator<Item = Alarm> {
        let rosters = self.rosters.iter().flatten().filter_map(|applied| match applied {
            Applied::Changed(change) => change.alarm,
            Applied::Unchanged => None,
        });
        let records = self
            .records
            .iter()
            .filter_map(|outcome| outcome.as_ref().err().and_then(RecordRejection::alarm));
        let crls = self.crls.iter().filter_map(|outcome| match outcome {
            Ok(Applied::Changed(change)) => change.alarm,
            Ok(Applied::Unchanged) => None,
            Err(rejection) => rejection.alarm(),
        });
        rosters.chain(records).chain(crls)
    }
}

/// The signed state of one mesh as one node holds it, and the rules by which it changes (DESIGN.md
/// sections 3.2 to 3.4, 9 and 10.3).
///
/// It holds verified objects only: the roster, or the rosters, of the serial the node is at; the earlier
/// rosters that set the authority list, which are the path a node that fell behind needs; one node record for
/// each member, and one for each node id whose record a roster change took out of force, kept as the floor of
/// its sequence number; one freshness statement for each witness. Each object entered through an `apply_`
/// function, which checked its signature against a key the state already trusted and then the rules of its
/// kind.
///
/// | Need | Use |
/// |---|---|
/// | Start from an authority key or a join token | [`TrustState::new`] with an [`Anchor`] |
/// | Take what arrived | [`Self::apply_roster`], [`Self::apply_record`], [`Self::apply_freshness`] |
/// | Take a whole `Update` | [`Self::apply_batch`] |
/// | Judge a redemption and its first record | [`Self::verify_redemption`], [`Self::verify_enrolment`] |
/// | Read membership | [`Self::roster`] with [`Self::withheld`]; [`Self::member`], [`Self::members`] |
/// | Decide what a peer entry may be | [`Self::peer_standing`] |
/// | Decide whether a gateway installs a spoke | [`Self::admit_spoke`], [`Self::spoke_standing`] |
/// | Decide whether the roster is fresh | [`Self::freshness`] |
/// | Know when to look again | [`Self::next_expiry`] |
/// | Serve a node that fell behind | [`Self::rosters_since`] |
/// | Write the cache and read it back | [`Self::save`], [`Self::restore`] |
///
/// # What the clock decides
///
/// No `apply_` function takes a time. Whether an object is taken depends on the object and on the state,
/// so two nodes that were given the same objects hold the same state, and a state that was saved and read
/// back is the same state. What the wall clock decides is asked with a time: a lapsed record stays in the
/// state, because its key is the last one known for that node, and [`Self::peer_standing`] says what may
/// be done with it now.
///
/// # Example
///
/// ```
/// use hopak_proto::signed::encode_payload;
/// use hopak_proto::{MeshId, Roles, Roster, wire};
/// use hopak_trust::{Anchor, Applied, AuthoritySecretKey, IdentitySecretKey, RosterRejection, TrustState};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mesh = MeshId::from_bytes([7; 32]);
/// // The keys are made up for the example.
/// let authority = AuthoritySecretKey::from_bytes(&[0xA1; 32]);
/// let hub = IdentitySecretKey::from_bytes(&[0xB1; 32]);
/// let roster = |serial| -> Result<Roster, Box<dyn std::error::Error>> {
///     let message = wire::Roster {
///         format: 1,
///         mesh_id: mesh.into(),
///         serial,
///         issued_at: 1_800_000_000,
///         authorities: vec![authority.public_key().to_wire()],
///         params: Some(wire::Params {
///             mesh4: "100.80.7.0/24".into(),
///             mtu: 1280,
///             dns_suffix: "mesh.internal".into(),
///             min_cap: 1,
///             freshness_mode: 1,
///             freshness_ttl_s: 14 * 24 * 3600,
///             freshness_quorum: 1,
///             pq_mode: 0,
///             control_port: 8765,
///             sync_port: 8767,
///         }),
///         members: vec![wire::Member {
///             node_id: 1,
///             name: "hub".into(),
///             identity_pub: hub.public_key().to_wire(),
///             roles: Roles::ALL.bits(),
///             ..Default::default()
///         }],
///         ..Default::default()
///     };
///     Ok(Roster::from_payload(encode_payload(&message)?)?)
/// };
///
/// // The machine that ran `init` knows the authority key and nothing else.
/// let mut state = TrustState::new(mesh, Anchor::AuthorityKey { key: authority.public_key() });
/// assert!(state.apply_roster(authority.sign(&roster(1)?))?.is_changed());
/// assert!(state.apply_roster(authority.sign(&roster(2)?))?.is_changed());
/// assert_eq!(state.serial().map(u64::from), Some(2));
///
/// // The same roster again changes nothing, an older one is refused, and so is one that a key outside
/// // the authorities signed.
/// assert_eq!(state.apply_roster(authority.sign(&roster(2)?))?, Applied::Unchanged);
/// let replayed = state.apply_roster(authority.sign(&roster(1)?));
/// assert!(matches!(replayed, Err(RosterRejection::Rollback { .. })));
/// let stranger = AuthoritySecretKey::from_bytes(&[0xC1; 32]);
/// let forged = state.apply_roster(stranger.sign(&roster(3)?));
/// assert!(matches!(forged, Err(RosterRejection::UnknownSigner { .. })));
/// assert_eq!(state.serial().map(u64::from), Some(2));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustState {
    mesh: MeshId,
    anchor: Anchor,
    /// Rosters below the serial of the head, in rising order of serial and then of hash: those whose
    /// serial set the authority list in force, the pinned roster of a join token, and those kept so that
    /// no two neighbours are further apart than a successor may step.
    path: Vec<Kept>,
    head: Option<Head>,
    /// The record in force for each member, lapsed or not.
    records: BTreeMap<NodeId, Verified<NodeRecord>>,
    /// Records that are not in force and are kept as the floor of their node's sequence number: at most one
    /// for each node id, never for a node id that has one in force (DESIGN.md section 3.2).
    held: BTreeMap<NodeId, Verified<NodeRecord>>,
    /// The newest statement of each witness about a roster held at the head.
    statements: BTreeMap<NodeId, Verified<FreshnessStmt>>,
    /// The active authority-signed mesh CRL, if any.
    crl: Option<Verified<RevocationList>>,
}

impl TrustState {
    /// A state that holds nothing yet, for the mesh `mesh`, whose first roster `anchor` will judge.
    pub fn new(mesh: MeshId, anchor: Anchor) -> Self {
        Self {
            mesh,
            anchor,
            path: Vec::new(),
            head: None,
            records: BTreeMap::new(),
            held: BTreeMap::new(),
            statements: BTreeMap::new(),
            crl: None,
        }
    }

    /// The mesh this state belongs to. Every object in it was signed for this mesh.
    #[inline]
    pub fn mesh_id(&self) -> MeshId {
        self.mesh
    }

    /// The anchor the state was created with.
    #[inline]
    pub fn anchor(&self) -> Anchor {
        self.anchor.clone()
    }

    /// The roster the node acts on, or `None` before the first one.
    ///
    /// While rosters of one serial contradict each other ([`Self::equivocation`]) this is the one with the
    /// lowest hash, and it is not the whole truth: the entries in [`Self::withheld`] are not in force.
    /// Policy, parameters and tombstones are read from it; membership is read through [`Self::member`],
    /// [`Self::spoke`], [`Self::invite`] and the iterators beside them, or from here with the withheld
    /// entries taken out, as the policy compiler's `Compiled::without` does.
    pub fn roster(&self) -> Option<&Verified<Roster>> {
        self.head.as_ref().map(|head| &head.base.roster)
    }

    /// The serial of the roster the node acts on.
    pub fn serial(&self) -> Option<Serial> {
        self.head.as_ref().map(Head::serial)
    }

    /// The hash of the roster the node acts on.
    pub fn hash(&self) -> Option<RosterHash> {
        self.head.as_ref().map(|head| head.base.hash)
    }

    /// The authorities that may sign the next roster, in rank order: those of [`Self::roster`], or, while
    /// rosters of one serial contradict each other, those that all of them list. Empty before the first
    /// roster, and empty when such rosters share no authority, in which case no successor is accepted.
    pub fn authorities(&self) -> &[SigPublicKey] {
        self.head
            .as_ref()
            .map(|head| head.view.authorities.as_slice())
            .unwrap_or(&[])
    }

    /// The node ids of [`Self::roster`] that are not in force: members, spokes and invites that another
    /// roster of the same serial does not hold exactly as they are, and the spokes of such a member. Empty
    /// unless [`Self::equivocation`] stands.
    pub fn withheld(&self) -> &BTreeSet<NodeId> {
        self.head
            .as_ref()
            .map(|head| &head.view.withheld)
            .unwrap_or(&NOTHING_WITHHELD)
    }

    /// The alarm that stands while the node holds more than one roster at its serial. The next serial
    /// settles it.
    pub fn equivocation(&self) -> Option<Alarm> {
        self.head.as_ref().and_then(Head::equivocation)
    }

    /// Whether the current roster serial is contested (more than one distinct rival roster is held at the
    /// current serial).
    pub fn is_contested(&self) -> bool {
        self.head.as_ref().is_some_and(|head| !head.rivals.is_empty())
    }

    /// Whether the current serial holds rival rosters whose `policy_toml` texts differ.
    ///
    /// When true, callers (such as the netmap builder in `hopak-core`) must fail closed rather than relying
    /// on the lowest-hash rival's policy text, preventing a compromised authority from hash-grinding a
    /// permissive policy.
    pub fn has_contested_policy(&self) -> bool {
        let Some(head) = self.head.as_ref() else {
            return false;
        };
        let base_policy = head.base.roster.object().policy_toml();
        head.rivals
            .iter()
            .any(|rival| rival.roster.object().policy_toml() != base_policy)
    }

    /// Whether the current serial holds rival rosters whose mesh `params` differ.
    pub fn has_contested_params(&self) -> bool {
        let Some(head) = self.head.as_ref() else {
            return false;
        };
        let base_params = head.base.roster.object().params();
        head.rivals
            .iter()
            .any(|rival| rival.roster.object().params() != base_params)
    }

    /// The strictest freshness mode across all rosters held at the current serial (`Enforce` dominates
    /// `Warn`), or `None` before the first roster. Prevents a rival roster with a lower hash from weakening
    /// `FreshnessMode::Enforce` to `Warn`.
    pub fn strictest_freshness_mode(&self) -> Option<FreshnessMode> {
        self.strictest_freshness_params().map(|(mode, _, _)| mode)
    }

    /// The strictest `(freshness_mode, freshness_ttl_s, freshness_quorum)` across all rosters held at the
    /// current serial: `Enforce` dominates `Warn`, minimum `ttl_s`, and maximum `quorum`.
    pub fn strictest_freshness_params(&self) -> Option<(FreshnessMode, u32, u32)> {
        self.head.as_ref().map(Head::strictest_freshness_params)
    }

    /// The member with this node id, if it is in force.
    pub fn member(&self, node: NodeId) -> Option<&Member> {
        self.head.as_ref()?.member(node)
    }

    /// The entry of a contested host: a member that every roster of the serial lists with the relay or the
    /// coordinator role and with one identity key, while they disagree about some other field of its entry
    /// (DESIGN.md section 3.2). It is not in force, so [`Self::member`] and [`Self::members`] leave it out,
    /// and it is no peer of anyone in full; it stays a peer restricted to the control and sync ports, on
    /// its last known key, in both directions ([`Self::peer_standing`]), because the roster that settles
    /// the serial comes from such a host. The entry given is that of [`Self::roster`].
    ///
    /// `None` for a member in force, for one whose entry is withheld without being such a host, and for a
    /// node id no roster lists: [`Self::withheld`] tells the last two apart.
    pub fn contested_host(&self, node: NodeId) -> Option<&Member> {
        let head = self.head.as_ref()?;
        head.contested_host(node)?;
        head.roster().member(node)
    }

    /// The spoke with this node id, if it is in force. Whether it has lapsed is [`Self::spoke_standing`]'s
    /// to say.
    pub fn spoke(&self, node: NodeId) -> Option<&Spoke> {
        self.head.as_ref()?.spoke(node)
    }

    /// The invite with this node id, if it is in force. Whether it has lapsed depends on the clock:
    /// [`Self::open_invites`].
    pub fn invite(&self, node: NodeId) -> Option<&Invite> {
        self.head.as_ref()?.invite(node)
    }

    /// The members in force, in the order of the roster.
    pub fn members(&self) -> impl Iterator<Item = &Member> {
        self.head.iter().flat_map(|head| {
            let members = head.roster().members().iter();
            members.filter(move |member| head.agreed(member.node_id()))
        })
    }

    /// The spokes in force, lapsed or not, in the order of the roster.
    pub fn spokes(&self) -> impl Iterator<Item = &Spoke> {
        self.head.iter().flat_map(|head| {
            let spokes = head.roster().spokes().iter();
            spokes.filter(move |spoke| head.agreed(spoke.node_id()))
        })
    }

    /// The invites in force, lapsed or not, in the order of the roster.
    pub fn invites(&self) -> impl Iterator<Item = &Invite> {
        self.head.iter().flat_map(|head| {
            let invites = head.roster().invites().iter();
            invites.filter(move |invite| head.agreed(invite.node_id()))
        })
    }

    /// The node record in force for this member, lapsed or not. [`Self::peer_standing`] says what it is
    /// good for at a given time.
    ///
    /// A record that the state holds out of force, as the floor of its node's sequence number (DESIGN.md
    /// section 3.2), is not given here: it is in no netmap. It is saved with the rest.
    pub fn record(&self, node: NodeId) -> Option<&Verified<NodeRecord>> {
        self.records.get(&node)
    }

    /// The node records in force, in the order of their node ids. Each belongs to a member in force, or to
    /// a contested host ([`Self::contested_host`]), and is signed by that member's identity key.
    pub fn records(&self) -> impl Iterator<Item = &Verified<NodeRecord>> {
        self.records.values()
    }

    /// The freshness statements held, in the order of their witnesses' node ids: the newest of each
    /// witness, each about a roster held at the current serial.
    pub fn statements(&self) -> impl Iterator<Item = &Verified<FreshnessStmt>> {
        self.statements.values()
    }

    /// The rosters a node needs that holds serial `serial`: every roster kept from that serial on, then
    /// the roster or rosters of the current serial, in rising order (DESIGN.md section 3.2).
    ///
    /// The kept rosters are the path: above all those that changed the authority set, so a node that fell
    /// behind across such a change can follow from one to the next, each signed by an authority of the
    /// one before. Rosters with `serial` itself are included: the asking node may lack one of them. With
    /// serial 0, which no roster has, this is every roster the state holds.
    pub fn rosters_since(&self, serial: Serial) -> impl Iterator<Item = &Verified<Roster>> {
        let kept = self.path.iter().map(|kept| &kept.roster);
        let current = self.head.iter().flat_map(Head::held).map(|held| &held.roster);
        kept.chain(current)
            .filter(move |roster| roster.object().serial() >= serial)
    }

    /// The earliest time after `now` at which something the state holds lapses without any new object: a
    /// node record, a spoke, an invite, or the freshness of the roster. A driver looks again then
    /// (DESIGN.md section 12.2).
    pub fn next_expiry(&self, now: WallTime) -> Option<WallTime> {
        let records = self.records.values().map(|record| record.object().not_after());
        let key_expiries = self
            .records
            .values()
            .filter_map(|record| record.object().key_expires_at());
        let spokes = self.spokes().filter_map(Spoke::not_after);
        let invites = self.invites().map(Invite::not_after);
        let stale = self.freshness(now).and_then(|freshness| freshness.stale_from());
        let crl_next = self.crl.as_ref().map(|crl| crl.object().next_update());
        records
            .chain(key_expiries)
            .chain(spokes)
            .chain(invites)
            .chain(stale)
            .chain(crl_next)
            .filter(|time| *time > now)
            .min()
    }

    /// Whether every roster held at the current serial lists this node as a member with this identity key
    /// and a `min_record_seq` of at most `seq`: what a record that is not in force needs to stay held, and
    /// to be held again when the state is rebuilt (DESIGN.md section 3.2).
    ///
    /// Every roster, and not some: rosters of one serial may arrive in any order, and the first of them
    /// may be one that lacks the member, or sets a minimum above the record, which leaves the record
    /// nothing to be held by. Asking all of them gives the same answer in every order, because each roster
    /// that arrives can only narrow it.
    fn lists(&self, node: NodeId, key: &SigPublicKey, seq: RecordSeq) -> bool {
        self.head.as_ref().is_some_and(|head| {
            head.held().all(|held| {
                let member = held.roster.object().member(node);
                member.is_some_and(|member| member.identity_key() == *key && member.min_record_seq() <= seq)
            })
        })
    }

    /// The identity key with this key id of a member of the roster the node acts on.
    fn listed_key(&self, key_id: KeyId) -> Option<SigPublicKey> {
        let head = self.head.as_ref()?;
        head.roster().member_by_key_id(key_id).map(Member::identity_key)
    }

    /// Whether a record that the rosters held do not admit is held as the floor of its node's sequence
    /// number: [`Self::lists`] says so for its node, its signer and its sequence number. A record below the
    /// member's minimum is not: the roster is the floor then.
    fn holds_back(&self, record: &Verified<NodeRecord>) -> bool {
        let object = record.object();
        self.lists(object.node_id(), &record.signer(), object.seq())
    }

    /// Judges again what the state holds after the rosters changed (DESIGN.md section 3.2). A record in
    /// force that the rosters no longer admit leaves force, and is held if every roster of the serial lists
    /// its node with the key that signed it and a minimum it meets; a held record that they admit again is
    /// in force again; a held record that some roster no longer lists so goes. Freshness statements about a
    /// roster that is gone, or from a node that is no witness any more, go. Returns the records that left
    /// force, those that came back, and the witnesses whose statements went, each in the order of the node
    /// ids.
    fn reconcile(&mut self) -> (Vec<DroppedRecord>, Vec<NodeId>, Vec<NodeId>) {
        let (mut dropped, mut reinstated, mut statements) = (Vec::new(), Vec::new(), Vec::new());
        let Some(head) = self.head.as_ref() else {
            return (dropped, reinstated, statements);
        };
        // Each record is judged on its own, against the rosters alone, so the result does not depend on
        // the order of the records. The moves are made once every record has been judged.
        let mut leave = Vec::new();
        for (&node, record) in &self.records {
            if let Err(reason) = head.admits(record) {
                let kept = self.holds_back(record);
                dropped.push(DroppedRecord {
                    node,
                    reason,
                    held: kept,
                });
                leave.push((node, kept));
            }
        }
        let mut back = Vec::new();
        let mut forget = Vec::new();
        for (&node, record) in &self.held {
            match head.admits(record) {
                Ok(()) => back.push(node),
                Err(_) if self.holds_back(record) => {}
                Err(_) => forget.push(node),
            }
        }
        let witnesses = self.statements.iter();
        let gone: Vec<NodeId> = witnesses
            .filter(|(witness, statement)| !head.counts(**witness, statement))
            .map(|(witness, _)| *witness)
            .collect();
        for (node, kept) in leave {
            if let Some(record) = self.records.remove(&node)
                && kept
            {
                self.held.insert(node, record);
            }
        }
        for node in back {
            if let Some(record) = self.held.remove(&node) {
                self.records.insert(node, record);
                reinstated.push(node);
            }
        }
        for node in forget {
            self.held.remove(&node);
        }
        for witness in gone {
            self.statements.remove(&witness);
            statements.push(witness);
        }
        // Evict the active CRL whenever its signer is no longer an agreed authority in force: removing a
        // compromised rank-1 authority in Roster S+1 atomically purges its CRL and preserves the
        // `save()`/`restore()` zero-refusal invariant (DESIGN.md section 4.4).
        if let Some(crl) = &self.crl
            && !self
                .head
                .as_ref()
                .is_some_and(|head| head.view.authorities.contains(&crl.signer()))
        {
            self.crl = None;
        }
        (dropped, reinstated, statements)
    }

    /// Applies the objects of one `Update`: the rosters in their order, then the node records, then the
    /// freshness statements, then any mesh CRLs.
    ///
    /// The order is the rule of DESIGN.md section 3.2 for a roster that raises a member's
    /// `min_record_seq`: it arrives with the member's new record, the roster is applied first, and the
    /// netmap is built once, after the batch, so the node is never seen without a record. An object that
    /// is refused does not stop the ones after it.
    pub fn apply_batch(&mut self, batch: Batch) -> BatchReport {
        self.apply_batch_in(batch, None, Mode::Live)
    }

    /// Like [`Self::apply_batch`], while also rejecting witness freshness statements stamped further than
    /// [`crate::MAX_FRESHNESS_FUTURE_SKEW_SECS`] ahead of `now`.
    ///
    /// Live callers that hold a wall clock (coordinator and daemons) should prefer this method so a
    /// compromised witness cannot poison its statement slot with a far-future timestamp.
    pub fn apply_batch_at(&mut self, batch: Batch, now: WallTime) -> BatchReport {
        self.apply_batch_in(batch, Some(now), Mode::Live)
    }

    /// [`Self::apply_batch`], in a mode.
    fn apply_batch_in(&mut self, batch: Batch, now: Option<WallTime>, mode: Mode) -> BatchReport {
        let rosters = batch.rosters.into_iter().map(|wire| {
            let signed = Signed::from_wire(wire).map_err(|source| RosterRejection::NotVerified { source })?;
            self.apply_roster_in(signed, mode)
        });
        let rosters = rosters.collect();
        let records = batch.records.into_iter().map(|wire| {
            let signed = Signed::from_wire(wire).map_err(|source| RecordRejection::NotVerified { source })?;
            self.apply_record_in(signed, mode)
        });
        let records = records.collect();
        let freshness = batch.freshness.into_iter().map(|wire| {
            let signed =
                Signed::from_wire(wire).map_err(|source| FreshnessRejection::NotVerified { source })?;
            self.apply_freshness_in(signed, now, mode)
        });
        let freshness = freshness.collect();
        let crls = batch.crls.into_iter().map(|wire| {
            let signed = Signed::from_wire(wire).map_err(|source| CrlRejection::NotVerified { source })?;
            self.apply_crl_in(signed, mode)
        });
        let crls = crls.collect();
        BatchReport {
            rosters,
            records,
            freshness,
            crls,
        }
    }

    /// Everything the state holds, as the signed objects it was built from: what the cache stores
    /// (DESIGN.md section 4.4). The payloads are the bytes that were signed.
    ///
    /// The rosters are those of [`Self::rosters_since`] from the start. With the anchor, which the node
    /// keeps beside its keys, [`Self::restore`] rebuilds this state from them.
    pub fn save(&self) -> Batch {
        Batch {
            rosters: self
                .rosters_since(Serial::from(0))
                .map(Verified::to_wire)
                .collect(),
            records: self.every_record().map(Verified::to_wire).collect(),
            freshness: self.statements().map(Verified::to_wire).collect(),
            crls: self.crl.iter().map(Verified::to_wire).collect(),
        }
    }

    /// The records in force and the records held, one for each node id, in the order of the node ids.
    fn every_record(&self) -> impl Iterator<Item = &Verified<NodeRecord>> {
        let mut all: Vec<(&NodeId, &Verified<NodeRecord>)> = self.records.iter().chain(&self.held).collect();
        all.sort_unstable_by_key(|(node, _)| **node);
        all.into_iter().map(|(_, record)| record)
    }

    /// Rebuilds a state from saved objects by applying them to an empty one. Nothing is believed because
    /// it was stored: every signature is checked again and every rule judged again, from the anchor on.
    ///
    /// For what [`Self::save`] returned, with the same mesh and anchor, the result equals the state that
    /// was saved and the report holds no refusal. A report with refusals means that the stored objects
    /// were changed, or belong to another anchor; the state then holds what could be verified.
    ///
    /// Two rules differ from those for objects that arrive (DESIGN.md section 4.4): a roster of the path
    /// is taken further above the one before it than the step bound allows, because the path may lack a
    /// bridge that was dropped ([`MAX_BRIDGES`]); and a record that the rosters do not admit is held, not
    /// in force, as it was saved, if every roster of the serial lists its node with the key that signed it.
    pub fn restore(mesh: MeshId, anchor: Anchor, saved: Batch) -> (Self, BatchReport) {
        let mut state = Self::new(mesh, anchor);
        let report = state.apply_batch_in(saved, None, Mode::Rebuild);
        (state, report)
    }
}

// The state is owned by one task and handed to others inside a netmap build.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<TrustState>();
    shared::<Batch>();
};
