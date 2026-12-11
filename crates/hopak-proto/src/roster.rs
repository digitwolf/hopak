//! The roster in its validated form (DESIGN.md sections 3.2, 7.1 and 13.2).
//!
//! [`Roster::from_payload`] decodes a roster payload and checks its structure once: every field has its
//! type afterwards, and the rules that span entries hold. What it checks, in the order in which a fault is
//! reported:
//!
//! 1. the size limit, then `format`, which is read on its own before anything else is decoded: a number above
//!    [`Roster::FORMAT`] is [`ValidationError::UnknownFormat`] and nothing else is judged, not even whether
//!    the other fields have the types of this format; then the encoding of the whole message;
//! 2. `mesh_id`, `serial` (not 0) and `authorities`: at least one, each a signature public key, none twice;
//! 3. `params`: the mesh prefix, the MTU, the DNS suffix, the capability floor, the freshness mode, limit
//!    and quorum, the post-quantum mode, and two different ports;
//! 4. each member, spoke and invite in the order of its list: a node id that has an IPv4 address in the mesh
//!    prefix, a name, keys, tags, role bits, the relay bound, endpoints, the spoke's gateway, `not_after`;
//!    then that its node id, its name and its keys are new to the roster, and that a member is not a second
//!    coordinator;
//! 5. `tombstones`: node ids that no entry and no other tombstone holds.
//!
//! The policy text and the writer are kept as they are; `hopak-policy` parses the first.
//!
//! Nothing here looks at a signature. A [`Roster`] says that the payload is well-formed, not who signed it;
//! the crate docs explain how the two are kept apart.

use std::collections::BTreeMap;
use std::fmt;

use crate::addr::{AddressPlan, Mesh4};
use crate::check::{At, Kept, lapsed};
use crate::codes::{FreshnessMode, SignedKind};
use crate::endpoint::Endpoint;
use crate::error::{Entry, Rule, SyntaxError, ValidationError, ValueError};
use crate::ids::{KeyId, MeshId, NodeId, PskCommit, QuicSpkiCommit, RecordSeq, Serial, WallTime};
use crate::keys::{SigPublicKey, WgPublicKey};
use crate::names::{DnsName, NodeName, Tag};
use crate::roles::Roles;
use crate::signed;
use crate::wire;

/// The kind every error of this module names.
const KIND: SignedKind = SignedKind::Roster;

/// The parameters of a mesh, owner-signed in the roster (DESIGN.md section 13.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    mesh4: Mesh4,
    mtu: u16,
    dns_suffix: DnsName,
    min_cap: u32,
    freshness_mode: FreshnessMode,
    freshness_ttl_s: u32,
    freshness_quorum: u32,
    control_port: u16,
    sync_port: u16,
}

impl Params {
    /// The lowest mesh MTU, in bytes: the smallest link MTU on which IPv6 runs (DESIGN.md section 5.6).
    pub const MIN_MTU: u16 = 1280;
    /// The highest mesh MTU, in bytes. A direct packet of that size is 1500 bytes on an IPv6 underlay, so
    /// nothing larger crosses an Ethernet path whole.
    pub const MAX_MTU: u16 = 1420;
    /// The shortest freshness limit, in seconds: the hour between two statements of a witness (DESIGN.md
    /// section 10.3). Below it every node would be stale between two statements.
    pub const MIN_FRESHNESS_TTL_S: u32 = 3600;
    /// The longest DNS suffix, in characters: with the longest node name and the dot between them it is a
    /// DNS name of 253 characters.
    pub const MAX_DNS_SUFFIX_LEN: usize = DnsName::MAX_LEN - NodeName::MAX_LEN - 1;

    /// The mesh IPv4 prefix.
    #[inline]
    pub fn mesh4(&self) -> Mesh4 {
        self.mesh4
    }

    /// The mesh MTU in bytes, from [`Self::MIN_MTU`] to [`Self::MAX_MTU`].
    #[inline]
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    /// The DNS suffix of node names, such as `mesh.internal`.
    #[inline]
    pub fn dns_suffix(&self) -> &DnsName {
        &self.dns_suffix
    }

    /// The lowest capability number a node needs to take part, at least 1.
    #[inline]
    pub fn min_cap(&self) -> u32 {
        self.min_cap
    }

    /// What a stale node does.
    #[inline]
    pub fn freshness_mode(&self) -> FreshnessMode {
        self.freshness_mode
    }

    /// The age in seconds past which a roster without a newer freshness statement is stale, at least
    /// [`Self::MIN_FRESHNESS_TTL_S`].
    #[inline]
    pub fn freshness_ttl_s(&self) -> u32 {
        self.freshness_ttl_s
    }

    /// How many distinct witnesses must vouch for a roster, at least 1.
    #[inline]
    pub fn freshness_quorum(&self) -> u32 {
        self.freshness_quorum
    }

    /// The TCP port of the control stream on the coordinator node.
    #[inline]
    pub fn control_port(&self) -> u16 {
        self.control_port
    }

    /// The TCP port of peer sync on every Linux node. It differs from the control port.
    #[inline]
    pub fn sync_port(&self) -> u16 {
        self.sync_port
    }

    /// Checks the parameters of a roster.
    fn validate(wire: wire::Params) -> Result<Self, ValidationError> {
        let at = At::new(KIND, Entry::Params);
        let mesh4 = wire.mesh4.parse().map_err(|error| {
            at.fail(Rule::Address {
                field: "mesh4",
                error,
            })
        })?;
        let mtu = at.range_u16("mtu", wire.mtu, Self::MIN_MTU, Self::MAX_MTU)?;
        let dns_suffix: DnsName = at.text("dns_suffix", wire.dns_suffix)?;
        if dns_suffix.as_str().len() > Self::MAX_DNS_SUFFIX_LEN {
            return Err(at.fail(Rule::Syntax {
                field: "dns_suffix",
                error: SyntaxError::TooLong {
                    len: dns_suffix.as_str().len(),
                    max: Self::MAX_DNS_SUFFIX_LEN,
                },
            }));
        }
        let min_cap = at.range("min_cap", wire.min_cap, 1, u32::MAX)?;
        let freshness_mode = at.value("freshness_mode", wire.freshness_mode)?;
        let ttl = (Self::MIN_FRESHNESS_TTL_S, u32::MAX);
        let freshness_ttl_s = at.range("freshness_ttl_s", wire.freshness_ttl_s, ttl.0, ttl.1)?;
        let freshness_quorum = at.range("freshness_quorum", wire.freshness_quorum, 1, u32::MAX)?;
        // Version one has no post-quantum mode but "off", and a node must not run without one it is told
        // to use, so any other number is refused and not ignored (DESIGN.md section 10.4).
        if wire.pq_mode != 0 {
            return Err(at.fail(Rule::Value {
                field: "pq_mode",
                error: ValueError::Unknown {
                    what: "post-quantum mode",
                    got: wire.pq_mode,
                },
            }));
        }
        let control_port = at.port("control_port", wire.control_port)?;
        let sync_port = at.port("sync_port", wire.sync_port)?;
        if control_port == sync_port {
            return Err(at.fail(Rule::SamePort { port: sync_port }));
        }
        Ok(Self {
            mesh4,
            mtu,
            dns_suffix,
            min_cap,
            freshness_mode,
            freshness_ttl_s,
            freshness_quorum,
            control_port,
            sync_port,
        })
    }
}

/// A node of the mesh, as the roster lists it (DESIGN.md section 13.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    node_id: NodeId,
    name: NodeName,
    identity_key: SigPublicKey,
    tags: Vec<Tag>,
    roles: Roles,
    static_endpoints: Vec<Endpoint>,
    min_record_seq: RecordSeq,
    spoke_endpoint: Option<Endpoint>,
    allowed_exits: Vec<NodeId>,
}

impl Member {
    /// Maximum number of authorized exit node ids listed on one member (DESIGN.md section 5.10, row 166).
    pub const MAX_ALLOWED_EXITS: usize = 16;
    /// The node's number, which has an IPv4 address in the mesh prefix.
    #[inline]
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// The node's name.
    #[inline]
    pub fn name(&self) -> &NodeName {
        &self.name
    }

    /// The signature public key that signs this node's records and its control hello.
    #[inline]
    pub fn identity_key(&self) -> SigPublicKey {
        self.identity_key.clone()
    }

    /// The tags that policy selectors match, in the order of the roster, none twice.
    #[inline]
    pub fn tags(&self) -> &[Tag] {
        &self.tags
    }

    /// Whether the member has this tag.
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|own| own.as_str() == tag)
    }

    /// The node's roles. A relay's node id is at most [`MAX_RELAY_ID`](crate::MAX_RELAY_ID).
    #[inline]
    pub fn roles(&self) -> Roles {
        self.roles
    }

    /// The endpoints at which the node is reachable from outside, at most
    /// [`MAX_ENDPOINTS`](crate::MAX_ENDPOINTS). A member with any is a static peer.
    #[inline]
    pub fn static_endpoints(&self) -> &[Endpoint] {
        &self.static_endpoints
    }

    /// The lowest record sequence number still accepted from this node.
    #[inline]
    pub fn min_record_seq(&self) -> RecordSeq {
        self.min_record_seq
    }

    /// The endpoint printed into the configurations of this gateway's spokes. Only a gateway has one.
    #[inline]
    pub fn spoke_endpoint(&self) -> Option<&Endpoint> {
        self.spoke_endpoint.as_ref()
    }

    /// The ordered `node_id`s of `Roles::EXIT` members this member is authorized to route internet
    /// traffic through (DESIGN.md section 5.10, row 166).
    #[inline]
    pub fn allowed_exits(&self) -> &[NodeId] {
        &self.allowed_exits
    }

    /// Checks the fields of one member.
    fn validate(at: At, plan: AddressPlan, wire: wire::Member) -> Result<Self, ValidationError> {
        let node_id = node_id(at, plan, wire.node_id)?;
        let name = at.text("name", wire.name)?;
        let identity_key = at.value("identity_pub", wire.identity_pub.as_slice())?;
        let tags = at.tags(wire.tags)?;
        let roles = roles(at, plan, node_id, wire.roles)?;
        let static_endpoints = at.endpoints("static_endpoints", &wire.static_endpoints)?;
        let spoke_endpoint = at.optional_endpoint("spoke_endpoint", &wire.spoke_endpoint)?;
        if spoke_endpoint.is_some() && !roles.contains(Roles::GATEWAY) {
            return Err(at.fail(Rule::SpokeEndpointWithoutRole));
        }
        if wire.allowed_exits.len() > Self::MAX_ALLOWED_EXITS {
            return Err(at.fail(Rule::TooMany {
                field: "allowed_exits",
                got: wire.allowed_exits.len(),
                max: Self::MAX_ALLOWED_EXITS,
            }));
        }
        let mut allowed_exits = Vec::with_capacity(wire.allowed_exits.len());
        for (item, raw_exit) in wire.allowed_exits.into_iter().enumerate() {
            let exit: NodeId = at.value("allowed_exits", raw_exit)?;
            if exit == node_id {
                return Err(at.fail(Rule::SelfExit { exit }));
            }
            if let Some(first) = allowed_exits.iter().position(|&prev| prev == exit) {
                return Err(at.fail(Rule::DuplicateExit { item, first }));
            }
            allowed_exits.push(exit);
        }
        Ok(Self {
            node_id,
            name,
            identity_key,
            tags,
            roles,
            static_endpoints,
            min_record_seq: RecordSeq::from(wire.min_record_seq),
            spoke_endpoint,
            allowed_exits,
        })
    }
}

/// A stock WireGuard client attached to one gateway (DESIGN.md sections 9 and 13.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spoke {
    node_id: NodeId,
    name: NodeName,
    wg_key: WgPublicKey,
    gateway: NodeId,
    tags: Vec<Tag>,
    psk_commit: PskCommit,
    not_after: Option<WallTime>,
    renewals: u32,
    exit: bool,
    quic_spki_commit: Option<QuicSpkiCommit>,
}

impl Spoke {
    /// The spoke's number, which has an IPv4 address in the mesh prefix.
    #[inline]
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// The spoke's name.
    #[inline]
    pub fn name(&self) -> &NodeName {
        &self.name
    }

    /// The spoke's WireGuard public key.
    #[inline]
    pub fn wg_key(&self) -> WgPublicKey {
        self.wg_key
    }

    /// The gateway the spoke is bound to: a member of the same roster with the gateway role.
    #[inline]
    pub fn gateway(&self) -> NodeId {
        self.gateway
    }

    /// The tags that policy selectors match, in the order of the roster, none twice.
    #[inline]
    pub fn tags(&self) -> &[Tag] {
        &self.tags
    }

    /// Whether the spoke has this tag.
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|own| own.as_str() == tag)
    }

    /// The commitment to the spoke's preshared key.
    #[inline]
    pub fn psk_commit(&self) -> PskCommit {
        self.psk_commit
    }

    /// When the entry lapses, or `None` for a spoke that never does (`not_after` 0 on the wire).
    #[inline]
    pub fn not_after(&self) -> Option<WallTime> {
        self.not_after
    }

    /// Whether the entry has lapsed at `now`: `now` is at or past [`Self::not_after`].
    pub fn is_expired(&self, now: WallTime) -> bool {
        self.not_after.is_some_and(|not_after| lapsed(not_after, now))
    }

    /// How often the entry was renewed.
    #[inline]
    pub fn renewals(&self) -> u32 {
        self.renewals
    }

    /// Whether the owner granted the spoke its gateway's internet exit (DESIGN.md sections 9.2 and 13.2,
    /// row 138). The field has no rule. It is part of the entry, so two rosters of one serial that disagree
    /// about it withhold the spoke (section 3.2).
    #[inline]
    pub fn exit(&self) -> bool {
        self.exit
    }

    /// Optional 32-byte commitment to the spoke's QUIC TLS SPKI (DESIGN.md section 10.4).
    #[inline]
    pub fn quic_spki_commit(&self) -> Option<QuicSpkiCommit> {
        self.quic_spki_commit
    }

    /// Checks the fields of one spoke. That its gateway is one is checked by the caller, which knows the
    /// members.
    fn validate(at: At, plan: AddressPlan, wire: wire::Spoke) -> Result<Self, ValidationError> {
        let node_id = node_id(at, plan, wire.node_id)?;
        let name = at.text("name", wire.name)?;
        let wg_key = at.value("wg_pub", wire.wg_pub.as_slice())?;
        let gateway = at.value("gateway", wire.gateway)?;
        let tags = at.tags(wire.tags)?;
        let psk_commit = at.value("psk_commit", wire.psk_commit.as_slice())?;
        // DESIGN.md section 13.1: 0 means "never", for a spoke only.
        let not_after = (wire.not_after != 0).then(|| WallTime::from(wire.not_after));
        let quic_spki_commit = if wire.quic_spki_commit.is_empty() {
            None
        } else {
            Some(at.value("quic_spki_commit", wire.quic_spki_commit.as_slice())?)
        };
        Ok(Self {
            node_id,
            name,
            wg_key,
            gateway,
            tags,
            psk_commit,
            not_after,
            renewals: wire.renewals,
            exit: wire.exit,
            quic_spki_commit,
        })
    }
}

/// An open invitation to join as a member (DESIGN.md sections 3.3, 3.4 and 13.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    node_id: NodeId,
    name: NodeName,
    cred_key: SigPublicKey,
    wg_key: WgPublicKey,
    tags: Vec<Tag>,
    roles: Roles,
    not_after: WallTime,
    dial_endpoint: Option<Endpoint>,
    quic_spki_commit: Option<QuicSpkiCommit>,
}

impl Invite {
    /// The number the newcomer will have as a member, which has an IPv4 address in the mesh prefix.
    #[inline]
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// The name the newcomer will have.
    #[inline]
    pub fn name(&self) -> &NodeName {
        &self.name
    }

    /// The signature public key of the invite credential, which signs the redemption.
    #[inline]
    pub fn cred_key(&self) -> SigPublicKey {
        self.cred_key.clone()
    }

    /// The WireGuard public key of the invite.
    #[inline]
    pub fn wg_key(&self) -> WgPublicKey {
        self.wg_key
    }

    /// The tags the member entry will carry, in the order of the roster, none twice.
    #[inline]
    pub fn tags(&self) -> &[Tag] {
        &self.tags
    }

    /// The roles the member entry will carry. They take effect only through that entry (DESIGN.md section
    /// 3.4).
    #[inline]
    pub fn roles(&self) -> Roles {
        self.roles
    }

    /// When the invitation lapses.
    #[inline]
    pub fn not_after(&self) -> WallTime {
        self.not_after
    }

    /// Whether the invitation has lapsed at `now`: `now` is at or past [`Self::not_after`].
    pub fn is_expired(&self, now: WallTime) -> bool {
        lapsed(self.not_after, now)
    }

    /// The newcomer's endpoint, to which the introducer starts the handshake of a dial-out invite.
    #[inline]
    pub fn dial_endpoint(&self) -> Option<&Endpoint> {
        self.dial_endpoint.as_ref()
    }

    /// Optional 32-byte commitment to the invite's bootstrap QUIC TLS SPKI
    /// (`SHA-256("hopak/v1/quic-spki" || spki_der)`).
    #[inline]
    pub const fn quic_spki_commit(&self) -> Option<QuicSpkiCommit> {
        self.quic_spki_commit
    }

    /// Checks the fields of one invite.
    fn validate(at: At, plan: AddressPlan, wire: wire::Invite) -> Result<Self, ValidationError> {
        let node_id = node_id(at, plan, wire.node_id)?;
        let name = at.text("name", wire.name)?;
        let cred_key = at.value("cred_pub", wire.cred_pub.as_slice())?;
        let wg_key = at.value("invite_wg_pub", wire.invite_wg_pub.as_slice())?;
        let tags = at.tags(wire.tags)?;
        // The member entry that replaces the invite must be valid too, so the relay bound holds already.
        let roles = roles(at, plan, node_id, wire.roles)?;
        let not_after = at.not_after(wire.not_after)?;
        let dial_endpoint = at.optional_endpoint("dial_endpoint", &wire.dial_endpoint)?;
        let quic_spki_commit = if wire.quic_spki_commit.is_empty() {
            None
        } else {
            Some(at.value("quic_spki_commit", wire.quic_spki_commit.as_slice())?)
        };
        Ok(Self {
            node_id,
            name,
            cred_key,
            wg_key,
            tags,
            roles,
            not_after,
            dial_endpoint,
            quic_spki_commit,
        })
    }
}

/// The node id of a member, a spoke or an invite: one that has an IPv4 address in the mesh prefix.
fn node_id(at: At, plan: AddressPlan, wire: u32) -> Result<NodeId, ValidationError> {
    let node: NodeId = at.value("node_id", wire)?;
    match plan.mesh4().app(node) {
        Ok(_) => Ok(node),
        Err(error) => Err(at.fail(Rule::Address {
            field: "node_id",
            error,
        })),
    }
}

/// The roles of a member or an invite: known bits only, and a relay's node id low enough to name a
/// transport prefix.
fn roles(at: At, plan: AddressPlan, node: NodeId, wire: u32) -> Result<Roles, ValidationError> {
    let roles: Roles = at.value("roles", wire)?;
    if roles.contains(Roles::RELAY)
        && let Err(error) = plan.ula().transport_prefix(node)
    {
        return Err(at.fail(Rule::Address {
            field: "roles",
            error,
        }));
    }
    Ok(roles)
}

/// Which list of a roster holds a node id or a name, and at which position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Member(usize),
    Spoke(usize),
    Invite(usize),
    Tombstone(usize),
}

impl From<Slot> for Entry {
    fn from(slot: Slot) -> Self {
        match slot {
            Slot::Member(index) => Self::Member { index },
            Slot::Spoke(index) => Self::Spoke { index },
            Slot::Invite(index) => Self::Invite { index },
            Slot::Tombstone(index) => Self::Tombstone { index },
        }
    }
}

/// The lookups of a roster. Validation fills them, which is also how it finds what stands twice. They are
/// ordered maps: a lookup never depends on a hasher's seed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Index {
    ids: BTreeMap<NodeId, Slot>,
    names: BTreeMap<NodeName, Slot>,
    authorities: BTreeMap<KeyId, usize>,
    member_keys: BTreeMap<KeyId, usize>,
    invite_keys: BTreeMap<KeyId, usize>,
}

impl Index {
    /// Enters the node id and the name of an entry, or fails if the roster already holds either.
    fn claim(&mut self, at: At, slot: Slot, node: NodeId, name: &NodeName) -> Result<(), ValidationError> {
        self.claim_id(at, slot, node)?;
        match self.names.insert(name.clone(), slot) {
            None => Ok(()),
            Some(first) => Err(at.fail(Rule::DuplicateName { first: first.into() })),
        }
    }

    /// Enters a node id, or fails if the roster already holds it.
    fn claim_id(&mut self, at: At, slot: Slot, node: NodeId) -> Result<(), ValidationError> {
        match self.ids.insert(node, slot) {
            None => Ok(()),
            Some(first) => Err(at.fail(Rule::DuplicateNodeId {
                node,
                first: first.into(),
            })),
        }
    }
}

/// The WireGuard keys of the spokes and invites seen so far, each with its entry.
type WgKeys = BTreeMap<WgPublicKey, Entry>;

/// Enters the WireGuard key of a spoke or an invite, or fails if an earlier one has it: a device cannot
/// hold two peers with one key.
fn claim_wg_key(
    keys: &mut WgKeys,
    at: At,
    field: &'static str,
    key: WgPublicKey,
) -> Result<(), ValidationError> {
    match keys.insert(key, at.entry()) {
        None => Ok(()),
        Some(first) => Err(at.fail(Rule::DuplicateKey { field, first })),
    }
}

/// The owner-signed state of a mesh, with its structure checked (DESIGN.md sections 3.2 and 13.2).
///
/// A value exists only as the result of [`Roster::from_payload`], so every rule listed in the module docs
/// holds for it. It says nothing about who signed the payload; only `hopak-trust` can say that.
///
/// The lists keep the order of the roster, which carries meaning: authorities are in rank order, and a
/// relay listed earlier is preferred (DESIGN.md section 1.5). Every lookup and every iterator is
/// deterministic.
///
/// # Example
///
/// ```
/// use hopak_proto::signed::encode_payload;
/// use hopak_proto::{NodeId, Roles, Roster, wire};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // What `hopak admin init` would sign: one authority and the hub. The keys are made up.
/// let hub = wire::Member {
///     node_id: 1,
///     name: "hub".into(),
///     identity_pub: [vec![1], vec![0xB1; 32]].concat(),
///     roles: Roles::ALL.bits(),
///     ..Default::default()
/// };
/// let mut message = wire::Roster {
///     format: 1,
///     mesh_id: vec![7; 32],
///     serial: 1,
///     issued_at: 1_800_000_000,
///     authorities: vec![[vec![1], vec![0xA1; 32]].concat()],
///     params: Some(wire::Params {
///         mesh4: "100.80.7.0/24".into(),
///         mtu: 1280,
///         dns_suffix: "mesh.internal".into(),
///         min_cap: 1,
///         freshness_mode: 1,
///         freshness_ttl_s: 14 * 24 * 3600,
///         freshness_quorum: 1,
///         pq_mode: 0,
///         control_port: 8765,
///         sync_port: 8767,
///     }),
///     members: vec![hub.clone()],
///     ..Default::default()
/// };
/// let roster = Roster::from_payload(encode_payload(&message)?)?;
/// let member = roster.member_by_name("hub").ok_or("the hub is a member")?;
/// assert_eq!(member.node_id(), NodeId::MIN);
/// assert_eq!(roster.coordinator(), Some(member));
/// assert_eq!(roster.address_plan().mesh4().app(member.node_id())?.to_string(), "100.80.7.1");
///
/// // A second entry with the hub's name breaks a rule, and the error names the entry and the rule.
/// message.members.push(wire::Member { node_id: 2, ..hub });
/// let error = Roster::from_payload(encode_payload(&message)?).expect_err("two members share a name");
/// assert_eq!(error.to_string(), "invalid roster: members[1]: name is already held by members[0]");
/// # Ok(())
/// # }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Roster {
    payload: Kept,
    mesh_id: MeshId,
    serial: Serial,
    issued_at: WallTime,
    authorities: Vec<SigPublicKey>,
    params: Params,
    plan: AddressPlan,
    members: Vec<Member>,
    spokes: Vec<Spoke>,
    invites: Vec<Invite>,
    tombstones: Vec<NodeId>,
    policy_toml: String,
    writer: String,
    index: Index,
}

impl Roster {
    /// The roster format this version reads.
    pub const FORMAT: u32 = 1;

    /// Decodes a roster payload, checks its structure and keeps the bytes.
    ///
    /// Call it on a payload whose signature was verified, or on one this process built to sign: only the
    /// signer of a payload may make it costly to decode (DESIGN.md section 13.2).
    ///
    /// # Errors
    ///
    /// [`ValidationError::Decode`] for a payload over 128 KiB, for one that is no protobuf message, and for
    /// one of this format that is no roster message;
    /// [`ValidationError::UnknownFormat`] for a format number above [`Self::FORMAT`], whatever else the
    /// payload holds, in which case the caller keeps its last roster and reports that an upgrade is
    /// required;
    /// [`ValidationError::Invalid`], with the entry and the rule, for everything else.
    pub fn from_payload(payload: Vec<u8>) -> Result<Self, ValidationError> {
        let top = At::new(KIND, Entry::Object);
        // The format is read before the rest is decoded: a newer format may give any other field another
        // type, and such a payload must still be told apart from a malformed one (DESIGN.md section 3.2).
        match signed::roster_format(&payload)? {
            Self::FORMAT => {}
            // The number of no format: the field is absent.
            0 => return Err(top.fail(Rule::Missing { field: "format" })),
            got => return Err(ValidationError::UnknownFormat { got }),
        }
        let wire: wire::Roster = signed::decode_payload(&payload)?;
        let mesh_id: MeshId = top.value("mesh_id", wire.mesh_id.as_slice())?;
        // `Heads` says "I hold no roster" with serial 0 (DESIGN.md section 13.3), so no roster has it.
        top.present("serial", wire.serial != 0)?;
        let mut index = Index::default();
        let authorities = authorities(top, &wire.authorities, &mut index)?;
        let Some(params) = wire.params else {
            return Err(top.fail(Rule::Missing { field: "params" }));
        };
        let params = Params::validate(params)?;
        let plan = AddressPlan::new(params.mesh4, &mesh_id);
        let mut wg_keys = WgKeys::new();
        let members = members(wire.members, plan, &mut index)?;
        let spokes = spokes(wire.spokes, plan, &members, &mut index, &mut wg_keys)?;
        let invites = invites(wire.invites, plan, &mut index, &mut wg_keys)?;
        let tombstones = tombstones(&wire.tombstones, &mut index)?;
        Ok(Self {
            payload: Kept::new(payload),
            mesh_id,
            serial: Serial::from(wire.serial),
            issued_at: WallTime::from(wire.issued_at),
            authorities,
            params,
            plan,
            members,
            spokes,
            invites,
            tombstones,
            policy_toml: wire.policy_toml,
            writer: wire.writer,
            index,
        })
    }

    /// The payload bytes exactly as they were given to [`Self::from_payload`], unknown fields included. They
    /// are what was signed, so they are what is stored and forwarded; the roster is never encoded again
    /// (DESIGN.md section 3.2).
    #[inline]
    pub fn payload(&self) -> &[u8] {
        self.payload.as_bytes()
    }

    /// The bytes the roster hash is taken over: SHA-256 of the payload as it was signed (DESIGN.md section
    /// 13.1). `hopak-trust` computes the hash.
    #[inline]
    pub fn hash_input(&self) -> &[u8] {
        self.payload.as_bytes()
    }

    /// The mesh this roster says it belongs to.
    #[inline]
    pub fn mesh_id(&self) -> MeshId {
        self.mesh_id
    }

    /// The serial number, never 0.
    #[inline]
    pub fn serial(&self) -> Serial {
        self.serial
    }

    /// When the roster was signed, by its signer's clock.
    #[inline]
    pub fn issued_at(&self) -> WallTime {
        self.issued_at
    }

    /// The signature public keys that may sign the next roster, in rank order: at least one, none twice.
    #[inline]
    pub fn authorities(&self) -> &[SigPublicKey] {
        &self.authorities
    }

    /// The authority with this key id, with its rank: 0 for the first key, which alone may change the
    /// authority set.
    pub fn authority(&self, key_id: KeyId) -> Option<(usize, SigPublicKey)> {
        let rank = *self.index.authorities.get(&key_id)?;
        Some((rank, self.authorities.get(rank)?.clone()))
    }

    /// The parameters of the mesh.
    #[inline]
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The address plan of this roster: its mesh prefix and the ULA prefix of its mesh id. Every member,
    /// spoke and invite has both app addresses in it.
    #[inline]
    pub fn address_plan(&self) -> AddressPlan {
        self.plan
    }

    /// The members, in the order of the roster.
    #[inline]
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// The spokes, in the order of the roster.
    #[inline]
    pub fn spokes(&self) -> &[Spoke] {
        &self.spokes
    }

    /// The open invitations, in the order of the roster.
    #[inline]
    pub fn invites(&self) -> &[Invite] {
        &self.invites
    }

    /// The node ids that were given up and are never issued again, in the order of the roster. None of
    /// them is the id of a member, a spoke or an invite. One may lie above the highest id of the mesh
    /// prefix, which keeps it across a change of the prefix.
    #[inline]
    pub fn tombstones(&self) -> &[NodeId] {
        &self.tombstones
    }

    /// The member with this node id.
    pub fn member(&self, node: NodeId) -> Option<&Member> {
        let Slot::Member(index) = *self.index.ids.get(&node)? else {
            return None;
        };
        self.members.get(index)
    }

    /// The spoke with this node id.
    pub fn spoke(&self, node: NodeId) -> Option<&Spoke> {
        let Slot::Spoke(index) = *self.index.ids.get(&node)? else {
            return None;
        };
        self.spokes.get(index)
    }

    /// The invite with this node id.
    pub fn invite(&self, node: NodeId) -> Option<&Invite> {
        let Slot::Invite(index) = *self.index.ids.get(&node)? else {
            return None;
        };
        self.invites.get(index)
    }

    /// Whether this node id is a tombstone.
    pub fn is_tombstoned(&self, node: NodeId) -> bool {
        matches!(self.index.ids.get(&node), Some(Slot::Tombstone(_)))
    }

    /// The member with this name. Members, spokes and invites share one space of names.
    pub fn member_by_name(&self, name: &str) -> Option<&Member> {
        let Slot::Member(index) = *self.index.names.get(name)? else {
            return None;
        };
        self.members.get(index)
    }

    /// The spoke with this name.
    pub fn spoke_by_name(&self, name: &str) -> Option<&Spoke> {
        let Slot::Spoke(index) = *self.index.names.get(name)? else {
            return None;
        };
        self.spokes.get(index)
    }

    /// The invite with this name.
    pub fn invite_by_name(&self, name: &str) -> Option<&Invite> {
        let Slot::Invite(index) = *self.index.names.get(name)? else {
            return None;
        };
        self.invites.get(index)
    }

    /// The member whose identity key has this key id: the signer a node record or a freshness statement
    /// names. No two members share one.
    pub fn member_by_key_id(&self, key_id: KeyId) -> Option<&Member> {
        self.members.get(*self.index.member_keys.get(&key_id)?)
    }

    /// The invite whose credential key has this key id: the signer a redemption names. No two invites share
    /// one.
    pub fn invite_by_key_id(&self, key_id: KeyId) -> Option<&Invite> {
        self.invites.get(*self.index.invite_keys.get(&key_id)?)
    }

    /// The members that have every role of `roles`, in the order of the roster.
    pub fn members_with(&self, roles: Roles) -> impl Iterator<Item = &Member> {
        self.members
            .iter()
            .filter(move |member| member.roles.contains(roles))
    }

    /// The member with the coordinator role. A roster has at most one.
    pub fn coordinator(&self) -> Option<&Member> {
        self.members_with(Roles::COORDINATOR).next()
    }

    /// The spokes bound to this gateway, in the order of the roster.
    pub fn spokes_of(&self, gateway: NodeId) -> impl Iterator<Item = &Spoke> {
        self.spokes.iter().filter(move |spoke| spoke.gateway == gateway)
    }

    /// The access policy as TOML text (DESIGN.md section 8.1), unparsed.
    #[inline]
    pub fn policy_toml(&self) -> &str {
        &self.policy_toml
    }

    /// The version of the command-line tool that wrote this roster, as it put it.
    #[inline]
    pub fn writer(&self) -> &str {
        &self.writer
    }
}

impl fmt::Debug for Roster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Naming every field makes a new one a compile error here. The lookups repeat the lists.
        let Self {
            payload,
            mesh_id,
            serial,
            issued_at,
            authorities,
            params,
            plan: _,
            members,
            spokes,
            invites,
            tombstones,
            policy_toml,
            writer,
            index: _,
        } = self;
        f.debug_struct("Roster")
            .field("payload", payload)
            .field("mesh_id", mesh_id)
            .field("serial", serial)
            .field("issued_at", issued_at)
            .field("authorities", authorities)
            .field("params", params)
            .field("members", members)
            .field("spokes", spokes)
            .field("invites", invites)
            .field("tombstones", tombstones)
            .field("policy_toml", policy_toml)
            .field("writer", writer)
            .finish_non_exhaustive()
    }
}

// A roster is shared between the tasks of a process, inside a netmap or beside it.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<Roster>();
};

/// Checks the authorities: at least one, each a signature public key, none twice.
fn authorities(top: At, wire: &[Vec<u8>], index: &mut Index) -> Result<Vec<SigPublicKey>, ValidationError> {
    top.present("authorities", !wire.is_empty())?;
    let mut keys = Vec::new();
    for (rank, wire) in wire.iter().enumerate() {
        let at = At::new(KIND, Entry::Authority { rank });
        let key: SigPublicKey = at.value("authorities", wire.as_slice())?;
        if let Some(first) = index.authorities.insert(key.key_id(), rank) {
            return Err(at.fail(Rule::DuplicateKey {
                field: "authorities",
                first: Entry::Authority { rank: first },
            }));
        }
        keys.push(key);
    }
    Ok(keys)
}

/// Checks the members, and that none repeats a node id, a name or an identity key, or is a second
/// coordinator.
fn members(
    wire: Vec<wire::Member>,
    plan: AddressPlan,
    index: &mut Index,
) -> Result<Vec<Member>, ValidationError> {
    // The list is not sized ahead: a roster of thousands of empty entries fails at its first.
    let mut members = Vec::new();
    let mut coordinator = None;
    for (position, wire) in wire.into_iter().enumerate() {
        let at = At::new(KIND, Entry::Member { index: position });
        let member = Member::validate(at, plan, wire)?;
        index.claim(at, Slot::Member(position), member.node_id, &member.name)?;
        if let Some(first) = index.member_keys.insert(member.identity_key.key_id(), position) {
            return Err(at.fail(Rule::DuplicateKey {
                field: "identity_pub",
                first: Entry::Member { index: first },
            }));
        }
        if member.roles.contains(Roles::COORDINATOR)
            && let Some(first) = coordinator.replace(at.entry())
        {
            return Err(at.fail(Rule::SecondCoordinator { first }));
        }
        members.push(member);
    }
    // Cross-member check: every `allowed_exits` target must name a member with `Roles::EXIT`.
    for (position, member) in members.iter().enumerate() {
        let at = At::new(KIND, Entry::Member { index: position });
        for &exit in &member.allowed_exits {
            let target = match index.ids.get(&exit) {
                Some(&Slot::Member(idx)) => members.get(idx),
                Some(Slot::Spoke(_) | Slot::Invite(_) | Slot::Tombstone(_)) | None => None,
            };
            let Some(target) = target else {
                return Err(at.fail(Rule::UnknownExit { exit }));
            };
            if !target.roles.contains(Roles::EXIT) {
                return Err(at.fail(Rule::NotAnExit { exit }));
            }
        }
    }
    Ok(members)
}

/// Checks the spokes, that each names a gateway among the members, and that none repeats a node id, a name
/// or a WireGuard key.
fn spokes(
    wire: Vec<wire::Spoke>,
    plan: AddressPlan,
    members: &[Member],
    index: &mut Index,
    wg_keys: &mut WgKeys,
) -> Result<Vec<Spoke>, ValidationError> {
    let mut spokes = Vec::new();
    for (position, wire) in wire.into_iter().enumerate() {
        let at = At::new(KIND, Entry::Spoke { index: position });
        let spoke = Spoke::validate(at, plan, wire)?;
        let gateway = spoke.gateway;
        // Every member is in the index by now, and a spoke cannot be a gateway.
        let member = match index.ids.get(&gateway) {
            Some(&Slot::Member(member)) => members.get(member),
            Some(Slot::Spoke(_) | Slot::Invite(_) | Slot::Tombstone(_)) | None => None,
        };
        let Some(member) = member else {
            return Err(at.fail(Rule::UnknownGateway { gateway }));
        };
        if !member.roles.contains(Roles::GATEWAY) {
            return Err(at.fail(Rule::NotAGateway { gateway }));
        }
        index.claim(at, Slot::Spoke(position), spoke.node_id, &spoke.name)?;
        claim_wg_key(wg_keys, at, "wg_pub", spoke.wg_key)?;
        spokes.push(spoke);
    }
    Ok(spokes)
}

/// Checks the invites, and that none repeats a node id, a name, a credential key or a WireGuard key.
fn invites(
    wire: Vec<wire::Invite>,
    plan: AddressPlan,
    index: &mut Index,
    wg_keys: &mut WgKeys,
) -> Result<Vec<Invite>, ValidationError> {
    let mut invites = Vec::new();
    for (position, wire) in wire.into_iter().enumerate() {
        let at = At::new(KIND, Entry::Invite { index: position });
        let invite = Invite::validate(at, plan, wire)?;
        index.claim(at, Slot::Invite(position), invite.node_id, &invite.name)?;
        if let Some(first) = index.invite_keys.insert(invite.cred_key.key_id(), position) {
            return Err(at.fail(Rule::DuplicateKey {
                field: "cred_pub",
                first: Entry::Invite { index: first },
            }));
        }
        claim_wg_key(wg_keys, at, "invite_wg_pub", invite.wg_key)?;
        invites.push(invite);
    }
    Ok(invites)
}

/// Checks the tombstones: node ids that nothing else in the roster holds. A tombstone may lie above the
/// highest id of the mesh prefix: it must outlive a change of the prefix, or the id could be issued again.
fn tombstones(wire: &[u32], index: &mut Index) -> Result<Vec<NodeId>, ValidationError> {
    let mut tombstones = Vec::new();
    for (position, &wire) in wire.iter().enumerate() {
        let at = At::new(KIND, Entry::Tombstone { index: position });
        let node: NodeId = at.value("tombstones", wire)?;
        index.claim_id(at, Slot::Tombstone(position), node)?;
        tombstones.push(node);
    }
    Ok(tombstones)
}
