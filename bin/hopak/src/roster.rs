//! Building the rosters the admin tool signs (DESIGN.md sections 3.2, 4.6, 7.1, 9.1, 9.3 and 13.2).
//!
//! The base of every change is the local agent's roster, verified here once more against this CLI's own
//! authority key. It is decoded into its wire message, which must encode back to exactly the payload that
//! was signed: prost drops unknown fields, so a roster a newer CLI wrote is refused rather than silently
//! stripped (section 3.2). The edit is made on that message, the serial raised by one, and the result
//! validated with `Roster::from_payload` before anything signs it.

use anyhow::{Context, bail};
use hopak_proto::signed::{MAX_ROSTER_LEN, decode_payload, encode_payload};
use hopak_proto::{
    AddressPlan, Endpoint, Mesh4, MeshId, NodeId, PskCommit, QuicSpkiCommit, Roles, Roster, SigPublicKey,
    WallTime, WgPublicKey, wire,
};
use hopak_trust::{Anchor, Batch, RosterRejection, TrustState};

use crate::args::{AuthoritySelector, Expiry};

/// The `writer` field of every roster this version signs.
pub const WRITER: &str = concat!("hopak ", env!("CARGO_PKG_VERSION"));
/// The node id `init` gives the hub.
pub const HUB: NodeId = NodeId::MIN;
/// The tag every stock spoke carries (DESIGN.md section 9.1).
pub const SPOKE_TAG: &str = "spoke";

/// The mesh parameters `init` writes (DESIGN.md sections 5.6, 7.4, 10.3 and 13.2).
fn init_params(mesh4: Mesh4) -> wire::Params {
    wire::Params {
        mesh4: mesh4.to_string(),
        mtu: 1280,
        dns_suffix: "mesh.internal".into(),
        min_cap: 1,
        freshness_mode: 1,
        freshness_ttl_s: 14 * 86_400,
        freshness_quorum: 1,
        pq_mode: 0,
        control_port: 8765,
        sync_port: 8767,
    }
}

/// A random `mesh4`: one of the 16 384 /24 prefixes inside 100.64.0.0/10, from two random bytes
/// (DESIGN.md section 7.1).
pub fn mesh4_from(random: [u8; 2]) -> anyhow::Result<Mesh4> {
    let [high, low] = random;
    // 100.64.0.0/10 holds the second octets 64 to 127: six bits of `high` above 64, then `low`.
    let second = 64 | (high & 0x3F);
    let network = std::net::Ipv4Addr::new(100, second, low, 0);
    Mesh4::new(network, 24).context("a /24 inside 100.64.0.0/10 is a mesh prefix")
}

/// Roster 1, which `init` signs: one member, the hub, with all four roles and the policy `init` writes.
pub fn init_roster(
    mesh: MeshId,
    authority: &SigPublicKey,
    mesh4: Mesh4,
    name: &str,
    identity: &SigPublicKey,
    spoke_endpoint: &Endpoint,
    now: WallTime,
) -> wire::Roster {
    wire::Roster {
        format: Roster::FORMAT,
        mesh_id: mesh.into(),
        serial: 1,
        issued_at: now.as_secs(),
        authorities: vec![authority.to_wire()],
        params: Some(init_params(mesh4)),
        members: vec![wire::Member {
            node_id: HUB.into(),
            name: name.to_owned(),
            identity_pub: identity.to_wire(),
            tags: Vec::new(),
            roles: Roles::ALL.bits(),
            static_endpoints: Vec::new(),
            min_record_seq: 0,
            spoke_endpoint: spoke_endpoint.to_string(),
            allowed_exits: Vec::new(),
        }],
        spokes: Vec::new(),
        invites: Vec::new(),
        tombstones: Vec::new(),
        policy_toml: hopak_policy::Policy::INIT.into(),
        writer: WRITER.into(),
    }
}

/// The verified base of a change: the local agent's signed state, checked against this CLI's authority key.
#[derive(Debug)]
pub struct Base {
    state: TrustState,
    roster: Roster,
}

impl Base {
    /// Verifies the agent's rosters and records from the anchor of `authority`.
    pub fn verify(mesh: MeshId, authority: SigPublicKey, update: wire::Update) -> anyhow::Result<Self> {
        let (state, report) = TrustState::restore(
            mesh,
            Anchor::AuthorityKey { key: authority },
            Batch {
                rosters: update.roster_path,
                records: update.records,
                freshness: update.freshness,
                crls: update.crls,
            },
        );
        let Some(first_ok) = report.rosters.iter().position(Result::is_ok) else {
            bail!("the local agent holds no roster signed by this authority key");
        };
        let Some(roster) = state.roster().map(|roster| roster.object().clone()) else {
            bail!("the local agent holds no roster signed by this authority key");
        };
        // After an authority rotation (such as `migrate-pq`), the agent's roster path can start with
        // historical bridge rosters signed by a prior authority before `authority` signed its first roster.
        // Those pre-anchor entries fail with `UnknownSigner` and never enter `state`; any other refusal
        // before the first verified roster, or any refusal at or after it, still fails verification.
        let unexpected_err = report.rosters.iter().enumerate().any(|(index, outcome)| {
            if index < first_ok {
                !matches!(outcome, Err(RosterRejection::UnknownSigner { .. }))
            } else {
                outcome.is_err()
            }
        });
        if unexpected_err {
            bail!("a roster the local agent holds does not verify under this authority key");
        }
        if let Some(alarm) = state.equivocation() {
            bail!(
                "two rosters of serial {:?} disagree: {alarm:?}; settle it first",
                state.serial()
            );
        }
        Ok(Self { state, roster })
    }

    /// The verified state.
    pub fn state(&self) -> &TrustState {
        &self.state
    }

    /// The roster in force.
    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    /// The roster as its wire message, ready to edit, after the re-encoding guard of section 3.2.
    pub fn message(&self) -> anyhow::Result<wire::Roster> {
        let payload = self.roster().payload();
        let message: wire::Roster = decode_payload(payload).context("decoding the base roster")?;
        let again = encode_payload(&message).context("encoding the base roster again")?;
        if again != payload {
            bail!(
                "the base roster holds fields this version does not know (it was written by {:?}): \
                 upgrade hopak before you change it",
                self.roster().writer()
            );
        }
        Ok(message)
    }
}

/// The roster that follows `base` once `message` holds its edits: serial + 1, the time of signing, this
/// writer; validated by the rules of section 13.2 and held to the size limit of section 4.2.
pub fn successor(base: &Roster, mut message: wire::Roster, now: WallTime) -> anyhow::Result<Roster> {
    message.serial = base
        .serial()
        .next()
        .context("the roster is at the largest serial")?
        .get();
    message.issued_at = now.as_secs();
    message.writer = WRITER.into();
    let payload = encode_payload(&message).context("encoding the new roster")?;
    if payload.len() > MAX_ROSTER_LEN {
        bail!(
            "the new roster is {} bytes, above the limit of {MAX_ROSTER_LEN}",
            payload.len()
        );
    }
    Roster::from_payload(payload).context("the new roster breaks a rule")
}

/// The next node id: one above every id the roster names or has tombstoned, so that none is reused even
/// across a lost tombstone; it must have an IPv4 address in `mesh4` (section 7.1).
pub fn next_node_id(roster: &Roster) -> anyhow::Result<NodeId> {
    let used = roster
        .members()
        .iter()
        .map(hopak_proto::Member::node_id)
        .chain(roster.spokes().iter().map(hopak_proto::Spoke::node_id))
        .chain(roster.invites().iter().map(hopak_proto::Invite::node_id))
        .chain(roster.tombstones().iter().copied())
        .max()
        .map(u16::from)
        .unwrap_or(0);
    let next = used
        .checked_add(1)
        .and_then(NodeId::new)
        .context("every node id is taken")?;
    roster.address_plan().mesh4().app(next).with_context(|| {
        format!(
            "node id {next} has no IPv4 address in {}: the mesh has issued every id it has",
            roster.params().mesh4()
        )
    })?;
    Ok(next)
}

/// Whether a name is taken by a member, a spoke or an invite.
pub fn name_taken(roster: &Roster, name: &str) -> bool {
    roster.member_by_name(name).is_some()
        || roster.spoke_by_name(name).is_some()
        || roster.invite_by_name(name).is_some()
}

/// The `not_after` of an expiry counted from `now`: 0 for never (section 13.1).
pub fn not_after(expires: Expiry, now: WallTime) -> anyhow::Result<u64> {
    match expires {
        Expiry::Never => Ok(0),
        Expiry::After(secs) => now
            .checked_add_secs(secs)
            .map(WallTime::as_secs)
            .context("the expiry is too far"),
    }
}

/// Adds a spoke of gateway `gateway` to the message (section 9.1, step 2).
pub fn add_spoke(
    message: &mut wire::Roster,
    node: NodeId,
    name: &str,
    key: WgPublicKey,
    gateway: NodeId,
    psk_commit: PskCommit,
    not_after: u64,
) {
    message.spokes.push(wire::Spoke {
        node_id: node.into(),
        name: name.to_owned(),
        wg_pub: key.into(),
        gateway: gateway.into(),
        tags: vec![SPOKE_TAG.into()],
        psk_commit: psk_commit.into(),
        not_after,
        renewals: 0,
        exit: false,
        quic_spki_commit: Vec::new(),
    });
}

/// What an `Invite` entry holds (DESIGN.md sections 3.3 and 13.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewInvite<'a> {
    /// The node id the newcomer will have.
    pub node: NodeId,
    /// Its name.
    pub name: &'a str,
    /// The public half of the invite credential key, which signs the redemption.
    pub credential: SigPublicKey,
    /// The public half of the invite WireGuard key.
    pub wg_key: WgPublicKey,
    /// The tags the member entry will carry.
    pub tags: &'a [String],
    /// The roles the member entry will carry.
    pub roles: Roles,
    /// When the invite lapses.
    pub not_after: WallTime,
    /// Optional 32-byte commitment to the invite's derived bootstrap QUIC TLS SPKI (DESIGN.md section 10.4).
    pub quic_spki_commit: Option<QuicSpkiCommit>,
}

/// Adds an invite to the message (section 3.4, step 1).
pub fn add_invite(message: &mut wire::Roster, invite: &NewInvite<'_>) {
    message.invites.push(wire::Invite {
        node_id: invite.node.into(),
        name: invite.name.to_owned(),
        cred_pub: invite.credential.to_wire(),
        invite_wg_pub: invite.wg_key.into(),
        tags: invite.tags.to_vec(),
        roles: invite.roles.bits(),
        not_after: invite.not_after.as_secs(),
        dial_endpoint: String::new(),
        quic_spki_commit: invite
            .quic_spki_commit
            .map_or_else(Vec::new, |commit| commit.as_bytes().to_vec()),
    });
}

/// Replaces the invite of node `node` with a member entry of the same node, name, tags and roles and the
/// identity key `identity` that its redemption presents (section 3.4, step 4). The entry has no static
/// endpoint, no spoke endpoint and a `min_record_seq` of 0: the node has published no record but its first,
/// and `hopak admin node set` gives it endpoints later. The member goes last, behind the members there
/// were, which keeps their order as relays (section 13.2). The invite's name comes back.
pub fn confirm_invite(
    message: &mut wire::Roster,
    node: NodeId,
    identity: &SigPublicKey,
) -> anyhow::Result<String> {
    let position = message
        .invites
        .iter()
        .position(|invite| invite.node_id == u32::from(node))
        .with_context(|| format!("the roster lists no invite of node {node}"))?;
    let invite = message.invites.remove(position);
    message.members.push(wire::Member {
        node_id: invite.node_id,
        name: invite.name.clone(),
        identity_pub: identity.to_wire(),
        tags: invite.tags,
        roles: invite.roles,
        static_endpoints: Vec::new(),
        min_record_seq: 0,
        spoke_endpoint: String::new(),
        allowed_exits: Vec::new(),
    });
    Ok(invite.name)
}

/// Moves the expiry of the spoke named `name` and counts the renewal (section 9.3).
pub fn renew_spoke(message: &mut wire::Roster, name: &str, not_after: u64) -> anyhow::Result<NodeId> {
    let spoke = message
        .spokes
        .iter_mut()
        .find(|spoke| spoke.name == name)
        .with_context(|| {
            format!("the roster lists no device {name:?}: `hopak admin device ls` lists them")
        })?;
    spoke.not_after = not_after;
    spoke.renewals = spoke.renewals.saturating_add(1);
    NodeId::try_from(spoke.node_id).context("the device's node id")
}

/// Grants or withdraws the internet exit of the spoke named `name` and leaves every other field of the
/// roster as it is (DESIGN.md sections 9.1 and 9.2, row 138). The spoke's node id comes back with the value
/// it had, so that a caller asked for the value already held can sign nothing (row 122).
pub fn set_spoke_exit(message: &mut wire::Roster, name: &str, exit: bool) -> anyhow::Result<(NodeId, bool)> {
    let spoke = message
        .spokes
        .iter_mut()
        .find(|spoke| spoke.name == name)
        .with_context(|| {
            format!("the roster lists no device {name:?}: `hopak admin device ls` lists them")
        })?;
    let node = NodeId::try_from(spoke.node_id).context("the device's node id")?;
    let before = std::mem::replace(&mut spoke.exit, exit);
    Ok((node, before))
}

/// Sets the `spoke_endpoint` of member `node` and leaves every other field of the roster as it is
/// (DESIGN.md sections 4.6 and 9.1). Whether the member may have one is the roster's rule, which
/// [`successor`] checks.
pub fn set_spoke_endpoint(
    message: &mut wire::Roster,
    node: NodeId,
    endpoint: &Endpoint,
) -> anyhow::Result<()> {
    let member = message
        .members
        .iter_mut()
        .find(|member| member.node_id == u32::from(node))
        .with_context(|| format!("the roster lists no member of node {node}"))?;
    member.spoke_endpoint = endpoint.to_string();
    Ok(())
}

/// Requested edits to one member's entry in [`edit_member`] (DESIGN.md section 4.6).
#[derive(Debug, Clone, Default)]
pub struct MemberEdits {
    /// Roles to add.
    pub add_roles: Roles,
    /// Roles to remove.
    pub rm_roles: Roles,
    /// Tags to add (validated syntax, deduplicated against existing tags).
    pub add_tags: Vec<String>,
    /// Tags to remove.
    pub rm_tags: Vec<String>,
    /// Replace `static_endpoints` with this list when `Some` (empty clears all static endpoints).
    pub static_endpoints: Option<Vec<Endpoint>>,
    /// Set `spoke_endpoint` when `Some`.
    pub spoke_endpoint: Option<Endpoint>,
    /// Replace `allowed_exits` when `Some` (empty clears all authorized Hopak exits).
    pub allowed_exits: Option<Vec<NodeId>>,
}

/// What [`edit_member`] changed on a member's entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberDiff {
    /// `(before, after)` if roles changed.
    pub roles: Option<(Roles, Roles)>,
    /// `(before, after)` if tags changed.
    pub tags: Option<(Vec<String>, Vec<String>)>,
    /// `(before, after)` if static endpoints changed.
    pub static_endpoints: Option<(Vec<String>, Vec<String>)>,
    /// `(before, after)` if spoke endpoint changed.
    pub spoke_endpoint: Option<(String, String)>,
    /// `(before, after)` if `allowed_exits` changed.
    pub allowed_exits: Option<(Vec<u32>, Vec<u32>)>,
}

impl MemberDiff {
    /// Whether no field of the member changed.
    pub fn is_empty(&self) -> bool {
        self.roles.is_none()
            && self.tags.is_none()
            && self.static_endpoints.is_none()
            && self.spoke_endpoint.is_none()
            && self.allowed_exits.is_none()
    }
}

/// Applies `edits` to member `node` in `message`, returning what changed (DESIGN.md section 4.6).
///
/// If removing [`Roles::GATEWAY`] leaves a member without the gateway role and no new `spoke_endpoint` was
/// requested, any existing `spoke_endpoint` is cleared so the resulting roster stays valid under section
/// 13.2. Setting a `spoke_endpoint` on a member without the gateway role (after role edits) is refused.
pub fn edit_member(
    message: &mut wire::Roster,
    node: NodeId,
    edits: &MemberEdits,
) -> anyhow::Result<MemberDiff> {
    let member = message
        .members
        .iter_mut()
        .find(|member| member.node_id == u32::from(node))
        .with_context(|| format!("the roster lists no member of node {node}"))?;

    let old_roles = Roles::try_from(member.roles).context("the member's current roles")?;
    let new_roles = Roles::try_from((old_roles | edits.add_roles).bits() & !edits.rm_roles.bits())
        .context("computing updated member roles")?;
    let roles_diff = (new_roles != old_roles).then_some((old_roles, new_roles));
    member.roles = new_roles.bits();

    let old_tags = member.tags.clone();
    let mut new_tags: Vec<String> = old_tags
        .iter()
        .filter(|tag| !edits.rm_tags.iter().any(|rm| rm == *tag))
        .cloned()
        .collect();
    for tag in &edits.add_tags {
        if !new_tags.iter().any(|existing| existing == tag) {
            new_tags.push(tag.clone());
        }
    }
    let tags_diff = (new_tags != old_tags).then_some((old_tags, new_tags.clone()));
    member.tags = new_tags;

    let static_diff = if let Some(endpoints) = &edits.static_endpoints {
        let old_static = member.static_endpoints.clone();
        let mut new_static = Vec::with_capacity(endpoints.len());
        for endpoint in endpoints {
            let text = endpoint.to_string();
            if !new_static.iter().any(|existing| existing == &text) {
                new_static.push(text);
            }
        }
        let changed = (new_static != old_static).then_some((old_static, new_static.clone()));
        member.static_endpoints = new_static;
        changed
    } else {
        None
    };

    let old_spoke = member.spoke_endpoint.clone();
    let new_spoke = match &edits.spoke_endpoint {
        Some(endpoint) => {
            if !new_roles.contains(Roles::GATEWAY) {
                bail!(
                    "{:?} (node {node}) has no gateway role, and only a gateway has an address for devices \
                     (DESIGN.md section 13.2): nothing was signed",
                    member.name
                );
            }
            endpoint.to_string()
        }
        None if !new_roles.contains(Roles::GATEWAY) => String::new(),
        None => old_spoke.clone(),
    };
    let spoke_diff = (new_spoke != old_spoke).then_some((old_spoke, new_spoke.clone()));
    member.spoke_endpoint = new_spoke;

    let exits_diff = if let Some(exits) = &edits.allowed_exits {
        let old_exits = member.allowed_exits.clone();
        let mut new_exits = Vec::with_capacity(exits.len());
        for &exit_id in exits {
            let raw = u32::from(exit_id);
            if !new_exits.contains(&raw) {
                new_exits.push(raw);
            }
        }
        let changed = (new_exits != old_exits).then_some((old_exits, new_exits.clone()));
        member.allowed_exits = new_exits;
        changed
    } else {
        None
    };

    Ok(MemberDiff {
        roles: roles_diff,
        tags: tags_diff,
        static_endpoints: static_diff,
        spoke_endpoint: spoke_diff,
        allowed_exits: exits_diff,
    })
}

/// Adds an authority public key to `message.authorities` (DESIGN.md sections 3.6 and 4.6).
///
/// When `first` is true, the key is placed at rank 0 (first in rank, demoting existing keys by one);
/// otherwise it is appended at the end. Returns the new key's 0-based rank. Refuses duplicates.
pub fn add_authority(message: &mut wire::Roster, key: &SigPublicKey, first: bool) -> anyhow::Result<usize> {
    let wire_key = key.to_wire();
    if message.authorities.iter().any(|existing| existing == &wire_key) {
        bail!(
            "authority key {} (key id {}) is already in the roster",
            key,
            key.key_id()
        );
    }
    if first {
        message.authorities.insert(0, wire_key);
        Ok(0)
    } else {
        let rank = message.authorities.len();
        message.authorities.push(wire_key);
        Ok(rank)
    }
}

/// Removes an authority public key matching `selector` from `message.authorities` (DESIGN.md section 4.6).
///
/// Refuses to remove the last remaining authority key. Returns `(old_rank, removed_key)`.
pub fn remove_authority(
    message: &mut wire::Roster,
    selector: &AuthoritySelector,
) -> anyhow::Result<(usize, SigPublicKey)> {
    let mut found: Option<(usize, SigPublicKey)> = None;
    for (rank, raw) in message.authorities.iter().enumerate() {
        let parsed = SigPublicKey::try_from(raw.as_slice()).context("an authority key in the roster")?;
        if selector.matches(&parsed) {
            found = Some((rank, parsed));
            break;
        }
    }
    let Some((rank, key)) = found else {
        bail!("the roster lists no matching authority key: `hopak admin authority ls` lists them");
    };
    if message.authorities.len() <= 1 {
        bail!(
            "cannot remove authority key {} (key id {}): a roster must keep at least one authority",
            key,
            key.key_id()
        );
    }
    message.authorities.remove(rank);
    Ok((rank, key))
}

/// What kind of entry [`remove`] took out of a roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removed {
    /// A member.
    Member,
    /// A stock spoke.
    Spoke,
    /// An invite, open or lapsed: its token and any redemption of it are void with the roster that drops
    /// it (DESIGN.md section 3.4).
    Invite,
}

/// Removes the members, spokes and invites named `names` and tombstones their ids, so that none is issued
/// again (section 3.6): an invite's node id was handed out in its token. `me` is the local node, which
/// cannot revoke itself here.
pub fn remove(
    message: &mut wire::Roster,
    names: &[String],
    me: NodeId,
) -> anyhow::Result<Vec<(String, NodeId, Removed)>> {
    let mut removed = Vec::new();
    for name in names {
        if let Some(position) = message.spokes.iter().position(|spoke| &spoke.name == name) {
            let spoke = message.spokes.remove(position);
            let node = NodeId::try_from(spoke.node_id).context("the device's node id")?;
            removed.push((spoke.name, node, Removed::Spoke));
        } else if let Some(position) = message.members.iter().position(|member| &member.name == name) {
            if message.members.get(position).map(|member| member.node_id) == Some(u32::from(me)) {
                bail!("{name:?} is this host: it cannot revoke itself");
            }
            let member = message.members.remove(position);
            let node = NodeId::try_from(member.node_id).context("the member's node id")?;
            removed.push((member.name, node, Removed::Member));
        } else if let Some(position) = message.invites.iter().position(|invite| &invite.name == name) {
            let invite = message.invites.remove(position);
            let node = NodeId::try_from(invite.node_id).context("the invite's node id")?;
            removed.push((invite.name, node, Removed::Invite));
        } else {
            bail!("the roster lists no member, device or invite {name:?}: `hopak status` lists them");
        }
    }
    for (_, node, _) in &removed {
        message.tombstones.push(u32::from(*node));
    }
    Ok(removed)
}

/// The address plan of a roster.
pub fn plan(roster: &Roster) -> AddressPlan {
    roster.address_plan()
}

#[cfg(test)]
mod tests {
    use hopak_trust::{AuthoritySecretKey, IdentitySecretKey};

    use super::*;

    const T0: u64 = 1_800_000_000;

    fn authority() -> AuthoritySecretKey {
        AuthoritySecretKey::from_bytes(&[0xA0; 32])
    }

    fn mesh() -> MeshId {
        MeshId::from_bytes([0x4D; 32])
    }

    fn first(payload_extra: &[u8]) -> wire::Signed {
        let identity = IdentitySecretKey::from_bytes(&[0xB1; 32]);
        let endpoint: Endpoint = "home.example.net:51820".parse().unwrap();
        let mesh4: Mesh4 = "100.80.7.0/24".parse().unwrap();
        let message = init_roster(
            mesh(),
            &authority().public_key(),
            mesh4,
            "hub",
            &identity.public_key(),
            &endpoint,
            WallTime::from(T0),
        );
        let mut payload = encode_payload(&message).unwrap();
        payload.extend_from_slice(payload_extra);
        authority()
            .sign(&Roster::from_payload(payload).unwrap())
            .into_wire()
    }

    fn base(signed: wire::Signed) -> anyhow::Result<Base> {
        let update = wire::Update {
            roster_path: vec![signed],
            ..wire::Update::default()
        };
        Base::verify(mesh(), authority().public_key(), update)
    }

    #[test]
    fn a_base_with_fields_this_version_does_not_know_is_refused_for_editing() {
        let plain = base(first(&[])).unwrap();
        assert_eq!(plain.message().unwrap().serial, 1);
        // Field 99, a varint, as a newer writer might add it: prost would drop it on re-encoding.
        let newer = base(first(&[0x98, 0x06, 0x01])).unwrap();
        let err = newer.message().unwrap_err();
        assert!(
            err.to_string().contains("fields this version does not know"),
            "{err:#}"
        );
    }

    #[test]
    fn a_base_another_authority_signed_is_no_base() {
        let mut signed = first(&[]);
        signed.sig[0] ^= 1;
        let _err = base(signed).unwrap_err();
    }

    #[test]
    fn an_agent_that_holds_a_roster_this_key_did_not_sign_gives_no_base() {
        // Roster 2 of another authority beside roster 1 of this one: signing serial 2 here would race it.
        let stranger = AuthoritySecretKey::from_bytes(&[0x01; 32]);
        let plain = base(first(&[])).unwrap();
        let mut message = plain.message().unwrap();
        message.serial = 2;
        let theirs = Roster::from_payload(encode_payload(&message).unwrap()).unwrap();
        let update = wire::Update {
            roster_path: vec![first(&[]), stranger.sign(&theirs).into_wire()],
            ..wire::Update::default()
        };
        let err = Base::verify(mesh(), authority().public_key(), update).unwrap_err();
        assert!(err.to_string().contains("does not verify"), "{err:#}");
    }

    #[test]
    fn a_rotated_authority_verifies_past_pre_rotation_bridge_rosters() {
        let old = authority();
        let new = AuthoritySecretKey::from_bytes(&[0xA9; 32]);
        let stranger = AuthoritySecretKey::from_bytes(&[0x01; 32]);

        // Serial 1: signed by `old`, adding `new` at rank 0 (as `migrate-pq` does).
        let mut msg1 = base(first(&[])).unwrap().message().unwrap();
        msg1.authorities = vec![new.public_key().to_wire(), old.public_key().to_wire()];
        let r1 = Roster::from_payload(encode_payload(&msg1).unwrap()).unwrap();
        let s1 = old.sign(&r1).into_wire();

        // Serial 2: signed by `new`, retiring `old`.
        let mut msg2 = msg1;
        msg2.serial = 2;
        msg2.authorities = vec![new.public_key().to_wire()];
        let r2 = Roster::from_payload(encode_payload(&msg2).unwrap()).unwrap();
        let s2 = new.sign(&r2).into_wire();

        // Serial 3: normal update signed by `new`.
        let mut msg3 = msg2;
        msg3.serial = 3;
        let r3 = Roster::from_payload(encode_payload(&msg3).unwrap()).unwrap();
        let s3 = new.sign(&r3).into_wire();

        let verified = Base::verify(
            mesh(),
            new.public_key(),
            wire::Update {
                roster_path: vec![s1.clone(), s2.clone(), s3],
                ..wire::Update::default()
            },
        )
        .unwrap();
        assert_eq!(verified.roster().serial().get(), 3);

        // A tampered signature claiming `new`'s key id before `s2` is still rejected.
        let mut forged_before = s2.clone();
        forged_before.sig[0] ^= 0xFF;
        let err = Base::verify(
            mesh(),
            new.public_key(),
            wire::Update {
                roster_path: vec![forged_before, s2.clone()],
                ..wire::Update::default()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not verify"), "{err:#}");

        // An unauthorized roster after `new` took over is still rejected.
        let s3_stranger = stranger.sign(&r3).into_wire();
        let err = Base::verify(
            mesh(),
            new.public_key(),
            wire::Update {
                roster_path: vec![s1, s2, s3_stranger],
                ..wire::Update::default()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not verify"), "{err:#}");
    }

    #[test]
    fn the_successor_has_the_next_serial_and_node_ids_are_never_reused() {
        let plain = base(first(&[])).unwrap();
        let mut message = plain.message().unwrap();
        let psk = hopak_trust::Psk::from_bytes(&[0xE0; 32]);
        let node = next_node_id(plain.roster()).unwrap();
        assert_eq!(node, NodeId::new(2).unwrap());
        let key = hopak_trust::WgSecretKey::from_bytes(&[0xD0; 32]).public_key();
        add_spoke(
            &mut message,
            node,
            "phone-stock",
            key,
            HUB,
            psk.commit(mesh(), node),
            0,
        );
        let next = successor(plain.roster(), message.clone(), WallTime::from(T0 + 5)).unwrap();
        assert_eq!(next.serial().get(), 2);
        assert_eq!(next.issued_at().as_secs(), T0 + 5);
        assert_eq!(next.writer(), WRITER);

        let removed = remove(&mut message, &["phone-stock".to_owned()], HUB).unwrap();
        assert_eq!(removed, [("phone-stock".to_owned(), node, Removed::Spoke)]);
        let after = successor(plain.roster(), message, WallTime::from(T0 + 6)).unwrap();
        assert_eq!(
            next_node_id(&after).unwrap(),
            NodeId::new(3).unwrap(),
            "the tombstone keeps id 2"
        );
        assert!(name_taken(&next, "phone-stock") && !name_taken(&after, "phone-stock"));
    }

    #[test]
    fn an_invite_is_removed_by_name_and_its_node_id_tombstoned() {
        let plain = base(first(&[])).unwrap();
        let mut message = plain.message().unwrap();
        let node = next_node_id(plain.roster()).unwrap();
        let seed = hopak_trust::InviteSeed::from_bytes(&[0x5E; 32]);
        let invite = NewInvite {
            node,
            name: "box2",
            credential: seed.credential_key(mesh(), node).unwrap().public_key(),
            wg_key: seed.wg_key(mesh(), node).unwrap().public_key(),
            tags: &[],
            roles: Roles::NONE,
            not_after: WallTime::from(T0 + 900),
            quic_spki_commit: None,
        };
        add_invite(&mut message, &invite);
        let invited = successor(plain.roster(), message.clone(), WallTime::from(T0 + 1)).unwrap();
        assert!(name_taken(&invited, "box2"));

        let removed = remove(&mut message, &["box2".to_owned()], HUB).unwrap();
        assert_eq!(removed, [("box2".to_owned(), node, Removed::Invite)]);
        let withdrawn = successor(plain.roster(), message, WallTime::from(T0 + 2)).unwrap();
        assert_eq!(withdrawn.invites(), []);
        assert_eq!(withdrawn.tombstones(), [node]);
        assert!(!name_taken(&withdrawn, "box2"));
        assert_eq!(next_node_id(&withdrawn).unwrap(), NodeId::new(3).unwrap());
    }

    /// The message of roster 1 with the spokes `phone-stock` and `tablet` of the hub added, as nodes 2
    /// and 3, neither with the internet exit.
    fn with_two_spokes(plain: &Base) -> wire::Roster {
        let mut message = plain.message().unwrap();
        for (id, name) in [(2, "phone-stock"), (3, "tablet")] {
            let node = NodeId::new(id).unwrap();
            let fill = u8::try_from(id).unwrap();
            let key = hopak_trust::WgSecretKey::from_bytes(&[0xD0 + fill; 32]).public_key();
            let psk = hopak_trust::Psk::from_bytes(&[0xE0 + fill; 32]);
            add_spoke(&mut message, node, name, key, HUB, psk.commit(mesh(), node), 0);
        }
        message
    }

    /// The internet exit of each spoke of a roster, by name.
    fn exits(roster: &Roster) -> Vec<(&str, bool)> {
        roster
            .spokes()
            .iter()
            .map(|spoke| (spoke.name().as_str(), spoke.exit()))
            .collect()
    }

    #[test]
    fn the_exit_of_a_device_is_granted_and_withdrawn_by_name_and_the_old_value_comes_back() {
        let plain = base(first(&[])).unwrap();
        let mut message = with_two_spokes(&plain);
        let before = message.clone();
        let phone = NodeId::new(2).unwrap();

        assert_eq!(
            set_spoke_exit(&mut message, "phone-stock", true).unwrap(),
            (phone, false)
        );
        let granted = successor(plain.roster(), message.clone(), WallTime::from(T0 + 1)).unwrap();
        assert_eq!(exits(&granted), [("phone-stock", true), ("tablet", false)]);
        // Asked for the value it holds, the device reports it, and the message stays as it was.
        let held = message.clone();
        assert_eq!(
            set_spoke_exit(&mut message, "phone-stock", true).unwrap(),
            (phone, true)
        );
        assert_eq!(message, held);

        assert_eq!(
            set_spoke_exit(&mut message, "phone-stock", false).unwrap(),
            (phone, true)
        );
        let withdrawn = successor(plain.roster(), message.clone(), WallTime::from(T0 + 2)).unwrap();
        assert_eq!(exits(&withdrawn), [("phone-stock", false), ("tablet", false)]);
        // False is not encoded: the message is the one that never had the grant.
        assert_eq!(message, before);
        assert_eq!(
            encode_payload(&message).unwrap(),
            encode_payload(&before).unwrap()
        );

        // A name that is no device, a member's among them, changes nothing.
        for name in ["laptop", "hub"] {
            let err = set_spoke_exit(&mut message, name, true).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("the roster lists no device {name:?}: `hopak admin device ls` lists them")
            );
            assert_eq!(message, before);
        }
    }

    #[test]
    fn edits_of_a_roster_keep_the_exit_of_every_device_they_do_not_name() {
        let plain = base(first(&[])).unwrap();
        let mut message = with_two_spokes(&plain);
        set_spoke_exit(&mut message, "phone-stock", true).unwrap();

        renew_spoke(&mut message, "phone-stock", T0 + 86_400).unwrap();
        let endpoint: Endpoint = "home.example.net:51900".parse().unwrap();
        set_spoke_endpoint(&mut message, HUB, &endpoint).unwrap();
        let removed = remove(&mut message, &["tablet".to_owned()], HUB).unwrap();
        assert_eq!(removed.len(), 1);

        let next = successor(plain.roster(), message, WallTime::from(T0 + 1)).unwrap();
        assert_eq!(exits(&next), [("phone-stock", true)]);
        let phone = next.spoke_by_name("phone-stock").unwrap();
        assert_eq!(
            (phone.renewals(), phone.not_after()),
            (1, Some(WallTime::from(T0 + 86_400)))
        );
    }

    #[test]
    fn a_base_whose_device_has_the_exit_passes_the_re_encoding_guard() {
        let plain = base(first(&[])).unwrap();
        let mut message = with_two_spokes(&plain);
        set_spoke_exit(&mut message, "phone-stock", true).unwrap();
        let signed = authority()
            .sign(&Roster::from_payload(encode_payload(&message).unwrap()).unwrap())
            .into_wire();
        let granted = base(signed).unwrap();
        assert_eq!(
            exits(granted.roster()),
            [("phone-stock", true), ("tablet", false)]
        );
        // This version knows the field, so the edit starts from the message as it was signed.
        assert_eq!(granted.message().unwrap(), message);
    }

    #[test]
    fn a_random_mesh_prefix_is_a_24_inside_100_64_0_0_10() {
        for random in [[0, 0], [0xFF, 0xFF], [0x40, 0x07], [0x12, 0x34]] {
            let mesh4 = mesh4_from(random).unwrap();
            let text = mesh4.to_string();
            let second: u8 = text.split('.').nth(1).unwrap().parse().unwrap();
            assert!((64..=127).contains(&second) && text.ends_with(".0/24"), "{text}");
        }
        assert_eq!(mesh4_from([0x10, 0x07]).unwrap().to_string(), "100.80.7.0/24");
    }

    #[test]
    fn edit_member_updates_roles_tags_static_endpoints_and_clears_spoke_endpoint_without_gateway() {
        let plain = base(first(&[])).unwrap();
        let mut message = plain.message().unwrap();
        let ep1: Endpoint = "192.0.2.10:51821".parse().unwrap();
        let ep2: Endpoint = "[2001:db8::10]:51821".parse().unwrap();
        let diff = edit_member(
            &mut message,
            HUB,
            &MemberEdits {
                add_roles: Roles::NONE,
                rm_roles: Roles::GATEWAY,
                add_tags: vec!["core".into(), "home".into()],
                rm_tags: Vec::new(),
                static_endpoints: Some(vec![ep1.clone(), ep2.clone()]),
                spoke_endpoint: None,
                allowed_exits: None,
            },
        )
        .unwrap();
        let expected_roles = Roles::try_from(Roles::ALL.bits() & !Roles::GATEWAY.bits()).unwrap();
        assert_eq!(diff.roles, Some((Roles::ALL, expected_roles)));
        assert_eq!(diff.tags, Some((Vec::new(), vec!["core".into(), "home".into()])));
        assert_eq!(
            diff.static_endpoints,
            Some((
                Vec::new(),
                vec!["192.0.2.10:51821".into(), "[2001:db8::10]:51821".into()]
            ))
        );
        assert_eq!(
            diff.spoke_endpoint,
            Some(("home.example.net:51820".into(), String::new()))
        );
        let next = successor(plain.roster(), message.clone(), WallTime::from(T0 + 1)).unwrap();
        let hub = next.member(HUB).unwrap();
        assert!(!hub.roles().contains(Roles::GATEWAY));
        assert_eq!(hub.spoke_endpoint(), None);
        assert_eq!(hub.static_endpoints(), [ep1, ep2]);

        // Re-applying identical edits is a no-op.
        let noop = edit_member(
            &mut message,
            HUB,
            &MemberEdits {
                add_tags: vec!["core".into()],
                ..MemberEdits::default()
            },
        )
        .unwrap();
        assert!(noop.is_empty());

        // Clearing static endpoints and removing a tag works cleanly.
        let clear = edit_member(
            &mut message,
            HUB,
            &MemberEdits {
                rm_tags: vec!["home".into()],
                static_endpoints: Some(Vec::new()),
                ..MemberEdits::default()
            },
        )
        .unwrap();
        assert_eq!(
            clear.tags,
            Some((vec!["core".into(), "home".into()], vec!["core".into()]))
        );
        assert!(clear.static_endpoints.is_some());
        let after = successor(plain.roster(), message, WallTime::from(T0 + 2)).unwrap();
        assert_eq!(after.member(HUB).unwrap().static_endpoints(), []);
    }

    #[test]
    fn authorities_can_be_added_at_rank_zero_or_end_and_removed_while_one_remains() {
        let plain = base(first(&[])).unwrap();
        let mut message = plain.message().unwrap();
        let offline = AuthoritySecretKey::from_bytes(&[0xB9; 32]).public_key();
        let backup = AuthoritySecretKey::from_bytes(&[0xBA; 32]).public_key();

        // Removing the only authority fails.
        let _err = remove_authority(
            &mut message,
            &AuthoritySelector::PublicKey(authority().public_key()),
        )
        .unwrap_err();

        assert_eq!(add_authority(&mut message, &offline, true).unwrap(), 0);
        assert_eq!(add_authority(&mut message, &backup, false).unwrap(), 2);
        // Duplicate is refused.
        let _err = add_authority(&mut message, &offline, false).unwrap_err();

        let next = successor(plain.roster(), message.clone(), WallTime::from(T0 + 1)).unwrap();
        assert_eq!(
            next.authorities(),
            [offline.clone(), authority().public_key(), backup.clone()]
        );

        let (rank, removed) =
            remove_authority(&mut message, &AuthoritySelector::KeyId(backup.key_id())).unwrap();
        assert_eq!((rank, removed), (2, backup));
        let after = successor(plain.roster(), message, WallTime::from(T0 + 2)).unwrap();
        assert_eq!(after.authorities(), [offline, authority().public_key()]);
    }
}
