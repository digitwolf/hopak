//! Which coordinator the agent talks to (DESIGN.md sections 3.4, 4.2 and 4.6): the member of the roster in
//! force with the coordinator role. On that host the agent uses the coordinator's agent socket; on any other
//! it opens the TCP control stream to the coordinator host's app address. Before a roster it talks to nobody,
//! unless it joins: a newcomer talks to the coordinator host its join token names, in the form its join is
//! at ([`join_target`]), and so does a node that holds no record of that host yet, until its join is over
//! (ISSUES #43).

use std::fmt;
use std::net::SocketAddrV6;

use hopak_core::control::{AuthParams, Form};
use hopak_proto::{Member, MeshId, NodeId, SigPublicKey, Ula, WgPublicKey};
use hopak_trust::{ChannelBinding, TrustState, Verified};

use crate::control::ControlTarget;
use crate::join::{DEFAULT_CONTROL_PORT, KeyInUse};
use crate::state::JoinAnchor;

/// The coordinator the agent's state points it to, or why there is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Upstream {
    /// The agent holds no roster yet: it has no mesh, or `init` has not given it the first roster.
    NoRoster,
    /// The roster in force does not list this node as a member.
    NotAMember,
    /// The roster in force names no coordinator host, or the one it names is not in force.
    Unnamed,
    /// This node is the coordinator host: the coordinator's agent socket, and the control listener.
    Local,
    /// Another node is, and the agent holds no record of it, so neither its key nor the binding is known.
    NoRecord {
        /// The coordinator host.
        node: NodeId,
    },
    /// Another node is: the TCP control stream to it.
    Remote(RemoteTarget),
    /// This node joins, or holds no record of the coordinator host yet and its join is not over: the TCP
    /// control stream to the host its join token names, in the form the join is at ([`join_target`]).
    Joining {
        /// The coordinator host.
        host: NodeId,
    },
}

impl Upstream {
    /// The transport of the stream, for `status`: `unix`, `tcp`, or none.
    pub(crate) fn transport(&self) -> Option<&'static str> {
        match self {
            Self::Local => Some("unix"),
            Self::Remote(_) | Self::Joining { .. } => Some("tcp"),
            Self::NoRoster | Self::NotAMember | Self::Unnamed | Self::NoRecord { .. } => None,
        }
    }

    /// The coordinator host, where the roster names one.
    pub(crate) fn host(&self) -> Option<NodeId> {
        match self {
            Self::NoRecord { node } => Some(*node),
            Self::Joining { host } => Some(*host),
            Self::Remote(remote) => Some(remote.target.coordinator()),
            Self::NoRoster | Self::NotAMember | Self::Unnamed | Self::Local => None,
        }
    }
}

impl fmt::Display for Upstream {
    /// Why there is no stream to a coordinator, or which stream there is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRoster => f.write_str("no roster yet: the coordinator host is not known"),
            Self::NotAMember => f.write_str("the roster in force does not list this node"),
            Self::Unnamed => f.write_str("the roster in force names no coordinator host"),
            Self::Local => f.write_str("this node is the coordinator host"),
            Self::NoRecord { node } => {
                write!(f, "no node record of the coordinator host {node} yet")
            }
            Self::Remote(remote) => write!(
                f,
                "the coordinator host {} at {}",
                remote.target.coordinator(),
                remote.target.destination()
            ),
            Self::Joining { host } => write!(f, "the coordinator host {host} the join token names"),
        }
    }
}

/// A TCP control stream to open: where to, and the form of its session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RemoteTarget {
    /// The addresses of the stream.
    pub(crate) target: ControlTarget,
    /// The node id the client's `Hello` states: this node's own on a member's stream.
    pub(crate) node: NodeId,
    /// The form of the session, with what its `Auth` proves. Two targets that differ in it, the binding
    /// included, are two streams: the binding is fixed for a session.
    pub(crate) form: Form,
}

/// The coordinator node `me` of mesh `mesh` talks to by `state`, the verified state it holds, if it has an
/// anchor.
///
/// `mesh_key` is this node's key on `hpk0` and `identity` its identity key, which the member form of the
/// stream binds and signs with (DESIGN.md section 4.2). The coordinator host is the member with the
/// coordinator role of the roster in force; a contested host (section 3.2) still counts, because the roster
/// that settles its serial comes from it. Its mesh key comes from its node record.
pub(crate) fn choose(
    state: Option<&TrustState>,
    me: NodeId,
    mesh: MeshId,
    mesh_key: WgPublicKey,
    identity: SigPublicKey,
) -> Upstream {
    let Some(state) = state else {
        return Upstream::NoRoster;
    };
    let Some(roster) = state.roster().map(Verified::object) else {
        return Upstream::NoRoster;
    };
    let in_force = |node| state.member(node).is_some() || state.contested_host(node).is_some();
    if !in_force(me) {
        return Upstream::NotAMember;
    }
    let Some(host) = roster
        .coordinator()
        .map(Member::node_id)
        .filter(|node| in_force(*node))
    else {
        return Upstream::Unnamed;
    };
    if host == me {
        return Upstream::Local;
    }
    let Some(record) = state.record(host) else {
        return Upstream::NoRecord { node: host };
    };
    let ula = Ula::from_mesh_id(&mesh);
    let destination = SocketAddrV6::new(ula.app(host), roster.params().control_port(), 0, 0);
    let target = ControlTarget::new(host, ula.app(me), destination, mesh_key);
    let auth = AuthParams {
        coordinator: host,
        // Version one binds the stream to the tunnel: the coordinator host's key first (section 4.2).
        binding: ChannelBinding::from_wg_keys(&record.object().wg_key(), &mesh_key),
        signer: identity,
    };
    Upstream::Remote(RemoteTarget {
        target,
        node: me,
        form: Form::Member(auth),
    })
}

/// What a node that joined with a token talks to while [`choose`] gives none, or no record of the host
/// (DESIGN.md sections 3.4 and 4.2, ISSUES #43): the coordinator host `anchor` names.
///
/// `chosen` is what [`choose`] gave; `joining` says whether a join runs in this agent. A node that joins
/// talks to the host before its first roster and while the roster lists it as no member; any node with a
/// join file does while it holds no record of that host, which an enrolment stream never delivers, until
/// its join is over ([`JoinAnchor::token_coordinator_key`]): from then on it is `chosen`, so that a host
/// whose record left force, as when the owner changed its identity key, is not reached with the token's key.
pub(crate) fn follow_join(chosen: Upstream, anchor: Option<&JoinAnchor>, joining: bool) -> Upstream {
    let Some(anchor) = anchor.filter(|anchor| anchor.token_coordinator_key().is_some()) else {
        return chosen;
    };
    let host = anchor.coordinator;
    match chosen {
        Upstream::NoRecord { node } if node == host => Upstream::Joining { host },
        Upstream::NoRoster | Upstream::NotAMember if joining => Upstream::Joining { host },
        Upstream::NoRoster
        | Upstream::NotAMember
        | Upstream::Unnamed
        | Upstream::Local
        | Upstream::NoRecord { .. }
        | Upstream::Remote(_)
        | Upstream::Joining { .. } => chosen,
    }
}

/// The stream of an attempt of a node that joined with the token `anchor` describes, with `key` on `hpk0`
/// (DESIGN.md sections 3.4 and 4.2): from this node's app address to the coordinator host's and the roster's
/// `control_port`, 8765 before a roster.
///
/// - With the invite's key, the enrolment form: the hello names the invite's node id, is signed by the
///   credential key, and binds the token's key of the coordinator host and the invite's WireGuard key.
/// - With the mesh key, the member form: signed by the identity key, binding the coordinator host's key from
///   its record or, while the node holds none, from the token (ISSUES #43), and the mesh key.
///
/// `None` once the join is over: the token's key of the coordinator host is not used again.
pub(crate) fn join_target(
    anchor: &JoinAnchor,
    state: Option<&TrustState>,
    key: KeyInUse,
    mesh_key: WgPublicKey,
    identity: SigPublicKey,
) -> Option<RemoteTarget> {
    let token_key = anchor.token_coordinator_key()?;
    let host = anchor.coordinator;
    let port = state
        .and_then(TrustState::roster)
        .map(|roster| roster.object().params().control_port())
        .unwrap_or(DEFAULT_CONTROL_PORT);
    let ula = Ula::from_mesh_id(&anchor.mesh);
    let destination = SocketAddrV6::new(ula.app(host), port, 0, 0);
    let (device_key, auth) = match key {
        KeyInUse::Invite => {
            let invite = anchor.invite();
            let auth = AuthParams {
                coordinator: host,
                binding: ChannelBinding::from_wg_keys(&token_key, &invite.wg),
                signer: invite.credential,
            };
            (invite.wg, Form::Enrolment(auth))
        }
        KeyInUse::Mesh => {
            let host_key = state
                .and_then(|state| state.record(host))
                .map(|record| record.object().wg_key())
                .unwrap_or(token_key);
            let auth = AuthParams {
                coordinator: host,
                binding: ChannelBinding::from_wg_keys(&host_key, &mesh_key),
                signer: identity,
            };
            (mesh_key, Form::Member(auth))
        }
    };
    Some(RemoteTarget {
        target: ControlTarget::new(host, ula.app(anchor.node), destination, device_key),
        node: anchor.node,
        form: auth,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    //! The coordinator choice, and a small mesh the other unit tests share: rosters, records and states
    //! built from constant seeds. Every key here is test data; none ever configured a device, and every
    //! address is from a documentation range.

    use std::collections::BTreeMap;
    use std::net::Ipv6Addr;

    use hopak_core::{Netmap, build_netmap};
    use hopak_policy::Policy;
    use hopak_proto::signed::encode_payload;
    use hopak_proto::{NodeRecord, Roles, Roster, WallTime, wire};
    use hopak_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, WgSecretKey};

    use super::*;

    /// The day the mesh was made.
    pub(crate) const T0: u64 = 1_800_000_000;

    pub(crate) fn mesh() -> MeshId {
        MeshId::from_bytes([0x4D; 32])
    }

    pub(crate) fn node(id: u16) -> NodeId {
        NodeId::new(id).expect("a node id from 1")
    }

    pub(crate) fn authority() -> AuthoritySecretKey {
        AuthoritySecretKey::from_bytes(&[0xA0; 32])
    }

    pub(crate) fn identity(id: u8) -> IdentitySecretKey {
        IdentitySecretKey::from_bytes(&[0xB0_u8.wrapping_add(id); 32])
    }

    pub(crate) fn mesh_key(id: u8) -> WgPublicKey {
        WgSecretKey::from_bytes(&[0xC0_u8.wrapping_add(id); 32]).public_key()
    }

    /// One member of a roster: its id, its roles and its static endpoints.
    pub(crate) type MemberSpec<'a> = (u8, Roles, &'a [&'a str]);

    /// Roster `serial` with these members.
    pub(crate) fn roster(serial: u64, members: &[MemberSpec<'_>]) -> Roster {
        roster_with(serial, members, 1280, 8765)
    }

    /// Roster `serial` with these members, the mesh MTU `mtu` and the control port `control_port`.
    pub(crate) fn roster_with(
        serial: u64,
        members: &[MemberSpec<'_>],
        mtu: u32,
        control_port: u32,
    ) -> Roster {
        roster_inviting(serial, members, Vec::new(), mtu, control_port)
    }

    /// Roster `serial` with these members and `invites`, the mesh MTU `mtu` and the control port
    /// `control_port`.
    pub(crate) fn roster_inviting(
        serial: u64,
        members: &[MemberSpec<'_>],
        invites: Vec<wire::Invite>,
        mtu: u32,
        control_port: u32,
    ) -> Roster {
        let members = members
            .iter()
            .map(|(id, roles, statics)| wire::Member {
                node_id: (*id).into(),
                name: format!("node{id}"),
                identity_pub: identity(*id).public_key().to_wire(),
                roles: roles.bits(),
                static_endpoints: statics.iter().map(ToString::to_string).collect(),
                ..wire::Member::default()
            })
            .collect();
        let message = wire::Roster {
            format: 1,
            mesh_id: mesh().into(),
            serial,
            issued_at: T0 + serial,
            authorities: vec![authority().public_key().to_wire()],
            params: Some(wire::Params {
                mesh4: "100.80.7.0/24".into(),
                mtu,
                dns_suffix: "mesh.internal".into(),
                min_cap: 1,
                freshness_mode: 1,
                freshness_ttl_s: 14 * 86_400,
                freshness_quorum: 1,
                pq_mode: 0,
                control_port,
                sync_port: 8767,
            }),
            members,
            invites,
            policy_toml: Policy::INIT.into(),
            writer: "agent test".into(),
            ..wire::Roster::default()
        };
        Roster::from_payload(encode_payload(&message).expect("a small roster")).expect("a valid roster")
    }

    /// The record of node `id`, which publishes `local` as its local endpoints.
    pub(crate) fn record(id: u8, local: &[&str]) -> NodeRecord {
        let message = wire::NodeRecord {
            mesh_id: mesh().into(),
            node_id: id.into(),
            seq: T0,
            wg_pub: mesh_key(id).into(),
            gw_pub: WgSecretKey::from_bytes(&[0xD0_u8.wrapping_add(id); 32])
                .public_key()
                .into(),
            wg_port: 51_821,
            gw_port: 51_820,
            cap: 1,
            local_endpoints: local.iter().map(ToString::to_string).collect(),
            issued_at: T0,
            not_after: T0 + 90 * 86_400,
            ..wire::NodeRecord::default()
        };
        NodeRecord::from_payload(encode_payload(&message).expect("a small record")).expect("a valid record")
    }

    /// A state without a roster.
    pub(crate) fn empty() -> TrustState {
        TrustState::new(
            mesh(),
            Anchor::AuthorityKey {
                key: authority().public_key(),
            },
        )
    }

    /// Applies roster `serial` with these members to `state`.
    pub(crate) fn apply_roster(state: &mut TrustState, serial: u64, members: &[MemberSpec<'_>]) {
        state
            .apply_roster(authority().sign(&roster(serial, members)))
            .expect("the roster is taken");
    }

    /// Applies the record of node `id` with these local endpoints to `state`.
    pub(crate) fn apply_record(state: &mut TrustState, id: u8, local: &[&str]) {
        state
            .apply_record(identity(id).sign(&record(id, local)))
            .expect("the record is taken");
    }

    /// The netmap of node `me` at a time when every record holds.
    pub(crate) fn netmap(state: &TrustState, me: u16) -> Netmap {
        let (netmap, _) =
            build_netmap(state, node(me), &BTreeMap::new(), WallTime::from(T0 + 100)).expect("a netmap");
        netmap
    }

    /// The hub with every role, and node 3 with none.
    const HUB_AND_BOX: [MemberSpec<'static>; 2] = [(1, Roles::ALL, &[]), (3, Roles::NONE, &[])];

    /// What node `me` chooses, with its own keys.
    fn choice(state: Option<&TrustState>, me: u16) -> Upstream {
        let id = u8::try_from(me).unwrap();
        choose(state, node(me), mesh(), mesh_key(id), identity(id).public_key())
    }

    fn records(state: &mut TrustState) {
        apply_record(state, 1, &[]);
        apply_record(state, 3, &[]);
    }

    #[test]
    fn before_a_roster_there_is_no_coordinator_at_all() {
        assert_eq!(choice(None, 3), Upstream::NoRoster);
        let none = choice(Some(&empty()), 3);
        assert_eq!(none, Upstream::NoRoster);
        assert_eq!(none.transport(), None);
        assert_eq!(none.host(), None);
    }

    #[test]
    fn the_coordinator_host_talks_to_its_own_coordinator_over_the_agent_socket() {
        let mut state = empty();
        apply_roster(&mut state, 1, &HUB_AND_BOX);
        let chosen = choice(Some(&state), 1);
        assert_eq!(chosen, Upstream::Local);
        assert_eq!(chosen.transport(), Some("unix"));
    }

    #[test]
    fn another_member_opens_the_tcp_stream_bound_to_both_keys() {
        let mut state = empty();
        apply_roster(&mut state, 1, &HUB_AND_BOX);
        // Without the coordinator host's record its key, and so the binding, is unknown.
        assert_eq!(choice(Some(&state), 3), Upstream::NoRecord { node: node(1) });
        records(&mut state);
        let chosen = choice(Some(&state), 3);
        assert_eq!(chosen.transport(), Some("tcp"));
        assert_eq!(chosen.host(), Some(node(1)));
        let Upstream::Remote(remote) = chosen else {
            panic!("a remote coordinator: {chosen:?}");
        };
        let ula = Ula::from_mesh_id(&mesh());
        assert_eq!(remote.target.coordinator(), node(1));
        assert_eq!(remote.target.source(), ula.app(node(3)));
        assert_eq!(remote.target.device_key(), mesh_key(3));
        assert_eq!(
            remote.target.destination(),
            SocketAddrV6::new(ula.app(node(1)), 8765, 0, 0)
        );
        assert_ne!(remote.target.source(), Ipv6Addr::UNSPECIFIED);
        assert_eq!(remote.node, node(3));
        let Form::Member(auth) = remote.form else {
            panic!("the member form: {:?}", remote.form);
        };
        assert_eq!(auth.coordinator, node(1));
        assert_eq!(auth.signer, identity(3).public_key());
        // The coordinator host's key comes first (section 4.2).
        assert_eq!(
            auth.binding,
            ChannelBinding::from_wg_keys(&mesh_key(1), &mesh_key(3))
        );
        assert_ne!(
            auth.binding,
            ChannelBinding::from_wg_keys(&mesh_key(3), &mesh_key(1))
        );
    }

    #[test]
    fn a_roster_without_a_coordinator_or_without_this_node_gives_none() {
        let mut state = empty();
        apply_roster(&mut state, 1, &[(1, Roles::RELAY, &[]), (3, Roles::NONE, &[])]);
        records(&mut state);
        assert_eq!(choice(Some(&state), 3), Upstream::Unnamed);
        // Node 2 is no member of the roster.
        assert_eq!(choice(Some(&state), 2), Upstream::NotAMember);
    }

    #[test]
    fn a_roster_that_moves_the_role_moves_the_stream() {
        let mut state = empty();
        apply_roster(&mut state, 1, &HUB_AND_BOX);
        records(&mut state);
        assert!(matches!(choice(Some(&state), 3), Upstream::Remote(_)));
        assert_eq!(choice(Some(&state), 1), Upstream::Local);
        // Roster 2 makes node 3 the coordinator host.
        apply_roster(&mut state, 2, &[(1, Roles::NONE, &[]), (3, Roles::ALL, &[])]);
        assert_eq!(choice(Some(&state), 3), Upstream::Local);
        let Upstream::Remote(remote) = choice(Some(&state), 1) else {
            panic!("node 1 now talks to node 3");
        };
        assert_eq!(remote.target.coordinator(), node(3));
    }
}
