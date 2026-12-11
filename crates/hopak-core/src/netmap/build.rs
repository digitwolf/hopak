//! The netmap builder (DESIGN.md sections 7, 8.3, 9.2 and 12.2): from the verified state, this node's id,
//! the preshared keys it holds and the wall clock to a [`Netmap`], and to the next time the netmap changes.
//!
//! Every rule about who is a member, whose record is live and whether the roster is fresh is asked of
//! [`TrustState`]; every rule about who may talk to whom is asked of `hopak-policy`. What is written here
//! is what follows from their answers: which peer entries exist, what each may carry, and where the
//! node's own addresses and routes come from.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hopak_policy::{Compiled, PolicyError, WithoutRulesError, compile};
use hopak_proto::{
    AddressError, AddressPlan, CandidateClass, Endpoint, FreshnessMode, Invite, Member, NodeId, NodeRecord,
    Roles, Roster, RosterHash, Serial, Spoke, WallTime,
};
use hopak_trust::{Alarm, FreshnessVerdict, PeerDrop, PeerStanding, Psk, TrustState};

use super::{
    Access, Device, ExitMember, ExitSpoke, KEEPALIVE_S, Keepalive, MemberPeer, Netmap, NetmapPolicy, Peer,
    PeerKind, Relay, Route, SpokePeer,
};
use crate::backend::DeviceId;
use crate::candidate::sanitise;
use crate::error::NetmapError;
use crate::net::IpNet;
use crate::tunnel::BackendKind;

/// What nesting adds to a packet, in bytes: the WireGuard data header and tag (32), UDP (8) and IPv6 (40)
/// (DESIGN.md section 5.6).
const NESTING_OVERHEAD: u16 = 80;
/// The IPv4 and TCP headers without options, in bytes.
const TCP4_HEADERS: u16 = 40;
/// The IPv6 and TCP headers without options, in bytes.
const TCP6_HEADERS: u16 = 60;

/// Builds the netmap of node `me` at `wall_now` from the verified state (DESIGN.md section 12.2), and the
/// earliest coming time at which it changes without any new object.
///
/// - `state` holds the verified roster, the node records and the freshness statements. Membership is read
///   through it, so an entry that rosters of one serial disagree about is not in the netmap, with one
///   exception: a contested host (section 3.2) is a peer restricted to the control and sync ports, on its
///   last known key, and its own netmap holds every peer restricted in the same way.
/// - `psks` are the preshared keys this node holds as a gateway, by the node id of their spoke; a
///   preshared key is never in a roster. A spoke is installed only if its entry commits to the key held
///   (section 9.2), so a key that fits no entry is ignored, and other nodes pass an empty map. An installed
///   spoke whose entry has the grant of the internet exit is in [`Netmap::exits`] (row 138).
/// - `wall_now` decides what has lapsed: an expired spoke, an invite past its window and a member whose
///   record has expired are left out, with the exception of section 3.2 for relays and the coordinator
///   host, and a roster that is stale under the `enforce` mode cuts the node down (section 10.3).
///
/// The second value is the first second after `wall_now` at which the same call returns another netmap:
/// the next record, spoke or invite of this netmap to lapse, or the moment the roster goes stale under
/// `enforce`. `None` means that only a new object changes the netmap. A driver rebuilds then, and at least
/// every 60 s (section 12.2).
///
/// The function is pure: the same arguments give the same netmap. It compiles the roster's policy on every
/// call; a driver that rebuilds often keeps a [`NetmapBuilder`], which compiles once for each roster.
///
/// # Errors
///
/// [`NetmapError::NoRoster`] before the first roster, [`NetmapError::NotAMember`] when no roster held at
/// the serial in force lists `me` as a member, and [`NetmapError::Contested`] when the rosters of that
/// serial disagree about the entry of `me` and it is no contested host. A policy that cannot be used is no
/// error: see [`Netmap::policy`].
pub fn build_netmap(
    state: &TrustState,
    me: NodeId,
    psks: &BTreeMap<NodeId, Psk>,
    wall_now: WallTime,
) -> Result<(Netmap, Option<WallTime>), NetmapError> {
    NetmapBuilder::new(me).build(state, psks, wall_now)
}

/// Builds the netmaps of one node, and keeps the compiled policy of the roster it last saw.
///
/// The netmap is rebuilt at every expiry and at least every 60 s (DESIGN.md section 12.2), while the
/// policy changes only with the roster and compiling it is the costly part on a relay or a gateway of a
/// large mesh. The builder therefore compiles once for each roster and, at each build, takes out of that
/// value what has lapsed. Its result is the one [`build_netmap`] gives.
#[derive(Debug, Clone)]
pub struct NetmapBuilder {
    me: NodeId,
    gw_backend: BackendKind,
    compiled: Option<Cached>,
}

/// The compiled policy of one roster for this node.
#[derive(Debug, Clone)]
struct Cached {
    /// The hash of the roster that was compiled. The compiler reads the roster's payload and nothing else,
    /// so the hash names its input.
    roster: RosterHash,
    /// Whether equal-serial rival rosters disagreed on `policy_toml` when this entry was built.
    contested_policy: bool,
    policy: Result<NetmapPolicy, NetmapError>,
}

impl NetmapBuilder {
    /// A builder for the netmaps of node `me` (defaults to `BackendKind::Kernel` spoke admission,
    /// requiring a local WireGuard PSK for every installed spoke).
    pub fn new(me: NodeId) -> Self {
        Self {
            me,
            gw_backend: BackendKind::Kernel,
            compiled: None,
        }
    }

    /// Configures the spoke-gateway backend (`hpk-gw0`) used for spoke admission.
    ///
    /// When `gw_backend` is [`BackendKind::Quinn`], spokes bound to this gateway whose roster entry
    /// carries an authority-signed `quic_spki_commit` are admitted via X.509 `ML-DSA` mTLS without
    /// requiring a local WireGuard preshared key (`TrustState::admit_quic_spoke`).
    #[must_use]
    pub const fn with_gateway_backend(mut self, gw_backend: BackendKind) -> Self {
        self.gw_backend = gw_backend;
        self
    }

    /// Updates the spoke-gateway backend (`hpk-gw0`) used for spoke admission on subsequent builds.
    pub const fn set_gateway_backend(&mut self, gw_backend: BackendKind) {
        self.gw_backend = gw_backend;
    }

    /// The node whose netmaps this builds.
    #[inline]
    pub fn me(&self) -> NodeId {
        self.me
    }

    /// Builds the netmap at `wall_now`: the arguments, the result and the errors are those of
    /// [`build_netmap`].
    pub fn build(
        &mut self,
        state: &TrustState,
        psks: &BTreeMap<NodeId, Psk>,
        wall_now: WallTime,
    ) -> Result<(Netmap, Option<WallTime>), NetmapError> {
        let (Some(roster), Some(hash)) = (state.roster(), state.hash()) else {
            return Err(NetmapError::NoRoster);
        };
        let roster = roster.object();
        let (me, serial) = (self.me, roster.serial());
        // A contested host keeps its netmap, with every peer restricted (DESIGN.md section 3.2).
        let Some(own) = state.member(me).or_else(|| state.contested_host(me)) else {
            return Err(refusal(state, me, serial, wall_now));
        };
        let gw_backend = self.gw_backend;
        let contested_policy = state.has_contested_policy();
        let policy = self
            .policy(roster, hash, contested_policy)
            .as_ref()
            .map_err(|error| *error)?;
        let mut build = Build::new(state, roster, own, gw_backend, wall_now);
        let netmap = build.netmap(psks, policy);
        let netmap = netmap.map_err(|source| NetmapError::Address { serial, source })?;
        Ok((netmap, build.soonest))
    }

    /// The policy of `roster` for this node, compiled now unless it is the roster seen last with the same
    /// contested-policy status.
    fn policy(
        &mut self,
        roster: &Roster,
        hash: RosterHash,
        contested_policy: bool,
    ) -> &Result<NetmapPolicy, NetmapError> {
        let me = self.me;
        let stale = self
            .compiled
            .as_ref()
            .is_none_or(|cached| cached.roster != hash || cached.contested_policy != contested_policy);
        if stale {
            self.compiled = None;
        }
        let cached = self.compiled.get_or_insert_with(|| Cached {
            roster: hash,
            contested_policy,
            policy: enforced(roster, me, contested_policy),
        });
        &cached.policy
    }
}

/// Why `me`, which is neither a member in force nor a contested host, has no netmap: its entry is
/// contested, or no roster held lists it.
///
/// `TrustState::peer_standing` is the one place that tells the two apart for any node, this one included,
/// and for a node without either standing it answers by that alone.
fn refusal(state: &TrustState, me: NodeId, serial: Serial, now: WallTime) -> NetmapError {
    match state.peer_standing(me, me, now) {
        PeerStanding::Dropped(PeerDrop::Contested) => NetmapError::Contested { node: me, serial },
        PeerStanding::Dropped(
            PeerDrop::NotAMember
            | PeerDrop::NoRecord
            | PeerDrop::RecordExpired
            | PeerDrop::CutDown
            | PeerDrop::KeyRevoked
            | PeerDrop::KeyExpired,
        )
        | PeerStanding::Full
        | PeerStanding::ControlOnly => NetmapError::NotAMember { node: me, serial },
    }
}

/// The policy node `me` enforces under `roster` (DESIGN.md section 8.2): the compiled text, or, when the
/// text cannot be used or equal-serial rival rosters disagree on `policy_toml`, the text without a rule
/// (fail-closed) beside any compiler fault.
fn enforced(roster: &Roster, me: NodeId, contested_policy: bool) -> Result<NetmapPolicy, NetmapError> {
    let serial = roster.serial();
    if contested_policy {
        return match Compiled::without_rules(roster, me) {
            Ok(compiled) => Ok(NetmapPolicy {
                compiled,
                fault: None,
            }),
            Err(WithoutRulesError::NotAMember { node }) => Err(NetmapError::NotAMember { node, serial }),
            Err(WithoutRulesError::Address(source)) => Err(NetmapError::Address { serial, source }),
        };
    }
    let fault = match compile(roster, me) {
        Ok(compiled) => {
            return Ok(NetmapPolicy {
                compiled,
                fault: None,
            });
        }
        // The compiler was asked about a member of this roster, and the roster was validated.
        Err(PolicyError::NotAMember { node }) => return Err(NetmapError::NotAMember { node, serial }),
        Err(PolicyError::Address(source)) => return Err(NetmapError::Address { serial, source }),
        Err(
            fault @ (PolicyError::TooLong { .. }
            | PolicyError::Syntax { .. }
            | PolicyError::Invalid { .. }
            | PolicyError::TooComplex { .. }),
        ) => fault,
    };
    match Compiled::without_rules(roster, me) {
        Ok(compiled) => Ok(NetmapPolicy {
            compiled,
            fault: Some(fault),
        }),
        Err(WithoutRulesError::NotAMember { node }) => Err(NetmapError::NotAMember { node, serial }),
        Err(WithoutRulesError::Address(source)) => Err(NetmapError::Address { serial, source }),
    }
}

/// A member that gets a peer entry.
struct Held<'a> {
    member: &'a Member,
    record: &'a NodeRecord,
    access: Access,
}

/// The spokes of the state as this node sees them at one time.
#[derive(Default)]
struct Spokes<'a> {
    /// The unexpired spokes of each gateway that is a peer with full access, by the gateway's node id:
    /// their addresses are allowed on that gateway's entry.
    carried: BTreeMap<NodeId, Vec<&'a Spoke>>,
    /// The unexpired spokes of this gateway admitted by local PSK or (on a QUIC gateway) by
    /// authority-signed `quic_spki_commit`, in the order of the roster.
    installed: Vec<(&'a Spoke, Option<&'a Psk>)>,
}

/// One build: the inputs, and the earliest change found so far.
struct Build<'a> {
    state: &'a TrustState,
    roster: &'a Roster,
    plan: AddressPlan,
    me: NodeId,
    own: &'a Member,
    gw_backend: BackendKind,
    now: WallTime,
    /// The first second at which the roster is stale under the `enforce` mode, if it is fresh now: from
    /// then on this node is cut down (DESIGN.md section 10.3).
    cut_from: Option<WallTime>,
    /// Whether this node has a static endpoint that may be used, which is how the netmap reads "not behind
    /// NAT" (DESIGN.md section 5.7).
    own_static: bool,
    /// The members in force whose record is below the roster's `min_cap` (DESIGN.md section 3.2).
    upgrades: BTreeSet<NodeId>,
    /// The earliest time after `now` at which something in the netmap changes.
    soonest: Option<WallTime>,
}

impl<'a> Build<'a> {
    fn new(
        state: &'a TrustState,
        roster: &'a Roster,
        own: &'a Member,
        gw_backend: BackendKind,
        now: WallTime,
    ) -> Self {
        let cut_from = state.freshness(now).and_then(|freshness| {
            let cuts =
                freshness.mode == FreshnessMode::Enforce && freshness.verdict == FreshnessVerdict::Fresh;
            freshness.stale_from().filter(|_| cuts)
        });
        let mut build = Self {
            state,
            roster,
            plan: roster.address_plan(),
            me: own.node_id(),
            own,
            gw_backend,
            now,
            cut_from,
            own_static: false,
            upgrades: state
                .upgrade_required()
                .filter_map(|alarm| match alarm {
                    Alarm::UpgradeRequired { node, .. } => Some(node),
                    Alarm::Equivocation { .. }
                    | Alarm::RecordConflict { .. }
                    | Alarm::KeyClaim { .. }
                    | Alarm::CrlConflict { .. }
                    | Alarm::KeyRotationDue { .. } => None,
                })
                .collect(),
            soonest: None,
        };
        build.own_static = !build.usable(own.static_endpoints()).is_empty();
        build
    }

    /// Records that something in the netmap changes at `time`.
    fn note(&mut self, time: WallTime) {
        if time > self.now {
            self.soonest = Some(self.soonest.map(|soonest| soonest.min(time)).unwrap_or(time));
        }
    }

    /// Whether this node has a role.
    fn has(&self, role: Roles) -> bool {
        self.own.roles().contains(role)
    }

    /// The two app addresses of a member, a spoke or an invite, as host prefixes.
    fn app(&self, node: NodeId) -> Result<[IpNet; 2], AddressError> {
        let (v4, v6) = self.plan.app(node)?;
        Ok([v4.into(), v6.into()])
    }

    /// The static candidates of a roster entry that may be used: every name, since a name is judged when it
    /// is resolved, and every address that passes the sanitiser (DESIGN.md section 6.2).
    fn usable<'e>(&self, endpoints: impl IntoIterator<Item = &'e Endpoint>) -> Vec<Endpoint> {
        let usable = endpoints.into_iter().filter(|endpoint| {
            endpoint
                .socket_addr()
                .is_none_or(|addr| sanitise(self.plan, CandidateClass::Static, addr).is_ok())
        });
        usable.cloned().collect()
    }

    fn netmap(
        &mut self,
        psks: &'a BTreeMap<NodeId, Psk>,
        policy: &NetmapPolicy,
    ) -> Result<Netmap, AddressError> {
        // What the compiled policy must not name: the entries that are not in force, and then, as each
        // is found, everything that has lapsed or is restricted.
        let mut gone = self.state.withheld().clone();
        let held = self.members(policy.compiled(), &mut gone);
        let spokes = self.spokes(&held, psks, &mut gone);
        // Two entries of one device never share a key: the trust rules give a WireGuard key to one record,
        // spoke or invite. Should they ever, the first entry stands.
        let mut peers = BTreeMap::new();
        let mut relays = Vec::new();
        for held in &held {
            let node = held.member.node_id();
            let carried = spokes.carried.get(&node).map(Vec::as_slice).unwrap_or(&[]);
            let peer = self.member_peer(held, carried)?;
            if held.member.roles().contains(Roles::RELAY) {
                relays.push(Relay {
                    node,
                    key: peer.key,
                    prefix: self.plan.ula().transport_prefix(node)?,
                    local: self.plan.ula().transport(node, self.me)?,
                });
            }
            peers.entry(peer.key).or_insert(peer);
        }
        for peer in self.invite_peers()? {
            peers.entry(peer.key).or_insert(peer);
        }
        let (own_v4, own_v6) = self.plan.app(self.me)?;
        let mtu = self.roster.params().mtu();
        let local = relays.iter().map(|relay| IpNet::from(relay.local));
        let mesh = Device {
            id: DeviceId::Mesh,
            mtu: mtu.saturating_add(NESTING_OVERHEAD),
            addresses: [IpNet::from(own_v4), IpNet::from(own_v6)]
                .into_iter()
                .chain(local)
                .collect(),
            peers: peers.into_values().collect(),
        };
        let gateway = if self.has(Roles::GATEWAY) {
            Some(Device {
                id: DeviceId::Gateway,
                mtu,
                addresses: Vec::new(),
                peers: self.spoke_peers(&spokes.installed)?,
            })
        } else {
            None
        };
        let member_exits = self.member_exits(&held)?;
        let allowed_exits = self.allowed_exits(&held);
        Ok(Netmap {
            me: self.me,
            roles: self.own.roles(),
            plan: self.plan,
            mesh,
            gateway,
            exits: self.exits(&spokes.installed)?,
            member_exits,
            allowed_exits,
            routes: self.routes(&relays, &spokes.installed, own_v4, own_v6)?,
            relays,
            policy: NetmapPolicy {
                compiled: policy.compiled.clone().without(&gone),
                fault: policy.fault.clone(),
            },
        })
    }

    /// The members that get a peer entry, in the order of the roster: the members in force and the
    /// contested hosts (DESIGN.md section 3.2). Every member whose standing is not full goes into `gone`,
    /// with or without an entry.
    fn members(&mut self, policy: &Compiled, gone: &mut BTreeSet<NodeId>) -> Vec<Held<'a>> {
        let (state, me, now) = (self.state, self.me, self.now);
        let in_force = |node| state.member(node).is_some() || state.contested_host(node).is_some();
        let members = self.roster.members().iter();
        let members = members.filter(|member| member.node_id() != me && in_force(member.node_id()));
        let mut held = Vec::new();
        for member in members {
            let node = member.node_id();
            let standing = state.peer_standing(me, node, now);
            let (access, record) = match (standing, state.record(node)) {
                (PeerStanding::Full, Some(record)) => (Access::Full, record.object()),
                (PeerStanding::ControlOnly, Some(record)) => {
                    gone.insert(node);
                    (Access::ControlOnly, record.object())
                }
                // No standing without a record: no key is known for the member.
                (PeerStanding::Dropped(_), _) | (PeerStanding::Full | PeerStanding::ControlOnly, None) => {
                    gone.insert(node);
                    continue;
                }
            };
            // Under a text that cannot be used this is the value without a rule (DESIGN.md section 8.2).
            if !policy.visible().contains(&node) {
                continue;
            }
            // The entry changes when the record expires, when its mesh key enters the 90-day soft-rotation
            // window (`key_rotation_due` flips `false -> true`), when its mesh key hits mandatory 360-day
            // expiration, or when this node is cut down, whichever first changes the entry.
            let lapses = [
                Some(record.not_after()),
                record.key_rotation_due_at(),
                record.key_expires_at(),
                self.cut_from,
            ]
            .into_iter()
            .flatten();
            let rot_now = record.is_key_rotation_due(now);
            let changes = lapses
                .filter(|time| {
                    *time > now
                        && (state.peer_standing(me, node, *time) != standing
                            || record.is_key_rotation_due(*time) != rot_now)
                })
                .min();
            if let Some(time) = changes {
                self.note(time);
            }
            held.push(Held {
                member,
                record,
                access,
            });
        }
        held
    }

    /// Sorts the spokes in force: carried by a gateway that is a peer, installed on this gateway, or gone.
    fn spokes(
        &mut self,
        held: &[Held<'a>],
        psks: &'a BTreeMap<NodeId, Psk>,
        gone: &mut BTreeSet<NodeId>,
    ) -> Spokes<'a> {
        let (state, me, now) = (self.state, self.me, self.now);
        // A gateway carries its spokes for this node while it is a peer with full access.
        let carriers = held.iter().filter(|held| held.access == Access::Full);
        let carriers: BTreeSet<NodeId> = carriers.map(|held| held.member.node_id()).collect();
        let mut spokes = Spokes::default();
        for spoke in state.spokes() {
            let (node, gateway) = (spoke.node_id(), spoke.gateway());
            // A gateway installs a spoke from an entry that names it and has not lapsed/revoked: either
            // via a matching local preshared key (WireGuard or dual-stack, DESIGN.md section 9.2) or, on
            // a PQC QUIC gateway, via its authority-signed `quic_spki_commit` X.509 identity.
            let admitted_psk = psks
                .get(&node)
                .filter(|psk| state.admit_spoke(me, node, psk, now).is_ok());
            if let Some(psk) = admitted_psk {
                spokes.installed.push((spoke, Some(psk)));
            } else if self.gw_backend == BackendKind::Quinn && state.admit_quic_spoke(me, node, now).is_ok() {
                spokes.installed.push((spoke, None));
            } else if gateway != me
                && carriers.contains(&gateway)
                && !spoke.is_expired(now)
                && !state.is_wg_key_revoked(spoke.wg_key())
            {
                spokes.carried.entry(gateway).or_default().push(spoke);
            } else {
                gone.insert(node);
                continue;
            }
            // The spoke is in the netmap until its entry lapses.
            if let Some(not_after) = spoke.not_after() {
                self.note(not_after);
            }
        }
        spokes
    }

    /// The peer entry of a member (DESIGN.md section 7.2): its two app addresses; the transport /64 it
    /// owns if it is a relay; its transport address in this node's prefix if this node is a relay; and,
    /// for a gateway with full access, the app addresses of its unexpired spokes.
    fn member_peer(&self, held: &Held<'_>, carried: &[&Spoke]) -> Result<Peer, AddressError> {
        let Held {
            member,
            record,
            access,
        } = held;
        let (node, roles, ula) = (member.node_id(), member.roles(), self.plan.ula());
        let mut allowed_ips = self.app(node)?.to_vec();
        if roles.contains(Roles::RELAY) {
            allowed_ips.push(ula.transport_prefix(node)?.into());
        }
        if self.has(Roles::RELAY) {
            allowed_ips.push(ula.transport(self.me, node)?.into());
        }
        for spoke in carried {
            allowed_ips.extend(self.app(spoke.node_id())?);
        }
        allowed_ips.sort_unstable();
        allowed_ips.dedup();
        let static_endpoints = self.usable(member.static_endpoints());
        // DESIGN.md section 5.7: a static peer gets a keepalive from a node behind NAT, which is taken
        // to be a node that is not itself reachable at a static endpoint. Every other member starts on a
        // relay handle, without one, and the path manager takes over.
        let keepalive = if static_endpoints.is_empty() {
            Keepalive::ByPath
        } else if self.own_static {
            Keepalive::Fixed { keepalive_s: 0 }
        } else {
            Keepalive::Fixed {
                keepalive_s: KEEPALIVE_S,
            }
        };
        let local = record.local_endpoints().iter();
        let local = local.filter_map(|addr| sanitise(self.plan, CandidateClass::Local, *addr).ok());
        Ok(Peer {
            key: record.wg_key(),
            node,
            kind: PeerKind::Member(MemberPeer {
                roles,
                access: *access,
                wg_port: record.wg_port(),
                mobile: record.is_mobile(),
                upgrade_required: self.upgrades.contains(&node),
                key_rotation_due: record.is_key_rotation_due(self.now),
                local_endpoints: local.collect(),
            }),
            allowed_ips,
            keepalive,
            static_endpoints,
        })
    }

    /// The peer entries of the open invites (DESIGN.md sections 3.3 and 3.4). The coordinator host holds
    /// one for its control port, with the invite's app addresses. A relay that is not the coordinator host
    /// holds one as the introducer the invite's token may name, with the invite's transport address in its
    /// prefix, between which and the coordinator host's it forwards.
    fn invite_peers(&mut self) -> Result<Vec<Peer>, AddressError> {
        if !self.has(Roles::COORDINATOR) && !self.has(Roles::RELAY) {
            return Ok(Vec::new());
        }
        let state = self.state;
        let mut peers = Vec::new();
        for invite in state.open_invites(self.now) {
            peers.push(self.invite_peer(invite)?);
            self.note(invite.not_after());
        }
        Ok(peers)
    }

    fn invite_peer(&self, invite: &Invite) -> Result<Peer, AddressError> {
        let node = invite.node_id();
        let allowed_ips = if self.has(Roles::COORDINATOR) {
            self.app(node)?.to_vec()
        } else {
            vec![self.plan.ula().transport(self.me, node)?.into()]
        };
        // A dial-out invite: this node starts the handshake to the newcomer's endpoint and keeps the
        // session up, since nothing else would make it send (DESIGN.md section 3.3).
        let static_endpoints = self.usable(invite.dial_endpoint());
        let keepalive_s = if static_endpoints.is_empty() {
            0
        } else {
            KEEPALIVE_S
        };
        Ok(Peer {
            key: invite.wg_key(),
            node,
            kind: PeerKind::Invite,
            allowed_ips,
            keepalive: Keepalive::Fixed { keepalive_s },
            static_endpoints,
        })
    }

    /// The peers of the spoke device, in the order of their keys: each with its two app addresses and its
    /// optional preshared key / QUIC SPKI commitment (DESIGN.md sections 7.2 and 9.2). The spoke dials in
    /// and sends the keepalives.
    fn spoke_peers(&self, installed: &[(&Spoke, Option<&Psk>)]) -> Result<Vec<Peer>, AddressError> {
        let mut peers = BTreeMap::new();
        for (spoke, psk) in installed {
            let key = spoke.wg_key();
            let peer = Peer {
                key,
                node: spoke.node_id(),
                kind: PeerKind::Spoke(SpokePeer {
                    // The netmap is a second owner of the key: it outlives the borrow of the caller's map
                    // and hands the key on to the backend.
                    psk: psk.map(|p| Psk::from_bytes(p.expose_bytes())),
                    commit: spoke.psk_commit(),
                    quic_spki_commit: spoke.quic_spki_commit(),
                }),
                allowed_ips: self.app(spoke.node_id())?.to_vec(),
                keepalive: Keepalive::Fixed { keepalive_s: 0 },
                static_endpoints: Vec::new(),
            };
            peers.entry(key).or_insert(peer);
        }
        Ok(peers.into_values().collect())
    }

    /// The installed spokes whose entry has the grant of the internet exit, with their app addresses, in the
    /// order of their node ids (DESIGN.md section 9.2, row 138). `installed` is in the order of the roster.
    /// Its lapses are noted already, so an exit ends when its spoke does.
    fn exits(&self, installed: &[(&Spoke, Option<&Psk>)]) -> Result<Vec<ExitSpoke>, AddressError> {
        let mut exits = Vec::new();
        for (spoke, _) in installed.iter().filter(|(spoke, _)| spoke.exit()) {
            let node = spoke.node_id();
            let (v4, v6) = self.plan.app(node)?;
            exits.push(ExitSpoke { node, v4, v6 });
        }
        exits.sort_unstable_by_key(ExitSpoke::node);
        Ok(exits)
    }

    /// The members that may send their internet traffic through this `Roles::EXIT` node, in rising
    /// node-id order (DESIGN.md section 5.10, row 166).
    fn member_exits(&self, held: &[Held<'a>]) -> Result<Vec<ExitMember>, AddressError> {
        if !self.has(Roles::EXIT) {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for peer in held {
            if peer.access != Access::Full {
                continue;
            }
            if !peer.member.allowed_exits().contains(&self.me) {
                continue;
            }
            let node = peer.member.node_id();
            let (v4, v6) = self.plan.app(node)?;
            out.push(ExitMember { node, v4, v6 });
        }
        out.sort_unstable_by_key(|m| m.node);
        Ok(out)
    }

    /// The live, full-access `Roles::EXIT` peers that this member is authorized to route through,
    /// preserving the roster's priority order (DESIGN.md section 5.10, row 166).
    fn allowed_exits(&self, held: &[Held<'a>]) -> Vec<NodeId> {
        self.own
            .allowed_exits()
            .iter()
            .copied()
            .filter(|exit_id| {
                held.iter().any(|peer| {
                    peer.access == Access::Full
                        && peer.member.node_id() == *exit_id
                        && peer.member.roles().contains(Roles::EXIT)
                })
            })
            .collect()
    }

    /// The routes of DESIGN.md section 7.3, in the order of its listing.
    fn routes(
        &self,
        relays: &[Relay],
        installed: &[(&Spoke, Option<&Psk>)],
        own_v4: Ipv4Addr,
        own_v6: Ipv6Addr,
    ) -> Result<Vec<Route>, AddressError> {
        let ula = self.plan.ula();
        let mtu = self.roster.params().mtu();
        // TCP is limited so that a segment with its nesting is no larger than a direct packet of the mesh
        // MTU (section 5.6): 1200-byte packets under the default MTU of 1280.
        let tcp_limit = mtu.saturating_sub(NESTING_OVERHEAD);
        let app = |dst: IpNet, headers: u16| Route {
            dst,
            device: DeviceId::Mesh,
            src: None,
            mtu: Some(mtu),
            advmss: Some(tcp_limit.saturating_sub(headers)),
        };
        let transport = |dst: IpNet| Route {
            dst,
            device: DeviceId::Mesh,
            src: None,
            mtu: None,
            advmss: None,
        };
        let spoke = |dst: IpNet, src: IpAddr| Route {
            dst,
            device: DeviceId::Gateway,
            src: Some(src),
            mtu: None,
            advmss: None,
        };
        let mut routes = vec![
            app(self.plan.mesh4().into(), TCP4_HEADERS),
            app(ula.app_prefix().into(), TCP6_HEADERS),
        ];
        // A relay forwards between the transport addresses of its own prefix, each of which is the
        // allowed address of one peer.
        if self.has(Roles::RELAY) {
            routes.push(transport(ula.transport_prefix(self.me)?.into()));
        }
        routes.extend(relays.iter().map(|relay| transport(relay.prefix.into())));
        for (entry, _) in installed {
            let [v4, v6] = self.app(entry.node_id())?;
            routes.push(spoke(v4, own_v4.into()));
            routes.push(spoke(v6, own_v6.into()));
        }
        Ok(routes)
    }
}
