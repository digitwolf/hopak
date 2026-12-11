//! The netmap: what one node must configure, computed from the verified state and the wall clock
//! (DESIGN.md sections 2.3, 7 and 12.2).
//!
//! A [`Netmap`] is a value. It names, for each WireGuard device of the node, the peers with their keys and
//! allowed addresses; the addresses on the interfaces; the routes; and the compiled policy for the filter.
//! It holds no path: where a peer's traffic goes at this moment is the endpoint of its entry on the live
//! device, which WireGuard and the path manager move and the netmap never names.
//!
//! [`build_netmap`] is its only source, so every netmap has the properties the differ relies on: within a
//! device no key stands twice, and no address is allowed to two peers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use hopak_policy::{Compiled, PolicyError};
use hopak_proto::{AddressPlan, Endpoint, Ipv6Prefix, NodeId, PskCommit, QuicSpkiCommit, Roles, WgPublicKey};
use hopak_trust::Psk;

use crate::backend::DeviceId;
use crate::net::IpNet;

mod build;

pub use build::{NetmapBuilder, build_netmap};

/// The persistent keepalive interval that keeps a NAT mapping open, in seconds (DESIGN.md section 5.7).
pub const KEEPALIVE_S: u16 = 25;

/// What one node must configure (DESIGN.md section 2.3): its WireGuard devices with their peers, the
/// addresses on its interfaces, its routes and its compiled policy.
///
/// | Part | Read with | Goes to |
/// |---|---|---|
/// | Peers of the two devices | [`Self::mesh`], [`Self::gateway`] | the backends, through [`diff`] |
/// | Interface addresses and MTUs | [`Device::addresses`], [`Device::mtu`] | the host |
/// | Routes | [`Self::routes`] | the host |
/// | Compiled policy | [`Self::policy`] | the filter |
/// | Relays and their transport prefixes | [`Self::relays`] | the path manager |
/// | Exit spokes and their app addresses | [`Self::exits`] | the filter, the uplink flags, `status` |
///
/// [`diff`]: crate::diff
///
/// A netmap may hold the preshared keys of a gateway's spokes, so it cannot be copied; share it as
/// `Arc<Netmap>`. Two netmaps compare equal when they configure the same things; preshared keys are
/// compared by the roster's commitment to them, never byte by byte.
#[derive(Debug, PartialEq, Eq)]
pub struct Netmap {
    me: NodeId,
    roles: Roles,
    plan: AddressPlan,
    mesh: Device,
    gateway: Option<Device>,
    exits: Vec<ExitSpoke>,
    member_exits: Vec<ExitMember>,
    allowed_exits: Vec<NodeId>,
    routes: Vec<Route>,
    relays: Vec<Relay>,
    policy: NetmapPolicy,
}

impl Netmap {
    /// The node this netmap is for.
    #[inline]
    pub fn me(&self) -> NodeId {
        self.me
    }

    /// The roles this node has in the roster the netmap was built from.
    #[inline]
    pub fn roles(&self) -> Roles {
        self.roles
    }

    /// The address plan of the mesh, from which every address in the netmap follows. The path manager
    /// needs it for relay handles and for [`sanitise`](crate::sanitise).
    #[inline]
    pub fn address_plan(&self) -> AddressPlan {
        self.plan
    }

    /// The mesh device, which every node has.
    #[inline]
    pub fn mesh(&self) -> &Device {
        &self.mesh
    }

    /// The spoke device, which a node has exactly while it holds the gateway role, with or without spokes.
    #[inline]
    pub fn gateway(&self) -> Option<&Device> {
        self.gateway.as_ref()
    }

    /// The spokes that may send their internet traffic through this node (DESIGN.md section 9.2, row
    /// 138): the spokes it has installed on its spoke device, with the preshared key held, not lapsed and
    /// not withheld, whose roster entry has the grant. They are in the order of their node ids, and the
    /// list is empty on every node that is no gateway.
    ///
    /// The list does not follow the policy text: under a text that cannot be used an exit spoke keeps its
    /// exit, as spokes stay in force (section 8.2). With the list empty, the filter and the forwarding flags
    /// are those of a gateway without the feature.
    #[inline]
    pub fn exits(&self) -> &[ExitSpoke] {
        &self.exits
    }

    /// The mesh members authorized to send internet traffic through this `Roles::EXIT` node
    /// (DESIGN.md section 5.10, row 166), in rising node-id order. Empty unless this node holds
    /// [`Roles::EXIT`].
    #[inline]
    pub fn member_exits(&self) -> &[ExitMember] {
        &self.member_exits
    }

    /// The live, full-access [`Roles::EXIT`] members that this node is authorized by the signed roster
    /// to route internet traffic through, in roster priority order (DESIGN.md section 5.10, row 166).
    #[inline]
    pub fn allowed_exits(&self) -> &[NodeId] {
        &self.allowed_exits
    }

    /// Updates `0.0.0.0/0` (and `::/0` when `tunnel_ipv6` is true) on `hpk0`'s peer list so that at most
    /// one authorized [`Roles::EXIT`] peer holds the default route(s) (DESIGN.md section 5.10, row 166).
    ///
    /// Returns `true` when `active_exit` is `None` (cleared) or matched a live authorized exit peer, and
    /// `false` if `active_exit` was not among [`Self::allowed_exits`].
    pub fn set_active_exit(&mut self, active_exit: Option<NodeId>, tunnel_ipv6: bool) -> bool {
        let default_v4 = IpNet::DEFAULT_V4;
        let default_v6 = IpNet::DEFAULT_V6;
        let target = active_exit.filter(|id| self.allowed_exits.contains(id));
        for peer in &mut self.mesh.peers {
            peer.allowed_ips
                .retain(|net| *net != default_v4 && *net != default_v6);
            let is_target = target.is_some_and(|want| peer.node() == want);
            if is_target {
                peer.allowed_ips.push(default_v4);
                if tunnel_ipv6 {
                    peer.allowed_ips.push(default_v6);
                }
                peer.allowed_ips.sort();
                peer.allowed_ips.dedup();
            }
        }
        active_exit.is_none() || target.is_some()
    }

    /// The device with this id, or `None` for the spoke device of a node that is no gateway.
    pub fn device(&self, id: DeviceId) -> Option<&Device> {
        match id {
            DeviceId::Mesh => Some(&self.mesh),
            DeviceId::Gateway => self.gateway.as_ref(),
        }
    }

    /// The routes of the main table (DESIGN.md section 7.3): the mesh IPv4 prefix and the app /64 with
    /// their MTU and TCP limit, the transport prefix of this node if it is a relay and of every relay it
    /// holds as a peer, and on a gateway one pair of host routes for each spoke it has installed.
    #[inline]
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// The relays this node holds as peers, in the order of the roster, which is the order of preference
    /// (DESIGN.md section 6.7). The node itself is never in the list.
    #[inline]
    pub fn relays(&self) -> &[Relay] {
        &self.relays
    }

    /// The policy this node enforces: the compiled value, without what has lapsed or is not in force, and
    /// the reason the roster's text could not be used if it could not (DESIGN.md section 8.2).
    #[inline]
    pub fn policy(&self) -> &NetmapPolicy {
        &self.policy
    }
}

/// The policy a netmap enforces (DESIGN.md section 8.2): one compiled value, and the fault of the roster's
/// text beside it when that text cannot be used.
///
/// The value leaves out what has lapsed or is not in force: expired spokes, members without a live record,
/// members restricted to the control and sync ports, entries that rosters of one serial disagree about,
/// and on a gateway the spokes whose preshared key it does not hold.
///
/// Under a text that cannot be used the node enforces the text without a rule, `Compiled::without_rules`:
/// no flow is allowed, its peers are those that need none (relays, the coordinator host and gateways, or
/// every member if this node is one of those), and a relay keeps the pairs that hold one of them. The
/// implicit infrastructure rules of section 8.1 hold either way, so the node still fetches the roster that
/// repairs the text. The filter enforces [`Self::compiled`] in both cases; `status` shows [`Self::fault`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetmapPolicy {
    compiled: Compiled,
    fault: Option<PolicyError>,
}

impl NetmapPolicy {
    /// What the filter enforces.
    #[inline]
    pub fn compiled(&self) -> &Compiled {
        &self.compiled
    }

    /// Why the roster's policy text cannot be used, with the compiler's error, or `None` when it can.
    #[inline]
    pub fn fault(&self) -> Option<&PolicyError> {
        self.fault.as_ref()
    }
}

/// One WireGuard device of a netmap: its peers, the addresses on its interface and its MTU.
#[derive(Debug, PartialEq, Eq)]
pub struct Device {
    id: DeviceId,
    mtu: u16,
    addresses: Vec<IpNet>,
    peers: Vec<Peer>,
}

impl Device {
    /// Which device this is.
    #[inline]
    pub fn id(&self) -> DeviceId {
        self.id
    }

    /// The MTU of the interface in bytes (DESIGN.md section 5.6): the mesh MTU on the spoke device, and
    /// 80 bytes more on the mesh device, so that a nested datagram for a packet of the mesh MTU fits.
    #[inline]
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    /// The addresses on the interface, each as a host prefix (DESIGN.md section 7.1). The mesh device
    /// carries the node's two app addresses and one transport address for each relay it holds as a peer,
    /// in that order; the spoke device carries none.
    #[inline]
    pub fn addresses(&self) -> &[IpNet] {
        &self.addresses
    }

    /// The peers, in the order of their keys. No key stands twice, and no two peers share an address.
    #[inline]
    pub fn peers(&self) -> &[Peer] {
        &self.peers
    }

    /// The peer with this key.
    pub fn peer(&self, key: &WgPublicKey) -> Option<&Peer> {
        let index = self.peers.binary_search_by(|peer| peer.key.cmp(key)).ok()?;
        self.peers.get(index)
    }

    /// The peer entry of the member, spoke or invite with this node id. A node id has at most one entry on
    /// a device.
    pub fn peer_of(&self, node: NodeId) -> Option<&Peer> {
        self.peers.iter().find(|peer| peer.node == node)
    }
}

/// One peer entry of a device: what [`PeerOp::Upsert`](crate::PeerOp::Upsert) is built from, and what the
/// path manager needs to know about the peer from the signed state.
#[derive(Debug, PartialEq, Eq)]
pub struct Peer {
    key: WgPublicKey,
    node: NodeId,
    kind: PeerKind,
    allowed_ips: Vec<IpNet>,
    keepalive: Keepalive,
    static_endpoints: Vec<Endpoint>,
}

impl Peer {
    /// The peer's WireGuard public key: a member's mesh key from its node record, a spoke's or an invite's
    /// key from its roster entry.
    #[inline]
    pub fn key(&self) -> WgPublicKey {
        self.key
    }

    /// The node id of the member, spoke or invite.
    #[inline]
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// What the peer is, with what only that kind of peer has.
    #[inline]
    pub fn kind(&self) -> &PeerKind {
        &self.kind
    }

    /// The allowed addresses (DESIGN.md section 7.2), in rising order. They follow from the roster alone
    /// and never move because of a path change.
    #[inline]
    pub fn allowed_ips(&self) -> &[IpNet] {
        &self.allowed_ips
    }

    /// The persistent keepalive, as far as it is fixed without knowing the peer's path.
    #[inline]
    pub fn keepalive(&self) -> Keepalive {
        self.keepalive
    }

    /// The static candidates the peer may be created with, in the order of the roster: the
    /// `static_endpoints` of a member, or the `dial_endpoint` of a dial-out invite. An address among them
    /// has passed [`sanitise`](crate::sanitise); a name has not been resolved, and what it resolves to must
    /// pass it then. A peer with any is a static peer (DESIGN.md section 2.3).
    #[inline]
    pub fn static_endpoints(&self) -> &[Endpoint] {
        &self.static_endpoints
    }

    /// The endpoint the differ creates the peer with: the first static candidate that is an address and
    /// needs no resolving. `None` when the peer has no such candidate; a relay handle, a resolved name and
    /// a cached endpoint are the path manager's to supply (DESIGN.md section 6.1, case a).
    pub fn initial_endpoint(&self) -> Option<SocketAddr> {
        self.static_endpoints.iter().find_map(Endpoint::socket_addr)
    }

    /// The preshared key, present for WireGuard-authenticated spokes and `None` for X.509 QUIC-only spokes.
    pub fn psk(&self) -> Option<&Psk> {
        match &self.kind {
            PeerKind::Spoke(spoke) => spoke.psk.as_ref(),
            PeerKind::Member(_) | PeerKind::Invite => None,
        }
    }

    /// The spoke authentication fingerprint used by the differ to detect PSK or X.509 SPKI changes.
    pub(crate) fn spoke_auth_state(&self) -> Option<(bool, PskCommit, Option<QuicSpkiCommit>)> {
        match &self.kind {
            PeerKind::Spoke(spoke) => Some((spoke.psk.is_some(), spoke.commit, spoke.quic_spki_commit)),
            PeerKind::Member(_) | PeerKind::Invite => None,
        }
    }
}

/// What a peer entry stands for.
#[derive(Debug, PartialEq, Eq)]
pub enum PeerKind {
    /// A member of the mesh, on the mesh device.
    Member(MemberPeer),
    /// A stock spoke of this gateway, on the spoke device (DESIGN.md section 9.2).
    Spoke(SpokePeer),
    /// An open invite, on the mesh device of the coordinator host and of every relay (DESIGN.md sections
    /// 3.3 and 3.4). It reaches the control port of the coordinator host and nothing else.
    Invite,
}

/// What the signed state says about a member that is a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberPeer {
    roles: Roles,
    access: Access,
    wg_port: u16,
    mobile: bool,
    upgrade_required: bool,
    key_rotation_due: bool,
    local_endpoints: Vec<SocketAddr>,
}

impl MemberPeer {
    /// The member's roles.
    #[inline]
    pub fn roles(&self) -> Roles {
        self.roles
    }

    /// What the entry is good for now.
    #[inline]
    pub fn access(&self) -> Access {
        self.access
    }

    /// The UDP port of the member's mesh device, from its node record: the port of its relay handles
    /// (DESIGN.md section 2.3).
    #[inline]
    pub fn wg_port(&self) -> u16 {
        self.wg_port
    }

    /// Whether the member's record says it is a mobile device, which keeps its direct paths without a
    /// keepalive (DESIGN.md section 5.7).
    #[inline]
    pub fn is_mobile(&self) -> bool {
        self.mobile
    }

    /// Whether the member's record states a capability below the roster's `min_cap`. Such a member stays a
    /// peer, and `status` reports it as `upgrade required` (DESIGN.md section 3.2): the answer is
    /// `TrustState::upgrade_required`'s, which also names the members that are no peer of this node.
    #[inline]
    pub fn upgrade_required(&self) -> bool {
        self.upgrade_required
    }

    /// Whether the member's WireGuard mesh key has entered the 90-day soft-rotation grace window (DESIGN.md
    /// section 3.6). The peer remains active until mandatory expiration at 360 days.
    #[inline]
    pub fn key_rotation_due(&self) -> bool {
        self.key_rotation_due
    }

    /// The interface addresses the member publishes in its node record, as relays and gateways do: local
    /// candidates, each of which has passed [`sanitise`](crate::sanitise). Whether one is on-link is for
    /// the path manager to judge.
    #[inline]
    pub fn local_endpoints(&self) -> &[SocketAddr] {
        &self.local_endpoints
    }
}

/// What a member's peer entry is good for at the time the netmap was built (DESIGN.md sections 3.2 and
/// 10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Whatever the policy allows.
    Full,
    /// The control and sync ports only. The member's record has expired, or this node's roster is stale
    /// under the `enforce` mode, and one of the two ends is a relay or the coordinator host; or rosters of
    /// one serial disagree about the entry of one of the two ends, and that end is a contested host
    /// (DESIGN.md section 3.2). The entry stays, with the last key known, so that signed objects can still
    /// be fetched and published. The member is in no rule of [`Netmap::policy`], and if it is a gateway its
    /// entry carries no spoke.
    ControlOnly,
}

/// A spoke's authentication credentials as its gateway holds them: an optional WireGuard preshared key
/// (matching the roster's `psk_commit`) and/or an optional authority-signed QUIC X.509 SPKI commitment.
///
/// Two values are equal when their PSK presence, PSK commitment, and QUIC SPKI commitment agree. Secret
/// PSK bytes are never compared directly.
#[derive(Debug)]
pub struct SpokePeer {
    psk: Option<Psk>,
    commit: PskCommit,
    quic_spki_commit: Option<QuicSpkiCommit>,
}

impl SpokePeer {
    /// The preshared key, for WireGuard fallback peers; `None` for X.509 QUIC-only spokes.
    #[inline]
    pub fn psk(&self) -> Option<&Psk> {
        self.psk.as_ref()
    }

    /// The commitment of the spoke's roster entry, which any held preshared key matches.
    #[inline]
    pub fn psk_commit(&self) -> PskCommit {
        self.commit
    }

    /// The authority-signed QUIC X.509 SPKI commitment of the spoke's roster entry, if set.
    #[inline]
    pub fn quic_spki_commit(&self) -> Option<QuicSpkiCommit> {
        self.quic_spki_commit
    }
}

impl PartialEq for SpokePeer {
    fn eq(&self, other: &Self) -> bool {
        self.psk.is_some() == other.psk.is_some()
            && self.commit == other.commit
            && self.quic_spki_commit == other.quic_spki_commit
    }
}

impl Eq for SpokePeer {}

/// The persistent keepalive of a peer entry, as far as DESIGN.md section 5.7 fixes it without knowing the
/// peer's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keepalive {
    /// The signed state fixes it, whatever the path.
    ///
    /// [`KEEPALIVE_S`] towards a static peer from a node that has no static endpoint itself, so that the
    /// NAT mapping survives an agent restart, and towards a dial-out invite; 0 between two static peers,
    /// towards a spoke, and towards an invite that dials in.
    Fixed {
        /// The interval in seconds; 0 for none.
        keepalive_s: u16,
    },
    /// It follows the path, which the netmap does not know: 0 through a relay handle and on a direct path
    /// with a phone, [`KEEPALIVE_S`] on a direct path between two NAT-ed Linux nodes. The differ writes 0,
    /// the value of the relayed path every such peer starts on, and the path manager sets it with
    /// [`PeerOp::SetKeepalive`](crate::PeerOp::SetKeepalive) as the path changes.
    ByPath,
}

impl Keepalive {
    /// The interval the differ writes into an [`Upsert`](crate::PeerOp::Upsert), in seconds.
    pub const fn initial_s(self) -> u16 {
        match self {
            Self::Fixed { keepalive_s } => keepalive_s,
            Self::ByPath => 0,
        }
    }
}

/// A spoke that may use this gateway as its internet exit (DESIGN.md section 9.2, row 138), with the two
/// app addresses its traffic comes from.
///
/// The gateway masquerades IPv4 from [`Self::v4`] towards destinations outside the blocked list
/// ([`EXIT_BLOCKED_V4`](crate::EXIT_BLOCKED_V4)) and refuses IPv6 from [`Self::v6`] at once, with
/// admin-prohibited, so that the device falls back to IPv4 without waiting (section 8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitSpoke {
    node: NodeId,
    v4: Ipv4Addr,
    v6: Ipv6Addr,
}

impl ExitSpoke {
    /// The spoke's node id.
    #[inline]
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The spoke's app IPv4 address, the source of its internet traffic.
    #[inline]
    pub fn v4(&self) -> Ipv4Addr {
        self.v4
    }

    /// The spoke's app IPv6 address, from which the gateway refuses internet traffic.
    #[inline]
    pub fn v6(&self) -> Ipv6Addr {
        self.v6
    }
}

/// A mesh member authorized to use this [`Roles::EXIT`] node as its internet exit (DESIGN.md section
/// 5.10, row 166), with the two app addresses its masqueraded traffic arrives from on `hpk0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitMember {
    node: NodeId,
    v4: Ipv4Addr,
    v6: Ipv6Addr,
}

impl ExitMember {
    /// The member's node id.
    #[inline]
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The member's app IPv4 address on `hpk0`.
    #[inline]
    pub fn v4(&self) -> Ipv4Addr {
        self.v4
    }

    /// The member's app IPv6 address on `hpk0`.
    #[inline]
    pub fn v6(&self) -> Ipv6Addr {
        self.v6
    }
}

/// A relay this node holds as a peer, with what a relay handle through it is made of.
///
/// The relay handle of a peer N through relay R is `[N's transport address in R's prefix]:<N's wg_port>`
/// (DESIGN.md section 2.3): the address is `Ula::transport(R, N)` of [`Netmap::address_plan`], and the port
/// is [`MemberPeer::wg_port`]. Which relay is live and which handle is written is the path manager's
/// business; the netmap only says which relays exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relay {
    node: NodeId,
    key: WgPublicKey,
    prefix: Ipv6Prefix,
    local: Ipv6Addr,
}

impl Relay {
    /// The relay's node id.
    #[inline]
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The key of the relay's peer entry on the mesh device.
    #[inline]
    pub fn key(&self) -> WgPublicKey {
        self.key
    }

    /// The transport prefix the relay owns, a /64. It is among the allowed addresses of the relay's entry
    /// and has a route to the mesh device.
    #[inline]
    pub fn prefix(&self) -> Ipv6Prefix {
        self.prefix
    }

    /// This node's own transport address in the relay's prefix, which the mesh interface carries. Nested
    /// datagrams through this relay leave from it and arrive at it.
    #[inline]
    pub fn local(&self) -> Ipv6Addr {
        self.local
    }
}

/// One route of the main table (DESIGN.md section 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    dst: IpNet,
    device: DeviceId,
    src: Option<IpAddr>,
    mtu: Option<u16>,
    advmss: Option<u16>,
}

impl Route {
    /// The destination prefix.
    #[inline]
    pub fn dst(&self) -> IpNet {
        self.dst
    }

    /// The device the route points to.
    #[inline]
    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// The preferred source address. A gateway's routes to its spokes name its own app address, without
    /// which it would answer a spoke from its LAN address (DESIGN.md section 7.1).
    #[inline]
    pub fn src(&self) -> Option<IpAddr> {
        self.src
    }

    /// The route MTU in bytes: the mesh MTU on the two app prefixes, none elsewhere.
    #[inline]
    pub fn mtu(&self) -> Option<u16> {
        self.mtu
    }

    /// The TCP maximum segment size the node advertises on this route, in bytes (DESIGN.md section 5.6):
    /// set on the two app prefixes, so that a TCP packet with its nesting stays within the mesh MTU.
    #[inline]
    pub fn advmss(&self) -> Option<u16> {
        self.advmss
    }
}

// A netmap is built by the task that owns the state and read by the tasks that own the devices.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<Netmap>();
    shared::<NetmapBuilder>();
};
