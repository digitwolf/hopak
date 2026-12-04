//! What the path manager is told about the mesh and about the host: the peers whose paths it keeps, the
//! relays it may use, and the node's own network (DESIGN.md sections 6.1, 6.2, 6.7 and 6.8).
//!
//! A [`PathConfig`] is the part of a netmap the path manager reads, with what only the node itself knows
//! beside it ([`OwnPath`]); [`PathConfig::from_netmap`] takes it out of a netmap. A [`LocalNet`] is the
//! host's view of its own network, which the driver reads from rtnetlink or `NWPathMonitor`.

use std::net::{IpAddr, SocketAddr};

use hopak_proto::{AddressPlan, Host, NodeId, WgPublicKey};

use crate::netmap::{Netmap, PeerKind};

/// What the node itself contributes to its paths, which the netmap does not hold: its own WireGuard port,
/// whether it is a phone, and its own static endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnPath {
    /// The UDP port of the node's mesh device, the port of its candidates.
    pub wg_port: u16,
    /// Whether the node is a mobile device (`features` bit `mobile` of its record): its direct paths carry
    /// no keepalive, return to the relay after [`IDLE`](super::IDLE), and it keeps at most
    /// [`MAX_DIRECT_MOBILE`](super::MAX_DIRECT_MOBILE) of them (DESIGN.md sections 5.7 and 6.9).
    pub mobile: bool,
    /// The node's own `static_endpoints` from the roster, resolved: its `Static` candidates. A node with
    /// any is a static node, whose peers without one are [`Passive`](super::PathState::Passive).
    pub statics: Vec<SocketAddr>,
}

/// A relay this node may send nested sessions through (DESIGN.md section 6.7), in the roster's order of
/// preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathRelay {
    /// The relay's node id, which names its transport prefix.
    pub node: NodeId,
    /// The key of its peer entry.
    pub key: WgPublicKey,
}

/// A member this node holds as a peer on its mesh device, with what its path depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPeer {
    /// The member's node id.
    pub node: NodeId,
    /// The key of its peer entry.
    pub key: WgPublicKey,
    /// The UDP port of its mesh device: the port of its relay handles.
    pub wg_port: u16,
    /// Whether it is a mobile device.
    pub mobile: bool,
    /// Its static endpoints that are addresses, in the roster's order, and what its names last resolved to
    /// (DESIGN.md section 6.2). A peer with any, or with [`Self::named`], is a static peer.
    pub statics: Vec<SocketAddr>,
    /// Whether any of its static endpoints is a name, which the driver resolves when asked
    /// ([`Action::Resolve`](super::Action::Resolve)).
    pub named: bool,
    /// The interface addresses its node record publishes, as relays and gateways do.
    pub locals: Vec<SocketAddr>,
}

impl PathPeer {
    /// Whether the peer is a static peer: it has a static endpoint, an address or a name (DESIGN.md
    /// section 2.3).
    pub fn is_static(&self) -> bool {
        self.named || !self.statics.is_empty()
    }
}

/// Everything the path manager knows about the mesh (DESIGN.md section 6).
///
/// It replaces the one before it as a whole: a peer that is not in it any more is forgotten, and its pin is
/// lifted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathConfig {
    /// This node.
    pub me: NodeId,
    /// The mesh's address plan, which places the relay handles and judges candidates
    /// ([`sanitise`](crate::sanitise)).
    pub plan: AddressPlan,
    /// What the node itself contributes.
    pub own: OwnPath,
    /// The relays, in the order of the roster; never this node.
    pub relays: Vec<PathRelay>,
    /// The members on the mesh device, in any order; each node id once.
    pub peers: Vec<PathPeer>,
}

impl PathConfig {
    /// The part of `netmap` the path manager reads: its members on the mesh device and its relays, with
    /// `own` beside them.
    ///
    /// Spokes are not on the mesh device, and an open invite is left to the join flow: its peer entry is
    /// configured by the netmap alone, so neither is a path. A static endpoint that is a name counts as
    /// [`PathPeer::named`] and has no address until the driver resolves it.
    pub fn from_netmap(netmap: &Netmap, own: OwnPath) -> Self {
        let peers = netmap
            .mesh()
            .peers()
            .iter()
            .filter_map(|peer| {
                let PeerKind::Member(member) = peer.kind() else {
                    return None;
                };
                Some(PathPeer {
                    node: peer.node(),
                    key: peer.key(),
                    wg_port: member.wg_port(),
                    mobile: member.is_mobile(),
                    statics: peer
                        .static_endpoints()
                        .iter()
                        .filter_map(hopak_proto::Endpoint::socket_addr)
                        .collect(),
                    named: peer
                        .static_endpoints()
                        .iter()
                        .any(|endpoint| matches!(endpoint.host(), Host::Name(_))),
                    locals: member.local_endpoints().to_vec(),
                })
            })
            .collect();
        let relays = netmap
            .relays()
            .iter()
            .map(|relay| PathRelay {
                node: relay.node(),
                key: relay.key(),
            })
            .collect();
        Self {
            me: netmap.me(),
            plan: netmap.address_plan(),
            own,
            relays,
            peers,
        }
    }
}

/// One address on one of the host's interfaces, with the length of its on-link prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalAddr {
    /// The address.
    pub addr: IpAddr,
    /// The length of the prefix that is on-link through it: 24 for `192.0.2.7/24`.
    pub prefix_len: u8,
}

impl LocalAddr {
    /// Whether `ip` lies in the on-link prefix of this address.
    pub fn on_link(&self, ip: IpAddr) -> bool {
        same_prefix(self.addr, ip.to_canonical(), self.prefix_len)
    }
}

/// A key that names the network a node is on, so that a static peer's winning candidate can be
/// remembered per network (DESIGN.md section 6.6). The driver derives it from what identifies the site,
/// such as the default gateway's address; the core only compares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SiteKey(u64);

impl SiteKey {
    /// Wraps the driver's key.
    #[inline]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// The key.
    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }
}

/// The host's view of its own network (DESIGN.md sections 6.2 and 6.8): what its candidates come from and
/// what a network change is judged by.
///
/// The driver leaves out what is not a candidate: the mesh interfaces, bridges and container interfaces,
/// and deprecated temporary addresses. Two values that are equal are the same network, and only a value
/// that differs from the one before is a change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalNet {
    /// The addresses of the host's interfaces, with their on-link prefixes.
    pub addrs: Vec<LocalAddr>,
    /// The default gateways.
    pub gateways: Vec<IpAddr>,
    /// The key of the site, if the driver can name one.
    pub site: Option<SiteKey>,
    /// The mapping a router made for the WireGuard port (`Portmapped`, milestone 5).
    pub portmapped: Option<SocketAddr>,
}

impl LocalNet {
    /// Whether `ip` is on-link through one of the host's addresses.
    pub fn on_link(&self, ip: IpAddr) -> bool {
        self.addrs.iter().any(|local| local.on_link(ip))
    }

    /// Whether `ip` is one of the host's own addresses.
    pub fn is_own(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.addrs.iter().any(|local| local.addr.to_canonical() == ip)
    }
}

/// Whether two addresses of one family share their first `len` bits. Addresses of different families never
/// do.
pub(crate) fn same_prefix(a: IpAddr, b: IpAddr, len: u8) -> bool {
    match (a.to_canonical(), b.to_canonical()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = u32::MAX
                .checked_shl(32_u32.saturating_sub(u32::from(len)))
                .unwrap_or(0);
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = u128::MAX
                .checked_shl(128_u32.saturating_sub(u32::from(len)))
                .unwrap_or(0);
            u128::from(a) & mask == u128::from(b) & mask
        }
        (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_prefix_compares_the_leading_bits_of_one_family() {
        assert!(same_prefix(ip("192.168.2.7"), ip("192.168.2.200"), 24));
        assert!(!same_prefix(ip("192.168.2.7"), ip("192.168.3.7"), 24));
        assert!(same_prefix(ip("192.168.2.7"), ip("192.168.3.7"), 23));
        assert!(same_prefix(ip("192.0.2.7"), ip("198.51.100.1"), 0));
        assert!(same_prefix(ip("2001:db8:1:2::7"), ip("2001:db8:1:2::9"), 64));
        assert!(!same_prefix(ip("2001:db8:1:2::7"), ip("2001:db8:1:3::7"), 64));
        assert!(!same_prefix(ip("192.0.2.7"), ip("2001:db8::7"), 0));
        // A mapped address is judged as the IPv4 address it stands for.
        assert!(same_prefix(ip("::ffff:192.0.2.7"), ip("192.0.2.9"), 24));
    }

    #[test]
    fn on_link_and_own_addresses_are_read_from_the_interfaces() {
        let net = LocalNet {
            addrs: vec![LocalAddr {
                addr: ip("192.168.1.10"),
                prefix_len: 24,
            }],
            ..LocalNet::default()
        };
        assert!(net.on_link(ip("192.168.1.20")));
        assert!(!net.on_link(ip("192.168.2.20")));
        assert!(net.is_own(ip("192.168.1.10")));
        assert!(!net.is_own(ip("192.168.1.20")));
    }
}
