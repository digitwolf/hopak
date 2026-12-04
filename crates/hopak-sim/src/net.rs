//! The underlay: public hosts, NATs with their mappings and filters, LANs, delays, loss and cuts.
//!
//! Every node listens on UDP 51821 at one IPv4 address: a public one, or a private one behind a NAT. A
//! NAT maps an inside address to a port of its public address, either once for every destination
//! (endpoint-independent mapping) or once per destination (endpoint-dependent, the "hard" NAT), and lets
//! a datagram in when its source was sent to before: from any address, from that address, or from that
//! address and port. A mapping expires when nothing went out through it for its timeout. Two nodes behind
//! one NAT share its LAN and reach each other there; a NAT may hairpin. A cut drops the direct datagrams
//! from one node to another, and leaves their legs to the relay alone.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use hopak_core::Mono;
use hopak_proto::NodeId;

use crate::rand::Rng;
use crate::wg::{Outgoing, Wire};

/// The port every node listens on.
pub const WG_PORT: u16 = 51_821;
/// The one-way delay between two hosts of one LAN.
pub const LAN_DELAY: Duration = Duration::from_micros(300);

/// How a NAT chooses the outside port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mapping {
    /// One mapping per inside address, whatever the destination; the inside port is kept if free.
    Independent,
    /// One mapping per inside address and destination, on a new port.
    Dependent,
}

/// What a NAT lets in through a mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Filtering {
    /// Anything ("full cone").
    Open,
    /// Datagrams from an address the mapping sent to.
    Address,
    /// Datagrams from an address and port the mapping sent to.
    AddressPort,
}

/// The behaviour of a NAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatKind {
    /// How it maps.
    pub mapping: Mapping,
    /// How it filters.
    pub filtering: Filtering,
    /// Whether it hairpins a datagram from inside to its own public address.
    pub hairpin: bool,
    /// How long a mapping lives without a datagram going out.
    pub timeout: Duration,
}

impl NatKind {
    /// Whether a direct path between two nodes behind these NATs (`None` for a public node) can be opened
    /// by both sending to the other's address as a relay saw it (DESIGN.md section 6.5, [R3 §1]): it
    /// cannot when one NAT maps per destination and the other lets in only what it sent to by port, or
    /// maps per destination too.
    pub fn direct_possible(a: Option<Self>, b: Option<Self>) -> bool {
        let hard = |nat: Option<Self>| nat.is_some_and(|n| n.mapping == Mapping::Dependent);
        let strict = |nat: Option<Self>| {
            nat.is_some_and(|n| n.mapping == Mapping::Dependent || n.filtering == Filtering::AddressPort)
        };
        !((hard(a) && strict(b)) || (hard(b) && strict(a)))
    }
}

/// One mapping of a NAT.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    inside: SocketAddrV4,
    /// The destination of an endpoint-dependent mapping.
    remote: Option<SocketAddr>,
    /// Where datagrams went out to.
    sent_to: BTreeSet<SocketAddr>,
    last_out: Mono,
}

/// A NAT with its LAN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nat {
    /// Its behaviour.
    pub kind: NatKind,
    /// Its public address.
    pub public: Ipv4Addr,
    /// The first three bytes of its LAN, a /24.
    pub lan: [u8; 3],
    table: BTreeMap<u16, Entry>,
    next_port: u16,
}

impl Nat {
    /// A NAT with no mappings; `first_port` is where it starts allocating.
    pub fn new(kind: NatKind, public: Ipv4Addr, lan: [u8; 3], first_port: u16) -> Self {
        Self {
            kind,
            public,
            lan,
            table: BTreeMap::new(),
            next_port: first_port,
        }
    }

    fn in_lan(&self, ip: Ipv4Addr) -> bool {
        let [a, b, c, _] = ip.octets();
        [a, b, c] == self.lan
    }

    fn alive(&self, entry: &Entry, now: Mono) -> bool {
        now.since(entry.last_out) < self.kind.timeout
    }

    /// The outside port for a datagram from `inside` to `remote`, made if needed.
    fn outbound(&mut self, now: Mono, inside: SocketAddrV4, remote: SocketAddr) -> u16 {
        let timeout = self.kind.timeout;
        self.table.retain(|_, entry| now.since(entry.last_out) < timeout);
        let dependent = self.kind.mapping == Mapping::Dependent;
        let found = self.table.iter().find_map(|(port, entry)| {
            let same = entry.inside == inside && (!dependent || entry.remote == Some(remote));
            same.then_some(*port)
        });
        let port = found.unwrap_or_else(|| {
            let preferred = (!dependent && !self.table.contains_key(&inside.port())).then_some(inside.port());
            let port = preferred.unwrap_or_else(|| {
                while self.table.contains_key(&self.next_port) || self.next_port < 1024 {
                    self.next_port = self.next_port.wrapping_add(1);
                }
                let port = self.next_port;
                self.next_port = self.next_port.wrapping_add(1);
                port
            });
            self.table.insert(
                port,
                Entry {
                    inside,
                    remote: dependent.then_some(remote),
                    sent_to: BTreeSet::new(),
                    last_out: now,
                },
            );
            port
        });
        if let Some(entry) = self.table.get_mut(&port) {
            entry.sent_to.insert(remote);
            entry.last_out = now;
        }
        port
    }

    /// The inside address for a datagram from `src` to the outside `port`, if the NAT lets it in.
    fn inbound(&self, now: Mono, src: SocketAddr, port: u16) -> Option<SocketAddrV4> {
        let entry = self.table.get(&port).filter(|entry| self.alive(entry, now))?;
        let allowed = match self.kind.filtering {
            Filtering::Open => true,
            Filtering::Address => entry.sent_to.iter().any(|sent| sent.ip() == src.ip()),
            Filtering::AddressPort => entry.sent_to.contains(&src),
        };
        allowed.then_some(entry.inside)
    }
}

/// Where a node is attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attach {
    /// On a public address.
    Public(Ipv4Addr),
    /// On a private address behind NAT number `nat`.
    Behind {
        /// The NAT.
        nat: usize,
        /// The private address.
        ip: Ipv4Addr,
    },
}

impl Attach {
    /// The address the node's socket is bound to.
    pub fn local(self) -> SocketAddr {
        match self {
            Self::Public(ip) | Self::Behind { ip, .. } => SocketAddr::new(IpAddr::V4(ip), WG_PORT),
        }
    }
}

/// A datagram on its way, with when it arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    /// The node it arrives at.
    pub to: NodeId,
    /// The datagram, with its source as the receiver sees it.
    pub wire: Wire,
    /// How long it travels.
    pub delay: Duration,
}

/// The underlay.
#[derive(Debug, Clone)]
pub struct Net {
    /// The NATs.
    pub nats: Vec<Nat>,
    /// Where each node is.
    pub attach: BTreeMap<NodeId, Attach>,
    /// Each node's one-way access delay.
    pub access: BTreeMap<NodeId, Duration>,
    /// The one-way delay across the internet, between two access links.
    pub core: Duration,
    /// The chance of losing a datagram, per million.
    pub loss_ppm: u64,
    /// Direct datagrams from the first node to the second are dropped.
    pub cuts: BTreeSet<(NodeId, NodeId)>,
    rng: Rng,
}

impl Net {
    /// An underlay with no nodes.
    pub fn new(core: Duration, loss_ppm: u64, rng: Rng) -> Self {
        Self {
            nats: Vec::new(),
            attach: BTreeMap::new(),
            access: BTreeMap::new(),
            core,
            loss_ppm,
            cuts: BTreeSet::new(),
            rng,
        }
    }

    /// The one-way delay across the internet from one node to another.
    pub fn delay(&self, from: NodeId, to: NodeId) -> Duration {
        let access = |node| self.access.get(&node).copied().unwrap_or_default();
        access(from).saturating_add(self.core).saturating_add(access(to))
    }

    /// Whether two nodes are on one LAN.
    pub fn same_lan(&self, a: NodeId, b: NodeId) -> bool {
        match (self.attach.get(&a), self.attach.get(&b)) {
            (Some(Attach::Behind { nat: x, .. }), Some(Attach::Behind { nat: y, .. })) => x == y,
            _ => false,
        }
    }

    /// Sends a datagram from `from`'s socket: where it arrives and when, or `None` when it is lost,
    /// filtered, cut or addressed to nobody.
    pub fn route(&mut self, now: Mono, from: NodeId, out: &Outgoing) -> Option<Hop> {
        let attach = *self.attach.get(&from)?;
        if self.loss_ppm > 0 && self.rng.chance(self.loss_ppm) {
            return None;
        }
        let IpAddr::V4(dst_ip) = out.dst.ip() else {
            return None;
        };
        let local = attach.local();
        let wire = |src: SocketAddr| Wire {
            src,
            dst: out.dst,
            msg: out.msg.clone(),
        };
        match attach {
            Attach::Public(_) => self
                .internet(now, from, local, out.dst)
                .map(|(to, src, delay)| Hop {
                    to,
                    wire: wire(src),
                    delay,
                }),
            Attach::Behind { nat, ip } => {
                let inside = SocketAddrV4::new(ip, WG_PORT);
                let (in_lan, public, hairpin) = {
                    let n = self.nats.get(nat)?;
                    (n.in_lan(dst_ip), n.public, n.kind.hairpin)
                };
                if in_lan {
                    let to = self.node_at(Attach::Behind { nat, ip: dst_ip })?;
                    return self.uncut(from, to).then(|| Hop {
                        to,
                        wire: wire(local),
                        delay: LAN_DELAY,
                    });
                }
                let port = self.nats.get_mut(nat)?.outbound(now, inside, out.dst);
                let src = SocketAddr::new(IpAddr::V4(public), port);
                if dst_ip == public {
                    if !hairpin {
                        return None;
                    }
                    let inner = self.nats.get(nat)?.inbound(now, src, out.dst.port())?;
                    let to = self.node_at(Attach::Behind { nat, ip: *inner.ip() })?;
                    return self.uncut(from, to).then(|| Hop {
                        to,
                        wire: wire(src),
                        delay: LAN_DELAY.saturating_mul(2),
                    });
                }
                self.internet(now, from, src, out.dst)
                    .map(|(to, src, delay)| Hop {
                        to,
                        wire: wire(src),
                        delay,
                    })
            }
        }
    }

    /// Delivers a datagram from the outside address `src` across the internet to `dst`.
    fn internet(
        &self,
        now: Mono,
        from: NodeId,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Option<(NodeId, SocketAddr, Duration)> {
        let IpAddr::V4(dst_ip) = dst.ip() else {
            return None;
        };
        let to =
            if let Some((index, nat)) = self.nats.iter().enumerate().find(|(_, nat)| nat.public == dst_ip) {
                let inside = nat.inbound(now, src, dst.port())?;
                self.node_at(Attach::Behind {
                    nat: index,
                    ip: *inside.ip(),
                })?
            } else {
                if dst.port() != WG_PORT {
                    return None;
                }
                self.node_at(Attach::Public(dst_ip))?
            };
        self.uncut(from, to).then(|| (to, src, self.delay(from, to)))
    }

    fn node_at(&self, attach: Attach) -> Option<NodeId> {
        self.attach
            .iter()
            .find(|(_, a)| **a == attach)
            .map(|(node, _)| *node)
    }

    fn uncut(&self, from: NodeId, to: NodeId) -> bool {
        !self.cuts.contains(&(from, to))
    }
}

#[cfg(test)]
mod tests {
    use hopak_proto::WgPublicKey;

    use super::*;
    use crate::wg::{Msg, MsgKind};

    fn node(n: u16) -> NodeId {
        NodeId::new(n).unwrap()
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn out(dst: &str) -> Outgoing {
        let key = WgPublicKey::from_bytes([1; 32]);
        Outgoing {
            dst: addr(dst),
            msg: Msg {
                from: key,
                to: key,
                kind: MsgKind::Keepalive,
            },
        }
    }

    fn kind(mapping: Mapping, filtering: Filtering) -> NatKind {
        NatKind {
            mapping,
            filtering,
            hairpin: false,
            timeout: Duration::from_secs(30),
        }
    }

    /// Node 3 behind a NAT at 198.51.100.10, nodes 1 and 5 public.
    fn net(nat: NatKind) -> Net {
        let mut net = Net::new(Duration::from_millis(10), 0, Rng::new(1, 1));
        net.nats.push(Nat::new(
            nat,
            Ipv4Addr::new(198, 51, 100, 10),
            [192, 168, 10],
            40_000,
        ));
        net.attach.insert(
            node(3),
            Attach::Behind {
                nat: 0,
                ip: Ipv4Addr::new(192, 168, 10, 3),
            },
        );
        net.attach
            .insert(node(1), Attach::Public(Ipv4Addr::new(203, 0, 113, 1)));
        net.attach
            .insert(node(5), Attach::Public(Ipv4Addr::new(203, 0, 113, 5)));
        net
    }

    #[test]
    fn an_endpoint_independent_mapping_keeps_the_port_for_every_destination() {
        let mut net = net(kind(Mapping::Independent, Filtering::AddressPort));
        let to_relay = net.route(Mono::ZERO, node(3), &out("203.0.113.1:51821")).unwrap();
        let to_peer = net.route(Mono::ZERO, node(3), &out("203.0.113.5:51821")).unwrap();
        assert_eq!(to_relay.wire.src, addr("198.51.100.10:51821"));
        assert_eq!(to_peer.wire.src, to_relay.wire.src);
        // The filter lets in what came from where the mapping sent, and nothing else.
        assert!(
            net.route(Mono::ZERO, node(5), &out("198.51.100.10:51821"))
                .is_some()
        );
        net.attach
            .insert(node(7), Attach::Public(Ipv4Addr::new(203, 0, 113, 7)));
        assert_eq!(net.route(Mono::ZERO, node(7), &out("198.51.100.10:51821")), None);
    }

    #[test]
    fn an_endpoint_dependent_mapping_takes_a_new_port_per_destination_and_lapses() {
        let mut net = net(kind(Mapping::Dependent, Filtering::AddressPort));
        let to_relay = net.route(Mono::ZERO, node(3), &out("203.0.113.1:51821")).unwrap();
        let to_peer = net.route(Mono::ZERO, node(3), &out("203.0.113.5:51821")).unwrap();
        assert_ne!(to_relay.wire.src, to_peer.wire.src);
        // The peer, told the port the relay saw, cannot reach the node through it.
        let seen_by_relay = to_relay.wire.src.to_string();
        assert_eq!(net.route(Mono::ZERO, node(5), &out(&seen_by_relay)), None);
        assert!(net.route(Mono::ZERO, node(1), &out(&seen_by_relay)).is_some());
        // 30 s without a datagram out: the mapping is gone.
        let later = Mono::from_millis(30_000);
        assert_eq!(net.route(later, node(1), &out(&seen_by_relay)), None);
    }

    #[test]
    fn a_hard_nat_meets_a_direct_path_only_with_a_lenient_one() {
        let hard = Some(kind(Mapping::Dependent, Filtering::AddressPort));
        let port_restricted = Some(kind(Mapping::Independent, Filtering::AddressPort));
        let restricted = Some(kind(Mapping::Independent, Filtering::Address));
        assert!(NatKind::direct_possible(None, hard));
        assert!(NatKind::direct_possible(port_restricted, port_restricted));
        assert!(NatKind::direct_possible(hard, restricted));
        assert!(!NatKind::direct_possible(hard, port_restricted));
        assert!(!NatKind::direct_possible(hard, hard));
    }

    #[test]
    fn two_hosts_behind_one_nat_meet_on_their_lan_and_a_cut_drops_one_direction() {
        let mut net = net(kind(Mapping::Independent, Filtering::Open));
        net.attach.insert(
            node(5),
            Attach::Behind {
                nat: 0,
                ip: Ipv4Addr::new(192, 168, 10, 5),
            },
        );
        let hop = net
            .route(Mono::ZERO, node(3), &out("192.168.10.5:51821"))
            .unwrap();
        assert_eq!(
            (hop.to, hop.wire.src, hop.delay),
            (node(5), addr("192.168.10.3:51821"), LAN_DELAY)
        );
        net.cuts.insert((node(3), node(5)));
        assert_eq!(net.route(Mono::ZERO, node(3), &out("192.168.10.5:51821")), None);
        assert!(
            net.route(Mono::ZERO, node(5), &out("192.168.10.3:51821"))
                .is_some()
        );
    }
}
