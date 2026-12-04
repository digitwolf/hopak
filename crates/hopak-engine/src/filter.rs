//! Userspace L3/L4 destination packet filter matching `hopak_policy::Compiled` (DESIGN.md sections 8.1–8.3
//! and 11.2).
//!
//! Enforcement invariants:
//! - Default deny, allow-only, derived directly from the netmap's [`hopak_policy::Compiled`] rules.
//! - **Reply-stateful only (DESIGN.md section 8.1):** only packets matching the reverse direction of a
//!   tracked locally-initiated flow take the stateful shortcut. Inbound packets in the original direction
//!   always re-check the active compiled rules, so narrowing policy or revoking a peer stops flows at the
//!   next packet.
//! - **Bounded flow table:** at most [`MAX_FLOWS`] (2048, DESIGN.md section 11.2) tracked flows.
//! - **Pin precedence (DESIGN.md section 8.3):** nested WireGuard packets from a pinned peer's transport
//!   addresses are dropped before the stateful shortcut.
//! - **Infrastructure port isolation (DESIGN.md section 8.3):** local apps on utun cannot send to control,
//!   in-band, or sync ports (8765, 8766, 8767); inbound infrastructure ports are restricted to eligible
//!   member peers and closed to spokes before compiled rules run.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use hopak_core::dns;
use hopak_core::{Access, Mono, Netmap, PeerKind};
use hopak_policy::{Compiled, IcmpMessage, Ports};
use hopak_proto::{AddressPlan, Ipv6Prefix, NodeId, Roles, inband};

use crate::packet::{L4Info, parse_ip_packet};

/// Maximum tracked outbound flows kept in the userspace filter (DESIGN.md section 11.2).
pub const MAX_FLOWS: usize = 2048;
/// Idle timeout for tracked UDP and ICMP flows before eviction.
const FLOW_IDLE_TTL: Duration = Duration::from_secs(120);
/// Idle timeout for tracked TCP flows before eviction.
const TCP_FLOW_TTL: Duration = Duration::from_secs(300);
/// Default control port (DESIGN.md section 13.2).
const DEFAULT_CONTROL_PORT: u16 = 8765;
/// Default peer sync port (DESIGN.md section 13.2).
const DEFAULT_SYNC_PORT: u16 = 8767;
/// `ICMPv4` echo reply type (RFC 792).
const ICMPV4_ECHO_REPLY: u8 = 0;
/// `ICMPv6` echo reply type (RFC 4443).
const ICMPV6_ECHO_REPLY: u8 = 129;

/// Why the userspace filter dropped a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// The packet was empty, truncated, fragmented, or malformed at L3/L4.
    Malformed,
    /// The destination address is not one of this node's own mesh addresses.
    WrongDestination,
    /// A pinned peer sent a nested datagram from a relay transport prefix during an upgrade hold.
    PinnedTransport,
    /// Local application traffic attempted to reach an agent infrastructure port (8765, 8766, 8767).
    OutboundInfraPort,
    /// An unauthorized source attempted to reach DNS or agent infrastructure ports (53, 8765, 8766, 8767).
    InboundInfraPort,
    /// No compiled ingress rule matched the source and L4 protocol/port (default deny).
    PolicyDenied,
    /// The engine has no active policy (e.g., before enrolment completes or after revocation).
    NoPolicy,
}

/// Verdict for an inbound decrypted mesh packet before it is written to utun.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterDecision {
    /// Deliver the packet to utun (matched a compiled ingress rule or visible-peer ICMP echo).
    Accept,
    /// Deliver the packet to utun as a reply to a tracked locally-initiated outbound flow.
    AcceptReply,
    /// Consume inside the engine: in-band UDP 8766 datagram from a full-access member peer.
    ControlInBand(NodeId),
    /// Consume inside the engine: TCP sync connection from an eligible member peer.
    ControlSync(NodeId),
    /// Consume inside the engine: TCP control connection (coordinator host only).
    ControlCoord(NodeId),
    /// Consume inside the engine: nested WireGuard UDP datagram from a relay transport prefix.
    NestedWireGuard,
    /// Drop the packet silently.
    Drop(DropReason),
}

/// Verdict for an outbound packet read from utun before encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundFilterDecision {
    /// Allow the packet to leave over the mesh tunnel (outbound flow recorded for reply tracking).
    Allow,
    /// Drop the packet silently.
    Drop(DropReason),
}

/// Counters maintained by [`PacketFilter`] for status snapshots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FilterStats {
    /// Inbound packets accepted by policy or visible-peer echo rule.
    pub accepted: u64,
    /// Inbound packets accepted via the reply-direction flow table.
    pub accepted_reply: u64,
    /// Inbound infrastructure packets routed to the engine's control/in-band/sync handlers.
    pub control_consumed: u64,
    /// Packets dropped (inbound + outbound).
    pub dropped: u64,
    /// Number of currently tracked outbound flows.
    pub active_flows: usize,
}

/// Protocol discriminant of a tracked flow key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FlowProto {
    Tcp,
    Udp,
    IcmpV4,
    IcmpV6,
}

/// Canonical 5-tuple identifying a locally initiated outbound flow: `(local_ip, remote_ip, proto,
/// local_port_or_id, remote_port_or_zero)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    local_ip: IpAddr,
    remote_ip: IpAddr,
    proto: FlowProto,
    local_port: u16,
    remote_port: u16,
}

/// Active policy and identity projection derived from the current [`Netmap`].
#[derive(Debug, Clone)]
struct PolicyView {
    own_v4: Ipv4Addr,
    own_v6: Ipv6Addr,
    own_wg_port: u16,
    control_port: u16,
    sync_port: u16,
    is_coordinator: bool,
    plan: AddressPlan,
    /// Compiled ingress rules indexed by source IP (both IPv4 and IPv6 app addresses).
    ingress_by_ip: BTreeMap<IpAddr, Ports>,
    /// Visible member peers (allowed to send ICMP echo requests per DESIGN.md section 8.1).
    visible_members: BTreeSet<IpAddr>,
    /// Full-access member peers keyed by IPv6 app address -> `NodeId` (for UDP 8766 in-band).
    inband_peers: BTreeMap<Ipv6Addr, NodeId>,
    /// All member peers (full or control-only) keyed by IPv6 app address -> `NodeId` (for sync/control).
    member_peers_v6: BTreeMap<Ipv6Addr, NodeId>,
    /// Open invites keyed by IPv6 app address -> `NodeId` (for coordinator control port).
    invite_peers_v6: BTreeMap<Ipv6Addr, NodeId>,
    /// Relay transport prefixes from which nested WireGuard is accepted.
    relay_prefixes: Vec<Ipv6Prefix>,
    /// Own transport addresses (one per relay peer) where nested WireGuard may arrive.
    own_transports: BTreeSet<Ipv6Addr>,
}

/// Stateful, bounded L3/L4 packet filter for the userspace mesh engine.
#[derive(Debug, Clone)]
pub struct PacketFilter {
    view: Option<PolicyView>,
    pinned_peers: BTreeSet<NodeId>,
    flows: BTreeMap<FlowKey, Mono>,
    stats: FilterStats,
}

impl Default for PacketFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketFilter {
    /// Creates an empty filter that denies all traffic until a netmap is installed.
    pub fn new() -> Self {
        Self {
            view: None,
            pinned_peers: BTreeSet::new(),
            flows: BTreeMap::new(),
            stats: FilterStats::default(),
        }
    }

    /// Replaces the enforced policy atomically from `netmap` (DESIGN.md sections 8.2 and 8.3).
    ///
    /// Outbound flows toward peers no longer in the netmap are purged immediately so revoked peers
    /// cannot sneak reply packets through stale flow entries.
    pub fn apply_netmap(&mut self, netmap: &Netmap, control_port: u16, sync_port: u16, own_wg_port: u16) {
        let plan = netmap.address_plan();
        let Ok((own_v4, own_v6)) = plan.app(netmap.me()) else {
            self.clear();
            return;
        };

        let compiled: &Compiled = netmap.policy().compiled();
        let mut ingress_by_ip = BTreeMap::new();
        for rule in compiled.ingress() {
            ingress_by_ip.insert(IpAddr::V4(rule.src().v4()), rule.ports().clone());
            ingress_by_ip.insert(IpAddr::V6(rule.src().v6()), rule.ports().clone());
        }

        let mut visible_members = BTreeSet::new();
        let mut inband_peers = BTreeMap::new();
        let mut member_peers_v6 = BTreeMap::new();
        let mut invite_peers_v6 = BTreeMap::new();
        let mut live_remote_ips = BTreeSet::new();

        for peer in netmap.mesh().peers() {
            let node = peer.node();
            if let Ok((v4, v6)) = plan.app(node) {
                live_remote_ips.insert(IpAddr::V4(v4));
                live_remote_ips.insert(IpAddr::V6(v6));
                match peer.kind() {
                    PeerKind::Member(member) => {
                        member_peers_v6.insert(v6, node);
                        if member.access() == Access::Full {
                            inband_peers.insert(v6, node);
                            if compiled.visible().contains(&node) {
                                visible_members.insert(IpAddr::V4(v4));
                                visible_members.insert(IpAddr::V6(v6));
                            }
                        }
                    }
                    PeerKind::Invite => {
                        invite_peers_v6.insert(v6, node);
                    }
                    PeerKind::Spoke(_) => {}
                }
            }
        }
        // Spokes reachable through gateways may also appear in compiled ingress rules.
        for rule in compiled.ingress() {
            live_remote_ips.insert(IpAddr::V4(rule.src().v4()));
            live_remote_ips.insert(IpAddr::V6(rule.src().v6()));
        }

        let mut relay_prefixes = Vec::new();
        let mut own_transports = BTreeSet::new();
        for relay in netmap.relays() {
            if let Ok(prefix) = plan.ula().transport_prefix(relay.node()) {
                relay_prefixes.push(prefix);
            }
            if let Ok(own_transport) = plan.ula().transport(relay.node(), netmap.me()) {
                own_transports.insert(own_transport);
            }
        }

        // Immediately drop tracked flows belonging to removed or revoked peers.
        self.flows
            .retain(|key, _| live_remote_ips.contains(&key.remote_ip));
        self.stats.active_flows = self.flows.len();

        self.view = Some(PolicyView {
            own_v4,
            own_v6,
            own_wg_port,
            control_port,
            sync_port,
            is_coordinator: netmap.roles().contains(Roles::COORDINATOR),
            plan,
            ingress_by_ip,
            visible_members,
            inband_peers,
            member_peers_v6,
            invite_peers_v6,
            relay_prefixes,
            own_transports,
        });
    }

    /// Clears all rules, pins, and tracked flows (used on stop or revocation).
    pub fn clear(&mut self) {
        self.view = None;
        self.pinned_peers.clear();
        self.flows.clear();
        self.stats.active_flows = 0;
    }

    /// Pins `peer`, dropping nested WireGuard datagrams from its transport addresses (DESIGN.md section 6.4).
    pub fn pin(&mut self, peer: NodeId) {
        self.pinned_peers.insert(peer);
    }

    /// Lifts the pin on `peer`.
    pub fn unpin(&mut self, peer: NodeId) {
        self.pinned_peers.remove(&peer);
    }

    /// Clears all transient pins (called on sleep or stop).
    pub fn clear_pins(&mut self) {
        self.pinned_peers.clear();
    }

    /// Returns whether `peer` is currently pinned.
    pub fn is_pinned(&self, peer: NodeId) -> bool {
        self.pinned_peers.contains(&peer)
    }

    /// Returns a snapshot of filter counters.
    pub const fn stats(&self) -> FilterStats {
        self.stats
    }

    /// Filters an outbound packet read from utun before encryption.
    ///
    /// Drops traffic destined for agent infrastructure ports (8765, 8766, 8767) and records valid
    /// outbound flows in the bounded table so reply packets pass back in.
    pub fn filter_outbound(&mut self, packet: &[u8], now: Mono) -> OutboundFilterDecision {
        let Some(parsed) = parse_ip_packet(packet) else {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return OutboundFilterDecision::Drop(DropReason::Malformed);
        };

        let (control_port, sync_port) = self
            .view
            .as_ref()
            .map(|v| (v.control_port, v.sync_port))
            .unwrap_or((DEFAULT_CONTROL_PORT, DEFAULT_SYNC_PORT));

        let flow_key = match parsed.l4 {
            L4Info::Tcp {
                src_port, dst_port, ..
            } => {
                if dst_port == control_port || dst_port == sync_port || dst_port == inband::PORT {
                    self.stats.dropped = self.stats.dropped.saturating_add(1);
                    return OutboundFilterDecision::Drop(DropReason::OutboundInfraPort);
                }
                Some(FlowKey {
                    local_ip: parsed.src,
                    remote_ip: parsed.dst,
                    proto: FlowProto::Tcp,
                    local_port: src_port,
                    remote_port: dst_port,
                })
            }
            L4Info::Udp {
                src_port, dst_port, ..
            } => {
                if dst_port == inband::PORT
                    || src_port == inband::PORT
                    || dst_port == control_port
                    || dst_port == sync_port
                {
                    self.stats.dropped = self.stats.dropped.saturating_add(1);
                    return OutboundFilterDecision::Drop(DropReason::OutboundInfraPort);
                }
                Some(FlowKey {
                    local_ip: parsed.src,
                    remote_ip: parsed.dst,
                    proto: FlowProto::Udp,
                    local_port: src_port,
                    remote_port: dst_port,
                })
            }
            L4Info::IcmpV4 { icmp_type, id, .. } => {
                if icmp_type == IcmpMessage::EchoRequest.v4_type() {
                    Some(FlowKey {
                        local_ip: parsed.src,
                        remote_ip: parsed.dst,
                        proto: FlowProto::IcmpV4,
                        local_port: id,
                        remote_port: 0,
                    })
                } else {
                    None
                }
            }
            L4Info::IcmpV6 { icmp_type, id, .. } => {
                if icmp_type == IcmpMessage::EchoRequest.v6_type() {
                    Some(FlowKey {
                        local_ip: parsed.src,
                        remote_ip: parsed.dst,
                        proto: FlowProto::IcmpV6,
                        local_port: id,
                        remote_port: 0,
                    })
                } else {
                    None
                }
            }
            L4Info::Other(_) => None,
        };

        if let Some(key) = flow_key {
            self.record_flow(key, now);
        }
        OutboundFilterDecision::Allow
    }

    /// Filters an inbound decrypted packet from a mesh peer before delivering it to utun.
    pub fn filter_inbound(&mut self, packet: &[u8], now: Mono) -> FilterDecision {
        let Some(parsed) = parse_ip_packet(packet) else {
            return self.drop_inbound(DropReason::Malformed);
        };
        let Some(view) = self.view.clone() else {
            return self.drop_inbound(DropReason::NoPolicy);
        };

        // 1. Pin rule precedes everything (DESIGN.md section 8.3): drop nested WireGuard from pinned peers.
        if let (IpAddr::V6(src6), IpAddr::V6(dst6), L4Info::Udp { dst_port, .. }) =
            (parsed.src, parsed.dst, parsed.l4)
            && dst_port == view.own_wg_port
            && view.own_transports.contains(&dst6)
        {
            if self.is_pinned_transport(&view, src6) {
                return self.drop_inbound(DropReason::PinnedTransport);
            }
            if view.relay_prefixes.iter().any(|prefix| prefix.contains(src6)) {
                self.stats.control_consumed = self.stats.control_consumed.saturating_add(1);
                return FilterDecision::NestedWireGuard;
            }
            return self.drop_inbound(DropReason::PolicyDenied);
        }

        // 2. Destination check: must target one of this node's two app addresses.
        let is_own_app = parsed.dst == IpAddr::V4(view.own_v4) || parsed.dst == IpAddr::V6(view.own_v6);
        if !is_own_app {
            return self.drop_inbound(DropReason::WrongDestination);
        }

        // 3. Reply-direction stateful shortcut (DESIGN.md sections 8.1 and 8.3): ONLY replies to locally
        //    initiated outbound flows bypass policy rules; inbound-originated flows never use this.
        if let Some(reply_key) = reverse_flow_key(parsed.src, parsed.dst, parsed.l4)
            && self.is_live_flow(&reply_key, now)
        {
            self.flows.insert(reply_key, now);
            self.stats.accepted_reply = self.stats.accepted_reply.saturating_add(1);
            return FilterDecision::AcceptReply;
        }

        // 4. Implicit infrastructure rules (DESIGN.md sections 8.1 and 8.3).
        if let Some(decision) = check_infra_rules(&view, parsed.src, parsed.l4) {
            if let FilterDecision::Drop(reason) = decision {
                return self.drop_inbound(reason);
            }
            self.stats.control_consumed = self.stats.control_consumed.saturating_add(1);
            return decision;
        }

        // 5. Implicit echo request from visible member peers (DESIGN.md section 8.1).
        if is_icmp_echo_request(parsed.l4) && view.visible_members.contains(&parsed.src) {
            self.stats.accepted = self.stats.accepted.saturating_add(1);
            return FilterDecision::Accept;
        }

        // 6. Compiled ingress rules (`hopak_policy::Compiled`).
        if let Some(ports) = view.ingress_by_ip.get(&parsed.src)
            && l4_matches_ports(parsed.l4, ports)
        {
            self.stats.accepted = self.stats.accepted.saturating_add(1);
            return FilterDecision::Accept;
        }

        self.drop_inbound(DropReason::PolicyDenied)
    }

    fn drop_inbound(&mut self, reason: DropReason) -> FilterDecision {
        self.stats.dropped = self.stats.dropped.saturating_add(1);
        FilterDecision::Drop(reason)
    }

    fn is_pinned_transport(&self, view: &PolicyView, src6: Ipv6Addr) -> bool {
        for &peer in &self.pinned_peers {
            for prefix in &view.relay_prefixes {
                if prefix.contains(src6) {
                    // Check whether `src6` is this pinned peer's transport address in any relay prefix.
                    let octets = src6.octets();
                    let host_id = u16::from_be_bytes([octets[14], octets[15]]);
                    if host_id == peer.get() {
                        // Also confirm the address lies inside the mesh ULA.
                        if view.plan.ula().prefix().contains(src6) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn record_flow(&mut self, key: FlowKey, now: Mono) {
        if let std::collections::btree_map::Entry::Occupied(mut entry) = self.flows.entry(key) {
            entry.insert(now);
            return;
        }
        if self.flows.len() >= MAX_FLOWS {
            self.evict_flows(now);
        }
        if self.flows.len() < MAX_FLOWS {
            self.flows.insert(key, now);
            self.stats.active_flows = self.flows.len();
        }
    }

    fn evict_flows(&mut self, now: Mono) {
        self.flows
            .retain(|key, last_seen| now.since(*last_seen) < flow_ttl(key.proto));
        // If still at capacity after expiring stale flows, evict the single oldest entry deterministically.
        if self.flows.len() >= MAX_FLOWS
            && let Some(oldest_key) = self
                .flows
                .iter()
                .min_by_key(|(_, last_seen)| **last_seen)
                .map(|(k, _)| *k)
        {
            self.flows.remove(&oldest_key);
        }
        self.stats.active_flows = self.flows.len();
    }

    fn is_live_flow(&mut self, key: &FlowKey, now: Mono) -> bool {
        let Some(&last_seen) = self.flows.get(key) else {
            return false;
        };
        if now.since(last_seen) < flow_ttl(key.proto) {
            true
        } else {
            self.flows.remove(key);
            self.stats.active_flows = self.flows.len();
            false
        }
    }
}

const fn flow_ttl(proto: FlowProto) -> Duration {
    match proto {
        FlowProto::Tcp => TCP_FLOW_TTL,
        FlowProto::Udp | FlowProto::IcmpV4 | FlowProto::IcmpV6 => FLOW_IDLE_TTL,
    }
}

fn reverse_flow_key(src: IpAddr, dst: IpAddr, l4: L4Info<'_>) -> Option<FlowKey> {
    match l4 {
        L4Info::Tcp {
            src_port, dst_port, ..
        } => Some(FlowKey {
            local_ip: dst,
            remote_ip: src,
            proto: FlowProto::Tcp,
            local_port: dst_port,
            remote_port: src_port,
        }),
        L4Info::Udp {
            src_port, dst_port, ..
        } => Some(FlowKey {
            local_ip: dst,
            remote_ip: src,
            proto: FlowProto::Udp,
            local_port: dst_port,
            remote_port: src_port,
        }),
        L4Info::IcmpV4 { icmp_type, id, .. } if icmp_type == ICMPV4_ECHO_REPLY => Some(FlowKey {
            local_ip: dst,
            remote_ip: src,
            proto: FlowProto::IcmpV4,
            local_port: id,
            remote_port: 0,
        }),
        L4Info::IcmpV6 { icmp_type, id, .. } if icmp_type == ICMPV6_ECHO_REPLY => Some(FlowKey {
            local_ip: dst,
            remote_ip: src,
            proto: FlowProto::IcmpV6,
            local_port: id,
            remote_port: 0,
        }),
        _ => None,
    }
}

fn check_infra_rules(view: &PolicyView, src: IpAddr, l4: L4Info<'_>) -> Option<FilterDecision> {
    let dst_port = match l4 {
        L4Info::Tcp { dst_port, .. } | L4Info::Udp { dst_port, .. } => dst_port,
        L4Info::IcmpV4 { .. } | L4Info::IcmpV6 { .. } | L4Info::Other(_) => return None,
    };

    let is_infra_port = dst_port == dns::PORT
        || dst_port == inband::PORT
        || dst_port == view.sync_port
        || dst_port == view.control_port;
    if !is_infra_port {
        return None;
    }

    // DNS port 53 is never accepted from remote tunnel peers (only local queries to the DNS sentinel).
    if dst_port == dns::PORT {
        return Some(FilterDecision::Drop(DropReason::InboundInfraPort));
    }

    // Agent channels speak over IPv6 app addresses only (DESIGN.md sections 7.1 and 8.3).
    let IpAddr::V6(src6) = src else {
        return Some(FilterDecision::Drop(DropReason::InboundInfraPort));
    };

    match l4 {
        L4Info::Udp {
            src_port,
            dst_port: port,
            ..
        } if port == inband::PORT && src_port == inband::PORT => {
            if let Some(&node) = view.inband_peers.get(&src6) {
                Some(FilterDecision::ControlInBand(node))
            } else {
                Some(FilterDecision::Drop(DropReason::InboundInfraPort))
            }
        }
        L4Info::Tcp { dst_port: port, .. } if port == view.sync_port => {
            if let Some(&node) = view.member_peers_v6.get(&src6) {
                Some(FilterDecision::ControlSync(node))
            } else {
                Some(FilterDecision::Drop(DropReason::InboundInfraPort))
            }
        }
        L4Info::Tcp { dst_port: port, .. } if port == view.control_port && view.is_coordinator => {
            if let Some(&node) = view
                .member_peers_v6
                .get(&src6)
                .or_else(|| view.invite_peers_v6.get(&src6))
            {
                Some(FilterDecision::ControlCoord(node))
            } else {
                Some(FilterDecision::Drop(DropReason::InboundInfraPort))
            }
        }
        _ => Some(FilterDecision::Drop(DropReason::InboundInfraPort)),
    }
}

const fn is_icmp_echo_request(l4: L4Info<'_>) -> bool {
    match l4 {
        L4Info::IcmpV4 { icmp_type, .. } => icmp_type == IcmpMessage::EchoRequest.v4_type(),
        L4Info::IcmpV6 { icmp_type, .. } => icmp_type == IcmpMessage::EchoRequest.v6_type(),
        _ => false,
    }
}

fn l4_matches_ports(l4: L4Info<'_>, ports: &Ports) -> bool {
    match l4 {
        L4Info::Tcp { dst_port, .. } => ports.tcp().iter().any(|range| range.contains(dst_port)),
        L4Info::Udp { dst_port, .. } => ports.udp().iter().any(|range| range.contains(dst_port)),
        L4Info::IcmpV4 { icmp_type, .. } => {
            ports.icmp_messages().iter().any(|msg| msg.v4_type() == icmp_type)
        }
        L4Info::IcmpV6 { icmp_type, .. } => {
            ports.icmp_messages().iter().any(|msg| msg.v6_type() == icmp_type)
        }
        L4Info::Other(_) => false,
    }
}
