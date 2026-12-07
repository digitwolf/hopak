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
use hopak_policy::{Compiled, ForwardDirection, IcmpMessage, Ports};
use hopak_proto::{AddressPlan, Ipv6Prefix, NodeId, Roles, inband};

use crate::packet::{L4Info, parse_ip_packet};

/// Maximum tracked outbound flows kept in the userspace filter (DESIGN.md section 11.2).
pub const MAX_FLOWS: usize = 2048;
/// Idle timeout for tracked UDP and ICMP flows before eviction.
const FLOW_IDLE_TTL: Duration = Duration::from_secs(120);
/// Idle timeout for tracked TCP flows before eviction.
const TCP_FLOW_TTL: Duration = Duration::from_secs(300);
/// `ICMPv4` echo reply type (RFC 792).
const ICMPV4_ECHO_REPLY: u8 = 0;
/// `ICMPv6` echo reply type (RFC 4443).
const ICMPV6_ECHO_REPLY: u8 = 129;

/// Why the userspace filter dropped a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// The packet was empty, truncated, fragmented, or malformed at L3/L4.
    Malformed,
    /// The outbound source address is not one of this node's own mesh addresses.
    WrongSource,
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
    /// This gateway's own spokes (IPv4 and IPv6 app addresses), whose outbound traffic must pass
    /// [`gateway_to_spoke`](Self::gateway_to_spoke) rules (DESIGN.md section 8.3).
    own_spokes: BTreeSet<IpAddr>,
    /// Compiled `GatewayToSpoke` rules indexed by spoke destination IP.
    gateway_to_spoke: BTreeMap<IpAddr, Ports>,
    /// Visible member peers (allowed to send ICMP echo requests per DESIGN.md section 8.1).
    visible_members: BTreeSet<IpAddr>,
    /// Full-access member peers keyed by IPv6 app address -> `NodeId` (for UDP 8766 in-band).
    inband_peers: BTreeMap<Ipv6Addr, NodeId>,
    /// All member peers (full or control-only) keyed by IPv6 app address -> `NodeId` (for sync/control).
    member_peers_v6: BTreeMap<Ipv6Addr, NodeId>,
    /// Open invites keyed by IPv6 app address -> `NodeId` (for coordinator control port).
    invite_peers_v6: BTreeMap<Ipv6Addr, NodeId>,
    /// Relays known to this netmap (for exact `ula.transport(relay, peer)` pin matching).
    relay_nodes: Vec<NodeId>,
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
    /// Bounded table of accepted inbound flows from this gateway's own spokes so outbound reply
    /// packets to spoke-initiated connections pass before `GatewayToSpoke` rules (matching
    /// `hopak-host`'s `stateful(out, 2, &prefix)`), without promoting them into `flows`.
    spoke_flows: BTreeMap<FlowKey, Mono>,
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
            spoke_flows: BTreeMap::new(),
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

        let mut own_spokes = BTreeSet::new();
        if let Some(gw) = netmap.gateway() {
            for spoke in gw.peers() {
                if let Ok((v4, v6)) = plan.app(spoke.node()) {
                    own_spokes.insert(IpAddr::V4(v4));
                    own_spokes.insert(IpAddr::V6(v6));
                }
            }
        }
        let mut gateway_to_spoke = BTreeMap::new();
        for rule in compiled.forward() {
            if rule.direction() == ForwardDirection::GatewayToSpoke {
                gateway_to_spoke.insert(IpAddr::V4(rule.dst().v4()), rule.ports().clone());
                gateway_to_spoke.insert(IpAddr::V6(rule.dst().v6()), rule.ports().clone());
            }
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
        // Spokes reachable through gateways may also appear in compiled ingress or GatewayToSpoke rules.
        for rule in compiled.ingress() {
            live_remote_ips.insert(IpAddr::V4(rule.src().v4()));
            live_remote_ips.insert(IpAddr::V6(rule.src().v6()));
        }
        live_remote_ips.extend(own_spokes.iter().copied());

        let mut relay_nodes = Vec::new();
        let mut relay_prefixes = Vec::new();
        let mut own_transports = BTreeSet::new();
        for relay in netmap.relays() {
            relay_nodes.push(relay.node());
            if let Ok(prefix) = plan.ula().transport_prefix(relay.node()) {
                relay_prefixes.push(prefix);
            }
            if let Ok(own_transport) = plan.ula().transport(relay.node(), netmap.me()) {
                own_transports.insert(own_transport);
            }
        }

        // Immediately drop tracked flows belonging to removed or revoked peers/spokes.
        self.flows
            .retain(|key, _| live_remote_ips.contains(&key.remote_ip));
        self.spoke_flows
            .retain(|key, _| own_spokes.contains(&key.remote_ip));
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
            own_spokes,
            gateway_to_spoke,
            visible_members,
            inband_peers,
            member_peers_v6,
            invite_peers_v6,
            relay_nodes,
            relay_prefixes,
            own_transports,
        });
    }

    /// Clears all rules, pins, and tracked flows (used on stop or revocation).
    pub fn clear(&mut self) {
        self.view = None;
        self.pinned_peers.clear();
        self.flows.clear();
        self.spoke_flows.clear();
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
    /// Fails closed when no policy is installed, enforces own-source anti-spoofing, rejects unrecognized
    /// L4 protocols (`L4Info::Other(_)`), drops traffic destined for agent infrastructure ports (8765,
    /// 8766, 8767), enforces compiled `GatewayToSpoke` rules for traffic targeting this gateway's own
    /// spokes, and records valid outbound flows in the bounded table so reply packets pass back in.
    pub fn filter_outbound(&mut self, packet: &[u8], now: Mono) -> OutboundFilterDecision {
        let Some(parsed) = parse_ip_packet(packet) else {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return OutboundFilterDecision::Drop(DropReason::Malformed);
        };

        let Some(view) = self.view.as_ref() else {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return OutboundFilterDecision::Drop(DropReason::NoPolicy);
        };

        // 1. Own-source anti-spoofing: outbound packets from utun must carry one of our own mesh IPs.
        let is_own_src = parsed.src == IpAddr::V4(view.own_v4) || parsed.src == IpAddr::V6(view.own_v6);
        if !is_own_src {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return OutboundFilterDecision::Drop(DropReason::WrongSource);
        }

        // 2. Fail closed on unrecognized L4 protocols and block local apps from agent infrastructure ports.
        let flow_key = match classify_outbound_l4(view, parsed.src, parsed.dst, parsed.l4) {
            Ok(key) => key,
            Err(reason) => {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                return OutboundFilterDecision::Drop(reason);
            }
        };

        // 3. GatewayToSpoke policy enforcement (DESIGN.md section 8.3): a spoke cannot filter, so the
        //    gateway enforces reply-stateful spoke returns first (matching `hopak-host`), then
        //    compiled GatewayToSpoke rules on unsolicited outbound traffic to each spoke.
        if view.own_spokes.contains(&parsed.dst) {
            if let Some(reply_key) = outbound_spoke_reply_key(parsed.src, parsed.dst, parsed.l4)
                && is_live_spoke_flow(&mut self.spoke_flows, &reply_key, now)
            {
                self.spoke_flows.insert(reply_key, now);
                return OutboundFilterDecision::Allow;
            }
            let allowed = view
                .gateway_to_spoke
                .get(&parsed.dst)
                .is_some_and(|ports| l4_matches_ports(parsed.l4, ports));
            if !allowed {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                return OutboundFilterDecision::Drop(DropReason::PolicyDenied);
            }
        }

        if let Some(key) = flow_key {
            self.record_flow(key, now);
        }
        OutboundFilterDecision::Allow
    }

    /// Filters an inbound decrypted packet from a mesh peer before delivering it to utun.
    ///
    /// Performs zero allocations and zero clones on the hot path by borrowing fields disjointly.
    pub fn filter_inbound(&mut self, packet: &[u8], now: Mono) -> FilterDecision {
        let Some(parsed) = parse_ip_packet(packet) else {
            return self.drop_inbound(DropReason::Malformed);
        };
        let Self {
            view: Some(view),
            pinned_peers,
            flows,
            spoke_flows,
            stats,
        } = self
        else {
            return self.drop_inbound(DropReason::NoPolicy);
        };

        // Fail closed on unrecognized L4 protocols (only TCP, UDP, ICMPv4, ICMPv6 are permitted).
        if matches!(parsed.l4, L4Info::Other(_)) {
            return drop_stat(stats, DropReason::PolicyDenied);
        }

        // 1. Pin rule precedes everything (DESIGN.md section 8.3): drop nested WireGuard from pinned peers.
        if let (IpAddr::V6(src6), IpAddr::V6(dst6), L4Info::Udp { dst_port, .. }) =
            (parsed.src, parsed.dst, parsed.l4)
            && dst_port == view.own_wg_port
            && view.own_transports.contains(&dst6)
        {
            if is_pinned_transport(pinned_peers, view, src6) {
                return drop_stat(stats, DropReason::PinnedTransport);
            }
            if view.relay_prefixes.iter().any(|prefix| prefix.contains(src6)) {
                stats.control_consumed = stats.control_consumed.saturating_add(1);
                return FilterDecision::NestedWireGuard;
            }
            return drop_stat(stats, DropReason::PolicyDenied);
        }

        // 2. Destination check: must target one of this node's two app addresses.
        let is_own_app = parsed.dst == IpAddr::V4(view.own_v4) || parsed.dst == IpAddr::V6(view.own_v6);
        if !is_own_app {
            return drop_stat(stats, DropReason::WrongDestination);
        }

        // 3. DNS responder port isolation (DESIGN.md sections 7.4 and 8.3, decision-log row 147):
        //    the local DNS responder answers the local resolver alone, so inbound TCP/UDP targeting
        //    port 53 is dropped before the stateful reply shortcut (matching `hopak-host/src/filter.rs`).
        if matches!(
            parsed.l4,
            L4Info::Tcp { dst_port, .. } | L4Info::Udp { dst_port, .. } if dst_port == dns::PORT
        ) {
            return drop_stat(stats, DropReason::InboundInfraPort);
        }

        // 4. Reply-direction stateful shortcut (DESIGN.md sections 8.1 and 8.3): ONLY replies to locally
        //    initiated outbound flows bypass policy rules; inbound-originated flows never use this.
        if let Some(reply_key) = reverse_flow_key(parsed.src, parsed.dst, parsed.l4)
            && is_live_flow(flows, stats, &reply_key, now)
        {
            flows.insert(reply_key, now);
            stats.accepted_reply = stats.accepted_reply.saturating_add(1);
            return FilterDecision::AcceptReply;
        }

        // 5. Implicit infrastructure rules (DESIGN.md sections 8.1 and 8.3).
        if let Some(decision) = check_infra_rules(view, parsed.src, parsed.l4) {
            if let FilterDecision::Drop(reason) = decision {
                return drop_stat(stats, reason);
            }
            stats.control_consumed = stats.control_consumed.saturating_add(1);
            return decision;
        }

        // 6. Implicit echo request from visible member peers (DESIGN.md section 8.1).
        if is_icmp_echo_request(parsed.l4) && view.visible_members.contains(&parsed.src) {
            stats.accepted = stats.accepted.saturating_add(1);
            return FilterDecision::Accept;
        }

        // 7. Compiled ingress rules (`hopak_policy::Compiled`).
        if let Some(ports) = view.ingress_by_ip.get(&parsed.src)
            && l4_matches_ports(parsed.l4, ports)
        {
            if view.own_spokes.contains(&parsed.src)
                && let Some(spoke_key) = inbound_spoke_flow_key(parsed.src, parsed.dst, parsed.l4)
            {
                record_bounded_flow(spoke_flows, spoke_key, now);
            }
            stats.accepted = stats.accepted.saturating_add(1);
            return FilterDecision::Accept;
        }

        drop_stat(stats, DropReason::PolicyDenied)
    }

    fn drop_inbound(&mut self, reason: DropReason) -> FilterDecision {
        drop_stat(&mut self.stats, reason)
    }

    fn record_flow(&mut self, key: FlowKey, now: Mono) {
        record_bounded_flow(&mut self.flows, key, now);
        self.stats.active_flows = self.flows.len();
    }
}

fn classify_outbound_l4(
    view: &PolicyView,
    src: IpAddr,
    dst: IpAddr,
    l4: L4Info<'_>,
) -> Result<Option<FlowKey>, DropReason> {
    match l4 {
        L4Info::Tcp {
            src_port, dst_port, ..
        } => {
            if dst_port == view.control_port || dst_port == view.sync_port || dst_port == inband::PORT {
                return Err(DropReason::OutboundInfraPort);
            }
            Ok(Some(FlowKey {
                local_ip: src,
                remote_ip: dst,
                proto: FlowProto::Tcp,
                local_port: src_port,
                remote_port: dst_port,
            }))
        }
        L4Info::Udp {
            src_port, dst_port, ..
        } => {
            if dst_port == inband::PORT
                || src_port == inband::PORT
                || dst_port == view.control_port
                || dst_port == view.sync_port
            {
                return Err(DropReason::OutboundInfraPort);
            }
            Ok(Some(FlowKey {
                local_ip: src,
                remote_ip: dst,
                proto: FlowProto::Udp,
                local_port: src_port,
                remote_port: dst_port,
            }))
        }
        L4Info::IcmpV4 { icmp_type, id, .. } => {
            if icmp_type == IcmpMessage::EchoRequest.v4_type() {
                Ok(Some(FlowKey {
                    local_ip: src,
                    remote_ip: dst,
                    proto: FlowProto::IcmpV4,
                    local_port: id,
                    remote_port: 0,
                }))
            } else {
                Ok(None)
            }
        }
        L4Info::IcmpV6 { icmp_type, id, .. } => {
            if icmp_type == IcmpMessage::EchoRequest.v6_type() {
                Ok(Some(FlowKey {
                    local_ip: src,
                    remote_ip: dst,
                    proto: FlowProto::IcmpV6,
                    local_port: id,
                    remote_port: 0,
                }))
            } else {
                Ok(None)
            }
        }
        L4Info::Other(_) => Err(DropReason::PolicyDenied),
    }
}

fn record_bounded_flow(flows: &mut BTreeMap<FlowKey, Mono>, key: FlowKey, now: Mono) {
    if let std::collections::btree_map::Entry::Occupied(mut entry) = flows.entry(key) {
        entry.insert(now);
        return;
    }
    if flows.len() >= MAX_FLOWS {
        evict_bounded_flows(flows, now);
    }
    if flows.len() < MAX_FLOWS {
        flows.insert(key, now);
    }
}

fn evict_bounded_flows(flows: &mut BTreeMap<FlowKey, Mono>, now: Mono) {
    flows.retain(|key, last_seen| now.since(*last_seen) < flow_ttl(key.proto));
    // If still at capacity after expiring stale flows, evict the single oldest entry deterministically.
    if flows.len() >= MAX_FLOWS
        && let Some(oldest_key) = flows
            .iter()
            .min_by_key(|(_, last_seen)| **last_seen)
            .map(|(k, _)| *k)
    {
        flows.remove(&oldest_key);
    }
}

fn is_live_spoke_flow(spoke_flows: &mut BTreeMap<FlowKey, Mono>, key: &FlowKey, now: Mono) -> bool {
    let Some(&last_seen) = spoke_flows.get(key) else {
        return false;
    };
    if now.since(last_seen) < flow_ttl(key.proto) {
        true
    } else {
        spoke_flows.remove(key);
        false
    }
}

fn inbound_spoke_flow_key(src: IpAddr, dst: IpAddr, l4: L4Info<'_>) -> Option<FlowKey> {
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
        L4Info::IcmpV4 { icmp_type, id, .. } if icmp_type == IcmpMessage::EchoRequest.v4_type() => {
            Some(FlowKey {
                local_ip: dst,
                remote_ip: src,
                proto: FlowProto::IcmpV4,
                local_port: id,
                remote_port: 0,
            })
        }
        L4Info::IcmpV6 { icmp_type, id, .. } if icmp_type == IcmpMessage::EchoRequest.v6_type() => {
            Some(FlowKey {
                local_ip: dst,
                remote_ip: src,
                proto: FlowProto::IcmpV6,
                local_port: id,
                remote_port: 0,
            })
        }
        L4Info::IcmpV4 { .. } | L4Info::IcmpV6 { .. } | L4Info::Other(_) => None,
    }
}

fn outbound_spoke_reply_key(src: IpAddr, dst: IpAddr, l4: L4Info<'_>) -> Option<FlowKey> {
    match l4 {
        L4Info::Tcp {
            src_port, dst_port, ..
        } => Some(FlowKey {
            local_ip: src,
            remote_ip: dst,
            proto: FlowProto::Tcp,
            local_port: src_port,
            remote_port: dst_port,
        }),
        L4Info::Udp {
            src_port, dst_port, ..
        } => Some(FlowKey {
            local_ip: src,
            remote_ip: dst,
            proto: FlowProto::Udp,
            local_port: src_port,
            remote_port: dst_port,
        }),
        L4Info::IcmpV4 { icmp_type, id, .. } if icmp_type == ICMPV4_ECHO_REPLY => Some(FlowKey {
            local_ip: src,
            remote_ip: dst,
            proto: FlowProto::IcmpV4,
            local_port: id,
            remote_port: 0,
        }),
        L4Info::IcmpV6 { icmp_type, id, .. } if icmp_type == ICMPV6_ECHO_REPLY => Some(FlowKey {
            local_ip: src,
            remote_ip: dst,
            proto: FlowProto::IcmpV6,
            local_port: id,
            remote_port: 0,
        }),
        L4Info::IcmpV4 { .. } | L4Info::IcmpV6 { .. } | L4Info::Other(_) => None,
    }
}

fn drop_stat(stats: &mut FilterStats, reason: DropReason) -> FilterDecision {
    stats.dropped = stats.dropped.saturating_add(1);
    FilterDecision::Drop(reason)
}

fn is_pinned_transport(pinned_peers: &BTreeSet<NodeId>, view: &PolicyView, src6: Ipv6Addr) -> bool {
    pinned_peers.iter().any(|&peer| {
        view.relay_nodes
            .iter()
            .any(|&relay| view.plan.ula().transport(relay, peer) == Ok(src6))
    })
}

fn is_live_flow(
    flows: &mut BTreeMap<FlowKey, Mono>,
    stats: &mut FilterStats,
    key: &FlowKey,
    now: Mono,
) -> bool {
    let Some(&last_seen) = flows.get(key) else {
        return false;
    };
    if now.since(last_seen) < flow_ttl(key.proto) {
        true
    } else {
        flows.remove(key);
        stats.active_flows = flows.len();
        false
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
        L4Info::IcmpV4 { .. } | L4Info::IcmpV6 { .. } | L4Info::Other(_) => None,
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
        L4Info::Tcp { .. }
        | L4Info::Udp { .. }
        | L4Info::IcmpV4 { .. }
        | L4Info::IcmpV6 { .. }
        | L4Info::Other(_) => Some(FilterDecision::Drop(DropReason::InboundInfraPort)),
    }
}

const fn is_icmp_echo_request(l4: L4Info<'_>) -> bool {
    match l4 {
        L4Info::IcmpV4 { icmp_type, .. } => icmp_type == IcmpMessage::EchoRequest.v4_type(),
        L4Info::IcmpV6 { icmp_type, .. } => icmp_type == IcmpMessage::EchoRequest.v6_type(),
        L4Info::Tcp { .. } | L4Info::Udp { .. } | L4Info::Other(_) => false,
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

#[cfg(test)]
mod tests {
    use super::*;
    use hopak_core::NetmapBuilder;
    use hopak_proto::signed::encode_payload;
    use hopak_proto::{MeshId, NodeRecord, Roster, WallTime, wire};
    use hopak_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, Psk, TrustState, WgSecretKey};

    const T0: u64 = 1_800_000_000;

    fn sign_test_record(
        mesh: MeshId,
        node_id: u32,
        id: &IdentitySecretKey,
        wg: &WgSecretKey,
    ) -> hopak_trust::Signed<NodeRecord> {
        let rec = wire::NodeRecord {
            mesh_id: mesh.into(),
            node_id,
            seq: 1,
            wg_pub: wg.public_key().into(),
            wg_port: 51_821,
            cap: 1,
            issued_at: T0,
            not_after: T0 + 86_400,
            ..Default::default()
        };
        id.sign(&NodeRecord::from_payload(encode_payload(&rec).expect("encode rec")).expect("rec"))
    }

    fn gateway_netmap(policy_toml: &str) -> (Netmap, AddressPlan, NodeId, NodeId, NodeId) {
        let mesh = MeshId::from_bytes([0x31; 32]);
        let authority = AuthoritySecretKey::from_bytes(&[0xA1; 32]);
        let gw_id = IdentitySecretKey::from_bytes(&[0xB1; 32]);
        let peer_id = IdentitySecretKey::from_bytes(&[0xB2; 32]);
        let gw_wg = WgSecretKey::from_bytes(&[0xC1; 32]);
        let peer_wg = WgSecretKey::from_bytes(&[0xC2; 32]);
        let spoke_wg = WgSecretKey::from_bytes(&[0xC3; 32]);
        let spoke_psk = Psk::from_bytes(&[0xD3; 32]);

        let gw = NodeId::new(1).expect("node 1");
        let peer = NodeId::new(2).expect("node 2");
        let spoke = NodeId::new(10).expect("node 10");

        let roster_wire = wire::Roster {
            format: 1,
            mesh_id: mesh.into(),
            serial: 1,
            issued_at: T0,
            authorities: vec![authority.public_key().to_wire()],
            params: Some(wire::Params {
                mesh4: "100.80.7.0/24".to_owned(),
                mtu: 1280,
                dns_suffix: "mesh.internal".to_owned(),
                min_cap: 1,
                freshness_mode: 1,
                freshness_ttl_s: 14 * 24 * 3600,
                freshness_quorum: 1,
                pq_mode: 0,
                control_port: 8765,
                sync_port: 8767,
            }),
            members: vec![
                wire::Member {
                    node_id: 1,
                    name: "gw".to_owned(),
                    identity_pub: gw_id.public_key().to_wire(),
                    roles: Roles::ALL.bits(),
                    tags: vec!["gw".to_owned()],
                    static_endpoints: vec!["192.0.2.1:51821".to_owned()],
                    ..Default::default()
                },
                wire::Member {
                    node_id: 2,
                    name: "peer".to_owned(),
                    identity_pub: peer_id.public_key().to_wire(),
                    roles: Roles::NONE.bits(),
                    tags: vec!["peer".to_owned()],
                    ..Default::default()
                },
            ],
            spokes: vec![wire::Spoke {
                node_id: 10,
                name: "phone".to_owned(),
                gateway: 1,
                wg_pub: spoke_wg.public_key().into(),
                psk_commit: spoke_psk.commit(mesh, spoke).into(),
                not_after: T0 + 86_400,
                renewals: 0,
                tags: vec!["spoke".to_owned()],
                exit: false,
                quic_spki_commit: Vec::new(),
            }],
            policy_toml: policy_toml.to_owned(),
            ..Default::default()
        };
        let roster =
            Roster::from_payload(encode_payload(&roster_wire).expect("encode roster")).expect("valid roster");
        let signed_roster = authority.sign(&roster);

        let mut trust = TrustState::new(
            mesh,
            Anchor::AuthorityKey {
                key: authority.public_key(),
            },
        );
        trust.apply_roster(signed_roster).expect("apply roster");
        trust
            .apply_record(sign_test_record(mesh, 1, &gw_id, &gw_wg))
            .expect("apply gw");
        trust
            .apply_record(sign_test_record(mesh, 2, &peer_id, &peer_wg))
            .expect("apply peer");

        let mut psks = BTreeMap::new();
        psks.insert(spoke, spoke_psk);
        let mut builder = NetmapBuilder::new(gw);
        let (netmap, _) = builder
            .build(&trust, &psks, WallTime::from(T0 + 10))
            .expect("netmap");
        let plan = netmap.address_plan();
        (netmap, plan, gw, peer, spoke)
    }

    fn v4_tcp(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, frag_flags_hi: u8) -> Vec<u8> {
        let mut pkt = vec![0_u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40_u16.to_be_bytes());
        pkt[6] = frag_flags_hi;
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x02;
        pkt
    }

    fn v4_other(src: Ipv4Addr, dst: Ipv4Addr, proto: u8) -> Vec<u8> {
        let mut pkt = vec![0_u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28_u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt
    }

    fn v6_with_dest_opt_tcp(src: Ipv6Addr, sport: u16, dst: Ipv6Addr, dport: u16) -> Vec<u8> {
        let mut body = vec![6_u8, 0, 0, 0, 0, 0, 0, 0]; // DestOpts(60) -> TCP(6), 8 bytes
        let mut tcp = [0_u8; 20];
        tcp[0..2].copy_from_slice(&sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x02;
        body.extend_from_slice(&tcp);

        let mut pkt = vec![0_u8; 40];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&u16::try_from(body.len()).expect("len").to_be_bytes());
        pkt[6] = 60; // Destination Options
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt.extend_from_slice(&body);
        pkt
    }

    #[test]
    fn outbound_blocks_ext_header_infra_bypass_fragments_other_proto_and_spoofed_src() {
        let policy = r#"
version = 1

[[allow]]
src = ["gw"]
dst = ["phone"]
ports = ["tcp/443"]
"#;
        let (netmap, plan, gw, peer, spoke) = gateway_netmap(policy);
        let (gw_v4, gw_v6) = plan.app(gw).expect("gw");
        let (peer_v4, peer_v6) = plan.app(peer).expect("peer");
        let (spoke_v4, _spoke_v6) = plan.app(spoke).expect("spoke");

        let mut filter = PacketFilter::new();
        let t = Mono::ZERO;

        // Without policy, outbound fails closed.
        assert_eq!(
            filter.filter_outbound(&v4_tcp(gw_v4, 40000, peer_v4, 443, 0), t),
            OutboundFilterDecision::Drop(DropReason::NoPolicy)
        );

        filter.apply_netmap(&netmap, 8765, 8767, 51_821);

        // IPv6 Destination Options -> TCP 8765 must NOT bypass OutboundInfraPort.
        let ext_bypass = v6_with_dest_opt_tcp(gw_v6, 40001, peer_v6, 8765);
        assert_eq!(
            filter.filter_outbound(&ext_bypass, t),
            OutboundFilterDecision::Drop(DropReason::OutboundInfraPort)
        );

        // IPv4 initial fragment (MF=1, offset=0) is rejected both outbound and inbound.
        assert_eq!(
            filter.filter_outbound(&v4_tcp(gw_v4, 40002, peer_v4, 443, 0x20), t),
            OutboundFilterDecision::Drop(DropReason::Malformed)
        );
        assert_eq!(
            filter.filter_inbound(&v4_tcp(peer_v4, 40002, gw_v4, 443, 0x20), t),
            FilterDecision::Drop(DropReason::Malformed)
        );

        // Unrecognized L4 protocol (GRE = 47) fails closed in BOTH outbound and inbound.
        assert_eq!(
            filter.filter_outbound(&v4_other(gw_v4, peer_v4, 47), t),
            OutboundFilterDecision::Drop(DropReason::PolicyDenied)
        );
        assert_eq!(
            filter.filter_inbound(&v4_other(peer_v4, gw_v4, 47), t),
            FilterDecision::Drop(DropReason::PolicyDenied)
        );

        // Outbound anti-spoofing: source IP != own_v4/own_v6 is dropped.
        assert_eq!(
            filter.filter_outbound(&v4_tcp(peer_v4, 40003, spoke_v4, 443, 0), t),
            OutboundFilterDecision::Drop(DropReason::WrongSource)
        );

        // GatewayToSpoke rules enforced on outbound traffic to own spokes.
        assert_eq!(
            filter.filter_outbound(&v4_tcp(gw_v4, 40004, spoke_v4, 443, 0), t),
            OutboundFilterDecision::Allow
        );
        assert_eq!(
            filter.filter_outbound(&v4_tcp(gw_v4, 40005, spoke_v4, 22, 0), t),
            OutboundFilterDecision::Drop(DropReason::PolicyDenied)
        );
    }

    #[test]
    fn gateway_allows_outbound_reply_to_spoke_initiated_flow_while_denying_unsolicited() {
        // Policy allows spoke -> gw on tcp/443 ONLY; no GatewayToSpoke rule exists.
        let policy = r#"
version = 1

[[allow]]
src = ["phone"]
dst = ["gw"]
ports = ["tcp/443"]
"#;
        let (netmap, plan, gw, _peer, spoke) = gateway_netmap(policy);
        let (gw_v4, _) = plan.app(gw).expect("gw");
        let (spoke_v4, _) = plan.app(spoke).expect("spoke");

        let mut filter = PacketFilter::new();
        filter.apply_netmap(&netmap, 8765, 8767, 51_821);
        let t = Mono::ZERO;

        // Before the spoke initiates, unsolicited gw -> spoke on ephemeral port 51000 is denied.
        assert_eq!(
            filter.filter_outbound(&v4_tcp(gw_v4, 443, spoke_v4, 51000, 0), t),
            OutboundFilterDecision::Drop(DropReason::PolicyDenied)
        );

        // Spoke initiates phone:51000 -> gw:443 -> accepted by compiled ingress rule.
        assert_eq!(
            filter.filter_inbound(&v4_tcp(spoke_v4, 51000, gw_v4, 443, 0), t),
            FilterDecision::Accept
        );

        // Gateway reply gw:443 -> phone:51000 is now allowed via spoke reply tracking.
        assert_eq!(
            filter.filter_outbound(&v4_tcp(gw_v4, 443, spoke_v4, 51000, 0), t),
            OutboundFilterDecision::Allow
        );

        // Unsolicited gw -> phone on any other port (e.g. tcp/22 or tcp/51001) stays denied.
        assert_eq!(
            filter.filter_outbound(&v4_tcp(gw_v4, 40000, spoke_v4, 22, 0), t),
            OutboundFilterDecision::Drop(DropReason::PolicyDenied)
        );
        assert_eq!(
            filter.filter_outbound(&v4_tcp(gw_v4, 443, spoke_v4, 51001, 0), t),
            OutboundFilterDecision::Drop(DropReason::PolicyDenied)
        );

        // Reply tracking must NOT promote the spoke flow into `flows`, so narrowing ingress
        // stops subsequent spoke packets immediately (DESIGN.md section 8.1).
        let (narrow_netmap, _, _, _, _) = gateway_netmap("version = 1\n");
        filter.apply_netmap(&narrow_netmap, 8765, 8767, 51_821);
        assert_eq!(
            filter.filter_inbound(&v4_tcp(spoke_v4, 51000, gw_v4, 443, 0), t),
            FilterDecision::Drop(DropReason::PolicyDenied)
        );
    }

    #[test]
    fn inbound_dns_port_53_is_dropped_before_stateful_reply_shortcut() {
        use crate::packet::build_udp_ip_packet;

        let (netmap, plan, gw, peer, _spoke) = gateway_netmap("version = 1\n");
        let (gw_v4, gw_v6) = plan.app(gw).expect("gw");
        let (peer_v4, peer_v6) = plan.app(peer).expect("peer");

        let mut filter = PacketFilter::new();
        filter.apply_netmap(&netmap, 8765, 8767, 51_821);
        let t = Mono::ZERO;

        // 1. Outbound TCP and UDP flows originating from local port 53 to remote port 54000 are
        //    recorded in `flows`.
        assert_eq!(
            filter.filter_outbound(&v4_tcp(gw_v4, 53, peer_v4, 54_000, 0), t),
            OutboundFilterDecision::Allow
        );
        let out_udp_v4 = build_udp_ip_packet(IpAddr::V4(gw_v4), 53, IpAddr::V4(peer_v4), 54_000, b"probe")
            .expect("out v4 udp");
        assert_eq!(
            filter.filter_outbound(&out_udp_v4, t),
            OutboundFilterDecision::Allow
        );
        let out_udp_v6 = build_udp_ip_packet(IpAddr::V6(gw_v6), 53, IpAddr::V6(peer_v6), 54_000, b"probe6")
            .expect("out v6 udp");
        assert_eq!(
            filter.filter_outbound(&out_udp_v6, t),
            OutboundFilterDecision::Allow
        );
        assert_eq!(filter.stats().active_flows, 3);

        // 2. Inbound packets matching those reverse 5-tuples (`peer:54000 -> gw:53`) MUST still be
        //    dropped as `InboundInfraPort` before the stateful reply shortcut runs.
        assert_eq!(
            filter.filter_inbound(&v4_tcp(peer_v4, 54_000, gw_v4, 53, 0), t),
            FilterDecision::Drop(DropReason::InboundInfraPort)
        );
        let in_udp_v4 = build_udp_ip_packet(IpAddr::V4(peer_v4), 54_000, IpAddr::V4(gw_v4), 53, b"reply")
            .expect("in v4 udp");
        assert_eq!(
            filter.filter_inbound(&in_udp_v4, t),
            FilterDecision::Drop(DropReason::InboundInfraPort)
        );
        let in_udp_v6 = build_udp_ip_packet(IpAddr::V6(peer_v6), 54_000, IpAddr::V6(gw_v6), 53, b"reply6")
            .expect("in v6 udp");
        assert_eq!(
            filter.filter_inbound(&in_udp_v6, t),
            FilterDecision::Drop(DropReason::InboundInfraPort)
        );
        assert_eq!(filter.stats().accepted_reply, 0);
    }
}
