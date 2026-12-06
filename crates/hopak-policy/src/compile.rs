//! Compilation: from the policy of a roster to what one node enforces (DESIGN.md sections 8.2 and 8.3).
//!
//! Everything here is assembled from the two questions that `resolve` answers: what one end may send to
//! another, and whether any rule connects two ends.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use hopak_proto::{NodeId, Roles, Roster};

use crate::error::{PolicyError, WithoutRulesError};
use crate::ports::Ports;
use crate::resolve::{Bound, Who};

/// Compiles the policy of a roster for one node (DESIGN.md section 8.2).
///
/// A pure function of the roster: every node that holds the same roster computes the same value for the
/// same `me`, on every run. The caller passes a roster whose signature it has verified; nothing here can
/// tell (DESIGN.md section 12.1).
///
/// The clock is no input. A spoke past its `not_after` is compiled like any other: the netmap builder,
/// which is given the wall clock, drops lapsed spokes and takes them out of this value with
/// [`Compiled::without`].
///
/// # Errors
///
/// [`PolicyError::TooLong`], [`PolicyError::Syntax`] and [`PolicyError::Invalid`] for a policy text that
/// cannot be used, which is the same verdict for every `me`; [`PolicyError::NotAMember`] if `me` is no
/// member of the roster.
///
/// A fault of the text alone comes first, in the order [`Policy::parse`](crate::Policy::parse) gives. Of
/// several names that the roster does not hold, the first is named: the rules in the order of the text, in
/// each rule `src` before `dst`, and then the tests, in each its `src`, its `allow` and its `deny`.
pub fn compile(roster: &Roster, me: NodeId) -> Result<Compiled, PolicyError> {
    let bound = Bound::new(roster)?;
    assemble(roster, &bound, me)
}

/// The value for one node of a policy whose names are resolved.
fn assemble(roster: &Roster, bound: &Bound<'_>, me: NodeId) -> Result<Compiled, PolicyError> {
    let own = bound
        .end(me)
        .filter(|who| !who.is_spoke())
        .ok_or(PolicyError::NotAMember { node: me })?;
    Ok(Compiled {
        me,
        visible: visible(roster, bound, own),
        ingress: ingress(bound, own)?,
        forward: forward(bound, own)?,
        relay_pairs: relay_pairs(roster, bound, own)?,
    })
}

/// One end of a flow: a node or a spoke, with its two app addresses (DESIGN.md section 7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Party {
    node: NodeId,
    gateway: Option<NodeId>,
    v4: Ipv4Addr,
    v6: Ipv6Addr,
}

impl Party {
    pub(crate) fn new(node: NodeId, gateway: Option<NodeId>, v4: Ipv4Addr, v6: Ipv6Addr) -> Self {
        Self {
            node,
            gateway,
            v4,
            v6,
        }
    }

    /// The node id of the member or the spoke.
    #[inline]
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The gateway a spoke is bound to, or `None` for a node. A spoke's packets enter the mesh through this
    /// member: on the gateway they arrive on `hpk-gw0`, on every other node on `hpk0` from the gateway.
    #[inline]
    pub fn gateway(&self) -> Option<NodeId> {
        self.gateway
    }

    /// Whether this is a spoke.
    #[inline]
    pub fn is_spoke(&self) -> bool {
        self.gateway.is_some()
    }

    /// The app IPv4 address.
    #[inline]
    pub fn v4(&self) -> Ipv4Addr {
        self.v4
    }

    /// The app IPv6 address.
    #[inline]
    pub fn v6(&self) -> Ipv6Addr {
        self.v6
    }
}

/// One rule of a node's destination filter: `src` may reach this node on `ports`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressRule {
    src: Party,
    ports: Ports,
}

impl IngressRule {
    /// The source: a node, or a spoke of any gateway.
    #[inline]
    pub fn src(&self) -> Party {
        self.src
    }

    /// What the source may reach on this node. Never empty.
    #[inline]
    pub fn ports(&self) -> &Ports {
        &self.ports
    }
}

/// Which way a flow of a gateway's spoke passes the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ForwardDirection {
    /// From one of this gateway's spokes to a node, or to a spoke of another gateway: in on `hpk-gw0`, out
    /// on `hpk0`.
    SpokeToMesh,
    /// From a node, or from a spoke of another gateway, to one of this gateway's spokes: in on `hpk0`, out
    /// on `hpk-gw0`.
    MeshToSpoke,
    /// Between two of this gateway's spokes: in and out on `hpk-gw0`.
    SpokeToSpoke,
    /// From this gateway itself to one of its spokes. The packet is not forwarded: it leaves on `hpk-gw0`
    /// from the gateway's own address. It is listed because the spoke cannot filter and the gateway is the
    /// only place that can.
    GatewayToSpoke,
}

/// One rule a gateway enforces for a spoke of its own, which cannot filter (DESIGN.md section 8.3): `src`
/// may reach `dst` on `ports`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardRule {
    direction: ForwardDirection,
    src: Party,
    dst: Party,
    ports: Ports,
}

impl ForwardRule {
    /// Which way the flow passes the gateway.
    #[inline]
    pub fn direction(&self) -> ForwardDirection {
        self.direction
    }

    /// The source.
    #[inline]
    pub fn src(&self) -> Party {
        self.src
    }

    /// The destination.
    #[inline]
    pub fn dst(&self) -> Party {
        self.dst
    }

    /// What the source may reach on the destination. Never empty.
    #[inline]
    pub fn ports(&self) -> &Ports {
        &self.ports
    }
}

/// Two nodes whose session a relay may carry, with their transport addresses in the relay's prefix
/// (DESIGN.md sections 6.7 and 7.1). The relay forwards WireGuard datagrams between the two addresses, in
/// both directions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelayPair {
    nodes: (NodeId, NodeId),
    transports: (Ipv6Addr, Ipv6Addr),
}

impl RelayPair {
    /// The two nodes, the lower node id first.
    #[inline]
    pub fn nodes(&self) -> (NodeId, NodeId) {
        self.nodes
    }

    /// The transport addresses of the two nodes in the relay's prefix, in the order of [`Self::nodes`].
    #[inline]
    pub fn transports(&self) -> (Ipv6Addr, Ipv6Addr) {
        self.transports
    }
}

/// What one node enforces under the policy of a roster: the result of [`compile`].
///
/// | Part | Enforced where | Holds |
/// |---|---|---|
/// | [`visible`](Self::visible) | the peer set | the nodes that get a peer entry on this node |
/// | [`ingress`](Self::ingress) | the destination filter | who may reach this node, and on what |
/// | [`forward`](Self::forward) | a gateway's forward chain | every flow of this gateway's spokes |
/// | [`relay_pairs`](Self::relay_pairs) | a relay's forward rule | the pairs it may forward between |
///
/// Every list is in the order of its node ids and holds each source, or each pair, once, so the value is
/// the same on every node and every run and can be compared or written into a filter text as it is.
///
/// The implicit infrastructure rules of DESIGN.md section 8.1 (the in-band port, the sync and control
/// ports, nested WireGuard, echo requests from visible peers) are not in the value. The filter generator
/// adds them from the roster, ahead of these rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    me: NodeId,
    visible: BTreeSet<NodeId>,
    ingress: Vec<IngressRule>,
    forward: Vec<ForwardRule>,
    relay_pairs: Vec<RelayPair>,
}

impl Compiled {
    /// What a node enforces under a roster whose policy cannot be used: the text without a rule (DESIGN.md
    /// section 8.2).
    ///
    /// The value is that of the text `version = 1`, whatever the roster's text says, which is not read: no
    /// flow is allowed, so `ingress` and `forward` are empty; the peers are the members that need no flow,
    /// the relays, the coordinator host and the gateways, or every member for a node with one of those
    /// roles ([`peers_with_everyone`]); and a relay keeps the pairs of nodes that are peers of each other
    /// under those rules, so that it still carries the sessions with the relays, the coordinator host and
    /// the gateways. The implicit infrastructure rules of section 8.1 are not in this value, as they are in
    /// none, and they hold: the roster that repairs the text arrives by the usual ways.
    ///
    /// # Errors
    ///
    /// [`WithoutRulesError::NotAMember`] if `me` is no member of the roster, and
    /// [`WithoutRulesError::Address`] for an entry the address plan has no address for, which a roster that
    /// `Roster::from_payload` accepted never has. A text that cannot be used is no error here.
    pub fn without_rules(roster: &Roster, me: NodeId) -> Result<Self, WithoutRulesError> {
        let bound = Bound::without_rules(roster)?;
        let own = bound
            .end(me)
            .filter(|who| !who.is_spoke())
            .ok_or(WithoutRulesError::NotAMember { node: me })?;
        Ok(Self {
            me,
            visible: visible(roster, &bound, own),
            ingress: Vec::new(),
            forward: Vec::new(),
            relay_pairs: relay_pairs(roster, &bound, own)?,
        })
    }

    /// The node this was compiled for.
    #[inline]
    pub fn me(&self) -> NodeId {
        self.me
    }

    /// The nodes that get a peer entry on this node (DESIGN.md section 8.3): those with an allowed flow to
    /// or from this node, and every relay, gateway and the coordinator host. A node with one of those roles
    /// sees every node in turn, so the relation is symmetric: A is visible to B exactly when B is visible to
    /// A.
    ///
    /// Spokes are never in the set. A spoke is a peer of its gateway alone, on `hpk-gw0`, by its roster
    /// entry and whatever the policy says.
    #[inline]
    pub fn visible(&self) -> &BTreeSet<NodeId> {
        &self.visible
    }

    /// The destination filter of this node: one rule per source that may reach it, in the order of the
    /// sources' node ids. Anything else is denied.
    #[inline]
    pub fn ingress(&self) -> &[IngressRule] {
        &self.ingress
    }

    /// The flows of this gateway's spokes, in the order of source and destination node id; empty on a node
    /// without spokes. A flow between a spoke and its own gateway's address is not here: the spoke as a
    /// source is in [`Self::ingress`], and the gateway as a source is the
    /// [`GatewayToSpoke`](ForwardDirection::GatewayToSpoke) direction.
    #[inline]
    pub fn forward(&self) -> &[ForwardRule] {
        &self.forward
    }

    /// The pairs of nodes this relay may forward between: every two nodes that are visible to each other,
    /// in the order of their node ids. Empty on a node without the relay role. Under a policy that connects
    /// every node the list grows with the square of their number.
    #[inline]
    pub fn relay_pairs(&self) -> &[RelayPair] {
        &self.relay_pairs
    }

    /// The same value without every entry that names one of `gone`, as a source, a destination, a visible
    /// peer or one of a relayed pair.
    ///
    /// Whether a spoke or a record has lapsed is not judged in this crate, which is given no clock. The
    /// netmap builder decides that with its wall clock (DESIGN.md section 8.2) and removes the lapsed here.
    #[must_use]
    pub fn without(mut self, gone: &BTreeSet<NodeId>) -> Self {
        self.visible.retain(|node| !gone.contains(node));
        self.ingress.retain(|rule| !gone.contains(&rule.src.node));
        self.forward
            .retain(|rule| !gone.contains(&rule.src.node) && !gone.contains(&rule.dst.node));
        self.relay_pairs
            .retain(|pair| !gone.contains(&pair.nodes.0) && !gone.contains(&pair.nodes.1));
        self
    }
}

// A compiled policy travels inside a netmap, which is shared between the tasks of a process.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<Compiled>();
};

/// Whether a member with these roles is a peer of every node, and holds every node as a peer in turn,
/// whatever the policy says: a relay, the coordinator host or a gateway (DESIGN.md section 8.3, point 1).
///
/// [`compile`] applies the rule, and [`Compiled::visible`] is where a node reads its result. The rule
/// itself is public for the one caller that has no compiled value to read: the netmap builder under a
/// policy that cannot be used, which keeps exactly the peers that need no allowed flow (section 8.2). It
/// stands here, and nowhere else, so that a role added to it changes both at once.
///
/// ```
/// use hopak_policy::peers_with_everyone;
/// use hopak_proto::Roles;
///
/// assert!(peers_with_everyone(Roles::RELAY) && peers_with_everyone(Roles::ALL));
/// // A witness signs statements; it forwards nothing and serves nobody.
/// assert!(!peers_with_everyone(Roles::WITNESS) && !peers_with_everyone(Roles::NONE));
/// ```
pub fn peers_with_everyone(roles: Roles) -> bool {
    [Roles::RELAY, Roles::COORDINATOR, Roles::GATEWAY]
        .into_iter()
        .any(|role| roles.contains(role))
}

/// Whether `a` and `b` have an owner-signed member-exit relationship (`allowed_exits`, DESIGN.md §5.10).
fn exit_pair(roster: &Roster, a: NodeId, b: NodeId) -> bool {
    roster.member(a).is_some_and(|m| m.allowed_exits().contains(&b))
        || roster.member(b).is_some_and(|m| m.allowed_exits().contains(&a))
}

/// Whether two members hold each other as peers (DESIGN.md section 8.3). The rule is symmetric: a peer
/// entry on one side alone is a session that never comes up.
fn sees(roster: &Roster, bound: &Bound<'_>, a: &Who<'_>, b: &Who<'_>) -> bool {
    a.node() != b.node()
        && (a.is_always_visible()
            || b.is_always_visible()
            || exit_pair(roster, a.node(), b.node())
            || bound.connects(a, b))
}

fn visible(roster: &Roster, bound: &Bound<'_>, own: &Who<'_>) -> BTreeSet<NodeId> {
    bound
        .members()
        .filter(|other| sees(roster, bound, own, other))
        .map(Who::node)
        .collect()
}

fn ingress(bound: &Bound<'_>, own: &Who<'_>) -> Result<Vec<IngressRule>, PolicyError> {
    let mut rules = Vec::new();
    for src in bound.ends() {
        let ports = bound.ports(src, own)?;
        if !ports.is_empty() {
            rules.push(IngressRule {
                src: src.party,
                ports,
            });
        }
    }
    Ok(rules)
}

fn forward(bound: &Bound<'_>, own: &Who<'_>) -> Result<Vec<ForwardRule>, PolicyError> {
    let me = Some(own.node());
    let is_mine = |who: &Who<'_>| who.party.gateway() == me;
    let mut rules = Vec::new();
    for spoke in bound.ends().iter().filter(|who| is_mine(who)) {
        for other in bound.ends() {
            // From the spoke. What it sends to the gateway's own address is ingress, not forwarding.
            if other.node() != own.node() {
                let direction = if is_mine(other) {
                    ForwardDirection::SpokeToSpoke
                } else {
                    ForwardDirection::SpokeToMesh
                };
                let ports = bound.ports(spoke, other)?;
                if !ports.is_empty() {
                    rules.push(ForwardRule {
                        direction,
                        src: spoke.party,
                        dst: other.party,
                        ports,
                    });
                }
            }
            // To the spoke. A flow from another spoke of this gateway was listed above, from its source.
            if !is_mine(other) {
                let direction = if other.node() == own.node() {
                    ForwardDirection::GatewayToSpoke
                } else {
                    ForwardDirection::MeshToSpoke
                };
                let ports = bound.ports(other, spoke)?;
                if !ports.is_empty() {
                    rules.push(ForwardRule {
                        direction,
                        src: other.party,
                        dst: spoke.party,
                        ports,
                    });
                }
            }
        }
    }
    rules.sort_unstable_by_key(|rule| (rule.src.node, rule.dst.node));
    Ok(rules)
}

fn relay_pairs(
    roster: &Roster,
    bound: &Bound<'_>,
    own: &Who<'_>,
) -> Result<Vec<RelayPair>, WithoutRulesError> {
    if !own.roles.contains(Roles::RELAY) {
        return Ok(Vec::new());
    }
    let ula = roster.address_plan().ula();
    let relay = own.node();
    let others: Vec<&Who<'_>> = bound.members().filter(|who| who.node() != relay).collect();
    let mut pairs = Vec::new();
    // The members are in the order of their node ids, so `a` is the lower of each pair.
    for (position, a) in others.iter().enumerate() {
        for b in others.iter().skip(position + 1) {
            if sees(roster, bound, a, b) {
                pairs.push(RelayPair {
                    nodes: (a.node(), b.node()),
                    transports: (ula.transport(relay, a.node())?, ula.transport(relay, b.node())?),
                });
            }
        }
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use hopak_proto::signed::encode_payload;
    use hopak_proto::wire;

    use super::*;
    use crate::{Policy, Reachability, check, cost};

    /// Members and spokes of the roster at the size limit: node 1 is relay, gateway and coordinator host,
    /// and every spoke is bound to it.
    const MEMBERS: u16 = 900;
    const SPOKES: u16 = 100;

    /// The first rule of both texts at the size limit: `src` and `dst` as given, with a list of 2 000
    /// separate UDP ports.
    fn long_list(src: &str, dst: &str) -> String {
        let mut text = format!("version = 1\n[[allow]]\nsrc = [\"{src}\"]\ndst = [\"{dst}\"]\nports = [");
        for port in (1..=2000_u16).map(|step| 2 * step) {
            write!(text, "\"udp/{port}\",").expect("a string grows");
        }
        text.push_str("]\n");
        text
    }

    /// Adds a rule of one name for each member from the second to the last but one, until the text is
    /// 72 KiB long.
    fn named_rules(mut text: String, dst: impl Fn(u16) -> String) -> String {
        for id in 2..MEMBERS {
            let rule = format!(
                "[[allow]]\nsrc=[\"n{id}\"]\ndst=[\"{}\"]\nports=[\"tcp/{id}\"]\n",
                dst(id)
            );
            if text.len() + rule.len() > 72 * 1024 {
                break;
            }
            text.push_str(&rule);
        }
        text
    }

    /// A roster near the size limit of 128 KiB, the shape ISSUES #12 measured: 900 members and 100 spokes
    /// with a policy text of 72 KiB.
    fn roster_at_the_limit(text: String) -> Roster {
        let key = |fill: u8, id: u16| [vec![fill; 30], id.to_be_bytes().to_vec()].concat();
        let message = wire::Roster {
            format: 1,
            mesh_id: vec![0x07; 32],
            serial: 1,
            authorities: vec![[vec![1], key(0xA1, 0)].concat()],
            params: Some(wire::Params {
                mesh4: "100.80.4.0/22".into(),
                mtu: 1280,
                dns_suffix: "mesh.internal".into(),
                min_cap: 1,
                freshness_mode: 1,
                freshness_ttl_s: 1_209_600,
                freshness_quorum: 1,
                pq_mode: 0,
                control_port: 8765,
                sync_port: 8767,
            }),
            members: (1..=MEMBERS)
                .map(|id| wire::Member {
                    node_id: u32::from(id),
                    name: format!("n{id}"),
                    identity_pub: [vec![1], key(0xB0, id)].concat(),
                    roles: if id == 1 { Roles::ALL.bits() } else { 0 },
                    ..Default::default()
                })
                .collect(),
            spokes: (MEMBERS + 1..=MEMBERS + SPOKES)
                .map(|id| wire::Spoke {
                    node_id: u32::from(id),
                    name: format!("s{id}"),
                    wg_pub: key(0xC0, id),
                    gateway: 1,
                    tags: Vec::new(),
                    psk_commit: key(0xD0, id),
                    not_after: 0,
                    renewals: 0,
                    exit: false,
                    quic_spki_commit: Vec::new(),
                })
                .collect(),
            policy_toml: text,
            ..Default::default()
        };
        let payload = encode_payload(&message).expect("the roster encodes");
        assert!(payload.len() > 100 * 1024, "{}", payload.len());
        let roster = Roster::from_payload(payload).expect("the roster is valid");
        let rules = Policy::parse(roster.policy_toml())
            .expect("the text parses")
            .rules()
            .len();
        assert!(rules > 800, "{rules}");
        roster
    }

    fn node(id: u16) -> NodeId {
        NodeId::try_from(u32::from(id)).expect("a node id")
    }

    // The tests may read no clock, so these guards count steps (`cost`): every selector asked about an end,
    // every word of two rule sets compared, every port range put in order or cut. Each bound leaves about
    // four times the room the code took on 2026-11-28 and stays far below what the work was before ISSUES
    // #12 was taken up: every rule asked about every pair, and every port set built and cut for every pair.
    // `ports.rs` guards the merge of one list.

    #[test]
    fn a_dense_policy_at_the_size_limit_costs_its_flows_and_not_pairs_times_ports() {
        // Every node reaches every end on the long list, and each of 800 nodes on a port of its own more:
        // 900 000 flows, each with a set of 2 000 ranges. Built and cut for each pair, the sets took 2
        // billion steps for the plan and 7 billion for its difference; shared, they take a few million.
        let text = named_rules(long_list("kind:node", "*"), |_| "*".to_owned());
        let roster = roster_at_the_limit(text);
        cost::take();

        let relay = compile(&roster, node(1)).expect("it compiles");
        let on_the_relay = cost::take();
        let others = usize::from(MEMBERS - 1);
        assert_eq!(relay.relay_pairs().len(), others * (others - 1) / 2);
        // Every node reaches every spoke; no rule lets a spoke reach anything.
        assert_eq!(relay.forward().len(), usize::from(SPOKES) * usize::from(MEMBERS));

        let plain = compile(&roster, node(500)).expect("it compiles");
        let on_a_node = cost::take();
        assert_eq!(plain.ingress().len(), others);

        let reach = Reachability::of(&roster).expect("it compiles");
        let for_the_plan = cost::take();
        let ends = usize::from(MEMBERS + SPOKES);
        assert_eq!(reach.flows().count(), usize::from(MEMBERS) * (ends - 1));
        assert_eq!(check(&roster), Ok(Vec::new()));
        let for_the_tests = cost::take();
        // Two reachabilities of one roster share no set, as two of two rosters do not.
        let again = Reachability::of(&roster).expect("it compiles");
        cost::take();
        let difference = reach.diff(&again);
        assert!(difference.is_empty(), "{difference}");
        let for_the_difference = cost::take();

        // On 2026-11-28 the counts were about 7, 4, 19, 2 and 7 million.
        let steps = [
            on_the_relay,
            on_a_node,
            for_the_plan,
            for_the_tests,
            for_the_difference,
        ];
        let bounds = [30_000_000, 15_000_000, 80_000_000, 10_000_000, 30_000_000];
        for (step, bound) in steps.iter().zip(bounds) {
            assert!(*step < bound, "{steps:?} against {bounds:?}");
        }
    }

    #[test]
    fn a_sparse_policy_at_the_size_limit_costs_words_per_pair_and_not_rules_per_pair() {
        // Each of 800 nodes reaches the next, and spokes reach everything: most pairs are named by no rule,
        // so asking every rule about every pair would ask all 800 for each of 400 000 pairs on the relay and
        // a million for the plan, over 600 million steps each.
        let text = named_rules(long_list("kind:spoke", "*"), |id| format!("n{}", id + 1));
        let roster = roster_at_the_limit(text);
        cost::take();

        let relay = compile(&roster, node(1)).expect("it compiles");
        let on_the_relay = cost::take();
        let named = relay.relay_pairs().len();
        assert!((800..900).contains(&named), "{named}");

        let reach = Reachability::of(&roster).expect("it compiles");
        let for_the_plan = cost::take();
        assert_eq!(reach.ports(node(2), node(3)).to_string(), "tcp/2");

        // On 2026-11-28 the counts were about 17 million each.
        let steps = [on_the_relay, for_the_plan];
        let bounds = [70_000_000, 70_000_000];
        for (step, bound) in steps.iter().zip(bounds) {
            assert!(*step < bound, "{steps:?} against {bounds:?}");
        }
    }

    #[test]
    fn the_roles_that_peer_with_everyone_are_relay_coordinator_and_gateway() {
        for roles in [Roles::RELAY, Roles::COORDINATOR, Roles::GATEWAY, Roles::ALL] {
            assert!(peers_with_everyone(roles), "{roles}");
        }
        for roles in [Roles::NONE, Roles::WITNESS] {
            assert!(!peers_with_everyone(roles), "{roles}");
        }
    }
}
