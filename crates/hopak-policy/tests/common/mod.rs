//! Fixtures shared by the integration tests: rosters built from a small model, the reference evaluator of
//! the policy language, and the strategies that generate both.
#![allow(dead_code, reason = "each test file uses its own subset of the fixtures")]

use std::collections::BTreeSet;
use std::fmt::Write as _;

use hopak_policy::Ports;
use hopak_proto::signed::encode_payload;
use hopak_proto::{NodeId, Roster, wire};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::{Index, subsequence};

/// The role bits of DESIGN.md section 13.2.
pub(crate) const COORDINATOR: u32 = 1;
pub(crate) const RELAY: u32 = 2;
pub(crate) const GATEWAY: u32 = 4;
pub(crate) const WITNESS: u32 = 8;

/// A member of the model.
#[derive(Debug, Clone)]
pub(crate) struct Node {
    pub(crate) id: u16,
    pub(crate) name: String,
    pub(crate) tags: Vec<String>,
    pub(crate) roles: u32,
}

/// A spoke of the model.
#[derive(Debug, Clone)]
pub(crate) struct Spoke {
    pub(crate) id: u16,
    pub(crate) name: String,
    pub(crate) tags: Vec<String>,
    pub(crate) gateway: u16,
    /// 0 for a spoke that never lapses.
    pub(crate) not_after: u64,
}

/// An open invite of the model.
#[derive(Debug, Clone)]
pub(crate) struct Invite {
    pub(crate) id: u16,
    pub(crate) name: String,
    pub(crate) tags: Vec<String>,
}

/// A mesh as the tests think of it. The roster is built from it, and the reference evaluator reads it and
/// never the roster.
#[derive(Debug, Clone, Default)]
pub(crate) struct Mesh {
    pub(crate) nodes: Vec<Node>,
    pub(crate) spokes: Vec<Spoke>,
    pub(crate) invites: Vec<Invite>,
}

/// Owned copies of string literals.
pub(crate) fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|&item| item.to_owned()).collect()
}

/// The node id with this number.
pub(crate) fn id(number: u16) -> NodeId {
    NodeId::new(number).expect("a test node id")
}

impl Mesh {
    /// The mesh of the example-based tests, shape 2 of DESIGN.md section 1.5 with a few more devices.
    ///
    /// | Kind | Id | Name | Roles | Tags |
    /// |---|---|---|---|---|
    /// | member | 1 | `hub` | all four | |
    /// | member | 2 | `vps` | relay, gateway | `infra` |
    /// | member | 3 | `box2` | | `server`, `linux` |
    /// | member | 4 | `laptop` | | `mobile` |
    /// | member | 6 | `nas` | | `server` |
    /// | spoke | 20 | `phone-stock` | gateway 1 | `spoke`, `mobile` |
    /// | spoke | 21 | `tablet-stock` | gateway 2 | `spoke` |
    /// | spoke | 22 | `tv-stock` | gateway 1 | `spoke` |
    /// | invite | 5 | `newbox` | | `server` |
    pub(crate) fn home() -> Self {
        let node = |id, name: &str, roles, node_tags: &[&str]| Node {
            id,
            name: name.to_owned(),
            tags: strings(node_tags),
            roles,
        };
        let spoke = |id, name: &str, gateway, spoke_tags: &[&str]| Spoke {
            id,
            name: name.to_owned(),
            tags: strings(spoke_tags),
            gateway,
            not_after: 0,
        };
        Self {
            nodes: vec![
                node(1, "hub", COORDINATOR | RELAY | GATEWAY | WITNESS, &[]),
                node(2, "vps", RELAY | GATEWAY, &["infra"]),
                node(3, "box2", 0, &["server", "linux"]),
                node(4, "laptop", 0, &["mobile"]),
                node(6, "nas", 0, &["server"]),
            ],
            spokes: vec![
                spoke(20, "phone-stock", 1, &["spoke", "mobile"]),
                spoke(21, "tablet-stock", 2, &["spoke"]),
                spoke(22, "tv-stock", 1, &["spoke"]),
            ],
            invites: vec![Invite {
                id: 5,
                name: "newbox".to_owned(),
                tags: strings(&["server"]),
            }],
        }
    }

    /// The roster message of this mesh with a policy text. The keys are made up: each is its entry's node
    /// id under a fill byte, so no two are equal.
    pub(crate) fn wire(&self, policy: &str) -> wire::Roster {
        let key = |fill: u8, id: u16| [vec![fill; 30], id.to_be_bytes().to_vec()].concat();
        let sig_key = |fill: u8, id: u16| [vec![1], key(fill, id)].concat();
        wire::Roster {
            format: 1,
            mesh_id: vec![0x07; 32],
            serial: 12,
            issued_at: 1_800_000_000,
            authorities: vec![sig_key(0xA1, 0)],
            params: Some(wire::Params {
                mesh4: "100.80.7.0/24".into(),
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
            members: self
                .nodes
                .iter()
                .map(|node| wire::Member {
                    node_id: u32::from(node.id),
                    name: node.name.clone(),
                    identity_pub: sig_key(0xB0, node.id),
                    tags: node.tags.clone(),
                    roles: node.roles,
                    ..Default::default()
                })
                .collect(),
            spokes: self
                .spokes
                .iter()
                .map(|spoke| wire::Spoke {
                    node_id: u32::from(spoke.id),
                    name: spoke.name.clone(),
                    wg_pub: key(0xC0, spoke.id),
                    gateway: u32::from(spoke.gateway),
                    tags: spoke.tags.clone(),
                    psk_commit: key(0xD0, spoke.id),
                    not_after: spoke.not_after,
                    renewals: 0,
                    exit: false,
                    quic_spki_commit: Vec::new(),
                })
                .collect(),
            invites: self
                .invites
                .iter()
                .map(|invite| wire::Invite {
                    node_id: u32::from(invite.id),
                    name: invite.name.clone(),
                    cred_pub: sig_key(0xE0, invite.id),
                    invite_wg_pub: key(0xF0, invite.id),
                    tags: invite.tags.clone(),
                    roles: 0,
                    not_after: 1_800_000_900,
                    dial_endpoint: String::new(),
                    quic_spki_commit: Vec::new(),
                })
                .collect(),
            tombstones: Vec::new(),
            policy_toml: policy.to_owned(),
            writer: "hopak test".into(),
        }
    }

    /// The validated roster of this mesh with a policy text.
    pub(crate) fn roster(&self, policy: &str) -> Roster {
        let payload = encode_payload(&self.wire(policy)).expect("the model roster encodes");
        Roster::from_payload(payload).expect("the model roster is valid")
    }

    /// The ids of the ends of flows, members and spokes, in rising order.
    pub(crate) fn ends(&self) -> Vec<u16> {
        let nodes = self.nodes.iter().map(|node| node.id);
        let spokes = self.spokes.iter().map(|spoke| spoke.id);
        let ids: BTreeSet<u16> = nodes.chain(spokes).collect();
        ids.into_iter().collect()
    }

    pub(crate) fn node(&self, id: u16) -> Option<&Node> {
        self.nodes.iter().find(|node| node.id == id)
    }

    pub(crate) fn spoke(&self, id: u16) -> Option<&Spoke> {
        self.spokes.iter().find(|spoke| spoke.id == id)
    }

    /// The gateway of a spoke, or `None` for anything else.
    pub(crate) fn gateway_of(&self, id: u16) -> Option<u16> {
        self.spoke(id).map(|spoke| spoke.gateway)
    }

    /// The name of a member, a spoke or an invite.
    pub(crate) fn name_of(&self, id: u16) -> &str {
        let node = self.node(id).map(|node| node.name.as_str());
        let spoke = self.spoke(id).map(|spoke| spoke.name.as_str());
        let invite = self.invites.iter().find(|invite| invite.id == id);
        node.or(spoke)
            .or(invite.map(|invite| invite.name.as_str()))
            .expect("the id is in the model")
    }

    /// Whether a member is a relay, a gateway or the coordinator host, which every node holds as a peer.
    pub(crate) fn is_always_visible(&self, id: u16) -> bool {
        self.node(id)
            .is_some_and(|node| node.roles & (COORDINATOR | RELAY | GATEWAY) != 0)
    }
}

/// The policy of the example in DESIGN.md section 8.1, as `init` writes it, with the example's test. It is a
/// seed of the fuzz target.
pub(crate) const DESIGN_EXAMPLE: &str = include_str!("../../fuzz/corpus/policy/design-example");

/// A valid policy over the names of [`Mesh::home`] that uses every form of the language. It is a seed of the
/// fuzz target and of the mutations of [`damaged`].
pub(crate) const EVERY_FORM: &str = include_str!("../../fuzz/corpus/policy/every-form");

/// [`EVERY_FORM`] with up to three places cut out and replaced by a few arbitrary characters: texts that are
/// close to a policy, which reach further into the reader than arbitrary text does.
pub(crate) fn damaged() -> impl Strategy<Value = String> {
    let cuts = vec((0..EVERY_FORM.len(), 0..4_usize, ".{0,3}"), 1..4);
    cuts.prop_map(|cuts| {
        let mut text = EVERY_FORM.to_owned();
        for (at, remove, insert) in cuts {
            // Cut at character boundaries of the text as it is now.
            let boundaries: Vec<usize> = (0..=text.len()).filter(|&at| text.is_char_boundary(at)).collect();
            let first = boundaries.partition_point(|&boundary| boundary < at.min(text.len()));
            let start = boundaries[first.min(boundaries.len() - 1)];
            let end = boundaries[(first + remove).min(boundaries.len() - 1)];
            text.replace_range(start..end, &insert);
        }
        text
    })
}

/// A policy text with these `[[allow]]` tables and nothing else: each is `(src, dst, ports)`.
pub(crate) fn policy(rules: &[(&[&str], &[&str], &[&str])]) -> String {
    let rules: Vec<RuleText> = rules
        .iter()
        .map(|(src, dst, ports)| RuleText {
            src: strings(src),
            dst: strings(dst),
            ports: strings(ports),
        })
        .collect();
    policy_text(&rules, &[])
}

// The reference evaluator --------------------------------------------------------------------------------

/// A rule as the policy text writes it: three lists of strings.
#[derive(Debug, Clone)]
pub(crate) struct RuleText {
    pub(crate) src: Vec<String>,
    pub(crate) dst: Vec<String>,
    pub(crate) ports: Vec<String>,
}

/// A test as the policy text writes it.
#[derive(Debug, Clone)]
pub(crate) struct TestText {
    pub(crate) src: String,
    /// `(destination name, ports)` entries.
    pub(crate) allow: Vec<(String, String)>,
    pub(crate) deny: Vec<(String, String)>,
}

/// What one packet asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Service {
    Icmp,
    Tcp(u16),
    Udp(u16),
}

fn list(entries: &[String]) -> String {
    let quoted: Vec<String> = entries.iter().map(|entry| format!("{entry:?}")).collect();
    format!("[{}]", quoted.join(", "))
}

/// Writes rules and tests as a policy text.
pub(crate) fn policy_text(rules: &[RuleText], tests: &[TestText]) -> String {
    let mut text = String::from("version = 1\n");
    for rule in rules {
        let (src, dst, ports) = (list(&rule.src), list(&rule.dst), list(&rule.ports));
        write!(text, "\n[[allow]]\nsrc = {src}\ndst = {dst}\nports = {ports}\n").expect("a string grows");
    }
    for test in tests {
        let targets = |entries: &[(String, String)]| {
            let joined: Vec<String> = entries
                .iter()
                .map(|(dst, ports)| format!("{dst}:{ports}"))
                .collect();
            list(&joined)
        };
        write!(text, "\n[[test]]\nsrc = {:?}\n", test.src).expect("a string grows");
        if !test.allow.is_empty() {
            writeln!(text, "allow = {}", targets(&test.allow)).expect("a string grows");
        }
        if !test.deny.is_empty() {
            writeln!(text, "deny = {}", targets(&test.deny)).expect("a string grows");
        }
    }
    text
}

/// The reference: may `src` reach `dst` for `service`? Read straight off the rule text, one rule and one
/// string at a time, with no set and no table built on the way.
pub(crate) fn may_reach(mesh: &Mesh, rules: &[RuleText], src: u16, dst: u16, service: Service) -> bool {
    src != dst
        && rules.iter().any(|rule| {
            names_both(mesh, rule, src, dst) && rule.ports.iter().any(|ports| carries(ports, service))
        })
}

/// The ports of a node that the implicit rule of DESIGN.md section 8.1 closes to spokes, on TCP and on UDP:
/// DNS, then the control, in-band and sync ports of the model roster.
pub(crate) const RESERVED: [u16; 4] = [53, 8765, 8766, 8767];

/// Whether the implicit rule closes a service from `src` to `dst` before any rule is asked:
/// - from a spoke to a node: all [`RESERVED`] ports (53, 8765, 8766, 8767);
/// - from a node to a node: DNS port 53 (dropped mesh-wide on every node's input chain).
pub(crate) fn implicitly_closed(mesh: &Mesh, src: u16, dst: u16, service: Service) -> bool {
    if mesh.node(dst).is_none() {
        return false;
    }
    match service {
        Service::Icmp => false,
        Service::Tcp(port) | Service::Udp(port) => {
            if mesh.spoke(src).is_some() {
                RESERVED.contains(&port)
            } else {
                port == 53
            }
        }
    }
}

/// The reference for the test runner: what the destination's filter does with a flow, the implicit rule
/// first and then the rules.
pub(crate) fn passes_the_filter(
    mesh: &Mesh,
    rules: &[RuleText],
    src: u16,
    dst: u16,
    service: Service,
) -> bool {
    !implicitly_closed(mesh, src, dst, service) && may_reach(mesh, rules, src, dst, service)
}

/// Whether a rule's `src` selects `src` and its `dst` selects `dst`.
pub(crate) fn names_both(mesh: &Mesh, rule: &RuleText, src: u16, dst: u16) -> bool {
    src != dst
        && rule.src.iter().any(|selector| selects(mesh, selector, src))
        && rule.dst.iter().any(|selector| selects(mesh, selector, dst))
}

/// Whether any rule allows anything between the two, in either direction.
pub(crate) fn linked(mesh: &Mesh, rules: &[RuleText], a: u16, b: u16) -> bool {
    rules
        .iter()
        .any(|rule| names_both(mesh, rule, a, b) || names_both(mesh, rule, b, a))
}

/// Whether two members hold each other as peers (DESIGN.md section 8.3).
pub(crate) fn sees(mesh: &Mesh, rules: &[RuleText], a: u16, b: u16) -> bool {
    a != b && (mesh.is_always_visible(a) || mesh.is_always_visible(b) || linked(mesh, rules, a, b))
}

/// Whether a selector, as written, selects the member or spoke with this id. An invite is neither, so
/// nothing selects it, its own name included.
fn selects(mesh: &Mesh, selector: &str, id: u16) -> bool {
    let (node, spoke) = (mesh.node(id), mesh.spoke(id));
    let infra = node.is_some_and(|node| node.tags.iter().any(|tag| tag == "infra"));
    let own_tags = node.map(|node| &node.tags).or(spoke.map(|spoke| &spoke.tags));
    let own_name = node.map(|node| &node.name).or(spoke.map(|spoke| &spoke.name));
    match selector {
        "*" => spoke.is_some() || (node.is_some() && !infra),
        "kind:node" => node.is_some() && !infra,
        "kind:spoke" => spoke.is_some(),
        _ => match selector.strip_prefix("tag:") {
            Some(tag) => own_tags.is_some_and(|tags| tags.iter().any(|own| own == tag)),
            None => own_name.is_some_and(|name| name == selector),
        },
    }
}

/// Whether a `ports` entry, as written, covers a service.
pub(crate) fn carries(ports: &str, service: Service) -> bool {
    match ports {
        "*" => true,
        "icmp" => service == Service::Icmp,
        _ => {
            let (protocol, range) = ports
                .split_once('/')
                .expect("a generated ports entry has a slash");
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            let first: u16 = first.parse().expect("a generated port is a number");
            let last: u16 = last.parse().expect("a generated port is a number");
            match (protocol, service) {
                ("tcp", Service::Tcp(port)) | ("udp", Service::Udp(port)) => (first..=last).contains(&port),
                _ => false,
            }
        }
    }
}

/// Whether a compiled port set lets a service through, read from the accessors a filter generator uses.
pub(crate) fn lets_through(ports: &Ports, service: Service) -> bool {
    match service {
        Service::Icmp => ports.icmp(),
        Service::Tcp(port) => ports.tcp().iter().any(|range| range.contains(port)),
        Service::Udp(port) => ports.udp().iter().any(|range| range.contains(port)),
    }
}

/// The ports from which the generated rules take every port and every end of a range. They include the
/// ports that the implicit rule closes to spokes, so that the probes find both sides of each.
pub(crate) const PORTS: [u16; 15] = [
    1, 2, 21, 22, 23, 53, 80, 443, 8000, 8001, 8765, 8767, 8768, 65_534, 65_535,
];

/// The services that tell any two generated policies apart. A rule's verdict changes only at an end of one
/// of its ranges, and every end is one of [`PORTS`]; so between two neighbouring probes of one protocol no
/// verdict changes.
pub(crate) fn probes() -> Vec<Service> {
    let around = |port: u16| [port.checked_sub(1), Some(port), port.checked_add(1)];
    let ports: BTreeSet<u16> = PORTS
        .iter()
        .flat_map(|&port| around(port))
        .flatten()
        .filter(|&port| port != 0)
        .collect();
    let tcp = ports.iter().map(|&port| Service::Tcp(port));
    let udp = ports.iter().map(|&port| Service::Udp(port));
    std::iter::once(Service::Icmp).chain(tcp).chain(udp).collect()
}

/// The probes that a `ports` entry, as written, covers.
pub(crate) fn probes_of(ports: &str) -> Vec<Service> {
    probes()
        .into_iter()
        .filter(|&service| carries(ports, service))
        .collect()
}

// Strategies ---------------------------------------------------------------------------------------------

/// The tags the generated entries draw from. No entry has the tag `serv`, which the selectors also use.
const TAGS: [&str; 4] = ["infra", "server", "lab", "spoke"];

/// What a generated case is built from: numbers and picks, which shrink towards a small mesh with few
/// rules.
#[derive(Debug, Clone)]
struct Draft {
    /// Distinct node ids, in the order in which they are handed out: members, then spokes, then an invite.
    ids: Vec<u16>,
    nodes: usize,
    invites: usize,
    /// Per entry: the role bits without the coordinator's, and one bit per tag of [`TAGS`].
    traits: Vec<(u32, u8)>,
    coordinator: Option<Index>,
    /// Per spoke: which gateway.
    gateways: Vec<Index>,
    rules: Vec<DraftRule>,
    tests: Vec<DraftTest>,
    /// Whether the newer mesh has lost its last spoke.
    drops_a_spoke: bool,
    newer_rules: Vec<DraftRule>,
}

#[derive(Debug, Clone)]
struct DraftRule {
    src: Vec<(u8, Index)>,
    dst: Vec<(u8, Index)>,
    ports: Vec<DraftPorts>,
}

#[derive(Debug, Clone)]
struct DraftPorts {
    form: u8,
    first: Index,
    last: Index,
}

#[derive(Debug, Clone)]
struct DraftTest {
    src: Index,
    allow: Vec<(Index, DraftPorts)>,
    deny: Vec<(Index, DraftPorts)>,
}

fn draft_ports() -> impl Strategy<Value = DraftPorts> {
    (0..6_u8, any::<Index>(), any::<Index>()).prop_map(|(form, first, last)| DraftPorts { form, first, last })
}

fn draft_rules() -> impl Strategy<Value = Vec<DraftRule>> {
    let selectors = || vec((0..10_u8, any::<Index>()), 1..=3);
    let rule = (selectors(), selectors(), vec(draft_ports(), 1..=3));
    vec(
        rule.prop_map(|(src, dst, ports)| DraftRule { src, dst, ports }),
        0..=5,
    )
}

fn draft_tests() -> impl Strategy<Value = Vec<DraftTest>> {
    let targets = || vec((any::<Index>(), draft_ports()), 0..=2);
    let test = (any::<Index>(), targets(), targets());
    vec(
        test.prop_map(|(src, allow, deny)| DraftTest { src, allow, deny }),
        0..=3,
    )
}

fn draft() -> impl Strategy<Value = Draft> {
    let ids = subsequence((1..=40_u16).collect::<Vec<_>>(), 3..=10).prop_shuffle();
    let entries = (ids, 2..=6_usize, 0..=1_usize, vec((0..8_u32, 0..16_u8), 10));
    let picks = (proptest::option::of(any::<Index>()), vec(any::<Index>(), 10));
    let policies = (draft_rules(), draft_tests(), any::<bool>(), draft_rules());
    (entries, picks, policies).prop_map(|(entries, picks, policies)| Draft {
        ids: entries.0,
        nodes: entries.1,
        invites: entries.2,
        traits: entries.3,
        coordinator: picks.0,
        gateways: picks.1,
        rules: policies.0,
        tests: policies.1,
        drops_a_spoke: policies.2,
        newer_rules: policies.3,
    })
}

fn drawn_tags(bits: u8) -> Vec<String> {
    let held = TAGS.iter().enumerate().filter(|(bit, _)| bits & (1 << bit) != 0);
    held.map(|(_, &tag)| tag.to_owned()).collect()
}

fn ports_text(draft: &DraftPorts) -> String {
    let (a, b) = (
        PORTS[draft.first.index(PORTS.len())],
        PORTS[draft.last.index(PORTS.len())],
    );
    let (first, last) = (a.min(b), a.max(b));
    match draft.form {
        0 => "*".to_owned(),
        1 => "icmp".to_owned(),
        2 => format!("tcp/{first}"),
        3 => format!("udp/{first}"),
        4 => format!("tcp/{first}-{last}"),
        _ => format!("udp/{first}-{last}"),
    }
}

/// The names a policy over this mesh may use: the members, the spokes and the invites.
fn names_of(mesh: &Mesh) -> Vec<String> {
    let mut ids = mesh.ends();
    ids.extend(mesh.invites.iter().map(|invite| invite.id));
    ids.iter().map(|&id| mesh.name_of(id).to_owned()).collect()
}

/// Writes drafted rules with every selector and ports form, over the names of a mesh.
fn rule_texts(names: &[String], rules: &[DraftRule]) -> Vec<RuleText> {
    let selector = |&(form, pick): &(u8, Index)| match form {
        0 => "*".to_owned(),
        1 => "kind:node".to_owned(),
        2 => "kind:spoke".to_owned(),
        3 => "tag:infra".to_owned(),
        4 => "tag:server".to_owned(),
        5 => "tag:lab".to_owned(),
        // The start of a tag that entries have, and itself the tag of none.
        6 => "tag:serv".to_owned(),
        _ => names[pick.index(names.len())].clone(),
    };
    let rule = |rule: &DraftRule| RuleText {
        src: rule.src.iter().map(selector).collect(),
        dst: rule.dst.iter().map(selector).collect(),
        ports: rule.ports.iter().map(ports_text).collect(),
    };
    rules.iter().map(rule).collect()
}

/// A generated case: a valid mesh with a policy over it, and a second mesh and policy to compare it with.
#[derive(Debug, Clone)]
pub(crate) struct Case {
    pub(crate) mesh: Mesh,
    pub(crate) rules: Vec<RuleText>,
    pub(crate) tests: Vec<TestText>,
    /// The same mesh, or the same without its last spoke.
    pub(crate) newer_mesh: Mesh,
    /// Other rules, over the names of the newer mesh.
    pub(crate) newer_rules: Vec<RuleText>,
}

impl Case {
    /// The policy text of the first mesh, with its tests.
    pub(crate) fn text(&self) -> String {
        policy_text(&self.rules, &self.tests)
    }

    /// The policy text of the newer mesh.
    pub(crate) fn newer_text(&self) -> String {
        policy_text(&self.newer_rules, &[])
    }
}

fn build(draft: &Draft) -> Case {
    let nodes = draft.nodes.min(draft.ids.len() - 1).max(1);
    let (node_ids, rest) = draft.ids.split_at(nodes);
    let invites = draft.invites.min(rest.len());
    let (spoke_ids, invite_ids) = rest.split_at(rest.len() - invites);

    let mut mesh = Mesh::default();
    let coordinator = draft.coordinator.map(|pick| pick.index(nodes));
    for (position, (&id, &(roles, tag_bits))) in node_ids.iter().zip(&draft.traits).enumerate() {
        // The drawn number gives the bits 2, 4 and 8; at most one member is the coordinator.
        let coordinator_bit = if coordinator == Some(position) {
            COORDINATOR
        } else {
            0
        };
        mesh.nodes.push(Node {
            id,
            name: format!("n{id}"),
            tags: drawn_tags(tag_bits),
            roles: (roles << 1) | coordinator_bit,
        });
    }
    if !spoke_ids.is_empty() && mesh.nodes.iter().all(|node| node.roles & GATEWAY == 0) {
        // A spoke needs a gateway to be bound to.
        mesh.nodes[0].roles |= GATEWAY;
    }
    let gateways: Vec<u16> = mesh
        .nodes
        .iter()
        .filter(|node| node.roles & GATEWAY != 0)
        .map(|node| node.id)
        .collect();
    let spoke_traits = draft.traits.iter().skip(nodes);
    for ((&id, &(_, tag_bits)), pick) in spoke_ids.iter().zip(spoke_traits).zip(&draft.gateways) {
        mesh.spokes.push(Spoke {
            id,
            name: format!("s{id}"),
            tags: drawn_tags(tag_bits),
            gateway: gateways[pick.index(gateways.len())],
            not_after: 0,
        });
    }
    for &id in invite_ids {
        mesh.invites.push(Invite {
            id,
            name: format!("i{id}"),
            tags: Vec::new(),
        });
    }

    let names = names_of(&mesh);
    let target =
        |(pick, ports): &(Index, DraftPorts)| (names[pick.index(names.len())].clone(), ports_text(ports));
    let tests = draft
        .tests
        .iter()
        // A test with neither list is not a valid text.
        .filter(|test| !test.allow.is_empty() || !test.deny.is_empty())
        .map(|test| TestText {
            src: names[test.src.index(names.len())].clone(),
            allow: test.allow.iter().map(target).collect(),
            deny: test.deny.iter().map(target).collect(),
        })
        .collect();

    let mut newer_mesh = mesh.clone();
    if draft.drops_a_spoke {
        newer_mesh.spokes.pop();
    }
    Case {
        rules: rule_texts(&names, &draft.rules),
        tests,
        newer_rules: rule_texts(&names_of(&newer_mesh), &draft.newer_rules),
        mesh,
        newer_mesh,
    }
}

/// Valid cases: two to six members with any roles and tags, spokes behind the gateways among them, at most
/// one open invite, up to five rules of every selector and ports form, and up to three tests.
pub(crate) fn case() -> impl Strategy<Value = Case> {
    draft().prop_map(|draft| build(&draft))
}
