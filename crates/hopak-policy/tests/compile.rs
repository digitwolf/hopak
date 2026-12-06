//! Compilation (DESIGN.md sections 8.2 and 8.3): what each node of a small mesh enforces under a policy.
//! The peer set, the destination filter, a gateway's rules for its spokes and a relay's pairs are each
//! spelt out for one policy and then varied: default deny, every selector, the `infra` tag, names the
//! roster lacks.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_in_result,
    reason = "workspace member integration test"
)]

mod common;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use hopak_policy::{
    Compiled, Fault, ForwardDirection, ForwardRule, IngressRule, Place, Policy, PolicyError, Reachability,
    RelayPair, WithoutRulesError, check, compile,
};
use hopak_proto::{AddressPlan, NodeId, Roster};
use proptest::prelude::*;

use common::{
    COORDINATOR, DESIGN_EXAMPLE, EVERY_FORM, GATEWAY, Mesh, RELAY, WITNESS, damaged, id, policy, strings,
};

const HUB: u16 = 1;
const VPS: u16 = 2;
const BOX2: u16 = 3;
const LAPTOP: u16 = 4;
const NEWBOX: u16 = 5;
const NAS: u16 = 6;
const PHONE: u16 = 20;
const TABLET: u16 = 21;
const TV: u16 = 22;
const MEMBERS: [u16; 5] = [HUB, VPS, BOX2, LAPTOP, NAS];

const ALL: &[&str] = &["*"];

/// The home mesh under a policy, compiled for one member.
fn compiled(text: &str, me: u16) -> Compiled {
    compile(&Mesh::home().roster(text), id(me)).unwrap_or_else(|error| panic!("{error}\n{text}"))
}

fn ids(nodes: &BTreeSet<NodeId>) -> Vec<u16> {
    nodes.iter().map(|node| node.get()).collect()
}

/// An ingress rule as `(source, ports)`.
fn ingress(compiled: &Compiled) -> Vec<(u16, String)> {
    let rule = |rule: &IngressRule| (rule.src().node().get(), rule.ports().to_string());
    compiled.ingress().iter().map(rule).collect()
}

/// A forward rule as `(source, destination, direction, ports)`.
fn forward(compiled: &Compiled) -> Vec<(u16, u16, ForwardDirection, String)> {
    let rule = |rule: &ForwardRule| {
        let (src, dst) = (rule.src().node().get(), rule.dst().node().get());
        (src, dst, rule.direction(), rule.ports().to_string())
    };
    compiled.forward().iter().map(rule).collect()
}

/// A relay's pairs as node ids.
fn pairs(compiled: &Compiled) -> Vec<(u16, u16)> {
    let pair = |(a, b): (NodeId, NodeId)| (a.get(), b.get());
    compiled
        .relay_pairs()
        .iter()
        .map(|entry| pair(entry.nodes()))
        .collect()
}

fn star(sources: &[u16]) -> Vec<(u16, String)> {
    sources.iter().map(|&source| (source, "*".to_owned())).collect()
}

const S2M: ForwardDirection = ForwardDirection::SpokeToMesh;
const M2S: ForwardDirection = ForwardDirection::MeshToSpoke;
const S2S: ForwardDirection = ForwardDirection::SpokeToSpoke;
const G2S: ForwardDirection = ForwardDirection::GatewayToSpoke;

// The example of the design ------------------------------------------------------------------------------

#[test]
fn under_the_policy_of_init_an_ordinary_node_admits_every_node_and_spoke_but_the_infra_relay() {
    let box2 = compiled(DESIGN_EXAMPLE, BOX2);
    assert_eq!(box2.me(), id(BOX2));
    assert_eq!(ids(box2.visible()), [HUB, VPS, LAPTOP, NAS]);
    assert_eq!(ingress(&box2), star(&[HUB, LAPTOP, NAS, PHONE, TABLET, TV]));
    assert_eq!(forward(&box2), []);
    assert_eq!(pairs(&box2), []);
    // The policy that `init` writes is the same policy without the test.
    assert_eq!(compiled(Policy::INIT, BOX2), box2);
}

#[test]
fn a_rule_carries_the_addresses_of_its_source_and_the_gateway_of_a_spoke() {
    let roster = Mesh::home().roster(DESIGN_EXAMPLE);
    let plan: AddressPlan = roster.address_plan();
    let box2 = compile(&roster, id(BOX2)).expect("the example compiles");
    let [hub, .., tablet, _tv] = box2.ingress() else {
        panic!("{box2:?}");
    };
    let hub = hub.src();
    assert_eq!(
        (hub.node(), hub.gateway(), hub.is_spoke()),
        (id(HUB), None, false)
    );
    assert_eq!(hub.v4(), Ipv4Addr::new(100, 80, 7, 1));
    assert_eq!(hub.v6(), plan.ula().app(id(HUB)));
    assert!(hub.v6().to_string().ends_with("::1"), "{}", hub.v6());

    // The tablet is a spoke of the VPS: its packets reach box2 on `hpk0`, from the VPS.
    let tablet = tablet.src();
    assert_eq!(
        (tablet.node(), tablet.gateway(), tablet.is_spoke()),
        (id(TABLET), Some(id(VPS)), true)
    );
    assert_eq!(tablet.v4(), Ipv4Addr::new(100, 80, 7, 21));
    assert_eq!(tablet.v6(), plan.ula().app(id(TABLET)));
    assert!(tablet.v6().to_string().ends_with("::15"), "{}", tablet.v6());
}

#[test]
fn under_the_policy_of_init_the_hub_forwards_for_its_spokes_and_relays_every_pair() {
    let hub = compiled(DESIGN_EXAMPLE, HUB);
    assert_eq!(ids(hub.visible()), [VPS, BOX2, LAPTOP, NAS]);
    assert_eq!(ingress(&hub), star(&[BOX2, LAPTOP, NAS, PHONE, TABLET, TV]));
    let all = String::from("*");
    let expected = [
        (HUB, PHONE, G2S),
        (HUB, TV, G2S),
        (BOX2, PHONE, M2S),
        (BOX2, TV, M2S),
        (LAPTOP, PHONE, M2S),
        (LAPTOP, TV, M2S),
        (NAS, PHONE, M2S),
        (NAS, TV, M2S),
        (PHONE, BOX2, S2M),
        (PHONE, LAPTOP, S2M),
        (PHONE, NAS, S2M),
        (PHONE, TABLET, S2M),
        (PHONE, TV, S2S),
        (TABLET, PHONE, M2S),
        (TABLET, TV, M2S),
        (TV, BOX2, S2M),
        (TV, LAPTOP, S2M),
        (TV, NAS, S2M),
        (TV, PHONE, S2S),
        (TV, TABLET, S2M),
    ];
    let expected: Vec<_> = expected
        .iter()
        .map(|&(src, dst, way)| (src, dst, way, all.clone()))
        .collect();
    assert_eq!(forward(&hub), expected);
    assert_eq!(
        pairs(&hub),
        [
            (VPS, BOX2),
            (VPS, LAPTOP),
            (VPS, NAS),
            (BOX2, LAPTOP),
            (BOX2, NAS),
            (LAPTOP, NAS)
        ]
    );
}

#[test]
fn under_the_policy_of_init_the_infra_relay_is_reached_by_nothing_and_still_forwards_and_relays() {
    let vps = compiled(DESIGN_EXAMPLE, VPS);
    // It holds every node as a peer, by its roles, and no rule admits anything to it.
    assert_eq!(ids(vps.visible()), [HUB, BOX2, LAPTOP, NAS]);
    assert_eq!(ingress(&vps), []);
    let all = String::from("*");
    let expected = [
        (HUB, TABLET, M2S),
        (BOX2, TABLET, M2S),
        (LAPTOP, TABLET, M2S),
        (NAS, TABLET, M2S),
        (PHONE, TABLET, M2S),
        (TABLET, HUB, S2M),
        (TABLET, BOX2, S2M),
        (TABLET, LAPTOP, S2M),
        (TABLET, NAS, S2M),
        (TABLET, PHONE, S2M),
        (TABLET, TV, S2M),
        (TV, TABLET, M2S),
    ];
    let expected: Vec<_> = expected
        .iter()
        .map(|&(src, dst, way)| (src, dst, way, all.clone()))
        .collect();
    // Its own spoke is forwarded for; the relay itself reaches not even that spoke.
    assert_eq!(forward(&vps), expected);
    assert_eq!(
        pairs(&vps),
        [
            (HUB, BOX2),
            (HUB, LAPTOP),
            (HUB, NAS),
            (BOX2, LAPTOP),
            (BOX2, NAS),
            (LAPTOP, NAS)
        ]
    );
}

// Default deny -------------------------------------------------------------------------------------------

#[test]
fn a_policy_without_a_rule_denies_everything() {
    let none = "version = 1\n";
    for me in MEMBERS {
        let compiled = compiled(none, me);
        assert_eq!(ingress(&compiled), [], "{me}");
        assert_eq!(forward(&compiled), [], "{me}");
    }
    // The peers that remain are the ones every node needs whatever the policy says.
    assert_eq!(ids(compiled(none, BOX2).visible()), [HUB, VPS]);
    assert_eq!(ids(compiled(none, LAPTOP).visible()), [HUB, VPS]);
    assert_eq!(ids(compiled(none, HUB).visible()), [VPS, BOX2, LAPTOP, NAS]);
    assert_eq!(ids(compiled(none, VPS).visible()), [HUB, BOX2, LAPTOP, NAS]);
    // A relay carries no pair of ordinary nodes that no rule connects.
    assert_eq!(
        pairs(&compiled(none, HUB)),
        [(VPS, BOX2), (VPS, LAPTOP), (VPS, NAS)]
    );
    assert_eq!(
        pairs(&compiled(none, VPS)),
        [(HUB, BOX2), (HUB, LAPTOP), (HUB, NAS)]
    );
}

#[test]
fn a_rule_allows_one_direction_and_what_it_names_and_nothing_more() {
    let text = policy(&[(&["laptop"], &["box2"], &["tcp/22"])]);
    assert_eq!(ingress(&compiled(&text, BOX2)), [(LAPTOP, "tcp/22".to_owned())]);
    // Not the way back, not a neighbour, not the nodes that are peers by their role.
    assert_eq!(ingress(&compiled(&text, LAPTOP)), []);
    assert_eq!(ingress(&compiled(&text, NAS)), []);
    assert_eq!(ingress(&compiled(&text, HUB)), []);
    assert_eq!(forward(&compiled(&text, HUB)), []);
}

// Selectors ----------------------------------------------------------------------------------------------

#[test]
fn a_name_selects_the_node_or_the_spoke_of_that_name() {
    let text = policy(&[
        (&["laptop"], &["box2"], &["tcp/22"]),
        (&["phone-stock"], &["nas"], &["tcp/445"]),
        (&["nas"], &["tv-stock"], &["tcp/8009"]),
    ]);
    assert_eq!(ingress(&compiled(&text, BOX2)), [(LAPTOP, "tcp/22".to_owned())]);
    assert_eq!(ingress(&compiled(&text, NAS)), [(PHONE, "tcp/445".to_owned())]);
    assert_eq!(
        forward(&compiled(&text, HUB)),
        [
            (NAS, TV, M2S, "tcp/8009".to_owned()),
            (PHONE, NAS, S2M, "tcp/445".to_owned())
        ]
    );
}

#[test]
fn a_tag_selects_every_node_and_spoke_that_has_it() {
    // `mobile`: the laptop and the phone. `server`: box2 and the NAS; the invite with that tag is no node
    // yet.
    let text = policy(&[(&["tag:mobile"], &["tag:server"], &["tcp/443"])]);
    let expected = [(LAPTOP, "tcp/443".to_owned()), (PHONE, "tcp/443".to_owned())];
    assert_eq!(ingress(&compiled(&text, BOX2)), expected);
    assert_eq!(ingress(&compiled(&text, NAS)), expected);
    assert_eq!(ingress(&compiled(&text, HUB)), []);
    assert_eq!(
        forward(&compiled(&text, HUB)),
        [
            (PHONE, BOX2, S2M, "tcp/443".to_owned()),
            (PHONE, NAS, S2M, "tcp/443".to_owned())
        ]
    );
    // A tag that no entry has selects nobody, and is no error: tags come and go with the entries.
    let unused = policy(&[(&["tag:printer"], ALL, ALL)]);
    assert_eq!(ingress(&compiled(&unused, BOX2)), []);
}

#[test]
fn a_tag_is_matched_whole() {
    // `serv` is the start of the tag `server`, and `servers` goes on after it: neither is that tag.
    let shorter = policy(&[(&["tag:serv"], &["laptop"], &["icmp"])]);
    assert_eq!(ingress(&compiled(&shorter, LAPTOP)), []);
    let mut mesh = Mesh::home();
    mesh.nodes[4].tags = strings(&["servers"]);
    let text = policy(&[(&["tag:server"], &["laptop"], &["icmp"])]);
    let laptop = compile(&mesh.roster(&text), id(LAPTOP)).expect("the policy compiles");
    assert_eq!(ingress(&laptop), [(BOX2, "icmp".to_owned())]);
    // A name is matched whole too: `box` is no node, and so it is an error and not the start of `box2`.
    let error = compile(&Mesh::home().roster(&policy(&[(&["box"], ALL, ALL)])), id(HUB));
    assert!(matches!(error, Err(PolicyError::Invalid { .. })), "{error:?}");
}

#[test]
fn kind_spoke_selects_the_spokes_and_kind_node_the_nodes() {
    let spokes = policy(&[(&["kind:spoke"], &["nas"], &["icmp"])]);
    let icmp = |sources: &[u16]| -> Vec<(u16, String)> {
        sources
            .iter()
            .map(|&source| (source, "icmp".to_owned()))
            .collect()
    };
    assert_eq!(ingress(&compiled(&spokes, NAS)), icmp(&[PHONE, TABLET, TV]));
    let nodes = policy(&[(&["kind:node"], &["nas"], &["icmp"])]);
    assert_eq!(ingress(&compiled(&nodes, NAS)), icmp(&[HUB, BOX2, LAPTOP]));
    // As a destination: the spokes are reached through their gateways, the nodes at their own filters.
    let to_spokes = policy(&[(&["nas"], &["kind:spoke"], &["icmp"])]);
    assert_eq!(
        forward(&compiled(&to_spokes, HUB)),
        [
            (NAS, PHONE, M2S, "icmp".to_owned()),
            (NAS, TV, M2S, "icmp".to_owned())
        ]
    );
    assert_eq!(
        forward(&compiled(&to_spokes, VPS)),
        [(NAS, TABLET, M2S, "icmp".to_owned())]
    );
    assert_eq!(ingress(&compiled(&to_spokes, BOX2)), []);
    let to_nodes = policy(&[(&["nas"], &["kind:node"], &["icmp"])]);
    assert_eq!(ingress(&compiled(&to_nodes, BOX2)), icmp(&[NAS]));
    assert_eq!(forward(&compiled(&to_nodes, HUB)), []);
}

#[test]
fn the_star_selects_every_spoke_and_every_node_but_the_infra_one() {
    let from_all = policy(&[(ALL, &["nas"], &["icmp"])]);
    let sources: Vec<u16> = ingress(&compiled(&from_all, NAS))
        .iter()
        .map(|rule| rule.0)
        .collect();
    assert_eq!(sources, [HUB, BOX2, LAPTOP, PHONE, TABLET, TV]);
    let to_all = policy(&[(&["nas"], ALL, &["icmp"])]);
    for me in [HUB, BOX2, LAPTOP] {
        assert_eq!(
            ingress(&compiled(&to_all, me)),
            [(NAS, "icmp".to_owned())],
            "{me}"
        );
    }
    assert_eq!(ingress(&compiled(&to_all, VPS)), []);
    // Nothing is a flow from an end to itself.
    assert_eq!(ingress(&compiled(&to_all, NAS)), []);
}

#[test]
fn several_selectors_in_a_list_select_what_any_of_them_does() {
    let text = policy(&[(
        &["laptop", "kind:spoke", "tag:linux"],
        &["nas", "hub"],
        &["tcp/22"],
    )]);
    let ssh = |sources: &[u16]| -> Vec<(u16, String)> {
        sources
            .iter()
            .map(|&source| (source, "tcp/22".to_owned()))
            .collect()
    };
    assert_eq!(
        ingress(&compiled(&text, NAS)),
        ssh(&[BOX2, LAPTOP, PHONE, TABLET, TV])
    );
    assert_eq!(
        ingress(&compiled(&text, HUB)),
        ssh(&[BOX2, LAPTOP, PHONE, TABLET, TV])
    );
    assert_eq!(ingress(&compiled(&text, BOX2)), []);
}

// The infra tag ------------------------------------------------------------------------------------------

#[test]
fn a_member_tagged_infra_matches_neither_the_star_nor_kind_node() {
    for text in [
        DESIGN_EXAMPLE.to_owned(),
        policy(&[(ALL, ALL, ALL)]),
        policy(&[(&["kind:node"], &["kind:node"], ALL)]),
        policy(&[(&["kind:node", "kind:spoke", "*"], &["*", "kind:node"], ALL)]),
    ] {
        // Nothing reaches it, and it reaches nothing: no node admits it and no gateway forwards for it.
        assert_eq!(ingress(&compiled(&text, VPS)), [], "{text}");
        for me in MEMBERS {
            let compiled = compiled(&text, me);
            let sources: Vec<u16> = ingress(&compiled).iter().map(|rule| rule.0).collect();
            assert!(!sources.contains(&VPS), "{me}: {sources:?}\n{text}");
            let through = forward(&compiled);
            assert!(
                through.iter().all(|rule| rule.0 != VPS && rule.1 != VPS),
                "{me}: {through:?}\n{text}"
            );
        }
    }
}

#[test]
fn a_member_tagged_infra_is_selected_by_its_name_and_by_its_tags() {
    let by_name = policy(&[
        (&["laptop"], &["vps"], &["tcp/22"]),
        (&["vps"], &["nas"], &["udp/514"]),
    ]);
    assert_eq!(ingress(&compiled(&by_name, VPS)), [(LAPTOP, "tcp/22".to_owned())]);
    assert_eq!(ingress(&compiled(&by_name, NAS)), [(VPS, "udp/514".to_owned())]);
    let by_tag = policy(&[
        (&["tag:mobile"], &["tag:infra"], &["icmp"]),
        (&["tag:infra"], &["tag:server"], &["udp/514"]),
    ]);
    assert_eq!(
        ingress(&compiled(&by_tag, VPS)),
        [(LAPTOP, "icmp".to_owned()), (PHONE, "icmp".to_owned())]
    );
    assert_eq!(ingress(&compiled(&by_tag, NAS)), [(VPS, "udp/514".to_owned())]);
    // The relay itself may reach its own spoke only when a rule names it.
    let own_spoke = policy(&[(&["vps"], &["tablet-stock"], &["icmp"])]);
    assert_eq!(
        forward(&compiled(&own_spoke, VPS)),
        [(VPS, TABLET, G2S, "icmp".to_owned())]
    );
}

#[test]
fn the_infra_tag_changes_nothing_for_a_spoke() {
    let mut mesh = Mesh::home();
    mesh.spokes[2].tags = strings(&["spoke", "infra"]);
    let roster = mesh.roster(DESIGN_EXAMPLE);
    let box2 = compile(&roster, id(BOX2)).expect("the example compiles");
    assert_eq!(ingress(&box2), star(&[HUB, LAPTOP, NAS, PHONE, TABLET, TV]));
    let hub = compile(&roster, id(HUB)).expect("the example compiles");
    assert!(
        forward(&hub).contains(&(BOX2, TV, M2S, "*".to_owned())),
        "{hub:?}"
    );
}

#[test]
fn the_infra_tag_does_not_hide_a_node_that_is_a_peer_by_its_role() {
    // The tag is about what the rules select. The relay stays a peer of every node, and every pair it must
    // carry stays a pair.
    let text = "version = 1\n";
    assert!(compiled(text, LAPTOP).visible().contains(&id(VPS)));
    assert_eq!(
        pairs(&compiled(text, HUB)),
        [(VPS, BOX2), (VPS, LAPTOP), (VPS, NAS)]
    );
    // On a node without such a role the tag leaves nothing: no rule of `init` selects it.
    let mut mesh = Mesh::home();
    mesh.nodes[4].tags = strings(&["server", "infra"]);
    let roster = mesh.roster(DESIGN_EXAMPLE);
    let nas = compile(&roster, id(NAS)).expect("the example compiles");
    assert_eq!(ids(nas.visible()), [HUB, VPS]);
    assert_eq!(ingress(&nas), []);
    let laptop = compile(&roster, id(LAPTOP)).expect("the example compiles");
    assert_eq!(ids(laptop.visible()), [HUB, VPS, BOX2]);
}

// Ports --------------------------------------------------------------------------------------------------

#[test]
fn the_ports_of_every_rule_that_names_a_pair_are_one_set() {
    let text = policy(&[
        (&["laptop"], &["box2"], &["tcp/22", "tcp/80-90"]),
        (
            &["tag:mobile"],
            &["box2"],
            &["udp/53", "tcp/85-100", "icmp", "tcp/91"],
        ),
        (&["laptop"], &["tag:linux"], &["tcp/23"]),
    ]);
    assert_eq!(
        ingress(&compiled(&text, BOX2)),
        [
            (LAPTOP, "icmp, tcp/22-23, tcp/80-100, udp/53".to_owned()),
            (PHONE, "icmp, tcp/85-100, udp/53".to_owned())
        ]
    );
    // One rule with the star is the star, whatever the others add.
    let with_star = policy(&[
        (&["laptop"], &["box2"], &["tcp/22"]),
        (&["kind:node"], &["tag:server"], ALL),
    ]);
    let box2 = compiled(&with_star, BOX2);
    let from_laptop = box2.ingress().iter().find(|rule| rule.src().node() == id(LAPTOP));
    assert!(from_laptop.is_some_and(|rule| rule.ports().is_all()), "{box2:?}");
}

#[test]
fn every_ports_form_reaches_the_filter_as_what_it_names() {
    let text = policy(&[(
        &["laptop"],
        &["box2"],
        &["icmp", "tcp/22", "udp/53", "tcp/8000-8100", "udp/1-9"],
    )]);
    let box2 = compiled(&text, BOX2);
    let [rule] = box2.ingress() else {
        panic!("{box2:?}");
    };
    let ports = rule.ports();
    assert!(ports.icmp() && !ports.is_all(), "{ports}");
    let tcp: Vec<(u16, u16)> = ports
        .tcp()
        .iter()
        .map(|range| (range.first(), range.last()))
        .collect();
    let udp: Vec<(u16, u16)> = ports
        .udp()
        .iter()
        .map(|range| (range.first(), range.last()))
        .collect();
    assert_eq!(tcp, [(22, 22), (8000, 8100)]);
    assert_eq!(udp, [(1, 9), (53, 53)]);
}

#[test]
fn a_text_filled_to_the_limit_with_rules_and_ports_compiles_into_one_set_for_each_pair() {
    // What the largest policy a roster can carry asks of a node: a rule with a list of thousands of ports,
    // and thousands of rules that each add one port between every two ends. The text stays 8 KiB under
    // the limit, which leaves the roster room for its entries. Every other port is named, so no two ranges
    // merge and the sets are as long as the text can make them.
    //
    // The test checks the sets, not the time: this crate's tests may read no clock. Its running time is the
    // warning all the same. With one merge for each pair of ends it takes a fraction of a second; with a
    // merge after every rule, as the first version had it, it took a minute.
    let budget = Policy::MAX_LEN - 8 * 1024;
    let listed: Vec<u16> = (1..=4000_u16).map(|step| 2 * step).collect();
    let list: Vec<String> = listed.iter().map(|port| format!("\"udp/{port}\"")).collect();
    let mut text = format!(
        "version = 1\n[[allow]]\nsrc = [\"*\"]\ndst = [\"*\"]\nports = [{}]\n",
        list.join(",")
    );
    let mut one_by_one: Vec<u16> = Vec::new();
    for port in (1..=u16::MAX).rev().step_by(2) {
        let rule = format!("[[allow]]\nsrc=[\"*\"]\ndst=[\"*\"]\nports=[\"tcp/{port}\"]\n");
        if text.len() + rule.len() > budget {
            break;
        }
        text.push_str(&rule);
        one_by_one.push(port);
    }
    one_by_one.reverse();
    assert!(
        one_by_one.len() > 1000 && text.len() > budget - 64,
        "{}",
        one_by_one.len()
    );

    let roster = Mesh::home().roster(&text);
    let singles = |ranges: &[hopak_policy::PortRange]| -> Vec<u16> {
        assert!(ranges.iter().all(|range| range.first() == range.last()));
        ranges.iter().map(|range| range.first()).collect()
    };
    for me in MEMBERS {
        let compiled = compile(&roster, id(me)).expect("the policy compiles");
        // The infra relay is named by no rule; every other node admits every other end.
        let sources = if me == VPS { 0 } else { 6 };
        assert_eq!(compiled.ingress().len(), sources, "{me}");
        let admitted = compiled.ingress().iter().map(IngressRule::ports);
        for ports in admitted.chain(compiled.forward().iter().map(ForwardRule::ports)) {
            assert!(!ports.icmp(), "{me}");
            assert_eq!(singles(ports.tcp()), one_by_one, "{me}");
            assert_eq!(singles(ports.udp()), listed, "{me}");
        }
    }
    let reach = Reachability::of(&roster).expect("the policy compiles");
    assert_eq!(reach.flows().count(), 7 * 6);
    // Against the same policy without its last rule, the difference is that rule's port for every pair.
    let cut = text.rfind("[[allow]]").expect("the text has rules");
    let shorter = Reachability::of(&Mesh::home().roster(text.get(..cut).expect("char boundary")))
        .expect("the policy compiles");
    let difference = shorter.diff(&reach);
    assert_eq!(difference.closed(), []);
    assert_eq!(difference.opened().len(), 7 * 6);
    let opened = format!("tcp/{}", one_by_one[0]);
    assert!(
        difference
            .opened()
            .iter()
            .all(|flow| flow.ports().to_string() == opened),
        "{opened}"
    );
}

// Spokes behind a gateway --------------------------------------------------------------------------------

#[test]
fn a_gateway_enforces_every_flow_of_its_spokes_in_both_directions() {
    let text = policy(&[
        (&["phone-stock"], &["box2"], &["tcp/22"]),
        (&["box2"], &["phone-stock"], &["udp/5000-5010"]),
        (&["phone-stock"], &["hub"], &["icmp"]),
        (&["hub"], &["phone-stock"], &["tcp/8080"]),
        (&["phone-stock"], &["tv-stock"], &["tcp/7000"]),
        (&["phone-stock"], &["tablet-stock"], &["tcp/9000"]),
    ]);
    let hub = compiled(&text, HUB);
    assert_eq!(
        forward(&hub),
        [
            (HUB, PHONE, G2S, "tcp/8080".to_owned()),
            (BOX2, PHONE, M2S, "udp/5000-5010".to_owned()),
            (PHONE, BOX2, S2M, "tcp/22".to_owned()),
            (PHONE, TABLET, S2M, "tcp/9000".to_owned()),
            (PHONE, TV, S2S, "tcp/7000".to_owned()),
        ]
    );
    // What the spoke sends to its gateway's own address is the gateway's ingress, not forwarding.
    assert_eq!(ingress(&hub), [(PHONE, "icmp".to_owned())]);
    let from_phone = hub.ingress()[0].src();
    assert_eq!(from_phone.gateway(), Some(id(HUB)));

    // The destination filters the spoke's address again, and the other gateway lets it through to its own.
    assert_eq!(ingress(&compiled(&text, BOX2)), [(PHONE, "tcp/22".to_owned())]);
    let vps = compiled(&text, VPS);
    assert_eq!(forward(&vps), [(PHONE, TABLET, M2S, "tcp/9000".to_owned())]);
    assert_eq!(ingress(&vps), []);
    // The way back has no rule, so neither gateway has one.
    assert!(
        !forward(&hub).iter().any(|rule| rule.0 == TABLET || rule.0 == TV),
        "{hub:?}"
    );
}

#[test]
fn a_forward_rule_carries_both_ends_with_their_addresses() {
    let text = policy(&[(&["box2"], &["phone-stock"], &["udp/5000"])]);
    let roster = Mesh::home().roster(&text);
    let hub = compile(&roster, id(HUB)).expect("the policy compiles");
    let [rule] = hub.forward() else {
        panic!("{hub:?}");
    };
    assert_eq!(rule.direction(), M2S);
    assert_eq!((rule.src().node(), rule.src().gateway()), (id(BOX2), None));
    assert_eq!(
        (rule.dst().node(), rule.dst().gateway()),
        (id(PHONE), Some(id(HUB)))
    );
    assert_eq!(rule.src().v4(), Ipv4Addr::new(100, 80, 7, 3));
    assert_eq!(rule.dst().v4(), Ipv4Addr::new(100, 80, 7, 20));
    assert_eq!(rule.dst().v6(), roster.address_plan().ula().app(id(PHONE)));
    assert_eq!(rule.ports().to_string(), "udp/5000");
}

#[test]
fn a_node_without_spokes_forwards_nothing_and_a_gateway_only_for_its_own() {
    for me in [BOX2, LAPTOP, NAS] {
        assert_eq!(forward(&compiled(DESIGN_EXAMPLE, me)), [], "{me}");
    }
    let hub = forward(&compiled(DESIGN_EXAMPLE, HUB));
    let own = [PHONE, TV];
    assert!(
        hub.iter()
            .all(|rule| own.contains(&rule.0) || own.contains(&rule.1)),
        "{hub:?}"
    );
    // No rule is listed twice, and none is the flow from a spoke to its own gateway.
    let ends: BTreeSet<(u16, u16)> = hub.iter().map(|rule| (rule.0, rule.1)).collect();
    assert_eq!(ends.len(), hub.len());
    assert!(!ends.iter().any(|&(_, dst)| dst == HUB), "{ends:?}");
}

#[test]
fn a_lapsed_spoke_is_compiled_like_any_other_and_can_be_taken_out() {
    // This crate is given no clock: the phone's entry lapsed at second 1, and it is still compiled.
    let mut mesh = Mesh::home();
    mesh.spokes[0].not_after = 1;
    let roster = mesh.roster(DESIGN_EXAMPLE);
    assert!(roster.spokes()[0].is_expired(1.into()));
    let box2 = compile(&roster, id(BOX2)).expect("the example compiles");
    assert_eq!(box2, compiled(DESIGN_EXAMPLE, BOX2));
    assert_eq!(ingress(&box2), star(&[HUB, LAPTOP, NAS, PHONE, TABLET, TV]));

    // The netmap builder, which has the clock, removes it.
    let lapsed = BTreeSet::from([id(PHONE)]);
    assert_eq!(
        ingress(&box2.without(&lapsed)),
        star(&[HUB, LAPTOP, NAS, TABLET, TV])
    );
    let hub = compile(&roster, id(HUB)).expect("the example compiles");
    let before = forward(&hub);
    let after = hub.clone().without(&lapsed);
    let kept: Vec<_> = before
        .iter()
        .filter(|rule| rule.0 != PHONE && rule.1 != PHONE)
        .cloned()
        .collect();
    assert_eq!(forward(&after), kept);
    // Of the hub's twenty rules, eleven name the phone.
    assert_eq!(kept.len(), 9);
    assert_eq!(ingress(&after), star(&[BOX2, LAPTOP, NAS, TABLET, TV]));
    // Nothing else changes: spokes are in neither the peer set nor a relay's pairs.
    assert_eq!(
        (after.visible(), after.relay_pairs()),
        (hub.visible(), hub.relay_pairs())
    );
}

#[test]
fn without_removes_a_node_from_every_part() {
    let hub = compiled(DESIGN_EXAMPLE, HUB);
    let gone = BTreeSet::from([id(BOX2), id(TV)]);
    let after = hub.without(&gone);
    assert_eq!(ids(after.visible()), [VPS, LAPTOP, NAS]);
    assert_eq!(ingress(&after), star(&[LAPTOP, NAS, PHONE, TABLET]));
    assert_eq!(pairs(&after), [(VPS, LAPTOP), (VPS, NAS), (LAPTOP, NAS)]);
    let through = forward(&after);
    assert!(
        through
            .iter()
            .all(|rule| ![BOX2, TV].contains(&rule.0) && ![BOX2, TV].contains(&rule.1)),
        "{through:?}"
    );
    let ends: Vec<(u16, u16)> = through.iter().map(|rule| (rule.0, rule.1)).collect();
    assert_eq!(
        ends,
        [
            (HUB, PHONE),
            (LAPTOP, PHONE),
            (NAS, PHONE),
            (PHONE, LAPTOP),
            (PHONE, NAS),
            (PHONE, TABLET),
            (TABLET, PHONE)
        ]
    );
    // Removing nobody changes nothing.
    let hub = compiled(DESIGN_EXAMPLE, HUB);
    assert_eq!(hub.clone().without(&BTreeSet::new()), hub);
}

// Visibility ---------------------------------------------------------------------------------------------

#[test]
fn two_ordinary_nodes_are_peers_exactly_when_a_rule_connects_them_in_either_direction() {
    let text = policy(&[(&["laptop"], &["box2"], &["tcp/22"])]);
    assert_eq!(ids(compiled(&text, BOX2).visible()), [HUB, VPS, LAPTOP]);
    // The laptop needs the entry too, though nothing may reach it: a session has two ends.
    assert_eq!(ids(compiled(&text, LAPTOP).visible()), [HUB, VPS, BOX2]);
    assert_eq!(ids(compiled(&text, NAS).visible()), [HUB, VPS]);
}

#[test]
fn each_of_the_three_roles_alone_makes_a_node_a_peer_of_every_node() {
    // DESIGN.md section 8.3: relays, the coordinator host and gateways. A witness is no such role.
    for (roles, always) in [
        (RELAY, true),
        (GATEWAY, true),
        (COORDINATOR, true),
        (WITNESS, false),
        (0, false),
    ] {
        let mut mesh = Mesh::home();
        // The hub keeps the gateway role for its spokes and gives up the rest; the VPS gives up all.
        mesh.nodes[0].roles = GATEWAY;
        mesh.nodes[1].roles = GATEWAY;
        mesh.nodes[4].roles = roles;
        let roster = mesh.roster("version = 1\n");
        let seen_by = |me: u16| ids(compile(&roster, id(me)).expect("the policy compiles").visible());
        let expected: &[u16] = if always { &[HUB, VPS, NAS] } else { &[HUB, VPS] };
        assert_eq!(seen_by(LAPTOP), expected, "{roles}");
        let expected: &[u16] = if always {
            &[HUB, VPS, BOX2, LAPTOP]
        } else {
            &[HUB, VPS]
        };
        assert_eq!(seen_by(NAS), expected, "{roles}");
    }
}

#[test]
fn a_flow_with_a_spoke_makes_no_peer_but_the_gateway_which_is_one_anyway() {
    let text = policy(&[(&["phone-stock"], &["nas"], &["tcp/445"])]);
    let nas = compiled(&text, NAS);
    assert_eq!(ids(nas.visible()), [HUB, VPS]);
    assert!(!nas.visible().contains(&id(PHONE)));
    // The gateway holds the destination as a peer, as it holds every node.
    assert!(compiled(&text, HUB).visible().contains(&id(NAS)));
}

#[test]
fn visibility_is_symmetric_and_never_holds_the_node_itself_or_a_spoke() {
    let policies = [
        DESIGN_EXAMPLE.to_owned(),
        "version = 1\n".to_owned(),
        policy(&[(&["laptop"], &["box2"], &["tcp/22"])]),
        policy(&[
            (&["tag:server"], &["tag:mobile"], &["icmp"]),
            (&["vps"], &["nas"], ALL),
        ]),
        policy(&[(&["kind:spoke"], &["nas"], ALL)]),
    ];
    for text in policies {
        let visible: Vec<(u16, BTreeSet<NodeId>)> = MEMBERS
            .iter()
            .map(|&me| (me, compiled(&text, me).visible().clone()))
            .collect();
        for (me, seen) in &visible {
            assert!(!seen.contains(&id(*me)), "{me}\n{text}");
            assert!(
                seen.iter().all(|node| MEMBERS.contains(&node.get())),
                "{seen:?}\n{text}"
            );
            for (other, seen_by_other) in &visible {
                assert_eq!(
                    seen.contains(&id(*other)),
                    seen_by_other.contains(&id(*me)),
                    "{me} and {other}\n{text}"
                );
            }
        }
    }
}

// Relay pairs --------------------------------------------------------------------------------------------

#[test]
fn a_relay_carries_the_pairs_that_are_peers_with_their_transport_addresses() {
    let text = policy(&[(&["laptop"], &["box2"], &["tcp/22"])]);
    let roster = Mesh::home().roster(&text);
    let hub = compile(&roster, id(HUB)).expect("the policy compiles");
    // The VPS is a peer of every node; of the ordinary nodes only the laptop and box2 are connected.
    assert_eq!(
        pairs(&hub),
        [(VPS, BOX2), (VPS, LAPTOP), (VPS, NAS), (BOX2, LAPTOP)]
    );
    let ula = roster.address_plan().ula();
    for pair in hub.relay_pairs() {
        let (a, b) = pair.nodes();
        assert!(a < b, "{pair:?}");
        let expected = (
            ula.transport(id(HUB), a).unwrap(),
            ula.transport(id(HUB), b).unwrap(),
        );
        assert_eq!(pair.transports(), expected);
    }
    // The transport prefix of relay 1 is subnet 0x1001, and each address ends in the node's id.
    let [.., last] = hub.relay_pairs() else {
        panic!("{hub:?}");
    };
    let (box2, laptop) = last.transports();
    assert!(box2.to_string().ends_with(":1001::3"), "{box2}");
    assert!(laptop.to_string().ends_with(":1001::4"), "{laptop}");

    // The other relay has the same pairs of ordinary nodes in its own prefix, and the hub in place of itself.
    let vps = compile(&roster, id(VPS)).expect("the policy compiles");
    assert_eq!(
        pairs(&vps),
        [(HUB, BOX2), (HUB, LAPTOP), (HUB, NAS), (BOX2, LAPTOP)]
    );
    let (hub_end, box2_end) = vps.relay_pairs()[0].transports();
    assert!(hub_end.to_string().ends_with(":1002::1"), "{hub_end}");
    assert!(box2_end.to_string().ends_with(":1002::3"), "{box2_end}");
}

#[test]
fn only_a_relay_has_pairs_and_never_one_with_itself_or_a_spoke() {
    for me in [BOX2, LAPTOP, NAS] {
        assert_eq!(pairs(&compiled(DESIGN_EXAMPLE, me)), [], "{me}");
    }
    // A gateway without the relay role forwards for its spokes and relays nothing.
    let mut mesh = Mesh::home();
    mesh.nodes[1].roles = GATEWAY;
    let roster = mesh.roster(DESIGN_EXAMPLE);
    let vps = compile(&roster, id(VPS)).expect("the example compiles");
    assert_eq!(pairs(&vps), []);
    assert_ne!(forward(&vps), []);
    // A relay without spokes relays and forwards nothing.
    mesh.nodes[2].roles = RELAY;
    let roster = mesh.roster(DESIGN_EXAMPLE);
    let box2 = compile(&roster, id(BOX2)).expect("the example compiles");
    assert_eq!(forward(&box2), []);
    let relayed = pairs(&box2);
    assert_eq!(
        relayed,
        [
            (HUB, VPS),
            (HUB, LAPTOP),
            (HUB, NAS),
            (VPS, LAPTOP),
            (VPS, NAS),
            (LAPTOP, NAS)
        ]
    );
    assert!(
        relayed
            .iter()
            .all(|&(a, b)| a != BOX2 && b != BOX2 && a < PHONE && b < PHONE)
    );
}

// Names and the roster -----------------------------------------------------------------------------------

#[test]
fn only_a_member_compiles_a_policy() {
    let roster = Mesh::home().roster(DESIGN_EXAMPLE);
    // A spoke, an open invite and an id the roster does not hold.
    for node in [PHONE, NEWBOX, 9] {
        let error = compile(&roster, id(node)).expect_err("no member has this id");
        assert_eq!(error, PolicyError::NotAMember { node: id(node) });
    }
    let error = compile(&roster, id(PHONE)).expect_err("a spoke compiles nothing");
    assert_eq!(error.to_string(), "node 20 is not a member of the roster");
}

/// The error of the home mesh under a policy, which must be the same for every node that compiles it.
fn refused(text: &str) -> PolicyError {
    let roster = Mesh::home().roster(text);
    let error = compile(&roster, id(HUB)).expect_err("the policy is refused");
    for me in [VPS, BOX2, LAPTOP, NAS, PHONE, 9] {
        // Even a node id that is no member gets the policy's error: the text is judged first.
        assert_eq!(compile(&roster, id(me)), Err(error.clone()), "{me}");
    }
    error
}

#[test]
fn a_name_the_roster_does_not_hold_is_an_error_with_its_line_and_key() {
    let text = policy(&[
        (&["laptop"], &["box2"], &["tcp/22"]),
        (&["laptop", "nas-2"], &["box2"], &["tcp/22"]),
    ]);
    let error = refused(&text);
    let PolicyError::Invalid { line, place, fault } = &error else {
        panic!("{error:?}");
    };
    assert_eq!((*line, *place), (9, Place::Allow { index: 1 }));
    let Fault::UnknownName { key, item, name } = fault else {
        panic!("{fault:?}");
    };
    assert_eq!((*key, *item, name.as_str()), ("src", Some(1), "nas-2"));
    assert_eq!(
        error.to_string(),
        "policy line 9: allow[1]: src[1] names \"nas-2\", which the roster does not hold"
    );

    let as_destination = policy(&[(&["laptop"], &["printer"], &["tcp/631"])]);
    let error = refused(&as_destination);
    assert_eq!(
        error.to_string(),
        "policy line 5: allow[0]: dst[0] names \"printer\", which the roster does not hold"
    );
}

#[test]
fn of_several_names_the_roster_does_not_hold_the_first_in_the_order_of_the_tables_is_named() {
    // Rules come before tests wherever they stand in the text, an earlier rule before a later one, `src`
    // before `dst` whichever is written first, and an earlier entry of a list before a later one. Which
    // fault is named does not change what a node does; it is pinned so that every node, `check` and the
    // reachability name the same one.
    let text = |names: &[&str; 6]| {
        let [test_src, test_dst, dst, first_src, second_src, later_src] = names;
        format!(
            concat!(
                "version = 1\n",
                "[[test]]\nsrc = \"{}\"\ndeny = [\"{}:icmp\"]\n",
                "[[allow]]\ndst = [\"{}\"]\nsrc = [\"{}\", \"{}\"]\nports = [\"*\"]\n",
                "[[allow]]\nsrc = [\"{}\"]\ndst = [\"*\"]\nports = [\"*\"]\n",
            ),
            test_src, test_dst, dst, first_src, second_src, later_src
        )
    };
    let mut names = ["ghost-0", "ghost-1", "ghost-2", "ghost-3", "ghost-4", "ghost-5"];
    // The name at each position is put right in turn, in the order in which the faults are named.
    let steps = [
        (3, "policy line 7: allow[0]: src[0] names \"ghost-3\""),
        (4, "policy line 7: allow[0]: src[1] names \"ghost-4\""),
        (2, "policy line 6: allow[0]: dst[0] names \"ghost-2\""),
        (5, "policy line 10: allow[1]: src[0] names \"ghost-5\""),
        (0, "policy line 3: test[0]: src names \"ghost-0\""),
        (1, "policy line 4: test[0]: deny[0] names \"ghost-1\""),
    ];
    for (position, message) in steps {
        let error = refused(&text(&names));
        assert_eq!(
            error.to_string(),
            format!("{message}, which the roster does not hold")
        );
        names[position] = "nas";
    }
    let roster = Mesh::home().roster(&text(&names));
    let _ok = compile(&roster, id(HUB)).expect("valid names compile");
}

#[test]
fn a_policy_that_does_not_parse_is_the_same_error_for_every_node() {
    let error = refused("version = 2\n");
    assert_eq!(
        error.to_string(),
        "policy line 1: version 2 is not supported: this release reads version 1"
    );
    let error = refused("");
    assert_eq!(error.to_string(), "policy line 1: version is missing");
    let error = refused("version = 1\n[[allow]]\nsrc = [\"role:relay\"]\ndst = [\"*\"]\nports = [\"*\"]\n");
    assert!(matches!(error, PolicyError::Invalid { line: 3, .. }), "{error:?}");
    let error = refused("version = 1\n[[allow\n");
    assert!(matches!(error, PolicyError::Syntax { .. }), "{error:?}");
}

// A policy that cannot be used -----------------------------------------------------------------------------

#[test]
fn without_rules_is_the_value_of_the_text_without_a_rule_for_every_node() {
    // Texts that cannot be used for four reasons, a usable one and the empty policy: the value without rules
    // reads none of them and is the value of `version = 1` for every member.
    let texts = [
        "version = 2\n",
        "version = 1\n[[allow\n",
        "version = 1\n[[allow]]\nsrc = [\"printer\"]\ndst = [\"*\"]\nports = [\"*\"]\n",
        "",
        Policy::INIT,
        "version = 1\n",
    ];
    for text in texts {
        let roster = Mesh::home().roster(text);
        for me in MEMBERS {
            let without = Compiled::without_rules(&roster, id(me)).expect("every member has a value");
            assert_eq!(without, compiled("version = 1\n", me), "{me} under {text:?}");
        }
    }
}

#[test]
fn without_rules_a_relay_keeps_the_pairs_that_need_no_flow() {
    // ISSUES #20: under a text that cannot be used, the relays still carry the sessions with the relays,
    // the coordinator host and the gateways, as under a text without a rule.
    let roster = Mesh::home().roster("version = 2\n");
    let hub = Compiled::without_rules(&roster, id(HUB)).expect("the hub is a member");
    assert_eq!(pairs(&hub), [(VPS, BOX2), (VPS, LAPTOP), (VPS, NAS)]);
    assert_eq!(ids(hub.visible()), [VPS, BOX2, LAPTOP, NAS]);
    let vps = Compiled::without_rules(&roster, id(VPS)).expect("the relay is a member");
    assert_eq!(pairs(&vps), [(HUB, BOX2), (HUB, LAPTOP), (HUB, NAS)]);
    let box2 = Compiled::without_rules(&roster, id(BOX2)).expect("box2 is a member");
    assert_eq!(ids(box2.visible()), [HUB, VPS]);
    assert_eq!(
        (ingress(&box2), forward(&box2), pairs(&box2)),
        (vec![], vec![], vec![])
    );
    // The transport addresses are those of the compiled value.
    let ula = roster.address_plan().ula();
    for pair in hub.relay_pairs() {
        let (a, b) = pair.nodes();
        let transport = |node| {
            ula.transport(id(HUB), node)
                .expect("a relay prefix holds every node")
        };
        assert_eq!(pair.transports(), (transport(a), transport(b)));
    }
}

#[test]
fn without_rules_fails_only_for_a_node_that_is_no_member() {
    let roster = Mesh::home().roster("version = 2\n");
    for node in [PHONE, NEWBOX, 7, 65_534] {
        let error = Compiled::without_rules(&roster, id(node)).expect_err("no member");
        assert_eq!(error, WithoutRulesError::NotAMember { node: id(node) });
        assert_eq!(
            error.to_string(),
            format!("node {node} is not a member of the roster")
        );
        // It is the error `compile` gives for the same node under a usable text, under the same name.
        let usable = compile(&Mesh::home().roster(Policy::INIT), id(node)).expect_err("no member");
        assert_eq!(PolicyError::from(error), usable);
    }
}

#[test]
fn the_name_of_an_open_invite_is_known_and_selects_nobody() {
    // `newbox` is invited and no member yet. Rules about it are no mistake, and they allow nothing.
    let text = policy(&[
        (&["newbox"], &["nas"], &["tcp/445"]),
        (&["laptop"], &["newbox"], &["tcp/22"]),
    ]);
    for me in MEMBERS {
        let compiled = compiled(&text, me);
        assert_eq!(ingress(&compiled), [], "{me}");
        assert_eq!(forward(&compiled), [], "{me}");
    }
    assert_eq!(ids(compiled(&text, NAS).visible()), [HUB, VPS]);
    // Nor do the tags of the invite select it.
    let by_tag = policy(&[(&["tag:server"], &["laptop"], &["icmp"])]);
    assert_eq!(
        ingress(&compiled(&by_tag, LAPTOP)),
        [(BOX2, "icmp".to_owned()), (NAS, "icmp".to_owned())]
    );
}

#[test]
fn a_test_with_a_name_the_roster_does_not_hold_fails_the_policy_for_every_node() {
    let text = format!(
        "{}\n[[test]]\nsrc = \"printer\"\ndeny = [\"nas:tcp/445\"]\n",
        Policy::INIT
    );
    let error = refused(&text);
    assert_eq!(
        error.to_string(),
        "policy line 14: test[0]: src names \"printer\", which the roster does not hold"
    );
}

// Determinism --------------------------------------------------------------------------------------------

#[test]
fn compiling_twice_gives_the_same_bytes() {
    let text = policy(&[
        (
            &["kind:node", "tag:mobile"],
            &["tag:server", "hub"],
            &["tcp/22", "udp/53", "icmp"],
        ),
        (
            &["kind:spoke"],
            &["box2", "tv-stock", "tablet-stock"],
            &["tcp/80-90", "tcp/85"],
        ),
        (&["vps"], ALL, &["udp/514"]),
    ]);
    for me in MEMBERS {
        // Two rosters decoded from the same payload, as on two nodes, and two runs on one of them.
        let (first, second) = (Mesh::home().roster(&text), Mesh::home().roster(&text));
        assert_eq!(first.payload(), second.payload());
        let runs = [
            compile(&first, id(me)).expect("the policy compiles"),
            compile(&first, id(me)).expect("the policy compiles"),
            compile(&second, id(me)).expect("the policy compiles"),
        ];
        let written: Vec<String> = runs.iter().map(|run| format!("{run:?}")).collect();
        assert_eq!(written[0].as_bytes(), written[1].as_bytes(), "{me}");
        assert_eq!(written[0].as_bytes(), written[2].as_bytes(), "{me}");
        assert_eq!((&runs[0], &runs[0]), (&runs[1], &runs[2]), "{me}");
    }
}

#[test]
fn the_order_of_the_roster_lists_does_not_reach_the_output() {
    let text = policy(&[
        (
            &["kind:node", "tag:mobile"],
            &["tag:server", "hub"],
            &["tcp/22", "udp/53"],
        ),
        (&["kind:spoke"], ALL, &["tcp/80-90"]),
    ]);
    let mut reversed = Mesh::home();
    reversed.nodes.reverse();
    reversed.spokes.reverse();
    let (listed, reversed) = (Mesh::home().roster(&text), reversed.roster(&text));
    assert_ne!(listed.payload(), reversed.payload());
    for me in MEMBERS {
        let (a, b) = (compile(&listed, id(me)), compile(&reversed, id(me)));
        assert_eq!(a, b, "{me}");
        let compiled = a.expect("the policy compiles");
        // Every list follows the node ids.
        let sources: Vec<NodeId> = compiled.ingress().iter().map(|rule| rule.src().node()).collect();
        assert!(
            sources.is_sorted() && sources.array_windows::<2>().all(|[a, b]| a != b),
            "{sources:?}"
        );
        let through: Vec<(NodeId, NodeId)> = compiled
            .forward()
            .iter()
            .map(|rule| (rule.src().node(), rule.dst().node()))
            .collect();
        assert!(through.is_sorted(), "{through:?}");
        let relayed: Vec<(NodeId, NodeId)> = compiled.relay_pairs().iter().map(RelayPair::nodes).collect();
        assert!(relayed.is_sorted(), "{relayed:?}");
    }
}

#[test]
fn a_compiled_policy_is_a_roster_matter_alone() {
    // The same members under two serials and two writers compile to the same value.
    let text = policy(&[(&["laptop"], &["box2"], &["tcp/22"])]);
    let mut wire = Mesh::home().wire(&text);
    let first = Roster::from_payload(hopak_proto::signed::encode_payload(&wire).unwrap()).unwrap();
    wire.serial += 1;
    wire.writer = "another".into();
    let second = Roster::from_payload(hopak_proto::signed::encode_payload(&wire).unwrap()).unwrap();
    assert_eq!(compile(&first, id(BOX2)), compile(&second, id(BOX2)));
}

// Any text in a roster -----------------------------------------------------------------------------------

/// What the fuzz target asserts, here on the stable toolchain: a text inside a roster is usable as a whole
/// or not at all, with one verdict for every member and every use, and a compiled policy is the
/// reachability seen from its node.
fn check_verdicts(text: &str) -> Result<(), TestCaseError> {
    let roster = Mesh::home().roster(text);
    let verdicts: Vec<Result<Compiled, PolicyError>> =
        MEMBERS.iter().map(|&me| compile(&roster, id(me))).collect();
    let refused = verdicts.iter().find_map(|verdict| verdict.as_ref().err());
    let Some(error) = refused else {
        prop_assert!(Policy::parse(text).is_ok());
        prop_assert!(check(&roster).is_ok());
        let reach = Reachability::of(&roster).expect("a policy that compiles has a reachability");
        for compiled in verdicts.iter().flatten() {
            let me = compiled.me();
            prop_assert!(!compiled.visible().contains(&me));
            for rule in compiled.ingress() {
                prop_assert_eq!(rule.ports(), &reach.ports(rule.src().node(), me));
            }
            for rule in compiled.forward() {
                prop_assert_eq!(rule.ports(), &reach.ports(rule.src().node(), rule.dst().node()));
            }
        }
        return Ok(());
    };
    for verdict in &verdicts {
        prop_assert_eq!(verdict.as_ref().err(), Some(error));
    }
    let (checked, reached) = (check(&roster).err(), Reachability::of(&roster).err());
    prop_assert_eq!(checked.as_ref(), Some(error));
    prop_assert_eq!(reached.as_ref(), Some(error));
    // A text that does not parse fails with the parser's error; one that parses fails on a name.
    let unknown_name = matches!(
        error,
        PolicyError::Invalid {
            fault: Fault::UnknownName { .. },
            ..
        }
    );
    let parse_error = Policy::parse(text).err();
    prop_assert_eq!(parse_error.is_none(), unknown_name, "{:?}", error);
    prop_assert!(
        parse_error.is_none_or(|parse_error| &parse_error == error),
        "{:?}",
        error
    );
    Ok(())
}

#[test]
fn the_fuzz_seeds_compile_on_the_home_mesh() {
    let seeds = [
        DESIGN_EXAMPLE,
        EVERY_FORM,
        include_str!("../fuzz/corpus/policy/inline"),
    ];
    for seed in seeds {
        let roster = Mesh::home().roster(seed);
        for me in MEMBERS {
            assert!(compile(&roster, id(me)).is_ok(), "{me}\n{seed}");
        }
        assert!(check(&roster).is_ok(), "{seed}");
    }
}

proptest! {
    #[test]
    fn a_damaged_policy_is_one_verdict_for_every_node_and_every_use(text in damaged()) {
        check_verdicts(&text)?;
    }

    // `(?s)` lets the dot stand for a line break too.
    #[test]
    fn any_text_is_one_verdict_for_every_node_and_every_use(text in "(?s).{0,200}") {
        check_verdicts(&text)?;
    }
}

#[test]
fn crypto_09_adversarial_bitplane_roster_aborts_cleanly_with_too_complex_and_interns_ports() {
    use std::fmt::Write as _;

    // Construct the CRYPTO-09 attack shape: a valid < 85 KiB roster with one 4 000-range rule plus 14 tag
    // bit-plane rules across 160 nodes so (src, dst) pairs generate thousands of distinct rule-index
    // combinations (> 4 096 cache entries and > MAX_MERGE_STEPS merge work).
    let mut text = String::from("version = 1\n[[allow]]\nsrc = [\"*\"]\ndst = [\"*\"]\nports = [");
    for step in 1..=4_000_u16 {
        write!(text, "\"udp/{}\",", 2 * step).expect("string grows");
    }
    text.push_str("]\n");
    for bit in 0..8_u8 {
        writeln!(
            text,
            "[[allow]]\nsrc = [\"tag:b{bit}\"]\ndst = [\"*\"]\nports = [\"tcp/{}\"]",
            100 + u16::from(bit)
        )
        .expect("string grows");
        writeln!(
            text,
            "[[allow]]\nsrc = [\"*\"]\ndst = [\"tag:b{bit}\"]\nports = [\"tcp/{}\"]",
            200 + u16::from(bit)
        )
        .expect("string grows");
    }

    let mut mesh = Mesh::default();
    for id_num in 1..=160_u16 {
        let mut tags = Vec::new();
        for bit in 0..8_u8 {
            if (id_num >> bit) & 1 == 1 {
                tags.push(format!("b{bit}"));
            }
        }
        mesh.nodes.push(common::Node {
            id: id_num,
            name: format!("n{id_num}"),
            tags,
            roles: if id_num == 1 {
                COORDINATOR | RELAY | GATEWAY
            } else {
                0
            },
        });
    }
    let roster = mesh.roster(&text);
    assert!(roster.payload().len() < 85 * 1024, "{}", roster.payload().len());

    // Reachability across all 160 * 160 pairs hits the hard merge budget cleanly without OOM.
    let err = Reachability::of(&roster).expect_err("adversarial bit-plane roster must abort");
    assert!(
        matches!(
            err,
            PolicyError::TooComplex { steps, limit }
                if steps > limit && limit == hopak_policy::MAX_MERGE_STEPS
        ),
        "{err:?}"
    );

    // Interning deduplication: two distinct rule combinations producing identical port sets share the same
    // underlying Arc<[PortRange]> allocation.
    let dedup_policy = concat!(
        "version = 1\n",
        "[[allow]]\nsrc = [\"laptop\"]\ndst = [\"nas\"]\nports = [\"tcp/80\", \"tcp/443\"]\n",
        "[[allow]]\nsrc = [\"laptop\"]\ndst = [\"nas\"]\nports = [\"tcp/443\"]\n",
        "[[allow]]\nsrc = [\"box2\"]\ndst = [\"nas\"]\nports = [\"tcp/80\"]\n",
        "[[allow]]\nsrc = [\"box2\"]\ndst = [\"nas\"]\nports = [\"tcp/443\"]\n",
    );
    let nas = compile(&Mesh::home().roster(dedup_policy), id(NAS)).expect("compiles");
    let from_box2 = nas
        .ingress()
        .iter()
        .find(|r| r.src().node() == id(BOX2))
        .expect("box2 rule");
    let from_laptop = nas
        .ingress()
        .iter()
        .find(|r| r.src().node() == id(LAPTOP))
        .expect("laptop rule");
    assert_eq!(from_box2.ports(), from_laptop.ports());
    assert!(
        std::ptr::eq(
            from_box2.ports().tcp().as_ptr(),
            from_laptop.ports().tcp().as_ptr()
        ),
        "identical merged port unions must share one interned Arc<[PortRange]>"
    );
}
