//! The differential test of DESIGN.md section 14: generated meshes and policies, with the crate's answers
//! compared to those of the reference evaluator in `common`, a second and deliberately simple reading of
//! "may A reach B on this port" straight from the rule text.
//!
//! Every enforcement point must agree with the reference for every pair and every probe: the destination
//! filter of a node, and the forward rules of each gateway a flow passes. The peer sets, the relay pairs,
//! the reachability, its difference and the test runner are checked against the same reference.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "workspace member integration test"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use hopak_policy::{
    Cause, Compiled, Expectation, ForwardDirection, PortSpec, Ports, Reachability, RelayPair, check, compile,
};
use hopak_proto::{NodeId, Roster};
use proptest::prelude::*;

use common::{
    Case, Mesh, RELAY, RuleText, Service, case, id, implicitly_closed, lets_through, linked, may_reach,
    names_both, passes_the_filter, probes, probes_of, sees,
};

/// The policy of a case compiled for every member of its mesh.
fn compile_all(mesh: &Mesh, roster: &Roster) -> BTreeMap<u16, Compiled> {
    let compiled = |node: &common::Node| {
        (
            node.id,
            compile(roster, id(node.id)).expect("a valid case compiles"),
        )
    };
    mesh.nodes.iter().map(compiled).collect()
}

/// What a member's destination filter says of a source and a service.
fn ingress_allows(compiled: &Compiled, src: u16, service: Service) -> bool {
    let from_src: Vec<_> = compiled
        .ingress()
        .iter()
        .filter(|rule| rule.src().node() == id(src))
        .collect();
    assert!(from_src.len() <= 1, "one rule per source: {from_src:?}");
    from_src
        .first()
        .is_some_and(|rule| lets_through(rule.ports(), service))
}

/// What a gateway's forward rules say of a flow, which must be listed under the direction given.
fn forward_allows(compiled: &Compiled, src: u16, dst: u16, way: ForwardDirection, service: Service) -> bool {
    let between: Vec<_> = compiled
        .forward()
        .iter()
        .filter(|rule| rule.src().node() == id(src) && rule.dst().node() == id(dst))
        .collect();
    assert!(between.len() <= 1, "one rule per pair: {between:?}");
    between.first().is_some_and(|rule| {
        assert_eq!(rule.direction(), way, "{rule:?}");
        lets_through(rule.ports(), service)
    })
}

/// The verdict of every place that enforces the flow from `src` to `dst`, each with its name.
fn enforced(
    mesh: &Mesh,
    compiled: &BTreeMap<u16, Compiled>,
    src: u16,
    dst: u16,
    service: Service,
) -> Vec<(String, bool)> {
    let mut verdicts = Vec::new();
    let (src_gateway, dst_gateway) = (mesh.gateway_of(src), mesh.gateway_of(dst));
    match dst_gateway {
        // A node filters for itself.
        None => verdicts.push((
            format!("ingress of {dst}"),
            ingress_allows(&compiled[&dst], src, service),
        )),
        // A spoke cannot filter: its gateway does, also for what the gateway itself sends.
        Some(gateway) => {
            let way = if src == gateway {
                ForwardDirection::GatewayToSpoke
            } else if src_gateway == Some(gateway) {
                ForwardDirection::SpokeToSpoke
            } else {
                ForwardDirection::MeshToSpoke
            };
            let verdict = forward_allows(&compiled[&gateway], src, dst, way, service);
            verdicts.push((format!("forward of {gateway}, to its spoke"), verdict));
        }
    }
    // What a spoke sends past its gateway is judged there first.
    if let Some(gateway) = src_gateway
        && dst != gateway
        && dst_gateway != Some(gateway)
    {
        let verdict = forward_allows(
            &compiled[&gateway],
            src,
            dst,
            ForwardDirection::SpokeToMesh,
            service,
        );
        verdicts.push((format!("forward of {gateway}, from its spoke"), verdict));
    }
    verdicts
}

/// The ports of a flow in a list of `(source, destination, ports)`, or the empty set.
fn ports_between(flows: &BTreeMap<(u16, u16), Ports>, src: u16, dst: u16) -> Ports {
    flows.get(&(src, dst)).cloned().unwrap_or_default()
}

fn flow_map(flows: &[hopak_policy::Flow]) -> BTreeMap<(u16, u16), Ports> {
    let entry = |flow: &hopak_policy::Flow| ((flow.src().get(), flow.dst().get()), flow.ports().clone());
    let map: BTreeMap<_, _> = flows.iter().map(entry).collect();
    assert_eq!(map.len(), flows.len(), "one entry per pair: {flows:?}");
    map
}

/// The first rule, in the order of the text, that allows any probe of `ports` from `src` to `dst` that the
/// implicit rule leaves to the rules.
fn first_rule_allowing(mesh: &Mesh, rules: &[RuleText], src: u16, dst: u16, ports: &str) -> Option<usize> {
    let asked: Vec<Service> = probes_of(ports)
        .into_iter()
        .filter(|&service| !implicitly_closed(mesh, src, dst, service))
        .collect();
    rules.iter().position(|rule| {
        names_both(mesh, rule, src, dst)
            && asked
                .iter()
                .any(|&service| rule.ports.iter().any(|own| common::carries(own, service)))
    })
}

/// The id of the member or spoke with this name, or `None` for an invite.
fn end_named(mesh: &Mesh, name: &str) -> Option<u16> {
    mesh.ends().into_iter().find(|&end| mesh.name_of(end) == name)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn every_enforcement_point_agrees_with_the_reference(case in case()) {
        let Case { mesh, rules, .. } = &case;
        let roster = mesh.roster(&case.text());
        let compiled = compile_all(mesh, &roster);
        let probes = probes();
        for &src in &mesh.ends() {
            for &dst in &mesh.ends() {
                if src == dst {
                    continue;
                }
                for &service in &probes {
                    let expected = may_reach(mesh, rules, src, dst, service);
                    let verdicts = enforced(mesh, &compiled, src, dst, service);
                    prop_assert!(!verdicts.is_empty());
                    for (place, verdict) in verdicts {
                        prop_assert_eq!(
                            verdict, expected,
                            "{} -> {} {:?} at the {}\n{}", src, dst, service, place, case.text()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_compiled_policy_holds_nothing_but_what_its_node_enforces(case in case()) {
        let Case { mesh, .. } = &case;
        let roster = mesh.roster(&case.text());
        let plan = roster.address_plan();
        for (&me, compiled) in &compile_all(mesh, &roster) {
            prop_assert_eq!(compiled.me(), id(me));
            let party_is_right = |party: hopak_policy::Party| {
                let node = party.node().get();
                party.gateway().map(NodeId::get) == mesh.gateway_of(node)
                    && party.is_spoke() == mesh.spoke(node).is_some()
                    && plan.app(party.node()) == Ok((party.v4(), party.v6()))
            };
            // The destination filter: one rule per source in rising order, never empty, never for itself.
            let sources: Vec<u16> = compiled.ingress().iter().map(|rule| rule.src().node().get()).collect();
            prop_assert!(sources.array_windows::<2>().all(|[a, b]| a < b), "{:?}", sources);
            for rule in compiled.ingress() {
                prop_assert!(rule.src().node() != id(me) && !rule.ports().is_empty(), "{:?}", rule);
                prop_assert!(party_is_right(rule.src()), "{:?}", rule);
            }
            // The forward rules: one per pair in rising order, each with a spoke of this gateway at an end,
            // none for what the spoke sends to the gateway itself.
            let ends: Vec<(u16, u16)> = compiled
                .forward()
                .iter()
                .map(|rule| (rule.src().node().get(), rule.dst().node().get()))
                .collect();
            prop_assert!(ends.array_windows::<2>().all(|[a, b]| a < b), "{:?}", ends);
            for rule in compiled.forward() {
                let (src, dst) = (rule.src().node().get(), rule.dst().node().get());
                let is_mine = |end| mesh.gateway_of(end) == Some(me);
                let expected = match (is_mine(src), is_mine(dst)) {
                    (true, true) => ForwardDirection::SpokeToSpoke,
                    (true, false) => ForwardDirection::SpokeToMesh,
                    (false, true) if src == me => ForwardDirection::GatewayToSpoke,
                    (false, true) => ForwardDirection::MeshToSpoke,
                    (false, false) => return Err(TestCaseError::fail(format!("{rule:?} on {me}"))),
                };
                prop_assert_eq!(rule.direction(), expected, "{:?}", rule);
                prop_assert!(dst != me && src != dst && !rule.ports().is_empty(), "{:?}", rule);
                prop_assert!(party_is_right(rule.src()) && party_is_right(rule.dst()), "{:?}", rule);
            }
            if mesh.spokes.iter().all(|spoke| spoke.gateway != me) {
                prop_assert_eq!(compiled.forward(), []);
            }
        }
    }

    #[test]
    fn the_peer_sets_and_the_relay_pairs_agree_with_the_reference(case in case()) {
        let Case { mesh, rules, .. } = &case;
        let roster = mesh.roster(&case.text());
        let ula = roster.address_plan().ula();
        let members: BTreeSet<u16> = mesh.nodes.iter().map(|node| node.id).collect();
        for (&me, compiled) in &compile_all(mesh, &roster) {
            let visible: BTreeSet<u16> = compiled.visible().iter().map(|node| node.get()).collect();
            let expected: BTreeSet<u16> =
                members.iter().copied().filter(|&other| sees(mesh, rules, me, other)).collect();
            prop_assert_eq!(&visible, &expected, "the peers of {}\n{}", me, case.text());

            let nodes = compiled.relay_pairs().iter().map(RelayPair::nodes);
            let pairs: Vec<(u16, u16)> = nodes.map(|(a, b)| (a.get(), b.get())).collect();
            let is_relay = mesh.node(me).is_some_and(|node| node.roles & RELAY != 0);
            let mut expected = Vec::new();
            for &a in members.iter().filter(|&&a| is_relay && a != me) {
                for &b in members.iter().filter(|&&b| b > a && b != me) {
                    if sees(mesh, rules, a, b) {
                        expected.push((a, b));
                    }
                }
            }
            prop_assert_eq!(&pairs, &expected, "the pairs of {}\n{}", me, case.text());
            for pair in compiled.relay_pairs() {
                let (a, b) = pair.nodes();
                let transports = (ula.transport(id(me), a).unwrap(), ula.transport(id(me), b).unwrap());
                prop_assert_eq!(pair.transports(), transports);
            }
        }
        // A session needs an entry at both ends.
        for &a in &members {
            for &b in &members {
                prop_assert_eq!(sees(mesh, rules, a, b), sees(mesh, rules, b, a));
                prop_assert_eq!(linked(mesh, rules, a, b), linked(mesh, rules, b, a));
            }
        }
    }

    #[test]
    fn reachability_and_its_difference_agree_with_the_reference(case in case()) {
        let Case { mesh, rules, newer_mesh, newer_rules, .. } = &case;
        let older = Reachability::of(&mesh.roster(&case.text())).expect("a valid case");
        let newer = Reachability::of(&newer_mesh.roster(&case.newer_text())).expect("a valid case");
        let difference = older.diff(&newer);
        let (opened, closed) = (flow_map(difference.opened()), flow_map(difference.closed()));
        let all_ends: BTreeSet<u16> = mesh.ends().into_iter().chain(newer_mesh.ends()).collect();
        let probes = probes();
        for &src in &all_ends {
            for &dst in &all_ends {
                let (before, after) = (older.ports(id(src), id(dst)), newer.ports(id(src), id(dst)));
                let (opens, closes) = (ports_between(&opened, src, dst), ports_between(&closed, src, dst));
                for &service in &probes {
                    let was = may_reach(mesh, rules, src, dst, service);
                    let is = may_reach(newer_mesh, newer_rules, src, dst, service);
                    prop_assert_eq!(lets_through(&before, service), was, "{} -> {} {:?}", src, dst, service);
                    prop_assert_eq!(lets_through(&after, service), is, "{} -> {} {:?}", src, dst, service);
                    let (opened, closed) = (lets_through(&opens, service), lets_through(&closes, service));
                    prop_assert_eq!(opened, is && !was, "{} -> {} {:?}", src, dst, service);
                    prop_assert_eq!(closed, was && !is, "{} -> {} {:?}", src, dst, service);
                }
            }
        }
        // The listing is the same reachability, pair by pair, and a policy does not differ from itself.
        let listed: Vec<hopak_policy::Flow> = older.flows().collect();
        for (&(src, dst), ports) in &flow_map(&listed) {
            prop_assert_eq!(ports, &older.ports(id(src), id(dst)));
            prop_assert!(!ports.is_empty());
        }
        prop_assert!(older.diff(&older).is_empty());
        prop_assert_eq!(difference.is_empty(), opened.is_empty() && closed.is_empty());
        prop_assert_eq!(difference.to_string().lines().count(), (opened.len() + closed.len()).max(1));
    }

    #[test]
    fn the_test_runner_agrees_with_the_reference(case in case()) {
        let Case { mesh, rules, tests, .. } = &case;
        let failures = check(&mesh.roster(&case.text())).expect("a valid case");
        // What must fail, in the order of the text: for each test its `allow` entries, then its `deny`.
        let mut expected = Vec::new();
        for (index, test) in tests.iter().enumerate() {
            let src = end_named(mesh, &test.src);
            let wanted = [(Expectation::Allow, &test.allow), (Expectation::Deny, &test.deny)];
            for (expectation, targets) in wanted {
                for (dst_name, ports) in targets {
                    let dst = end_named(mesh, dst_name);
                    // An invite is no end: nothing is allowed from it or to it.
                    let allowed = |service| match (src, dst) {
                        (Some(src), Some(dst)) => passes_the_filter(mesh, rules, src, dst, service),
                        _ => false,
                    };
                    let asked = probes_of(ports);
                    let holds = match expectation {
                        Expectation::Allow => asked.iter().all(|&service| allowed(service)),
                        Expectation::Deny => !asked.iter().any(|&service| allowed(service)),
                    };
                    if !holds {
                        expected.push((index, expectation, dst_name.clone(), ports.clone(), src, dst));
                    }
                }
            }
        }
        let found: Vec<_> = failures
            .iter()
            .map(|failure| (failure.test(), failure.expected(), failure.dst().to_string(), failure.ports()))
            .collect();
        // The entry is compared as a value: `tcp/22-22` in the text is `tcp/22`.
        let spec = |ports: &str| ports.parse::<PortSpec>().expect("a generated ports entry");
        let wanted: Vec<_> = expected
            .iter()
            .map(|(index, expectation, dst, ports, _, _)| (*index, *expectation, dst.clone(), spec(ports)))
            .collect();
        prop_assert_eq!(&found, &wanted, "{}", case.text());

        // Each failure names what decided it.
        for (failure, (_, _, _, ports, src, dst)) in failures.iter().zip(&expected) {
            prop_assert_eq!(failure.src().as_str(), tests[failure.test()].src.as_str());
            match (failure.cause(), src, dst) {
                (Cause::OpenInvite { name }, _, _) => {
                    prop_assert!(src.is_none() || dst.is_none());
                    prop_assert!(mesh.invites.iter().any(|invite| invite.name == name.as_str()));
                    prop_assert_eq!(failure.expected(), Expectation::Allow);
                }
                (Cause::Implicit { closed, reserved }, Some(src), Some(dst)) => {
                    // The implicit rule is judged first, and it decides when it closes any probe asked.
                    prop_assert_eq!(failure.expected(), Expectation::Allow);
                    let asked = probes_of(ports);
                    prop_assert!(asked.iter().any(|&service| implicitly_closed(mesh, *src, *dst, service)));
                    for service in probes() {
                        let shut = asked.contains(&service) && implicitly_closed(mesh, *src, *dst, service);
                        prop_assert_eq!(lets_through(closed, service), shut, "{:?}", service);
                        let reserved_port = match service {
                            Service::Icmp => false,
                            Service::Tcp(port) | Service::Udp(port) => {
                                if mesh.spoke(*src).is_some() {
                                    common::RESERVED.contains(&port)
                                } else {
                                    port == 53
                                }
                            }
                        };
                        prop_assert_eq!(lets_through(reserved, service), reserved_port, "{:?}", service);
                    }
                }
                (Cause::NoRule { missing, allowed }, Some(src), Some(dst)) => {
                    prop_assert_eq!(failure.expected(), Expectation::Allow);
                    for service in probes_of(ports) {
                        prop_assert!(!implicitly_closed(mesh, *src, *dst, service), "{:?}", service);
                        let reached = may_reach(mesh, rules, *src, *dst, service);
                        prop_assert_eq!(lets_through(missing, service), !reached);
                        prop_assert_eq!(lets_through(allowed, service), reached);
                    }
                    prop_assert!(!missing.is_empty());
                }
                (Cause::Rule { rule, ports: decided, .. }, Some(src), Some(dst)) => {
                    prop_assert_eq!(failure.expected(), Expectation::Deny);
                    prop_assert_eq!(Some(*rule), first_rule_allowing(mesh, rules, *src, *dst, ports));
                    let decisive = &rules[*rule];
                    for service in probes() {
                        let by_rule = probes_of(ports).contains(&service)
                            && !implicitly_closed(mesh, *src, *dst, service)
                            && decisive.ports.iter().any(|own| common::carries(own, service));
                        prop_assert_eq!(lets_through(decided, service), by_rule, "{:?}", service);
                    }
                }
                (cause, src, dst) => {
                    return Err(TestCaseError::fail(format!("{cause:?} for {src:?} -> {dst:?}")));
                }
            }
        }
    }

    #[test]
    fn without_rules_is_the_compiled_text_without_a_rule(case in case()) {
        // Whatever the text, and the generated one is usable: the value without rules is that of
        // `version = 1` for every member (DESIGN.md section 8.2, ISSUES #20).
        let Case { mesh, .. } = &case;
        let roster = mesh.roster(&case.text());
        let bare = mesh.roster("version = 1\n");
        for node in &mesh.nodes {
            let without = Compiled::without_rules(&roster, id(node.id)).expect("a member has a value");
            prop_assert_eq!(&without, &compile(&bare, id(node.id)).expect("the bare text compiles"));
        }
    }

    #[test]
    fn compiling_is_a_function_of_the_roster(case in case()) {
        let Case { mesh, .. } = &case;
        let text = case.text();
        // Two rosters from one payload, as two nodes hold them, and the lists of the roster turned around.
        let (first, second) = (mesh.roster(&text), mesh.roster(&text));
        let mut turned = mesh.clone();
        turned.nodes.reverse();
        turned.spokes.reverse();
        let turned = turned.roster(&text);
        for node in &mesh.nodes {
            let me = id(node.id);
            let compiled = compile(&first, me).expect("a valid case compiles");
            let again = compile(&second, me).expect("a valid case compiles");
            prop_assert_eq!(format!("{compiled:?}").into_bytes(), format!("{again:?}").into_bytes());
            prop_assert_eq!(&compiled, &again);
            prop_assert_eq!(&compiled, &compile(&turned, me).expect("a valid case compiles"));
        }
    }
}
