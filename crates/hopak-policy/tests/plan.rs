//! Reachability and its difference between two rosters, which `policy plan` prints (DESIGN.md section
//! 8.2): what a new policy text, a new entry, a removed entry and a changed tag open and close, in what
//! order, and how it is written for the terminal.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use hopak_policy::{Flow, Policy, PolicyError, ReachDiff, Reachability};

use common::{DESIGN_EXAMPLE, Mesh, Spoke, id, policy, strings};

const ALL: &[&str] = &["*"];

fn reach(mesh: &Mesh, text: &str) -> Reachability {
    Reachability::of(&mesh.roster(text)).unwrap_or_else(|error| panic!("{error}\n{text}"))
}

/// The difference between two policy texts on the home mesh.
fn diff(old: &str, new: &str) -> ReachDiff {
    reach(&Mesh::home(), old).diff(&reach(&Mesh::home(), new))
}

fn lines(flows: &[Flow]) -> Vec<String> {
    flows.iter().map(ToString::to_string).collect()
}

// Reachability -------------------------------------------------------------------------------------------

#[test]
fn reachability_lists_what_every_pair_may_do() {
    let text = policy(&[
        (&["laptop"], &["box2", "nas"], &["tcp/22"]),
        (&["tag:mobile"], &["box2"], &["icmp"]),
        (&["nas"], &["phone-stock"], &["udp/5000"]),
    ]);
    let reach = reach(&Mesh::home(), &text);
    let flows: Vec<Flow> = reach.flows().collect();
    // In the order of source and destination node id.
    assert_eq!(
        lines(&flows),
        [
            "laptop -> box2: icmp, tcp/22",
            "laptop -> nas: tcp/22",
            "nas -> phone-stock: udp/5000",
            "phone-stock -> box2: icmp",
        ]
    );
    let first = &flows[0];
    assert_eq!((first.src(), first.dst()), (id(4), id(3)));
    assert_eq!(
        (first.src_name().as_str(), first.dst_name().as_str()),
        ("laptop", "box2")
    );
    assert_eq!(first.ports().to_string(), "icmp, tcp/22");

    assert_eq!(reach.ports(id(4), id(3)).to_string(), "icmp, tcp/22");
    // No rule, the other direction, a node and itself, an invite and an id nobody has: nothing.
    for (src, dst) in [(3, 6), (3, 4), (4, 4), (5, 3), (4, 5), (9, 3), (4, 9)] {
        assert!(reach.ports(id(src), id(dst)).is_empty(), "{src} -> {dst}");
    }
}

#[test]
fn reachability_under_the_policy_of_init_leaves_out_the_infra_relay_alone() {
    let reach = reach(&Mesh::home(), Policy::INIT);
    // Four nodes and three spokes reach one another on everything: seven ends, six others each.
    let flows: Vec<Flow> = reach.flows().collect();
    assert_eq!(flows.len(), 42);
    assert!(flows.iter().all(|flow| flow.ports().is_all()), "{flows:?}");
    assert!(
        flows
            .iter()
            .all(|flow| flow.src() != id(2) && flow.dst() != id(2)),
        "{flows:?}"
    );
}

#[test]
fn what_a_new_spoke_reaches_is_the_flows_from_it() {
    // `spoke add` prints this (DESIGN.md section 8.1).
    let reach = reach(&Mesh::home(), DESIGN_EXAMPLE);
    let from_phone: Vec<String> = reach
        .flows()
        .filter(|flow| flow.src_name().as_str() == "phone-stock")
        .map(|flow| flow.to_string())
        .collect();
    assert_eq!(
        from_phone,
        [
            "phone-stock -> hub: *",
            "phone-stock -> box2: *",
            "phone-stock -> laptop: *",
            "phone-stock -> nas: *",
            "phone-stock -> tablet-stock: *",
            "phone-stock -> tv-stock: *",
        ]
    );
}

#[test]
fn a_policy_that_cannot_be_used_has_no_reachability() {
    let error = Reachability::of(&Mesh::home().roster("version = 1\n[[allow]]\n")).expect_err("no src");
    assert!(matches!(error, PolicyError::Invalid { line: 2, .. }), "{error:?}");
    let unknown = policy(&[(&["printer"], ALL, ALL)]);
    let error = Reachability::of(&Mesh::home().roster(&unknown)).expect_err("no printer");
    assert!(matches!(error, PolicyError::Invalid { line: 4, .. }), "{error:?}");
}

// The difference -----------------------------------------------------------------------------------------

#[test]
fn the_same_policy_changes_nothing() {
    let same = diff(DESIGN_EXAMPLE, DESIGN_EXAMPLE);
    assert!(same.is_empty(), "{same}");
    assert_eq!(same.opened(), []);
    assert_eq!(same.closed(), []);
    assert_eq!(same.to_string(), "no change in reachability");
    // Another text that allows the same is no change: the difference is over flows, not over texts.
    let reworded = policy(&[
        (&["kind:spoke", "kind:node"], &["kind:spoke"], ALL),
        (
            &["kind:spoke", "kind:node"],
            &["kind:node"],
            &["udp/1-65535", "icmp", "tcp/1-65535"],
        ),
    ]);
    assert!(diff(DESIGN_EXAMPLE, &reworded).is_empty());
    // Nor are tests a change.
    assert!(diff(DESIGN_EXAMPLE, Policy::INIT).is_empty());
}

#[test]
fn narrowing_a_rule_closes_what_it_no_longer_allows() {
    // The plan of milestone 2: spokes keep SSH to box2 and lose the rest.
    let narrowed = policy(&[
        (&["kind:node"], ALL, ALL),
        (&["kind:spoke"], &["box2"], &["tcp/22"]),
    ]);
    let plan = diff(Policy::INIT, &narrowed);
    assert_eq!(plan.opened(), []);
    // Each of three spokes had six destinations; box2 keeps one port.
    assert_eq!(plan.closed().len(), 18);
    let phone: Vec<String> = lines(plan.closed())
        .into_iter()
        .filter(|line| line.starts_with("phone-stock"))
        .collect();
    assert_eq!(
        phone,
        [
            "phone-stock -> hub: *",
            "phone-stock -> box2: icmp, tcp/1-21, tcp/23-65535, udp/1-65535",
            "phone-stock -> laptop: *",
            "phone-stock -> nas: *",
            "phone-stock -> tablet-stock: *",
            "phone-stock -> tv-stock: *",
        ]
    );
    let text = plan.to_string();
    assert_eq!(text.lines().count(), 18);
    assert!(text.lines().all(|line| line.starts_with("- ")), "{text}");
    assert!(
        text.starts_with("- phone-stock -> hub: *\n- phone-stock -> box2: icmp, tcp/1-21, tcp/23-65535,"),
        "{text}"
    );
    assert!(!text.ends_with('\n'), "{text:?}");

    // The way back opens exactly what was closed.
    let back = diff(&narrowed, Policy::INIT);
    assert_eq!(back.closed(), []);
    assert_eq!(back.opened(), plan.closed());
    assert!(back.to_string().lines().all(|line| line.starts_with("+ ")));
}

#[test]
fn a_pair_that_loses_and_gains_ports_is_listed_on_both_sides() {
    let old = policy(&[(&["laptop"], &["box2"], &["tcp/22", "tcp/80"])]);
    let new = policy(&[(&["laptop"], &["box2"], &["tcp/22", "tcp/443"])]);
    let plan = diff(&old, &new);
    assert_eq!(lines(plan.closed()), ["laptop -> box2: tcp/80"]);
    assert_eq!(lines(plan.opened()), ["laptop -> box2: tcp/443"]);
    assert!(!plan.is_empty(), "{plan}");
    // What stays allowed is on neither side, and the closed line of a pair comes first.
    assert_eq!(
        plan.to_string(),
        "- laptop -> box2: tcp/80\n+ laptop -> box2: tcp/443"
    );
}

#[test]
fn the_lines_follow_source_and_destination_node_id() {
    let old = policy(&[
        (&["nas"], &["box2"], &["tcp/1"]),
        (&["phone-stock"], &["hub"], &["tcp/2"]),
        (&["box2"], &["laptop"], &["tcp/3"]),
    ]);
    let new = policy(&[
        (&["hub"], &["tv-stock"], &["tcp/4"]),
        (&["box2"], &["laptop"], &["tcp/5"]),
        (&["box2"], &["hub"], &["tcp/6"]),
        (&["vps"], &["nas"], &["tcp/7"]),
    ]);
    assert_eq!(
        diff(&old, &new).to_string(),
        concat!(
            "+ hub -> tv-stock: tcp/4\n",
            "+ vps -> nas: tcp/7\n",
            "+ box2 -> hub: tcp/6\n",
            "- box2 -> laptop: tcp/3\n",
            "+ box2 -> laptop: tcp/5\n",
            "- nas -> box2: tcp/1\n",
            "- phone-stock -> hub: tcp/2",
        )
    );
}

#[test]
fn a_new_spoke_opens_its_flows_under_an_unchanged_text() {
    let mut grown = Mesh::home();
    grown.spokes.push(Spoke {
        id: 23,
        name: "watch-stock".to_owned(),
        tags: strings(&["spoke"]),
        gateway: 1,
        not_after: 0,
    });
    let plan = reach(&Mesh::home(), Policy::INIT).diff(&reach(&grown, Policy::INIT));
    assert_eq!(plan.closed(), []);
    // Seven ends reach it and it reaches seven.
    assert_eq!(plan.opened().len(), 14);
    assert!(
        plan.opened()
            .iter()
            .all(|flow| flow.ports().is_all() && (flow.src() == id(23)) != (flow.dst() == id(23))),
        "{plan}"
    );
    let text = plan.to_string();
    assert!(
        text.starts_with("+ hub -> watch-stock: *\n+ box2 -> watch-stock: *\n"),
        "{text}"
    );
    assert!(text.ends_with("+ watch-stock -> tv-stock: *"), "{text}");
}

#[test]
fn a_removed_node_closes_its_flows_and_keeps_its_name_in_the_report() {
    let mut shrunk = Mesh::home();
    shrunk.nodes.retain(|node| node.name != "nas");
    let plan = reach(&Mesh::home(), Policy::INIT).diff(&reach(&shrunk, Policy::INIT));
    assert_eq!(plan.opened(), []);
    // Six ends reached the NAS and it reached six.
    assert_eq!(plan.closed().len(), 12);
    let text = plan.to_string();
    assert!(
        text.starts_with("- hub -> nas: *\n- box2 -> nas: *\n- laptop -> nas: *\n- nas -> hub: *\n"),
        "{text}"
    );
    assert!(text.lines().all(|line| line.contains("nas")), "{text}");
}

#[test]
fn a_renamed_node_is_the_same_node_under_its_new_name() {
    let mut renamed = Mesh::home();
    renamed.nodes[3].name = "thinkpad".to_owned();
    let old = policy(&[(&["laptop"], &["box2"], &["tcp/22"])]);
    let new = policy(&[(&["thinkpad"], &["box2"], &["tcp/22", "tcp/80"])]);
    let plan = reach(&Mesh::home(), &old).diff(&reach(&renamed, &new));
    // The node id is what is followed: port 22 stayed, port 80 opened.
    assert_eq!(plan.to_string(), "+ thinkpad -> box2: tcp/80");
    let back = reach(&renamed, &new).diff(&reach(&Mesh::home(), &old));
    assert_eq!(back.to_string(), "- laptop -> box2: tcp/80");
}

#[test]
fn a_changed_tag_changes_what_a_tag_rule_allows() {
    let text = policy(&[(&["tag:mobile"], &["tag:server"], &["tcp/443"])]);
    let mut retagged = Mesh::home();
    retagged.nodes[4].tags = Vec::new();
    retagged.spokes[2].tags = strings(&["spoke", "mobile"]);
    let plan = reach(&Mesh::home(), &text).diff(&reach(&retagged, &text));
    // The NAS is no server any more, and the TV is mobile now.
    assert_eq!(
        plan.to_string(),
        concat!(
            "- laptop -> nas: tcp/443\n",
            "- phone-stock -> nas: tcp/443\n",
            "+ tv-stock -> box2: tcp/443",
        )
    );
}

#[test]
fn tagging_a_node_infra_takes_it_out_of_the_policy_of_init() {
    let mut tagged = Mesh::home();
    tagged.nodes[4].tags = strings(&["server", "infra"]);
    let plan = reach(&Mesh::home(), Policy::INIT).diff(&reach(&tagged, Policy::INIT));
    assert_eq!(plan.opened(), []);
    assert_eq!(plan.closed().len(), 12);
    assert!(
        plan.closed()
            .iter()
            .all(|flow| flow.src() == id(6) || flow.dst() == id(6)),
        "{plan}"
    );
}

#[test]
fn an_invite_that_became_a_member_opens_what_the_rules_about_its_name_and_tags_say() {
    // Before: `newbox` is invited, and the rule that names it allows nothing yet.
    let text = policy(&[
        (&["newbox"], &["nas"], &["tcp/445"]),
        (&["laptop"], &["tag:server"], &["tcp/22"]),
    ]);
    let mut joined = Mesh::home();
    let invite = joined.invites.pop().expect("the home mesh has an invite");
    joined.nodes.push(common::Node {
        id: invite.id,
        name: invite.name,
        tags: invite.tags,
        roles: 0,
    });
    let plan = reach(&Mesh::home(), &text).diff(&reach(&joined, &text));
    assert_eq!(
        plan.to_string(),
        "+ laptop -> newbox: tcp/22\n+ newbox -> nas: tcp/445"
    );
}
