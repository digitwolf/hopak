//! The text of table `inet wgmesh` for the fixture netmaps and for a newcomer's bootstrap tunnel:
//! snapshots of the whole text, and the order rules of DESIGN.md sections 3.4 and 8.3 asserted line by line.
//!
//! A snapshot is a file under `tests/snapshots`. When the text changes on purpose, run the tests with
//! `WGMESH_BLESS=1` to rewrite the files, and review the difference like code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::PathBuf;

use common::{BOX, GW2, HUB, KIOSK, NEWBOX, STOCK, Scene, T0, TABLET, VPS, node, tunnel};
use wgmesh_core::{DeviceId, IpNet};
use wgmesh_host::{BootstrapHost, FilterParams, HostState};
use wgmesh_proto::{MeshId, Ula};

/// A policy with port rules: what nodes and spokes may reach, narrowed.
const PORTS: &str = r#"version = 1

[[allow]]
src   = ["kind:node"]
dst   = ["*"]
ports = ["icmp", "tcp/22", "tcp/80-90", "udp/60000-61000"]

[[allow]]
src   = ["kind:spoke"]
dst   = ["hub"]
ports = ["tcp/22"]

[[allow]]
src   = ["phone-stock"]
dst   = ["kiosk", "box"]
ports = ["icmp", "tcp/443"]
"#;

fn filter_of(scene: &Scene, me: u8, held: &[u8], now: u64) -> String {
    let netmap = scene.netmap(me, held, now);
    HostState::from_netmap(&netmap, FilterParams::default())
        .filter()
        .as_str()
        .to_owned()
}

fn snapshot(name: &str, text: &str) {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "snapshots", name]
        .iter()
        .collect();
    if std::env::var_os("WGMESH_BLESS").is_some() {
        std::fs::write(&path, text).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}; run with WGMESH_BLESS=1 to write it", path.display()));
    assert!(
        expected == text,
        "{} differs from the generated text; run with WGMESH_BLESS=1 to rewrite it\n{text}",
        path.display()
    );
}

/// The rules of one chain, without its declaration line.
fn chain<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    let start = format!("\tchain {name} {{");
    let mut lines = text.lines().skip_while(|line| *line != start).skip(1);
    let rules: Vec<&str> = lines
        .by_ref()
        .take_while(|line| *line != "\t}")
        .map(str::trim)
        .collect();
    rules
        .into_iter()
        .filter(|line| !line.starts_with("type "))
        .collect()
}

fn position(rules: &[&str], needle: &str) -> usize {
    rules
        .iter()
        .position(|rule| rule.contains(needle))
        .unwrap_or_else(|| panic!("no rule holds {needle:?}:\n{}", rules.join("\n")))
}

#[test]
fn the_hub_with_its_spokes_and_an_open_invite() {
    let scene = Scene::home().with_invite();
    snapshot("hub.nft", &filter_of(&scene, HUB, &[STOCK, KIOSK], T0 + 60));
}

#[test]
fn an_ordinary_node() {
    snapshot("box.nft", &filter_of(&Scene::home(), BOX, &[], T0 + 60));
}

#[test]
fn a_relay_that_is_no_coordinator_host() {
    snapshot("vps.nft", &filter_of(&Scene::home(), VPS, &[], T0 + 60));
}

#[test]
fn a_second_gateway_with_its_spoke() {
    snapshot("gw2.nft", &filter_of(&Scene::home(), GW2, &[TABLET], T0 + 60));
}

#[test]
fn the_hub_under_port_rules() {
    let scene = Scene::home().with_policy(PORTS);
    snapshot("hub-ports.nft", &filter_of(&scene, HUB, &[STOCK, KIOSK], T0 + 60));
}

#[test]
fn the_hub_under_a_policy_that_cannot_be_used() {
    let scene = Scene::home().with_policy("version = 1\n[[allow]]\nsrc = [\"nobody\"]\n");
    let netmap = scene.netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    assert!(netmap.policy().fault().is_some(), "the text is refused");
    let text = HostState::from_netmap(&netmap, FilterParams::default())
        .filter()
        .as_str()
        .to_owned();
    snapshot("hub-no-rules.nft", &text);
    // No flow is allowed: the input chain holds the implicit rules and the final drop, and nothing that
    // names a port set of the policy.
    let input = chain(&text, "input");
    assert!(
        !input.iter().any(|rule| rule.contains("tcp dport 1-65535")),
        "{input:#?}"
    );
}

#[test]
fn the_text_is_the_same_for_the_same_netmap() {
    let scene = Scene::home().with_invite();
    assert_eq!(
        filter_of(&scene, HUB, &[STOCK, KIOSK], T0 + 60),
        filter_of(&scene, HUB, &[STOCK, KIOSK], T0 + 60)
    );
}

#[test]
fn the_script_replaces_the_table_in_one_file() {
    let text = filter_of(&Scene::home(), BOX, &[], T0 + 60);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .take(3)
        .collect();
    assert_eq!(
        lines,
        [
            "table inet wgmesh",
            "delete table inet wgmesh",
            "table inet wgmesh {"
        ]
    );
    assert!(
        text.contains("\tset pinned {\n\t\ttype ipv6_addr\n\t\tflags timeout\n\t}\n"),
        "{text}"
    );
}

#[test]
fn loopback_comes_first_and_the_final_rule_drops() {
    let text = filter_of(&Scene::home(), HUB, &[STOCK, KIOSK], T0 + 60);
    let input = chain(&text, "input");
    assert_eq!(input.first(), Some(&"iif \"lo\" accept"));
    assert_eq!(input.last(), Some(&"drop"));
}

#[test]
fn the_input_chain_keeps_the_order_of_the_outline() {
    let text = filter_of(&Scene::home().with_invite(), HUB, &[STOCK, KIOSK], T0 + 60);
    let input = chain(&text, "input");
    let order = [
        "iif \"lo\" accept",
        "ip saddr 100.80.7.0/24 drop",
        "ip6 saddr fd63:dcd:2966::/48 drop",
        "return",
        "@pinned",
        "ip daddr != 100.80.7.1 drop",
        "ct state related accept",
        "ct state established ct direction reply accept",
        "ip6 saddr fd63:dcd:2966:1002::/64 udp dport 51821 accept",
        "udp sport 8766 udp dport 8766 accept",
        "tcp dport 8767 accept",
        "tcp dport 8765 accept",
        "th dport { 53, 8765, 8766, 8767 } drop",
        "icmp type 8 accept",
        "ip saddr 100.80.7.20",
    ];
    let positions: Vec<usize> = order.iter().map(|needle| position(&input, needle)).collect();
    assert!(positions.is_sorted(), "{positions:?}\n{}", input.join("\n"));
}

#[test]
fn mesh_sources_are_dropped_on_every_interface_but_ours() {
    let hub = filter_of(&Scene::home(), HUB, &[STOCK, KIOSK], T0 + 60);
    assert!(
        hub.contains("iifname != { \"wgm0\", \"wgm-gw0\" } ip saddr 100.80.7.0/24 drop"),
        "{hub}"
    );
    // A node without the spoke device does not exempt an interface of that name.
    let node = filter_of(&Scene::home(), BOX, &[], T0 + 60);
    assert!(
        node.contains("iifname != \"wgm0\" ip6 saddr fd63:dcd:2966::/48 drop"),
        "{node}"
    );
    let named: Vec<&str> = ["input", "output"]
        .into_iter()
        .flat_map(|name| chain(&node, name))
        .filter(|rule| rule.contains("wgm-gw0"))
        .collect();
    assert_eq!(named, Vec::<&str>::new(), "{node}");
    // Its forward chain still takes what enters or leaves a `wgm-gw0`, as a former gateway's may with its
    // spokes (ISSUES #55): to the final drop, not to ufw.
    assert_eq!(
        chain(&node, "forward").first(),
        Some(&"iifname != { \"wgm0\", \"wgm-gw0\" } oifname != { \"wgm0\", \"wgm-gw0\" } return"),
        "{node}"
    );
    assert_eq!(chain(&node, "forward").last(), Some(&"drop"), "{node}");
}

#[test]
fn transport_addresses_take_nested_wireguard_on_the_mesh_device_alone() {
    let text = filter_of(&Scene::home(), BOX, &[], T0 + 60);
    let input = chain(&text, "input");
    // Box holds two relays, the hub and the vps, so it has a transport address in each prefix.
    let transports = "{ fd63:dcd:2966:1001::3, fd63:dcd:2966:1002::3 }";
    for rule in [
        format!(
            "ip6 daddr != {{ fd63:dcd:2966::3, {} }} drop",
            &transports[2..transports.len() - 2]
        ),
        format!("ip6 daddr {transports} iifname != \"wgm0\" drop"),
        format!("ip6 daddr {transports} meta l4proto != udp drop"),
        format!("ip6 daddr {transports} udp dport != 51821 drop"),
    ] {
        assert!(input.contains(&rule.as_str()), "{rule}\n{}", input.join("\n"));
    }
}

#[test]
fn the_agents_ports_are_closed_to_spokes_before_any_compiled_rule() {
    // Under the policy of `init` a spoke may reach every port of the hub, and still not the agents'.
    let text = filter_of(&Scene::home(), HUB, &[STOCK, KIOSK], T0 + 60);
    let input = chain(&text, "input");
    let reserved = position(&input, "th dport { 53, 8765, 8766, 8767 } drop");
    let spoke = position(
        &input,
        "iifname \"wgm-gw0\" ip saddr 100.80.7.20 tcp dport 1-65535 accept",
    );
    assert!(reserved < spoke, "{}", input.join("\n"));
    // Spokes are in no rule that accepts an agent port.
    for rule in &input[..reserved] {
        assert!(
            !rule.contains("100.80.7.20") && !rule.contains("fd63:dcd:2966::14"),
            "{rule}"
        );
    }
}

#[test]
fn an_open_invite_reaches_the_control_port_of_the_coordinator_host_and_nothing_else() {
    let text = filter_of(&Scene::home().with_invite(), HUB, &[STOCK, KIOSK], T0 + 60);
    let invite = "fd63:dcd:2966::1e";
    let input = chain(&text, "input");
    let naming: Vec<&&str> = input.iter().filter(|rule| rule.contains(invite)).collect();
    assert_eq!(naming.len(), 1, "{naming:#?}");
    assert!(naming[0].ends_with("tcp dport 8765 accept"), "{naming:#?}");
    // A node that is no coordinator host has no control rule at all.
    let vps = filter_of(&Scene::home().with_invite(), VPS, &[], T0 + 60);
    assert!(!vps.contains("tcp dport 8765 accept"), "{vps}");
}

#[test]
fn a_member_restricted_to_the_control_and_sync_ports_keeps_those_and_loses_the_rest() {
    // The box's record lapses a day after it was issued; the hub, a relay and the coordinator host, keeps
    // it as a peer on the control and sync ports (DESIGN.md section 10.3).
    let mut scene = Scene::home();
    for record in &mut scene.records {
        if record.node_id == u32::from(BOX) {
            record.not_after = T0 + 86_400;
        }
    }
    let text = filter_of(&scene, HUB, &[STOCK, KIOSK], T0 + 2 * 86_400);
    let input = chain(&text, "input");
    let boxed = "fd63:dcd:2966::3";
    let naming: Vec<&&str> = input.iter().filter(|rule| rule.contains(boxed)).collect();
    assert!(
        naming.iter().any(|rule| rule.ends_with("tcp dport 8767 accept")),
        "{naming:#?}"
    );
    assert!(
        naming.iter().any(|rule| rule.ends_with("tcp dport 8765 accept")),
        "{naming:#?}"
    );
    assert!(!naming.iter().any(|rule| rule.contains("8766")), "{naming:#?}");
    assert!(!naming.iter().any(|rule| rule.contains("icmpv6")), "{naming:#?}");
    assert!(
        !input.iter().any(|rule| rule.contains("100.80.7.3 ")),
        "{}",
        input.join("\n")
    );
    // Without the restriction the box is in every rule of a full member.
    let full = filter_of(&Scene::home(), HUB, &[STOCK, KIOSK], T0 + 60);
    assert!(
        chain(&full, "input")
            .iter()
            .any(|rule| rule.contains(boxed) && rule.contains("8766"))
    );
}

#[test]
fn icmp_opens_echo_requests_and_no_other_type() {
    let text = filter_of(&Scene::home().with_policy(PORTS), HUB, &[STOCK, KIOSK], T0 + 60);
    let icmp: Vec<&str> = text.lines().filter(|line| line.contains("icmp")).collect();
    assert!(!icmp.is_empty(), "{text}");
    for line in icmp {
        assert!(
            line.ends_with("icmp type 8 accept") || line.ends_with("icmpv6 type 128 accept"),
            "{line}"
        );
    }
}

#[test]
fn the_output_chain_keeps_unprivileged_processes_out_of_the_agents_ports() {
    let text = filter_of(&Scene::home(), BOX, &[], T0 + 60);
    let output = chain(&text, "output");
    assert_eq!(
        output,
        [
            "oifname \"wgm0\" udp dport 8766 meta skuid != 0 drop",
            "oifname \"wgm0\" udp sport 8766 meta skuid != 0 drop",
            "oifname \"wgm0\" tcp dport { 8765, 8767 } meta skuid != 0 drop",
        ]
    );
}

#[test]
fn what_a_gateway_sends_to_its_spokes_passes_the_policy() {
    let text = filter_of(&Scene::home().with_policy(PORTS), HUB, &[STOCK, KIOSK], T0 + 60);
    let output = chain(&text, "output");
    assert_eq!(output.last(), Some(&"oifname \"wgm-gw0\" drop"));
    let reply = position(
        &output,
        "oifname \"wgm-gw0\" ct state established ct direction reply accept",
    );
    // Under these rules the hub, a node, may reach every spoke on icmp, tcp/22, tcp/80-90 and udp.
    let rule = position(
        &output,
        "oifname \"wgm-gw0\" ip daddr 100.80.7.20 tcp dport { 22, 80-90 } accept",
    );
    assert!(reply < rule, "{}", output.join("\n"));
}

#[test]
fn the_forward_chain_carries_relay_pairs_and_spoke_flows_and_drops_the_rest() {
    let text = filter_of(&Scene::home().with_policy(PORTS), HUB, &[STOCK, KIOSK], T0 + 60);
    let forward = chain(&text, "forward");
    assert_eq!(
        forward.first(),
        Some(&"iifname != { \"wgm0\", \"wgm-gw0\" } oifname != { \"wgm0\", \"wgm-gw0\" } return")
    );
    let pairs = position(&forward, "ip6 saddr . ip6 daddr {");
    let relay_drop = position(&forward, "iifname \"wgm0\" oifname \"wgm0\" drop");
    let reply = position(&forward, "ct state established ct direction reply accept");
    // The stock phone may reach the kiosk, another spoke of the hub, on icmp and tcp/443.
    let spoke_to_spoke = position(
        &forward,
        concat!(
            "iifname \"wgm-gw0\" oifname \"wgm-gw0\" ",
            "ip saddr 100.80.7.20 ip daddr 100.80.7.21 tcp dport 443 accept"
        ),
    );
    // And the box, a node, on the same ports.
    let spoke_to_mesh = position(
        &forward,
        "iifname \"wgm-gw0\" oifname \"wgm0\" ip saddr 100.80.7.20 ip daddr 100.80.7.3 tcp dport 443 accept",
    );
    assert!(pairs < relay_drop && relay_drop < reply && reply < spoke_to_spoke.min(spoke_to_mesh));
    assert_eq!(forward.last(), Some(&"drop"));
    // The pair of the box and the vps through the hub is there in both directions.
    assert!(
        forward[pairs].contains("fd63:dcd:2966:1001::2 . fd63:dcd:2966:1001::3"),
        "{}",
        forward[pairs]
    );
    assert!(
        forward[pairs].contains("fd63:dcd:2966:1001::3 . fd63:dcd:2966:1001::2"),
        "{}",
        forward[pairs]
    );
}

#[test]
fn a_node_that_is_no_relay_forwards_nothing_between_mesh_peers() {
    let text = filter_of(&Scene::home(), BOX, &[], T0 + 60);
    let forward = chain(&text, "forward");
    assert!(
        !forward.iter().any(|rule| rule.contains("ip6 saddr . ip6 daddr")),
        "{forward:#?}"
    );
    assert!(forward.contains(&"iifname \"wgm0\" oifname \"wgm0\" drop"));
}

#[test]
fn the_ports_come_from_the_parameters() {
    let netmap = Scene::home().netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    let params = FilterParams::from_ports(9765, 9767, 41_821);
    let text = HostState::from_netmap(&netmap, params)
        .filter()
        .as_str()
        .to_owned();
    assert!(text.contains("th dport { 53, 8766, 9765, 9767 } drop"), "{text}");
    assert!(text.contains("udp dport 41821 drop"), "{text}");
    assert!(
        text.contains("tcp dport { 9765, 9767 } meta skuid != 0 drop"),
        "{text}"
    );
    assert!(!text.contains("51821"), "{text}");
}

#[test]
fn a_relay_restricted_to_the_control_and_sync_ports_carries_no_nested_wireguard() {
    // The rented relay's record lapses; the hub keeps it as a restricted peer (DESIGN.md section 10.3), and
    // nested WireGuard from its transport prefix is no longer accepted (decision-log row 85).
    let mut scene = Scene::home();
    for record in &mut scene.records {
        if record.node_id == u32::from(VPS) {
            record.not_after = T0 + 86_400;
        }
    }
    let nested = |text: &str| -> Vec<String> {
        chain(text, "input")
            .into_iter()
            .filter(|rule| rule.contains("ip6 saddr") && rule.ends_with("udp dport 51821 accept"))
            .map(str::to_owned)
            .collect()
    };
    let full = filter_of(&Scene::home(), HUB, &[STOCK, KIOSK], T0 + 60);
    assert!(
        nested(&full)
            .iter()
            .any(|rule| rule.contains("fd63:dcd:2966:1002::/64")),
        "{:#?}",
        nested(&full)
    );
    let restricted = filter_of(&scene, HUB, &[STOCK, KIOSK], T0 + 2 * 86_400);
    assert!(
        chain(&restricted, "input")
            .iter()
            .any(|rule| rule.contains("fd63:dcd:2966::2 ")
                || rule.contains("fd63:dcd:2966::2,")
                || rule.contains("fd63:dcd:2966::2 }")),
        "the relay is still a peer"
    );
    assert!(
        !nested(&restricted)
            .iter()
            .any(|rule| rule.contains("fd63:dcd:2966:1002::/64")),
        "{:#?}",
        nested(&restricted)
    );
}

fn bootstrap_text(me: u8) -> String {
    HostState::bootstrap(&tunnel(me)).filter().as_str().to_owned()
}

/// The lines that declare the chains, `chain` dropping them.
fn chain_types(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains("type filter hook"))
        .collect()
}

#[test]
fn the_bootstrap_tunnel_of_a_newcomer() {
    snapshot("bootstrap.nft", &bootstrap_text(NEWBOX));
}

#[test]
fn the_bootstrap_tunnel_lets_the_agents_control_stream_out_and_its_replies_in_and_nothing_else() {
    // Node 30 of the fixture mesh, `fd63:dcd:2966::1e`, talks to the hub, node 1, on the default control
    // port: no roster gives it the parameters yet.
    let text = bootstrap_text(NEWBOX);
    assert_eq!(
        chain(&text, "input"),
        [
            "iif \"lo\" accept",
            "iifname != \"wgm0\" ip6 saddr fd63:dcd:2966::/48 drop",
            "iifname != \"wgm0\" return",
            "meta nfproto ipv4 drop",
            "ip6 daddr != fd63:dcd:2966::1e drop",
            "ct state related accept",
            "ct state established ct direction reply accept",
            "drop",
        ]
    );
    assert_eq!(
        chain(&text, "forward"),
        [
            "iifname != { \"wgm0\", \"wgm-gw0\" } oifname != { \"wgm0\", \"wgm-gw0\" } return",
            "drop"
        ]
    );
    assert_eq!(
        chain(&text, "output"),
        [
            "oifname \"wgm0\" ip6 daddr fd63:dcd:2966::1 tcp dport 8765 meta skuid != 0 drop",
            "oifname \"wgm0\" ip6 daddr fd63:dcd:2966::1 tcp dport 8765 accept",
            "oifname \"wgm0\" drop",
        ]
    );
    // Nothing nests through a tunnel with one peer, and no roster gives the node an IPv4 address.
    assert!(!text.contains("pinned"), "{text}");
    assert!(!text.contains("100.80.7."), "{text}");
}

#[test]
fn the_bootstrap_table_is_replaced_and_hooked_as_the_netmaps_and_drops_mesh_sources_alike() {
    let netmap = filter_of(&Scene::home(), BOX, &[], T0 + 60);
    let bootstrap = bootstrap_text(BOX);
    let replacement = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|line| !line.starts_with('#'))
            .take(3)
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(replacement(&bootstrap), replacement(&netmap));
    assert_eq!(chain_types(&bootstrap), chain_types(&netmap));
    // The input chain opens alike, but for the IPv4 mesh prefix, which a newcomer does not know.
    let opening = |text: &str| -> Vec<String> {
        chain(text, "input")
            .into_iter()
            .take_while(|rule| !rule.starts_with("iifname \"wgm0\"") && !rule.starts_with("meta nfproto"))
            .filter(|rule| !rule.contains("ip saddr 100.80.7.0/24"))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(opening(&bootstrap), opening(&netmap));
    assert_eq!(opening(&bootstrap).len(), 3, "{bootstrap}");
    // The reply-direction rule and the forward chain's opening are the netmap's.
    for rule in [
        "ct state related accept",
        "ct state established ct direction reply accept",
    ] {
        assert!(chain(&netmap, "input").contains(&rule));
        assert!(chain(&bootstrap, "input").contains(&rule));
    }
    assert_eq!(chain(&bootstrap, "forward")[0], chain(&netmap, "forward")[0]);
}

#[test]
fn the_bootstrap_route_has_the_mtu_and_tcp_limit_of_the_netmaps_app_route() {
    let ula = Ula::from_mesh_id(&common::mesh());
    for mtu in [1280_u16, 1400] {
        let mut scene = Scene::home();
        scene.roster.params.as_mut().unwrap().mtu = u32::from(mtu);
        let netmap = scene.netmap(BOX, &[], T0 + 60);
        let app = netmap
            .routes()
            .iter()
            .find(|route| route.dst() == IpNet::from(ula.app_prefix()))
            .expect("the app IPv6 route");
        let state = scene.state();
        let params = state.roster().map(|roster| roster.object().params());
        let tunnel = BootstrapHost::new(ula, node(BOX), node(HUB), params);
        assert_eq!((tunnel.mtu(), tunnel.control_port()), (mtu, 8765));
        assert_eq!(
            (Some(tunnel.mtu()), Some(tunnel.advmss())),
            (app.mtu(), app.advmss()),
            "mtu {mtu}"
        );
    }
}

#[test]
fn the_control_port_of_the_roster_reaches_the_bootstrap_filter() {
    let mut scene = Scene::home();
    scene.roster.params.as_mut().unwrap().control_port = 9765;
    let state = scene.state();
    let params = state.roster().map(|roster| roster.object().params());
    let tunnel = BootstrapHost::new(
        Ula::from_mesh_id(&common::mesh()),
        node(NEWBOX),
        node(HUB),
        params,
    );
    let text = HostState::bootstrap(&tunnel).filter().as_str().to_owned();
    assert!(
        text.contains("ip6 daddr fd63:dcd:2966::1 tcp dport 9765 accept"),
        "{text}"
    );
    assert!(!text.contains("8765"), "{text}");
}

#[test]
fn beside_a_netmap_the_bootstrap_adds_nothing_that_the_netmap_has_and_keeps_its_filter() {
    // The box is a member that holds no record of the hub: its netmap has no peer for the coordinator host,
    // and the bootstrap peer stays beside it (ISSUES #43).
    let netmap = Scene::home().without_record(HUB).netmap(BOX, &[], T0 + 60);
    assert!(netmap.mesh().peers().iter().all(|peer| peer.node() != node(HUB)));
    let plain = HostState::from_netmap(&netmap, FilterParams::default());
    let merged = plain.clone().with_bootstrap(&tunnel(BOX));
    // The app IPv6 route covers the coordinator host's address, and the box's own app address is the
    // tunnel's.
    assert_eq!(merged, plain);
    assert_eq!(merged.bootstrap_route(), None);
    let mesh = merged
        .links()
        .iter()
        .find(|link| link.device() == DeviceId::Mesh)
        .unwrap();
    assert!(mesh.addresses().contains(&IpNet::from(tunnel(BOX).address())));

    // The netmap's filter lets the agent's control stream through: only unprivileged sockets are kept from
    // the control port on the way out, and the replies come in by the stateful rule, to the own address.
    let text = merged.filter().as_str();
    let output = chain(text, "output");
    let control: Vec<&&str> = output.iter().filter(|rule| rule.contains("8765")).collect();
    assert_eq!(
        control,
        [&"oifname \"wgm0\" tcp dport { 8765, 8767 } meta skuid != 0 drop"]
    );
    assert!(
        !output.iter().any(|rule| rule.ends_with("\"wgm0\" drop")),
        "{output:#?}"
    );
    let input = chain(text, "input");
    let destination = position(&input, "ip6 daddr != { fd63:dcd:2966::3,");
    let replies = position(&input, "ct state established ct direction reply accept");
    let last = input.len() - 1;
    assert!(destination < replies && replies < last, "{}", input.join("\n"));
}

#[test]
fn the_bootstrap_route_stands_beside_a_netmap_whose_routes_do_not_cover_the_host() {
    // A tunnel to a host in the prefix of another mesh: no route of the box's netmap covers it.
    let elsewhere = BootstrapHost::new(
        Ula::from_mesh_id(&MeshId::from_bytes([7; 32])),
        node(BOX),
        node(HUB),
        None,
    );
    let netmap = Scene::home().netmap(BOX, &[], T0 + 60);
    let plain = HostState::from_netmap(&netmap, FilterParams::default());
    let merged = plain.clone().with_bootstrap(&elsewhere);
    assert_eq!(
        merged.bootstrap_route(),
        Some(IpNet::from(elsewhere.coordinator()))
    );
    assert_eq!(merged.routes(), plain.routes());
    assert_eq!(merged.filter(), plain.filter());
}

#[test]
fn the_bootstrap_text_is_the_same_for_the_same_tunnel() {
    assert_eq!(bootstrap_text(NEWBOX), bootstrap_text(NEWBOX));
    assert_ne!(bootstrap_text(NEWBOX), bootstrap_text(BOX));
}
