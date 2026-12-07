//! The text of table `inet hopak` for the fixture netmaps and for a newcomer's bootstrap tunnel:
//! snapshots of the whole text, and the order rules of DESIGN.md sections 3.4 and 8.3 asserted line by line,
//! the internet exit's lines (row 138) among them.
//!
//! A snapshot is a file under `tests/snapshots`. When the text changes on purpose, run the tests with
//! `HOPAK_BLESS=1` to rewrite the files, and review the difference like code.
#![cfg(not(miri))]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;

use common::{BOX, GW2, HUB, KIOSK, NEWBOX, STOCK, Scene, T0, TABLET, VPS, node, tunnel};
use hopak_core::defense::DefenseMode;
use hopak_core::{DeviceId, IpNet};
use hopak_host::{
    BootstrapHost, DEFAULT_GW_QUIC_PORT, DEFAULT_GW_WG_PORT, DEFAULT_QUIC_PORT, DefenseFilterConfig,
    FilterParams, HostState,
};
use hopak_proto::{MeshId, Ula};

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
    if std::env::var_os("HOPAK_BLESS").is_some() {
        std::fs::write(&path, text).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}; run with HOPAK_BLESS=1 to write it", path.display()));
    assert!(
        expected == text,
        "{} differs from the generated text; run with HOPAK_BLESS=1 to rewrite it\n{text}",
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

/// The lines of one named set inside `table inet hopak { ... }`, without its opening/closing braces.
fn named_set<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    let start = format!("\tset {name} {{");
    text.lines()
        .skip_while(|line| *line != start)
        .skip(1)
        .take_while(|line| *line != "\t}")
        .map(str::trim)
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
    // Non-destructive reload (ISSUES #32): never deletes the table or flushes `@pinned`.
    assert!(!text.contains("delete table inet hopak"), "{text}");
    assert!(!text.contains("flush set inet hopak pinned"), "{text}");
    assert!(!text.contains("delete set inet hopak pinned"), "{text}");
    let preamble: Vec<&str> = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .take_while(|line| *line != "table inet hopak {")
        .collect();
    assert_eq!(
        preamble,
        [
            "add table inet hopak",
            "add set inet hopak pinned { type ipv6_addr; flags timeout; }",
            "add set inet hopak allowed_nested_src { type ipv6_addr; flags interval; }",
            "add set inet hopak relay_pairs { type ipv6_addr . ipv6_addr; }",
            "add chain inet hopak input { type filter hook input priority filter - 10; policy accept; }",
            "add chain inet hopak forward { type filter hook forward priority filter - 10; policy accept; }",
            "add chain inet hopak output { type filter hook output priority filter - 10; policy accept; }",
            "flush chain inet hopak input",
            "flush chain inet hopak forward",
            "flush chain inet hopak output",
            "flush set inet hopak allowed_nested_src",
            "flush set inet hopak relay_pairs",
            "add chain inet hopak postrouting",
            "flush chain inet hopak postrouting",
            "delete chain inet hopak postrouting",
            "add set inet hopak exit_blocked_v4 { type ipv4_addr; flags interval; }",
            "delete set inet hopak exit_blocked_v4",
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
fn the_dns_responders_port_is_open_to_loopback_alone() {
    // DESIGN.md sections 7.4 and 8.3, decision-log row 147: after loopback, the port is dropped on the app
    // addresses from every interface, so the `return` for other interfaces leaves nothing of it to ufw,
    // and the drop of the agents' ports covers it once more on hpk0 and hpk-gw0.
    for (me, held, v4, v6) in [
        (HUB, &[STOCK, KIOSK][..], "100.80.7.1", "fd63:dcd:2966::1"),
        (BOX, &[][..], "100.80.7.3", "fd63:dcd:2966::3"),
    ] {
        let text = filter_of(&Scene::home(), me, held, T0 + 60);
        let input = chain(&text, "input");
        assert_eq!(
            input[1..3],
            [
                format!("ip daddr {v4} meta l4proto {{ tcp, udp }} th dport 53 drop"),
                format!("ip6 daddr {v6} meta l4proto {{ tcp, udp }} th dport 53 drop"),
            ],
            "{text}"
        );
        assert!(position(&input, "th dport 53 drop") < position(&input, "return"));
        // No other rule names the port but the drop of the agents' ports.
        let named: Vec<&&str> = input.iter().filter(|rule| rule.contains(" 53")).collect();
        assert_eq!(named.len(), 3, "{named:?}");
    }
    // The bootstrap tunnel has no responder.
    assert!(
        !bootstrap_text(NEWBOX).contains(" 53"),
        "{}",
        bootstrap_text(NEWBOX)
    );
}

#[test]
fn the_input_chain_keeps_the_order_of_the_outline() {
    let text = filter_of(&Scene::home().with_invite(), HUB, &[STOCK, KIOSK], T0 + 60);
    let input = chain(&text, "input");
    let order = [
        "iif \"lo\" accept",
        "ip daddr 100.80.7.1 meta l4proto { tcp, udp } th dport 53 drop",
        "ip6 daddr fd63:dcd:2966::1 meta l4proto { tcp, udp } th dport 53 drop",
        "ip saddr 100.80.7.0/24 drop",
        "ip6 saddr fd63:dcd:2966::/48 drop",
        "return",
        "@pinned",
        "ip daddr != 100.80.7.1 drop",
        "ct state related accept",
        "ct state established ct direction reply accept",
        "iifname \"hpk0\" ip6 saddr @allowed_nested_src udp dport 51821 accept",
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
        hub.contains("iifname != { \"hpk0\", \"hpk-gw0\" } ip saddr 100.80.7.0/24 drop"),
        "{hub}"
    );
    // A node without the spoke device does not exempt an interface of that name.
    let node = filter_of(&Scene::home(), BOX, &[], T0 + 60);
    assert!(
        node.contains("iifname != \"hpk0\" ip6 saddr fd63:dcd:2966::/48 drop"),
        "{node}"
    );
    let named: Vec<&str> = ["input", "output"]
        .into_iter()
        .flat_map(|name| chain(&node, name))
        .filter(|rule| rule.contains("hpk-gw0"))
        .collect();
    assert_eq!(named, Vec::<&str>::new(), "{node}");
    // Every node's forward chain drops spoofed mesh sources from non-hopak interfaces first (ISSUES #83),
    // before returning non-hopak traffic to ufw; and it still names `hpk-gw0` so a former gateway's
    // leftover spokes meet the final drop (ISSUES #55).
    let forward = chain(&node, "forward");
    assert_eq!(
        forward[..3],
        [
            "iifname != { \"hpk0\", \"hpk-gw0\" } ip saddr 100.80.7.0/24 drop",
            "iifname != { \"hpk0\", \"hpk-gw0\" } ip6 saddr fd63:dcd:2966::/48 drop",
            "iifname != { \"hpk0\", \"hpk-gw0\" } oifname != { \"hpk0\", \"hpk-gw0\" } return",
        ],
        "{node}"
    );
    assert_eq!(forward.last(), Some(&"drop"), "{node}");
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
            transports.get(2..transports.len() - 2).unwrap()
        ),
        format!("ip6 daddr {transports} iifname != \"hpk0\" drop"),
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
        "iifname \"hpk-gw0\" ip saddr 100.80.7.20 tcp dport 1-65535 accept",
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
            "oifname \"hpk0\" udp dport 8766 meta skuid != 0 drop",
            "oifname \"hpk0\" udp sport 8766 meta skuid != 0 drop",
            "oifname \"hpk0\" tcp dport { 8765, 8767 } meta skuid != 0 drop",
        ]
    );
}

#[test]
fn what_a_gateway_sends_to_its_spokes_passes_the_policy() {
    let text = filter_of(&Scene::home().with_policy(PORTS), HUB, &[STOCK, KIOSK], T0 + 60);
    let output = chain(&text, "output");
    assert_eq!(output.last(), Some(&"oifname \"hpk-gw0\" drop"));
    let reply = position(
        &output,
        "oifname \"hpk-gw0\" ct state established ct direction reply accept",
    );
    // Under these rules the hub, a node, may reach every spoke on icmp, tcp/22, tcp/80-90 and udp.
    let rule = position(
        &output,
        "oifname \"hpk-gw0\" ip daddr 100.80.7.20 tcp dport { 22, 80-90 } accept",
    );
    assert!(reply < rule, "{}", output.join("\n"));
}

#[test]
fn the_forward_chain_carries_relay_pairs_and_spoke_flows_and_drops_the_rest() {
    let text = filter_of(&Scene::home().with_policy(PORTS), HUB, &[STOCK, KIOSK], T0 + 60);
    let forward = chain(&text, "forward");
    assert_eq!(
        forward[..3],
        [
            "iifname != { \"hpk0\", \"hpk-gw0\" } ip saddr 100.80.7.0/24 drop",
            "iifname != { \"hpk0\", \"hpk-gw0\" } ip6 saddr fd63:dcd:2966::/48 drop",
            "iifname != { \"hpk0\", \"hpk-gw0\" } oifname != { \"hpk0\", \"hpk-gw0\" } return",
        ]
    );
    let pairs = position(
        &forward,
        "ip6 saddr . ip6 daddr @relay_pairs meta l4proto udp accept",
    );
    let relay_drop = position(&forward, "iifname \"hpk0\" oifname \"hpk0\" drop");
    let reply = position(&forward, "ct state established ct direction reply accept");
    // The stock phone may reach the kiosk, another spoke of the hub, on icmp and tcp/443.
    let spoke_to_spoke = position(
        &forward,
        concat!(
            "iifname \"hpk-gw0\" oifname \"hpk-gw0\" ",
            "ip saddr 100.80.7.20 ip daddr 100.80.7.21 tcp dport 443 accept"
        ),
    );
    // And the box, a node, on the same ports.
    let spoke_to_mesh = position(
        &forward,
        "iifname \"hpk-gw0\" oifname \"hpk0\" ip saddr 100.80.7.20 ip daddr 100.80.7.3 tcp dport 443 accept",
    );
    assert!(pairs < relay_drop && relay_drop < reply && reply < spoke_to_spoke.min(spoke_to_mesh));
    assert_eq!(forward.last(), Some(&"drop"));
    // The pair of the box and the vps through the hub is in `@relay_pairs` in both directions.
    let pair_set = named_set(&text, "relay_pairs").join("\n");
    assert!(
        pair_set.contains("fd63:dcd:2966:1001::2 . fd63:dcd:2966:1001::3"),
        "{pair_set}"
    );
    assert!(
        pair_set.contains("fd63:dcd:2966:1001::3 . fd63:dcd:2966:1001::2"),
        "{pair_set}"
    );
}

#[test]
fn non_coordinator_relay_forwards_open_invite_to_coordinator_in_relay_pairs() {
    // ISSUES #12 / DESIGN.md section 3.3: a relay that is not the coordinator host forwards nested
    // datagrams between each open invite's transport address and the coordinator host's transport address.
    let text = filter_of(&Scene::home().with_invite(), VPS, &[], T0 + 60);
    let pair_set = named_set(&text, "relay_pairs").join("\n");
    assert!(
        pair_set.contains("fd63:dcd:2966:1002::1 . fd63:dcd:2966:1002::1e"),
        "{pair_set}"
    );
    assert!(
        pair_set.contains("fd63:dcd:2966:1002::1e . fd63:dcd:2966:1002::1"),
        "{pair_set}"
    );
    // The coordinator host itself handles open invites directly on its app address, not via relay_pairs.
    let hub = filter_of(&Scene::home().with_invite(), HUB, &[STOCK, KIOSK], T0 + 60);
    let hub_pairs = named_set(&hub, "relay_pairs").join("\n");
    assert!(!hub_pairs.contains("::1e"), "{hub_pairs}");
}

#[test]
fn a_node_that_is_no_relay_forwards_nothing_between_mesh_peers() {
    let text = filter_of(&Scene::home(), BOX, &[], T0 + 60);
    let forward = chain(&text, "forward");
    assert!(
        !forward.iter().any(|rule| rule.contains("ip6 saddr . ip6 daddr")),
        "{forward:#?}"
    );
    assert!(forward.contains(&"iifname \"hpk0\" oifname \"hpk0\" drop"));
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
            .filter(|rule| rule.contains("@allowed_nested_src") && rule.ends_with("udp dport 51821 accept"))
            .map(str::to_owned)
            .collect()
    };
    let full = filter_of(&Scene::home(), HUB, &[STOCK, KIOSK], T0 + 60);
    assert_eq!(nested(&full).len(), 1, "{:#?}", nested(&full));
    assert!(
        named_set(&full, "allowed_nested_src")
            .join("\n")
            .contains("fd63:dcd:2966:1002::/64"),
        "{full}"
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
    assert!(nested(&restricted).is_empty(), "{:#?}", nested(&restricted));
    assert!(
        !named_set(&restricted, "allowed_nested_src")
            .join("\n")
            .contains("fd63:dcd:2966:1002::/64"),
        "{restricted}"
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
            "iifname != \"hpk0\" ip6 saddr fd63:dcd:2966::/48 drop",
            "iifname != \"hpk0\" return",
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
            "iifname != { \"hpk0\", \"hpk-gw0\" } ip6 saddr fd63:dcd:2966::/48 drop",
            "iifname != { \"hpk0\", \"hpk-gw0\" } oifname != { \"hpk0\", \"hpk-gw0\" } return",
            "drop"
        ]
    );
    assert_eq!(
        chain(&text, "output"),
        [
            "oifname \"hpk0\" ip6 daddr fd63:dcd:2966::1 tcp dport 8765 meta skuid != 0 drop",
            "oifname \"hpk0\" ip6 daddr fd63:dcd:2966::1 tcp dport 8765 accept",
            "oifname \"hpk0\" drop",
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
    assert!(!bootstrap.contains("delete table inet hopak"), "{bootstrap}");
    assert!(bootstrap.contains("add table inet hopak\n"), "{bootstrap}");
    assert_eq!(chain_types(&bootstrap), chain_types(&netmap));
    // The input chain opens alike, but for the IPv4 mesh prefix, which a newcomer does not know.
    let opening = |text: &str| -> Vec<String> {
        chain(text, "input")
            .into_iter()
            .take_while(|rule| !rule.starts_with("iifname \"hpk0\"") && !rule.starts_with("meta nfproto"))
            .filter(|rule| !rule.contains("ip saddr 100.80.7.0/24"))
            // A newcomer has no names, so no responder whose port it closes.
            .filter(|rule| !rule.contains("th dport 53 drop"))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(opening(&bootstrap), opening(&netmap));
    assert_eq!(opening(&bootstrap).len(), 3, "{bootstrap}");
    // The reply-direction rule and the forward chain's ULA drop + return match the netmap's.
    for rule in [
        "ct state related accept",
        "ct state established ct direction reply accept",
    ] {
        assert!(chain(&netmap, "input").contains(&rule));
        assert!(chain(&bootstrap, "input").contains(&rule));
    }
    assert_eq!(chain(&bootstrap, "forward")[0], chain(&netmap, "forward")[1]);
    assert_eq!(chain(&bootstrap, "forward")[1], chain(&netmap, "forward")[2]);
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
        [&"oifname \"hpk0\" tcp dport { 8765, 8767 } meta skuid != 0 drop"]
    );
    assert!(
        !output.iter().any(|rule| rule.ends_with("\"hpk0\" drop")),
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

// The internet exit (DESIGN.md section 8.3, row 138).

/// The interface set of the forward chain, as the generator writes it.
const OURS: &str = "{ \"hpk0\", \"hpk-gw0\" }";

/// What `…` stands for in DESIGN.md section 8.3: from the spoke device to an interface that is not ours.
const EXIT: &str = "iifname \"hpk-gw0\" oifname != { \"hpk0\", \"hpk-gw0\" }";

/// The clamp of the TCP MSS to the routes' MTU.
const CLAMP: &str = "tcp flags syn tcp option maxseg size set rt mtu";

/// The blocked list of the exit accept, in the order and form of DESIGN.md section 8.3.
const BLOCKED: &str = concat!(
    "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, ",
    "192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 }"
);

/// The ICMP errors the gateway sends an exit spoke.
const ERRORS4: &str = "icmp type { destination-unreachable, time-exceeded }";

/// The first rule of the `nat` chain.
const NAT: &str = "type nat hook postrouting priority srcnat; policy accept;";

/// The app addresses of the fixture spokes: the stock phone, the kiosk and the tablet.
const STOCK_V4: &str = "100.80.7.20";
const STOCK_V6: &str = "fd63:dcd:2966::14";
const TABLET_V4: &str = "100.80.7.22";
const TABLET_V6: &str = "fd63:dcd:2966::16";

/// The lines of the internet exit, with their chains, that DESIGN.md section 8.3 gives for the exit spokes
/// with these IPv4 and IPv6 addresses (one address, or several in braces), in the order they stand in.
/// (The mesh-source drops in `forward` now stand on every node unconditionally per ISSUES #83.)
fn exit_lines(v4: &str, v6: &str) -> Vec<(&'static str, String)> {
    vec![
        ("forward", format!("{EXIT} ip saddr {v4} {CLAMP}")),
        (
            "forward",
            format!("iifname != {OURS} oifname \"hpk-gw0\" ip daddr {v4} {CLAMP}"),
        ),
        (
            "forward",
            format!("{EXIT} ip saddr {v4} ct state {{ invalid, untracked }} drop"),
        ),
        (
            "forward",
            format!("{EXIT} ip saddr {v4} ip daddr != @exit_blocked_v4 accept"),
        ),
        (
            "forward",
            format!("{EXIT} ip saddr {v4} reject with icmp admin-prohibited"),
        ),
        (
            "forward",
            format!("{EXIT} ip6 saddr {v6} reject with icmpv6 admin-prohibited"),
        ),
        (
            "output",
            format!("oifname \"hpk-gw0\" ip daddr {v4} {ERRORS4} accept"),
        ),
        (
            "output",
            format!("oifname \"hpk-gw0\" ip6 daddr {v6} icmpv6 type destination-unreachable accept"),
        ),
        ("postrouting", format!("{EXIT} ip saddr {v4} masquerade")),
    ]
}

/// The body of `table inet hopak { ... }` without the exit's lines and `@exit_blocked_v4` set.
fn without_exit(text: &str, v4: &str, v6: &str) -> String {
    let lines = exit_lines(v4, v6);
    for (name, line) in &lines {
        let rules = chain(text, name);
        let count = rules.iter().filter(|rule| **rule == line.as_str()).count();
        assert_eq!(count, 1, "chain {name}: {line}\n{}", rules.join("\n"));
    }
    let (_, masquerade) = lines.last().unwrap();
    let nat = format!("\n\tchain postrouting {{\n\t\t{NAT}\n\t\t{masquerade}\n\t}}\n");
    assert!(text.ends_with(&format!("{nat}}}\n")), "{text}");
    let body_start = text.find("table inet hopak {\n").unwrap();
    let mut stripped = text.get(body_start..).unwrap().replacen(&nat, "", 1);
    let set_block = format!(
        "\n\tset exit_blocked_v4 {{\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = {BLOCKED}\n\t}}\n"
    );
    assert!(stripped.contains(&set_block), "{stripped}");
    stripped = stripped.replacen(&set_block, "", 1);
    for (name, line) in &lines[..lines.len() - 1] {
        let start = stripped.find(&format!("\tchain {name} {{\n")).unwrap();
        let at = start
            + stripped
                .get(start..)
                .unwrap()
                .find(&format!("\n\t\t{line}\n"))
                .unwrap();
        stripped.replace_range(at..at + line.len() + 3, "");
    }
    stripped
}

fn table_body(text: &str) -> &str {
    let start = text.find("table inet hopak {\n").unwrap();
    text.get(start..).unwrap()
}

/// The hub of `hub.nft` with the stock phone's grant.
fn exit_scene() -> Scene {
    Scene::home().with_invite().with_exit(STOCK, true)
}

#[test]
fn the_hub_with_an_exit_spoke() {
    snapshot(
        "hub-exit.nft",
        &filter_of(&exit_scene(), HUB, &[STOCK, KIOSK], T0 + 60),
    );
}

#[test]
fn the_exit_adds_its_lines_and_changes_nothing_else() {
    let plain = filter_of(&Scene::home().with_invite(), HUB, &[STOCK, KIOSK], T0 + 60);
    let exit = filter_of(&exit_scene(), HUB, &[STOCK, KIOSK], T0 + 60);
    assert_eq!(without_exit(&exit, STOCK_V4, STOCK_V6), table_body(&plain));
    // The second gateway's tablet is an exit there and nowhere else.
    let scene = Scene::home().with_exit(TABLET, true);
    let plain = filter_of(&Scene::home(), GW2, &[TABLET], T0 + 60);
    let exit = filter_of(&scene, GW2, &[TABLET], T0 + 60);
    assert_eq!(without_exit(&exit, TABLET_V4, TABLET_V6), table_body(&plain));
}

#[test]
fn several_exit_spokes_stand_in_one_set_in_rising_order() {
    // The roster lists the kiosk before the stock phone; the sets follow the addresses.
    let mut scene = exit_scene().with_exit(KIOSK, true);
    scene.roster.spokes.reverse();
    let exit = filter_of(&scene, HUB, &[STOCK, KIOSK], T0 + 60);
    let plain = filter_of(&Scene::home().with_invite(), HUB, &[STOCK, KIOSK], T0 + 60);
    let v4 = "{ 100.80.7.20, 100.80.7.21 }";
    let v6 = "{ fd63:dcd:2966::14, fd63:dcd:2966::15 }";
    assert_eq!(without_exit(&exit, v4, v6), table_body(&plain));
}

#[test]
fn the_exit_lines_stand_where_the_outline_puts_them() {
    let plain = filter_of(&Scene::home().with_invite(), HUB, &[STOCK, KIOSK], T0 + 60);
    let text = filter_of(&exit_scene(), HUB, &[STOCK, KIOSK], T0 + 60);
    let lines = exit_lines(STOCK_V4, STOCK_V6);
    let of = |name: &str| -> Vec<String> {
        lines
            .iter()
            .filter(|(chain, _)| *chain == name)
            .map(|(_, line)| line.clone())
            .collect()
    };

    // Forward: mesh-source drops before return on every node, clamp between relay drop and stateful,
    // and the exit rules after the last compiled spoke rule before the final drop.
    let forward = chain(&text, "forward");
    let exits = of("forward");
    assert_eq!(
        forward[..3],
        [
            format!("iifname != {OURS} ip saddr 100.80.7.0/24 drop"),
            format!("iifname != {OURS} ip6 saddr fd63:dcd:2966::/48 drop"),
            format!("iifname != {OURS} oifname != {OURS} return"),
        ],
        "{}",
        forward.join("\n")
    );
    let relay_drop = position(&forward, "iifname \"hpk0\" oifname \"hpk0\" drop");
    let related = position(&forward, "ct state related accept");
    assert_eq!(
        forward[relay_drop + 1..related],
        exits[..2],
        "{}",
        forward.join("\n")
    );
    let plain_forward = chain(&plain, "forward");
    let last_compiled = plain_forward[plain_forward.len() - 2];
    assert!(last_compiled.ends_with("dport 1-65535 accept"), "{last_compiled}");
    let after = position(&forward, last_compiled) + 1;
    assert_eq!(
        forward[after..forward.len() - 1],
        exits[2..],
        "{}",
        forward.join("\n")
    );
    assert_eq!(forward.last(), Some(&"drop"));

    // Output: the errors to the exit spokes right after the stateful lines of the spoke device, before the
    // compiled gateway-to-spoke rules and the drop.
    let output = chain(&text, "output");
    let reply = position(
        &output,
        "oifname \"hpk-gw0\" ct state established ct direction reply accept",
    );
    assert_eq!(
        output[reply + 1..reply + 3],
        of("output"),
        "{}",
        output.join("\n")
    );
    let compiled = position(
        &output,
        "oifname \"hpk-gw0\" ip daddr 100.80.7.20 icmp type 8 accept",
    );
    assert_eq!(compiled, reply + 3, "{}", output.join("\n"));
    assert_eq!(output.last(), Some(&"oifname \"hpk-gw0\" drop"));

    // Postrouting: the masquerade alone, in a chain of type nat.
    assert_eq!(chain(&text, "postrouting"), of("postrouting"));
}

#[test]
fn the_nat_chain_is_written_once_and_only_with_an_exit() {
    let exit = filter_of(&exit_scene(), HUB, &[STOCK, KIOSK], T0 + 60);
    assert_eq!(table_body(&exit).matches(NAT).count(), 1, "{exit}");
    assert_eq!(
        table_body(&exit).matches("chain postrouting {").count(),
        1,
        "{exit}"
    );
    // The filter chains keep their hooks, priority and policy; `chain_types` passes the nat chain over.
    let plain = filter_of(&Scene::home().with_invite(), HUB, &[STOCK, KIOSK], T0 + 60);
    assert_eq!(chain_types(table_body(&exit)), chain_types(table_body(&plain)));
    assert_eq!(chain_types(table_body(&exit)).len(), 3, "{exit}");
    let ports = Scene::home().with_policy(PORTS);
    for text in [
        plain,
        filter_of(&Scene::home(), BOX, &[], T0 + 60),
        filter_of(&Scene::home(), VPS, &[], T0 + 60),
        filter_of(&Scene::home(), GW2, &[TABLET], T0 + 60),
        filter_of(&ports, HUB, &[STOCK, KIOSK], T0 + 60),
        bootstrap_text(NEWBOX),
    ] {
        let body = table_body(&text);
        for word in [
            "type nat",
            "chain postrouting",
            "masquerade",
            "maxseg",
            "reject",
            "untracked",
        ] {
            assert!(!body.contains(word), "{word}\n{body}");
        }
    }
}

#[test]
fn exit_blocked_adds_hub_connected_public_prefixes_and_router_public_ip_to_set() {
    // ISSUES #82: hub-connected public prefixes and the gateway's resolved public endpoint are coalesced
    // into `@exit_blocked_v4`, while private ranges already in `EXIT_BLOCKED_V4` are absorbed.
    let netmap = exit_scene().netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    let extra = [
        IpNet::new("10.77.0.0".parse().unwrap(), 24).unwrap(),
        IpNet::new("192.0.2.0".parse().unwrap(), 24).unwrap(),
        IpNet::new("203.0.113.254".parse().unwrap(), 32).unwrap(),
        IpNet::new("2001:db8::".parse().unwrap(), 32).unwrap(),
    ];
    let state = HostState::from_netmap(&netmap, FilterParams::default()).with_exit_blocked(&extra);
    assert_eq!(
        state.exit_blocked(),
        [
            IpNet::new("192.0.2.0".parse().unwrap(), 24).unwrap(),
            IpNet::new("203.0.113.254".parse().unwrap(), 32).unwrap(),
        ]
    );
    let set_text = named_set(state.filter().as_str(), "exit_blocked_v4").join("\n");
    assert!(set_text.contains("192.0.2.0/24"), "{set_text}");
    assert!(set_text.contains("203.0.113.254"), "{set_text}");
    assert!(!set_text.contains("10.77.0.0/24"), "{set_text}");

    // Without exit spokes, `with_exit_blocked` is a no-op.
    let plain_netmap = Scene::home().with_invite().netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    let plain = HostState::from_netmap(&plain_netmap, FilterParams::default());
    let unchanged = plain.clone().with_exit_blocked(&extra);
    assert_eq!(unchanged, plain);
    assert_eq!(unchanged.exit_blocked(), []);
}

#[test]
fn without_an_installed_exit_spoke_every_table_is_unchanged() {
    let home = Scene::home().with_invite();
    let granted = exit_scene();
    // The grant set to false, as a roster that never had it.
    assert_eq!(
        filter_of(
            &home.clone().with_exit(STOCK, false),
            HUB,
            &[STOCK, KIOSK],
            T0 + 60
        ),
        filter_of(&home, HUB, &[STOCK, KIOSK], T0 + 60)
    );
    // The hub does not hold the phone's key, so the phone has no peer to forward for.
    assert_eq!(
        filter_of(&granted, HUB, &[KIOSK], T0 + 60),
        filter_of(&home, HUB, &[KIOSK], T0 + 60)
    );
    // The phone's entry has lapsed.
    let lapse = |mut scene: Scene| {
        for spoke in &mut scene.roster.spokes {
            if spoke.node_id == u32::from(STOCK) {
                spoke.not_after = T0 + 86_400;
            }
        }
        scene
    };
    let later = T0 + 2 * 86_400;
    assert_eq!(
        filter_of(&lapse(granted.clone()), HUB, &[STOCK, KIOSK], later),
        filter_of(&lapse(home.clone()), HUB, &[STOCK, KIOSK], later)
    );
    // A grant is the business of the spoke's own gateway alone.
    let tablet = Scene::home().with_exit(TABLET, true);
    for (scene, me, held) in [
        (&tablet, HUB, vec![STOCK, KIOSK]),
        (&tablet, BOX, vec![]),
        (&tablet, VPS, vec![]),
        (&granted, GW2, vec![TABLET]),
        (&granted, BOX, vec![]),
        (&granted, VPS, vec![]),
    ] {
        let mut plain = scene.clone();
        for spoke in &mut plain.roster.spokes {
            spoke.exit = false;
        }
        assert_eq!(
            filter_of(scene, me, &held, T0 + 60),
            filter_of(&plain, me, &held, T0 + 60),
            "node {me}"
        );
    }
    // Every node but a gateway is handed every key and still writes no exit line.
    let every = [STOCK, KIOSK, TABLET];
    for me in [BOX, VPS] {
        assert_eq!(
            filter_of(&granted, me, &every, T0 + 60),
            filter_of(&home, me, &every, T0 + 60),
            "node {me}"
        );
    }
}

#[test]
fn the_exit_stays_under_a_policy_that_cannot_be_used() {
    // The grant is no policy (DESIGN.md section 8.2, row 138): without a usable text the exit stays, after
    // the stateful rule, since no compiled rule is left.
    let nobody = "version = 1\n[[allow]]\nsrc = [\"nobody\"]\n";
    let netmap = exit_scene()
        .with_policy(nobody)
        .netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    assert!(netmap.policy().fault().is_some(), "the text is refused");
    let text = HostState::from_netmap(&netmap, FilterParams::default())
        .filter()
        .as_str()
        .to_owned();
    let plain = filter_of(
        &Scene::home().with_invite().with_policy(nobody),
        HUB,
        &[STOCK, KIOSK],
        T0 + 60,
    );
    assert_eq!(without_exit(&text, STOCK_V4, STOCK_V6), table_body(&plain));
    let forward = chain(&text, "forward");
    let reply = position(&forward, "ct state established ct direction reply accept");
    let exits: Vec<String> = exit_lines(STOCK_V4, STOCK_V6)
        .into_iter()
        .filter(|(chain, _)| *chain == "forward")
        .map(|(_, line)| line)
        .skip(2)
        .collect();
    assert_eq!(
        forward[reply + 1..],
        [exits.as_slice(), &["drop".to_owned()]].concat()
    );
}

#[test]
fn the_exit_names_no_interface_but_the_nodes_own() {
    // No line names the uplink, so a moved default route never changes this table or empties `@pinned`.
    let text = filter_of(
        &exit_scene().with_exit(KIOSK, true),
        HUB,
        &[STOCK, KIOSK],
        T0 + 60,
    );
    let named: BTreeSet<&str> = text.split('"').skip(1).step_by(2).collect();
    assert_eq!(named, BTreeSet::from(["lo", "hpk-gw0", "hpk0"]), "{text}");
}

/// The exit's lines of a hub with node 20's grant in the fixture mesh, as `nft list table inet hopak`
/// printed them in the spike of 2026-12-01 in `unshare -Urn` on Linux 7.2 (DESIGN.md row 138, "Measured").
/// `nft` lists the interface set as `{ "hpk-gw0", "hpk0" }`. The spike loaded no IPv6 mesh-source drop in
/// `forward`; that line is the input chain's, whose listing the namespace rig checks.
const LISTED_IN_THE_SPIKE: [&str; 9] = [
    concat!(
        r#"iifname "hpk-gw0" oifname != { "hpk-gw0", "hpk0" } ip saddr 100.80.7.20 "#,
        "tcp flags syn tcp option maxseg size set rt mtu"
    ),
    concat!(
        r#"iifname != { "hpk-gw0", "hpk0" } oifname "hpk-gw0" ip daddr 100.80.7.20 "#,
        "tcp flags syn tcp option maxseg size set rt mtu"
    ),
    concat!(
        r#"iifname "hpk-gw0" oifname != { "hpk-gw0", "hpk0" } ip saddr 100.80.7.20 "#,
        "ct state { invalid, untracked } drop"
    ),
    concat!(
        r#"iifname "hpk-gw0" oifname != { "hpk-gw0", "hpk0" } ip saddr 100.80.7.20 "#,
        "ip daddr != @exit_blocked_v4 accept"
    ),
    concat!(
        r#"iifname "hpk-gw0" oifname != { "hpk-gw0", "hpk0" } ip saddr 100.80.7.20 "#,
        "reject with icmp admin-prohibited"
    ),
    concat!(
        r#"iifname "hpk-gw0" oifname != { "hpk-gw0", "hpk0" } ip6 saddr fd63:dcd:2966::14 "#,
        "reject with icmpv6 admin-prohibited"
    ),
    concat!(
        r#"oifname "hpk-gw0" ip daddr 100.80.7.20 "#,
        "icmp type { destination-unreachable, time-exceeded } accept"
    ),
    concat!(
        r#"oifname "hpk-gw0" ip6 daddr fd63:dcd:2966::14 "#,
        "icmpv6 type destination-unreachable accept"
    ),
    r#"iifname "hpk-gw0" oifname != { "hpk-gw0", "hpk0" } ip saddr 100.80.7.20 masquerade"#,
];

#[test]
fn the_exit_lines_are_written_as_nft_listed_them() {
    // The lines the grant adds, chain by chain, as `nft list` orders the interface set.
    let plain = filter_of(&Scene::home().with_invite(), HUB, &[STOCK, KIOSK], T0 + 60);
    let text = filter_of(&exit_scene(), HUB, &[STOCK, KIOSK], T0 + 60);
    let added: Vec<String> = ["forward", "output", "postrouting"]
        .into_iter()
        .flat_map(|name| {
            let before = chain(&plain, name);
            chain(&text, name)
                .into_iter()
                .filter(move |rule| !before.contains(rule))
        })
        .map(|rule| rule.replace(OURS, "{ \"hpk-gw0\", \"hpk0\" }"))
        .collect();
    let listed: Vec<&str> = added.iter().map(String::as_str).collect();
    assert_eq!(listed, LISTED_IN_THE_SPIKE, "{text}");
}

#[test]
fn separate_quic_port_extends_nested_tunnel_dport_set_without_touching_default() {
    let scene = Scene::home();
    let netmap = scene.netmap(BOX, &[], T0 + 60);
    let wg_only = HostState::from_netmap(&netmap, FilterParams::default())
        .filter()
        .as_str()
        .to_owned();
    let dual = HostState::from_netmap(&netmap, FilterParams::default().with_quic_port(51_822))
        .filter()
        .as_str()
        .to_owned();
    assert!(wg_only.contains("udp dport 51821 accept"), "{wg_only}");
    assert!(!wg_only.contains("51822"), "{wg_only}");
    assert!(dual.contains("udp dport { 51821, 51822 } accept"), "{dual}");
    assert!(dual.contains("udp dport != { 51821, 51822 } drop"), "{dual}");
    assert!(
        dual.contains("ip6 saddr @pinned udp dport { 51821, 51822 } drop"),
        "{dual}"
    );
}

#[test]
fn defense_off_preserves_non_defense_table_byte_for_byte() {
    let scene = Scene::home().with_invite();
    let netmap = scene.netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    let params = FilterParams::default()
        .with_quic_port(DEFAULT_QUIC_PORT)
        .with_gw_wg_port(DEFAULT_GW_WG_PORT)
        .with_gw_quic_port(DEFAULT_GW_QUIC_PORT);
    let plain = HostState::from_netmap(&netmap, params);
    let off_cfg = DefenseFilterConfig {
        mode: DefenseMode::Off,
        notrack_ports: vec![51_820, 51_821, 51_822, 51_823],
        ..DefenseFilterConfig::default()
    };
    let off = HostState::from_netmap_with_defense(&netmap, params, Some(&off_cfg));
    assert_eq!(plain.filter(), off.filter());
    assert!(!plain.has_defense());
    assert!(!off.has_defense());
    assert!(!off.filter().as_str().contains("raw_prerouting"));
}

#[test]
fn defense_enforce_dual_backend_hub_emits_full_pre_conntrack_ruleset() {
    let scene = Scene::home().with_invite();
    let netmap = scene.netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    let params = FilterParams::default()
        .with_quic_port(DEFAULT_QUIC_PORT)
        .with_gw_wg_port(DEFAULT_GW_WG_PORT)
        .with_gw_quic_port(DEFAULT_GW_QUIC_PORT);
    let cfg = DefenseFilterConfig {
        mode: DefenseMode::Enforce,
        notrack_ports: vec![51_820, 51_821, 51_822, 51_823],
        allow_lan: true,
        allow_v4: vec![IpNet::new("203.0.113.10".parse().unwrap(), 32).unwrap()],
        allow_v6: vec![
            IpNet::new("2001:db8:1::".parse().unwrap(), 49).unwrap(),
            IpNet::new("2001:db8:1:8000::".parse().unwrap(), 49).unwrap(),
        ],
        initial_ban_ttl_s: 120,
        nflog_available: true,
    };
    let state = HostState::from_netmap_with_defense(&netmap, params, Some(&cfg));
    assert!(state.has_defense());
    let text = state.filter().as_str();

    // Never deletes table or flushes dynamic sets across reloads.
    assert!(!text.contains("delete table inet hopak"), "{text}");
    for dyn_set in [
        "pinned",
        "udp_ban_v4",
        "udp_ban_v6",
        "udp_ban_v6_net",
        "known_peer_ep_v4",
        "known_peer_ep_v6",
        "known_peer_v4",
        "known_peer_v6",
        "flood_ports",
    ] {
        assert!(
            !text.contains(&format!("flush set inet hopak {dyn_set}")),
            "{dyn_set}"
        );
    }
    // Set-level timeout stays fixed at 60s while per-element timeout uses configured 120s.
    assert!(
        text.contains(
            "add set inet hopak udp_ban_v4 { type ipv4_addr; size 4096; flags dynamic, timeout; \
             timeout 60s; }"
        ),
        "{text}"
    );
    assert!(
        text.contains("add @udp_ban_v4 { ip saddr timeout 120s }"),
        "{text}"
    );
    assert!(
        text.contains("add @udp_ban_v6_net { ip6 saddr & ffff:ffff:ffff:ffff:: timeout 120s }"),
        "{text}"
    );

    // Coalesced allowlists: mesh4 (not 100.64.0.0/10), RFC 1918 (allow_lan = true), and merged v6 siblings.
    let allow4 = named_set(text, "defense_allow_v4").join(" ");
    assert!(allow4.contains("100.80.7.0/24"), "{allow4}");
    assert!(allow4.contains("10.0.0.0/8"), "{allow4}");
    assert!(allow4.contains("203.0.113.10"), "{allow4}");
    assert!(!allow4.contains("100.64.0.0/10"), "{allow4}");
    let allow6 = named_set(text, "defense_allow_v6").join(" ");
    assert!(allow6.contains("::1"), "{allow6}");
    assert!(allow6.contains("fe80::/10"), "{allow6}");
    assert!(
        allow6.contains("2001:db8:1::/48"),
        "siblings should coalesce: {allow6}"
    );

    // Port sets and per-port flood counters cover all 4 active ports.
    assert!(
        named_set(text, "defense_all_ports")
            .join(" ")
            .contains("{ 51820, 51821, 51822, 51823 }")
    );
    assert!(
        named_set(text, "defense_notrack_ports")
            .join(" ")
            .contains("{ 51820, 51821, 51822, 51823 }")
    );
    for port in [51_820, 51_821, 51_822, 51_823] {
        assert!(text.contains(&format!("add counter inet hopak defense_flood_drop_{port}")));
    }

    // raw_prerouting order: scope -> allow -> known_ep -> known_ip -> ban -> flood -> meters -> accept.
    let pre = chain(text, "raw_prerouting");
    let order = [
        "iifname { \"lo\", \"hpk0\", \"hpk-gw0\" } accept",
        "meta l4proto != udp accept",
        "fib daddr type != local accept",
        "udp dport != @defense_all_ports accept",
        "ip saddr @defense_allow_v4 goto defense_accept",
        "ip saddr . udp sport @known_peer_ep_v4 goto defense_accept",
        "ip saddr @known_peer_v4 goto defense_known_v4",
        "ip saddr @udp_ban_v4 counter name defense_ban_drop_v4 drop",
        "ip6 saddr & ffff:ffff:ffff:ffff:: @udp_ban_v6_net counter name defense_ban_drop_v6_net drop",
        "udp dport 51820 udp dport @flood_ports",
        "meta nfproto ipv4 udp dport @defense_wg_ports jump defense_wg_v4",
        "meta nfproto ipv4 udp dport @defense_quic_ports jump defense_quic_v4",
        "udp dport 51820 limit rate over 500/second",
    ];
    let positions: Vec<usize> = order.iter().map(|needle| position(&pre, needle)).collect();
    assert!(positions.is_sorted(), "{positions:?}\n{}", pre.join("\n"));
    assert_eq!(pre.last(), Some(&"goto defense_accept"));
}

#[test]
fn defense_raw_output_wg_structural_order_and_without_nflog_equivalence() {
    let scene = Scene::home().with_invite();
    let netmap = scene.netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    let params = FilterParams::default()
        .with_quic_port(DEFAULT_QUIC_PORT)
        .with_gw_wg_port(DEFAULT_GW_WG_PORT)
        .with_gw_quic_port(DEFAULT_GW_QUIC_PORT);
    let cfg = DefenseFilterConfig {
        mode: DefenseMode::Enforce,
        notrack_ports: vec![51_820, 51_821, 51_822, 51_823],
        initial_ban_ttl_s: 120,
        nflog_available: true,
        ..DefenseFilterConfig::default()
    };
    let state = HostState::from_netmap_with_defense(&netmap, params, Some(&cfg));
    let text = state.filter().as_str();

    // raw_output fast read-only bypass precedes 10s WG Type-2/4 add rules and never promotes Type 1/3.
    let raw_out = chain(text, "raw_output");
    assert!(
        position(&raw_out, "ip daddr . udp dport @known_peer_ep_v4 accept")
            < position(
                &raw_out,
                "add @known_peer_ep_v4 { ip daddr . udp dport timeout 10s }"
            )
    );
    assert!(
        !raw_out
            .iter()
            .any(|r| r.contains("0x01000000") || r.contains("0x03000000"))
    );
    assert!(
        !raw_out
            .iter()
            .any(|r| r.contains("@known_peer_v4") || r.contains("@known_peer_v6"))
    );

    // Every WG rule checks `udp length` BEFORE `@th,64,32`.
    for wg_chain in ["defense_wg_v4", "defense_wg_v6", "raw_output"] {
        for rule in chain(text, wg_chain) {
            if let Some(th_pos) = rule.find("@th,64,32") {
                let len_pos = rule
                    .find("udp length")
                    .unwrap_or_else(|| panic!("missing udp length before @th,64,32 in {wg_chain}: {rule}"));
                assert!(len_pos < th_pos, "udp length must precede @th,64,32: {rule}");
            }
        }
    }

    // Stripping nflog produces byte-identical script to rendering with `nflog_available = false`.
    let no_nflog_cfg = DefenseFilterConfig {
        nflog_available: false,
        ..cfg
    };
    let rendered_no_nflog = HostState::from_netmap_with_defense(&netmap, params, Some(&no_nflog_cfg));
    assert_eq!(state.filter().without_nflog(), *rendered_no_nflog.filter());
    assert!(!rendered_no_nflog.filter().has_nflog());
}

#[test]
fn defense_wg_only_and_quic_only_and_non_gateway_scope_ports_and_cleanup_unused_backend() {
    let scene = Scene::home();
    // Ordinary node (not a gateway): gw_wg / gw_quic must be ignored.
    let box_netmap = scene.netmap(BOX, &[], T0 + 60);
    let wg_params = FilterParams::default()
        .with_gw_wg_port(DEFAULT_GW_WG_PORT)
        .with_gw_quic_port(DEFAULT_GW_QUIC_PORT);
    let cfg = DefenseFilterConfig {
        allow_lan: false,
        ..DefenseFilterConfig::default()
    };
    let wg_only = HostState::from_netmap_with_defense(&box_netmap, wg_params, Some(&cfg));
    let wg_text = wg_only.filter().as_str();
    assert!(
        named_set(wg_text, "defense_all_ports")
            .join(" ")
            .contains("{ 51821 }")
    );
    assert!(!wg_text.contains("51820"), "non-gateway must ignore gw_wg");
    assert!(!wg_text.contains("51823"), "non-gateway must ignore gw_quic");
    assert!(wg_text.contains("delete chain inet hopak defense_quic_v4"));
    assert!(wg_text.contains("delete set inet hopak quic_unknown_v4"));
    assert!(
        !named_set(wg_text, "defense_allow_v4")
            .join(" ")
            .contains("10.0.0.0/8")
    );
    // Empty notrack_ports omits `elements =` cleanly.
    assert!(
        !named_set(wg_text, "defense_notrack_ports")
            .join(" ")
            .contains("elements =")
    );

    // Pure QUIC mode (wg = 0, quic = Some(51822)): WG helper chains/sets are torn down cleanly.
    let quic_params = FilterParams::from_ports(8765, 8767, 0).with_quic_port(DEFAULT_QUIC_PORT);
    let quic_only = HostState::from_netmap_with_defense(&box_netmap, quic_params, Some(&cfg));
    let quic_text = quic_only.filter().as_str();
    assert!(
        named_set(quic_text, "defense_all_ports")
            .join(" ")
            .contains("{ 51822 }")
    );
    assert!(quic_text.contains("delete chain inet hopak defense_wg_v4"));
    assert!(quic_text.contains("delete set inet hopak wg_data_v4"));
    assert!(!quic_text.contains("chain defense_wg_v4 {"));
    assert!(quic_text.contains("chain defense_quic_v4 {"));
}

#[test]
fn defense_monitor_mode_never_drops_and_routes_through_defense_accept_with_mon_prefixes() {
    let scene = Scene::home();
    let netmap = scene.netmap(BOX, &[], T0 + 60);
    let params = FilterParams::default().with_quic_port(DEFAULT_QUIC_PORT);
    let cfg = DefenseFilterConfig {
        mode: DefenseMode::Monitor,
        ..DefenseFilterConfig::default()
    };
    let state = HostState::from_netmap_with_defense(&netmap, params, Some(&cfg));
    let text = state.filter().as_str();

    for defense_chain in [
        "raw_prerouting",
        "defense_known_v4",
        "defense_known_v6",
        "defense_wg_v4",
        "defense_wg_v6",
        "defense_quic_v4",
        "defense_quic_v6",
        "defense_autoban_v4",
        "defense_autoban_v6",
        "defense_autoban_v6_net",
        "defense_flood_signal",
    ] {
        let rules = chain(text, defense_chain);
        assert!(
            !rules.iter().any(|r| r.ends_with(" drop") || *r == "drop"),
            "Monitor mode must never emit `drop` in {defense_chain}:\n{}",
            rules.join("\n")
        );
    }
    assert!(text.contains("log prefix \"hpk:mon-ban4 \""));
    assert!(text.contains("log prefix \"hpk:mon-ban6 \""));
    assert!(text.contains("log prefix \"hpk:mon-ban6n \""));
    assert!(text.contains("log prefix \"hpk:mon-flood \""));
    assert_eq!(
        chain(text, "defense_flood_signal").last(),
        Some(&"goto defense_accept")
    );
}

#[test]
fn edge_forward_allows_lan_to_hpk0_exit_traffic_with_exit_blocked_v4_guard() {
    let scene = Scene::home();
    let netmap = scene.netmap(BOX, &[], T0 + 60);
    let params = FilterParams::default();
    let plain = HostState::from_netmap(&netmap, params);
    assert!(
        !plain
            .filter()
            .as_str()
            .contains("iifname \"eth1\" oifname \"hpk0\"")
    );

    let edge_isolated = hopak_host::EdgeForwardConfig {
        lan_if: hopak_host::IfName::new("eth1").unwrap(),
        allow_lan_to_mesh: false,
        tunnel_ipv6: true,
    };
    let state = HostState::from_netmap_with_options(&netmap, params, None, Some(&edge_isolated));
    let text = state.filter().as_str();
    assert!(text.contains("set exit_blocked_v4 {"), "{text}");
    assert!(
        text.contains("iifname \"eth1\" oifname \"hpk0\" ct state { invalid, untracked } drop"),
        "{text}"
    );
    assert!(
        text.contains("iifname \"eth1\" oifname \"hpk0\" ip daddr != @exit_blocked_v4 accept"),
        "{text}"
    );
    assert!(
        text.contains("iifname \"eth1\" oifname \"hpk0\" ip6 daddr !="),
        "{text}"
    );
    assert!(
        !text.contains("iifname \"eth1\" oifname \"hpk0\" ip daddr 100.80.7.0/24 accept"),
        "{text}"
    );

    let edge_mesh = hopak_host::EdgeForwardConfig {
        lan_if: hopak_host::IfName::new("eth1").unwrap(),
        allow_lan_to_mesh: true,
        tunnel_ipv6: false,
    };
    let state_mesh = HostState::from_netmap_with_options(&netmap, params, None, Some(&edge_mesh));
    let text_mesh = state_mesh.filter().as_str();
    assert!(
        text_mesh.contains("iifname \"eth1\" oifname \"hpk0\" ip daddr 100.80.7.0/24 accept"),
        "{text_mesh}"
    );
    assert!(
        !text_mesh.contains("iifname \"eth1\" oifname \"hpk0\" ip6 daddr !="),
        "{text_mesh}"
    );
}
